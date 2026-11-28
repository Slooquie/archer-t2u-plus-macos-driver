// Supervisor.swift: `rtlctl daemon`, the long running Wi-Fi service started by launchd.
//
//   rtlctl daemon [--config PATH] [--fw PATH] [--once]
//
// Design: one dedicated thread runs a loop of complete connection attempts. Every attempt starts from
// nothing: a new RTL8821AU object (so the USB device is opened again), a full chip initialisation, a new
// Station, scan, authenticate, associate, 4-way handshake with the stored PMK, DHCP, a new utun, and
// the bridge. When anything fails or the link is lost, everything is torn down and the next attempt
// starts again from the top, after a backoff.
//
// That "reset everything every time" rule is what handles the hard cases without special code:
//   - Sleep and wake: the USB bus re-enumerates and the old transfers fail, or the 8 second beacon
//     watchdog in Session.runTunnel fires because the clock jumped. Either way the attempt ends and a
//     fresh one begins. Nothing from before the sleep is reused.
//   - Unplug and replug: the attempt fails on USB errors, the loop then waits until the dongle shows up
//     on the bus again (polled every 2 seconds) and starts over with a new device object.
//   - A confused chip or firmware: the next attempt powers it up and loads the firmware again.
//
// The main thread only sits in dispatchMain(). SIGTERM and SIGINT are handled by dispatch sources on
// their own queue, so they work even while the connection thread is inside a long library call.
// A signal sets a stop flag. The connection thread notices it (the bridge polls it every 30 ms, the
// waits are interruptible), removes the routes, releases the tunnel, says goodbye to the access point,
// and the process exits 0.
import Foundation
import RTL8821AU

// MARK: - Small synchronisation helpers

/// A stop request that can be polled and slept on.
final class StopSignal: @unchecked Sendable {
    private let cond = NSCondition()
    private var requested = false

    var isSet: Bool { cond.lock(); defer { cond.unlock() }; return requested }

    func request() { cond.lock(); requested = true; cond.broadcast(); cond.unlock() }

    /// Waits up to `seconds`. Returns true if a stop was requested before or during the wait.
    func wait(seconds: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        cond.lock(); defer { cond.unlock() }
        while !requested {
            if !cond.wait(until: deadline) { break }
        }
        return requested
    }
}

/// A flag that is set once, readable from any thread.
final class AtomicFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    var isSet: Bool { lock.lock(); defer { lock.unlock() }; return value }
    func set() { lock.lock(); value = true; lock.unlock() }
}

// MARK: - Logging

/// One line per event on stdout (launchd redirects it to /var/log/rtl8821au.log). Lines are flushed at
/// once, because stdout is block buffered when it is a file. The key is redacted if it ever slips in.
enum DaemonLog {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var redactor = Redactor(secrets: [])   // guarded by `lock`

    static func setRedactor(_ r: Redactor) { lock.lock(); redactor = r; lock.unlock() }

    static func write(_ message: String) {
        lock.lock(); defer { lock.unlock() }
        let line = LogFormat.line(redactor.redact(message), at: Date())
        fputs(line + "\n", stdout)
        fflush(stdout)
    }
}

/// Whether aggregation was found to work with each access point (by BSSID) since the service started.
enum AggregationVerdicts {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var verdicts: [String: Bool] = [:]       // guarded by `lock`
    static func verdict(for bssid: String) -> Bool? { lock.lock(); defer { lock.unlock() }; return verdicts[bssid] }
    static func record(_ kept: Bool, for bssid: String) { lock.lock(); verdicts[bssid] = kept; lock.unlock() }
}

/// The address of the last lease on each network (by SSID) since the service started. A reconnect asks for it again
/// (DHCP INIT-REBOOT), which is quicker than discovery and keeps the address when the server agrees.
enum LeaseMemory {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var addresses: [String: String] = [:]     // guarded by `lock`
    static func address(for ssid: String) -> String? { lock.lock(); defer { lock.unlock() }; return addresses[ssid] }
    static func record(_ address: String, for ssid: String) { lock.lock(); addresses[ssid] = address; lock.unlock() }
}

/// The utun of a connection that lost its link, handed to the next attempt. If that attempt gets the same lease
/// back it keeps using the interface, so its name stays the same and connections bound to its address survive the
/// reconnect. Otherwise the next attempt drops it and the interface goes away. While the link is down the default
/// routes and the host route to the router are removed, so normal traffic falls back to the Mac's own network in
/// the meantime. The address stays, so sockets bound to it are not aborted.
final class HeldTunnel {
    let tunnel: Tunnel
    let ssid: String, address: String, peer: String, netmask: String
    init(tunnel: Tunnel, ssid: String, address: String, peer: String, netmask: String) {
        self.tunnel = tunnel; self.ssid = ssid; self.address = address; self.peer = peer; self.netmask = netmask
    }
    func matches(ssid: String, address: String, peer: String, netmask: String) -> Bool {
        self.ssid == ssid && self.address == address && self.peer == peer && self.netmask == netmask
    }
}

// MARK: - Waking the tunnel reader

/// Session.runTunnel starts a reader thread that blocks in read() on the utun descriptor and keeps the
/// Tunnel (and through the Session, the chip) alive until a packet arrives. After the bridge has ended
/// we send one tiny UDP datagram to the peer through the tunnel so that read() returns, the reader sees
/// the stop flag and exits, and the Tunnel is released (which closes the descriptor and removes the
/// interface). The datagram is bound to the tunnel interface, so it needs no route.
enum TunnelWaker {
    static func poke(interface: String, peer: String, port: UInt16 = 9) {
        let index = if_nametoindex(interface)
        guard index != 0 else { return }                 // the interface is already gone
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return }
        defer { close(fd) }
        var bound = Int32(index)
        guard setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &bound, socklen_t(MemoryLayout<Int32>.size)) == 0 else { return }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian                // 9 is the discard service
        guard inet_pton(AF_INET, peer, &address.sin_addr) == 1 else { return }
        let payload: [UInt8] = [0]
        _ = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(fd, payload, payload.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
    }
}

// MARK: - One connection attempt

private struct AttemptStopped: Error {}

struct AttemptOutcome {
    enum Kind { case stopped, failed, linkLost }
    var kind: Kind
    var detail: String
    /// How long the tunnel was up, nil if the attempt never got that far.
    var connectedFor: TimeInterval?
    /// True if something could not be released (routes, tunnel, chip). The process should restart.
    var teardownIncomplete: Bool
    /// The attempt was ended on purpose by a client request (join, scan, disconnect), not by a failure.
    var interrupted = false
    /// The handshake failed in the way a wrong passphrase does. The network is not retried until the user joins again.
    var credentialsRejected = false
    /// After a lost link: the tunnel, kept for the next attempt (see HeldTunnel).
    var keptTunnel: HeldTunnel?
}

/// Everything an attempt needs to know about the network it should join.
struct NetworkTarget {
    var ssid: String
    var pmk: [UInt8]
    /// Channel to try first (from a recent scan or the last successful connection).
    var channelHint: Int?
    var defaultRoute: Bool
}

/// A stop request for one attempt: the process is shutting down, or a client asked for something else.
final class AttemptStop: @unchecked Sendable {
    let global: StopSignal
    let interrupt = AtomicFlag()
    init(global: StopSignal) { self.global = global }
    var isSet: Bool { global.isSet || interrupt.isSet }
}

final class ConnectionAttempt {
    static let mtu = 1400
    /// Where route commands run. Tests replace it so no real route is ever touched.
    nonisolated(unsafe) static var routeRunner: () -> CommandRunning = { ProcessRunner() }

    private let target: NetworkTarget
    private let firmware: [UInt8]
    private let stop: AttemptStop
    private let number: Int
    private let state: ControlState?
    private let store: NetworkStore?
    private let over = AtomicFlag()          // set when this attempt is over, ends the tunnel reader
    private var inherited: HeldTunnel?       // the previous attempt's tunnel, if its link was lost
    private var keptTunnel: HeldTunnel?
    private var tunnelAddress = "", tunnelNetmask = ""

    private var chip: RTL8821AU?
    private var station: Station?
    private var session: Session?
    private var tunnel: Tunnel?
    private var routes: RouteManager?
    private weak var weakChip: RTL8821AU?
    private weak var weakTunnel: Tunnel?
    private var tunnelName = ""
    private var tunnelPeer = ""
    private var associated = false
    private var bridgeStarted = false
    private var hadChip = false

    init(target: NetworkTarget, firmware: [UInt8], stop: AttemptStop, number: Int, state: ControlState?, store: NetworkStore?,
         inherited: HeldTunnel? = nil) {
        self.inherited = inherited
        self.target = target
        self.firmware = firmware
        self.stop = stop
        self.number = number
        self.state = state
        self.store = store
    }

    private func log(_ message: String) { DaemonLog.write(message) }

    private func checkStop() throws { if stop.isSet { throw AttemptStopped() } }

    func run() -> AttemptOutcome {
        var outcome: AttemptOutcome
        var connectedAt: Date?
        do {
            try connect()
            connectedAt = Date()
            outcome = try bridge()
        } catch is AttemptStopped {
            outcome = AttemptOutcome(kind: .stopped, detail: "stop requested", connectedFor: nil, teardownIncomplete: false)
        } catch {
            outcome = AttemptOutcome(kind: connectedAt == nil ? .failed : .linkLost, detail: "\(error)", connectedFor: nil, teardownIncomplete: false)
        }
        if stop.isSet, outcome.kind != .stopped { outcome.kind = .stopped; outcome.detail = "stop requested" }
        outcome.interrupted = stop.interrupt.isSet && !stop.global.isSet
        outcome.credentialsRejected = outcome.kind == .failed && outcome.detail.contains("passphrase is wrong")
        if let connectedAt { outcome.connectedFor = Date().timeIntervalSince(connectedAt) }
        // Say why the attempt ended before the teardown lines, so the log reads cause first.
        switch outcome.kind {
        case .stopped: log(outcome.interrupted ? "attempt \(number): ended on request, disconnecting" : "attempt \(number): stop requested, disconnecting")
        case .failed: log("attempt \(number) failed: \(outcome.detail)")
        case .linkLost: log("link lost after \(Int(outcome.connectedFor ?? 0)) s: \(outcome.detail)")
        }
        let problems = teardown(keepTunnel: outcome.kind == .linkLost && !stop.isSet)
        for p in problems { log("warning: \(p)") }
        outcome.teardownIncomplete = !problems.isEmpty
        outcome.keptTunnel = keptTunnel
        keptTunnel = nil
        return outcome
    }

    // MARK: Steps

    private func connect() throws {
        log("attempt \(number): initialising the chip")
        let chip = try RTL8821AU()
        self.chip = chip
        weakChip = chip
        hadChip = true
        chip.log = { DaemonLog.write("chip: \($0)") }
        _ = try chip.initialize(firmware: firmware)
        try checkStop()

        let station = try Station(chip: chip)
        self.station = station
        station.log = { DaemonLog.write("wifi: \($0)") }
        let ap = try findAccessPoint(station)
        log("found \"\(ap.ssid)\" \(ap.bssidString) on channel \(station.channel), \(ap.security)")
        guard ap.rsn, ap.akms.contains(2) else {
            throw ServiceError("The access point does not offer WPA2-PSK (it offers \(ap.security)).")
        }
        try checkStop()

        try station.authenticate()
        try checkStop()
        // 5 GHz networks are joined at the widest width the access point offers (up to 80 MHz). 2.4 GHz stays at 20 MHz,
        // which is what almost every 2.4 GHz network, including a robot Control Hub, uses.
        try station.associate(ssid: target.ssid, maxWidth: station.channel > 14 ? 80 : 20)
        associated = true
        try checkStop()

        let session = Session(sta: station)
        self.session = session
        session.log = { DaemonLog.write("wifi: \($0)") }
        session.verbose = state?.verbose ?? false
        if state?.forceBroadcastDHCP == true { session.unicastDHCPReplies = false }
        try session.handshake(pmk: target.pmk, ssid: target.ssid)
        log("WPA2 handshake complete, the link is encrypted")
        try checkStop()

        let previous = LeaseMemory.address(for: target.ssid)
        if let previous { log("asking the DHCP server for the previous address \(previous) again") }
        let lease = try session.dhcp(previousAddress: previous) { [stop] in stop.isSet }
        LeaseMemory.record(lease.address, for: target.ssid)
        log("DHCP lease: address \(lease.address)/\(lease.subnetMask), gateway \(lease.router ?? "none"), dns \(lease.dns.isEmpty ? "none" : lease.dns.joined(separator: ",")) (lease \(lease.leaseSeconds) s). DNS servers are not changed on this Mac")
        guard let router = lease.router else {
            throw ServiceError("The DHCP lease has no gateway, so there is nothing to bridge to. Check the router.")
        }
        try checkStop()

        // New access points get a quick delivery check before aggregation is relied on (see Session.verifyAggregation).
        // The verdict is remembered for the life of the service, so a reconnect to the same access point is not delayed.
        switch AggregationVerdicts.verdict(for: ap.bssidString) {
        case nil:
            if let check = try session.verifyAggregation(host: router) {
                log("aggregation check: \(check.withoutAggregation)/\(check.sent) replies to a burst without it, \(check.withAggregation)/\(check.sent) with it. \(check.note)")
                AggregationVerdicts.record(check.aggregationKept, for: ap.bssidString)
            }
        case true?:
            log("aggregation was verified earlier for this access point")
        case false?:
            session.aggregationEnabled = false
            log("aggregation stays off for this access point (an earlier check found it unreliable)")
        }
        try checkStop()

        let tun: Tunnel
        let reused: Bool
        if let held = inherited, held.matches(ssid: target.ssid, address: lease.address, peer: router, netmask: lease.subnetMask) {
            tun = held.tunnel
            reused = true
            log("same lease as before the link was lost: keeping tunnel \(tun.name)")
        } else {
            if let held = inherited { log("the lease changed, closing tunnel \(held.tunnel.name)") }
            inherited = nil
            tun = try Tunnel()
            reused = false
        }
        inherited = nil
        tunnel = tun
        weakTunnel = tun
        tunnelName = tun.name
        tunnelPeer = router
        tunnelAddress = lease.address
        tunnelNetmask = lease.subnetMask
        if reused {
            // The address never left the interface; only the route to the router has to come back. Running ifconfig
            // again would briefly remove the address, which is what keeping the interface is meant to avoid.
            do { try tun.restorePeerRoute(router) }
            catch {
                log("note: could not restore the route to \(router) on \(tun.name), configuring it again: \(error)")
                try tun.configure(address: lease.address, peer: router, netmask: lease.subnetMask, mtu: Self.mtu)
            }
        } else {
            try tun.configure(address: lease.address, peer: router, netmask: lease.subnetMask, mtu: Self.mtu)
        }
        log(LogTail.tunnelUpLine(name: tun.name, address: lease.address, peer: router, netmask: lease.subnetMask, mtu: Self.mtu))
        state?.markConnected(ControlState.ConnectedInfo(ssid: target.ssid, bssid: ap.bssidString, channel: station.channel,
                                                        band: station.channel <= 14 ? "2.4 GHz" : "5 GHz", address: lease.address,
                                                        gateway: router, interface: tun.name, since: Date()),
                             signal: { [weak session] in session?.signalDBm })
        store?.setLastChannel(target.ssid, station.channel)
        // Lets programs that bind to the interface (curl --interface) reach the internet. It disappears
        // together with the interface; a kept interface still has it.
        if !reused {
            do { try tun.addScopedDefaultRoute(gateway: router) }
            catch { log("note: could not add the interface-scoped default route: \(error)") }
        }

        if target.defaultRoute {
            let manager = try RouteManager(interface: tun.name, runner: Self.routeRunner(), log: DaemonLog.write)
            routes = manager
            try manager.install()
        }
        try checkStop()
    }

    /// With a channel hint (from a recent scan or the last connection) look only there: that is quick, and if
    /// the network is not there the supervisor's own scan will find it again. Without a hint scan the 5 GHz
    /// channels first and 2.4 GHz only if the network is not found.
    private func findAccessPoint(_ station: Station) throws -> BeaconInfo {
        let ssid = target.ssid
        if let channel = target.channelHint {
            guard RTL8821AU.channels5GHz.contains(channel) || RTL8821AU.channels2GHz.contains(channel) else {
                throw ServiceError("Channel \(channel) is not supported by the driver.")
            }
            log("looking for \"\(ssid)\" on channel \(channel)")
            return try station.find(ssid: ssid, channel: channel)
        }
        log("scanning the 5 GHz channels for \"\(ssid)\"")
        do { return try station.findBest(ssid: ssid, channels: RTL8821AU.channels5GHz) }
        catch StationError.notFound(_) { log("\"\(ssid)\" not found on 5 GHz, trying 2.4 GHz") }
        try checkStop()
        return try station.findBest(ssid: ssid, channels: RTL8821AU.channels2GHz)
    }

    private func bridge() throws -> AttemptOutcome {
        guard let session, let tunnel else { throw ServiceError("internal error: no session to bridge") }
        log("connected: bridging \(tunnel.name) to the Wi-Fi link")
        bridgeStarted = true
        let stop = self.stop, over = self.over
        try session.runTunnel(tunnel) { stop.isSet || over.isSet }
        log("link ended: \(session.stats.rxFrames) frames received (\(session.groupFramesDecrypted) broadcast/multicast), \(session.stats.rxDecryptFail) could not be decrypted (\(session.tkipMICFailures) TKIP MIC), \(session.stats.txFrames) sent")
        if stop.isSet { return AttemptOutcome(kind: .stopped, detail: "stop requested", connectedFor: nil, teardownIncomplete: false) }
        return AttemptOutcome(kind: .linkLost, detail: session.linkLost ?? "the link ended", connectedFor: nil, teardownIncomplete: false)
    }

    // MARK: Teardown

    /// Undo everything, in this order: routes (traffic falls back to the normal path at once), tunnel,
    /// goodbye to the access point, chip. Safe after a partial attempt. Returns what could not be undone.
    /// With `keepTunnel` (the link was lost) a bridged tunnel is handed back in `keptTunnel` instead of being closed.
    private func teardown(keepTunnel: Bool) -> [String] {
        over.set()
        var problems: [String] = []
        if let held = inherited {                    // never got as far as the tunnel: the old one goes now
            inherited = nil
            log("tunnel \(held.tunnel.name) closed")
        }

        if let routes {
            if routes.remove() { log("default routes removed") } else { problems.append("the default routes could not be removed") }
        }

        var kept = false
        if keepTunnel, bridgeStarted, let tunnel {
            // runTunnel has stopped its reader before returning, so nothing but the next attempt will use it.
            do {
                try tunnel.removePeerRoute(tunnelPeer)
                keptTunnel = HeldTunnel(tunnel: tunnel, ssid: target.ssid, address: tunnelAddress, peer: tunnelPeer, netmask: tunnelNetmask)
                self.tunnel = nil
                kept = true
                log("keeping tunnel \(tunnelName) for the reconnect (route to \(tunnelPeer) withdrawn until then)")
            } catch {
                log("note: could not withdraw the route to \(tunnelPeer) from \(tunnelName), closing it instead: \(error)")
            }
        }
        if !kept, tunnel != nil {
            let name = tunnelName
            tunnel = nil
            if bridgeStarted {
                // The bridge's reader thread still holds the Tunnel. Wake it so it can let go.
                var released = false
                for _ in 0..<40 {
                    if weakTunnel == nil { released = true; break }
                    TunnelWaker.poke(interface: name, peer: tunnelPeer)
                    Thread.sleep(forTimeInterval: 0.1)
                }
                if !released { problems.append("the tunnel \(name) is still held by its reader thread") }
            }
            if weakTunnel == nil { log("tunnel \(name) closed") }
        }
        if let routes {
            if !routes.remove() { problems.append("routes are still present after the tunnel was released") }
            self.routes = nil
        }

        // A goodbye only makes sense while the access point still thinks we are connected: not after it
        // deauthenticated us or went silent (linkLost is set then), and not if the dongle is gone.
        if associated, let station, session?.linkLost == nil, RTL8821AU.isPresent() {
            station.disconnect()
            log("sent deauthentication to the access point")
        }

        station?.close()                     // stops the USB read thread and releases the dongle
        session = nil
        station = nil
        chip = nil
        for _ in 0..<30 {
            if weakChip == nil { break }
            Thread.sleep(forTimeInterval: 0.1)
        }
        if weakChip != nil { problems.append("the chip object is still referenced, so the USB device may stay busy") }
        else if hadChip { log("chip released") }
        return problems
    }
}

// MARK: - A scan, on its own

/// Initialises the chip, scans every channel, and releases the dongle again. Same "fresh start every time" rule
/// as a connection attempt, so a scan can never leave a half configured radio behind.
final class ScanAttempt {
    private let firmware: [UInt8]
    private let stop: StopSignal
    private let shouldAbort: () -> Bool
    private weak var weakChip: RTL8821AU?

    init(firmware: [UInt8], stop: StopSignal, shouldAbort: @escaping () -> Bool) {
        self.firmware = firmware; self.stop = stop; self.shouldAbort = shouldAbort
    }

    /// nil results mean the scan failed or was abandoned. `clean` is false if the chip could not be released.
    func run() -> (results: [ScanResult]?, clean: Bool) {
        var results: [ScanResult]?
        do {
            let chip = try RTL8821AU()
            weakChip = chip
            _ = try chip.initialize(firmware: firmware)
            let station = try Station(chip: chip)
            let channels = RTL8821AU.channels5GHz + RTL8821AU.channels2GHz
            let found = try station.scan(channels: channels) { [stop, shouldAbort] in stop.isSet || shouldAbort() }
            if !stop.isSet && !shouldAbort() { results = found }
            station.close()
        } catch {
            DaemonLog.write("scan failed: \(error)")
        }
        for _ in 0..<30 {
            if weakChip == nil { break }
            Thread.sleep(forTimeInterval: 0.1)
        }
        return (results, weakChip == nil)
    }
}

// MARK: - The loop

final class Supervisor {
    static let exitTempFail: Int32 = 75       // EX_TEMPFAIL: launchd restarts us after ThrottleInterval

    private let store: NetworkStore
    private let state: ControlState
    private let firmware: [UInt8]
    private let defaultRoute: Bool
    private let stop: StopSignal
    private var dongleState: Bool?
    private var absentSince: Date?
    /// How long the dongle may be gone before the service exits. A sleep and wake re-enumerates the USB bus, so a
    /// short absence must not end the service. launchd starts it again when the dongle shows up.
    static let absenceGrace: TimeInterval = 15
    private(set) var exitedBecauseNoDongle = false
    private var attemptNumber = 0
    private var lastLinkLostSSID: String?
    /// The tunnel of the last attempt, if its link was lost. Only the next attempt to the same network may use it.
    private var heldTunnel: HeldTunnel?

    init(store: NetworkStore, state: ControlState, firmware: [UInt8], defaultRoute: Bool, stop: StopSignal) {
        self.store = store; self.state = state; self.firmware = firmware; self.defaultRoute = defaultRoute; self.stop = stop
    }

    private func log(_ message: String) { DaemonLog.write(message) }

    /// Polls the USB bus every 2 seconds and logs only when the state changes. False if stopped meanwhile.
    private func waitForDongle() -> Bool {
        while !stop.isSet {
            let present = RTL8821AU.isPresent()
            if present != dongleState {
                dongleState = present
                state.setDongle(present)
                log(present ? "dongle present (USB 2357:0120)" : "dongle not present, waiting for it to be plugged in")
            }
            if present { absentSince = nil; return true }
            if absentSince == nil { absentSince = Date() }
            if !state.isPaused, let since = absentSince, Date().timeIntervalSince(since) > Self.absenceGrace {
                log("the dongle has been gone for \(Int(Self.absenceGrace)) s, exiting. launchd starts the service again when it is plugged in")
                exitedBecauseNoDongle = true
                return false
            }
            state.waitForWork(seconds: 2)
        }
        return false
    }

    /// What to connect to next, if anything: a request from the app first, then the best saved network that is in range.
    private func chooseTarget() -> NetworkTarget? {
        if let request = state.takeJoin() {
            if let hex = request.pmkHex { store.upsert(ssid: request.ssid, pmkHex: hex) }
            guard let net = store.network(request.ssid), let key = HexCoding.decode(net.pmkHex) else {
                state.setError("\"\(request.ssid)\" is not saved, a password is needed")
                return nil
            }
            store.setPreferred(request.ssid)
            store.setAutoConnect(true)
            log("join requested: \"\(request.ssid)\"")
            return NetworkTarget(ssid: net.ssid, pmk: key, channelHint: visibleChannel(net.ssid) ?? net.lastChannel, defaultRoute: defaultRoute)
        }
        guard store.autoConnect else { return nil }
        let candidates = store.networks.filter { !state.isRejected($0.ssid) }
        guard !candidates.isEmpty else { return nil }
        let scan = state.latestScan
        let fresh = (state.scanAge ?? .infinity) < 90
        if fresh {
            let visible = candidates.compactMap { n in scan.first { $0.ssid == n.ssid && $0.supported }.map { (n, $0) } }
            let preferred = store.preferred
            let pick = visible.sorted { a, b in
                if (a.0.ssid == preferred) != (b.0.ssid == preferred) { return a.0.ssid == preferred }
                return a.1.rssi > b.1.rssi
            }.first
            guard let (net, found) = pick, let key = HexCoding.decode(net.pmkHex) else { return nil }
            return NetworkTarget(ssid: net.ssid, pmk: key, channelHint: found.channel, defaultRoute: defaultRoute)
        }
        // No recent scan (just booted, or the link just dropped): the last used channel is the quick guess.
        let preferred = store.preferred
        let ordered = candidates.sorted { ($0.ssid == preferred ? 0 : 1) < ($1.ssid == preferred ? 0 : 1) }
        if let net = ordered.first(where: { $0.lastChannel != nil }), let key = HexCoding.decode(net.pmkHex) {
            return NetworkTarget(ssid: net.ssid, pmk: key, channelHint: net.lastChannel, defaultRoute: defaultRoute)
        }
        return nil
    }

    private func visibleChannel(_ ssid: String) -> Int? {
        guard (state.scanAge ?? .infinity) < 90 else { return nil }
        return state.latestScan.first { $0.ssid == ssid }?.channel
    }

    /// True when a scan is due: asked for, or needed to find a saved network, or the app is open and the list is old.
    private func scanDue() -> Bool {
        if state.scanWanted { return true }
        let age = state.scanAge ?? .infinity
        let wantsAutoJoin = store.autoConnect && store.networks.contains { !state.isRejected($0.ssid) }
        if wantsAutoJoin && age > 12 { return true }
        if state.clientRecentlySeen && age > 30 { return true }
        return false
    }

    private func runScan() -> Bool {
        state.beginScan()
        log("scanning for networks")
        let (results, clean) = ScanAttempt(firmware: firmware, stop: stop, shouldAbort: { [state] in state.hasJoinPending }).run()
        state.finishScan(results)
        if let results { log("scan found \(results.count) network(s)") }
        return clean
    }

    /// Returns the process exit status.
    func run() -> Int32 {
        var backoff = BackoffPolicy()
        while !stop.isSet {
            if state.isPaused { heldTunnel = nil; state.waitForWork(seconds: 1); continue }       // keep off the dongle entirely
            if heldTunnel != nil && !RTL8821AU.isPresent() { heldTunnel = nil }
            guard waitForDongle() else { break }
            if state.isPaused { continue }
            // A scan request goes first: it ended the connection on purpose, and the radio is needed for it.
            if state.scanWanted && !state.hasJoinPending {
                heldTunnel = nil
                if !runScan() { log("scan teardown was incomplete, exiting so that launchd starts a clean process"); return Self.exitTempFail }
                continue
            }
            guard let target = chooseTarget() else {
                heldTunnel = nil
                if scanDue() {
                    if !runScan() { log("scan teardown was incomplete, exiting so that launchd starts a clean process"); return Self.exitTempFail }
                } else {
                    state.waitForWork(seconds: 1)
                }
                continue
            }
            attemptNumber += 1
            let attemptStop = AttemptStop(global: stop)
            state.attemptStarted(ssid: target.ssid, reconnecting: lastLinkLostSSID == target.ssid, interrupt: attemptStop.interrupt)
            if heldTunnel?.ssid != target.ssid { heldTunnel = nil }
            let attempt = ConnectionAttempt(target: target, firmware: firmware, stop: attemptStop, number: attemptNumber,
                                            state: state, store: store, inherited: heldTunnel)
            heldTunnel = nil                         // the attempt owns it now, and drops it if it cannot use it
            let outcome = attempt.run()
            heldTunnel = outcome.keptTunnel
            var message: String?
            switch outcome.kind {
            case .failed: message = outcome.credentialsRejected ? "Could not join \(target.ssid): the password was not accepted (wrong password?)" : "Could not connect to \(target.ssid): \(outcome.detail)"
            case .linkLost: message = "Lost the connection to \(target.ssid)"
            case .stopped: message = nil
            }
            lastLinkLostSSID = outcome.kind == .linkLost ? target.ssid : (outcome.kind == .failed ? lastLinkLostSSID : nil)
            state.attemptEnded(error: message, credentialsRejected: outcome.credentialsRejected,
                               keepReconnecting: lastLinkLostSSID == target.ssid && !outcome.credentialsRejected && !outcome.interrupted)

            if outcome.teardownIncomplete {
                log("teardown was incomplete, exiting so that launchd starts a clean process")
                return Self.exitTempFail
            }
            if stop.isSet { break }
            if outcome.interrupted { backoff = BackoffPolicy(); continue }
            if outcome.credentialsRejected { log("the key for \"\(target.ssid)\" was refused, not retrying until it is joined again"); continue }
            let delay = outcome.kind == .linkLost ? 1 : backoff.nextDelay(connectedFor: outcome.connectedFor)
            log("next attempt in \(Int(delay)) s")
            state.waitForWork(seconds: delay)
        }
        log("stopped")
        return 0
    }
}

// MARK: - Single attempt for scripts (`rtlctl daemon --once`)

/// Runs one connection to the network in a legacy configuration file and exits. Used for testing by hand.
func runOnce(config: ServiceConfig, pmk: [UInt8], firmware: [UInt8], stop: StopSignal) -> Int32 {
    guard RTL8821AU.isPresent() else { DaemonLog.write("dongle not present"); return 1 }
    let target = NetworkTarget(ssid: config.ssid, pmk: pmk, channelHint: config.channel, defaultRoute: config.defaultRoute)
    let outcome = ConnectionAttempt(target: target, firmware: firmware, stop: AttemptStop(global: stop), number: 1, state: nil, store: nil).run()
    return outcome.kind == .stopped && outcome.connectedFor != nil ? 0 : 1
}

// MARK: - Entry point

enum DaemonSignals {
    /// How long a shutdown may take before routes are removed from the signal queue and the process exits.
    static let shutdownGrace: TimeInterval = 18
    nonisolated(unsafe) private static var sources: [DispatchSourceSignal] = []

    static func install(stop: StopSignal, onStop: @escaping () -> Void = {}) {
        let queue = DispatchQueue(label: "rtlctl.daemon.signals")
        for (number, name) in [(SIGTERM, "SIGTERM"), (SIGINT, "SIGINT")] {
            signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: queue)
            source.setEventHandler {
                if stop.isSet { DaemonLog.write("\(name) received again, already shutting down"); return }
                DaemonLog.write("\(name) received, shutting down")
                stop.request()
                onStop()
                DispatchQueue.global().asyncAfter(deadline: .now() + shutdownGrace) {
                    DaemonLog.write("shutdown did not finish in \(Int(shutdownGrace)) s, removing routes and exiting")
                    RouteRegistry.removeAll()
                    _exit(1)
                }
            }
            source.resume()
            sources.append(source)
        }
    }
}

private func daemonStartupFailure(_ message: String) -> Never {
    DaemonLog.write("fatal: \(message)")
    exit(78)                                    // EX_CONFIG
}

func runDaemonCommand(_ args: [String]) -> Never {
    let options: DaemonOptions
    do { options = try DaemonOptions.parse(args) } catch {
        FileHandle.standardError.write(Data("rtlctl: \(error)\nusage: rtlctl daemon [--config PATH] [--fw PATH] [--once] [--socket PATH] [--store PATH]\n".utf8))
        exit(2)
    }
    signal(SIGPIPE, SIG_IGN)                    // a closed log pipe must not kill the service

    // The legacy single network configuration is optional now. A file named with --config must exist.
    var legacy: ServiceConfig?
    var legacyPMK: [UInt8] = []
    if let configData = FileManager.default.contents(atPath: options.configPath) {
        do {
            let config = try ServiceConfig.decode(configData)
            legacyPMK = try config.pmk()
            legacy = config
        } catch { daemonStartupFailure("invalid configuration \(options.configPath): \(error)") }
        for key in ServiceConfig.unknownKeys(in: configData) { DaemonLog.write("warning: ignoring unknown key \"\(key)\" in the configuration") }
        var st = stat()
        if stat(options.configPath, &st) == 0 {
            if st.st_mode & 0o077 != 0 {
                DaemonLog.write("warning: \(options.configPath) is accessible by other users (mode \(ServiceModes.octal(UInt16(st.st_mode & 0o777)))); it holds the Wi-Fi key. Run: sudo chmod 600 \"\(options.configPath)\"")
            }
            if st.st_uid != 0 { DaemonLog.write("warning: \(options.configPath) is not owned by root") }
        }
        if let channel = legacy?.channel, !(RTL8821AU.channels5GHz.contains(channel) || RTL8821AU.channels2GHz.contains(channel)) {
            daemonStartupFailure("channel \(channel) in the configuration is not supported by the driver")
        }
    } else if options.configPathGiven || options.once {
        daemonStartupFailure("cannot read the configuration at \(options.configPath).")
    }
    if let legacy { DaemonLog.setRedactor(Redactor.forKey(hex: legacy.pmkHex)) }

    let firmwarePath = options.firmwarePath ?? legacy?.firmwarePath ?? ServicePaths.firmware
    guard let firmwareData = FileManager.default.contents(atPath: firmwarePath), !firmwareData.isEmpty else {
        daemonStartupFailure("cannot read the firmware at \(firmwarePath)")
    }

    let stop = StopSignal()
    if options.once {
        guard let legacy else { daemonStartupFailure("--once needs a configuration file") }
        DaemonLog.write("daemon starting (pid \(getpid()), single attempt): \(legacy.summary), firmware \(firmwarePath)")
        DaemonSignals.install(stop: stop)
        let worker = Thread { exit(runOnce(config: legacy, pmk: legacyPMK, firmware: [UInt8](firmwareData), stop: stop)) }
        worker.name = "rtlctl-daemon"; worker.stackSize = 8 * 1024 * 1024; worker.start()
        dispatchMain()
    }

    let store = NetworkStore(path: options.storePath ?? NetworkStore.defaultPath)
    store.load()
    // A network from an older single network configuration is imported once.
    if let legacy, store.network(legacy.ssid) == nil {
        store.upsert(ssid: legacy.ssid, pmkHex: legacy.pmkHex)
        if let ch = legacy.channel { store.setLastChannel(legacy.ssid, ch) }
        store.setPreferred(legacy.ssid)
        DaemonLog.write("imported the network \"\(legacy.ssid)\" from \(options.configPath)")
    }
    DaemonLog.setRedactor(Redactor(secrets: store.allKeys.flatMap { Redactor.forKey(hex: $0).secrets }))

    let state = ControlState()
    let server = ControlServer(path: options.socketPath ?? ControlServer.defaultPath, state: state, store: store)
    do { try server.start() } catch { daemonStartupFailure("\(error)") }

    DaemonLog.write("daemon starting (pid \(getpid())): \(store.networks.count) saved network(s), auto connect \(store.autoConnect ? "on" : "off"), firmware \(firmwarePath) (\(firmwareData.count) bytes)")
    DaemonSignals.install(stop: stop, onStop: { server.stop(); state.wake() })
    let supervisor = Supervisor(store: store, state: state, firmware: [UInt8](firmwareData), defaultRoute: legacy?.defaultRoute ?? false, stop: stop)

    // The connection loop gets its own thread with a main thread sized stack, the main thread idles in dispatchMain().
    let worker = Thread {
        let status = supervisor.run()
        server.stop()
        exit(status)
    }
    worker.name = "rtlctl-daemon"
    worker.stackSize = 8 * 1024 * 1024
    worker.qualityOfService = .userInitiated
    worker.start()
    dispatchMain()
}
