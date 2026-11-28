// Station (client) state machine: find the AP, authenticate, associate. Later: 4-way handshake and data.
import Foundation

public enum StationError: Error, CustomStringConvertible {
    case notFound(String)
    case timeout(String)
    case rejected(String)
    public var description: String {
        switch self {
        case let .notFound(m): return "not found: \(m)"
        case let .timeout(m): return "timeout: \(m)"
        case let .rejected(m): return "rejected: \(m)"
        }
    }
}

/// One network found by a scan (the strongest access point seen for that name).
public struct ScanResult {
    public let ssid: String
    public let bssid: String
    public let channel: Int
    public let rssi: Int
    public let security: String
    /// True when we can join it: WPA2 with a pre-shared key.
    public let supported: Bool
    public var band: String { channel <= 14 ? "2.4 GHz" : "5 GHz" }
}

public final class Station {
    public let chip: RTL8821AU
    public let rx: RXStream
    public let mac: [UInt8]
    public var log: (String) -> Void = { _ in }

    public private(set) var bssid: [UInt8] = []
    public private(set) var apInfo: BeaconInfo?
    public private(set) var aid: UInt16 = 0
    public private(set) var channel = 0
    /// True when the association negotiated 802.11n (the AP supports HT and we asked for it).
    public private(set) var htActive = false
    /// Channel width the radio is operating at after association.
    public private(set) var width: ChannelWidth = .w20
    public private(set) var vhtActive = false

    /// Called on the receive thread with firmware reports other than the calibration result (the session takes TX reports).
    var onC2H: (([UInt8]) -> Void)?
    private let iqkDone = DispatchSemaphore(value: 0)
    /// Whether the firmware reported the last IQ calibration finished.
    public private(set) var iqCalibrated = false
    /// Skip IQ calibration (for comparing against the uncalibrated radio).
    public var calibrationEnabled = true

    public init(chip: RTL8821AU) throws {
        self.chip = chip
        self.mac = chip.board.macAddress
        self.rx = try chip.openRX()
        rx.c2hHandler = { [weak self] payload in
            guard let self, let id = payload.first else { return }
            if id == 0x11 { self.iqkDone.signal() } else { self.onC2H?(payload) }
        }
    }

    /// Run the firmware's IQ calibration for the current channel and wait for it to finish (up to half a second).
    /// Nothing is transmitted during it; the radio is back to normal afterwards.
    public func runIQCalibration() {
        guard calibrationEnabled else { return }
        while iqkDone.wait(timeout: .now()) == .success {}          // forget stale completions
        let center = RTL8821AU.centerChannel(primary: channel, width: width)
        do {
            try chip.startIQCalibration(center: center, width: width)
            let t0 = Date()
            iqCalibrated = iqkDone.wait(timeout: .now() + 0.5) == .success
            log(iqCalibrated ? String(format: "IQ calibration finished in %.0f ms", Date().timeIntervalSince(t0) * 1000)
                             : "IQ calibration did not report back, continuing")
        } catch { log("IQ calibration command failed: \(error)") }
    }

    /// 5 GHz channels 52 to 144 need radar detection. A client may only transmit there after hearing the access
    /// point's own beacon, so on these channels we listen first and never send a probe request.
    public static func isDFS(_ channel: Int) -> Bool { (52...144).contains(channel) }

    /// Stop the receive thread and release the dongle.
    public func close() {
        rx.stop()
        chip.close()
    }

    /// Wait up to `timeout` for a frame accepted by `match`. Frames that are not for us are ignored.
    public func waitFor<T>(timeout: TimeInterval, _ match: (RxFrame) -> T?) throws -> T? {
        let end = Date().addingTimeInterval(timeout)
        while Date() < end {
            for f in try rx.poll(timeout: 0.03) where !f.crcError && f.frame.count >= 24 {
                if let r = match(f) { return r }
            }
        }
        return nil
    }

    /// Tune to `channel` and find the AP with a directed probe request.
    public func find(ssid: String, channel: Int, attempts: Int = 10) throws -> BeaconInfo {
        try chip.setChannel(channel)
        try chip.enableTX()
        self.channel = channel
        if Self.isDFS(channel) {
            // Passive only: wait for the AP's beacon before transmitting anything on a radar channel.
            let hit: BeaconInfo? = try waitFor(timeout: 3.0) { f in
                guard let b = Dot11.parseBeacon(f.frame), b.ssid == ssid, b.channel == nil || b.channel == channel else { return nil }
                return b
            }
            guard let b = hit else { throw StationError.notFound("no beacon from \"\(ssid)\" on DFS channel \(channel) (not transmitting there until one is heard)") }
            bssid = b.bssid; apInfo = b; return b
        }
        for _ in 0..<attempts {
            try chip.transmit(frame: Frames.probeRequest(src: mac, ssid: Array(ssid.utf8)))
            let hit: BeaconInfo? = try waitFor(timeout: 0.4) { f in
                guard let b = Dot11.parseBeacon(f.frame), b.ssid == ssid, b.channel == nil || b.channel == channel else { return nil }
                // Prefer unicast probe responses, accept beacons too.
                return b
            }
            if let b = hit { bssid = b.bssid; apInfo = b; return b }
        }
        throw StationError.notFound("no AP named \"\(ssid)\" on channel \(channel)")
    }

    /// List the networks on the given channels. Directed wildcard probe requests on ordinary channels, listening
    /// only on DFS channels (52 to 144, no transmitting before an AP beacon is heard, and a scan is passive there).
    /// One result per network name, the strongest access point wins. Hidden networks (empty name) are left out.
    /// `shouldStop` is polled between channels so a long scan can be abandoned quickly.
    public func scan(channels: [Int], dwell: TimeInterval = 0.22, shouldStop: () -> Bool = { false }) throws -> [ScanResult] {
        var best: [String: ScanResult] = [:]
        for ch in channels {
            if shouldStop() { break }
            try chip.setChannel(ch)
            try chip.enableTX()
            rx.flush()
            let dfs = Self.isDFS(ch)
            if !dfs { try chip.transmit(frame: Frames.probeRequest(src: mac, ssid: [])) }
            let end = Date().addingTimeInterval(dfs ? max(dwell, 0.35) : dwell)
            while Date() < end {
                for f in try rx.poll(timeout: 0.05) where !f.crcError {
                    guard let b = Dot11.parseBeacon(f.frame), b.ssid.utf8.count <= 32,
                          b.ssid.unicodeScalars.contains(where: { $0.value > 0x20 }) else { continue }     // hidden networks send an empty or blank name
                    if let c = b.channel, c != ch { continue }                  // adjacent channel leakage
                    let supported = b.rsn && b.akms.contains(2)
                    let r = ScanResult(ssid: b.ssid, bssid: b.bssidString, channel: ch, rssi: f.rssi, security: b.security, supported: supported)
                    if let old = best[b.ssid], old.rssi >= r.rssi { continue }
                    best[b.ssid] = r
                }
            }
        }
        return best.values.sorted { $0.rssi > $1.rssi }
    }

    /// Probe the given channels for `ssid` and select the access point with the strongest signal.
    /// Receive plus directed probe requests only. Leaves the radio tuned to the winning channel.
    public func findBest(ssid: String, channels: [Int], dwell: TimeInterval = 0.4) throws -> BeaconInfo {
        var best: (info: BeaconInfo, channel: Int, rssi: Int)?
        for ch in channels {
            try chip.setChannel(ch)
            try chip.enableTX()
            rx.flush()
            // On DFS channels listen for beacons only. Elsewhere a directed probe request speeds things up.
            if !Self.isDFS(ch) { try chip.transmit(frame: Frames.probeRequest(src: mac, ssid: Array(ssid.utf8))) }
            let end = Date().addingTimeInterval(Self.isDFS(ch) ? max(dwell, 0.6) : dwell)
            while Date() < end {
                for f in try rx.poll(timeout: 0.05) where !f.crcError {
                    guard let b = Dot11.parseBeacon(f.frame), b.ssid == ssid, b.rsn else { continue }
                    if (b.channel ?? ch) != ch { continue }              // adjacent channel leakage
                    if best == nil || f.rssi > best!.rssi { best = (b, ch, f.rssi) }
                }
            }
        }
        guard let b = best else { throw StationError.notFound("no AP named \"\(ssid)\" found") }
        try chip.setChannel(b.channel)
        self.channel = b.channel
        bssid = b.info.bssid
        apInfo = b.info
        return b.info
    }

    func isFromAP(_ f: [UInt8]) -> Bool { f.count >= 24 && Array(f[10..<16]) == bssid && Array(f[4..<10]) == mac }

    public func authenticate() throws {
        for attempt in 1...4 {
            log("authentication request (attempt \(attempt))")
            try chip.transmit(frame: Frames.authentication(src: mac, bssid: bssid))
            let res: (UInt16, UInt16, UInt16)? = try waitFor(timeout: 0.5) { f in
                guard self.isFromAP(f.frame), let a = Dot11.parseAuth(f.frame) else { return nil }
                return (a.algo, a.seq, a.status)
            }
            if let (_, seq, status) = res, seq == 2 {
                guard status == 0 else { throw StationError.rejected("authentication status \(status)") }
                log("authenticated")
                return
            }
        }
        throw StationError.timeout("authentication")
    }

    /// `maxWidth` limits the channel width we ask for (20, 40 or 80 MHz); the AP's actual operating width also applies.
    public func associate(ssid: String, ht: Bool = true, maxWidth: Int = 20) throws {
        guard let ap = apInfo else { throw StationError.notFound("no AP selected") }
        let rsn = Dot11.ownRSNElement(ap: ap.rsnIE)
        let useHT = ht && ap.ht
        let wantWidth: ChannelWidth = useHT ? ap.operatingWidth(limit: maxWidth) : .w20
        // VHT capabilities say we can receive 80 MHz, so they are only sent when we really operate at 80 MHz. At 40 MHz
        // on a VHT access point we join as a plain HT40 station, otherwise the AP would send 80 MHz frames we cannot hear.
        var useVHT = false
        if case .w80 = wantWidth { useVHT = useHT && ap.vht }
        for attempt in 1...4 {
            log("association request (attempt \(attempt))")
            try chip.transmit(frame: Frames.associationRequest(src: mac, bssid: bssid, ssid: Array(ssid.utf8), rsn: rsn, ht: useHT, width: wantWidth == .w20 ? 20 : 40, vht: useVHT,
                                                                  rates: ap.rates, extRates: ap.extRates), rate: chip.managementRate)
            let res: (UInt16, UInt16)? = try waitFor(timeout: 0.6) { f in
                guard self.isFromAP(f.frame), let a = Dot11.parseAssocResponse(f.frame) else { return nil }
                return (a.status, a.aid)
            }
            if let (status, aid) = res {
                guard status == 0 else { throw StationError.rejected("association status \(status)") }
                self.aid = aid
                self.htActive = useHT
                self.vhtActive = useVHT
                log("associated, AID \(aid)\(useVHT ? " (802.11ac)" : useHT ? " (802.11n)" : " (legacy)"), \(wantWidth.label)")
                // Operate at the width we negotiated, centered on the AP's channel.
                if wantWidth != .w20 { try chip.setChannel(primary: channel, width: wantWidth) }
                self.width = wantWidth
                try chip.enterAssociatedState(bssid: bssid, aid: aid, beaconInterval: ap.beaconInterval)
                runIQCalibration()
                return
            }
        }
        throw StationError.timeout("association")
    }

    /// Politely leave the network.
    public func disconnect() {
        guard !bssid.isEmpty else { return }
        try? chip.transmit(frame: Frames.deauthentication(src: mac, bssid: bssid))
        chip.flushTX(timeout: 0.5)
    }
}

extension RTL8821AU {
    /// The register changes FreeBSD rtwn_run() makes once associated (station mode).
    func enterAssociatedState(bssid: [UInt8], aid: UInt16, beaconInterval: UInt16) throws {
        try setBits8(C.R92C_MSR, clear: UInt8(C.R92C_MSR_MASK), set: UInt8(C.R92C_MSR_INFRA))
        try write16(C.R92C_BCN_PSR_RPT, 0xc000 | aid)
        try write32(C.R92C_BSSID(0), UInt32(bssid[0]) | UInt32(bssid[1]) << 8 | UInt32(bssid[2]) << 16 | UInt32(bssid[3]) << 24)
        try write16(C.R92C_BSSID(0) + 4, UInt16(bssid[4]) | UInt16(bssid[5]) << 8)
        try write16(C.R92C_BCN_INTERVAL(0), beaconInterval)
        try write16(C.R92C_RXFLTMAP1, 1 << UInt16(0x8))     // BAR control frames
        try write16(C.R92C_RXFLTMAP2, 0xffff)               // all data frames
        // Only data frames and beacons from our BSSID from now on (as rtwn does once associated): frames of
        // neighbouring networks no longer reach the host, which saves USB bandwidth and work in the RX path.
        rcr |= C.R92C_RCR_CBSSID_DATA | C.R92C_RCR_CBSSID_BCN
        try write32(C.R92C_RCR, rcr)
        try write8(C.R92C_TXPAUSE, 0)
        try setMediaStatus(macid: 0, associated: true)      // the AP is node 0 in the firmware's table
    }

    /// r88e_fw_cmd: write an 8 byte host to firmware (H2C) command into the next mailbox.
    func fwCommand(id: UInt8, payload: [UInt8]) throws {
        var free = false
        for _ in 0..<100 {
            if try read8(C.R92C_HMETFR) & UInt8(1 << fwBox) == 0 { free = true; break }
            delay(us: 2000)
        }
        guard free else { throw ChipError.timeout("firmware mailbox") }
        var cmd = [id] + payload
        cmd += [UInt8](repeating: 0, count: 8 - cmd.count)
        // The first word is written last because it triggers the firmware.
        if payload.count > 3 { try writeBytes(C.R88E_HMEBOX_EXT(fwBox), Array(cmd[4..<8])) }
        try writeBytes(C.R92C_HMEBOX(fwBox), Array(cmd[0..<4]))
        fwBox = (fwBox + 1) % C.R92C_H2C_NBOX
    }

    /// r12a_set_media_status: tell the firmware a node is (dis)associated.
    func setMediaStatus(macid: UInt8, associated: Bool) throws {
        try fwCommand(id: 0x01, payload: [associated ? 0x01 : 0x00, macid, 0x00])   // R12A_CMD_MSR_RPT
    }
}
