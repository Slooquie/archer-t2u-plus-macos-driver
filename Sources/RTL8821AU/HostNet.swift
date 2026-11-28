// Minimal IPv4 host networking for a Wi-Fi station, operating on Ethernet II frames.
//
// Provides a DHCP client (RFC 2131), ARP (RFC 826) and ICMP echo (RFC 792) so a station can obtain an
// address, resolve its gateway and prove connectivity. Pure data in, data out: the caller feeds received
// frames to `receive`, calls `tick` periodically, and transmits whatever frames the methods return.
// There are no sockets, threads or timers in here. All times are caller supplied seconds from any
// monotonic clock.
import Foundation

// MARK: - Byte helpers

private extension Array where Element == UInt8 {
    /// Big endian 16 bit read. Returns 0 when out of range, callers validate lengths first.
    func be16(_ i: Int) -> UInt16 {
        guard i >= 0, i + 2 <= count else { return 0 }
        return UInt16(self[i]) << 8 | UInt16(self[i + 1])
    }

    /// Big endian 32 bit read. Returns 0 when out of range, callers validate lengths first.
    func be32(_ i: Int) -> UInt32 {
        guard i >= 0, i + 4 <= count else { return 0 }
        return UInt32(self[i]) << 24 | UInt32(self[i + 1]) << 16 | UInt32(self[i + 2]) << 8 | UInt32(self[i + 3])
    }

    /// Copy of up to `n` bytes starting at `i`, clamped to the array bounds.
    func take(_ i: Int, _ n: Int) -> [UInt8] {
        guard i >= 0, n > 0, i < count else { return [] }
        return Array(self[i..<Swift.min(count, i + n)])
    }

    mutating func appendBE16(_ v: UInt16) {
        append(UInt8(v >> 8))
        append(UInt8(v & 0xff))
    }

    mutating func appendBE32(_ v: UInt32) {
        append(UInt8(v >> 24))
        append(UInt8((v >> 16) & 0xff))
        append(UInt8((v >> 8) & 0xff))
        append(UInt8(v & 0xff))
    }
}

/// `bytes` forced to exactly `count` bytes, truncating or zero padding.
private func fixedLength(_ bytes: [UInt8], _ count: Int) -> [UInt8] {
    var out = Array(bytes.prefix(count))
    while out.count < count { out.append(0) }
    return out
}

// MARK: - Internet checksum

/// RFC 1071 Internet checksum: the ones complement of the ones complement sum of the data taken as
/// 16 bit big endian words. An odd trailing byte is padded with a zero. A buffer that already holds a
/// correct checksum field produces 0.
func internetChecksum(_ data: [UInt8]) -> UInt16 {
    var sum: UInt64 = 0
    var i = 0
    while i + 1 < data.count {
        sum += UInt64(data[i]) << 8 | UInt64(data[i + 1])
        i += 2
    }
    if i < data.count { sum += UInt64(data[i]) << 8 }
    while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
    return ~UInt16(truncatingIfNeeded: sum)
}

// MARK: - Addresses

struct IPv4Address: Equatable, Hashable, CustomStringConvertible {
    /// Four bytes in network order.
    var bytes: [UInt8]

    /// Builds an address from bytes. Anything other than 4 bytes is truncated or zero padded.
    init(bytes: [UInt8]) {
        self.bytes = fixedLength(bytes, 4)
    }

    init(_ a: UInt8, _ b: UInt8, _ c: UInt8, _ d: UInt8) {
        bytes = [a, b, c, d]
    }

    init(value: UInt32) {
        bytes = [UInt8(value >> 24), UInt8((value >> 16) & 0xff), UInt8((value >> 8) & 0xff), UInt8(value & 0xff)]
    }

    /// Parses dotted quad text. Returns nil unless there are exactly four decimal fields of 0 to 255.
    init?(string: String) {
        let parts = string.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var out: [UInt8] = []
        for part in parts {
            guard let v = UInt8(part) else { return nil }
            out.append(v)
        }
        bytes = out
    }

    static let unspecified = IPv4Address(0, 0, 0, 0)
    static let broadcast = IPv4Address(255, 255, 255, 255)

    /// The address as a big endian integer.
    var value: UInt32 { bytes.be32(0) }

    var description: String { bytes.map { String($0) }.joined(separator: ".") }

    /// Exactly 4 bytes for putting on the wire, even if `bytes` was mutated to another length.
    fileprivate var wire: [UInt8] { fixedLength(bytes, 4) }

    var isUnspecified: Bool { value == 0 }
    var isLimitedBroadcast: Bool { value == 0xffff_ffff }
    var isMulticast: Bool { value >> 28 == 0xe }

    /// True for an address that can identify a single host: not 0.0.0.0, loopback, multicast, class E
    /// or the limited broadcast.
    var isUsableUnicast: Bool {
        let v = value
        return v != 0 && v >> 24 != 127 && v < 0xe000_0000
    }

    /// True when `other` is in the same subnet as this address under `mask`.
    func isOnLink(_ other: IPv4Address, mask: IPv4Address) -> Bool {
        (value & mask.value) == (other.value & mask.value)
    }

    /// The directed broadcast address of this address' subnet.
    func directedBroadcast(mask: IPv4Address) -> IPv4Address {
        IPv4Address(value: value | ~mask.value)
    }

    /// True for a contiguous run of one bits followed by zero bits, and not all zero.
    static func isValidMask(_ mask: IPv4Address) -> Bool {
        let v = mask.value
        return v != 0 && (v | (v &- 1)) == 0xffff_ffff
    }

    /// The RFC 950 class based mask, used only when a server supplies no usable subnet mask.
    static func classfulMask(for address: IPv4Address) -> IPv4Address {
        let first = address.value >> 24
        if first < 128 { return IPv4Address(255, 0, 0, 0) }
        if first < 192 { return IPv4Address(255, 255, 0, 0) }
        return IPv4Address(255, 255, 255, 0)
    }
}

struct DHCPLease: Equatable {
    var address: IPv4Address
    var subnetMask: IPv4Address
    var router: IPv4Address?
    var dnsServers: [IPv4Address]
    /// Lease duration in seconds. 0xFFFFFFFF means the lease never expires.
    var leaseSeconds: UInt32
    var serverID: IPv4Address
    /// Time of the ACK that produced this lease, in the caller's clock.
    var obtainedAt: TimeInterval
    /// Domain name (option 15) when the server supplied one.
    var domainName: String? = nil
    /// Renewal time T1 (option 58) as supplied by the server.
    var renewalSeconds: UInt32? = nil
    /// Rebinding time T2 (option 59) as supplied by the server.
    var rebindingSeconds: UInt32? = nil

    var isInfinite: Bool { leaseSeconds == UInt32.max }

    /// Effective T1 and T2 in seconds. Server values are used when 0 < T1 < T2 < lease, otherwise the
    /// RFC 2131 defaults of 0.5 and 0.875 of the lease.
    var timers: (t1: TimeInterval, t2: TimeInterval) {
        let total = TimeInterval(leaseSeconds)
        let defaultT1 = total * 0.5
        let defaultT2 = total * 0.875
        guard let s1 = renewalSeconds, let s2 = rebindingSeconds else { return (defaultT1, defaultT2) }
        let t1 = TimeInterval(s1), t2 = TimeInterval(s2)
        if t1 > 0, t1 < t2, t2 < total { return (t1, t2) }
        return (defaultT1, defaultT2)
    }

    /// Absolute times at which renewal starts, rebinding starts and the lease ends.
    var renewAt: TimeInterval { isInfinite ? .infinity : obtainedAt + timers.t1 }
    var rebindAt: TimeInterval { isInfinite ? .infinity : obtainedAt + timers.t2 }
    var expiresAt: TimeInterval { isInfinite ? .infinity : obtainedAt + TimeInterval(leaseSeconds) }
}

// MARK: - Ethernet

/// An Ethernet II frame without FCS.
struct EthernetFrame {
    static let headerLength = 14
    static let broadcastMAC: [UInt8] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
    static let typeIPv4: UInt16 = 0x0800
    static let typeARP: UInt16 = 0x0806

    var dst: [UInt8]
    var src: [UInt8]
    var type: UInt16
    var payload: [UInt8]

    /// Builds a frame. MAC addresses that are not 6 bytes are truncated or zero padded.
    static func make(dst: [UInt8], src: [UInt8], type: UInt16, payload: [UInt8]) -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(headerLength + payload.count)
        out += fixedLength(dst, 6)
        out += fixedLength(src, 6)
        out.appendBE16(type)
        out += payload
        return out
    }

    /// Splits a frame into its fields. Returns nil when shorter than the 14 byte header.
    static func parse(_ frame: [UInt8]) -> EthernetFrame? {
        guard frame.count >= headerLength else { return nil }
        return EthernetFrame(dst: frame.take(0, 6), src: frame.take(6, 6), type: frame.be16(12),
                             payload: Array(frame[headerLength...]))
    }
}

// MARK: - IPv4 / UDP / ICMP / ARP wire formats

private struct IPv4Header {
    var headerLength: Int
    var totalLength: Int
    var identification: UInt16
    var fragmentField: UInt16
    var ttl: UInt8
    var proto: UInt8
    var src: IPv4Address
    var dst: IPv4Address

    /// More fragments set or a non zero fragment offset.
    var isFragment: Bool { fragmentField & 0x3fff != 0 }

    /// Validates version, header length, total length against the buffer and optionally the checksum.
    static func parse(_ p: [UInt8], verifyChecksum: Bool) -> IPv4Header? {
        guard p.count >= 20, p[0] >> 4 == 4 else { return nil }
        let headerLength = Int(p[0] & 0x0f) * 4
        guard headerLength >= 20, headerLength <= p.count else { return nil }
        let totalLength = Int(p.be16(2))
        guard totalLength >= headerLength, totalLength <= p.count else { return nil }
        if verifyChecksum, internetChecksum(Array(p[0..<headerLength])) != 0 { return nil }
        return IPv4Header(headerLength: headerLength, totalLength: totalLength, identification: p.be16(4),
                          fragmentField: p.be16(6), ttl: p[8], proto: p[9],
                          src: IPv4Address(value: p.be32(12)), dst: IPv4Address(value: p.be32(16)))
    }
}

private func makeIPv4Packet(src: IPv4Address, dst: IPv4Address, proto: UInt8, identification: UInt16,
                            ttl: UInt8 = 64, payload: [UInt8]) -> [UInt8] {
    var p: [UInt8] = [0x45, 0x00]
    p.appendBE16(UInt16(truncatingIfNeeded: 20 + payload.count))
    p.appendBE16(identification)
    p.appendBE16(0x4000)                      // Don't Fragment
    p.append(ttl)
    p.append(proto)
    p.appendBE16(0)                           // checksum placeholder
    p.appendBE32(src.value)
    p.appendBE32(dst.value)
    let sum = internetChecksum(p)
    p[10] = UInt8(sum >> 8)
    p[11] = UInt8(sum & 0xff)
    p += payload
    return p
}

/// Checksum over the UDP pseudo header plus the segment. A segment carrying a correct checksum gives 0.
private func udpChecksum(segment: [UInt8], src: IPv4Address, dst: IPv4Address) -> UInt16 {
    var data: [UInt8] = []
    data.reserveCapacity(12 + segment.count)
    data.appendBE32(src.value)
    data.appendBE32(dst.value)
    data.append(0)
    data.append(17)
    data.appendBE16(UInt16(truncatingIfNeeded: segment.count))
    data += segment
    return internetChecksum(data)
}

private func makeUDPDatagram(srcPort: UInt16, dstPort: UInt16, src: IPv4Address, dst: IPv4Address,
                             payload: [UInt8]) -> [UInt8] {
    var s: [UInt8] = []
    s.appendBE16(srcPort)
    s.appendBE16(dstPort)
    s.appendBE16(UInt16(truncatingIfNeeded: 8 + payload.count))
    s.appendBE16(0)
    s += payload
    var sum = udpChecksum(segment: s, src: src, dst: dst)
    if sum == 0 { sum = 0xffff }              // 0 means "no checksum" on the wire
    s[6] = UInt8(sum >> 8)
    s[7] = UInt8(sum & 0xff)
    return s
}

private struct UDPDatagram {
    var srcPort: UInt16
    var dstPort: UInt16
    var payload: [UInt8]

    /// Source and destination ports without any validation, nil when the buffer is too short.
    static func peekPorts(_ segment: [UInt8]) -> (src: UInt16, dst: UInt16)? {
        guard segment.count >= 8 else { return nil }
        return (segment.be16(0), segment.be16(2))
    }

    /// Validates the length field and, when the checksum field is non zero, the checksum.
    static func parse(_ segment: [UInt8], src: IPv4Address, dst: IPv4Address) -> UDPDatagram? {
        guard segment.count >= 8 else { return nil }
        let length = Int(segment.be16(4))
        guard length >= 8, length <= segment.count else { return nil }
        let body = Array(segment[0..<length])
        if body.be16(6) != 0, udpChecksum(segment: body, src: src, dst: dst) != 0 { return nil }
        return UDPDatagram(srcPort: body.be16(0), dstPort: body.be16(2), payload: Array(body[8...]))
    }
}

private func makeICMPEcho(type: UInt8, id: UInt16, seq: UInt16, payload: [UInt8]) -> [UInt8] {
    var m: [UInt8] = [type, 0, 0, 0]
    m.appendBE16(id)
    m.appendBE16(seq)
    m += payload
    let sum = internetChecksum(m)
    m[2] = UInt8(sum >> 8)
    m[3] = UInt8(sum & 0xff)
    return m
}

private func makeARPPacket(op: UInt16, senderMAC: [UInt8], senderIP: IPv4Address,
                           targetMAC: [UInt8], targetIP: IPv4Address) -> [UInt8] {
    var p: [UInt8] = []
    p.appendBE16(1)                           // hardware type Ethernet
    p.appendBE16(0x0800)                      // protocol type IPv4
    p.append(6)
    p.append(4)
    p.appendBE16(op)
    p += fixedLength(senderMAC, 6)
    p.appendBE32(senderIP.value)
    p += fixedLength(targetMAC, 6)
    p.appendBE32(targetIP.value)
    return p
}

// MARK: - DHCP wire format

private enum DHCPMessageType {
    static let discover: UInt8 = 1
    static let offer: UInt8 = 2
    static let request: UInt8 = 3
    static let ack: UInt8 = 5
    static let nak: UInt8 = 6
}

private enum DHCPOptionTag {
    static let pad: UInt8 = 0
    static let subnetMask: UInt8 = 1
    static let router: UInt8 = 3
    static let dnsServers: UInt8 = 6
    static let hostname: UInt8 = 12
    static let domainName: UInt8 = 15
    static let requestedAddress: UInt8 = 50
    static let leaseTime: UInt8 = 51
    static let messageType: UInt8 = 53
    static let serverID: UInt8 = 54
    static let parameterRequestList: UInt8 = 55
    static let renewalTime: UInt8 = 58
    static let rebindingTime: UInt8 = 59
    static let clientID: UInt8 = 61
    static let end: UInt8 = 255
}

/// A parsed BOOTP/DHCP reply (op 2). Only the fields this client needs.
private struct DHCPReply {
    var xid: UInt32
    var yiaddr: IPv4Address
    var siaddr: IPv4Address
    var messageType: UInt8
    var options: [UInt8: [UInt8]]

    static let fixedHeaderLength = 236
    static let magicCookie: [UInt8] = [0x63, 0x82, 0x53, 0x63]

    /// Parses a UDP payload. Returns nil unless it is a well formed reply addressed to `mac`.
    static func parse(_ m: [UInt8], mac: [UInt8]) -> DHCPReply? {
        guard m.count >= fixedHeaderLength + 4 else { return nil }
        guard m[0] == 2, m[1] == 1, m[2] == 6 else { return nil }
        guard m.take(28, 6) == mac else { return nil }
        guard m.take(fixedHeaderLength, 4) == magicCookie else { return nil }
        let options = parseOptions(m, from: fixedHeaderLength + 4)
        guard let type = options[DHCPOptionTag.messageType]?.first else { return nil }
        return DHCPReply(xid: m.be32(4), yiaddr: IPv4Address(value: m.be32(16)),
                         siaddr: IPv4Address(value: m.be32(20)), messageType: type, options: options)
    }

    /// Walks the option area. Stops quietly at the end option or at the first truncated option. The first
    /// occurrence of a tag wins.
    static func parseOptions(_ m: [UInt8], from start: Int) -> [UInt8: [UInt8]] {
        var out: [UInt8: [UInt8]] = [:]
        var i = start
        while i < m.count {
            let tag = m[i]
            if tag == DHCPOptionTag.pad { i += 1; continue }
            if tag == DHCPOptionTag.end { break }
            guard i + 1 < m.count else { break }
            let length = Int(m[i + 1])
            let end = i + 2 + length
            guard end <= m.count else { break }
            if out[tag] == nil { out[tag] = Array(m[(i + 2)..<end]) }
            i = end
        }
        return out
    }

    func addressOption(_ tag: UInt8) -> IPv4Address? {
        guard let data = options[tag], data.count >= 4 else { return nil }
        return IPv4Address(value: data.be32(0))
    }

    func secondsOption(_ tag: UInt8) -> UInt32? {
        guard let data = options[tag], data.count >= 4 else { return nil }
        return data.be32(0)
    }
}

// MARK: - HostNet

/// IPv4 host stack for one Ethernet style interface: DHCP client, ARP with a small cache, ICMP echo.
///
/// Callbacks run synchronously inside `receive` and `tick`. Frames returned by a method that a callback
/// calls re-entrantly go to that inner caller, not to the outer one.
final class HostNet {
    enum DHCPState: Equatable {
        case idle, selecting, requesting, rebooting, bound, renewing, rebinding
    }

    // MARK: Tunables

    static let arpCacheLifetime: TimeInterval = 60
    static let arpRetryInterval: TimeInterval = 1
    /// ARP requests sent per resolution attempt, including the first.
    static let arpMaxRequests = 3
    static let queueLimit = 32
    static let queueTimeout: TimeInterval = 3
    static let arpCacheLimit = 64
    static let dhcpInitialBackoff: TimeInterval = 2
    static let dhcpMaxBackoff: TimeInterval = 32
    /// REQUEST transmissions in the requesting state before discovery starts over.
    static let dhcpMaxRequestAttempts = 4
    /// INIT-REBOOT (asking for the previous address again): REQUEST transmissions, and the wait after each, before
    /// falling back to discovery. Kept short because a server that ignores the request costs that much time.
    static let dhcpMaxRebootAttempts = 2
    static let dhcpRebootRetry: TimeInterval = 1.5
    /// Lower bound on the retry interval while renewing or rebinding (RFC 2131 section 4.4.5).
    static let dhcpMinRenewRetry: TimeInterval = 60
    /// Used when an ACK carries no usable lease time.
    static let defaultLeaseSeconds: UInt32 = 3600
    static let pingPayloadLength = 32
    static let pingRecordLifetime: TimeInterval = 30
    static let pingRecordLimit = 64

    // MARK: State visible to the caller

    let mac: [UInt8]
    let hostname: String
    /// ICMP echo identifier, folded from the MAC address.
    let pingIdentifier: UInt16

    private(set) var lease: DHCPLease?
    private(set) var dhcpState: DHCPState = .idle

    /// Called after every ACK that yields a lease, including renewals and rebinds.
    var onLease: ((DHCPLease) -> Void)?
    /// Called when a held lease is dropped: expiry, NAK, or a restart through `startDHCP`.
    var onLeaseLost: (() -> Void)?
    var onPingReply: ((_ from: IPv4Address, _ seq: UInt16, _ rttSeconds: Double) -> Void)?
    /// IP packets (starting at the IPv4 header) addressed to us that were not consumed internally.
    var onIPPacket: (([UInt8]) -> Void)?

    /// Ask DHCP servers to broadcast their replies (the standard behaviour). Turn it off when broadcast frames
    /// cannot be received, for example on a network whose group cipher is not supported: the server then
    /// answers with a normal unicast frame, which uses the pairwise key.
    var broadcastFlagForDiscover = true

    // MARK: Private state

    private struct ARPEntry {
        var mac: [UInt8]
        var expires: TimeInterval
    }

    private struct ARPPending {
        var nextHop: IPv4Address
        var lastSent: TimeInterval
        var requestsSent: Int
    }

    private struct QueuedPacket {
        var nextHop: IPv4Address
        var packet: [UInt8]
        var queuedAt: TimeInterval
        var pingSeq: UInt16?
    }

    private struct PingRecord {
        var target: IPv4Address
        var sentAt: TimeInterval
    }

    private let random: (Int) -> [UInt8]
    private var ipIdentification: UInt16 = 0

    private var arpCache: [IPv4Address: ARPEntry] = [:]
    private var pendingARP: [ARPPending] = []
    private var queue: [QueuedPacket] = []
    private var pings: [UInt16: PingRecord] = [:]

    private var xid: UInt32 = 0
    private var offeredAddress = IPv4Address.unspecified
    private var offeredServer = IPv4Address.unspecified
    private var transactionStart: TimeInterval = 0
    private var sendCount = 0
    private var nextRetransmit: TimeInterval = .infinity

    // MARK: Init

    /// - Parameters:
    ///   - mac: Our 6 byte hardware address. Other lengths are truncated or zero padded.
    ///   - hostname: Sent in DHCP option 12. An empty string omits the option.
    ///   - random: Returns the requested number of random bytes. Injectable for deterministic tests.
    init(mac: [UInt8], hostname: String = "macos-rtl8821au", random: @escaping (Int) -> [UInt8] = HostNet.systemRandom) {
        let fixed = fixedLength(mac, 6)
        self.mac = fixed
        self.hostname = hostname
        self.random = random
        pingIdentifier = (UInt16(fixed[0] ^ fixed[2] ^ fixed[4]) << 8) | UInt16(fixed[1] ^ fixed[3] ^ fixed[5])
        let seed = fixedLength(random(2), 2)
        ipIdentification = UInt16(seed[0]) << 8 | UInt16(seed[1])
    }

    static func systemRandom(_ count: Int) -> [UInt8] {
        (0..<max(count, 0)).map { _ in UInt8.random(in: 0...255) }
    }

    // MARK: Public API

    /// Starts, or restarts, DHCP. Any held lease, ARP state, queued packets and ping records are
    /// discarded. Returns the broadcast DISCOVER to transmit.
    ///
    /// With `previousAddress` (the address of a recent lease on the same network) the client starts in the
    /// INIT-REBOOT state instead (RFC 2131 section 3.2): a broadcast REQUEST for that address, no server identifier.
    /// An ACK binds at once, a NAK or silence falls back to normal discovery.
    func startDHCP(now: TimeInterval, previousAddress: IPv4Address? = nil) -> [[UInt8]] {
        guard let previous = previousAddress, previous.isUsableUnicast else { return restartDiscovery(now: now) }
        let hadLease = lease != nil
        lease = nil
        clearNeighborState()
        pings.removeAll()
        xid = randomBytes(4).be32(0)
        dhcpState = .rebooting
        offeredAddress = previous
        offeredServer = .unspecified
        transactionStart = now
        sendCount = 0
        let out = sendCurrentDHCPMessage(now: now)
        if hadLease { onLeaseLost?() }
        return out
    }

    /// Feeds one received Ethernet frame (no FCS). Returns frames to transmit in response.
    func receive(ethernet: [UInt8], now: TimeInterval) -> [[UInt8]] {
        guard let frame = EthernetFrame.parse(ethernet) else { return [] }
        guard frame.src != mac else { return [] }
        guard frame.dst == mac || frame.dst == EthernetFrame.broadcastMAC else { return [] }
        switch frame.type {
        case EthernetFrame.typeARP: return handleARP(frame.payload, now: now)
        case EthernetFrame.typeIPv4: return handleIPv4(frame, now: now)
        default: return []
        }
    }

    /// Drives all timers. Call periodically, for example every 250 ms. Returns frames to transmit.
    func tick(now: TimeInterval) -> [[UInt8]] {
        var out = tickDHCP(now: now)
        out += tickARP(now: now)
        arpCache = arpCache.filter { $0.value.expires > now }
        pings = pings.filter { now - $0.value.sentAt < Self.pingRecordLifetime }
        return out
    }

    /// Sends an ICMP echo request to a unicast `target`. When the next hop is not in the ARP cache the
    /// request is queued and an ARP request is returned instead. Needs a lease. The round trip time
    /// reported to `onPingReply` is measured from the moment the echo request is released for
    /// transmission, so ARP resolution time is not included.
    func ping(target: IPv4Address, seq: UInt16, now: TimeInterval) -> [[UInt8]] {
        guard let lease, target.isUsableUnicast, target != lease.address else { return [] }
        let payload = (0..<Self.pingPayloadLength).map { UInt8(truncatingIfNeeded: 0x20 + $0) }
        let icmp = makeICMPEcho(type: 8, id: pingIdentifier, seq: seq, payload: payload)
        let packet = makeIPv4Packet(src: lease.address, dst: target, proto: 1,
                                    identification: nextIdentification(), payload: icmp)
        return transmit(packet, dst: target, pingSeq: seq, now: now)
    }

    /// Sends an IP packet (starting at the IPv4 header) from an upper layer. The packet is passed through
    /// untouched. When the next hop is not in the ARP cache the packet is queued (at most 32 packets and
    /// 3 seconds each, oldest dropped first) and an ARP request is returned.
    func send(ipPacket: [UInt8], now: TimeInterval) -> [[UInt8]] {
        guard let header = IPv4Header.parse(ipPacket, verifyChecksum: false) else { return [] }
        guard !header.dst.isUnspecified else { return [] }
        let packet = header.totalLength == ipPacket.count ? ipPacket : Array(ipPacket[0..<header.totalLength])
        return transmit(packet, dst: header.dst, pingSeq: nil, now: now)
    }

    /// Looks up a cached, unexpired ARP entry.
    func arpLookup(_ ip: IPv4Address, now: TimeInterval) -> [UInt8]? {
        guard let entry = arpCache[ip], entry.expires > now else { return nil }
        return entry.mac
    }

    /// Number of packets waiting for ARP resolution.
    var queuedPacketCount: Int { queue.count }

    // MARK: Ethernet output

    private func ethernetIPv4(to dstMAC: [UInt8], _ ip: [UInt8]) -> [UInt8] {
        EthernetFrame.make(dst: dstMAC, src: mac, type: EthernetFrame.typeIPv4, payload: ip)
    }

    private func nextIdentification() -> UInt16 {
        ipIdentification &+= 1
        return ipIdentification
    }

    private func randomBytes(_ count: Int) -> [UInt8] {
        fixedLength(random(count), count)
    }

    // MARK: Transmit path with ARP

    /// Sends an IP packet to `dst`, resolving the next hop through ARP when needed. Limited broadcast
    /// works without a lease so DHCP can run before we own an address.
    private func transmit(_ ip: [UInt8], dst: IPv4Address, pingSeq: UInt16?, now: TimeInterval) -> [[UInt8]] {
        if dst.isLimitedBroadcast {
            notePing(pingSeq, target: dst, now: now)
            return [ethernetIPv4(to: EthernetFrame.broadcastMAC, ip)]
        }
        guard let lease else { return [] }
        if dst.isMulticast {
            let v = dst.value
            let group: [UInt8] = [0x01, 0x00, 0x5e, UInt8((v >> 16) & 0x7f), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]
            notePing(pingSeq, target: dst, now: now)
            return [ethernetIPv4(to: group, ip)]
        }
        if dst == lease.address.directedBroadcast(mask: lease.subnetMask), lease.subnetMask.value < 0xffff_fffe {
            notePing(pingSeq, target: dst, now: now)
            return [ethernetIPv4(to: EthernetFrame.broadcastMAC, ip)]
        }
        guard let hop = nextHop(for: dst, lease: lease) else { return [] }
        if let hopMAC = arpLookup(hop, now: now) {
            notePing(pingSeq, target: dst, now: now)
            return [ethernetIPv4(to: hopMAC, ip)]
        }
        return enqueue(QueuedPacket(nextHop: hop, packet: ip, queuedAt: now, pingSeq: pingSeq), now: now)
    }

    /// On-link destinations are resolved directly, everything else goes to the router.
    private func nextHop(for dst: IPv4Address, lease: DHCPLease) -> IPv4Address? {
        if lease.address.isOnLink(dst, mask: lease.subnetMask) { return dst }
        return lease.router
    }

    /// Drops queued packets that have waited for ARP longer than the queue timeout.
    private func pruneQueue(now: TimeInterval) {
        queue.removeAll { now - $0.queuedAt >= Self.queueTimeout }
    }

    private func enqueue(_ item: QueuedPacket, now: TimeInterval) -> [[UInt8]] {
        pruneQueue(now: now)
        queue.append(item)
        while queue.count > Self.queueLimit { queue.removeFirst() }
        if let i = pendingARP.firstIndex(where: { $0.nextHop == item.nextHop }) {
            // A finished attempt is restarted by the next packet for the same hop.
            let p = pendingARP[i]
            guard p.requestsSent >= Self.arpMaxRequests, now - p.lastSent >= Self.arpRetryInterval else { return [] }
            pendingARP[i].requestsSent = 1
            pendingARP[i].lastSent = now
            return [arpRequestFrame(for: item.nextHop)]
        }
        pendingARP.append(ARPPending(nextHop: item.nextHop, lastSent: now, requestsSent: 1))
        return [arpRequestFrame(for: item.nextHop)]
    }

    private func notePing(_ seq: UInt16?, target: IPv4Address, now: TimeInterval) {
        guard let seq else { return }
        pings[seq] = PingRecord(target: target, sentAt: now)
        while pings.count > Self.pingRecordLimit {
            guard let oldest = pings.min(by: { $0.value.sentAt < $1.value.sentAt })?.key else { break }
            pings.removeValue(forKey: oldest)
        }
    }

    private func arpRequestFrame(for target: IPv4Address) -> [UInt8] {
        let arp = makeARPPacket(op: 1, senderMAC: mac, senderIP: lease?.address ?? .unspecified,
                                targetMAC: [0, 0, 0, 0, 0, 0], targetIP: target)
        return EthernetFrame.make(dst: EthernetFrame.broadcastMAC, src: mac, type: EthernetFrame.typeARP, payload: arp)
    }

    /// Gratuitous ARP announcing our new address.
    private func arpAnnouncementFrame(for address: IPv4Address) -> [UInt8] {
        let arp = makeARPPacket(op: 1, senderMAC: mac, senderIP: address,
                                targetMAC: [0, 0, 0, 0, 0, 0], targetIP: address)
        return EthernetFrame.make(dst: EthernetFrame.broadcastMAC, src: mac, type: EthernetFrame.typeARP, payload: arp)
    }

    /// Releases queued packets waiting on `hop` now that its MAC is known.
    private func flushQueue(for hop: IPv4Address, mac hopMAC: [UInt8], now: TimeInterval) -> [[UInt8]] {
        pruneQueue(now: now)
        var out: [[UInt8]] = []
        var remaining: [QueuedPacket] = []
        for item in queue {
            if item.nextHop == hop {
                if item.packet.count >= 20 {
                    notePing(item.pingSeq, target: IPv4Address(value: item.packet.be32(16)), now: now)
                }
                out.append(ethernetIPv4(to: hopMAC, item.packet))
            } else {
                remaining.append(item)
            }
        }
        queue = remaining
        pendingARP.removeAll { $0.nextHop == hop }
        return out
    }

    private func tickARP(now: TimeInterval) -> [[UInt8]] {
        pruneQueue(now: now)
        var out: [[UInt8]] = []
        var i = 0
        while i < pendingARP.count {
            let hop = pendingARP[i].nextHop
            if !queue.contains(where: { $0.nextHop == hop }) {
                pendingARP.remove(at: i)
                continue
            }
            if pendingARP[i].requestsSent < Self.arpMaxRequests,
               now - pendingARP[i].lastSent >= Self.arpRetryInterval {
                pendingARP[i].requestsSent += 1
                pendingARP[i].lastSent = now
                out.append(arpRequestFrame(for: hop))
            }
            i += 1
        }
        return out
    }

    private func clearNeighborState() {
        arpCache.removeAll()
        pendingARP.removeAll()
        queue.removeAll()
    }

    private func storeARP(_ ip: IPv4Address, _ hwAddress: [UInt8], now: TimeInterval) {
        if arpCache[ip] == nil, arpCache.count >= Self.arpCacheLimit {
            // Evict the entry closest to expiry.
            if let victim = arpCache.min(by: { $0.value.expires < $1.value.expires })?.key {
                arpCache.removeValue(forKey: victim)
            }
        }
        arpCache[ip] = ARPEntry(mac: hwAddress, expires: now + Self.arpCacheLifetime)
    }

    // MARK: ARP input

    private static func isUsableHardwareAddress(_ a: [UInt8]) -> Bool {
        guard a.count == 6, a[0] & 1 == 0 else { return false }
        return a.contains { $0 != 0 }
    }

    private func handleARP(_ p: [UInt8], now: TimeInterval) -> [[UInt8]] {
        guard let lease else { return [] }
        guard p.count >= 28, p.be16(0) == 1, p.be16(2) == 0x0800, p[4] == 6, p[5] == 4 else { return [] }
        let op = p.be16(6)
        guard op == 1 || op == 2 else { return [] }
        let senderMAC = p.take(8, 6)
        let senderIP = IPv4Address(value: p.be32(14))
        let targetIP = IPv4Address(value: p.be32(24))
        guard Self.isUsableHardwareAddress(senderMAC), senderMAC != mac else { return [] }

        var out: [[UInt8]] = []
        if op == 1, targetIP == lease.address {
            let reply = makeARPPacket(op: 2, senderMAC: mac, senderIP: lease.address,
                                      targetMAC: senderMAC, targetIP: senderIP)
            out.append(EthernetFrame.make(dst: senderMAC, src: mac, type: EthernetFrame.typeARP, payload: reply))
        }

        // Learn the sender when it is a plausible neighbor. Replies always update the cache, which also
        // covers unsolicited and gratuitous replies from the gateway. Requests only teach us the
        // requester when aimed at us, or refresh an entry we already hold.
        if senderIP.isUsableUnicast, senderIP != lease.address {
            let plausible = lease.address.isOnLink(senderIP, mask: lease.subnetMask) || senderIP == lease.router
            if plausible, op == 2 || targetIP == lease.address || arpCache[senderIP] != nil {
                storeARP(senderIP, senderMAC, now: now)
                out += flushQueue(for: senderIP, mac: senderMAC, now: now)
            }
        }
        return out
    }

    // MARK: IPv4 input

    private func handleIPv4(_ frame: EthernetFrame, now: TimeInterval) -> [[UInt8]] {
        guard let header = IPv4Header.parse(frame.payload, verifyChecksum: true) else { return [] }
        let packet = header.totalLength == frame.payload.count ? frame.payload : Array(frame.payload[0..<header.totalLength])
        let payload = Array(packet[header.headerLength..<header.totalLength])

        // DHCP replies are recognised by ports. Before we own an address they may carry any destination.
        if header.proto == 17, !header.isFragment, let ports = UDPDatagram.peekPorts(payload),
           ports.src == 67, ports.dst == 68 {
            if let lease, !isAddressedToUs(header.dst, lease: lease) { return [] }
            guard let udp = UDPDatagram.parse(payload, src: header.src, dst: header.dst) else { return [] }
            return handleDHCP(udp.payload, now: now)
        }

        guard let lease, isAddressedToUs(header.dst, lease: lease) else { return [] }
        if header.isFragment {
            onIPPacket?(packet)
            return []
        }
        if header.proto == 1 {
            return handleICMP(payload, packet: packet, header: header, lease: lease, from: frame.src, now: now)
        }
        onIPPacket?(packet)
        return []
    }

    private func isAddressedToUs(_ dst: IPv4Address, lease: DHCPLease) -> Bool {
        dst == lease.address || dst.isLimitedBroadcast || dst == lease.address.directedBroadcast(mask: lease.subnetMask)
    }

    // MARK: ICMP

    private func handleICMP(_ icmp: [UInt8], packet: [UInt8], header: IPv4Header, lease: DHCPLease,
                            from ethernetSource: [UInt8], now: TimeInterval) -> [[UInt8]] {
        guard icmp.count >= 8, internetChecksum(icmp) == 0 else { return [] }
        let type = icmp[0], code = icmp[1]
        switch type {
        case 8:
            // Echo request. Only answer packets sent to our unicast address, never broadcasts.
            guard code == 0, header.dst == lease.address else { return [] }
            let reply = makeICMPEcho(type: 0, id: icmp.be16(4), seq: icmp.be16(6), payload: Array(icmp[8...]))
            let ip = makeIPv4Packet(src: lease.address, dst: header.src, proto: 1,
                                    identification: nextIdentification(), payload: reply)
            return [ethernetIPv4(to: ethernetSource, ip)]
        case 0 where code == 0:
            let id = icmp.be16(4), seq = icmp.be16(6)
            guard id == pingIdentifier else {
                onIPPacket?(packet)
                return []
            }
            if let record = pings[seq], record.target == header.src {
                pings.removeValue(forKey: seq)
                onPingReply?(header.src, seq, max(0, now - record.sentAt))
            }
            return []
        default:
            onIPPacket?(packet)
            return []
        }
    }

    // MARK: DHCP message construction

    private func elapsedSeconds(now: TimeInterval) -> UInt16 {
        let elapsed = now - transactionStart
        guard elapsed.isFinite else { return 0 }
        return UInt16(min(max(elapsed, 0), 65535))
    }

    private func makeDHCPMessage(type: UInt8, secs: UInt16, broadcastFlag: Bool, ciaddr: IPv4Address,
                                 requested: IPv4Address?, server: IPv4Address?) -> [UInt8] {
        var m = [UInt8](repeating: 0, count: 240)
        m[0] = 1                                         // op BOOTREQUEST
        m[1] = 1                                         // htype Ethernet
        m[2] = 6                                         // hlen
        m[3] = 0                                         // hops
        m.replaceSubrange(4..<8, with: [UInt8(xid >> 24), UInt8((xid >> 16) & 0xff), UInt8((xid >> 8) & 0xff), UInt8(xid & 0xff)])
        m[8] = UInt8(secs >> 8)
        m[9] = UInt8(secs & 0xff)
        if broadcastFlag { m[10] = 0x80 }
        m.replaceSubrange(12..<16, with: ciaddr.wire)   // yiaddr, siaddr, giaddr stay zero
        m.replaceSubrange(28..<34, with: mac)            // chaddr, remaining 10 bytes zero
        m.replaceSubrange(236..<240, with: DHCPReply.magicCookie)

        m += [DHCPOptionTag.messageType, 1, type]
        m += [DHCPOptionTag.clientID, 7, 1] + mac
        if let requested { m += [DHCPOptionTag.requestedAddress, 4] + requested.wire }
        if let server { m += [DHCPOptionTag.serverID, 4] + server.wire }
        let name = Array(hostname.utf8.prefix(255))
        if !name.isEmpty { m += [DHCPOptionTag.hostname, UInt8(name.count)] + name }
        m += [DHCPOptionTag.parameterRequestList, 7,
              DHCPOptionTag.subnetMask, DHCPOptionTag.router, DHCPOptionTag.dnsServers, DHCPOptionTag.domainName,
              DHCPOptionTag.leaseTime, DHCPOptionTag.renewalTime, DHCPOptionTag.rebindingTime]
        m.append(DHCPOptionTag.end)
        while m.count < 300 { m.append(0) }              // BOOTP minimum size
        return m
    }

    private func transmitDHCP(_ message: [UInt8], src: IPv4Address, dst: IPv4Address, now: TimeInterval) -> [[UInt8]] {
        let udp = makeUDPDatagram(srcPort: 68, dstPort: 67, src: src, dst: dst, payload: message)
        let ip = makeIPv4Packet(src: src, dst: dst, proto: 17, identification: nextIdentification(), payload: udp)
        return transmit(ip, dst: dst, pingSeq: nil, now: now)
    }

    // MARK: DHCP state machine

    /// Retransmission delay after the `attempt`th transmission (0 based): 2, 4, 8, 16, 32, 32 ...
    static func dhcpBackoff(attempt: Int) -> TimeInterval {
        let shift = min(max(attempt, 0), 16)
        return min(dhcpInitialBackoff * TimeInterval(1 << shift), dhcpMaxBackoff)
    }

    /// Drops any lease and begins a new DISCOVER cycle.
    private func restartDiscovery(now: TimeInterval) -> [[UInt8]] {
        let hadLease = lease != nil
        lease = nil
        clearNeighborState()
        pings.removeAll()
        let out = beginDiscovery(now: now)
        if hadLease { onLeaseLost?() }
        return out
    }

    private func beginDiscovery(now: TimeInterval) -> [[UInt8]] {
        xid = randomBytes(4).be32(0)
        dhcpState = .selecting
        offeredAddress = .unspecified
        offeredServer = .unspecified
        transactionStart = now
        sendCount = 0
        return sendCurrentDHCPMessage(now: now)
    }

    /// Transmits the message for the current state and schedules the next retransmission.
    private func sendCurrentDHCPMessage(now: TimeInterval) -> [[UInt8]] {
        let secs = elapsedSeconds(now: now)
        switch dhcpState {
        case .selecting:
            let m = makeDHCPMessage(type: DHCPMessageType.discover, secs: secs, broadcastFlag: broadcastFlagForDiscover,
                                    ciaddr: .unspecified, requested: nil, server: nil)
            nextRetransmit = now + Self.dhcpBackoff(attempt: sendCount)
            sendCount += 1
            return transmitDHCP(m, src: .unspecified, dst: .broadcast, now: now)
        case .requesting:
            let m = makeDHCPMessage(type: DHCPMessageType.request, secs: secs, broadcastFlag: broadcastFlagForDiscover,
                                    ciaddr: .unspecified, requested: offeredAddress, server: offeredServer)
            nextRetransmit = now + Self.dhcpBackoff(attempt: sendCount)
            sendCount += 1
            return transmitDHCP(m, src: .unspecified, dst: .broadcast, now: now)
        case .rebooting:
            let m = makeDHCPMessage(type: DHCPMessageType.request, secs: secs, broadcastFlag: broadcastFlagForDiscover,
                                    ciaddr: .unspecified, requested: offeredAddress, server: nil)
            nextRetransmit = now + Self.dhcpRebootRetry
            sendCount += 1
            return transmitDHCP(m, src: .unspecified, dst: .broadcast, now: now)
        case .renewing:
            guard let lease else { return restartDiscovery(now: now) }
            let m = makeDHCPMessage(type: DHCPMessageType.request, secs: secs, broadcastFlag: false,
                                    ciaddr: lease.address, requested: nil, server: nil)
            nextRetransmit = now + max((lease.rebindAt - now) / 2, Self.dhcpMinRenewRetry)
            sendCount += 1
            return transmitDHCP(m, src: lease.address, dst: lease.serverID, now: now)
        case .rebinding:
            guard let lease else { return restartDiscovery(now: now) }
            let m = makeDHCPMessage(type: DHCPMessageType.request, secs: secs, broadcastFlag: false,
                                    ciaddr: lease.address, requested: nil, server: nil)
            nextRetransmit = now + max((lease.expiresAt - now) / 2, Self.dhcpMinRenewRetry)
            sendCount += 1
            return transmitDHCP(m, src: lease.address, dst: .broadcast, now: now)
        case .idle, .bound:
            return []
        }
    }

    private func tickDHCP(now: TimeInterval) -> [[UInt8]] {
        switch dhcpState {
        case .idle:
            return []
        case .selecting:
            return now >= nextRetransmit ? sendCurrentDHCPMessage(now: now) : []
        case .requesting:
            guard now >= nextRetransmit else { return [] }
            if sendCount >= Self.dhcpMaxRequestAttempts { return beginDiscovery(now: now) }
            return sendCurrentDHCPMessage(now: now)
        case .rebooting:
            guard now >= nextRetransmit else { return [] }
            if sendCount >= Self.dhcpMaxRebootAttempts { return beginDiscovery(now: now) }
            return sendCurrentDHCPMessage(now: now)
        case .bound:
            guard let lease else { return restartDiscovery(now: now) }
            if lease.isInfinite { return [] }
            if now >= lease.expiresAt { return restartDiscovery(now: now) }
            if now >= lease.rebindAt { return beginRenewal(rebinding: true, now: now) }
            if now >= lease.renewAt { return beginRenewal(rebinding: false, now: now) }
            return []
        case .renewing:
            guard let lease else { return restartDiscovery(now: now) }
            if now >= lease.expiresAt { return restartDiscovery(now: now) }
            if now >= lease.rebindAt {
                dhcpState = .rebinding
                sendCount = 0
                return sendCurrentDHCPMessage(now: now)
            }
            return now >= nextRetransmit ? sendCurrentDHCPMessage(now: now) : []
        case .rebinding:
            guard let lease else { return restartDiscovery(now: now) }
            if now >= lease.expiresAt { return restartDiscovery(now: now) }
            return now >= nextRetransmit ? sendCurrentDHCPMessage(now: now) : []
        }
    }

    private func beginRenewal(rebinding: Bool, now: TimeInterval) -> [[UInt8]] {
        dhcpState = rebinding ? .rebinding : .renewing
        xid = randomBytes(4).be32(0)
        transactionStart = now
        sendCount = 0
        return sendCurrentDHCPMessage(now: now)
    }

    private func handleDHCP(_ payload: [UInt8], now: TimeInterval) -> [[UInt8]] {
        guard let reply = DHCPReply.parse(payload, mac: mac), reply.xid == xid else { return [] }
        switch (dhcpState, reply.messageType) {
        case (.selecting, DHCPMessageType.offer):
            guard reply.yiaddr.isUsableUnicast, let server = reply.addressOption(DHCPOptionTag.serverID) else { return [] }
            offeredAddress = reply.yiaddr
            offeredServer = server
            dhcpState = .requesting
            sendCount = 0
            return sendCurrentDHCPMessage(now: now)
        case (.requesting, DHCPMessageType.ack), (.renewing, DHCPMessageType.ack), (.rebinding, DHCPMessageType.ack):
            if dhcpState == .requesting, let server = reply.addressOption(DHCPOptionTag.serverID), server != offeredServer {
                return []
            }
            return accept(reply, now: now)
        case (.rebooting, DHCPMessageType.ack):
            // Any server may answer an INIT-REBOOT request, but only for the address that was asked for.
            guard reply.yiaddr == offeredAddress else { return [] }
            return accept(reply, now: now)
        case (.requesting, DHCPMessageType.nak), (.rebooting, DHCPMessageType.nak),
             (.renewing, DHCPMessageType.nak), (.rebinding, DHCPMessageType.nak):
            return restartDiscovery(now: now)
        default:
            return []
        }
    }

    /// Turns an ACK into the active lease, announces a new address and notifies the caller.
    private func accept(_ reply: DHCPReply, now: TimeInterval) -> [[UInt8]] {
        let previousServer = dhcpState == .requesting ? offeredServer : (lease?.serverID ?? .unspecified)
        guard let newLease = makeLease(from: reply, fallbackServer: previousServer, now: now) else { return [] }
        let previous = lease
        lease = newLease
        dhcpState = .bound
        nextRetransmit = .infinity
        var out: [[UInt8]] = []
        if previous?.address != newLease.address || previous?.subnetMask != newLease.subnetMask {
            clearNeighborState()
            out.append(arpAnnouncementFrame(for: newLease.address))
        }
        onLease?(newLease)
        return out
    }

    private func makeLease(from reply: DHCPReply, fallbackServer: IPv4Address, now: TimeInterval) -> DHCPLease? {
        let address = reply.yiaddr
        guard address.isUsableUnicast else { return nil }

        var mask = reply.addressOption(DHCPOptionTag.subnetMask) ?? .unspecified
        if !IPv4Address.isValidMask(mask) { mask = IPv4Address.classfulMask(for: address) }

        var router: IPv4Address?
        if let data = reply.options[DHCPOptionTag.router] {
            var i = 0
            while i + 4 <= data.count {
                let candidate = IPv4Address(value: data.be32(i))
                if candidate.isUsableUnicast { router = candidate; break }
                i += 4
            }
        }

        var dns: [IPv4Address] = []
        if let data = reply.options[DHCPOptionTag.dnsServers] {
            var i = 0
            while i + 4 <= data.count, dns.count < 8 {
                let candidate = IPv4Address(value: data.be32(i))
                if candidate.isUsableUnicast { dns.append(candidate) }
                i += 4
            }
        }

        var seconds = reply.secondsOption(DHCPOptionTag.leaseTime) ?? 0
        if seconds == 0 { seconds = Self.defaultLeaseSeconds }

        var server = reply.addressOption(DHCPOptionTag.serverID) ?? fallbackServer
        if server.isUnspecified, reply.siaddr.isUsableUnicast { server = reply.siaddr }

        var domain: String?
        if let data = reply.options[DHCPOptionTag.domainName] {
            let text = String(decoding: data.prefix(while: { $0 != 0 }), as: UTF8.self)
            if !text.isEmpty { domain = text }
        }

        return DHCPLease(address: address, subnetMask: mask, router: router, dnsServers: dns,
                         leaseSeconds: seconds, serverID: server, obtainedAt: now, domainName: domain,
                         renewalSeconds: reply.secondsOption(DHCPOptionTag.renewalTime),
                         rebindingSeconds: reply.secondsOption(DHCPOptionTag.rebindingTime))
    }
}
