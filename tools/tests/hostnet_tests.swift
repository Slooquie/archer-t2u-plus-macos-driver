// Standalone tests for Sources/RTL8821AU/HostNet.swift (DHCP client, ARP, ICMP echo over Ethernet frames).
//
// This file has top level statements, so it must be compiled as main.swift next to HostNet.swift:
//
//   S=<scratch dir>
//   cp tools/tests/hostnet_tests.swift $S/main.swift
//   swiftc -O -swift-version 5 -o $S/hostnettest Sources/RTL8821AU/HostNet.swift $S/main.swift && $S/hostnettest
//
// Everything is simulated: a tiny DHCP server, a gateway and a peer host are written below with their
// own byte level builders and parsers (independent of HostNet.swift) so the tests check the wire format
// rather than echoing the implementation. All addresses come from the documentation ranges in RFC 5737.
// Exit status is non zero when any test fails.
import Foundation

// MARK: - Harness

var testsRun = 0
var testsFailed = 0
var checksRun = 0
var currentFailures = 0

func check(_ condition: @autoclosure () -> Bool, _ message: String, line: Int = #line) {
    checksRun += 1
    if !condition() {
        currentFailures += 1
        print("      check failed at line \(line): \(message)")
    }
}

func test(_ name: String, _ body: () -> Void) {
    currentFailures = 0
    body()
    testsRun += 1
    if currentFailures == 0 {
        print("PASS \(name)")
    } else {
        testsFailed += 1
        print("FAIL \(name) (\(currentFailures) failed checks)")
    }
}

// MARK: - Byte helpers (independent of HostNet.swift)

func u16(_ a: [UInt8], _ i: Int) -> Int { Int(a[i]) << 8 | Int(a[i + 1]) }
func u32(_ a: [UInt8], _ i: Int) -> Int { Int(a[i]) << 24 | Int(a[i + 1]) << 16 | Int(a[i + 2]) << 8 | Int(a[i + 3]) }
func b16(_ v: Int) -> [UInt8] { [UInt8((v >> 8) & 0xff), UInt8(v & 0xff)] }
func b32(_ v: Int) -> [UInt8] { [UInt8((v >> 24) & 0xff), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)] }
func seqBytes(_ n: Int) -> [UInt8] { (0..<n).map { UInt8($0 & 0xff) } }
func ipb(_ s: String) -> [UInt8] { IPv4Address(string: s)?.bytes ?? [0, 0, 0, 0] }
func hex(_ a: [UInt8]) -> String { a.map { String(format: "%02x", $0) }.joined() }

/// Reference RFC 1071 checksum written the long way round.
func refChecksum(_ d: [UInt8]) -> UInt16 {
    var sum = 0
    var i = 0
    while i + 1 < d.count {
        sum += Int(d[i]) << 8 | Int(d[i + 1])
        i += 2
    }
    if i < d.count { sum += Int(d[i]) << 8 }
    while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
    return UInt16(~sum & 0xffff)
}

struct SplitMix {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9e37_79b9_7f4a_7c15
        var z = state
        z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
        z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
        return z ^ (z >> 31)
    }
}

func seededRandom(_ seed: UInt64) -> (Int) -> [UInt8] {
    var g = SplitMix(state: seed)
    return { n in (0..<max(n, 0)).map { _ in UInt8(truncatingIfNeeded: g.next() >> 24) } }
}

func fixedRandom(_ bytes: [UInt8]) -> (Int) -> [UInt8] {
    return { n in Array(bytes.prefix(n)) }
}

// MARK: - Test network

let clientMAC: [UInt8] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55]
let gatewayMAC: [UInt8] = [0x02, 0xaa, 0xaa, 0xaa, 0xaa, 0x01]
let peerMAC: [UInt8] = [0x02, 0xbb, 0xbb, 0xbb, 0xbb, 0x77]
let silentMAC: [UInt8] = [0x02, 0xcc, 0xcc, 0xcc, 0xcc, 0x99]
let bcastMAC: [UInt8] = [UInt8](repeating: 0xff, count: 6)
let zeroMAC: [UInt8] = [UInt8](repeating: 0, count: 6)

let gatewayIP = ipb("192.0.2.1")
let clientIP = ipb("192.0.2.50")
let peerIP = ipb("192.0.2.77")       // on-link host
let silentIP = ipb("192.0.2.99")     // on-link host that never answers by itself
let farIP = ipb("198.51.100.7")      // off-link host, reachable through the gateway
let dnsIP1 = ipb("192.0.2.53")
let dnsIP2 = ipb("192.0.2.54")
let subnetBroadcastIP = ipb("192.0.2.255")
let maskBytes = ipb("255.255.255.0")
let zeroIP: [UInt8] = [0, 0, 0, 0]
let bcastIP: [UInt8] = [255, 255, 255, 255]

// MARK: - Independent frame builders

func eth(_ dst: [UInt8], _ src: [UInt8], _ type: Int, _ payload: [UInt8]) -> [UInt8] {
    var f: [UInt8] = dst
    f += src
    f += b16(type)
    f += payload
    return f
}

func buildIP(src: [UInt8], dst: [UInt8], proto: Int, payload: [UInt8], ttl: Int = 64, id: Int = 0x1234,
             fragField: Int = 0x4000, ihlWords: Int = 5) -> [UInt8] {
    var h: [UInt8] = [UInt8(0x40 | ihlWords), 0]
    h += b16(ihlWords * 4 + payload.count)
    h += b16(id)
    h += b16(fragField)
    h += [UInt8(ttl), UInt8(proto), 0, 0]
    h += src
    h += dst
    h += [UInt8](repeating: 0, count: (ihlWords - 5) * 4)
    let c = refChecksum(h)
    h[10] = UInt8(c >> 8)
    h[11] = UInt8(c & 0xff)
    return h + payload
}

func udpPseudoChecksum(_ seg: [UInt8], src: [UInt8], dst: [UInt8]) -> UInt16 {
    var d: [UInt8] = src
    d += dst
    d += [0, 17]
    d += b16(seg.count)
    d += seg
    return refChecksum(d)
}

func buildUDP(src: [UInt8], dst: [UInt8], sport: Int, dport: Int, payload: [UInt8]) -> [UInt8] {
    var s: [UInt8] = b16(sport)
    s += b16(dport)
    s += b16(8 + payload.count)
    s += [0, 0]
    s += payload
    var c = udpPseudoChecksum(s, src: src, dst: dst)
    if c == 0 { c = 0xffff }
    s[6] = UInt8(c >> 8)
    s[7] = UInt8(c & 0xff)
    return s
}

func buildICMP(type: Int, code: Int = 0, id: Int, seq: Int, payload: [UInt8]) -> [UInt8] {
    var m: [UInt8] = [UInt8(type), UInt8(code), 0, 0]
    m += b16(id)
    m += b16(seq)
    m += payload
    let c = refChecksum(m)
    m[2] = UInt8(c >> 8)
    m[3] = UInt8(c & 0xff)
    return m
}

func buildARP(op: Int, sha: [UInt8], spa: [UInt8], tha: [UInt8], tpa: [UInt8]) -> [UInt8] {
    var p: [UInt8] = b16(1)
    p += b16(0x0800)
    p += [6, 4]
    p += b16(op)
    p += sha
    p += spa
    p += tha
    p += tpa
    return p
}

/// Ethernet frame carrying an ICMP echo request or reply.
func icmpFrame(dstMAC: [UInt8], srcMAC: [UInt8], src: [UInt8], dst: [UInt8], type: Int, id: Int, seq: Int,
               payload: [UInt8]) -> [UInt8] {
    let icmp = buildICMP(type: type, id: id, seq: seq, payload: payload)
    return eth(dstMAC, srcMAC, 0x0800, buildIP(src: src, dst: dst, proto: 1, payload: icmp))
}

func udpFrameTo(dstMAC: [UInt8], srcMAC: [UInt8], src: [UInt8], dst: [UInt8], payload: [UInt8]) -> [UInt8] {
    let udp = buildUDP(src: src, dst: dst, sport: 5000, dport: 6000, payload: payload)
    return eth(dstMAC, srcMAC, 0x0800, buildIP(src: src, dst: dst, proto: 17, payload: udp))
}

/// Recomputes the IP header, UDP and ICMP checksums of a (possibly mangled) frame, best effort.
func rebuildChecksums(_ frame: [UInt8]) -> [UInt8] {
    guard frame.count >= 34, u16(frame, 12) == 0x0800 else { return frame }
    var f = frame
    let ihl = Int(f[14] & 0xf) * 4
    guard ihl >= 20, 14 + ihl <= f.count else { return f }
    let total = min(u16(f, 16), f.count - 14)
    guard total >= ihl else { return f }
    let proto = Int(f[23])
    let start = 14 + ihl, end = 14 + total
    if end > start {
        var seg = Array(f[start..<end])
        if proto == 17, seg.count >= 8 {
            seg[6] = 0
            seg[7] = 0
            var c = udpPseudoChecksum(seg, src: Array(f[26..<30]), dst: Array(f[30..<34]))
            if c == 0 { c = 0xffff }
            seg[6] = UInt8(c >> 8)
            seg[7] = UInt8(c & 0xff)
        } else if proto == 1, seg.count >= 4 {
            seg[2] = 0
            seg[3] = 0
            let c = refChecksum(seg)
            seg[2] = UInt8(c >> 8)
            seg[3] = UInt8(c & 0xff)
        }
        f.replaceSubrange(start..<end, with: seg)
    }
    f[24] = 0
    f[25] = 0
    let c = refChecksum(Array(f[14..<(14 + ihl)]))
    f[24] = UInt8(c >> 8)
    f[25] = UInt8(c & 0xff)
    return f
}

// MARK: - Independent parsers

struct PEth {
    var dst: [UInt8]
    var src: [UInt8]
    var type: Int
    var payload: [UInt8]
}

func parseEth(_ f: [UInt8]) -> PEth? {
    guard f.count >= 14 else { return nil }
    return PEth(dst: Array(f[0..<6]), src: Array(f[6..<12]), type: u16(f, 12), payload: Array(f[14...]))
}

struct PIP {
    var version: Int
    var ihl: Int
    var total: Int
    var id: Int
    var fragField: Int
    var ttl: Int
    var proto: Int
    var checksumOK: Bool
    var src: [UInt8]
    var dst: [UInt8]
    var payload: [UInt8]
}

func parseIP(_ p: [UInt8]) -> PIP? {
    guard p.count >= 20 else { return nil }
    let ihl = Int(p[0] & 0xf) * 4
    guard ihl >= 20, ihl <= p.count else { return nil }
    let total = u16(p, 2)
    guard total >= ihl, total <= p.count else { return nil }
    return PIP(version: Int(p[0] >> 4), ihl: ihl, total: total, id: u16(p, 4), fragField: u16(p, 6), ttl: Int(p[8]),
               proto: Int(p[9]), checksumOK: refChecksum(Array(p[0..<ihl])) == 0, src: Array(p[12..<16]),
               dst: Array(p[16..<20]), payload: Array(p[ihl..<total]))
}

struct PUDP {
    var sport: Int
    var dport: Int
    var length: Int
    var checksumField: Int
    var checksumOK: Bool
    var payload: [UInt8]
}

func parseUDP(_ s: [UInt8], src: [UInt8], dst: [UInt8]) -> PUDP? {
    guard s.count >= 8 else { return nil }
    let len = u16(s, 4)
    guard len >= 8, len <= s.count else { return nil }
    let seg = Array(s[0..<len])
    let field = u16(seg, 6)
    let ok = field != 0 && udpPseudoChecksum(seg, src: src, dst: dst) == 0
    return PUDP(sport: u16(seg, 0), dport: u16(seg, 2), length: len, checksumField: field, checksumOK: ok,
                payload: Array(seg[8...]))
}

struct PDHCP {
    var raw: [UInt8]
    var op: Int
    var htype: Int
    var hlen: Int
    var hops: Int
    var xid: Int
    var secs: Int
    var flags: Int
    var ciaddr: [UInt8]
    var yiaddr: [UInt8]
    var siaddr: [UInt8]
    var giaddr: [UInt8]
    var chaddr: [UInt8]
    var sname: [UInt8]
    var file: [UInt8]
    var cookie: [UInt8]
    var options: [UInt8: [UInt8]]
    var tags: [UInt8]
    var endOffset: Int?
    var messageType: Int { Int(options[53]?.first ?? 0) }
}

/// Parses a DHCP message using the RFC 2131 figure 1 field offsets.
func parseDHCP(_ m: [UInt8]) -> PDHCP? {
    guard m.count >= 240 else { return nil }
    var options: [UInt8: [UInt8]] = [:]
    var tags: [UInt8] = []
    var endOffset: Int?
    var i = 240
    while i < m.count {
        let tag = m[i]
        if tag == 0 { i += 1; continue }
        if tag == 255 { endOffset = i; break }
        guard i + 1 < m.count, i + 2 + Int(m[i + 1]) <= m.count else { break }
        let len = Int(m[i + 1])
        if options[tag] == nil { options[tag] = Array(m[(i + 2)..<(i + 2 + len)]) }
        tags.append(tag)
        i += 2 + len
    }
    return PDHCP(raw: m, op: Int(m[0]), htype: Int(m[1]), hlen: Int(m[2]), hops: Int(m[3]), xid: u32(m, 4),
                 secs: u16(m, 8), flags: u16(m, 10), ciaddr: Array(m[12..<16]), yiaddr: Array(m[16..<20]),
                 siaddr: Array(m[20..<24]), giaddr: Array(m[24..<28]), chaddr: Array(m[28..<44]),
                 sname: Array(m[44..<108]), file: Array(m[108..<236]), cookie: Array(m[236..<240]),
                 options: options, tags: tags, endOffset: endOffset)
}

struct Decoded {
    var eth: PEth
    var ip: PIP
    var udp: PUDP
    var dhcp: PDHCP
}

func decodeDHCPFrame(_ f: [UInt8]) -> Decoded? {
    guard let e = parseEth(f), e.type == 0x0800, let ip = parseIP(e.payload), ip.proto == 17,
          let udp = parseUDP(ip.payload, src: ip.src, dst: ip.dst), let d = parseDHCP(udp.payload) else { return nil }
    return Decoded(eth: e, ip: ip, udp: udp, dhcp: d)
}

/// Short label for a frame, used to assert on transmit sequences.
func classify(_ f: [UInt8]) -> String {
    guard let e = parseEth(f) else { return "runt" }
    if e.type == 0x0806 {
        guard e.payload.count >= 8 else { return "arp-short" }
        return u16(e.payload, 6) == 1 ? "arp-request" : "arp-reply"
    }
    guard e.type == 0x0800, let ip = parseIP(e.payload) else { return "other" }
    if ip.proto == 17, let d = decodeDHCPFrame(f) { return "dhcp-\(d.dhcp.messageType)" }
    if ip.proto == 1, ip.payload.count >= 1 { return "icmp-\(ip.payload[0])" }
    return "ip-\(ip.proto)"
}

// MARK: - Simulated peers

/// A tiny DHCP server (RFC 2131 server side, just enough for the client).
final class TestDHCPServer {
    var mac = gatewayMAC
    var ip = gatewayIP
    var offerIP = clientIP
    var rawMask: [UInt8]? = maskBytes
    var routers: [[UInt8]] = [gatewayIP]
    var dns: [[UInt8]] = [dnsIP1, dnsIP2]
    var leaseTime: UInt32? = 3600
    var t1: UInt32?
    var t2: UInt32?
    var domain: [UInt8]? = Array("example.test".utf8)
    var unicastReplies = false          // ignore the broadcast flag and reply unicast to chaddr and yiaddr
    var nakNext = false
    var dropAll = false                 // stay silent
    var omitServerID = false
    var leadingRawOptions: [UInt8] = [] // raw bytes placed right after the magic cookie
    var trailingRawOptions: [UInt8] = [] // raw bytes placed after the real options, before END
    var seen: [PDHCP] = []
    var badChecksums = 0

    func handle(_ frame: [UInt8]) -> [[UInt8]] {
        guard let d = decodeDHCPFrame(frame), d.udp.dport == 67, d.dhcp.op == 1 else { return [] }
        if !d.ip.checksumOK || !d.udp.checksumOK { badChecksums += 1; return [] }
        seen.append(d.dhcp)
        if dropAll { return [] }
        switch d.dhcp.messageType {
        case 1:
            return [reply(2, to: d)]
        case 3:
            if nakNext {
                nakNext = false
                return [reply(6, to: d)]
            }
            if let sid = d.dhcp.options[54], sid != ip { return [] }
            if let requested = d.dhcp.options[50], requested != offerIP { return [reply(6, to: d)] }
            return [reply(5, to: d)]
        default:
            return []
        }
    }

    func reply(_ type: UInt8, to d: Decoded) -> [UInt8] {
        let raw = d.dhcp.raw
        var m = [UInt8](repeating: 0, count: 240)
        m[0] = 2
        m[1] = 1
        m[2] = 6
        m.replaceSubrange(4..<8, with: raw[4..<8])           // xid
        m.replaceSubrange(10..<12, with: raw[10..<12])       // flags
        m.replaceSubrange(12..<16, with: raw[12..<16])       // ciaddr
        let ciaddr = Array(raw[12..<16])
        let yiaddr: [UInt8] = type == 6 ? zeroIP : (ciaddr != zeroIP ? ciaddr : offerIP)
        m.replaceSubrange(16..<20, with: yiaddr)
        m.replaceSubrange(20..<24, with: ip)                 // siaddr
        m.replaceSubrange(28..<44, with: raw[28..<44])       // chaddr
        m.replaceSubrange(236..<240, with: [0x63, 0x82, 0x53, 0x63])
        m += leadingRawOptions
        m += [53, 1, type]
        if !omitServerID { m += [54, 4] + ip }
        if type == 6 {
            m += [56, 2] + Array("no".utf8)
        } else {
            if let lt = leaseTime { m += [51, 4] + b32(Int(lt)) }
            if let mk = rawMask { m += [1, UInt8(mk.count)] + mk }
            if !routers.isEmpty { m += [3, UInt8(routers.count * 4)] + routers.flatMap { $0 } }
            if !dns.isEmpty { m += [6, UInt8(dns.count * 4)] + dns.flatMap { $0 } }
            if let dom = domain { m += [15, UInt8(dom.count)] + dom }
            if let v = t1 { m += [58, 4] + b32(Int(v)) }
            if let v = t2 { m += [59, 4] + b32(Int(v)) }
        }
        m += trailingRawOptions
        m.append(255)

        let flags = u16(raw, 10)
        let broadcast = type == 6 || (flags & 0x8000 != 0 && !unicastReplies)
        let dstIP = broadcast ? bcastIP : yiaddr
        let dstMAC = broadcast ? bcastMAC : Array(raw[28..<34])
        let udp = buildUDP(src: ip, dst: dstIP, sport: 67, dport: 68, payload: m)
        return eth(dstMAC, mac, 0x0800, buildIP(src: ip, dst: dstIP, proto: 17, payload: udp))
    }
}

/// A host that answers ARP requests and ICMP echo requests for the addresses it owns.
final class TestHost {
    let mac: [UInt8]
    var ips: [[UInt8]]
    var answerARP = true
    var answerEcho = true
    var arpTargets: [[UInt8]] = []
    var echoRequests = 0
    var badChecksums = 0

    init(mac: [UInt8], ips: [[UInt8]]) {
        self.mac = mac
        self.ips = ips
    }

    func handle(_ frame: [UInt8]) -> [[UInt8]] {
        guard let e = parseEth(frame) else { return [] }
        if e.type == 0x0806, e.payload.count >= 28, u16(e.payload, 6) == 1 {
            let sha = Array(e.payload[8..<14]), spa = Array(e.payload[14..<18]), tpa = Array(e.payload[24..<28])
            arpTargets.append(tpa)
            if answerARP, ips.contains(tpa) {
                return [eth(sha, mac, 0x0806, buildARP(op: 2, sha: mac, spa: tpa, tha: sha, tpa: spa))]
            }
            return []
        }
        guard e.type == 0x0800, e.dst == mac, let ip = parseIP(e.payload), ip.proto == 1,
              ip.payload.count >= 8, ip.payload[0] == 8 else { return [] }
        if !ip.checksumOK || refChecksum(ip.payload) != 0 { badChecksums += 1; return [] }
        echoRequests += 1
        guard answerEcho, ips.contains(ip.dst) else { return [] }
        let icmp = buildICMP(type: 0, id: u16(ip.payload, 4), seq: u16(ip.payload, 6), payload: Array(ip.payload[8...]))
        return [eth(e.src, mac, 0x0800, buildIP(src: ip.dst, dst: ip.src, proto: 1, payload: icmp))]
    }
}

/// A client plus a server, a gateway and a peer connected by an ideal zero latency medium.
final class World {
    let net: HostNet
    let server = TestDHCPServer()
    let gateway = TestHost(mac: gatewayMAC, ips: [gatewayIP, farIP])
    let peer = TestHost(mac: peerMAC, ips: [peerIP])
    let silent = TestHost(mac: silentMAC, ips: [silentIP])
    var silentConnected = false
    var sent: [[UInt8]] = []
    var leases: [DHCPLease] = []
    var lostCount = 0
    var pingReplies: [(from: IPv4Address, seq: UInt16, rtt: Double)] = []
    var ipPackets: [[UInt8]] = []

    init(seed: UInt64 = 1, hostname: String = "testhost") {
        net = HostNet(mac: clientMAC, hostname: hostname, random: seededRandom(seed))
        net.onLease = { [unowned self] lease in self.leases.append(lease) }
        net.onLeaseLost = { [unowned self] in self.lostCount += 1 }
        net.onPingReply = { [unowned self] from, seq, rtt in self.pingReplies.append((from, seq, rtt)) }
        net.onIPPacket = { [unowned self] packet in self.ipPackets.append(packet) }
    }

    /// Delivers `frames` (sent by the client) to every peer and feeds the answers back until quiet.
    func run(_ frames: [[UInt8]], now: TimeInterval) {
        var pending = frames
        var rounds = 0
        while !pending.isEmpty, rounds < 20 {
            rounds += 1
            sent += pending
            var back: [[UInt8]] = []
            for f in pending {
                back += server.handle(f)
                back += gateway.handle(f)
                back += peer.handle(f)
                if silentConnected { back += silent.handle(f) }
            }
            pending = []
            for f in back { pending += net.receive(ethernet: f, now: now) }
        }
    }

    @discardableResult
    func acquire(now: TimeInterval) -> Bool {
        run(net.startDHCP(now: now), now: now)
        return net.lease != nil
    }

    func sentKinds() -> [String] { sent.map(classify) }
}

// MARK: - Tests: checksum and basic types

test("internetChecksum known vectors") {
    // RFC 1071 section 3 example.
    check(internetChecksum([0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]) == 0x220d, "RFC 1071 example")
    // Widely used IPv4 header example with the checksum field zeroed.
    let header: [UInt8] = [0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00,
                           0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7]
    check(internetChecksum(header) == 0xb861, "IPv4 header example")
    var withSum = header
    withSum[10] = 0xb8
    withSum[11] = 0x61
    check(internetChecksum(withSum) == 0, "valid header sums to zero")
    check(internetChecksum([]) == 0xffff, "empty buffer")
    check(internetChecksum([0xff]) == 0x00ff, "single odd byte is padded on the right")
    check(internetChecksum([0xff, 0xff]) == 0x0000, "all ones")
    check(internetChecksum([0, 0, 0, 0]) == 0xffff, "all zeros")
    check(internetChecksum([0x12, 0x34, 0x56]) == refChecksum([0x12, 0x34, 0x56]), "odd length")
    var rng = SplitMix(state: 42)
    var mismatches = 0
    for i in 0..<400 {
        let n = Int(rng.next() % 200) + (i % 7 == 0 ? 9000 : 0)
        let data = (0..<n).map { _ in UInt8(truncatingIfNeeded: rng.next()) }
        if internetChecksum(data) != refChecksum(data) { mismatches += 1 }
        if n % 2 == 0 {
            let c = internetChecksum(data)
            if internetChecksum(data + b16(Int(c))) != 0 { mismatches += 1 }
        }
    }
    check(mismatches == 0, "random buffers match the reference and verify to zero (\(mismatches) mismatches)")
    let big = [UInt8](repeating: 0xff, count: 70_001)
    check(internetChecksum(big) == refChecksum(big), "carry folding on a large buffer")
}

test("EthernetFrame make and parse") {
    let payload: [UInt8] = [1, 2, 3, 4, 5]
    let f = EthernetFrame.make(dst: bcastMAC, src: clientMAC, type: 0x0806, payload: payload)
    check(f.count == 14 + payload.count, "length")
    check(Array(f[0..<6]) == bcastMAC && Array(f[6..<12]) == clientMAC, "addresses")
    check(f[12] == 0x08 && f[13] == 0x06, "ethertype big endian")
    check(Array(f[14...]) == payload, "payload")
    let p = EthernetFrame.parse(f)
    check(p?.dst == bcastMAC && p?.src == clientMAC && p?.type == 0x0806 && p?.payload == payload, "parse round trip")
    check(EthernetFrame.parse([UInt8](repeating: 0, count: 13)) == nil, "13 bytes is a runt")
    check(EthernetFrame.parse([UInt8](repeating: 0, count: 14))?.payload.isEmpty == true, "header only frame")
    check(EthernetFrame.make(dst: [1, 2], src: [], type: 0x0800, payload: []).count == 14, "short MACs are padded")
}

test("IPv4Address helpers") {
    let a = IPv4Address(192, 0, 2, 1)
    check(a.description == "192.0.2.1", "description")
    check(IPv4Address(string: "192.0.2.1") == a, "parse")
    check(IPv4Address(string: "1.2.3") == nil, "too few fields")
    check(IPv4Address(string: "1.2.3.4.5") == nil, "too many fields")
    check(IPv4Address(string: "256.1.1.1") == nil, "field out of range")
    check(IPv4Address(string: "a.b.c.d") == nil, "not numeric")
    check(IPv4Address(string: "") == nil, "empty")
    check(IPv4Address(value: 0xc000_0201) == a && a.value == 0xc000_0201, "integer round trip")
    check(IPv4Address(bytes: [1, 2]).bytes == [1, 2, 0, 0], "short bytes are padded")
    check(IPv4Address(bytes: [1, 2, 3, 4, 5]).bytes == [1, 2, 3, 4], "long bytes are truncated")
    let mask = IPv4Address(255, 255, 255, 0)
    check(a.isOnLink(IPv4Address(192, 0, 2, 200), mask: mask), "same subnet")
    check(!a.isOnLink(IPv4Address(192, 0, 3, 1), mask: mask), "different subnet")
    check(a.directedBroadcast(mask: mask) == IPv4Address(192, 0, 2, 255), "directed broadcast")
    check(IPv4Address.isValidMask(mask) && IPv4Address.isValidMask(IPv4Address(255, 255, 255, 255)), "valid masks")
    check(!IPv4Address.isValidMask(IPv4Address(255, 0, 255, 0)) && !IPv4Address.isValidMask(.unspecified), "invalid masks")
    check(IPv4Address.classfulMask(for: IPv4Address(10, 1, 1, 1)) == IPv4Address(255, 0, 0, 0), "class A")
    check(IPv4Address.classfulMask(for: IPv4Address(172, 16, 1, 1)) == IPv4Address(255, 255, 0, 0), "class B")
    check(IPv4Address.classfulMask(for: IPv4Address(192, 0, 2, 1)) == IPv4Address(255, 255, 255, 0), "class C")
    check(IPv4Address.broadcast.isLimitedBroadcast && IPv4Address(224, 0, 0, 1).isMulticast, "classification")
    check(!IPv4Address.unspecified.isUsableUnicast && !IPv4Address(127, 0, 0, 1).isUsableUnicast, "unusable unicast")
}

// MARK: - Tests: DHCP wire format

test("DISCOVER layout follows RFC 2131 field offsets") {
    let net = HostNet(mac: clientMAC, hostname: "testhost", random: fixedRandom([0xde, 0xad, 0xbe, 0xef]))
    let frames = net.startDHCP(now: 10)
    check(frames.count == 1, "one frame")
    guard let frame = frames.first, let d = decodeDHCPFrame(frame) else {
        check(false, "frame decodes as Ethernet/IPv4/UDP/DHCP")
        return
    }
    check(d.eth.dst == bcastMAC && d.eth.src == clientMAC && d.eth.type == 0x0800, "Ethernet broadcast IPv4")
    check(frame.count == 14 + d.ip.total, "no trailing bytes after the IP packet")
    check(d.ip.version == 4 && d.ip.ihl == 20, "IPv4, 20 byte header")
    check(d.ip.proto == 17 && d.ip.ttl > 0, "UDP with a TTL")
    check(d.ip.src == zeroIP && d.ip.dst == bcastIP, "0.0.0.0 to 255.255.255.255")
    check(d.ip.checksumOK, "IP header checksum")
    check(d.ip.fragField & 0x3fff == 0, "not fragmented")
    check(d.udp.sport == 68 && d.udp.dport == 67, "ports 68 to 67")
    check(d.udp.length == d.ip.payload.count, "UDP length")
    check(d.udp.checksumField != 0 && d.udp.checksumOK, "UDP checksum present and valid")

    let r = d.dhcp.raw
    check(r.count >= 300, "at least the BOOTP minimum of 300 bytes, got \(r.count)")
    check(r[0] == 1, "op BOOTREQUEST at offset 0")
    check(r[1] == 1, "htype Ethernet at offset 1")
    check(r[2] == 6, "hlen 6 at offset 2")
    check(r[3] == 0, "hops 0 at offset 3")
    check(Array(r[4..<8]) == [0xde, 0xad, 0xbe, 0xef], "xid from the injected generator at offsets 4 to 7")
    check(Array(r[8..<10]) == [0, 0], "secs 0 at offsets 8 and 9")
    check(Array(r[10..<12]) == [0x80, 0x00], "broadcast flag at offsets 10 and 11")
    check(Array(r[12..<16]) == zeroIP, "ciaddr")
    check(Array(r[16..<20]) == zeroIP, "yiaddr")
    check(Array(r[20..<24]) == zeroIP, "siaddr")
    check(Array(r[24..<28]) == zeroIP, "giaddr")
    check(Array(r[28..<34]) == clientMAC, "chaddr holds the MAC")
    check(Array(r[34..<44]) == [UInt8](repeating: 0, count: 10), "chaddr padding to 16 bytes")
    check(d.dhcp.sname == [UInt8](repeating: 0, count: 64), "sname 64 bytes at offset 44")
    check(d.dhcp.file == [UInt8](repeating: 0, count: 128), "file 128 bytes at offset 108")
    check(Array(r[236..<240]) == [0x63, 0x82, 0x53, 0x63], "magic cookie at offset 236")
    check(Array(r[240..<243]) == [53, 1, 1], "option 53 (DISCOVER) first")
    check(d.dhcp.options[61] == [1] + clientMAC, "client identifier option 61: htype 1 plus MAC")
    check(d.dhcp.options[12] == Array("testhost".utf8), "hostname option 12")
    check(d.dhcp.options[55] == [1, 3, 6, 15, 51, 58, 59], "parameter request list")
    check(d.dhcp.options[50] == nil && d.dhcp.options[54] == nil, "no requested IP or server id in DISCOVER")
    check(d.dhcp.endOffset != nil, "END option present")
    if let end = d.dhcp.endOffset {
        check(r[(end + 1)...].allSatisfy { $0 == 0 }, "only padding after END")
    }
    check(net.dhcpState == .selecting && net.lease == nil, "state is selecting")
}

test("hostname option is omitted when empty and truncated when huge") {
    let a = HostNet(mac: clientMAC, hostname: "", random: seededRandom(3))
    check(a.startDHCP(now: 0).first.flatMap(decodeDHCPFrame)?.dhcp.options[12] == nil, "empty hostname")
    let b = HostNet(mac: clientMAC, hostname: String(repeating: "h", count: 400), random: seededRandom(3))
    check(b.startDHCP(now: 0).first.flatMap(decodeDHCPFrame)?.dhcp.options[12]?.count == 255, "400 byte hostname capped")
    let c = HostNet(mac: [1, 2, 3], random: seededRandom(3))
    check(c.mac.count == 6, "short MAC normalised to 6 bytes")
    check(c.startDHCP(now: 0).count == 1, "still works")
    let d = HostNet(mac: clientMAC, random: seededRandom(3))
    check(d.hostname == "macos-rtl8821au", "default hostname")
}

// MARK: - Tests: DHCP exchange

test("full DHCP exchange: DISCOVER, OFFER, REQUEST, ACK") {
    let w = World()
    var order: [String] = []
    let discoverFrames = w.net.startDHCP(now: 100)
    check(discoverFrames.count == 1, "DISCOVER emitted")
    guard let discover = decodeDHCPFrame(discoverFrames[0]) else { check(false, "decode DISCOVER"); return }
    order.append("discover")

    let offers = w.server.handle(discoverFrames[0])
    check(offers.count == 1 && classify(offers[0]) == "dhcp-2", "server sends an OFFER")
    let requests = w.net.receive(ethernet: offers[0], now: 100.1)
    check(requests.count == 1, "client answers the OFFER with one frame")
    check(w.net.dhcpState == .requesting && w.net.lease == nil, "requesting, no lease yet")
    guard let request = requests.first.flatMap(decodeDHCPFrame) else { check(false, "decode REQUEST"); return }
    order.append("request")

    check(request.eth.dst == bcastMAC && request.ip.dst == bcastIP && request.ip.src == zeroIP, "REQUEST is broadcast from 0.0.0.0")
    check(request.ip.checksumOK && request.udp.checksumOK, "REQUEST checksums")
    check(request.udp.sport == 68 && request.udp.dport == 67, "REQUEST ports")
    let rr = request.dhcp.raw
    check(rr[0] == 1 && rr[1] == 1 && rr[2] == 6 && rr[3] == 0, "REQUEST op/htype/hlen/hops")
    check(Array(rr[4..<8]) == Array(discover.dhcp.raw[4..<8]), "REQUEST keeps the transaction id")
    check(Array(rr[12..<16]) == zeroIP, "ciaddr is zero in the selecting state")
    check(Array(rr[16..<28]) == [UInt8](repeating: 0, count: 12), "yiaddr, siaddr, giaddr are zero")
    check(Array(rr[28..<34]) == clientMAC, "chaddr")
    check(Array(rr[236..<240]) == [0x63, 0x82, 0x53, 0x63], "magic cookie")
    check(request.dhcp.messageType == 3, "message type REQUEST")
    check(request.dhcp.options[50] == clientIP, "requested IP option 50 is the offered address")
    check(request.dhcp.options[54] == gatewayIP, "server identifier option 54")
    check(request.dhcp.options[61] == [1] + clientMAC, "client identifier")
    check(request.dhcp.options[12] == Array("testhost".utf8), "hostname")
    check(request.dhcp.options[55] == [1, 3, 6, 15, 51, 58, 59], "parameter request list")

    let acks = w.server.handle(requests[0])
    check(acks.count == 1 && classify(acks[0]) == "dhcp-5", "server sends an ACK")
    let after = w.net.receive(ethernet: acks[0], now: 100.2)
    order.append("ack")

    check(w.net.dhcpState == .bound, "bound")
    guard let lease = w.net.lease else { check(false, "lease set"); return }
    check(lease.address == IPv4Address(bytes: clientIP), "address")
    check(lease.subnetMask == IPv4Address(bytes: maskBytes), "mask")
    check(lease.router == IPv4Address(bytes: gatewayIP), "router")
    check(lease.dnsServers == [IPv4Address(bytes: dnsIP1), IPv4Address(bytes: dnsIP2)], "DNS servers")
    check(lease.leaseSeconds == 3600, "lease time")
    check(lease.serverID == IPv4Address(bytes: gatewayIP), "server id")
    check(abs(lease.obtainedAt - 100.2) < 1e-9, "obtainedAt is the ACK time")
    check(lease.domainName == "example.test", "domain name")
    check(lease.renewAt == lease.obtainedAt + 1800, "default T1 is half the lease")
    check(lease.rebindAt == lease.obtainedAt + 3150, "default T2 is 0.875 of the lease")
    check(lease.expiresAt == lease.obtainedAt + 3600, "expiry")
    check(w.leases.count == 1 && w.leases[0] == lease, "onLease called once with the lease")
    check(after.count == 1 && classify(after[0]) == "arp-request", "gratuitous ARP announcement follows the ACK")
    if let e = after.first.flatMap(parseEth), e.payload.count == 28 {
        check(e.dst == bcastMAC && e.src == clientMAC, "announcement is broadcast")
        check(Array(e.payload[14..<18]) == clientIP && Array(e.payload[24..<28]) == clientIP, "sender IP equals target IP")
        check(Array(e.payload[8..<14]) == clientMAC, "sender MAC")
    } else {
        check(false, "announcement decodes")
    }
    check(order == ["discover", "request", "ack"], "order")
}

test("DHCP exchange with the server replying unicast (no broadcast flag honoured)") {
    let w = World()
    w.server.unicastReplies = true
    check(w.acquire(now: 5), "lease obtained")
    let kinds = w.sentKinds()
    check(kinds.first == "dhcp-1" && kinds.contains("dhcp-3"), "DISCOVER then REQUEST sent: \(kinds)")
    check(w.net.lease?.address == IPv4Address(bytes: clientIP), "address")
}

test("OFFER matching: wrong xid, wrong chaddr and bad checksums are ignored") {
    let w = World()
    let discover = w.net.startDHCP(now: 0)[0]
    let good = w.server.handle(discover)[0]
    // DHCP payload starts at 14 (Ethernet) + 20 (IP) + 8 (UDP) = 42.
    var wrongXid = good
    wrongXid[42 + 4] ^= 0x55
    wrongXid = rebuildChecksums(wrongXid)
    var wrongChaddr = good
    wrongChaddr[42 + 28] ^= 0x01
    wrongChaddr = rebuildChecksums(wrongChaddr)
    var badUDP = good
    badUDP[42 + 100] ^= 0xff          // payload byte flipped, checksums left stale
    var badIP = good
    badIP[14 + 8] ^= 0x01             // TTL flipped, header checksum left stale
    var requestOp = good              // op 1 instead of 2
    requestOp[42] = 1
    requestOp = rebuildChecksums(requestOp)
    var badCookie = good
    badCookie[42 + 236] = 0
    badCookie = rebuildChecksums(badCookie)
    for (name, frame) in [("wrong xid", wrongXid), ("wrong chaddr", wrongChaddr), ("bad UDP checksum", badUDP),
                          ("bad IP checksum", badIP), ("op 1", requestOp), ("bad cookie", badCookie)] {
        let out = w.net.receive(ethernet: frame, now: 0.1)
        check(out.isEmpty && w.net.dhcpState == .selecting, "\(name) ignored")
    }
    let out = w.net.receive(ethernet: good, now: 0.2)
    check(out.count == 1 && w.net.dhcpState == .requesting, "the good OFFER is accepted afterwards")
}

test("OFFER option parsing is robust: pad, unknown options, truncation, missing server id") {
    // Pad bytes and unknown options around the real ones.
    let a = World()
    a.server.leadingRawOptions = [0, 0, 252, 3, 1, 2, 3, 0, 43, 2, 9, 9]
    let d1 = a.net.startDHCP(now: 0)[0]
    check(a.net.receive(ethernet: a.server.handle(d1)[0], now: 0).count == 1, "pad and unknown options skipped")

    // A truncated option after the useful ones is ignored.
    let b = World()
    b.server.trailingRawOptions = [77, 10, 1, 2]
    let d2 = b.net.startDHCP(now: 0)[0]
    check(b.net.receive(ethernet: b.server.handle(d2)[0], now: 0).count == 1, "truncated trailing option tolerated")

    // A truncated option before the server id hides it, so the OFFER is unusable.
    let c = World()
    c.server.omitServerID = true
    let d3 = c.net.startDHCP(now: 0)[0]
    check(c.net.receive(ethernet: c.server.handle(d3)[0], now: 0).isEmpty, "OFFER without server id ignored")

    let e = World()
    e.server.leadingRawOptions = [77, 200, 1]
    let d4 = e.net.startDHCP(now: 0)[0]
    check(e.net.receive(ethernet: e.server.handle(d4)[0], now: 0).isEmpty, "truncation before the real options hides them")

    // An OFFER of 0.0.0.0 is unusable.
    let f = World()
    f.server.offerIP = zeroIP
    let d5 = f.net.startDHCP(now: 0)[0]
    check(f.net.receive(ethernet: f.server.handle(d5)[0], now: 0).isEmpty, "OFFER of 0.0.0.0 ignored")
}

test("lease option handling: multiple routers and DNS, bad mask, missing fields, T1 and T2") {
    // Multiple routers and DNS servers, NUL terminated domain.
    let a = World()
    a.server.routers = [ipb("0.0.0.0"), gatewayIP, peerIP]
    a.server.dns = [dnsIP1, dnsIP2, ipb("192.0.2.55")]
    a.server.domain = Array("lab.test".utf8) + [0]
    a.acquire(now: 0)
    check(a.net.lease?.router == IPv4Address(bytes: gatewayIP), "first usable router")
    check(a.net.lease?.dnsServers.count == 3, "three DNS servers")
    check(a.net.lease?.domainName == "lab.test", "NUL stripped from the domain name")

    // Non contiguous mask falls back to the class based mask.
    let b = World()
    b.server.rawMask = [255, 0, 255, 0]
    b.acquire(now: 0)
    check(b.net.lease?.subnetMask == IPv4Address(255, 255, 255, 0), "invalid mask replaced by classful default")

    // Missing mask, router, DNS, lease time and domain.
    let c = World()
    c.server.rawMask = nil
    c.server.routers = []
    c.server.dns = []
    c.server.leaseTime = nil
    c.server.domain = nil
    c.acquire(now: 0)
    check(c.net.lease?.subnetMask == IPv4Address(255, 255, 255, 0), "missing mask replaced by classful default")
    check(c.net.lease?.router == nil && c.net.lease?.dnsServers.isEmpty == true && c.net.lease?.domainName == nil, "optional fields absent")
    check(c.net.lease?.leaseSeconds == HostNet.defaultLeaseSeconds, "missing lease time uses the default")

    // Valid server supplied T1 and T2 are honoured.
    let d = World()
    d.server.leaseTime = 600
    d.server.t1 = 100
    d.server.t2 = 200
    d.acquire(now: 1000)
    check(d.net.lease?.renewAt == 1100 && d.net.lease?.rebindAt == 1200, "server T1/T2 used")

    // Nonsense T1/T2 fall back to the defaults.
    let e = World()
    e.server.leaseTime = 600
    e.server.t1 = 500
    e.server.t2 = 400
    e.acquire(now: 1000)
    check(e.net.lease?.renewAt == 1300 && e.net.lease?.rebindAt == 1525, "T1 > T2 falls back to 0.5 and 0.875")
    let f = World()
    f.server.leaseTime = 600
    f.server.t1 = 100
    f.server.t2 = 600
    f.acquire(now: 1000)
    check(f.net.lease?.renewAt == 1300, "T2 equal to the lease falls back")
}

test("DHCP retransmission backoff: 2, 4, 8, 16, 32, 32 seconds") {
    let net = HostNet(mac: clientMAC, random: seededRandom(11))
    let first = net.startDHCP(now: 1000)
    guard let d0 = first.first.flatMap(decodeDHCPFrame) else { check(false, "first DISCOVER"); return }
    let xid = d0.dhcp.xid
    check(net.tick(now: 1000.0).isEmpty && net.tick(now: 1001.9).isEmpty, "nothing before 2 s")
    let expected: [(at: Double, secs: Int)] = [(1002, 2), (1006, 6), (1014, 14), (1030, 30), (1062, 62), (1094, 94), (1126, 126)]
    for (i, step) in expected.enumerated() {
        check(net.tick(now: step.at - 0.01).isEmpty, "no retransmission just before t+\(step.at - 1000) (step \(i))")
        let out = net.tick(now: step.at)
        check(out.count == 1, "one DISCOVER at t+\(step.at - 1000)")
        if let d = out.first.flatMap(decodeDHCPFrame) {
            check(d.dhcp.messageType == 1 && d.dhcp.xid == xid, "same xid, DISCOVER (step \(i))")
            check(d.dhcp.secs == step.secs, "secs field is \(step.secs), got \(d.dhcp.secs)")
            check(d.ip.checksumOK && d.udp.checksumOK, "checksums (step \(i))")
        } else {
            check(false, "decode retransmission (step \(i))")
        }
    }
    check(HostNet.dhcpBackoff(attempt: 0) == 2 && HostNet.dhcpBackoff(attempt: 1) == 4
          && HostNet.dhcpBackoff(attempt: 4) == 32 && HostNet.dhcpBackoff(attempt: 400) == 32, "backoff helper")
    // A tick long after the deadline retransmits once, not once per missed interval.
    let late = net.tick(now: 5000)
    check(late.count == 1, "a late tick sends a single frame")
    check(net.tick(now: 5000.1).isEmpty, "and rearms the timer")
    check(net.tick(now: 5031.9).isEmpty && net.tick(now: 5032).count == 1, "next one 32 s later")
}

test("REQUEST retransmission then back to DISCOVER") {
    let w = World()
    w.server.dropAll = false
    let discover = w.net.startDHCP(now: 0)[0]
    let offer = w.server.handle(discover)[0]
    let request = w.net.receive(ethernet: offer, now: 0)
    check(request.count == 1 && classify(request[0]) == "dhcp-3", "REQUEST sent")
    let xid = decodeDHCPFrame(request[0])?.dhcp.xid
    // No ACK arrives. REQUEST goes out at 2, 6 and 14 seconds, then discovery restarts at 30.
    for t in [2.0, 6.0, 14.0] {
        check(w.net.tick(now: t - 0.01).isEmpty, "quiet before \(t)")
        let out = w.net.tick(now: t)
        check(out.count == 1 && classify(out[0]) == "dhcp-3", "REQUEST retransmitted at \(t)")
        check(out.first.flatMap(decodeDHCPFrame)?.dhcp.xid == xid, "same xid")
    }
    check(w.net.tick(now: 29.9).isEmpty, "quiet before 30")
    let out = w.net.tick(now: 30)
    check(out.count == 1 && classify(out[0]) == "dhcp-1", "DISCOVER again at 30 s")
    check(w.net.dhcpState == .selecting, "selecting again")
    if let d = out.first.flatMap(decodeDHCPFrame) {
        check(d.dhcp.xid != xid, "fresh transaction id")
        check(d.dhcp.secs == 0, "secs restarts")
    }
}

test("NAK in the requesting state restarts discovery") {
    let w = World()
    w.server.nakNext = true
    let discover = w.net.startDHCP(now: 0)[0]
    let oldXid = decodeDHCPFrame(discover)?.dhcp.xid
    let request = w.net.receive(ethernet: w.server.handle(discover)[0], now: 0)[0]
    let nak = w.server.handle(request)
    check(nak.count == 1 && classify(nak[0]) == "dhcp-6", "server NAKs")
    // A NAK with a foreign xid is ignored.
    var foreign = nak[0]
    foreign[42 + 4] ^= 0x77
    foreign = rebuildChecksums(foreign)
    check(w.net.receive(ethernet: foreign, now: 1).isEmpty && w.net.dhcpState == .requesting, "foreign NAK ignored")
    let out = w.net.receive(ethernet: nak[0], now: 1)
    check(out.count == 1 && classify(out[0]) == "dhcp-1", "new DISCOVER after the NAK")
    check(out.first.flatMap(decodeDHCPFrame)?.dhcp.xid != oldXid, "new xid")
    check(w.net.dhcpState == .selecting && w.net.lease == nil, "selecting, no lease")
    check(w.lostCount == 0, "no lease was lost")
    // The restarted discovery completes normally.
    w.run(out, now: 1)
    check(w.net.lease?.address == IPv4Address(bytes: clientIP), "lease obtained after the restart")
}

test("startDHCP restarts: drops the lease, calls onLeaseLost, clears ARP state") {
    let w = World()
    w.acquire(now: 0)
    check(w.net.lease != nil, "have a lease")
    _ = w.net.receive(ethernet: eth(bcastMAC, gatewayMAC, 0x0806,
                                    buildARP(op: 2, sha: gatewayMAC, spa: gatewayIP, tha: gatewayMAC, tpa: gatewayIP)), now: 1)
    check(w.net.arpLookup(IPv4Address(bytes: gatewayIP), now: 2) != nil, "gateway cached")
    let out = w.net.startDHCP(now: 5)
    check(out.count == 1 && classify(out[0]) == "dhcp-1", "DISCOVER")
    check(w.net.lease == nil && w.lostCount == 1, "lease dropped and reported")
    check(w.net.arpLookup(IPv4Address(bytes: gatewayIP), now: 6) == nil, "ARP cache cleared")
    check(w.net.dhcpState == .selecting, "selecting")
}

test("INIT-REBOOT: broadcast REQUEST for the previous address, ACK binds without discovery") {
    let w = World()
    let out = w.net.startDHCP(now: 10, previousAddress: IPv4Address(bytes: clientIP))
    check(w.net.dhcpState == .rebooting, "rebooting")
    guard out.count == 1, let r = decodeDHCPFrame(out[0]) else { check(false, "one REQUEST"); return }
    check(r.dhcp.messageType == 3, "REQUEST")
    check(r.eth.dst == bcastMAC && r.ip.dst == bcastIP && r.ip.src == zeroIP, "broadcast from 0.0.0.0")
    check(Array(r.dhcp.raw[12..<16]) == zeroIP, "ciaddr is zero (RFC 2131 table 5)")
    check(r.dhcp.options[50] == clientIP, "requested address is the previous one")
    check(r.dhcp.options[54] == nil, "no server identifier")
    w.run(out, now: 10)
    check(w.net.dhcpState == .bound && w.net.lease?.address == IPv4Address(bytes: clientIP), "bound to the previous address")
    check(!w.sentKinds().contains("dhcp-1"), "no DISCOVER: \(w.sentKinds())")
    check(w.leases.count == 1, "onLease called")
}

test("INIT-REBOOT: a NAK (address no longer valid) falls back to discovery") {
    let w = World()
    w.run(w.net.startDHCP(now: 0, previousAddress: IPv4Address(bytes: farIP)), now: 0)
    let kinds = w.sentKinds()
    check(kinds.first == "dhcp-3" && kinds.contains("dhcp-1"), "REQUEST, NAK, then DISCOVER: \(kinds)")
    check(w.net.lease?.address == IPv4Address(bytes: clientIP), "fresh lease from discovery")
}

test("INIT-REBOOT: silence falls back to discovery after two requests") {
    let w = World()
    w.server.dropAll = true
    let first = w.net.startDHCP(now: 0, previousAddress: IPv4Address(bytes: clientIP))
    check(first.count == 1 && classify(first[0]) == "dhcp-3", "REQUEST at 0")
    check(w.net.tick(now: 1.49).isEmpty, "quiet before 1.5 s")
    let second = w.net.tick(now: 1.5)
    check(second.count == 1 && classify(second[0]) == "dhcp-3", "REQUEST again at 1.5 s")
    check(w.net.tick(now: 2.99).isEmpty, "quiet before 3 s")
    let third = w.net.tick(now: 3)
    check(third.count == 1 && classify(third[0]) == "dhcp-1" && w.net.dhcpState == .selecting, "DISCOVER at 3 s")
    let late = w.net.startDHCP(now: 4, previousAddress: IPv4Address(bytes: zeroIP))
    check(late.count == 1 && classify(late[0]) == "dhcp-1", "an unusable previous address means plain discovery")
}

// MARK: - Tests: renewal, rebinding, expiry

test("renewal at T1: unicast REQUEST to the server, resolved through ARP") {
    let w = World()
    w.acquire(now: 1000)
    check(w.net.dhcpState == .bound, "bound")
    w.sent.removeAll()
    check(w.net.tick(now: 2799.9).isEmpty && w.net.dhcpState == .bound, "nothing before T1")
    let first = w.net.tick(now: 2800)
    check(w.net.dhcpState == .renewing, "renewing at T1")
    check(first.count == 1 && classify(first[0]) == "arp-request", "server MAC unknown, so ARP first")
    check(w.net.queuedPacketCount == 1, "REQUEST queued behind ARP")
    w.run(first, now: 2800)
    let kinds = w.sentKinds()
    check(kinds == ["arp-request", "dhcp-3"], "ARP then unicast REQUEST: \(kinds)")
    // Look at the unicast REQUEST that went out after ARP resolved.
    // (run() logs only the client's frames, the REQUEST is the second one.)
    if w.sent.count >= 2, let r = decodeDHCPFrame(w.sent[1]) {
        check(r.eth.dst == gatewayMAC && r.eth.src == clientMAC, "unicast to the server MAC")
        check(r.ip.src == clientIP && r.ip.dst == gatewayIP, "client IP to server IP")
        check(r.ip.checksumOK && r.udp.checksumOK && r.udp.sport == 68 && r.udp.dport == 67, "headers")
        check(r.dhcp.messageType == 3, "REQUEST")
        check(r.dhcp.ciaddr == clientIP, "ciaddr holds the current address")
        check(r.dhcp.options[50] == nil && r.dhcp.options[54] == nil, "no requested IP or server id when renewing")
        check(r.dhcp.flags == 0, "no broadcast flag when renewing")
        check(r.dhcp.options[61] == [1] + clientMAC, "client identifier")
    } else {
        check(false, "decode the renewal REQUEST")
    }
    check(w.net.dhcpState == .bound, "bound again after the ACK")
    check(w.leases.count == 2, "onLease fired for the renewal")
    check(w.leases.last?.obtainedAt == 2800, "lease clock restarted")
    check(w.lostCount == 0, "lease never lost")
    check(w.net.tick(now: 2801).isEmpty, "quiet afterwards")
    check(w.net.tick(now: 4599).isEmpty && w.net.dhcpState == .bound, "next T1 is at 2800 + 1800")
    check(!w.net.tick(now: 4600).isEmpty && w.net.dhcpState == .renewing, "second renewal at the new T1")
}

test("renewal with a warm ARP cache sends the unicast REQUEST immediately") {
    let w = World()
    w.acquire(now: 1000)
    _ = w.net.receive(ethernet: eth(bcastMAC, gatewayMAC, 0x0806,
                                    buildARP(op: 2, sha: gatewayMAC, spa: gatewayIP, tha: gatewayMAC, tpa: gatewayIP)), now: 2790)
    let out = w.net.tick(now: 2800)
    check(out.count == 1 && classify(out[0]) == "dhcp-3", "REQUEST right away")
    check(out.first.flatMap(decodeDHCPFrame)?.eth.dst == gatewayMAC, "to the cached MAC")
}

test("no answer: renew retries, rebind at T2, expiry clears the lease and restarts discovery") {
    let w = World()
    w.acquire(now: 1000)           // T1 = 2800, T2 = 4150, expiry = 4600
    w.server.dropAll = true
    w.sent.removeAll()
    func dhcpFrames() -> [Decoded] { w.sent.compactMap(decodeDHCPFrame) }

    w.run(w.net.tick(now: 2800), now: 2800)
    check(w.net.dhcpState == .renewing, "renewing")
    check(dhcpFrames().count == 1 && dhcpFrames()[0].eth.dst == gatewayMAC, "first unicast REQUEST")

    // Retry after half the time left to T2 (675 s), then 337.5 s, ...
    w.run(w.net.tick(now: 3474.9), now: 3474.9)
    check(dhcpFrames().count == 1, "no retry before 3475")
    w.run(w.net.tick(now: 3475), now: 3475)
    check(dhcpFrames().count == 2 && dhcpFrames()[1].eth.dst == gatewayMAC, "second unicast REQUEST at 3475")
    w.run(w.net.tick(now: 3812.4), now: 3812.4)
    check(dhcpFrames().count == 2, "no retry before 3812.5")
    w.run(w.net.tick(now: 3812.5), now: 3812.5)
    check(dhcpFrames().count == 3, "third unicast REQUEST at 3812.5")

    // At T2 the client broadcasts.
    let before = dhcpFrames().count
    w.run(w.net.tick(now: 4150), now: 4150)
    check(w.net.dhcpState == .rebinding, "rebinding at T2")
    let rebind = dhcpFrames()
    check(rebind.count == before + 1, "one REQUEST at T2")
    if let r = rebind.last {
        check(r.eth.dst == bcastMAC && r.ip.dst == bcastIP, "rebinding REQUEST is broadcast")
        check(r.ip.src == clientIP && r.dhcp.ciaddr == clientIP, "source address and ciaddr are the leased address")
        check(r.dhcp.options[50] == nil && r.dhcp.options[54] == nil, "no requested IP or server id when rebinding")
        check(r.ip.checksumOK && r.udp.checksumOK, "checksums")
    }
    // Retry in rebinding after half the time left (225 s).
    w.run(w.net.tick(now: 4374.9), now: 4374.9)
    check(dhcpFrames().count == before + 1, "quiet before 4375")
    w.run(w.net.tick(now: 4375), now: 4375)
    check(dhcpFrames().count == before + 2, "rebind retry at 4375")

    // Expiry.
    _ = w.net.tick(now: 4599.9)
    check(w.net.lease != nil, "lease still held just before expiry")
    let out = w.net.tick(now: 4600)
    check(w.net.lease == nil, "lease cleared at expiry")
    check(w.lostCount == 1, "onLeaseLost called")
    check(w.net.dhcpState == .selecting, "discovery restarted")
    check(out.count == 1 && classify(out[0]) == "dhcp-1", "DISCOVER emitted")
    if let d = out.first.flatMap(decodeDHCPFrame) {
        check(d.ip.src == zeroIP && d.eth.dst == bcastMAC, "DISCOVER from 0.0.0.0 to broadcast")
    }
    check(w.net.ping(target: IPv4Address(bytes: peerIP), seq: 1, now: 4601).isEmpty, "no pings without a lease")
}

test("renewal answered by the server after T2 moves to rebinding and succeeds") {
    let w = World()
    w.acquire(now: 0)                  // T1 = 1800, T2 = 3150
    w.server.dropAll = true
    w.run(w.net.tick(now: 1800), now: 1800)
    w.server.dropAll = false
    w.run(w.net.tick(now: 3150), now: 3150)   // jump straight to T2, the server answers the broadcast
    check(w.net.dhcpState == .bound, "bound again after rebinding")
    check(w.leases.count == 2 && w.leases.last?.obtainedAt == 3150, "new lease obtained at T2")
}

test("tick jumps: bound straight to rebinding, and straight past expiry") {
    let a = World()
    a.acquire(now: 0)
    a.server.dropAll = true
    a.run(a.net.tick(now: 3200), now: 3200)
    check(a.net.dhcpState == .rebinding, "rebinding when T2 already passed")
    let b = World()
    b.acquire(now: 0)
    let out = b.net.tick(now: 10_000)
    check(b.net.lease == nil && out.count == 1 && classify(out[0]) == "dhcp-1", "expired and rediscovering in one tick")
    check(b.lostCount == 1, "onLeaseLost")
}

test("NAK while renewing drops the lease and rediscovers") {
    let w = World()
    w.acquire(now: 0)
    w.server.nakNext = true
    let ticked = w.net.tick(now: 1800)
    w.run(ticked, now: 1800)                      // ARP, then REQUEST, then NAK, then DISCOVER, OFFER...
    let kinds = w.sentKinds()
    check(kinds.contains("dhcp-1"), "a DISCOVER followed the NAK: \(kinds)")
    check(w.lostCount == 1, "onLeaseLost called")
    check(w.net.lease?.address == IPv4Address(bytes: clientIP), "re-acquired")
    check(w.leases.count == 2, "onLease fired for the new lease")
}

test("infinite lease never renews or expires") {
    let w = World()
    w.server.leaseTime = UInt32.max
    w.acquire(now: 0)
    check(w.net.lease?.isInfinite == true, "infinite")
    check(w.net.tick(now: 1e9).isEmpty && w.net.dhcpState == .bound && w.net.lease != nil, "stays bound")
}

test("DHCP replies are ignored when bound or idle") {
    let w = World()
    let idleNet = HostNet(mac: clientMAC, random: seededRandom(1))
    let discover = w.net.startDHCP(now: 0)[0]
    let offer = w.server.handle(discover)[0]
    check(idleNet.receive(ethernet: offer, now: 0).isEmpty, "idle host ignores an OFFER")
    w.run([discover], now: 0)
    check(w.net.dhcpState == .bound, "bound")
    check(w.net.receive(ethernet: offer, now: 1).isEmpty, "bound host ignores a stale OFFER")
}

// MARK: - Tests: ARP

test("ARP: answers requests for our address only once there is a lease") {
    let w = World()
    let request = eth(bcastMAC, gatewayMAC, 0x0806, buildARP(op: 1, sha: gatewayMAC, spa: gatewayIP, tha: zeroMAC, tpa: clientIP))
    check(w.net.receive(ethernet: request, now: 0).isEmpty, "no answer before DHCP")
    w.acquire(now: 1)
    let out = w.net.receive(ethernet: request, now: 2)
    check(out.count == 1, "one reply")
    if let e = out.first.flatMap(parseEth) {
        check(e.dst == gatewayMAC && e.src == clientMAC && e.type == 0x0806, "unicast ARP frame to the requester")
        let p = e.payload
        check(p.count == 28, "ARP packet is 28 bytes")
        if p.count == 28 {
            check(u16(p, 0) == 1 && u16(p, 2) == 0x0800 && p[4] == 6 && p[5] == 4, "htype, ptype, hlen, plen")
            check(u16(p, 6) == 2, "opcode reply")
            check(Array(p[8..<14]) == clientMAC && Array(p[14..<18]) == clientIP, "sender is us")
            check(Array(p[18..<24]) == gatewayMAC && Array(p[24..<28]) == gatewayIP, "target is the requester")
        }
    } else {
        check(false, "reply decodes")
    }
    let other = eth(bcastMAC, gatewayMAC, 0x0806, buildARP(op: 1, sha: gatewayMAC, spa: gatewayIP, tha: zeroMAC, tpa: peerIP))
    check(w.net.receive(ethernet: other, now: 3).isEmpty, "requests for other hosts are not answered")
    check(w.net.arpLookup(IPv4Address(bytes: gatewayIP), now: 3) == gatewayMAC, "requester learned from a request aimed at us")
    // An address probe (sender 0.0.0.0) is answered but not cached.
    let probe = eth(bcastMAC, peerMAC, 0x0806, buildARP(op: 1, sha: peerMAC, spa: zeroIP, tha: zeroMAC, tpa: clientIP))
    let probeReply = w.net.receive(ethernet: probe, now: 4)
    check(probeReply.count == 1 && parseEth(probeReply[0])?.dst == peerMAC, "probe answered to its MAC")
    check(w.net.arpLookup(IPv4Address(0, 0, 0, 0), now: 4) == nil, "0.0.0.0 never cached")
}

test("ARP cache: gratuitous replies update it, entries expire after 60 seconds") {
    let w = World()
    w.acquire(now: 0)
    let gw = IPv4Address(bytes: gatewayIP)
    check(w.net.arpLookup(gw, now: 1) == nil, "empty cache")
    let grat = eth(bcastMAC, gatewayMAC, 0x0806, buildARP(op: 2, sha: gatewayMAC, spa: gatewayIP, tha: gatewayMAC, tpa: gatewayIP))
    check(w.net.receive(ethernet: grat, now: 10).isEmpty, "gratuitous reply produces no traffic")
    check(w.net.arpLookup(gw, now: 10) == gatewayMAC, "cached")
    check(w.net.arpLookup(gw, now: 69.9) == gatewayMAC, "still valid at 59.9 s")
    check(w.net.arpLookup(gw, now: 70) == nil, "expired at 60 s")
    // The gateway changes MAC and says so.
    let newMAC: [UInt8] = [0x02, 0xdd, 0xdd, 0xdd, 0xdd, 0x02]
    _ = w.net.receive(ethernet: eth(bcastMAC, newMAC, 0x0806, buildARP(op: 2, sha: newMAC, spa: gatewayIP, tha: newMAC, tpa: gatewayIP)), now: 100)
    check(w.net.arpLookup(gw, now: 100) == newMAC, "updated MAC")
    // Refreshing restarts the 60 s clock.
    _ = w.net.receive(ethernet: eth(bcastMAC, newMAC, 0x0806, buildARP(op: 2, sha: newMAC, spa: gatewayIP, tha: newMAC, tpa: gatewayIP)), now: 150)
    check(w.net.arpLookup(gw, now: 209) == newMAC && w.net.arpLookup(gw, now: 210) == nil, "refresh extends the lifetime")
    // tick prunes expired entries without producing traffic.
    check(w.net.tick(now: 500).isEmpty, "tick after expiry is quiet")
}

test("ARP input filtering: off-subnet senders, bogus MACs, malformed packets") {
    let w = World()
    w.acquire(now: 0)
    let far = IPv4Address(bytes: farIP)
    _ = w.net.receive(ethernet: eth(bcastMAC, peerMAC, 0x0806, buildARP(op: 2, sha: peerMAC, spa: farIP, tha: peerMAC, tpa: farIP)), now: 1)
    check(w.net.arpLookup(far, now: 1) == nil, "reply from an off-subnet address ignored")
    _ = w.net.receive(ethernet: eth(bcastMAC, peerMAC, 0x0806, buildARP(op: 2, sha: bcastMAC, spa: peerIP, tha: peerMAC, tpa: clientIP)), now: 1)
    _ = w.net.receive(ethernet: eth(bcastMAC, peerMAC, 0x0806, buildARP(op: 2, sha: zeroMAC, spa: peerIP, tha: peerMAC, tpa: clientIP)), now: 1)
    _ = w.net.receive(ethernet: eth(bcastMAC, peerMAC, 0x0806, buildARP(op: 2, sha: [0x01, 0, 0x5e, 0, 0, 1], spa: peerIP, tha: peerMAC, tpa: clientIP)), now: 1)
    _ = w.net.receive(ethernet: eth(bcastMAC, peerMAC, 0x0806, buildARP(op: 2, sha: clientMAC, spa: peerIP, tha: peerMAC, tpa: clientIP)), now: 1)
    check(w.net.arpLookup(IPv4Address(bytes: peerIP), now: 1) == nil, "broadcast, zero, multicast and our own MAC rejected as sender")
    // Somebody claiming our own address is not cached.
    _ = w.net.receive(ethernet: eth(bcastMAC, peerMAC, 0x0806, buildARP(op: 2, sha: peerMAC, spa: clientIP, tha: peerMAC, tpa: clientIP)), now: 1)
    check(w.net.arpLookup(IPv4Address(bytes: clientIP), now: 1) == nil, "own address not cached")
    // A request that is not aimed at us does not create an entry.
    _ = w.net.receive(ethernet: eth(bcastMAC, peerMAC, 0x0806, buildARP(op: 1, sha: peerMAC, spa: peerIP, tha: zeroMAC, tpa: silentIP)), now: 1)
    check(w.net.arpLookup(IPv4Address(bytes: peerIP), now: 1) == nil, "overheard request does not create an entry")
    // Malformed packets.
    var bad = buildARP(op: 1, sha: peerMAC, spa: peerIP, tha: zeroMAC, tpa: clientIP)
    for (name, mutate) in [("htype", { (p: inout [UInt8]) in p[1] = 6 }), ("ptype", { (p: inout [UInt8]) in p[2] = 0x86 }),
                           ("hlen", { (p: inout [UInt8]) in p[4] = 8 }), ("plen", { (p: inout [UInt8]) in p[5] = 16 }),
                           ("opcode", { (p: inout [UInt8]) in p[7] = 9 })] as [(String, (inout [UInt8]) -> Void)] {
        mutate(&bad)
        check(w.net.receive(ethernet: eth(bcastMAC, peerMAC, 0x0806, bad), now: 1).isEmpty, "bad \(name) ignored")
        bad = buildARP(op: 1, sha: peerMAC, spa: peerIP, tha: zeroMAC, tpa: clientIP)
    }
    for n in 0..<28 {
        check(w.net.receive(ethernet: eth(bcastMAC, peerMAC, 0x0806, Array(bad[0..<n])), now: 1).isEmpty, "truncated to \(n) bytes ignored")
    }
    check(w.net.receive(ethernet: eth(bcastMAC, peerMAC, 0x0806, bad + [0, 0, 0, 0]), now: 1).count == 1, "Ethernet padding after the ARP packet is fine")
}

test("ARP resolution, queued ping and reply round trip (on-link peer)") {
    let w = World()
    w.acquire(now: 100)
    let peerAddr = IPv4Address(bytes: peerIP)
    let frames = w.net.ping(target: peerAddr, seq: 7, now: 200)
    check(frames.count == 1 && classify(frames[0]) == "arp-request", "ARP request first")
    if let e = frames.first.flatMap(parseEth), e.payload.count == 28 {
        check(e.dst == bcastMAC && e.src == clientMAC && e.type == 0x0806, "broadcast ARP frame")
        check(u16(e.payload, 6) == 1, "opcode request")
        check(Array(e.payload[8..<14]) == clientMAC && Array(e.payload[14..<18]) == clientIP, "sender")
        check(Array(e.payload[18..<24]) == zeroMAC && Array(e.payload[24..<28]) == peerIP, "target is the peer itself (on-link)")
    } else {
        check(false, "ARP request decodes")
    }
    check(w.net.queuedPacketCount == 1, "echo request queued")
    let reply = w.peer.handle(frames[0])
    check(reply.count == 1, "peer answers ARP")
    let out = w.net.receive(ethernet: reply[0], now: 200.01)
    check(out.count == 1 && classify(out[0]) == "icmp-8", "queued echo request released")
    check(w.net.queuedPacketCount == 0, "queue empty")
    if let e = out.first.flatMap(parseEth), let ip = parseIP(e.payload), ip.payload.count >= 8 {
        check(e.dst == peerMAC && e.src == clientMAC, "unicast to the peer MAC")
        check(ip.src == clientIP && ip.dst == peerIP && ip.proto == 1 && ip.ttl > 0, "IPv4 header")
        check(ip.checksumOK, "IPv4 checksum")
        check(refChecksum(ip.payload) == 0, "ICMP checksum")
        check(ip.payload[0] == 8 && ip.payload[1] == 0, "echo request")
        check(u16(ip.payload, 4) == Int(w.net.pingIdentifier), "identifier is the MAC derived one")
        check(u16(ip.payload, 6) == 7, "sequence number")
        check(ip.payload.count == 8 + 32, "32 byte payload")
    } else {
        check(false, "echo request decodes")
    }
    let echoReply = w.peer.handle(out[0])
    check(echoReply.count == 1, "peer answers the ping")
    check(w.net.receive(ethernet: echoReply[0], now: 200.05).isEmpty, "no traffic in response to the reply")
    check(w.pingReplies.count == 1, "onPingReply fired once")
    if let r = w.pingReplies.first {
        check(r.from == peerAddr && r.seq == 7, "reply source and sequence")
        check(abs(r.rtt - 0.04) < 1e-6, "RTT is measured from the moment the echo request was released: \(r.rtt)")
    }
    check(w.net.receive(ethernet: echoReply[0], now: 200.06).isEmpty && w.pingReplies.count == 1, "duplicate reply ignored")
    // The second ping uses the cache.
    let again = w.net.ping(target: peerAddr, seq: 8, now: 201)
    check(again.count == 1 && classify(again[0]) == "icmp-8", "cache hit sends the echo directly")
    check(w.net.arpLookup(peerAddr, now: 200.01 + 59.9) != nil && w.net.arpLookup(peerAddr, now: 200.01 + 60.0) == nil, "60 s expiry")
    let late = w.net.ping(target: peerAddr, seq: 9, now: 270)
    check(late.count == 1 && classify(late[0]) == "arp-request", "re-resolves after expiry")
}

test("ping an off-link host resolves the gateway and addresses the packet to the target") {
    let w = World()
    w.acquire(now: 0)
    let far = IPv4Address(bytes: farIP)
    let arp = w.net.ping(target: far, seq: 1, now: 10)
    check(arp.count == 1 && classify(arp[0]) == "arp-request", "ARP request")
    if let e = arp.first.flatMap(parseEth), e.payload.count == 28 {
        check(Array(e.payload[24..<28]) == gatewayIP, "ARP is for the gateway")
    }
    w.run(arp, now: 10.01)
    check(w.pingReplies.count == 1 && w.pingReplies[0].from == far && w.pingReplies[0].seq == 1, "reply from the far host")
    let echoFrames = w.sent.filter { classify($0) == "icmp-8" }
    check(echoFrames.count == 1, "one echo request on the wire")
    if let e = echoFrames.first.flatMap(parseEth), let ip = parseIP(e.payload) {
        check(e.dst == gatewayMAC, "Ethernet destination is the gateway")
        check(ip.dst == farIP, "IP destination is the far host")
    }
    check(w.gateway.badChecksums == 0, "gateway saw valid checksums")
}

test("ping refuses nonsense targets and pings only count when the source matches") {
    let w = World()
    check(w.net.ping(target: IPv4Address(bytes: peerIP), seq: 1, now: 0).isEmpty, "no lease, no ping")
    w.acquire(now: 0)
    check(w.net.ping(target: IPv4Address(bytes: clientIP), seq: 1, now: 1).isEmpty, "ping to self ignored")
    check(w.net.ping(target: .unspecified, seq: 1, now: 1).isEmpty, "ping to 0.0.0.0 ignored")
    // Learn the peer, ping it, and answer from the wrong address.
    _ = w.net.receive(ethernet: eth(bcastMAC, peerMAC, 0x0806, buildARP(op: 2, sha: peerMAC, spa: peerIP, tha: peerMAC, tpa: peerIP)), now: 1)
    let out = w.net.ping(target: IPv4Address(bytes: peerIP), seq: 5, now: 2)
    check(out.count == 1, "echo sent")
    let id = Int(w.net.pingIdentifier)
    let wrongSource = icmpFrame(dstMAC: clientMAC, srcMAC: peerMAC, src: silentIP, dst: clientIP, type: 0, id: id, seq: 5, payload: seqBytes(32))
    _ = w.net.receive(ethernet: wrongSource, now: 2.1)
    let wrongSeq = icmpFrame(dstMAC: clientMAC, srcMAC: peerMAC, src: peerIP, dst: clientIP, type: 0, id: id, seq: 6, payload: seqBytes(32))
    _ = w.net.receive(ethernet: wrongSeq, now: 2.1)
    check(w.pingReplies.isEmpty, "wrong source or sequence is not a reply")
    check(w.ipPackets.isEmpty, "replies carrying our identifier are not handed upward either")
    let other = icmpFrame(dstMAC: clientMAC, srcMAC: peerMAC, src: peerIP, dst: clientIP, type: 0, id: id ^ 0x1111, seq: 5, payload: seqBytes(32))
    _ = w.net.receive(ethernet: other, now: 2.1)
    check(w.ipPackets.count == 1 && w.pingReplies.isEmpty, "a foreign echo reply goes to onIPPacket")
    let good = icmpFrame(dstMAC: clientMAC, srcMAC: peerMAC, src: peerIP, dst: clientIP, type: 0, id: id, seq: 5, payload: seqBytes(32))
    _ = w.net.receive(ethernet: good, now: 2.25)
    check(w.pingReplies.count == 1 && abs(w.pingReplies[0].rtt - 0.25) < 1e-9, "the real reply counts")
    // Records are pruned by tick.
    _ = w.net.ping(target: IPv4Address(bytes: peerIP), seq: 6, now: 3)
    _ = w.net.tick(now: 100)
    let late = icmpFrame(dstMAC: clientMAC, srcMAC: peerMAC, src: peerIP, dst: clientIP, type: 0, id: id, seq: 6, payload: seqBytes(32))
    _ = w.net.receive(ethernet: late, now: 100.1)
    check(w.pingReplies.count == 1, "a reply long after the record was pruned is ignored")
    check(HostNet(mac: clientMAC).pingIdentifier == 0x6477, "identifier folds the MAC")
    check(HostNet(mac: peerMAC).pingIdentifier != HostNet(mac: clientMAC).pingIdentifier, "different MACs, different identifiers")
}

test("ARP retries every second, gives up and drops queued packets after 3 seconds") {
    let w = World()
    w.acquire(now: 2990)
    let target = IPv4Address(bytes: silentIP)
    let first = w.net.ping(target: target, seq: 1, now: 3000)
    check(first.count == 1 && classify(first[0]) == "arp-request", "first request")
    check(w.net.tick(now: 3000.5).isEmpty, "no retry before 1 s")
    let second = w.net.tick(now: 3001)
    check(second.count == 1 && classify(second[0]) == "arp-request", "retry at 1 s")
    check(w.net.tick(now: 3001.5).isEmpty, "quiet")
    let third = w.net.tick(now: 3002)
    check(third.count == 1 && classify(third[0]) == "arp-request", "retry at 2 s")
    check(w.net.tick(now: 3002.9).isEmpty && w.net.queuedPacketCount == 1, "packet still queued at 2.9 s")
    check(w.net.tick(now: 3003).isEmpty && w.net.queuedPacketCount == 0, "dropped at 3 s, no fourth request")
    check(w.net.tick(now: 3010).isEmpty, "nothing more")
    // A late ARP reply finds nothing to flush.
    let late = w.net.receive(ethernet: eth(clientMAC, silentMAC, 0x0806, buildARP(op: 2, sha: silentMAC, spa: silentIP, tha: clientMAC, tpa: clientIP)), now: 3011)
    check(late.isEmpty, "nothing to flush")
    // A fresh send starts over.
    let again = w.net.ping(target: IPv4Address(bytes: ipb("192.0.2.98")), seq: 2, now: 3020)
    check(again.count == 1 && classify(again[0]) == "arp-request", "new resolution starts cleanly")
}

test("queue limits: 32 packets, oldest dropped, and 3 second lifetime") {
    let w = World()
    w.acquire(now: 0)
    let silent = IPv4Address(bytes: silentIP)
    var packets: [[UInt8]] = []
    var firstOut: [[UInt8]] = []
    for i in 0..<40 {
        let udp = buildUDP(src: clientIP, dst: silentIP, sport: 1000, dport: 2000, payload: [UInt8(i)])
        let packet = buildIP(src: clientIP, dst: silentIP, proto: 17, payload: udp, id: 1000 + i)
        packets.append(packet)
        let out = w.net.send(ipPacket: packet, now: 5)
        if i == 0 { firstOut = out } else { check(out.isEmpty, "packet \(i) queued silently") }
    }
    check(firstOut.count == 1 && classify(firstOut[0]) == "arp-request", "one ARP request for the whole burst")
    check(w.net.queuedPacketCount == 32, "queue holds 32 packets")
    let reply = eth(clientMAC, silentMAC, 0x0806, buildARP(op: 2, sha: silentMAC, spa: silentIP, tha: clientMAC, tpa: clientIP))
    let flushed = w.net.receive(ethernet: reply, now: 5.5)
    check(flushed.count == 32, "32 frames released")
    var inOrder = true
    for (i, f) in flushed.enumerated() {
        guard let e = parseEth(f) else { inOrder = false; continue }
        if e.dst != silentMAC || e.payload != packets[8 + i] { inOrder = false }
    }
    check(inOrder, "the newest 32 packets, untouched, in order, to the resolved MAC")
    check(w.net.arpLookup(silent, now: 5.5) == silentMAC, "cached")

    // Lifetime: queue one packet at t=0, one at t=2, resolve at 3.5.
    let v = World()
    v.acquire(now: 0)
    func packet(_ i: Int) -> [UInt8] {
        buildIP(src: clientIP, dst: silentIP, proto: 17, payload: buildUDP(src: clientIP, dst: silentIP, sport: 1, dport: 2, payload: [UInt8(i)]), id: 2000 + i)
    }
    _ = v.net.send(ipPacket: packet(1), now: 0)
    _ = v.net.send(ipPacket: packet(2), now: 2)
    _ = v.net.tick(now: 1)
    _ = v.net.tick(now: 2)
    check(v.net.tick(now: 3.0).isEmpty && v.net.queuedPacketCount == 1, "the first packet expired at 3.0 s, the second stays")
    let left = v.net.receive(ethernet: reply, now: 3.5)
    check(left.count == 1 && parseEth(left[0]).flatMap { parseIP($0.payload) }?.id == 2002, "only the unexpired packet is released")
    // A new packet while attempts are exhausted restarts resolution.
    let u = World()
    u.acquire(now: 0)
    _ = u.net.send(ipPacket: packet(1), now: 0)
    _ = u.net.tick(now: 1)
    _ = u.net.tick(now: 2)
    let restart = u.net.send(ipPacket: packet(3), now: 2.5)
    check(restart.isEmpty, "within the retry interval, no extra request")
    let restart2 = u.net.send(ipPacket: packet(4), now: 3.1)
    check(u.net.queuedPacketCount == 2, "old packet expired, two queued")
    check(restart2.count == 1 && classify(restart2[0]) == "arp-request", "a new packet after exhausted attempts triggers a fresh request")
}

test("ARP cache and ping records stay bounded") {
    let w = World()
    w.acquire(now: 0)
    // 150 neighbours announce themselves, one every 10 ms. The cache evicts the oldest entries.
    var present = 0
    for i in 0..<150 {
        let last = UInt8(2 + i)
        let hostMAC: [UInt8] = [0x02, 0xee, 0, 0, 0, last]
        let hostIP: [UInt8] = [192, 0, 2, last == 50 ? 200 : last]   // skip our own address
        _ = w.net.receive(ethernet: eth(bcastMAC, hostMAC, 0x0806, buildARP(op: 2, sha: hostMAC, spa: hostIP, tha: hostMAC, tpa: hostIP)), now: Double(i) * 0.01)
    }
    for last in 2..<152 {
        let hostIP: [UInt8] = [192, 0, 2, UInt8(last) == 50 ? 200 : UInt8(last)]
        if w.net.arpLookup(IPv4Address(bytes: hostIP), now: 1.6) != nil { present += 1 }
    }
    check(present == HostNet.arpCacheLimit, "cache holds at most \(HostNet.arpCacheLimit) entries, has \(present)")
    check(w.net.arpLookup(IPv4Address(192, 0, 2, 151), now: 1.6) != nil, "the newest entry survived")
    check(w.net.arpLookup(IPv4Address(192, 0, 2, 2), now: 1.6) == nil, "the oldest entry was evicted")

    // Ping records: only the newest 64 outstanding pings can be matched.
    let v = World()
    v.acquire(now: 0)
    _ = v.net.receive(ethernet: eth(bcastMAC, peerMAC, 0x0806, buildARP(op: 2, sha: peerMAC, spa: peerIP, tha: peerMAC, tpa: peerIP)), now: 1)
    for seq in 0..<100 { _ = v.net.ping(target: IPv4Address(bytes: peerIP), seq: UInt16(seq), now: 2 + Double(seq) * 0.001) }
    let id = Int(v.net.pingIdentifier)
    for seq in [0, 99] {
        let reply = icmpFrame(dstMAC: clientMAC, srcMAC: peerMAC, src: peerIP, dst: clientIP, type: 0, id: id, seq: seq, payload: seqBytes(32))
        _ = v.net.receive(ethernet: reply, now: 3)
    }
    check(v.pingReplies.count == 1 && v.pingReplies[0].seq == 99, "the oldest record was dropped, the newest still matches")
}

test("callbacks may re-enter the stack") {
    let w = World()
    var reentrant: [[UInt8]] = []
    w.net.onLease = { [unowned w] lease in
        w.leases.append(lease)
        reentrant = w.net.ping(target: IPv4Address(bytes: peerIP), seq: 1, now: 0.5)
    }
    w.acquire(now: 0)
    check(w.net.lease != nil, "lease set")
    check(reentrant.count == 1 && classify(reentrant[0]) == "arp-request", "ping from inside onLease works")
    check(w.net.queuedPacketCount == 1, "and its packet is queued")
}

test("ACK validation: wrong server and unusable address are ignored, second OFFER ignored") {
    let w = World()
    let discover = w.net.startDHCP(now: 0)[0]
    let offer = w.server.handle(discover)[0]
    let request = w.net.receive(ethernet: offer, now: 0)[0]
    guard let requestDecoded = decodeDHCPFrame(request) else { check(false, "decode REQUEST"); return }
    check(w.net.receive(ethernet: offer, now: 0.1).isEmpty, "a second OFFER in the requesting state is ignored")
    // An ACK from a server other than the one we asked.
    let other = TestDHCPServer()
    other.ip = ipb("192.0.2.2")
    other.mac = silentMAC
    let foreignAck = other.reply(5, to: requestDecoded)
    check(w.net.receive(ethernet: foreignAck, now: 0.2).isEmpty && w.net.lease == nil, "ACK from another server ignored")
    // An ACK without a usable address.
    let badAddr = TestDHCPServer()
    badAddr.offerIP = zeroIP
    let zeroAck = badAddr.reply(5, to: requestDecoded)
    check(w.net.receive(ethernet: zeroAck, now: 0.3).isEmpty && w.net.lease == nil, "ACK for 0.0.0.0 ignored")
    check(w.net.dhcpState == .requesting, "still waiting for a proper ACK")
    let ack = w.server.handle(request)[0]
    _ = w.net.receive(ethernet: ack, now: 0.4)
    check(w.net.dhcpState == .bound && w.leases.count == 1, "the real ACK completes")
}

// MARK: - Tests: send(ipPacket:)

test("send(ipPacket:) pass-through, broadcast, multicast and rejection of junk") {
    let w = World()
    let udpOut = { (dst: [UInt8]) -> [UInt8] in
        buildIP(src: clientIP, dst: dst, proto: 17, payload: buildUDP(src: clientIP, dst: dst, sport: 1, dport: 2, payload: [9, 9]))
    }
    check(w.net.send(ipPacket: udpOut(peerIP), now: 0).isEmpty, "no lease, no unicast")
    let dhcpLike = udpOut(bcastIP)
    let bc = w.net.send(ipPacket: dhcpLike, now: 0)
    check(bc.count == 1 && parseEth(bc[0])?.dst == bcastMAC && parseEth(bc[0])?.payload == dhcpLike, "limited broadcast works without a lease")
    w.acquire(now: 1)
    let sub = w.net.send(ipPacket: udpOut(subnetBroadcastIP), now: 2)
    check(sub.count == 1 && parseEth(sub[0])?.dst == bcastMAC, "subnet broadcast uses the broadcast MAC")
    let mc = w.net.send(ipPacket: udpOut(ipb("224.0.0.251")), now: 2)
    check(mc.count == 1 && parseEth(mc[0])?.dst == [0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb], "multicast maps to 01:00:5e")
    let mc2 = w.net.send(ipPacket: udpOut(ipb("239.129.2.3")), now: 2)
    check(mc2.count == 1 && parseEth(mc2[0])?.dst == [0x01, 0x00, 0x5e, 0x01, 0x02, 0x03], "the top multicast address bit is dropped")
    _ = w.net.receive(ethernet: eth(bcastMAC, gatewayMAC, 0x0806, buildARP(op: 2, sha: gatewayMAC, spa: gatewayIP, tha: gatewayMAC, tpa: gatewayIP)), now: 3)
    let far = udpOut(farIP)
    let viaGateway = w.net.send(ipPacket: far, now: 4)
    check(viaGateway.count == 1 && parseEth(viaGateway[0])?.dst == gatewayMAC && parseEth(viaGateway[0])?.payload == far, "off-link goes to the gateway untouched")
    check(parseEth(viaGateway[0])?.type == 0x0800 && parseEth(viaGateway[0])?.src == clientMAC, "Ethernet header")
    // Junk is dropped.
    check(w.net.send(ipPacket: [], now: 5).isEmpty, "empty")
    check(w.net.send(ipPacket: [UInt8](repeating: 0, count: 19), now: 5).isEmpty, "shorter than an IPv4 header")
    var v6 = far
    v6[0] = 0x65
    check(w.net.send(ipPacket: v6, now: 5).isEmpty, "wrong version")
    var shortIHL = far
    shortIHL[0] = 0x44
    check(w.net.send(ipPacket: shortIHL, now: 5).isEmpty, "IHL below 5")
    check(w.net.send(ipPacket: Array(far.dropLast()), now: 5).isEmpty, "truncated packet (total length exceeds the buffer)")
    check(w.net.send(ipPacket: udpOut(zeroIP), now: 5).isEmpty, "destination 0.0.0.0")
    // Trailing bytes beyond the total length are trimmed.
    let padded = w.net.send(ipPacket: far + [0, 0, 0], now: 5)
    check(padded.count == 1 && parseEth(padded[0])?.payload == far, "trailing bytes trimmed")
    // A packet without a checksum (offloaded by the upper layer) is passed through, not validated.
    var zeroSum = far
    zeroSum[10] = 0
    zeroSum[11] = 0
    check(w.net.send(ipPacket: zeroSum, now: 5).count == 1, "outgoing checksum is not verified")
}

test("destination without a router: off-link traffic is dropped") {
    let w = World()
    w.server.routers = []
    w.acquire(now: 0)
    check(w.net.lease?.router == nil, "no router")
    check(w.net.ping(target: IPv4Address(bytes: farIP), seq: 1, now: 1).isEmpty, "nowhere to send the ping")
    check(w.net.ping(target: IPv4Address(bytes: peerIP), seq: 1, now: 1).count == 1, "on-link still works")
}

// MARK: - Tests: ICMP and IPv4 input

test("incoming echo request is answered") {
    let w = World()
    w.acquire(now: 0)
    for size in [0, 1, 32, 33, 56, 1000] {
        let payload = seqBytes(size)
        let request = icmpFrame(dstMAC: clientMAC, srcMAC: gatewayMAC, src: farIP, dst: clientIP, type: 8, id: 0xbeef, seq: 3, payload: payload)
        let out = w.net.receive(ethernet: request, now: 5)
        check(out.count == 1, "one reply for payload size \(size)")
        guard let e = out.first.flatMap(parseEth), let ip = parseIP(e.payload) else { check(false, "decode reply"); continue }
        check(e.dst == gatewayMAC && e.src == clientMAC && e.type == 0x0800, "sent back to the frame source")
        check(ip.src == clientIP && ip.dst == farIP && ip.proto == 1, "addresses swapped")
        check(ip.ttl > 0 && ip.checksumOK && ip.version == 4 && ip.ihl == 20, "IPv4 header")
        check(ip.total == 20 + 8 + size && out[0].count == 14 + ip.total, "length")
        check(ip.payload.count >= 8 && ip.payload[0] == 0 && ip.payload[1] == 0, "echo reply type and code")
        check(refChecksum(ip.payload) == 0, "ICMP checksum")
        if ip.payload.count >= 8 {
            check(u16(ip.payload, 4) == 0xbeef && u16(ip.payload, 6) == 3, "identifier and sequence copied")
            check(Array(ip.payload[8...]) == payload, "payload copied")
        }
    }
    check(w.ipPackets.isEmpty, "echo requests are consumed internally")
}

test("echo request edge cases: broadcast, no lease, bad checksums, wrong code, truncation") {
    let w0 = World()
    let early = icmpFrame(dstMAC: clientMAC, srcMAC: gatewayMAC, src: farIP, dst: clientIP, type: 8, id: 1, seq: 1, payload: seqBytes(8))
    check(w0.net.receive(ethernet: early, now: 0).isEmpty, "no reply without a lease")

    let w = World()
    w.acquire(now: 0)
    let toBroadcast = icmpFrame(dstMAC: bcastMAC, srcMAC: gatewayMAC, src: gatewayIP, dst: subnetBroadcastIP, type: 8, id: 1, seq: 1, payload: seqBytes(8))
    check(w.net.receive(ethernet: toBroadcast, now: 1).isEmpty, "broadcast pings are not answered")
    let toLimited = icmpFrame(dstMAC: bcastMAC, srcMAC: gatewayMAC, src: gatewayIP, dst: bcastIP, type: 8, id: 1, seq: 1, payload: seqBytes(8))
    check(w.net.receive(ethernet: toLimited, now: 1).isEmpty, "limited broadcast pings are not answered")
    let good = icmpFrame(dstMAC: clientMAC, srcMAC: gatewayMAC, src: gatewayIP, dst: clientIP, type: 8, id: 1, seq: 1, payload: seqBytes(8))
    check(w.net.receive(ethernet: good, now: 1).count == 1, "control: the unmodified request is answered")
    var badICMP = good
    badICMP[14 + 20 + 9] ^= 0x01
    check(w.net.receive(ethernet: badICMP, now: 1).isEmpty, "corrupted ICMP checksum rejected")
    var badIP = good
    badIP[14 + 8] ^= 0x01
    check(w.net.receive(ethernet: badIP, now: 1).isEmpty, "corrupted IP header checksum rejected")
    var badCode = good
    badCode[14 + 20 + 1] = 3
    badCode = rebuildChecksums(badCode)
    check(w.net.receive(ethernet: badCode, now: 1).isEmpty, "echo request with a non zero code ignored")
    for n in 0..<(good.count) {
        check(w.net.receive(ethernet: Array(good[0..<n]), now: 1).isEmpty, "truncated to \(n) bytes produces nothing")
    }
    check(w.ipPackets.isEmpty, "nothing leaked upward")
}

test("IPv4 input: addressing, header validation, fragments, padding and protocols") {
    let w = World()
    w.acquire(now: 0)
    func udpPacket(dst: [UInt8], payload: [UInt8] = [1, 2, 3], fragField: Int = 0x4000, ihlWords: Int = 5, proto: Int = 17) -> [UInt8] {
        let body = proto == 17 ? buildUDP(src: farIP, dst: dst, sport: 5000, dport: 6000, payload: payload) : payload
        return buildIP(src: farIP, dst: dst, proto: proto, payload: body, fragField: fragField, ihlWords: ihlWords)
    }
    func feed(_ ip: [UInt8], dstMAC: [UInt8] = clientMAC) -> Int {
        let before = w.ipPackets.count
        _ = w.net.receive(ethernet: eth(dstMAC, gatewayMAC, 0x0800, ip), now: 1)
        return w.ipPackets.count - before
    }
    let good = udpPacket(dst: clientIP)
    check(feed(good) == 1 && w.ipPackets.last == good, "unicast to us is handed up, Ethernet header stripped")
    check(feed(udpPacket(dst: subnetBroadcastIP), dstMAC: bcastMAC) == 1, "subnet broadcast accepted")
    check(feed(udpPacket(dst: bcastIP), dstMAC: bcastMAC) == 1, "limited broadcast accepted")
    check(feed(udpPacket(dst: silentIP)) == 0, "unicast to somebody else ignored")
    check(feed(udpPacket(dst: ipb("224.0.0.251")), dstMAC: [0x01, 0x00, 0x5e, 0, 0, 0xfb]) == 0, "multicast ignored")
    check(feed(good, dstMAC: peerMAC) == 0, "frames for another MAC ignored")
    check(feed(good, dstMAC: [0x01, 0x00, 0x5e, 0, 0, 1]) == 0, "multicast MAC ignored")
    check(w.net.receive(ethernet: eth(clientMAC, clientMAC, 0x0800, good), now: 1).isEmpty && w.ipPackets.count == 3, "frames from our own MAC ignored")
    check(w.net.receive(ethernet: eth(clientMAC, gatewayMAC, 0x86dd, good), now: 1).isEmpty && w.ipPackets.count == 3, "other ethertypes ignored")

    var badTTL = good
    badTTL[8] ^= 0x01
    check(feed(badTTL) == 0, "stale header checksum rejected")
    var v6 = good
    v6[0] = 0x65
    v6[10] = 0; v6[11] = 0
    let c6 = refChecksum(Array(v6[0..<20]))
    v6[10] = UInt8(c6 >> 8); v6[11] = UInt8(c6 & 0xff)
    check(feed(v6) == 0, "version 6 rejected despite a valid checksum")
    var shortIHL = good
    shortIHL[0] = 0x44
    shortIHL[10] = 0; shortIHL[11] = 0
    let c4 = refChecksum(Array(shortIHL[0..<16]))
    shortIHL[10] = UInt8(c4 >> 8); shortIHL[11] = UInt8(c4 & 0xff)
    check(feed(shortIHL) == 0, "IHL 4 rejected")
    func withTotal(_ total: Int) -> [UInt8] {
        var p = good
        p[2] = UInt8(total >> 8); p[3] = UInt8(total & 0xff)
        p[10] = 0; p[11] = 0
        let c = refChecksum(Array(p[0..<20]))
        p[10] = UInt8(c >> 8); p[11] = UInt8(c & 0xff)
        return p
    }
    check(feed(withTotal(good.count + 10)) == 0, "total length beyond the buffer rejected")
    check(feed(withTotal(10)) == 0, "total length below the header length rejected")
    check(feed(withTotal(0)) == 0, "total length zero rejected")
    check(feed(Array(good[0..<(good.count - 1)])) == 0, "truncated packet rejected")
    check(feed(Array(good[0..<19])) == 0, "runt rejected")

    let before = w.ipPackets.count
    check(feed(good + [0, 0, 0, 0, 0, 0]) == 1 && w.ipPackets[before] == good, "Ethernet padding is trimmed")
    let withOptions = udpPacket(dst: clientIP, ihlWords: 6)
    check(feed(withOptions) == 1 && w.ipPackets.last == withOptions, "IP options are accepted")
    let moreFragments = udpPacket(dst: clientIP, fragField: 0x2000)
    check(feed(moreFragments) == 1 && w.ipPackets.last == moreFragments, "first fragment handed up untouched")
    let laterFragment = udpPacket(dst: clientIP, fragField: 0x0010)
    check(feed(laterFragment) == 1 && w.ipPackets.last == laterFragment, "later fragment handed up untouched")
    let icmpFragment = buildIP(src: farIP, dst: clientIP, proto: 1, payload: buildICMP(type: 8, id: 1, seq: 1, payload: [1]), fragField: 0x2000)
    let fragOut = w.net.receive(ethernet: eth(clientMAC, gatewayMAC, 0x0800, icmpFragment), now: 1)
    check(fragOut.isEmpty && w.ipPackets.last == icmpFragment, "an ICMP fragment is not processed internally")
    check(feed(udpPacket(dst: clientIP, payload: [1, 2, 3, 4], proto: 6)) == 1, "TCP handed up")
    check(feed(udpPacket(dst: clientIP, payload: [1, 2, 3, 4], proto: 47)) == 1, "unknown protocol handed up")
    let unreach = buildIP(src: gatewayIP, dst: clientIP, proto: 1, payload: buildICMP(type: 3, code: 1, id: 0, seq: 0, payload: seqBytes(28)))
    check(feed(unreach) == 1, "other ICMP types handed up")
    var badUnreach = unreach
    badUnreach[20 + 9] ^= 0xff
    check(feed(badUnreach) == 0, "other ICMP with a bad checksum dropped")

    // Without a lease only DHCP matters.
    let w2 = World()
    check(w2.net.receive(ethernet: eth(clientMAC, gatewayMAC, 0x0800, good), now: 1).isEmpty && w2.ipPackets.isEmpty, "no lease, nothing is delivered")
    check(w2.net.receive(ethernet: eth(bcastMAC, gatewayMAC, 0x0800, udpPacket(dst: bcastIP)), now: 1).isEmpty && w2.ipPackets.isEmpty, "no lease, broadcast neither")
}

test("a DHCP-looking packet is consumed, never handed to onIPPacket") {
    let w = World()
    w.acquire(now: 0)
    // UDP 67 to 68 addressed to our unicast address while bound, valid checksums.
    let udp = buildUDP(src: gatewayIP, dst: clientIP, sport: 67, dport: 68, payload: seqBytes(300))
    let ip = buildIP(src: gatewayIP, dst: clientIP, proto: 17, payload: udp)
    check(w.net.receive(ethernet: eth(clientMAC, gatewayMAC, 0x0800, ip), now: 1).isEmpty, "no answer")
    check(w.ipPackets.isEmpty, "port 67 to 68 traffic never reaches the upper layer")
    // Same with a corrupted UDP checksum.
    var bad = ip
    bad[20 + 6] ^= 0xff
    check(w.net.receive(ethernet: eth(clientMAC, gatewayMAC, 0x0800, bad), now: 1).isEmpty && w.ipPackets.isEmpty, "corrupt one is dropped too")
    // Other UDP is handed up, including a corrupt checksum (UDP is not our business).
    check(w.net.receive(ethernet: udpFrameTo(dstMAC: clientMAC, srcMAC: gatewayMAC, src: gatewayIP, dst: clientIP, payload: [1]), now: 1).isEmpty
          && w.ipPackets.count == 1, "other UDP is handed up")
}

// MARK: - Fuzz

test("fuzz: random, truncated and mutated frames never crash") {
    var rng = SplitMix(state: 0x00c0_ffee)
    func rnd(_ n: Int) -> Int { n <= 0 ? 0 : Int(rng.next() % UInt64(n)) }
    var responseProblems = 0
    var framesFed = 0

    // Corpus of real frames, produced by the simulated peers.
    let src = World(seed: 7)
    let discover = src.net.startDHCP(now: 0)[0]
    let offer = src.server.handle(discover)[0]
    let request = src.net.receive(ethernet: offer, now: 0)[0]
    let ack = src.server.handle(request)[0]
    src.server.nakNext = true
    let nak = src.server.handle(request)[0]
    _ = src.net.receive(ethernet: ack, now: 0)
    let arpRequestToUs = eth(bcastMAC, gatewayMAC, 0x0806, buildARP(op: 1, sha: gatewayMAC, spa: gatewayIP, tha: zeroMAC, tpa: clientIP))
    let arpReply = eth(clientMAC, gatewayMAC, 0x0806, buildARP(op: 2, sha: gatewayMAC, spa: gatewayIP, tha: clientMAC, tpa: clientIP))
    let echoRequest = icmpFrame(dstMAC: clientMAC, srcMAC: gatewayMAC, src: farIP, dst: clientIP, type: 8, id: 5, seq: 9, payload: seqBytes(32))
    let echoReply = icmpFrame(dstMAC: clientMAC, srcMAC: gatewayMAC, src: gatewayIP, dst: clientIP, type: 0, id: Int(src.net.pingIdentifier), seq: 1, payload: seqBytes(32))
    let udpIn = udpFrameTo(dstMAC: clientMAC, srcMAC: gatewayMAC, src: farIP, dst: clientIP, payload: seqBytes(20))
    let udpBroadcast = udpFrameTo(dstMAC: bcastMAC, srcMAC: gatewayMAC, src: farIP, dst: bcastIP, payload: seqBytes(20))
    let fragment = eth(clientMAC, gatewayMAC, 0x0800, buildIP(src: farIP, dst: clientIP, proto: 17, payload: seqBytes(40), fragField: 0x2000))
    let corpus: [[UInt8]] = [discover, offer, request, ack, nak, arpRequestToUs, arpReply, echoRequest, echoReply, udpIn, udpBroadcast, fragment]

    func makeNet(_ state: Int) -> HostNet {
        let w = World(seed: 7)
        let n = w.net
        n.onLease = { _ in }
        n.onPingReply = { _, _, _ in }
        n.onIPPacket = { _ in }
        n.onLeaseLost = {}
        switch state {
        case 0: break                                           // idle
        case 1: _ = n.startDHCP(now: 0)                         // selecting
        case 2:                                                 // requesting
            let d = n.startDHCP(now: 0)[0]
            _ = n.receive(ethernet: w.server.handle(d)[0], now: 0)
        default:                                                // bound
            w.acquire(now: 0)
            n.onLease = { _ in }
            n.onPingReply = { _, _, _ in }
            n.onIPPacket = { _ in }
            n.onLeaseLost = {}
        }
        return n
    }

    func feed(_ n: HostNet, _ frame: [UInt8], _ now: TimeInterval) {
        framesFed += 1
        for out in n.receive(ethernet: frame, now: now) where out.count < 14 { responseProblems += 1 }
    }

    // 1. Every prefix of every real frame, in every state.
    for state in 0..<4 {
        for frame in corpus {
            let n = makeNet(state)
            for len in 0...frame.count { feed(n, Array(frame[0..<len]), 1) }
        }
    }

    // 2. Pure random bytes, half of them dressed up with plausible Ethernet and IPv4 headers.
    for state in 0..<4 {
        let n = makeNet(state)
        for _ in 0..<3000 {
            var body = (0..<rnd(400)).map { _ in UInt8(truncatingIfNeeded: rng.next()) }
            if rnd(2) == 0, body.count >= 40 {
                body[0] = 0x45
                body[2] = UInt8((body.count >> 8) & 0xff)
                body[3] = UInt8(body.count & 0xff)
                body[9] = [1, 6, 17, 17, 17][rnd(5)]
                if rnd(2) == 0 { body.replaceSubrange(16..<20, with: clientIP) }
                body[10] = 0; body[11] = 0
                let c = refChecksum(Array(body[0..<20]))
                body[10] = UInt8(c >> 8); body[11] = UInt8(c & 0xff)
            }
            let type = [0x0800, 0x0800, 0x0806, 0x86dd, rnd(65536)][rnd(5)]
            let dst = rnd(3) == 0 ? bcastMAC : clientMAC
            let frame = rnd(10) == 0 ? body : eth(dst, [0x02, 0x00, 0x00, 0x00, 0x00, UInt8(rnd(255) + 1)], type, body)
            feed(n, frame, Double(rnd(100)))
        }
    }

    // 3. Mutated real frames with repaired checksums so the deeper parsers run.
    for _ in 0..<30_000 {
        let n = makeNet(rnd(4))
        var f = corpus[rnd(corpus.count)]
        for _ in 0..<(1 + rnd(4)) where !f.isEmpty { f[rnd(f.count)] = UInt8(truncatingIfNeeded: rng.next()) }
        switch rnd(6) {
        case 0: f = Array(f[0..<rnd(f.count + 1)])
        case 1: f += (0..<rnd(20)).map { _ in UInt8(truncatingIfNeeded: rng.next()) }
        default: break
        }
        if rnd(10) != 0 { f = rebuildChecksums(f) }
        feed(n, f, Double(rnd(5000)))
    }

    // 4. Long running net with interleaved ticks, pings, sends and odd clock values.
    let n = makeNet(3)
    var now: TimeInterval = 10
    for i in 0..<20_000 {
        now += Double(rnd(400)) / 100
        switch rnd(8) {
        case 0: for out in n.tick(now: now) where out.count < 14 { responseProblems += 1 }
        case 1: _ = n.ping(target: IPv4Address(value: UInt32(truncatingIfNeeded: rng.next())), seq: UInt16(truncatingIfNeeded: i), now: now)
        case 2: _ = n.ping(target: IPv4Address(bytes: [192, 0, 2, UInt8(rnd(256))]), seq: UInt16(truncatingIfNeeded: i), now: now)
        case 3: _ = n.send(ipPacket: (0..<rnd(80)).map { _ in UInt8(truncatingIfNeeded: rng.next()) }, now: now)
        case 4: _ = n.send(ipPacket: buildIP(src: clientIP, dst: [192, 0, 2, UInt8(rnd(256))], proto: 17, payload: seqBytes(rnd(30))), now: now)
        case 5: if rnd(50) == 0 { _ = n.startDHCP(now: now) }
        default: feed(n, rebuildChecksums(corpus[rnd(corpus.count)]), now)
        }
    }
    check(n.tick(now: .nan).count >= 0, "tick with NaN")
    _ = n.tick(now: .infinity)
    _ = n.tick(now: -1e300)
    _ = n.receive(ethernet: offer, now: .nan)
    _ = n.ping(target: IPv4Address(bytes: peerIP), seq: 1, now: .infinity)
    _ = n.startDHCP(now: .infinity)
    _ = n.tick(now: .infinity)
    _ = n.tick(now: 1e300)
    check(responseProblems == 0, "every returned frame is at least a full Ethernet header (\(responseProblems) problems)")
    check(framesFed > 50_000, "fed \(framesFed) frames")
    print("      fuzz fed \(framesFed) frames")
}

// MARK: - Summary

print("")
print("\(testsRun - testsFailed)/\(testsRun) tests passed, \(checksRun) checks")
if testsFailed != 0 {
    print("FAILED")
    exit(1)
}
print("ALL PASS")
exit(0)
