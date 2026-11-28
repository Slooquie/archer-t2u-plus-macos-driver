// Standalone tests for the frame builders (Frames.swift), the capability parsing (Dot11.swift) and A-MSDU parsing
// (DataFrames.swift).
//
//   S=<scratch dir>; mkdir -p $S/ft && cp tools/tests/frames_tests.swift $S/ft/main.swift
//   swiftc -O -swift-version 5 -o $S/ft/framestest Sources/RTL8821AU/Frames.swift Sources/RTL8821AU/Dot11.swift \
//       Sources/RTL8821AU/DataFrames.swift $S/ft/main.swift
//   $S/ft/framestest
import Foundation

var failures = 0
func check(_ name: String, _ ok: Bool, _ detail: @autoclosure () -> String = "") {
    print((ok ? "PASS " : "FAIL ") + name + (ok ? "" : "  " + detail()))
    if !ok { failures += 1 }
}
func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined(separator: " ") }

let sta: [UInt8] = [0x58, 0xd8, 0x12, 0x1f, 0xd4, 0x9d]
let ap: [UInt8] = [0x20, 0xf1, 0x9e, 0x69, 0x78, 0x45]

// ADDBA Request: management header (action, subtype 13), then category 3, action 0, dialog, parameters, timeout, SSC
do {
    let f = Frames.addbaRequest(src: sta, bssid: ap, dialog: 5, tid: 0, bufferSize: 64, ssn: 0x123)
    check("ADDBA request is 33 bytes", f.count == 33, "\(f.count)")
    check("ADDBA request: action frame to the AP from us", f[0] == 0xd0 && Array(f[4..<10]) == ap && Array(f[10..<16]) == sta && Array(f[16..<22]) == ap, hex(Array(f[0..<24])))
    check("ADDBA request: category 3, action 0, dialog 5", f[24] == 3 && f[25] == 0 && f[26] == 5, hex(Array(f[24..<27])))
    let params = UInt16(f[27]) | UInt16(f[28]) << 8
    check("ADDBA request: immediate BA, TID 0, window 64, no A-MSDU", params & 1 == 0 && params & 2 == 2 && (params >> 2) & 0xf == 0 && params >> 6 == 64, String(params, radix: 16))
    check("ADDBA request: timeout 0", f[29] == 0 && f[30] == 0)
    let ssc = UInt16(f[31]) | UInt16(f[32]) << 8
    check("ADDBA request: starting sequence 0x123 in bits 4-15", ssc >> 4 == 0x123 && ssc & 0xf == 0, String(ssc, radix: 16))
    let g = Frames.addbaRequest(src: sta, bssid: ap, dialog: 1, tid: 5, bufferSize: 32, ssn: 0x1fff)
    let gp = UInt16(g[27]) | UInt16(g[28]) << 8
    check("ADDBA request: TID goes in bits 2-5, sequence wraps to 12 bits", (gp >> 2) & 0xf == 5 && gp >> 6 == 32 && (UInt16(g[31]) | UInt16(g[32]) << 8) >> 4 == 0xfff)
}

// DELBA
do {
    let f = Frames.delba(src: sta, bssid: ap, tid: 0, initiator: true)
    check("DELBA: category 3, action 2, originator bit, reason 1", f[24] == 3 && f[25] == 2 && f[26] == 0x00 && f[27] == 0x08 && f[28] == 1 && f[29] == 0, hex(Array(f[24...])))
    let r = Frames.delba(src: sta, bssid: ap, tid: 3, initiator: false)
    check("DELBA: TID in the top bits, no originator bit", r[26] == 0 && r[27] == 0x30, hex(Array(r[26...])))
}

// Beacon capability parsing
func beacon(ie: [UInt8]) -> [UInt8] {
    var f: [UInt8] = [0x80, 0] + [0, 0] + [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] + ap + ap + [0, 0]
    f += [0, 0, 0, 0, 0, 0, 0, 0] + [0x64, 0x00] + [0x11, 0x04]
    f += [0, 4] + Array("test".utf8) + [3, 1, 149]
    return f + ie
}
do {
    // HT capabilities: SGI20 and SGI40 set, A-MPDU parameters 0x17 (exponent 3, spacing 5), MCS 0-7
    let ht: [UInt8] = [45, 26, 0x6e, 0x01, 0x17, 0xff] + [UInt8](repeating: 0, count: 15) + [0, 0, 0, 0, 0, 0, 0]
    // VHT capabilities: SGI80 (bit 5), RX MCS map: 1 stream up to MCS9 (2), others unsupported
    let vht: [UInt8] = [191, 12, 0x20, 0x00, 0x00, 0x00, 0xfa, 0xff, 0x00, 0x00, 0xfa, 0xff, 0x00, 0x00]   // info, rx map, rx rate, tx map, tx rate
    let b = Dot11.parseBeacon(beacon(ie: ht + vht))!
    check("HT capability info parsed", b.htCapInfo == 0x016e, String(b.htCapInfo, radix: 16))
    check("short GI bits readable", b.htCapInfo & 0x20 != 0 && b.htCapInfo & 0x40 != 0)
    check("A-MPDU density 5 (4 us), max length 65535", b.ampduDensity == 5 && b.maxAmpduBytes == 65535, "\(b.ampduDensity) \(b.maxAmpduBytes)")
    check("HT MCS 0-7 mask", b.htRxMCS0 == 0xff)
    check("VHT short GI 80 parsed", b.vhtCapInfo & 0x20 != 0)
    check("VHT 1 stream up to MCS9", b.maxVHTMCS1SS == 9, "\(b.maxVHTMCS1SS)")
    let none = Dot11.parseBeacon(beacon(ie: []))!
    check("no capability elements: HT info stays zero, MCS mask stays full", none.htCapInfo == 0 && none.htRxMCS0 == 0xff && !none.ht && !none.vht)
    var nomcs: [UInt8] = [191, 12, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0xff, 0xff, 0, 0]       // 1 stream: not supported
    check("VHT 1 stream not supported", Dot11.parseBeacon(beacon(ie: nomcs))!.maxVHTMCS1SS == -1)
    nomcs[6] = 0xfd                                                                    // 1 stream: up to MCS8
    check("VHT 1 stream up to MCS8", Dot11.parseBeacon(beacon(ie: nomcs))!.maxVHTMCS1SS == 8)
    let low: [UInt8] = [191, 12, 0, 0, 0, 0, 0xfc, 0xff, 0, 0, 0xfc, 0xff, 0, 0]    // 1 stream: up to MCS7
    check("VHT 1 stream up to MCS7", Dot11.parseBeacon(beacon(ie: low))!.maxVHTMCS1SS == 7)
    let short: [UInt8] = [45, 2, 0x2c, 0x00]                                  // truncated HT element must not crash
    check("truncated HT element is tolerated", Dot11.parseBeacon(beacon(ie: short)) != nil)
}

// Association request capabilities: RX STBC (one stream) in HT and VHT
do {
    let f = Frames.associationRequest(src: sta, bssid: ap, ssid: Array("test".utf8), rsn: [], ht: true, width: 80, vht: true)
    func element(_ id: UInt8) -> [UInt8]? {
        var i = 28
        while i + 2 <= f.count {
            let len = Int(f[i + 1])
            if f[i] == id { return Array(f[(i + 2)..<min(f.count, i + 2 + len)]) }
            i += 2 + len
        }
        return nil
    }
    let ht = element(45) ?? []
    check("HT capabilities: RX STBC one stream (bits 8-9 = 1)", ht.count >= 2 && (UInt16(ht[0]) | UInt16(ht[1]) << 8) >> 8 & 3 == 1, hex(ht))
    let vht = element(191) ?? []
    let info = vht.count >= 4 ? UInt32(vht[0]) | UInt32(vht[1]) << 8 | UInt32(vht[2]) << 16 | UInt32(vht[3]) << 24 : 0
    check("VHT capabilities: RX STBC one stream (bits 8-10 = 1), short GI 80 kept", (info >> 8) & 7 == 1 && info & 0x20 != 0, String(info, radix: 16))
}

// QoS Control sits before HT Control: frames with the order bit set must not read the TID from HT Control
do {
    let hdr: [UInt8] = [0x88, 0x82, 0, 0] + sta + ap + ap + [0x10, 0x00]           // QoS data, from DS, order bit
    let f = hdr + [0x85, 0x00] + [0x01, 0x02, 0x03, 0x04] + [0xaa, 0xaa, 0x03]      // QoS: TID 5, A-MSDU; HT Control
    let info = DataFrames.parse(f)
    check("QoS offset and header length with HT Control", info?.qosOffset == 24 && info?.headerLength == 30,
          "\(info?.qosOffset ?? -1) \(info?.headerLength ?? -1)")
    check("TID and A-MSDU bit read from QoS Control", info.map { f[$0.qosOffset] & 0x0f == 5 && f[$0.qosOffset] & 0x80 != 0 } == true)
}

// A-MSDU subframes: DA, SA, big endian length, MSDU, padded to 4 bytes except the last
do {
    let da: [UInt8] = sta, sa1: [UInt8] = [2, 0, 0, 0, 0, 1], sa2: [UInt8] = [2, 0, 0, 0, 0, 2]
    let msdu1: [UInt8] = [0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00, 1, 2, 3]          // 11 bytes: 14 + 11 = 25, pad 3
    let msdu2: [UInt8] = [0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x06, 9]
    let body = da + sa1 + [0, 11] + msdu1 + [0, 0, 0] + da + sa2 + [0, 9] + msdu2
    let subs = DataFrames.amsduSubframes(body)
    check("A-MSDU: two subframes", subs?.count == 2, "\(subs?.count ?? -1)")
    if let subs, subs.count == 2 {
        check("A-MSDU: addresses and payloads", subs[0].da == da && subs[0].sa == sa1 && subs[0].msdu == msdu1 && subs[1].sa == sa2 && subs[1].msdu == msdu2)
        let e = DataFrames.ethernet(da: subs[1].da, sa: subs[1].sa, body: subs[1].msdu)
        check("A-MSDU subframe to Ethernet: DA, SA, ethertype, payload", e == da + sa2 + [0x08, 0x06, 9], hex(e ?? []))
    }
    check("A-MSDU: a trailing pad after the last subframe is tolerated", DataFrames.amsduSubframes(body + [0])?.count == 2)   // 51 bytes, padded to 52
    check("A-MSDU: a length past the end is rejected", DataFrames.amsduSubframes(Array(body.dropLast())) == nil)
    check("A-MSDU: a short trailing fragment is rejected", DataFrames.amsduSubframes(body + [0, 0, 0, 1, 2, 3, 4]) == nil)
    check("A-MSDU: an empty body is rejected", DataFrames.amsduSubframes([]) == nil)
    // An ordinary frame with the A-MSDU flag flipped: its LLC/SNAP header lands where the first DA would be.
    let injected = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00] + sa1 + [0, 3] + [1, 2, 3]
    check("A-MSDU: first DA equal to an LLC/SNAP header is rejected (CVE-2020-24588)", DataFrames.amsduSubframes(injected) == nil)
}

print(failures == 0 ? "ALL PASSED" : "\(failures) FAILED")
exit(failures == 0 ? 0 : 1)
