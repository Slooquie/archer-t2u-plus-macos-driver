// 802.11 data frame parsing and building, and conversion to and from Ethernet II.
import Foundation

public struct DataFrameInfo {
    public var toDS: Bool, fromDS: Bool, protected: Bool, qos: Bool
    public var subtype: UInt8
    public var headerLength: Int
    /// Offset of the QoS Control field (TID in bits 0 to 3, A-MSDU present in bit 7). Only meaningful when `qos`.
    public var qosOffset: Int
    public var a1: [UInt8], a2: [UInt8], a3: [UInt8]
    public var hasPayload: Bool { subtype & 0x04 == 0 }       // null data frames carry nothing
}

public enum DataFrames {
    static let llcSnapHeader: [UInt8] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00]
    static let etherTypeEAPOL: UInt16 = 0x888e

    /// Parse the MAC header of a data frame. Returns nil for anything that is not a data frame.
    public static func parse(_ f: [UInt8]) -> DataFrameInfo? {
        guard f.count >= 24, (f[0] >> 2) & 3 == 2 else { return nil }
        let subtype = f[0] >> 4
        let toDS = f[1] & 0x01 != 0, fromDS = f[1] & 0x02 != 0
        let qos = subtype & 0x08 != 0
        var len = 24
        if toDS && fromDS { len += 6 }
        let qosOffset = len
        if qos { len += 2 }
        if qos && f[1] & 0x80 != 0 { len += 4 }                // HT control field, after QoS Control
        guard f.count >= len else { return nil }
        return DataFrameInfo(toDS: toDS, fromDS: fromDS, protected: f[1] & 0x40 != 0, qos: qos, subtype: subtype,
                             headerLength: len, qosOffset: qosOffset, a1: Array(f[4..<10]), a2: Array(f[10..<16]), a3: Array(f[16..<22]))
    }

    /// Station to AP data frame header (To DS): A1 = BSSID, A2 = our address, A3 = destination.
    public static func toAPHeader(bssid: [UInt8], sa: [UInt8], da: [UInt8], protected: Bool) -> [UInt8] {
        [0x08, 0x01 | (protected ? 0x40 : 0x00), 0x00, 0x00] + bssid + sa + da + [0x00, 0x00]
    }

    /// QoS data header (26 bytes) for a station to AP frame: TID, normal ack policy.
    public static func toAPQoSHeader(bssid: [UInt8], sa: [UInt8], da: [UInt8], protected: Bool, tid: UInt8, seq: UInt16) -> [UInt8] {
        let sc = seq << 4
        return [0x88, 0x01 | (protected ? 0x40 : 0x00), 0x00, 0x00] + bssid + sa + da
            + [UInt8(sc & 0xff), UInt8(sc >> 8), tid & 0x0f, 0x00]
    }

    public static func llcSnap(etherType: UInt16) -> [UInt8] {
        llcSnapHeader + [UInt8(etherType >> 8), UInt8(etherType & 0xff)]
    }

    /// Ethernet frame (dst, src, type, payload) to the 802.11 body (LLC/SNAP + payload) and the destination address.
    public static func body(forEthernet e: [UInt8]) -> (da: [UInt8], body: [UInt8])? {
        guard e.count >= 14 else { return nil }
        let type = UInt16(e[12]) << 8 | UInt16(e[13])
        return (Array(e[0..<6]), llcSnap(etherType: type) + Array(e[14...]))
    }

    /// Plain 802.11 body (after any decryption) of a frame from the AP to an Ethernet frame.
    /// From DS: A1 = destination, A2 = BSSID, A3 = source.
    public static func ethernet(info: DataFrameInfo, body: [UInt8]) -> [UInt8]? {
        guard info.fromDS, !info.toDS else { return nil }
        return ethernet(da: info.a1, sa: info.a3, body: body)
    }

    /// One MSDU (LLC/SNAP + payload) with its addresses to an Ethernet frame.
    public static func ethernet(da: [UInt8], sa: [UInt8], body: [UInt8]) -> [UInt8]? {
        guard body.count >= 8, Array(body[0..<3]) == [0xaa, 0xaa, 0x03] else { return nil }
        // OUI 00-00-00 is Ethernet, 00-00-f8 is bridge tunnel; both carry an ethertype next.
        return da + sa + Array(body[6...])
    }

    /// The subframes of an A-MSDU body (after any decryption): destination, source, a 2 byte big endian length, then
    /// the MSDU, each subframe but the last padded to a multiple of 4 bytes. Returns nil if the body is malformed.
    ///
    /// Also nil when the first subframe's destination reads as an LLC/SNAP header. The A-MSDU flag is not covered by
    /// CCMP's integrity check (unless both sides use SPP A-MSDU), so an attacker can set it on an ordinary frame and
    /// make its LLC/SNAP header and payload parse as subframes (FragAttacks, CVE-2020-24588). This is the check
    /// Linux and the paper recommend.
    public static func amsduSubframes(_ body: [UInt8]) -> [(da: [UInt8], sa: [UInt8], msdu: [UInt8])]? {
        var out: [(da: [UInt8], sa: [UInt8], msdu: [UInt8])] = []
        var pos = 0
        while pos < body.count {
            guard body.count - pos >= 14 else { return nil }
            let length = Int(body[pos + 12]) << 8 | Int(body[pos + 13])
            let end = pos + 14 + length
            guard end <= body.count else { return nil }
            out.append((Array(body[pos..<(pos + 6)]), Array(body[(pos + 6)..<(pos + 12)]), Array(body[(pos + 14)..<end])))
            pos = (end + 3) & ~3
        }
        guard let first = out.first, first.da != llcSnapHeader else { return nil }
        return out
    }

    /// EAPOL frame (starting at the 802.1X header) from a plain data frame body, if it is one.
    public static func eapol(body: [UInt8]) -> [UInt8]? {
        guard body.count >= 8, Array(body[0..<6]) == llcSnapHeader,
              body[6] == 0x88, body[7] == 0x8e else { return nil }
        return Array(body[8...])
    }
}
