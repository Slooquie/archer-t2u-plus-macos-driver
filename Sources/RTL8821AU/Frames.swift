// 802.11 management frame builders for a station.
import Foundation

public enum Frames {
    public static let broadcast = [UInt8](repeating: 0xff, count: 6)

    /// OFDM rates for 5 GHz, units of 500 kb/s, basic rates flagged with 0x80 (6, 12, 24 Mb/s are basic).
    static let rates5GHz: [UInt8] = [0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]

    static func ie(_ id: UInt8, _ body: [UInt8]) -> [UInt8] { [id, UInt8(body.count)] + body }

    /// 24 byte management header. Sequence control is left to the hardware (HWSEQ).
    static func mgmtHeader(subtype: UInt8, a1: [UInt8], a2: [UInt8], a3: [UInt8]) -> [UInt8] {
        [subtype << 4, 0x00, 0x00, 0x00] + a1 + a2 + a3 + [0x00, 0x00]
    }

    public static func probeRequest(src: [UInt8], ssid: [UInt8]) -> [UInt8] {
        mgmtHeader(subtype: 4, a1: broadcast, a2: src, a3: broadcast)
            + ie(0, ssid) + ie(1, rates5GHz)
    }

    /// Open system authentication, sequence 1 (WPA2-PSK uses open authentication before association).
    public static func authentication(src: [UInt8], bssid: [UInt8]) -> [UInt8] {
        mgmtHeader(subtype: 11, a1: bssid, a2: src, a3: bssid) + [0x00, 0x00, 0x01, 0x00, 0x00, 0x00]
    }

    /// HT Capabilities element for a 1x1 20 MHz station: MCS 0 to 7, short GI for 20 MHz, RX STBC (one stream),
    /// A-MPDU up to 64 KB.
    static func htCapabilities(width40: Bool) -> [UInt8] {
        var body: [UInt8] = []
        // HT cap info: SM power save disabled, short GI, 40 MHz when allowed; second byte: RX STBC, one stream.
        // Linux rtw88 advertises RX STBC for every chip it drives, 1x1 ones (including the 8821A) too. An AP with
        // two or more antennas can then use STBC towards us, which mostly helps at range.
        body += width40 ? [0x6e, 0x01] : [0x2c, 0x01]
        body += [0x17]                          // A-MPDU: max length exponent 3 (64 KB), min start spacing 5
        body += [0xff] + [UInt8](repeating: 0, count: 15)   // supported MCS set: MCS 0-7
        body += [0x00, 0x00]                    // HT extended capabilities
        body += [0x00, 0x00, 0x00, 0x00]        // transmit beamforming
        body += [0x00]                          // antenna selection
        return ie(45, body)
    }

    /// VHT Capabilities for a 1x1 station: 80 MHz, short GI, RX STBC, MCS 0 to 9, A-MPDU up to 64 KB.
    static let vhtCapabilities: [UInt8] = {
        // Info: max MPDU 11454 (2), no 160 MHz, short GI 80 (bit 5), RX STBC one stream (bits 8 to 10),
        // max A-MPDU exponent 3 (bits 23 to 25).
        let info: UInt32 = 2 | (1 << 5) | (1 << 8) | (3 << 23)
        var body: [UInt8] = [UInt8(info & 0xff), UInt8((info >> 8) & 0xff), UInt8((info >> 16) & 0xff), UInt8(info >> 24)]
        body += [0xfe, 0xff, 0xb1, 0x01]        // RX MCS map (1 stream, MCS 0-9), highest rate 433
        body += [0xfe, 0xff, 0xb1, 0x01]        // TX MCS map, highest rate 433
        return ie(191, body)
    }()

    /// WMM (QoS) information element. HT stations are QoS stations.
    static let wmmInfo: [UInt8] = [221, 7, 0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00]

    public static func associationRequest(src: [UInt8], bssid: [UInt8], ssid: [UInt8], rsn: [UInt8], ht: Bool = false, width: Int = 20, vht: Bool = false,
                                         rates: [UInt8] = [], extRates: [UInt8] = []) -> [UInt8] {
        let capability: UInt16 = 0x0011                      // ESS + Privacy
        let listenInterval: UInt16 = 10
        var body: [UInt8] = [UInt8(capability & 0xff), UInt8(capability >> 8),
                             UInt8(listenInterval & 0xff), UInt8(listenInterval >> 8)]
        // On 2.4 GHz many networks require the old CCK rates (1, 2, 5.5, 11 Mb/s). Offering exactly the rates the
        // AP advertises, with the same basic flags, always satisfies its basic rate set. The chip supports them all.
        if rates.isEmpty { body += ie(0, ssid) + ie(1, rates5GHz) }
        else {
            body += ie(0, ssid) + ie(1, Array(rates.prefix(8)))
            let rest = Array(rates.dropFirst(8)) + extRates
            if !rest.isEmpty { body += ie(50, rest) }
        }
        body += rsn
        if ht { body += htCapabilities(width40: width >= 40) + wmmInfo }
        if ht && vht { body += vhtCapabilities }
        return mgmtHeader(subtype: 0, a1: bssid, a2: src, a3: bssid) + body
    }

    /// Block Ack action: ADDBA Response (accept, immediate BA, no A-MSDU).
    public static func addbaResponse(src: [UInt8], bssid: [UInt8], dialog: UInt8, tid: UInt8, bufferSize: UInt16) -> [UInt8] {
        let params: UInt16 = 0x0002 | (UInt16(tid & 0xf) << 2) | (bufferSize << 6)
        return mgmtHeader(subtype: 13, a1: bssid, a2: src, a3: bssid)
            + [3, 1, dialog, 0x00, 0x00, UInt8(params & 0xff), UInt8(params >> 8), 0x00, 0x00]
    }

    /// Block Ack action: ADDBA Request (we are the originator): immediate BA, no A-MSDU, window `bufferSize`,
    /// starting at sequence number `ssn`.
    public static func addbaRequest(src: [UInt8], bssid: [UInt8], dialog: UInt8, tid: UInt8, bufferSize: UInt16, ssn: UInt16) -> [UInt8] {
        let params: UInt16 = 0x0002 | (UInt16(tid & 0xf) << 2) | (bufferSize << 6)
        let ssc = (ssn & 0x0fff) << 4
        return mgmtHeader(subtype: 13, a1: bssid, a2: src, a3: bssid)
            + [3, 0, dialog, UInt8(params & 0xff), UInt8(params >> 8), 0x00, 0x00, UInt8(ssc & 0xff), UInt8(ssc >> 8)]
    }

    /// Block Ack action: DELBA, ending the agreement for `tid`. `initiator` is true when we were the originator.
    public static func delba(src: [UInt8], bssid: [UInt8], tid: UInt8, initiator: Bool, reason: UInt16 = 1) -> [UInt8] {
        let params: UInt16 = (initiator ? 0x0800 : 0) | (UInt16(tid & 0xf) << 12)
        return mgmtHeader(subtype: 13, a1: bssid, a2: src, a3: bssid)
            + [3, 2, UInt8(params & 0xff), UInt8(params >> 8), UInt8(reason & 0xff), UInt8(reason >> 8)]
    }

    /// Deauthentication with a reason code (3 = station is leaving).
    public static func deauthentication(src: [UInt8], bssid: [UInt8], reason: UInt16 = 3) -> [UInt8] {
        mgmtHeader(subtype: 12, a1: bssid, a2: src, a3: bssid) + [UInt8(reason & 0xff), UInt8(reason >> 8)]
    }
}
