// Transmit path: TX power, TX descriptors, USB bulk OUT.
// Ported from FreeBSD r12a_chan.c (TX power), r12a_tx.c (descriptor), rtwn_usb_tx.c (USB packet).
import Foundation

/// Rate indexes used in TX descriptors (if_rtwn_ridx.h).
public enum Rate {
    public static let cck1: UInt8 = 0, cck2: UInt8 = 1, cck55: UInt8 = 2, cck11: UInt8 = 3
    public static let ofdm6: UInt8 = 4, ofdm9: UInt8 = 5, ofdm12: UInt8 = 6, ofdm18: UInt8 = 7
    public static let ofdm24: UInt8 = 8, ofdm36: UInt8 = 9, ofdm48: UInt8 = 10, ofdm54: UInt8 = 11
    public static func htMCS(_ n: Int) -> UInt8 { UInt8(12 + n) }
    static let count = 84
    static let vhtShift = 44
}

/// A-MPDU parameters for a data frame: the chip groups consecutive queued frames of the same TID into one
/// aggregate when this is present (AGGEN), at most `maxFrames` per aggregate, honouring the receiver's start spacing.
public struct AggregateParams: Equatable {
    public var density: UInt8       // minimum MPDU start spacing code from the receiver's HT capabilities (0 to 7)
    public var maxFrames: UInt8     // frames per aggregate (1 to 31)
    public init(density: UInt8, maxFrames: UInt8) { self.density = density; self.maxFrames = maxFrames }
}

public enum TxQueue {
    case management            // QSEL 0x12, high priority pipe
    case data(tid: Int)        // QSEL = tid, pipe by access category
}

/// ROM TX power calibration for one chain.
public struct TxPowerCal {
    var cck2G = [UInt8](repeating: 0x2d, count: 6)
    var ht40_2G = [UInt8](repeating: 0x2d, count: 6)
    var ht40_5G = [UInt8](repeating: 0xfe, count: 14)
    var ofdmDiff2G: Int8 = 0, bw20Diff2G: Int8 = 0
    var ofdmDiff5G: Int8 = 0, bw20Diff5G: Int8 = 0, bw80Diff5G: Int8 = 0

    private static func sign4(_ v: UInt8) -> Int8 { Int8(bitPattern: v & 0x08 != 0 ? (v | 0xf0) : v) }

    /// r12a_parse_rom_common for chain 0. Offsets follow struct r12a_tx_pwr (42 bytes per chain, base 16).
    init(rom: [UInt8]) {
        func v(_ i: Int, _ def: UInt8) -> UInt8 { rom[i] == 0xff ? def : rom[i] }
        for g in 0..<6 { cck2G[g] = v(16 + g, 0x2d) }
        for g in 0..<5 { ht40_2G[g] = v(22 + g, 0x2d) }
        for g in 0..<14 { ht40_5G[g] = v(34 + g, 0xfe) }
        ofdmDiff2G = Self.sign4(rom[27] & 0x0f); bw20Diff2G = Self.sign4(rom[27] >> 4)
        ofdmDiff5G = Self.sign4(rom[48] & 0x0f); bw20Diff5G = Self.sign4(rom[48] >> 4)
        bw80Diff5G = Self.sign4(rom[54] >> 4)
    }
    init() {}
}

extension RTL8821AU {
    // MARK: TX power

    /// r12a_get_power_group.
    static func powerGroup(channel c: Int) -> Int? {
        if c <= 14 {
            switch c { case ...2: return 0; case ...5: return 1; case ...8: return 2; case ...11: return 3; default: return 4 }
        }
        guard c >= 36 else { return nil }
        let limits = [42, 48, 58, 64, 106, 114, 122, 130, 138, 144, 155, 161, 171, 177]
        return limits.firstIndex(where: { c <= $0 })
    }

    /// r12a_get_txpower for 1 TX chain, 20 MHz.
    func txPowerTable(channel c: Int, width: ChannelWidth = .w20) -> [UInt8]? {
        guard let g = Self.powerGroup(channel: c) else { return nil }
        let cal = board.txPower
        var p = [Int](repeating: 0, count: Rate.count)
        let maxMCS = Int(Rate.htMCS(7))
        if c <= 14 {
            for r in Int(Rate.cck1)...Int(Rate.cck11) { p[r] = Int(cal.cck2G[g]) }
            for r in Int(Rate.ofdm6)...maxMCS { p[r] = Int(cal.ht40_2G[g]) }
            for r in Int(Rate.ofdm6)...Int(Rate.ofdm54) { p[r] += Int(cal.ofdmDiff2G) }
            for r in Int(Rate.htMCS(0))...maxMCS { p[r] += Int(cal.bw20Diff2G) }
        } else {
            for r in Int(Rate.ofdm6)...maxMCS { p[r] = Int(cal.ht40_5G[g]) }
            for r in Rate.vhtShift...(Rate.vhtShift + 19) { p[r] = Int(cal.ht40_5G[g]) }
            for r in Int(Rate.ofdm6)...Int(Rate.ofdm54) { p[r] += Int(cal.ofdmDiff5G) }
            let diff: Int
            switch width { case .w20: diff = Int(cal.bw20Diff5G); case .w40: diff = 0; case .w80: diff = Int(cal.bw80Diff5G) }
            for r in Int(Rate.htMCS(0))...maxMCS { p[r] += diff }
            for r in Rate.vhtShift...(Rate.vhtShift + 9) { p[r] += diff }
        }
        let cap = Int(C.R92C_MAX_TX_PWR)
        return p.map { UInt8(max(0, min($0, cap))) }
    }

    private func pack(_ p: [UInt8], _ a: Int, _ b: Int, _ c: Int, _ d: Int) -> UInt32 {
        UInt32(p[a]) | UInt32(p[b]) << 8 | UInt32(p[c]) << 16 | UInt32(p[d]) << 24
    }

    /// r12a_set_txpower + r12a_write_txpower for chain 0.
    public func setTxPower(channel c: Int, width: ChannelWidth = .w20) throws {
        guard let p = txPowerTable(channel: c, width: width) else { return }
        let ch: UInt32 = 0
        if c <= 14 {
            try write32(C.R12A_TXAGC_CCK11_1(ch), pack(p, 0, 1, 2, 3))
        }
        try write32(C.R12A_TXAGC_OFDM18_6(ch), pack(p, 4, 5, 6, 7))
        try write32(C.R12A_TXAGC_OFDM54_24(ch), pack(p, 8, 9, 10, 11))
        let m = Int(Rate.htMCS(0))
        try write32(C.R12A_TXAGC_MCS3_0(ch), pack(p, m, m + 1, m + 2, m + 3))
        try write32(C.R12A_TXAGC_MCS7_4(ch), pack(p, m + 4, m + 5, m + 6, m + 7))
        let v = Rate.vhtShift
        try write32(C.R12A_TXAGC_NSS1IX3_1IX0(ch), pack(p, v, v + 1, v + 2, v + 3))
        try write32(C.R12A_TXAGC_NSS1IX7_1IX4(ch), pack(p, v + 4, v + 5, v + 6, v + 7))
        try write32(C.R12A_TXAGC_NSS2IX1_1IX8(ch), UInt32(p[v + 8]) | UInt32(p[v + 9]) << 8)
        // r12a_tx_power_training
        var level = Int(p[Int(Rate.htMCS(7))]); var data: UInt32 = 0
        for (i, step) in [10, 8, 6].enumerated() {
            level = max(level - step, 2)
            data |= UInt32(level & 0xff) << UInt32(i * 8)
        }
        try setBits32(C.R12A_TX_PWR_TRAINING(ch), clear: 0x00ffffff, set: data)
    }

    // MARK: Descriptor

    enum TxDesc {
        static let length = 40
        static let flagsBMCAST: UInt8 = 0x01, flagsLSG: UInt8 = 0x04, flagsFSG: UInt8 = 0x08, flagsOWN: UInt8 = 0x80
        static let raid11G: UInt32 = 7           // R12A_RAID_11G: legacy OFDM
        static let qselMgnt: UInt32 = 0x12
        static let macidBroadcast: UInt32 = 1
        static let macidUndefined: UInt32 = 0x3f // what FreeBSD writes for a node without a macid
    }

    /// Build the USB bulk OUT buffer: 40 byte TX descriptor followed by the 802.11 frame.
    func buildTxPacket(frame: [UInt8], rate: UInt8, macid: UInt32, queue: TxQueue, retries: UInt32, noAck: Bool,
                       multicast: Bool, qosSeq: UInt16?, shortGI: Bool = false, bandwidth: UInt32 = 0,
                       report: Bool = false, aggregate: AggregateParams? = nil, fixedRate: Bool = false) -> [UInt8] {
        var d = [UInt8](repeating: 0, count: TxDesc.length)
        func put16(_ o: Int, _ v: UInt16) { d[o] = UInt8(v & 0xff); d[o + 1] = UInt8(v >> 8) }
        func put32(_ o: Int, _ v: UInt32) { for i in 0..<4 { d[o + i] = UInt8((v >> UInt32(8 * i)) & 0xff) } }

        put16(0, UInt16(frame.count))
        d[2] = UInt8(TxDesc.length)
        d[3] = TxDesc.flagsLSG | TxDesc.flagsFSG | TxDesc.flagsOWN | (multicast ? TxDesc.flagsBMCAST : 0)

        let qsel: UInt32
        switch queue { case .management: qsel = TxDesc.qselMgnt; case let .data(tid): qsel = UInt32(tid % 8) }
        // Rate adaptive id: legacy OFDM, 802.11n (1 chain) or 802.11ac (1 chain).
        let raid: UInt32 = rate >= UInt8(Rate.vhtShift) ? 10 : (rate >= 12 ? 5 : TxDesc.raid11G)
        put32(4, (macid & 0x3f) | (qsel << 8) | (raid << 16))                       // txdw1

        var dw2: UInt32 = 0
        var dw3: UInt32 = 0x100                                                      // DRVRATE: use the rate in this descriptor
        if let agg = aggregate, case .data = queue {
            dw2 |= 0x0000_1000                                                       // AGGEN: part of an A-MPDU
            dw2 |= UInt32(agg.density & 7) << 20                                     // AMPDU_DEN
            dw3 |= UInt32(max(1, min(agg.maxFrames, 31))) << 17                      // MAX_AGG
        } else if case .data = queue {
            dw2 |= 0x0001_0000                                                       // AGGBK: do not aggregate
        }
        if report { dw2 |= 0x0008_0000 }                                             // SPE_RPT: send a TX report (C2H) for this frame
        if fixedRate { dw3 |= 0x0400 }                                               // DISDATAFB: retries stay at this rate
        put32(8, dw2)
        var dw4: UInt32 = UInt32(rate) & 0x7f | (0x1f << 8)                          // data rate + fallback limit
        if !noAck { dw4 |= 0x0002_0000 | ((retries & 0x3f) << 18) }                  // retry limit enable + count
        put32(16, dw4)
        // txdw5: bandwidth (HT/VHT rates only, legacy and management frames stay 20 MHz) and short guard interval
        put32(20, rate >= 12 ? ((bandwidth & 3) << 5) | (shortGI ? 0x10 : 0) : 0)
        put32(24, 0)                                                                 // txdw6: MBSSID 0

        if let seq = qosSeq {
            put32(36, (UInt32(seq) << 12) & 0x00ff_f000)                             // txdw9: sequence number
        } else {
            put32(32, 0x8000)                                                        // txdw8: hardware sequence numbering
            dw3 |= 0                                                                 // SEQ_SEL = 0 (port 0)
        }
        put32(12, dw3)

        // Checksum: XOR of the first 32 bytes as 16 bit words, stored in txdw7 (bytes 28, 29).
        var sum: UInt16 = 0
        for i in 0..<16 { sum ^= UInt16(d[2 * i]) | UInt16(d[2 * i + 1]) << 8 }
        put16(28, sum)
        return d + frame
    }

    // MARK: USB

    /// Endpoint for a queue: 4 bulk OUT endpoints are mapped as high, normal, low (FreeBSD rtwn_usb_setup_endpoints).
    func txEndpoint(for queue: TxQueue) -> UInt8 {
        switch queue {
        case .management: return 0x05
        case let .data(tid):
            switch tid {
            case 6, 7: return 0x05      // voice
            case 4, 5: return 0x06      // video
            default: return 0x08        // best effort / background
            }
        }
    }

    /// Transmit one 802.11 frame (no FCS). Unicast frames expect an ACK and are retried by the MAC.
    public func transmit(frame: [UInt8], rate rateOverride: UInt8? = nil, macid: UInt32 = 0x3f,
                         queue: TxQueue = .management, retries: UInt32 = 7, noAck: Bool = false, qosSeq: UInt16? = nil,
                         shortGI: Bool = true, report: Bool = false, aggregate: AggregateParams? = nil,
                         fixedRate: Bool = false) throws {
        let rate = rateOverride ?? managementRate
        guard frame.count >= 10 else { throw ChipError.badFirmware("frame too short") }
        let multicast = frame[4] & 1 != 0
        let mac = multicast ? TxDesc.macidBroadcast : macid
        let packet = buildTxPacket(frame: frame, rate: rate, macid: mac, queue: queue, retries: retries,
                                   noAck: noAck || multicast, multicast: multicast, qosSeq: qosSeq, shortGI: shortGI,
                                   bandwidth: currentWidth.descriptorCode, report: report, aggregate: aggregate, fixedRate: fixedRate)
        let pipe = try txPipe(address: txEndpoint(for: queue))
        // Queued, not waited for: the USB layer keeps the order, and the chip can see several frames at once.
        try pipe.writeAsync(packet)
        // A transfer that is an exact multiple of the endpoint size must be terminated by a zero length packet.
        if packet.count % 512 == 0 { try pipe.writeAsync([]) }
    }

    /// Wait until the USB queue for `queue` has room for another frame. Only looks at endpoints already opened
    /// (the data endpoint is opened by the handshake), so it never changes `txPipes` from another thread.
    public func waitForTXRoom(queue: TxQueue, timeout: TimeInterval = 2.0) {
        txPipes[txEndpoint(for: queue)]?.waitForRoom(timeout: timeout)
    }

    /// Wait until everything handed to `transmit` has been accepted by the chip's USB endpoints.
    @discardableResult
    public func flushTX(timeout: TimeInterval = 2.0) -> Bool {
        var ok = true
        for p in txPipes.values { if !p.drain(timeout: timeout) { ok = false } }
        return ok
    }

    /// Rate for management frames: CCK 1 Mb/s on 2.4 GHz (every 2.4 GHz AP understands it), OFDM 6 Mb/s on 5 GHz.
    public var managementRate: UInt8 { currentBand == .ghz2 ? Rate.cck1 : Rate.ofdm6 }

    /// Unblock all TX queues (they are paused after reset until link state is set up).
    public func enableTX() throws {
        try write8(C.R92C_TXPAUSE, 0)
    }
}
