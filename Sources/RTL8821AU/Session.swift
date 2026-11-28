// Session: 4-way handshake, encrypted data path, and the IP layer on top of an associated Station.
import Foundation

public enum SessionError: Error, CustomStringConvertible {
    case handshakeFailed(String)
    case timeout(String)
    public var description: String {
        switch self {
        case let .handshakeFailed(m): return "WPA2 handshake failed: \(m)"
        case let .timeout(m): return "timeout: \(m)"
        }
    }
}

public final class Session {
    public let sta: Station
    public var log: (String) -> Void = { _ in }
    var supplicant: Supplicant?
    var tk: [UInt8]?
    var txPN: UInt64 = 0
    var txSeq: UInt16 = 0
    /// Receive replay counters, one per TID for QoS data and one more (index 16) for non-QoS frames, as 802.11
    /// requires: the AP numbers frames of all TIDs from one counter but may send them out of order across TIDs.
    static let nonQoSReplaySlot = 16
    var rxPN = [UInt64](repeating: 0, count: 17)
    var gtk: [UInt8]?
    var gtkID: UInt8 = 1
    /// Cipher of broadcast and multicast frames from the AP: CCMP (type 4) or TKIP (type 2), from its RSN element.
    public enum GroupCipher { case ccmp, tkip }
    lazy var groupCipher: GroupCipher = {
        if let ap = sta.apInfo, let g = Dot11.rsnGroupCipher(ap.rsnIE), g.last == 2 { return .tkip }
        return .ccmp
    }()
    public private(set) var tkipMICFailures = 0
    /// Broadcast and multicast frames from the AP that were decrypted with the group key.
    public private(set) var groupFramesDecrypted = 0
    var gtkPN = [UInt64](repeating: 0, count: 17)
    public private(set) var handshakeDone = false
    public var verbose = false
    public private(set) var linkLost: String?
    public private(set) var deauthReason: UInt16?
    public private(set) var msg1Count = 0
    var burstStart = Date()

    // Receive side Block Ack (A-MPDU) state, one reorder window per TID with an agreement.
    struct RxPending { var info: DataFrameInfo; var body: [UInt8]; var pn: UInt64?; var replaySlot: Int; var amsdu: Bool; var since: Date }
    struct ReorderState { var winStart: UInt16; var buf: [UInt16: RxPending] = [:] }
    var reorder: [UInt8: ReorderState] = [:]
    public private(set) var baAgreements = 0

    // Transmit side Block Ack (A-MPDU): one agreement for TID 0, which carries all our data.
    enum TxAggState { case none, requested(since: Date, dialog: UInt8, tries: Int), active(window: Int) }
    var txAgg: TxAggState = .none
    var txAggDialog: UInt8 = 0
    /// Set to false to send every frame on its own (no A-MPDU).
    public var aggregationEnabled = true
    public private(set) var txAggregated = 0
    public var aggregationActive: Bool { if case .active = txAgg { return true }; return false }
    var bigProbeCounter = 0
    /// Attempts per frame inside an A-MPDU agreement (1 to 63).
    public var aggregateRetries: UInt32 = 31
    var txAggGaveUp = false
    /// Reorder statistics: frames delivered in order, duplicates dropped, window slides, holes given up on.
    public private(set) var reorderStats = (inOrder: 0, duplicates: 0, slides: 0, holesGivenUp: 0, ampduFrames: 0)
    /// A-MSDU frames whose subframes could not be parsed (or that looked like an A-MSDU injection) and were dropped.
    public private(set) var malformedAMSDUs = 0
    public private(set) var lastBeacon = Date()
    /// When a data frame from the access point last decrypted and passed the replay check. Counts as a sign of life
    /// alongside beacons, which can be missed for a while under heavy traffic.
    public private(set) var lastHeardFromAP = Date()
    /// Smoothed signal strength of the access point's beacons in dBm (nil until one is heard).
    public private(set) var signalDBm: Int?
    let lock = NSRecursiveLock()          // HostNet and the TX path are shared by the RX loop and the tunnel reader
    let net: HostNet
    /// Ask the DHCP server for direct (unicast) replies instead of broadcasts. Set automatically when the network's
    /// group cipher is not CCMP; can be forced for testing.
    public var unicastDHCPReplies: Bool {
        get { !net.broadcastFlagForDiscover }
        set { net.broadcastFlagForDiscover = !newValue }
    }
    public var dataRate: UInt8 = Rate.ofdm24
    /// Choose each unicast data frame's rate with the rate controller (the default). Set to false to force `dataRate`.
    public var autoRate = true
    public private(set) var rateControl: RateController?
    /// Whether transmitted HT/VHT frames use the short guard interval (decided from the AP's advertised capabilities).
    public private(set) var useShortGI = false
    /// TX reports received from the chip, how many of them were failures, and the rate each frame ended up at.
    public private(set) var txReports = 0, txReportFailures = 0
    public private(set) var txFinalRates: [UInt8: Int] = [:]
    private let reportLock = NSLock()
    /// When transmit reports show nothing getting through for a long stretch, data frames go out at a plain fixed rate
    /// for a while (no HT/VHT, no aggregation), the way they did before rate control existed.
    private var consecutiveTxFailures = 0
    private var legacyUntil: Date?
    public private(set) var legacyFallbacks = 0
    public var stats = (txFrames: 0, rxFrames: 0, rxDecryptFail: 0)
    /// How many received data frames used each rate index (0-3 CCK, 4-11 OFDM, 12+ HT/VHT).
    public private(set) var rxRates: [UInt8: Int] = [:]

    public init(sta: Station) {
        self.sta = sta
        self.net = HostNet(mac: sta.mac)
        // 802.11n stations send at an HT rate, others at legacy OFDM 24 Mb/s. Moderate on purpose: without
        // aggregation on the transmit side a faster rate gains nothing and loses range.
        // HT data rates are only verified on 5 GHz so far: 2.4 GHz networks use plain 24 Mb/s OFDM, which every AP decodes.
        self.dataRate = (sta.htActive && sta.channel > 14) ? Rate.htMCS(3) : Rate.ofdm24
        // Broadcast frames from the AP use the group cipher. If that is not CCMP we cannot read them, so ask
        // for unicast DHCP replies, which use the pairwise (CCMP) key.
        if let ap = sta.apInfo, let group = Dot11.rsnGroupCipher(ap.rsnIE), group.last != 4 {
            net.broadcastFlagForDiscover = false
        }
        setUpRateControl()
    }

    /// Candidate rates from what the association negotiated and what the AP advertises.
    private func setUpRateControl() {
        let widthMHz: Int
        switch sta.width { case .w20: widthMHz = 20; case .w40: widthMHz = 40; case .w80: widthMHz = 80 }
        var options: [RateOption]
        if let ap = sta.apInfo, sta.htActive {
            if sta.vhtActive && widthMHz == 80 { useShortGI = ap.vhtCapInfo & 0x20 != 0 }
            else if widthMHz >= 40 { useShortGI = ap.htCapInfo & 0x40 != 0 }
            else { useShortGI = ap.htCapInfo & 0x20 != 0 }
            options = RateTable.options(vht: sta.vhtActive, ht: true, widthMHz: widthMHz, shortGI: useShortGI,
                                        maxVHTMCS: ap.maxVHTMCS1SS, htMCSMask: ap.htRxMCS0)
        } else {
            options = RateTable.options(vht: false, ht: false, widthMHz: 20, shortGI: false)
        }
        rateControl = RateController(options: options)
        sta.onC2H = { [weak self] payload in self?.handleC2H(payload) }
    }

    /// A report from the firmware. Only TX reports (id 3) are used: id, sequence, then flags, macid, retry count,
    /// queue time (2 bytes), final rate (r12a_c2h_tx_rpt).
    private func handleC2H(_ payload: [UInt8]) {
        guard payload.count >= 8, payload[0] == 0x03 else { return }
        let flags = payload[2]
        let retries = Int(payload[4] & 0x3f)
        let finalRate = payload[7]
        let delivered = flags & 0xc0 == 0                   // not RETRY_OVER (0x80), not LIFE_EXPIRE (0x40)
        reportLock.lock()
        txReports += 1
        if !delivered { txReportFailures += 1 }
        txFinalRates[finalRate, default: 0] += 1
        if delivered { consecutiveTxFailures = 0 }
        else {
            consecutiveTxFailures += 1
            if consecutiveTxFailures >= 40 && legacyUntil.map({ Date() > $0 }) ?? true {
                legacyUntil = Date().addingTimeInterval(15)
                legacyFallbacks += 1
                consecutiveTxFailures = 0
                log("40 frames in a row were not delivered; using the plain fixed rate for 15 seconds")
            }
        }
        reportLock.unlock()
        rateControl?.report(rate: finalRate, attempts: retries + 1, delivered: delivered)
    }

    static func now() -> TimeInterval { Date().timeIntervalSinceReferenceDate }

    // MARK: Frame send

    func sendEAPOL(_ eapol: [UInt8]) throws {
        let header = DataFrames.toAPHeader(bssid: sta.bssid, sa: sta.mac, da: sta.bssid, protected: false)
        let body = DataFrames.llcSnap(etherType: DataFrames.etherTypeEAPOL) + eapol
        try sta.chip.transmit(frame: header + body, rate: Rate.ofdm6, macid: 0, queue: .data(tid: 0))
    }

    public func sendEthernet(_ e: [UInt8]) throws {
        guard let (da, body) = DataFrames.body(forEthernet: e) else { return }
        let protected = tk != nil
        // 802.11n stations send QoS data frames; the sequence number is ours, not the hardware's.
        let qos = sta.htActive
        var seq: UInt16?
        let header: [UInt8]
        if qos {
            txSeq = (txSeq + 1) & 0x0fff
            seq = txSeq
            header = DataFrames.toAPQoSHeader(bssid: sta.bssid, sa: sta.mac, da: da, protected: protected, tid: 0, seq: txSeq)
        } else {
            header = DataFrames.toAPHeader(bssid: sta.bssid, sa: sta.mac, da: da, protected: protected)
        }
        let frame: [UInt8]
        if let key = tk {
            txPN += 1
            frame = CCMP.encrypt(tk: key, header: header, pn: txPN, keyID: 0, payload: body)
        } else {
            frame = header + body
        }
        // Broadcast and multicast frames (DHCP, ARP) go at a plain legacy rate: every access point decodes it,
        // while some handle group addressed frames at an HT rate badly.
        let groupAddressed = da.first.map { $0 & 1 == 1 } ?? false
        if !groupAddressed && qos { try maintainTxAggregation() }
        reportLock.lock(); let legacy = legacyUntil.map { Date() < $0 } ?? false; reportLock.unlock()
        if legacy && !groupAddressed {
            try sta.chip.transmit(frame: frame, rate: Rate.ofdm24, macid: 0, queue: .data(tid: 0), qosSeq: seq)
        } else if groupAddressed {
            try sta.chip.transmit(frame: frame, rate: Rate.ofdm6, macid: 0, queue: .data(tid: 0), qosSeq: seq)
        } else if autoRate, let rc = rateControl {
            var choice = rc.next(bytes: frame.count)
            // A lost or duplicated large frame costs more than a small one, so trials of other rates use mostly small frames.
            if choice.isProbe && frame.count > 300 {
                bigProbeCounter += 1
                if bigProbeCounter % 16 != 0 { choice = RateChoice(rate: rc.currentRate, isProbe: false) }
            }
            // The chip is told not to fall back to other rates, so each TX report describes the rate we chose.
            if choice.isProbe {
                // A trial of a faster rate: one attempt only. If it is lost, an identical copy (retry bit set, same
                // sequence number and packet number) goes out right behind it at the current rate, so experiments
                // never drop traffic. A receiver that got both discards the second as a duplicate.
                try sta.chip.transmit(frame: frame, rate: choice.rate, macid: 0, queue: .data(tid: 0), retries: 1,
                                      qosSeq: seq, shortGI: useShortGI, report: true, fixedRate: true)
                var again = frame
                again[1] |= 0x08
                try sta.chip.transmit(frame: again, rate: rc.currentRate, macid: 0, queue: .data(tid: 0), retries: 7,
                                      qosSeq: seq, shortGI: useShortGI, report: true, fixedRate: true)
            } else {
                let agg = aggregateParams
                if agg != nil { txAggregated += 1 }
                // Inside a Block Ack agreement a frame the chip gives up on leaves a hole the AP waits on, so such
                // frames are tried many more times before they are abandoned.
                try sta.chip.transmit(frame: frame, rate: choice.rate, macid: 0, queue: .data(tid: 0), retries: agg != nil ? aggregateRetries : 7,
                                      qosSeq: seq, shortGI: useShortGI, report: true, aggregate: agg, fixedRate: true)
            }
        } else {
            try sta.chip.transmit(frame: frame, rate: dataRate, macid: 0, queue: .data(tid: 0), qosSeq: seq, shortGI: useShortGI)
        }
        stats.txFrames += 1
    }

    func sendAll(_ frames: [[UInt8]]) throws { for f in frames { try sendEthernet(f) } }

    /// Ask the access point for a Block Ack agreement so the chip can aggregate our data frames. Retried a few times;
    /// if the AP refuses or never answers we simply keep sending single frames.
    func maintainTxAggregation() throws {
        guard aggregationEnabled, sta.htActive, handshakeDone, !txAggGaveUp else { return }
        switch txAgg {
        case .active: return
        case .none:
            txAggDialog &+= 1
            txAgg = .requested(since: Date(), dialog: txAggDialog, tries: 1)
            try sendAddbaRequest(dialog: txAggDialog)
        case let .requested(since, dialog, tries):
            guard Date().timeIntervalSince(since) > 1.0 else { return }
            if tries >= 3 { txAgg = .none; txAggGaveUp = true; if verbose { log("no ADDBA response, not aggregating") }; return }
            txAgg = .requested(since: Date(), dialog: dialog, tries: tries + 1)
            try sendAddbaRequest(dialog: dialog)
        }
    }

    private func sendAddbaRequest(dialog: UInt8) throws {
        let ssn = (txSeq &+ 1) & 0x0fff
        if verbose { log("sending ADDBA request for TID 0, starting sequence \(ssn)") }
        try sta.chip.transmit(frame: Frames.addbaRequest(src: sta.mac, bssid: sta.bssid, dialog: dialog, tid: 0, bufferSize: 64, ssn: ssn),
                              rate: sta.chip.managementRate, queue: .management)
    }

    public struct DeliveryCheck {
        public let sent: Int
        public let withoutAggregation: Int
        public let withAggregation: Int
        public let aggregationKept: Bool
        public let note: String
    }

    /// Before relying on aggregation with a new access point, check that bursts still get through: send the same burst
    /// of ping requests to `host` without and then with a Block Ack agreement and compare the replies. If the aggregated
    /// burst does markedly worse, the agreement is ended and the session keeps sending single frames. Costs about
    /// three seconds. Returns nil when there is nothing to check (no HT, aggregation off or refused).
    @discardableResult
    public func verifyAggregation(host: String, burst: Int = 20, payload: Int = 600) throws -> DeliveryCheck? {
        guard aggregationEnabled, sta.htActive, handshakeDone, !txAggGaveUp else { return nil }
        aggregationEnabled = false
        let base = try echoBurst(host: host, payload: payload, count: burst, window: burst, maxSeconds: 1.5)
        try pump(duration: 0.8)                                  // lets a rate-limiting gateway recover
        aggregationEnabled = true
        _ = try? ping(host, seq: 1, timeout: 0.4)                // the first unicast frame asks for the agreement
        try pump(duration: 0.8) { aggregationActive || txAggGaveUp }
        guard aggregationActive else {
            return DeliveryCheck(sent: burst, withoutAggregation: base.received, withAggregation: base.received, aggregationKept: false,
                                 note: "the access point did not accept a Block Ack agreement, sending single frames")
        }
        try pump(duration: 0.8)
        let agg = try echoBurst(host: host, payload: payload, count: burst, window: burst, maxSeconds: 1.5)
        if base.received >= 8 && agg.received * 2 < base.received {
            endTxAggregation()
            return DeliveryCheck(sent: burst, withoutAggregation: base.received, withAggregation: agg.received, aggregationKept: false,
                                 note: "aggregated bursts were not delivered as well, aggregation switched off for this connection")
        }
        return DeliveryCheck(sent: burst, withoutAggregation: base.received, withAggregation: agg.received, aggregationKept: true,
                             note: base.received < 8 ? "the gateway answered too few pings to judge, keeping aggregation" : "aggregated bursts are delivered")
    }

    /// End our Block Ack agreement and stop aggregating for the rest of this connection.
    func endTxAggregation() {
        aggregationEnabled = false
        txAggGaveUp = true
        txAgg = .none
        rateControl?.framesPerExchange = 1
        try? sta.chip.transmit(frame: Frames.delba(src: sta.mac, bssid: sta.bssid, tid: 0, initiator: true),
                               rate: sta.chip.managementRate, queue: .management)
    }

    /// A-MPDU parameters for the next data frame, when an agreement is active.
    var aggregateParams: AggregateParams? {
        guard aggregationEnabled, case let .active(window) = txAgg, let ap = sta.apInfo else { return nil }
        return AggregateParams(density: ap.ampduDensity, maxFrames: UInt8(max(1, min(31, window / 2))))
    }

    /// IP packet from the host (for example from the tunnel) to the network.
    public func sendIP(_ packet: [UInt8]) throws {
        // Wait for room in the USB queue before taking the lock: a full queue would otherwise hold up the receive
        // path, which needs the same lock, for as long as it takes to drain.
        sta.chip.waitForTXRoom(queue: .data(tid: 0))
        lock.lock(); defer { lock.unlock() }
        try sendAll(net.send(ipPacket: packet, now: Self.now()))
    }

    // MARK: Frame receive

    /// Handle one received frame. Returns true if it was a data frame for us.
    @discardableResult
    func handle(_ f: RxFrame) throws -> Bool {
        lock.lock(); defer { lock.unlock() }
        watchLink(f)
        if f.crcError { return false }
        try handleBlockAck(f)
        if verbose, f.frame.count >= 24, Array(f.frame[4..<10]) == sta.mac || f.frame[4] & 1 == 1,
           Array(f.frame[10..<16]) == sta.bssid, (f.frame[0] >> 2) & 3 != 0 || (f.frame[0] >> 4) != 8 {
            log(String(format: "rx frame fc=%02x%02x len=%d rate=%d", f.frame[0], f.frame[1], f.frame.count, f.rateIndex))
        }
        guard let info = DataFrames.parse(f.frame), info.fromDS, !info.toDS,
              info.a2 == sta.bssid, info.hasPayload else { return false }
        let forUs = info.a1 == sta.mac
        let group = info.a1.first.map { $0 & 1 == 1 } ?? false
        guard forUs || group else { return false }
        let tid = info.qos ? f.frame[info.qosOffset] & 0x0f : nil
        // A-MSDU (several MSDUs in one frame). We decline them inside A-MPDUs in the Block Ack setup, but every HT
        // station must accept them on their own, and some access points send them.
        let amsdu = info.qos && f.frame[info.qosOffset] & 0x80 != 0
        var body: [UInt8]
        var pn: UInt64?
        if info.protected {
            if !forUs && groupCipher == .tkip {
                // TKIP group key: 16 byte temporal key, then the 8 byte Michael key the AP transmits with.
                guard let key = gtk, key.count >= 24 else { stats.rxDecryptFail += 1; return true }
                switch TKIP.decryptChecked(tk: Array(key[0..<16]), micKey: Array(key[16..<24]), frame: f.frame) {
                case .success(let d):
                    body = d.payload
                    pn = d.tsc
                    groupFramesDecrypted += 1
                case .failure(let why):
                    stats.rxDecryptFail += 1
                    if why == .badMIC { tkipMICFailures += 1 }
                    return true
                }
            } else {
                guard let key = forUs ? tk : gtk, let d = CCMP.decrypt(tk: key, frame: f.frame) else { stats.rxDecryptFail += 1; return true }
                body = d.payload
                pn = d.pn
                if !forUs { groupFramesDecrypted += 1 }
            }
        } else {
            body = Array(f.frame[info.headerLength...])
        }
        stats.rxFrames += 1
        rxRates[f.rateIndex, default: 0] += 1
        // TKIP's Michael MIC covers non-QoS frames and TID 0 frames alike as priority 0, so they share a replay
        // counter; otherwise a frame could be replayed in the other form. CCMP binds the TID into its AAD.
        let tkipGroup = !forUs && groupCipher == .tkip
        let pending = RxPending(info: info, body: body, pn: pn, replaySlot: tid.map(Int.init) ?? (tkipGroup ? 0 : Self.nonQoSReplaySlot),
                                amsdu: amsdu, since: Date())
        if forUs, let tid, info.subtype == 8 {
            if reorder[tid] != nil {
                let seq = (UInt16(f.frame[22]) | UInt16(f.frame[23]) << 8) >> 4
                try reorderInsert(tid: tid, seq: seq, pending)
                return true
            }
        }
        try deliver(pending)
        return true
    }

    /// Hand one received MPDU to the upper layers: replay check, then each MSDU it carries to EAPOL or Ethernet.
    func deliver(_ p: RxPending) throws {
        if let pn = p.pn {
            // Replay protection: the packet number must increase within the frame's TID (CCMP.decrypt does not check it).
            // Done here, after reordering, so a retransmitted subframe is not mistaken for a replay.
            let slot = p.replaySlot
            if p.info.a1 == sta.mac { guard pn > rxPN[slot] else { stats.rxDecryptFail += 1; return }; rxPN[slot] = pn }
            else { guard pn > gtkPN[slot] else { stats.rxDecryptFail += 1; return }; gtkPN[slot] = pn }
            lastHeardFromAP = Date()
        }
        if p.amsdu {
            guard let subframes = DataFrames.amsduSubframes(p.body) else { malformedAMSDUs += 1; return }
            for s in subframes where s.da == sta.mac || s.da[0] & 1 == 1 {
                try deliverMSDU(s.msdu, da: s.da, sa: s.sa)
            }
        } else {
            try deliverMSDU(p.body, da: p.info.a1, sa: p.info.a3)
        }
    }

    private func deliverMSDU(_ msdu: [UInt8], da: [UInt8], sa: [UInt8]) throws {
        if let eapol = DataFrames.eapol(body: msdu) {
            guard let sup = supplicant else { return }
            let actions = sup.handle(eapol: eapol)
            if let k = EAPOLKey.parse(eapol), k.keyInfo == 0x008a { msg1Count += 1 }
            if verbose, let k = EAPOLKey.parse(eapol) {
                log(String(format: "EAPOL-Key received: keyInfo=0x%04x replay=%llu -> %d action(s)", k.keyInfo, k.replayCounter, actions.count))
            }
            try perform(actions)
        } else if let eth = DataFrames.ethernet(da: da, sa: sa, body: msdu) {
            if sa == sta.mac { return }                     // our own broadcast reflected by the AP
            try sendAll(net.receive(ethernet: eth, now: Self.now()))
        }
    }

    // MARK: Block Ack receive side (A-MPDU)

    static func seqDiff(_ a: UInt16, _ b: UInt16) -> Int {
        var d = (Int(a) - Int(b)) & 0xfff
        if d >= 2048 { d -= 4096 }
        return d
    }

    /// ADDBA Request, DELBA and Block Ack Request frames from the AP.
    func handleBlockAck(_ f: RxFrame) throws {
        let b = f.frame
        // Management action frame from the AP to us, category 3 (Block Ack).
        if b.count >= 29, (b[0] >> 2) & 3 == 0, b[0] >> 4 == 13, Array(b[10..<16]) == sta.bssid,
           Array(b[4..<10]) == sta.mac, b[24] == 3 {
            switch b[25] {
            case 0 where b.count >= 33:                      // ADDBA Request
                let dialog = b[26]
                let params = UInt16(b[27]) | UInt16(b[28]) << 8
                let ssn = (UInt16(b[31]) | UInt16(b[32]) << 8) >> 4
                let tid = UInt8((params >> 2) & 0xf)
                // A repeated request (the AP restarting the agreement) must not drop what is already buffered.
                try flushReorder(tid: tid)
                reorder[tid] = ReorderState(winStart: ssn)
                baAgreements += 1
                if verbose { log("ADDBA request for TID \(tid), starting sequence \(ssn), accepting with a window of 64") }
                try sta.chip.transmit(frame: Frames.addbaResponse(src: sta.mac, bssid: sta.bssid, dialog: dialog, tid: tid, bufferSize: 64),
                                      rate: Rate.ofdm6, queue: .management)
            case 1 where b.count >= 33:                      // ADDBA Response to our request
                let status = UInt16(b[27]) | UInt16(b[28]) << 8
                let params = UInt16(b[29]) | UInt16(b[30]) << 8
                if case let .requested(_, dialog, _) = txAgg, dialog == b[26] {
                    if status == 0 && (params >> 2) & 0xf == 0 {
                        let size = Int((params >> 6) & 0x3ff)
                        txAgg = .active(window: size == 0 ? 8 : min(size, 64))
                        rateControl?.framesPerExchange = 12
                        if verbose { log("ADDBA accepted by the access point, window \(size)") }
                    } else {
                        txAgg = .none; txAggGaveUp = true
                        if verbose { log("ADDBA refused (status \(status))") }
                    }
                }
            case 2:                                          // DELBA
                let params = UInt16(b[26]) | UInt16(b[27]) << 8
                let tid = UInt8(params >> 12)
                if params & 0x0800 == 0 {                    // sent by the recipient: our transmit agreement is over
                    if tid == 0 { txAgg = .none; txAggGaveUp = true; rateControl?.framesPerExchange = 1 }
                    if verbose { log("DELBA from the access point ends our transmit agreement") }
                } else {
                    try flushReorder(tid: tid)
                    if verbose { log("DELBA for TID \(tid)") }
                }
            default: break
            }
        }
        // Block Ack Request control frame: move the window forward to its starting sequence number.
        if b.count >= 20, (b[0] >> 2) & 3 == 1, b[0] >> 4 == 8, Array(b[4..<10]) == sta.mac, Array(b[10..<16]) == sta.bssid {
            let tid = UInt8((UInt16(b[16]) | UInt16(b[17]) << 8) >> 12)
            let ssn = (UInt16(b[18]) | UInt16(b[19]) << 8) >> 4
            if var st = reorder[tid], Self.seqDiff(ssn, st.winStart) > 0 {
                try releaseUpTo(&st, ssn)
                reorder[tid] = st
            }
        }
    }

    /// Insert an MPDU into the reorder window and release whatever is now in order.
    func reorderInsert(tid: UInt8, seq: UInt16, _ p: RxPending) throws {
        guard var st = reorder[tid] else { return }
        var d = Self.seqDiff(seq, st.winStart)
        if d < 0 { reorderStats.duplicates += 1; return }    // old or duplicate
        if d >= 64 {                                         // far ahead: slide the window, flushing what falls out
            reorderStats.slides += 1
            try releaseUpTo(&st, UInt16((Int(seq) - 63) & 0xfff))
            d = Self.seqDiff(seq, st.winStart)
        }
        if st.buf[seq] == nil { st.buf[seq] = p }
        try releaseInOrder(&st)
        reorder[tid] = st
    }

    func releaseInOrder(_ st: inout ReorderState) throws {
        while let p = st.buf.removeValue(forKey: st.winStart) {
            st.winStart = (st.winStart + 1) & 0xfff
            reorderStats.inOrder += 1
            try deliver(p)
        }
    }

    /// Deliver everything buffered below `newStart` (in order, skipping holes) and move the window there.
    func releaseUpTo(_ st: inout ReorderState, _ newStart: UInt16) throws {
        while st.winStart != newStart {
            if let p = st.buf.removeValue(forKey: st.winStart) { try deliver(p) }
            st.winStart = (st.winStart + 1) & 0xfff
        }
        try releaseInOrder(&st)
    }

    /// End the reorder window for `tid`, delivering everything still buffered in sequence order.
    func flushReorder(tid: UInt8) throws {
        guard var st = reorder[tid] else { return }
        reorder[tid] = nil
        try releaseUpTo(&st, UInt16((Int(st.winStart) + 4095) & 0xfff))
    }

    /// A hole that is not filled within 100 ms is given up on, so one lost frame cannot stall the stream.
    func flushStaleReorder(now: Date) throws {
        for tid in Array(reorder.keys) {
            guard var st = reorder[tid], let oldest = st.buf.values.map({ $0.since }).min(),
                  now.timeIntervalSince(oldest) > 0.1,
                  let first = st.buf.keys.min(by: { Self.seqDiff($0, st.winStart) < Self.seqDiff($1, st.winStart) }) else { continue }
            reorderStats.holesGivenUp += 1
            try releaseUpTo(&st, first)
            reorder[tid] = st
        }
    }

    /// Track beacons and deauthentication/disassociation from our AP.
    func watchLink(_ f: RxFrame) {
        let b = f.frame
        guard !f.crcError, b.count >= 24, (b[0] >> 2) & 3 == 0, Array(b[10..<16]) == sta.bssid else { return }
        switch b[0] >> 4 {
        case 8:
            lastBeacon = Date()
            if f.rssi != 0 { signalDBm = signalDBm.map { ($0 * 3 + f.rssi) / 4 } ?? f.rssi }
        case 10, 12:
            if b.count >= 26 { deauthReason = UInt16(b[24]) | UInt16(b[25]) << 8 }
            if Array(b[4..<10]) == sta.mac || b[4] & 1 == 1 { linkLost = b[0] >> 4 == 12 ? "deauthenticated by the access point" : "disassociated by the access point" }
        default: break
        }
    }

    func perform(_ actions: [Supplicant.Action]) throws {
        for a in actions {
            switch a {
            case let .send(eapol):
                if verbose, let k = EAPOLKey.parse(eapol) { log(String(format: "EAPOL-Key sent: keyInfo=0x%04x", k.keyInfo)) }
                try sendEAPOL(eapol)
            case let .installPTK(key): tk = key; txPN = 0; rxPN = rxPN.map { _ in 0 }; log("pairwise key installed")
            case let .installGTK(key, id, _): gtk = key; gtkID = id; gtkPN = gtkPN.map { _ in 0 }; log("group key installed (id \(id), \(groupCipher == .tkip ? "TKIP" : "CCMP"))")
            case .complete: handshakeDone = true; log("4-way handshake complete")
            case let .failure(why): log("handshake frame rejected: \(why)")      // non-latching, the AP may retransmit
            }
        }
    }

    /// Process incoming frames and timers for `duration` seconds or until `until` returns true.
    public func pump(duration: TimeInterval, until: () -> Bool = { false }) throws {
        let end = Date().addingTimeInterval(duration)
        while Date() < end && !until() {
            for f in try sta.rx.poll(timeout: 0.03) { try handle(f) }
            try tickLocked()
        }
    }

    func tickLocked() throws {
        lock.lock(); defer { lock.unlock() }
        try flushStaleReorder(now: Date())
        try sendAll(net.tick(now: Self.now()))
    }

    // MARK: Connect

    /// The pairwise master key for a passphrase and network name (PBKDF2, 4096 rounds). Store this instead of the
    /// passphrase when a background service needs to rejoin without asking.
    public static func derivePMK(passphrase: String, ssid: String) -> [UInt8] {
        WPA2.pmk(passphrase: passphrase, ssid: Array(ssid.utf8))
    }

    /// Same, from raw bytes (so the caller can wipe its buffer; no Swift String is created).
    public static func derivePMK(passphraseBytes: [UInt8], ssid: String) -> [UInt8] {
        WPA2.pmk(passphraseBytes: passphraseBytes, ssid: Array(ssid.utf8))
    }

    /// Run the 4-way handshake from a passphrase. Association must already be done.
    public func handshake(passphrase: String, ssid: String) throws {
        try handshake(pmk: Self.derivePMK(passphrase: passphrase, ssid: ssid), ssid: ssid)
    }

    /// Run the 4-way handshake from a stored PMK. Association must already be done.
    public func handshake(pmk: [UInt8], ssid: String) throws {
        guard let ap = sta.apInfo else { throw SessionError.handshakeFailed("not associated") }
        let sup = Supplicant(pmk: pmk, aa: sta.bssid, spa: sta.mac, ownRSN: Dot11.ownRSNElement(ap: ap.rsnIE))
        sup.expectedAPRSN = ap.rsnIE         // refuse a Msg3 whose RSN element differs from the beacon (downgrade protection)
        supplicant = sup
        try pump(duration: 6.0) { handshakeDone }
        guard handshakeDone else {
            var why = "the 4-way handshake did not complete (received handshake message 1 \(msg1Count) time(s))"
            if let r = deauthReason { why += "; the access point deauthenticated us, reason \(r)" }
            if msg1Count > 0 { why += ". Our replies were sent but not accepted, which almost always means the passphrase is wrong" }
            else { why += ". The access point never started the handshake" }
            throw SessionError.timeout(why)
        }
    }

    /// The address configuration obtained from DHCP, as plain strings.
    public struct LeaseInfo {
        public let address: String, subnetMask: String, router: String?, dns: [String], leaseSeconds: UInt32
    }

    static func info(_ l: DHCPLease) -> LeaseInfo {
        LeaseInfo(address: l.address.description, subnetMask: l.subnetMask.description, router: l.router?.description,
                  dns: l.dnsServers.map { $0.description }, leaseSeconds: l.leaseSeconds)
    }

    /// Get an address by DHCP.
    /// Get a lease. With `previousAddress` (dotted quad) the server is first asked for that address again (INIT-REBOOT).
    /// `stop` ends the wait early; the call then fails like a timeout.
    public func dhcp(timeout: TimeInterval = 15, previousAddress: String? = nil, stop: @escaping () -> Bool = { false }) throws -> LeaseInfo {
        let previous = previousAddress.flatMap { IPv4Address(string: $0) }
        lock.lock(); let first = net.startDHCP(now: Self.now(), previousAddress: previous); try sendAll(first); lock.unlock()
        var stopped = false
        let stopRequested = { if !stopped && stop() { stopped = true }; return stopped }
        if previous != nil {
            // INIT-REBOOT resolves first (ACK, NAK, or HostNet giving up after its tries); discovery then still gets
            // the whole timeout. The limit on this first wait is only a safety net, never shorter than those tries.
            let rebootTime = Double(HostNet.dhcpMaxRebootAttempts) * HostNet.dhcpRebootRetry + 1
            try pump(duration: max(timeout, rebootTime)) { net.lease != nil || net.dhcpState != .rebooting || stopRequested() }
        }
        try pump(duration: timeout) { net.lease != nil || stopRequested() }
        guard let lease = net.lease else {
            throw SessionError.timeout("DHCP (no answer from the network's DHCP server; sent \(stats.txFrames) frames, received \(stats.rxFrames) data frames, \(stats.rxDecryptFail) failed decryption, \(rxRates.values.reduce(0, +)) counted by rate)")
        }
        return Self.info(lease)
    }

    /// Ping `host` (dotted quad) once; returns the round trip time in seconds, or nil on timeout.
    public func ping(_ host: String, seq: UInt16, timeout: TimeInterval = 2) throws -> Double? {
        guard let target = IPv4Address(string: host) else { return nil }
        var rtt: Double?
        lock.lock()
        net.onPingReply = { from, s, r in if from == target && s == seq { rtt = r } }
        try sendAll(net.ping(target: target, seq: seq, now: Self.now()))
        lock.unlock()
        try pump(duration: timeout) { rtt != nil }
        return rtt
    }
}

/// A flag shared between a thread and its owner.
final class StopFlag {
    private let lock = NSLock()
    private var value = false
    var isSet: Bool { lock.lock(); defer { lock.unlock() }; return value }
    func set() { lock.lock(); value = true; lock.unlock() }
}

extension Session {
    /// Bridge a utun interface to the network until the link is lost or `stop` returns true.
    /// IP packets from the system go out through the Wi-Fi link; packets from the network are written to the tunnel.
    /// The reader thread is stopped and joined before this returns, so nothing keeps the tunnel or chip alive.
    public func runTunnel(_ tunnel: Tunnel, stop: @escaping () -> Bool) throws {
        net.onIPPacket = { [weak tunnel] packet in try? tunnel?.writePacket(packet) }
        let readerStop = StopFlag()
        let readerDone = DispatchSemaphore(value: 0)
        let reader = Thread { [weak self] in
            defer { readerDone.signal() }
            while !readerStop.isSet {
                guard let self, self.linkLost == nil else { return }
                guard let packet = try? tunnel.readPacket() else { continue }   // nil: timed out, check the flag again
                try? self.sendIP(packet)
            }
        }
        reader.name = "utun-reader"
        reader.start()
        defer {
            readerStop.set()
            _ = readerDone.wait(timeout: .now() + 2)
            lock.lock(); net.onIPPacket = nil; lock.unlock()
        }
        // The access point counts as gone when neither a beacon nor a valid data frame has come from it for 8 seconds.
        let silent = { Date().timeIntervalSince(max(self.lastBeacon, self.lastHeardFromAP)) > 8 }
        try pump(duration: .infinity) { linkLost != nil || stop() || silent() }
        if linkLost == nil && silent() { linkLost = "nothing heard from the access point (no beacons, no data) for 8 seconds" }
    }
}

public struct EchoBurstResult {
    public let sent: Int, received: Int, payloadBytes: Int, seconds: Double
    /// Payload goodput in each direction (requests go up, replies come down), in Mbit/s.
    public var mbitPerSecondEachWay: Double { seconds > 0 ? Double(received * payloadBytes * 8) / seconds / 1e6 : 0 }
    public var lossPercent: Double { sent > 0 ? 100 * Double(sent - received) / Double(sent) : 0 }
}

extension Session {
    /// Fire large ICMP echo requests at `host` with a sliding window and count the replies. Measures the link
    /// in both directions at once (every reply carries the payload back). Not a substitute for a TCP test,
    /// but needs no root and no tunnel, so it is good for comparing rates and settings. Use a public host:
    /// ISP gateways rate-limit pings sent to themselves.
    public func echoBurst(host: String, payload: Int = 1400, count: Int = 300, window: Int = 8,
                          maxSeconds: TimeInterval = 8) throws -> EchoBurstResult {
        guard let dst = IPv4Address(string: host), let lease = net.lease else { throw SessionError.timeout("no lease") }
        let ident: UInt16 = 0xB00F
        var received = 0, nextSeq = 0, lost = 0
        lock.lock()
        net.onIPPacket = { pkt in
            // IPv4 header length, then ICMP echo reply (type 0) carrying our identifier.
            guard pkt.count >= 28, pkt[0] >> 4 == 4, pkt[9] == 1 else { return }
            let ihl = Int(pkt[0] & 0x0f) * 4
            guard pkt.count >= ihl + 8, pkt[ihl] == 0 else { return }
            if (UInt16(pkt[ihl + 4]) << 8 | UInt16(pkt[ihl + 5])) == ident { received += 1 }
        }
        lock.unlock()

        func packet(seq: Int) -> [UInt8] {
            var icmp: [UInt8] = [8, 0, 0, 0, UInt8(ident >> 8), UInt8(ident & 0xff), UInt8((seq >> 8) & 0xff), UInt8(seq & 0xff)]
            icmp += (0..<payload).map { UInt8(truncatingIfNeeded: $0 &+ seq) }
            let ck = internetChecksum(icmp)
            icmp[2] = UInt8(ck >> 8); icmp[3] = UInt8(ck & 0xff)
            let total = 20 + icmp.count
            var ip: [UInt8] = [0x45, 0, UInt8(total >> 8), UInt8(total & 0xff), UInt8((seq >> 8) & 0xff), UInt8(seq & 0xff),
                               0x40, 0, 64, 1, 0, 0] + lease.address.bytes + dst.bytes
            let ick = internetChecksum(Array(ip[0..<20]))
            ip[10] = UInt8(ick >> 8); ip[11] = UInt8(ick & 0xff)
            return ip + icmp
        }

        let start = Date()
        var lastProgress = start, lastReceived = 0
        while received + lost < count && Date().timeIntervalSince(start) < maxSeconds {
            while nextSeq < count && nextSeq - received - lost < window {
                try sendIP(packet(seq: nextSeq)); nextSeq += 1
            }
            for f in try sta.rx.poll(timeout: 0.005) { try handle(f) }
            try tickLocked()
            if received != lastReceived { lastReceived = received; lastProgress = Date() }
            else if Date().timeIntervalSince(lastProgress) > 0.3 {          // outstanding requests are lost
                lost += nextSeq - received - lost; lastProgress = Date()
            }
        }
        let elapsed = Date().timeIntervalSince(start)
        lock.lock(); net.onIPPacket = nil; lock.unlock()
        return EchoBurstResult(sent: nextSeq, received: received, payloadBytes: payload, seconds: elapsed)
    }
}
