// Transmit rate selection driven by the chip's per-frame TX reports.
//
// The chip reports, for every frame sent with SPE_RPT set, how many attempts it needed and whether it got through
// (r12a_ratectl_tx_complete in FreeBSD feeds the same data to net80211's rate control). This is a small
// Minstrel-style controller: it keeps a smoothed per-attempt success probability for each candidate rate, uses the
// rate with the best expected throughput, and probes higher rates and the next lower one. Old estimates for
// other rates expire, and a promising unmeasured lower rate can take over on a prior.
import Foundation

/// A candidate rate: the index used in TX descriptors and its nominal speed (Mbit/s) with the guard interval
/// and channel width in use.
public struct RateOption: Equatable {
    public let index: UInt8
    public let mbps: Double
    public init(index: UInt8, mbps: Double) { self.index = index; self.mbps = mbps }
}

public enum RateTable {
    /// 802.11n, one spatial stream. Nominal speeds for MCS 0 to 7 at 20 MHz with the long guard interval.
    private static let ht20: [Double] = [6.5, 13, 19.5, 26, 39, 52, 58.5, 65]
    /// 802.11ac, one spatial stream, 20 MHz (MCS 9 is not defined at this width).
    private static let vht20: [Double] = [6.5, 13, 19.5, 26, 39, 52, 58.5, 65, 78]
    /// 802.11ac, one spatial stream, 40 MHz.
    private static let vht40: [Double] = [13.5, 27, 40.5, 54, 81, 108, 121.5, 135, 162, 180]
    /// 802.11ac, one spatial stream, 80 MHz.
    private static let vht80: [Double] = [29.3, 58.5, 87.8, 117, 175.5, 234, 263.3, 292.5, 351, 390]
    private static let htIndexBase: UInt8 = 12
    private static let vhtIndexBase: UInt8 = 44
    private static let ofdm: [(UInt8, Double)] = [(4, 6), (5, 9), (6, 12), (7, 18), (8, 24), (9, 36), (10, 48), (11, 54)]

    /// Rates for a link. `widthMHz` is 20, 40 or 80; `maxVHTMCS` is the highest 1-stream VHT MCS the AP accepts (-1 if none);
    /// `htMCSMask` has bit n set when the AP accepts HT MCS n.
    public static func options(vht: Bool, ht: Bool, widthMHz: Int, shortGI: Bool, maxVHTMCS: Int = 9,
                               htMCSMask: UInt8 = 0xff) -> [RateOption] {
        let gi = shortGI ? 10.0 / 9.0 : 1.0
        var out: [RateOption] = []
        if vht && widthMHz >= 20 {
            let table = widthMHz >= 80 ? vht80 : (widthMHz >= 40 ? vht40 : vht20)
            for (n, mbps) in table.enumerated() where n <= maxVHTMCS { out.append(RateOption(index: vhtIndexBase + UInt8(n), mbps: mbps * gi)) }
        } else if ht {
            let scale = widthMHz >= 40 ? 135.0 / 65.0 : 1.0      // 40 MHz carries 108 instead of 52 data subcarriers (x 2.077)
            for (n, mbps) in ht20.enumerated() where htMCSMask & (1 << UInt8(n)) != 0 {
                out.append(RateOption(index: htIndexBase + UInt8(n), mbps: mbps * scale * gi))
            }
        }
        if out.isEmpty { out = ofdm.map { RateOption(index: $0.0, mbps: $0.1) } }
        return out.sorted { $0.mbps < $1.mbps }
    }
}

/// What to send the next data frame at.
public struct RateChoice: Equatable {
    public let rate: UInt8
    /// True when this frame is a trial of a rate we are not currently using. Send it with a small retry limit.
    public let isProbe: Bool
}

public final class RateController {
    private struct Stat {
        var prob = 0.0                  // smoothed per-attempt success probability
        var known = false               // true once seeded or measured
        var lastUpdated = 0             // frame count at the last estimate update
        var winAttempts = 0, winSuccesses = 0
        var totalAttempts = 0, totalSuccesses = 0
        var framesOK = 0, framesFailed = 0
        var skipProbes = 0              // probe turns to sit out after a hopeless result
    }

    public let options: [RateOption]
    private var stats: [Stat]
    private var best: Int
    private var frameCount = 0
    private var sinceProbe = 0
    private var probeCursor = 0
    private var upProbeCursor = 0
    private let lock = NSLock()
    /// A probe is sent after this many ordinary frames.
    public var probeInterval = 12
    /// Results folded into the estimate once this many attempts have been seen at a rate.
    public var windowSize = 6
    /// Smoothing: weight of the newest window.
    public var alpha = 0.4
    /// An estimate for a rate other than the current one expires after this many frames.
    public var staleAfterFrames = 600
    /// Success probability assumed when stepping down to a rate without a fresh estimate.
    public var downPrior = 0.85
    /// Fixed airtime per frame exchange in microseconds (contention, preamble, SIFS, acknowledgement). Small frames
    /// such as TCP ACKs take about the same time at any rate, so for them reliability matters more than speed.
    public var overheadMicros = 200.0
    /// Frames that typically share one exchange (one contention, preamble and acknowledgement). 1 without aggregation;
    /// with A-MPDU the fixed overhead is divided among them, which makes faster rates worth more.
    public var framesPerExchange: Double {
        get { lock.lock(); defer { lock.unlock() }; return _framesPerExchange }
        set { lock.lock(); _framesPerExchange = max(1, newValue); lock.unlock() }
    }
    private var _framesPerExchange = 1.0
    private var avgBytes = 1000.0

    /// `startIndex` picks the initial rate (default: about 40 percent of the way up the list).
    public init(options: [RateOption], startIndex: Int? = nil) {
        precondition(!options.isEmpty, "RateController needs at least one rate")
        self.options = options
        self.stats = Array(repeating: Stat(), count: options.count)
        let start = startIndex ?? max(0, min(options.count - 1, (options.count * 2) / 5))
        self.best = start
        stats[start].prob = 0.7       // a prior for the starting rate, replaced as results arrive
        stats[start].known = true
    }

    public var currentRate: UInt8 { lock.lock(); defer { lock.unlock() }; return options[best].index }

    /// Rate for the next frame of `bytes` bytes, occasionally probing a higher or lower rate.
    public func next(bytes: Int = 1500) -> RateChoice {
        lock.lock(); defer { lock.unlock() }
        frameCount += 1
        avgBytes = avgBytes * 0.97 + Double(bytes) * 0.03
        sinceProbe += 1
        if sinceProbe >= probeInterval, let p = probeCandidate() {
            sinceProbe = 0
            return RateChoice(rate: options[p].index, isProbe: true)
        }
        return RateChoice(rate: options[best].index, isProbe: false)
    }

    /// Record attempts used (retries + 1) and delivery. A folded window refreshes the rate's estimate.
    public func report(rate: UInt8, attempts: Int, delivered: Bool) {
        lock.lock(); defer { lock.unlock() }
        guard let i = options.firstIndex(where: { $0.index == rate }) else { return }
        let n = max(1, attempts)
        stats[i].winAttempts += n
        stats[i].winSuccesses += delivered ? 1 : 0
        stats[i].totalAttempts += n
        stats[i].totalSuccesses += delivered ? 1 : 0
        if delivered { stats[i].framesOK += 1 } else { stats[i].framesFailed += 1 }
        if stats[i].winAttempts >= windowSize || (!delivered && stats[i].winAttempts >= 3) {
            let p = Double(stats[i].winSuccesses) / Double(stats[i].winAttempts)
            let hadEstimate = hasEstimate(i)
            stats[i].prob = hadEstimate ? stats[i].prob * (1 - alpha) + p * alpha : p
            stats[i].known = true
            stats[i].lastUpdated = frameCount
            stats[i].winAttempts = 0; stats[i].winSuccesses = 0
            if stats[i].prob < 0.1 { stats[i].skipProbes = 8 }
            else if i > best && throughput(i) < throughput(best) { stats[i].skipProbes = 3 }
            else if !hadEstimate { stats[i].skipProbes = 0 }
            reselect()
        }
    }

    private func hasEstimate(_ i: Int) -> Bool {
        stats[i].known && (i == best || frameCount - stats[i].lastUpdated <= staleAfterFrames)
    }

    /// Expected goodput of an option in Mbit/s for the typical frame size: bits delivered per microsecond of airtime,
    /// where each delivered frame costs its fixed overhead plus its time on the air, divided by the chance an attempt
    /// succeeds. 0 for unknown, stale or hopeless rates.
    private func throughput(_ i: Int) -> Double {
        guard hasEstimate(i), stats[i].prob >= 0.1 else { return 0 }
        return throughput(i, probability: stats[i].prob)
    }

    private func throughput(_ i: Int, probability: Double) -> Double {
        let bits = avgBytes * 8
        return bits / ((overheadMicros / _framesPerExchange + bits / options[i].mbps) / probability)
    }

    private func reselect() {
        var top = best
        var topTP = throughput(best)
        if best > 0 {
            let lower = best - 1
            if !hasEstimate(lower), throughput(lower, probability: downPrior) > topTP * 1.10 {
                stats[lower].known = true
                stats[lower].prob = downPrior
                stats[lower].lastUpdated = frameCount
                stats[lower].skipProbes = 0
                best = lower
                return
            }
        }
        for i in options.indices where throughput(i) > topTP * 1.02 { top = i; topTP = throughput(i) }
        // If the current rate has collapsed and nothing else is usable, drop to the fastest lower rate that is not
        // known to be hopeless, so a run of failed probes on the next one down cannot pin us to a dead rate. If every
        // lower rate is freshly measured as hopeless, stay: the current one is no worse.
        if topTP == 0, let lower = (0..<best).last(where: { !(hasEstimate($0) && stats[$0].prob < 0.1) }) {
            top = lower
            stats[top].known = true
            stats[top].prob = max(hasEstimate(top) ? stats[top].prob : 0, 0.5)
            stats[top].lastUpdated = frameCount
        }
        best = top
    }

    /// Try the next step down every third turn, or right away if it needs a fresh estimate and best is struggling.
    /// Otherwise try the next step up, or the step after that every fourth up-probe. Bad results sit out until their
    /// skip count runs down or their estimate expires.
    private func probeCandidate() -> Int? {
        let lower = best - 1
        let above = (best + 1)..<options.count
        for i in max(0, lower)..<options.count where i != best {
            if !hasEstimate(i) { stats[i].skipProbes = 0 }
            else if stats[i].skipProbes > 0 { stats[i].skipProbes -= 1 }
        }
        probeCursor += 1
        if lower >= 0, stats[lower].skipProbes == 0,
           probeCursor % 3 == 0 || (stats[best].prob < 0.5 && !hasEstimate(lower)) {
            return lower
        }
        let eligible = above.filter { stats[$0].skipProbes == 0 }
        guard !eligible.isEmpty else { return nil }
        upProbeCursor += 1
        return upProbeCursor % 4 == 0 ? eligible[min(1, eligible.count - 1)] : eligible[0]
    }

    /// One line per rate that has been used, for diagnostics.
    public func summary(label: (UInt8) -> String) -> String {
        lock.lock(); defer { lock.unlock() }
        var parts: [String] = []
        for (i, o) in options.enumerated() where stats[i].totalAttempts > 0 {
            let s = stats[i]
            parts.append(String(format: "%@%@ %d ok/%d fail (%.0f%%/attempt)", i == best ? "*" : "", label(o.index), s.framesOK, s.framesFailed,
                                100 * Double(s.totalSuccesses) / Double(max(1, s.totalAttempts))))
        }
        return parts.joined(separator: ", ")
    }
}
