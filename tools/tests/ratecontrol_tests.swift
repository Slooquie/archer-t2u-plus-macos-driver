// Standalone tests for Sources/RTL8821AU/RateControl.swift: rate tables and convergence against a simulated channel.
//
//   S=<scratch dir>
//   cp tools/tests/ratecontrol_tests.swift $S/main.swift
//   swiftc -O -swift-version 5 -o $S/ratetest Sources/RTL8821AU/RateControl.swift $S/main.swift
//   $S/ratetest
import Foundation

var failures = 0
func check(_ name: String, _ ok: Bool, _ detail: @autoclosure () -> String = "") {
    print((ok ? "PASS " : "FAIL ") + name + (ok ? "" : "  " + detail()))
    if !ok { failures += 1 }
}

struct XorShift { var s: UInt64
    mutating func next() -> Double { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return Double(s % 1_000_000) / 1_000_000 }
}

// A simulated link: per-attempt success probability for each rate index.
struct Channel {
    var p: [UInt8: Double]
    /// Best rate by delivered bits per microsecond for frames of `bytes` (fixed 200 us overhead per attempt).
    func oracle(_ opts: [RateOption], bytes: Int = 1500) -> RateOption {
        func tp(_ o: RateOption) -> Double { let bits = Double(bytes * 8); return bits / ((200 + bits / o.mbps) / max(p[o.index] ?? 0, 1e-9)) }
        return opts.max { tp($0) < tp($1) }!
    }
}

/// Send `frames` frames through the controller. Returns (goodput as fraction of oracle airtime efficiency, probe count).
func run(_ rc: RateController, _ ch: Channel, frames: Int, rng: inout XorShift, retryLimit: Int = 7, bytes: Int = 1500) -> (delivered: Int, airtime: Double, probes: Int) {
    var delivered = 0, airtime = 0.0, probes = 0
    for _ in 0..<frames {
        let c = rc.next(bytes: bytes)
        if c.isProbe { probes += 1 }
        let limit = c.isProbe ? 2 : retryLimit
        let mbps = rc.options.first { $0.index == c.rate }!.mbps
        var attempts = 0, ok = false
        while attempts < limit && !ok { attempts += 1; airtime += Double(bytes * 8) / mbps + 200; ok = rng.next() < (ch.p[c.rate] ?? 0) }
        if ok { delivered += 1 }
        rc.report(rate: c.rate, attempts: attempts, delivered: ok)
    }
    return (delivered, airtime, probes)
}

// 1. Tables
do {
    let v80 = RateTable.options(vht: true, ht: true, widthMHz: 80, shortGI: true)
    check("VHT80 has MCS0-9", v80.count == 10 && v80.first?.index == 44 && v80.last?.index == 53, "\(v80)")
    check("VHT80 MCS9 short GI is 433 Mbit/s", abs(v80.last!.mbps - 433.3) < 0.2, "\(v80.last!.mbps)")
    let v20 = RateTable.options(vht: true, ht: true, widthMHz: 20, shortGI: false)
    check("VHT20 stops at MCS8", v20.count == 9 && v20.last?.mbps == 78)
    let h20 = RateTable.options(vht: false, ht: true, widthMHz: 20, shortGI: true)
    check("HT20 has MCS0-7, 72.2 Mbit/s top", h20.count == 8 && h20.first?.index == 12 && abs(h20.last!.mbps - 72.2) < 0.1, "\(h20.last!.mbps)")
    let h40 = RateTable.options(vht: false, ht: true, widthMHz: 40, shortGI: true)
    check("HT40 short GI top is 150 Mbit/s", abs(h40.last!.mbps - 150) < 0.1, "\(h40.last!.mbps)")
    let hm = RateTable.options(vht: false, ht: true, widthMHz: 20, shortGI: false, htMCSMask: 0x0f)
    check("HT mask limits the MCS set", hm.count == 4 && hm.last?.index == 15)
    let leg = RateTable.options(vht: false, ht: false, widthMHz: 20, shortGI: false)
    check("legacy falls back to OFDM 6-54", leg.count == 8 && leg.first?.index == 4 && leg.last?.mbps == 54)
    let vm = RateTable.options(vht: true, ht: true, widthMHz: 80, shortGI: false, maxVHTMCS: 7)
    check("VHT MCS cap honoured", vm.count == 8)
}

let ht = RateTable.options(vht: false, ht: true, widthMHz: 20, shortGI: true)
func idx(_ mcs: Int) -> UInt8 { UInt8(12 + mcs) }

// 2. Convergence on a static link
do {
    var rng = XorShift(s: 88172645463325252)
    let ch = Channel(p: [idx(0): 0.99, idx(1): 0.98, idx(2): 0.97, idx(3): 0.95, idx(4): 0.92, idx(5): 0.85, idx(6): 0.45, idx(7): 0.08])
    let rc = RateController(options: ht)
    let r = run(rc, ch, frames: 3000, rng: &rng)
    let best = ch.oracle(ht)
    check("static link: settles on the best rate", rc.currentRate == best.index, "got \(rc.currentRate) want \(best.index)")
    check("static link: probes stay under 20 percent", Double(r.probes) / 3000 < 0.20, "\(r.probes)")
    // Measure steady state efficiency over a further run.
    let r2 = run(rc, ch, frames: 3000, rng: &rng)
    let achieved = Double(r2.delivered) * 1500 * 8 / r2.airtime
    let oracleTP = 1500.0 * 8 / ((200 + 1500.0 * 8 / best.mbps) / ch.p[best.index]!)
    print(String(format: "     steady state %.1f Mbit/s, oracle %.1f Mbit/s", achieved, oracleTP))
    check("static link: steady throughput within 25 percent of the oracle", achieved > 0.75 * oracleTP, "\(achieved) vs \(oracleTP)")
}

// 3. Link degrades, then recovers
do {
    var rng = XorShift(s: 1234567)
    var ch = Channel(p: [idx(0): 0.99, idx(1): 0.99, idx(2): 0.98, idx(3): 0.97, idx(4): 0.95, idx(5): 0.93, idx(6): 0.9, idx(7): 0.85])
    let rc = RateController(options: ht)
    _ = run(rc, ch, frames: 3000, rng: &rng)
    check("good link: climbs to the top", rc.currentRate >= idx(6), "got \(rc.currentRate)")
    ch.p = [idx(0): 0.98, idx(1): 0.95, idx(2): 0.9, idx(3): 0.8, idx(4): 0.4, idx(5): 0.1, idx(6): 0.02, idx(7): 0.0]
    _ = run(rc, ch, frames: 1500, rng: &rng)
    check("link degrades: backs off to a working rate", rc.currentRate <= idx(3), "got \(rc.currentRate)")
    ch.p = [idx(0): 0.99, idx(1): 0.99, idx(2): 0.99, idx(3): 0.99, idx(4): 0.98, idx(5): 0.97, idx(6): 0.95, idx(7): 0.92]
    _ = run(rc, ch, frames: 4000, rng: &rng)
    check("link recovers: climbs again", rc.currentRate >= idx(6), "got \(rc.currentRate)")
}

// 3b. Small frames (TCP ACKs): airtime is mostly fixed overhead, so the reliable rate wins over the fast one
do {
    var rng = XorShift(s: 424242)
    // MCS6 and 7 are faster but lose a lot; for 60 byte frames the most reliable rate gives the best goodput.
    let ch = Channel(p: [idx(0): 0.99, idx(1): 0.99, idx(2): 0.98, idx(3): 0.97, idx(4): 0.95, idx(5): 0.9, idx(6): 0.7, idx(7): 0.5])
    let rc = RateController(options: ht)
    _ = run(rc, ch, frames: 6000, rng: &rng, bytes: 60)
    func goodput(_ i: UInt8, _ bytes: Double) -> Double { let m = ht.first { $0.index == i }!.mbps; return bytes * 8 / ((200 + bytes * 8 / m) / ch.p[i]!) }
    let want = ch.oracle(ht, bytes: 60)
    check("small frames: lands within 10 percent of the best goodput, away from the lossy fast rates",
          rc.currentRate <= idx(5) && goodput(rc.currentRate, 60) > 0.9 * goodput(want.index, 60), "got \(rc.currentRate) oracle \(want.index)")
    let rc2 = RateController(options: ht)
    _ = run(rc2, ch, frames: 6000, rng: &rng, bytes: 1500)
    check("large frames on the same link: prefers a faster rate", rc2.currentRate >= idx(4), "got \(rc2.currentRate)")
}

// 3c. Aggregation shares the fixed overhead among frames, so a faster rate with some loss beats a slower reliable one
do {
    var rng = XorShift(s: 777)
    let vht = RateTable.options(vht: true, ht: true, widthMHz: 80, shortGI: true)
    func v(_ n: Int) -> UInt8 { UInt8(44 + n) }
    // success per attempt measured on hardware after IQ calibration
    let ch = Channel(p: [v(0): 0.99, v(1): 0.99, v(2): 0.98, v(3): 0.93, v(4): 0.83, v(5): 0.49, v(6): 0.36, v(7): 0.12, v(8): 0.0, v(9): 0.0])
    let agg = RateController(options: vht); agg.framesPerExchange = 12
    _ = run(agg, ch, frames: 8000, rng: &rng)
    check("aggregated: settles on VHT4 (faster, 83 percent)", agg.currentRate == v(4), "got \(agg.currentRate)")
    check("framesPerExchange is clamped to at least 1", { let r = RateController(options: vht); r.framesPerExchange = 0; return r.framesPerExchange == 1 }())
}

// 4. The starting rate is dead
do {
    var rng = XorShift(s: 99)
    var p: [UInt8: Double] = [:]
    for (i, o) in ht.enumerated() { p[o.index] = i <= 1 ? 0.9 : 0.0 }
    let rc = RateController(options: ht)
    _ = run(rc, Channel(p: p), frames: 600, rng: &rng)
    check("only the lowest rates work: ends on one of them", rc.currentRate <= idx(1), "got \(rc.currentRate)")
}

// 5. Misc
do {
    let rc = RateController(options: ht)
    rc.report(rate: 200, attempts: 3, delivered: false)       // unknown rate: ignored
    check("report for an unknown rate is ignored", rc.next().rate >= idx(0))
    let one = RateController(options: [RateOption(index: 4, mbps: 6)])
    var ok = true
    for _ in 0..<100 { let c = one.next(); if c.rate != 4 || c.isProbe { ok = false }; one.report(rate: 4, attempts: 8, delivered: false) }
    check("a single rate is always used, never probed", ok)
    // Concurrency smoke test
    let rc2 = RateController(options: ht)
    let g = DispatchGroup()
    for t in 0..<4 {
        DispatchQueue.global().async(group: g) {
            var r = XorShift(s: UInt64(1000 + t))
            for _ in 0..<5000 { let c = rc2.next(); rc2.report(rate: c.rate, attempts: 1, delivered: r.next() < 0.9) }
        }
    }
    check("concurrent use does not crash", g.wait(timeout: .now() + 20) == .success)
    let rc3 = RateController(options: ht)
    rc3.report(rate: idx(3), attempts: 2, delivered: true)
    check("summary lists a used rate", rc3.summary(label: { "r\($0)" }).contains("r15 1 ok"), rc3.summary(label: { "r\($0)" }))
}

do {
    var rng = XorShift(s: 2026)
    let ch = Channel(p: [idx(0): 0.8, idx(1): 0.8, idx(2): 0.8, idx(3): 0.95,
                         idx(4): 0.3, idx(5): 0.05, idx(6): 0.05, idx(7): 0.05])
    let rc = RateController(options: ht, startIndex: 4)
    let r = run(rc, ch, frames: 3000, rng: &rng)
    let best = ch.oracle(ht)
    let achieved = Double(r.delivered) * 1500 * 8 / r.airtime
    let oracleTP = 1500.0 * 8 / ((200 + 1500.0 * 8 / best.mbps) / ch.p[best.index]!)
    check("steps down from a mediocre rate", rc.currentRate == idx(3) && achieved >= 0.85 * oracleTP,
          "got \(rc.currentRate) want \(idx(3)), goodput \(achieved) vs \(oracleTP)")
}

do {
    var rng = XorShift(s: 2027)
    let opts = Array(ht.suffix(2))
    let lower = opts[0].index, higher = opts[1].index
    let rc = RateController(options: opts, startIndex: 1)
    var ch = Channel(p: [lower: 0, higher: 1])
    let r = run(rc, ch, frames: 60, rng: &rng)
    // Let the measured lower rate age without another probe refreshing it.
    let probeInterval = rc.probeInterval
    rc.probeInterval = 2001
    _ = run(rc, ch, frames: 1940, rng: &rng)
    let beforeChange = rc.currentRate
    ch.p = [lower: 0.95, higher: 0.05]
    _ = run(rc, ch, frames: 8, rng: &rng)
    let afterChange = rc.currentRate
    rc.probeInterval = probeInterval
    _ = run(rc, ch, frames: 2992, rng: &rng)
    let best = ch.oracle(opts)
    check("stale stats are re-measured", r.probes >= 2 && beforeChange == higher && afterChange == lower && rc.currentRate == best.index,
          "got \(r.probes) early probes, rates \(beforeChange) before change, \(afterChange) after, \(rc.currentRate) at end, oracle \(best.index)")
}

do {
    var rng = XorShift(s: 2028)
    let ch = Channel(p: [idx(5): 0.6, idx(6): 1, idx(7): 0.05])
    let rc = RateController(options: ht, startIndex: 6)
    let frames = 3000
    let r = run(rc, ch, frames: frames, rng: &rng)
    let used = rc.summary(label: { "r\($0)" })
    let probedBoth = used.contains("r\(idx(5)) ") && used.contains("r\(idx(7)) ")
    check("down-probes are a small share", probedBoth && rc.currentRate == idx(6) && Double(r.probes) / Double(frames) < 0.15,
          "got \(rc.currentRate) with \(r.probes) probes in \(frames) frames (\(used))")
}

do {
    // The next rate down has been measured as hopeless by down-probes; then the current rate collapses too.
    // Only the lowest still works, and the controller must get there past the measured dead rate.
    var rng = XorShift(s: 2029)
    let opts = Array(ht.prefix(3))
    var ch = Channel(p: [opts[0].index: 0.95, opts[1].index: 0, opts[2].index: 1])
    let rc = RateController(options: opts, startIndex: 2)
    _ = run(rc, ch, frames: 300, rng: &rng)
    ch.p[opts[2].index] = 0.05
    let r = run(rc, ch, frames: 3000, rng: &rng)
    check("collapse: steps past a hopeless lower rate", rc.currentRate == opts[0].index && r.delivered > 2500,
          "got \(rc.currentRate), delivered \(r.delivered) of 3000")
}

do {
    // Both rates are bad, the lower one worse: the fallback must not move onto the measured dead rate.
    var rng = XorShift(s: 2030)
    let opts = Array(ht.prefix(2))
    var ch = Channel(p: [opts[0].index: 0, opts[1].index: 1])
    let rc = RateController(options: opts, startIndex: 1)
    _ = run(rc, ch, frames: 300, rng: &rng)
    ch.p[opts[1].index] = 0.04
    let r = run(rc, ch, frames: 3000, rng: &rng)
    check("collapse: stays off a lower rate measured as dead", r.delivered > 500, "delivered \(r.delivered) of 3000")
}

print(failures == 0 ? "ALL PASSED" : "\(failures) FAILED")
exit(failures == 0 ? 0 : 1)
