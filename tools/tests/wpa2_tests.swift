// Standalone tests for Sources/RTL8821AU/WPA2.swift and CCMP.swift. No test framework needed.
//
// This file uses top-level code, so swiftc needs it to be named main.swift when it is compiled
// together with other files. Build and run from the package root:
//
//   S=<scratch dir>
//   cp tools/tests/wpa2_tests.swift $S/main.swift
//   swiftc -O -swift-version 5 -o $S/wpa2test Sources/RTL8821AU/WPA2.swift Sources/RTL8821AU/CCMP.swift $S/main.swift
//   $S/wpa2test
//
// Prints PASS or FAIL per test and exits with status 1 if anything failed.
//
// Sources of the known-answer vectors (each is also cited next to its test):
//  - IEEE Std 802.11i-2004 Annex H.4 (passphrase to PSK) and H.5 (PRF). The values were read from
//    the copies of these vectors in hostap tests/test-sha1.c (Jouni Malinen, BSD license).
//  - RFC 3394 section 4 (AES key wrap) and RFC 3610 section 8 (AES-CCM packet vectors).
//  - IEEE Std 802.11-2012 Annex M.6.4 (CCMP test vector). TK, PN, MAC header and plaintext are the
//    ones in hostap wlantest/test_vectors.c. The expected encrypted MPDU is the one printed in the
//    standard, it was also reproduced here by an independent Python and OpenSSL implementation.
//  - Values marked "independent reference" were computed with a separate Python implementation
//    (hashlib/hmac for PTK, MIC and EAPOL, OpenSSL AES blocks for CCMP). They are not published
//    vectors. They guard against bugs in the Swift code, not against a misreading of the standard.
import Foundation

// MARK: - Harness

// The tests run single threaded, so the shared counters need no isolation (this also builds in Swift 6 mode).
nonisolated(unsafe) var passedTests = 0
nonisolated(unsafe) var failedTests = 0
nonisolated(unsafe) var currentFailures: [String] = []

func expect(_ condition: @autoclosure () -> Bool, _ message: String = "", line: Int = #line) {
    if !condition() {
        currentFailures.append("line \(line)" + (message.isEmpty ? "" : ": " + message))
    }
}

func test(_ name: String, _ body: () -> Void) {
    currentFailures = []
    body()
    if currentFailures.isEmpty {
        passedTests += 1
        print("PASS  \(name)")
    } else {
        failedTests += 1
        print("FAIL  \(name)")
        for failure in currentFailures.prefix(12) { print("        \(failure)") }
        if currentFailures.count > 12 { print("        ... \(currentFailures.count - 12) more") }
    }
}

// MARK: - Helpers

func hex(_ s: String) -> [UInt8] {
    var out = [UInt8]()
    var high: UInt8?
    for c in s.utf8 {
        let v: UInt8
        switch c {
        case 48...57: v = c - 48
        case 97...102: v = c - 87
        case 65...70: v = c - 55
        default: continue
        }
        if let h = high { out.append(h << 4 | v); high = nil } else { high = v }
    }
    return out
}

func hexString(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }
func zeros(_ n: Int) -> [UInt8] { [UInt8](repeating: 0, count: n) }
func bytes(_ s: String) -> [UInt8] { Array(s.utf8) }

/// Deterministic generator so that fuzz style tests are repeatable.
struct SplitMix64: RandomNumberGenerator {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}
nonisolated(unsafe) var seededRNG = SplitMix64(state: 0x8821_0A01_2026_1011)
func seededBytes(_ n: Int) -> [UInt8] { (0..<n).map { _ in UInt8.random(in: 0...255, using: &seededRNG) } }
func systemBytes(_ n: Int) -> [UInt8] { (0..<n).map { _ in UInt8.random(in: 0...255) } }

/// Hands out distinct SNonces, so tests know which one the supplicant used.
final class NonceSource {
    var counter: UInt8 = 0
    func next(_ n: Int) -> [UInt8] { counter += 1; return [UInt8](repeating: counter, count: n) }
}

func sends(_ actions: [Supplicant.Action]) -> [[UInt8]] {
    actions.compactMap { if case .send(let b) = $0 { return b } else { return nil } }
}
func failures(_ actions: [Supplicant.Action]) -> [String] {
    actions.compactMap { if case .failure(let s) = $0 { return s } else { return nil } }
}
func installedPTKs(_ actions: [Supplicant.Action]) -> [[UInt8]] {
    actions.compactMap { if case .installPTK(let tk) = $0 { return tk } else { return nil } }
}
func installedGTKs(_ actions: [Supplicant.Action]) -> [(gtk: [UInt8], keyID: UInt8, rsc: [UInt8])] {
    actions.compactMap { if case .installGTK(let g, let k, let r) = $0 { return (g, k, r) } else { return nil } }
}
func hasComplete(_ actions: [Supplicant.Action]) -> Bool {
    actions.contains { if case .complete = $0 { return true } else { return false } }
}
/// True if the actions are only failures (nothing was sent or installed).
func rejected(_ actions: [Supplicant.Action]) -> Bool {
    !actions.isEmpty && actions.allSatisfy { if case .failure = $0 { return true } else { return false } }
}

// MARK: - Simulated authenticator

/// A minimal AP side of the 4-way and group key handshakes, written for these tests.
final class SimAuthenticator {
    let pmk: [UInt8], aa: [UInt8], spa: [UInt8]
    var apRSN = WPA2.makeRSNElement()           // RSN element in the beacon and in Message 3
    var staRSN = WPA2.makeRSNElement()          // what Message 2 has to echo
    var replay: UInt64 = 0
    var anonce: [UInt8] = []
    var snonce: [UInt8] = []
    var ptk: WPA2.PTK?
    var gtk = systemBytes(16)
    var gtkKeyID: UInt8 = 1
    var gtkRSC: [UInt8] = [0x05, 0, 0, 0, 0, 0, 0, 0]
    var lastError = ""

    init(pmk: [UInt8], aa: [UInt8], spa: [UInt8]) {
        self.pmk = pmk; self.aa = aa; self.spa = spa
    }

    func nextReplay() -> UInt64 { replay += 1; return replay }

    func frame(info: UInt16, keyLength: UInt16, replay: UInt64, nonce: [UInt8], rsc: [UInt8] = zeros(8),
               keyData: [UInt8], kck: [UInt8]?) -> [UInt8] {
        let f = EAPOLKey(version: 2, packetType: 3, descriptorType: 2, keyInfo: info, keyLength: keyLength,
                         replayCounter: replay, nonce: nonce, iv: zeros(16), rsc: rsc, mic: [], keyData: keyData)
        if let kck = kck { return f.serializeSigned(kck: kck) }
        return f.serialize(mic: nil)
    }

    static func gtkKDE(_ gtk: [UInt8], keyID: UInt8) -> [UInt8] {
        // Key id in the low bits, Tx bit (0x04) set to check that it is masked off.
        return [0xDD, UInt8(4 + 2 + gtk.count), 0x00, 0x0F, 0xAC, 0x01, keyID | 0x04, 0x00] + gtk
    }

    /// Pad key data for AES key wrap: a 0xDD byte then zeros up to a multiple of 8, at least 16 bytes.
    static func pad(_ data: [UInt8]) -> [UInt8] {
        var out = data
        if out.count % 8 != 0 || out.count < 16 {
            out.append(0xDD)
            while out.count % 8 != 0 || out.count < 16 { out.append(0x00) }
        }
        return out
    }

    /// Message 1 (ack, no MIC). Key data is a PMKID KDE. A new ANonce is chosen for the first call or on request.
    func message1(newNonce: Bool = false, replayOverride: UInt64? = nil) -> [UInt8] {
        if anonce.isEmpty || newNonce { anonce = systemBytes(32) }
        let pmkid = Array(WPA2.hmacSHA1(key: pmk, data: bytes("PMK Name") + aa + spa).prefix(16))
        let kde: [UInt8] = [0xDD, 0x14, 0x00, 0x0F, 0xAC, 0x04] + pmkid
        return frame(info: 0x008A, keyLength: 16, replay: replayOverride ?? nextReplay(), nonce: anonce, keyData: kde, kck: nil)
    }

    /// Check Message 2 against the last Message 1. Derives the PTK from the SNonce in the frame.
    func processMessage2(_ data: [UInt8]) -> Bool {
        guard let k = EAPOLKey.parse(data) else { lastError = "Message 2 does not parse"; return false }
        snonce = k.nonce
        let derived = WPA2.derivePTK(pmk: pmk, aa: aa, spa: spa, anonce: anonce, snonce: snonce)
        ptk = derived
        guard k.keyInfo == 0x010A else { lastError = String(format: "Message 2 key info 0x%04x", k.keyInfo); return false }
        guard k.replayCounter == replay else { lastError = "Message 2 replay counter"; return false }
        guard k.verifyMIC(kck: derived.kck) else { lastError = "Message 2 MIC"; return false }
        guard k.keyData == staRSN else { lastError = "Message 2 RSN element"; return false }
        return true
    }

    /// Message 3: install, ack, MIC, secure, encrypted key data (RSN element, GTK KDE, padding).
    func message3(replayOverride: UInt64? = nil, plainKeyData: [UInt8]? = nil, sign: Bool = true) -> [UInt8] {
        let p = ptk!
        let plain = plainKeyData ?? SimAuthenticator.pad(apRSN + SimAuthenticator.gtkKDE(gtk, keyID: gtkKeyID))
        let wrapped = WPA2.aesKeyWrap(kek: p.kek, plaintext: plain)!
        return frame(info: 0x13CA, keyLength: 16, replay: replayOverride ?? nextReplay(), nonce: anonce,
                     rsc: gtkRSC, keyData: wrapped, kck: sign ? p.kck : nil)
    }

    func processMessage4(_ data: [UInt8], expectedReplay: UInt64) -> Bool {
        guard let k = EAPOLKey.parse(data), let p = ptk else { lastError = "Message 4 does not parse"; return false }
        guard k.keyInfo == 0x030A else { lastError = String(format: "Message 4 key info 0x%04x", k.keyInfo); return false }
        guard k.replayCounter == expectedReplay else { lastError = "Message 4 replay counter"; return false }
        guard k.verifyMIC(kck: p.kck) else { lastError = "Message 4 MIC"; return false }
        guard k.keyData.isEmpty else { lastError = "Message 4 key data"; return false }
        return true
    }

    /// Group key handshake Message 1: ack, MIC, secure, encrypted key data with a GTK KDE.
    func groupMessage1(gtk newGTK: [UInt8], keyID: UInt8, rsc: [UInt8] = [9, 0, 0, 0, 0, 0, 0, 0],
                       replayOverride: UInt64? = nil, plainKeyData: [UInt8]? = nil, sign: Bool = true) -> [UInt8] {
        let p = ptk!
        let plain = plainKeyData ?? SimAuthenticator.pad(SimAuthenticator.gtkKDE(newGTK, keyID: keyID))
        let wrapped = WPA2.aesKeyWrap(kek: p.kek, plaintext: plain)!
        return frame(info: 0x1382, keyLength: UInt16(newGTK.count), replay: replayOverride ?? nextReplay(),
                     nonce: zeros(32), rsc: rsc, keyData: wrapped, kck: sign ? p.kck : nil)
    }

    func processGroupMessage2(_ data: [UInt8], expectedReplay: UInt64) -> Bool {
        guard let k = EAPOLKey.parse(data), let p = ptk else { lastError = "group Message 2 does not parse"; return false }
        guard k.keyInfo == 0x0302 else { lastError = String(format: "group Message 2 key info 0x%04x", k.keyInfo); return false }
        guard k.replayCounter == expectedReplay else { lastError = "group Message 2 replay counter"; return false }
        guard k.verifyMIC(kck: p.kck) else { lastError = "group Message 2 MIC"; return false }
        return true
    }
}

// MARK: - Shared test data

let testPMK = WPA2.pmk(passphrase: "ThisIsAPassword", ssid: bytes("ThisIsASSID"))   // IEEE 802.11i H.4 test vector
let apAddress: [UInt8] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01]
let staAddress: [UInt8] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02]
let ownRSN = WPA2.makeRSNElement()

struct Session {
    let ap: SimAuthenticator
    let sta: Supplicant
    let nonces: NonceSource
    var tk: [UInt8]
    var gtkActions: [Supplicant.Action]
}

/// Run a complete 4-way handshake. Returns nil (after recording a failure) if it does not complete.
func establishSession(line: Int = #line) -> Session? {
    let ap = SimAuthenticator(pmk: testPMK, aa: apAddress, spa: staAddress)
    let nonces = NonceSource()
    let sta = Supplicant(pmk: testPMK, aa: apAddress, spa: staAddress, ownRSN: ownRSN, randomBytes: nonces.next)
    sta.expectedAPRSN = ap.apRSN
    let a1 = sta.handle(eapol: ap.message1())
    guard let m2 = sends(a1).first, ap.processMessage2(m2) else {
        expect(false, "establishSession: Message 2 rejected: \(ap.lastError)", line: line)
        return nil
    }
    let m3 = ap.message3()
    let a3 = sta.handle(eapol: m3)
    guard a3.count == 4, let m4 = sends(a3).first, ap.processMessage4(m4, expectedReplay: ap.replay),
          let tk = installedPTKs(a3).first else {
        expect(false, "establishSession: handshake did not complete: \(a3)", line: line)
        return nil
    }
    return Session(ap: ap, sta: sta, nonces: nonces, tk: tk, gtkActions: a3)
}

/// Handshake up to, but not including, Message 3. The session's `tk` is empty.
func establishSessionForKeyData(line: Int = #line) -> Session? {
    let ap = SimAuthenticator(pmk: testPMK, aa: apAddress, spa: staAddress)
    let nonces = NonceSource()
    let sta = Supplicant(pmk: testPMK, aa: apAddress, spa: staAddress, ownRSN: ownRSN, randomBytes: nonces.next)
    guard let m2 = sends(sta.handle(eapol: ap.message1())).first, ap.processMessage2(m2) else {
        expect(false, "Message 2 rejected: \(ap.lastError)", line: line)
        return nil
    }
    return Session(ap: ap, sta: sta, nonces: nonces, tk: [], gtkActions: [])
}

// MARK: - PMK, PRF, PTK

test("PMK: IEEE 802.11i H.4 passphrase-to-PSK vectors") {
    // Source: IEEE 802.11i-2004 H.4, values as in hostap tests/test-sha1.c.
    expect(hexString(WPA2.pmk(passphrase: "password", ssid: bytes("IEEE")))
           == "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e", "password / IEEE")
    expect(hexString(WPA2.pmk(passphrase: "ThisIsAPassword", ssid: bytes("ThisIsASSID")))
           == "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af", "ThisIsAPassword / ThisIsASSID")
    expect(hexString(WPA2.pmk(passphrase: String(repeating: "a", count: 32), ssid: bytes(String(repeating: "Z", count: 32))))
           == "becb93866bb8c3832cb777c2f559807c8c59afcb6eae734885001300a981cc62", "32 x a / 32 x Z")
}

test("PMK: passphrase validity helper and degenerate input") {
    expect(WPA2.isValidPassphrase("12345678"))
    expect(WPA2.isValidPassphrase(String(repeating: "x", count: 63)))
    expect(!WPA2.isValidPassphrase("1234567"))
    expect(!WPA2.isValidPassphrase(String(repeating: "x", count: 64)))
    expect(!WPA2.isValidPassphrase("pass\u{7F}word"))
    expect(WPA2.pmk(passphrase: "", ssid: []).count == 32, "empty passphrase and SSID still give 32 bytes")
}

test("PRF: IEEE 802.11i H.5 vectors (PRF-512, label \"prefix\")") {
    // Source: IEEE 802.11i-2004 H.5, as in hostap tests/test-sha1.c (sha1_prf test cases 0 to 2).
    let cases: [(key: [UInt8], data: [UInt8], out: String)] = [
        ([UInt8](repeating: 0x0B, count: 20), bytes("Hi There"),
         "bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a"),
        (bytes("Jefe"), bytes("what do ya want for nothing?"),
         "51f4de5b33f249adf81aeb713a3c20f4fe631446fabdfa58244759ae58ef9009a99abf4eac2ca5fa87e692c440eb40023e7babb206d61de7b92f41529092b8fc"),
        ([UInt8](repeating: 0xAA, count: 20), [UInt8](repeating: 0xDD, count: 50),
         "e1ac546ec4cb636f9976487be5c86be17a0252ca5d8d8df12cfb0473525249ce9dd8d177ead710bc9b590547239107aef7b4abd43d87f0a68f1cbd9e2b6f7607"),
    ]
    for (i, c) in cases.enumerated() {
        let out = WPA2.prf(key: c.key, label: "prefix", data: c.data, bits: 512)
        expect(hexString(out) == c.out, "case \(i) PRF-512")
        let short = WPA2.prf(key: c.key, label: "prefix", data: c.data, bits: 384)
        expect(hexString(short) == String(c.out.prefix(96)), "case \(i) PRF-384 is a prefix")
    }
    expect(WPA2.prf(key: [1], label: "x", data: [], bits: 0).isEmpty)
    expect(WPA2.prf(key: [1], label: "x", data: [], bits: 160 * 300).count == 160 * 256 / 8, "output is capped by the 8 bit counter")
}

test("PTK: independent reference vector, and address and nonce order independence") {
    // Independent reference: Python hmac/hashlib, PMK from the H.4 vector ThisIsAPassword / ThisIsASSID.
    let pmk = hex("0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af")
    let aa = hex("a0a1a2a3a4a5"), spa = hex("b0b1b2b3b4b5")
    let anonce = (0x20..<0x40).map { UInt8($0) }, snonce = (0xC0..<0xE0).map { UInt8($0) }
    let ptk = WPA2.derivePTK(pmk: pmk, aa: aa, spa: spa, anonce: anonce, snonce: snonce)
    expect(hexString(ptk.kck) == "0cae1d3caca1df6385184aa9c0efb6ea", "KCK")
    expect(hexString(ptk.kek) == "76fce85277a76a80634b85ccb5eb5709", "KEK")
    expect(hexString(ptk.tk) == "313948f064be4e4736626d115aa5533e", "TK")
    // The PRF input uses the minimum and maximum, so swapping roles gives the same keys.
    let swapped = WPA2.derivePTK(pmk: pmk, aa: spa, spa: aa, anonce: snonce, snonce: anonce)
    expect(swapped.kck == ptk.kck && swapped.kek == ptk.kek && swapped.tk == ptk.tk)
    // And it really depends on every input.
    expect(WPA2.derivePTK(pmk: pmk, aa: aa, spa: spa, anonce: anonce, snonce: zeros(32)).tk != ptk.tk)
    expect(WPA2.derivePTK(pmk: pmk, aa: aa, spa: hex("b0b1b2b3b4b6"), anonce: anonce, snonce: snonce).tk != ptk.tk)
    expect(WPA2.derivePTK(pmk: zeros(32), aa: aa, spa: spa, anonce: anonce, snonce: snonce).tk != ptk.tk)
}

test("RSN element: WPA2-PSK with CCMP") {
    expect(hexString(WPA2.makeRSNElement()) == "30140100000fac040100000fac040100000fac020000")
    // With a TKIP group cipher this is the RSN element seen in many public WPA2 mixed mode captures.
    expect(hexString(WPA2.makeRSNElement(groupCipherCCMP: false)) == "30140100000fac020100000fac040100000fac020000")
}

// MARK: - EAPOL-Key

test("EAPOL-Key: layout, round trip and MIC against an independent reference") {
    // Independent reference: Python builds the frame byte by byte and computes HMAC-SHA1 with the KCK.
    let frameHex = "0203007502010a00000000000000000001c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
        + String(repeating: "00", count: 32) + "a043ae3e39b34ed81aaf9e14e34541c7"
        + "001630140100000fac040100000fac040100000fac020000"
    let frame = hex(frameHex)
    let kck = hex("0cae1d3caca1df6385184aa9c0efb6ea")
    expect(frame.count == 121)
    guard let key = EAPOLKey.parse(frame) else { expect(false, "parse"); return }
    expect(key.version == 2 && key.packetType == 3 && key.descriptorType == 2)
    expect(key.keyInfo == 0x010A && key.keyLength == 0 && key.replayCounter == 1)
    expect(key.nonce == (0xC0..<0xE0).map { UInt8($0) })
    expect(key.iv == zeros(16) && key.rsc == zeros(8) && key.reserved == zeros(8))
    expect(hexString(key.mic) == "a043ae3e39b34ed81aaf9e14e34541c7")
    expect(key.keyData == WPA2.makeRSNElement())
    expect(key.serialize(mic: key.mic) == frame, "serialize(parse(x)) == x")
    expect(hexString(key.computeMIC(kck: kck)) == "a043ae3e39b34ed81aaf9e14e34541c7")
    expect(key.verifyMIC(kck: kck))
    expect(!key.verifyMIC(kck: zeros(16)))
    var zeroed = frame
    for i in 81..<97 { zeroed[i] = 0 }
    expect(key.serialize(mic: nil) == zeroed, "nil MIC zeroes the field")
    // Any single bit change in the frame breaks the MIC (or the parse).
    var bad = 0
    for i in 0..<frame.count where i < 81 || i >= 97 {
        var t = frame
        t[i] ^= 0x01
        if let p = EAPOLKey.parse(t), p.verifyMIC(kck: kck) { bad += 1 }
    }
    expect(bad == 0, "\(bad) bit flips went unnoticed")
}

test("EAPOL-Key: parse rejects malformed frames and tolerates trailing bytes") {
    let key = EAPOLKey(version: 2, packetType: 3, descriptorType: 2, keyInfo: 0x008A, keyLength: 16, replayCounter: 7,
                       nonce: seededBytes(32), iv: zeros(16), rsc: zeros(8), mic: zeros(16), keyData: seededBytes(10))
    let frame = key.serialize(mic: nil)
    expect(EAPOLKey.parse(frame) != nil)
    expect(EAPOLKey.parse(frame + [0, 0, 0, 0]) != nil, "Ethernet padding after the body is ignored")
    for n in 0..<frame.count { expect(EAPOLKey.parse(Array(frame.prefix(n))) == nil, "truncated to \(n)") }
    var wrongType = frame; wrongType[1] = 1
    expect(EAPOLKey.parse(wrongType) == nil, "not an EAPOL-Key packet")
    var longer = frame; longer[3] &+= 1
    expect(EAPOLKey.parse(longer) == nil, "body length does not match key data length")
    var shorter = frame; shorter[3] &-= 1
    expect(EAPOLKey.parse(shorter) == nil)
    var hugeData = frame; hugeData[97] = 0xFF; hugeData[98] = 0xFF
    expect(EAPOLKey.parse(hugeData) == nil)
    // Serialization pads or truncates oddly sized fields instead of crashing.
    var odd = key
    odd.nonce = [1, 2, 3]; odd.iv = []; odd.rsc = seededBytes(20); odd.mic = [1]
    expect(odd.serialize(mic: [9, 9]).count == frame.count)
    expect(EAPOLKey.parse(odd.serialize(mic: nil)) != nil)
}

// MARK: - AES key wrap

test("AES key wrap: RFC 3394 section 4 vectors") {
    // Source: RFC 3394 sections 4.1 to 4.6.
    let k128 = hex("000102030405060708090A0B0C0D0E0F")
    let k192 = hex("000102030405060708090A0B0C0D0E0F1011121314151617")
    let k256 = hex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
    let d128 = hex("00112233445566778899AABBCCDDEEFF")
    let d192 = hex("00112233445566778899AABBCCDDEEFF0001020304050607")
    let d256 = hex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")
    let vectors: [(String, [UInt8], [UInt8], String)] = [
        ("4.1", k128, d128, "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5"),
        ("4.2", k192, d128, "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D"),
        ("4.3", k256, d128, "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7"),
        ("4.4", k192, d192, "031D33264E15D33268F24EC260743EDCE1C6C7DDEE725A936BA814915C6762D2"),
        ("4.5", k256, d192, "A8F9BC1612C68B3FF6E6F4FBE30E71E4769C8B80A32CB8958CD5D17D6B254DA1"),
        ("4.6", k256, d256, "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21"),
    ]
    for (name, kek, data, expected) in vectors {
        let wrapped = WPA2.aesKeyWrap(kek: kek, plaintext: data)
        expect(wrapped.map(hexString) == expected.lowercased(), "wrap \(name)")
        expect(WPA2.aesKeyUnwrap(kek: kek, wrapped: hex(expected)) == data, "unwrap \(name)")
    }
}

test("AES key wrap: integrity check and bad input") {
    let kek = hex("000102030405060708090A0B0C0D0E0F")
    let wrapped = hex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5")
    var flipped = 0
    for i in 0..<wrapped.count {
        for bit in 0..<8 {
            var t = wrapped; t[i] ^= UInt8(1 << bit)
            if WPA2.aesKeyUnwrap(kek: kek, wrapped: t) != nil { flipped += 1 }
        }
    }
    expect(flipped == 0, "\(flipped) corrupted blobs were accepted")
    expect(WPA2.aesKeyUnwrap(kek: hex("000102030405060708090A0B0C0D0E10"), wrapped: wrapped) == nil, "wrong KEK")
    expect(WPA2.aesKeyUnwrap(kek: kek, wrapped: Array(wrapped.dropLast())) == nil, "length not a multiple of 8")
    expect(WPA2.aesKeyUnwrap(kek: kek, wrapped: Array(wrapped.prefix(16))) == nil, "too short")
    expect(WPA2.aesKeyUnwrap(kek: kek, wrapped: []) == nil)
    expect(WPA2.aesKeyUnwrap(kek: [1, 2, 3], wrapped: wrapped) == nil, "bad KEK size")
    expect(WPA2.aesKeyWrap(kek: kek, plaintext: zeros(8)) == nil, "needs at least 16 bytes")
    expect(WPA2.aesKeyWrap(kek: kek, plaintext: zeros(20)) == nil)
    let long = seededBytes(80)
    expect(WPA2.aesKeyWrap(kek: kek, plaintext: long).flatMap { WPA2.aesKeyUnwrap(kek: kek, wrapped: $0) } == long)
}

// MARK: - AES-CCM and CCMP

test("AES-CCM: RFC 3610 packet vectors #1, #2, #3, #7 (M=10) and #13") {
    // Source: RFC 3610 section 8. All use L=2, a 13 byte nonce and 8 bytes of additional data.
    let keyC = hex("C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF")
    let packet = (0..<0x20).map { UInt8($0) }
    let vectors: [(String, [UInt8], String, [UInt8], Int, String)] = [
        ("#1", keyC, "00000003020100A0A1A2A3A4A5", Array(packet.prefix(31)), 8,
         "588C979A61C663D2F066D0C2C0F989806D5F6B61DAC38417E8D12CFDF926E0"),
        ("#2", keyC, "00000004030201A0A1A2A3A4A5", Array(packet.prefix(32)), 8,
         "72C91A36E135F8CF291CA894085C87E3CC15C439C9E43A3BA091D56E10400916"),
        ("#3", keyC, "00000005040302A0A1A2A3A4A5", Array(packet.prefix(32)) + [0x20], 8,
         "51B1E5F44A197D1DA46B0F8E2D282AE871E838BB64DA8596574ADAA76FBD9FB0C5"),
        ("#7", keyC, "00000009080706A0A1A2A3A4A5", Array(packet.prefix(31)), 10,
         "0135D1B2C95F41D5D1D4FEC185D166B8094E999DFED96C048C56602C97ACBB7490"),
        ("#13", hex("D7828D13B2B0BDC325A76236DF93CC6B"), "00412B4EA9CDBE3C9696766CFA",
         hex("0BE1A88BACE018B108E8CF97D820EA258460E96AD9CF5289054D895CEAC47C"), 8,
         "4CB97F86A2A4689A877947AB8091EF5386A6FFBDD080F8E78CF7CB0CDDD7B3"),
    ]
    for (name, key, nonceHex, input, m, expectedTail) in vectors {
        let nonce = hex(nonceHex)
        let aad = Array(input.prefix(8)), message = Array(input.dropFirst(8))
        let sealed = CCMP.ccmSeal(key: key, nonce: nonce, aad: aad, plaintext: message, micLength: m)
        expect(sealed.map(hexString) == expectedTail.lowercased(), "seal \(name)")
        expect(CCMP.ccmOpen(key: key, nonce: nonce, aad: aad, sealed: hex(expectedTail), micLength: m) == message, "open \(name)")
        // Tampering with ciphertext, MIC, AAD or nonce must be detected.
        let good = hex(expectedTail)
        var accepted = 0
        for i in 0..<good.count {
            var t = good; t[i] ^= 0x80
            if CCMP.ccmOpen(key: key, nonce: nonce, aad: aad, sealed: t, micLength: m) != nil { accepted += 1 }
        }
        var badAAD = aad; badAAD[3] ^= 1
        if CCMP.ccmOpen(key: key, nonce: nonce, aad: badAAD, sealed: good, micLength: m) != nil { accepted += 1 }
        var badNonce = nonce; badNonce[12] ^= 1
        if CCMP.ccmOpen(key: key, nonce: badNonce, aad: aad, sealed: good, micLength: m) != nil { accepted += 1 }
        expect(accepted == 0, "\(name): \(accepted) tampered inputs accepted")
    }
}

test("AES-CCM: parameter checks") {
    let key = zeros(16), nonce = zeros(13)
    expect(CCMP.ccmSeal(key: key, nonce: zeros(12), aad: [], plaintext: [1]) == nil, "nonce size")
    expect(CCMP.ccmSeal(key: zeros(15), nonce: nonce, aad: [], plaintext: [1]) == nil, "key size")
    expect(CCMP.ccmSeal(key: key, nonce: nonce, aad: [], plaintext: [1], micLength: 7) == nil, "odd MIC length")
    expect(CCMP.ccmSeal(key: key, nonce: nonce, aad: [], plaintext: zeros(0x10000)) == nil, "too long")
    expect(CCMP.ccmOpen(key: key, nonce: nonce, aad: [], sealed: zeros(7)) == nil, "shorter than the MIC")
    // No AAD and no payload still round trips.
    let sealed = CCMP.ccmSeal(key: key, nonce: nonce, aad: [], plaintext: [])
    expect(sealed?.count == 8 && sealed.flatMap { CCMP.ccmOpen(key: key, nonce: nonce, aad: [], sealed: $0) } == [])
}

test("AES-CCM: round trip and tamper rejection at every payload length through 2000") {
    let key = hex("C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF")
    let nonce = hex("00000003020100A0A1A2A3A4A5")
    let aad = hex("0001020304050607")
    var rng = SplitMix64(state: 0x8821)
    for length in 0...2000 {
        let message = (0..<length).map { _ in UInt8.random(in: 0...255, using: &rng) }
        guard var sealed = CCMP.ccmSeal(key: key, nonce: nonce, aad: aad, plaintext: message) else {
            expect(false, "seal failed at length \(length)")
            continue
        }
        expect(CCMP.ccmOpen(key: key, nonce: nonce, aad: aad, sealed: sealed) == message, "round trip at length \(length)")
        sealed[length / 2] ^= 0x80  // For an empty payload this flips a MIC byte.
        expect(CCMP.ccmOpen(key: key, nonce: nonce, aad: aad, sealed: sealed) == nil, "tampering at length \(length)")
    }
}

test("CCMP: IEEE 802.11-2012 M.6.4 test vector") {
    // TK, PN, header and plaintext as in hostap wlantest/test_vectors.c (test_vector_ccmp, M.6.4).
    let tk = hex("c97c1f67ce371185514a8a19f2bdd52f")
    let pn: UInt64 = 0xB5039776E70C
    let header = hex("0848c32c0fd2e128a57c5030f1844408abaea5b8fcba8033")
    let plaintext = hex("f8ba1a55d02f85ae967bb62fb6cda8eb7e78a050")
    // Expected encrypted MPDU from 802.11-2012 M.6.4: header, CCMP header 0c e7 00 20 76 97 03 b5, data, MIC.
    let expected = hex("0848c32c0fd2e128a57c5030f1844408abaea5b8fcba8033" + "0ce70020769703b5"
                       + "f3d0a2fe9a3dbf2342a643e43246e80c3c04d019" + "7845ce0b16f97623")
    let frame = CCMP.encrypt(tk: tk, header: header, pn: pn, keyID: 0, payload: plaintext)
    expect(frame == expected, "encrypted MPDU: \(hexString(frame))")
    guard let result = CCMP.decrypt(tk: tk, frame: expected) else { expect(false, "decrypt returned nil"); return }
    expect(result.payload == plaintext)
    expect(result.pn == pn && result.keyID == 0)
    expect(result.header == header, "header comes back unchanged, Protected still set")
    // The header has Retry set. It is masked in the AAD, so clearing it does not break the MIC.
    var noRetry = expected; noRetry[1] &= ~0x08
    expect(CCMP.decrypt(tk: tk, frame: noRetry)?.payload == plaintext)
}

/// Header builders for the four frame layouts. `fc` flags are given explicitly to exercise masking.
struct FrameKind {
    let name: String
    let header: [UInt8]
    let qos: Bool
    let hasA4: Bool
    var qosOffset: Int { hasA4 ? 30 : 24 }
}
let frameKinds: [FrameKind] = [
    FrameKind(name: "non-QoS", header: hex("0839" + "3a01" + "a0a1a2a3a4a5b0b1b2b3b4b5c0c1c2c3c4c5" + "1230"), qos: false, hasA4: false),
    FrameKind(name: "QoS", header: hex("880a" + "3a01" + "a0a1a2a3a4a5b0b1b2b3b4b5c0c1c2c3c4c5" + "4560" + "a507"), qos: true, hasA4: false),
    FrameKind(name: "QoS+Address4", header: hex("9833" + "3a01" + "a0a1a2a3a4a5b0b1b2b3b4b5c0c1c2c3c4c5" + "4561" + "d0d1d2d3d4d5" + "0600"), qos: true, hasA4: true),
    FrameKind(name: "QoS+HTC", header: hex("888a" + "3a01" + "a0a1a2a3a4a5b0b1b2b3b4b5c0c1c2c3c4c5" + "4562" + "0300" + "01020304"), qos: true, hasA4: false),
]

test("CCMP: independent reference vectors (non-QoS, QoS, QoS+A4, QoS+HTC)") {
    // Independent reference: Python CCM on OpenSSL AES blocks, AAD and nonce built from the standard.
    let tk = (0x10..<0x20).map { UInt8($0) }
    let payload = hex("030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff")
    let cases: [(Int, UInt64, UInt8, Int, String)] = [
        (0, 0xA1, 0, 37, "08793a01a0a1a2a3a4a5b0b1b2b3b4b5c0c1c2c3c4c51230a100002000000000cedb7c94cff719e16c3e05327a3d2bada9158ed29fd7fa90a655f442582388aedb976ab5adb5fc84ee1f9d1a16"),
        (1, 0x10203040A, 2, 37, "884a3a01a0a1a2a3a4a5b0b1b2b3b4b5c0c1c2c3c4c54560a5070a0400a0030201000501d99c7e90d0aba3151b2102c4c53595e10d67915c96ec6f72ecf355b6e249c0206bca41f96d8512af2bfdeb"),
        (2, 0xFFFFFFFF, 1, 37, "98733a01a0a1a2a3a4a5b0b1b2b3b4b5c0c1c2c3c4c54561d0d1d2d3d4d50600ffff0060ffff0000d05024cd42d11b1c787d8a32282f05701bf5a495f87708b76098adc212033d3594220ddfa3c3f4614400db9bbb"),
        (3, 0x10000, 3, 16, "88ca3a01a0a1a2a3a4a5b0b1b2b3b4b5c0c1c2c3c4c54562030001020304000000e001000000e0ca9b1f9bced992ef7bf83ff195dd8c6042557bdc2275f3"),
    ]
    for (index, pn, keyID, length, expectedHex) in cases {
        let kind = frameKinds[index]
        let plain = Array(payload.prefix(length))
        let frame = CCMP.encrypt(tk: tk, header: kind.header, pn: pn, keyID: keyID, payload: plain)
        expect(hexString(frame) == expectedHex, "\(kind.name) encrypt")
        let result = CCMP.decrypt(tk: tk, frame: hex(expectedHex))
        expect(result?.payload == plain && result?.pn == pn && result?.keyID == keyID, "\(kind.name) decrypt")
    }
}

test("CCMP: round trips over frame kinds, sizes, PNs and key ids") {
    let sizes = [0, 1, 7, 8, 15, 16, 17, 31, 32, 33, 100, 1500, 2304, 7951]
    let pns: [UInt64] = [0, 1, 0xFF, 0x100, 0xFFFF, 0x1_0000, 0xFFFF_FFFF, 0x1_0000_0000, 0xFFFF_FFFF_FFFF]
    var count = 0
    for kind in frameKinds {
        for (i, size) in sizes.enumerated() {
            let tk = seededBytes(16)
            let pn = pns[i % pns.count]
            let keyID = UInt8(i % 4)
            var header = kind.header
            if kind.qos { header[kind.qosOffset] = (header[kind.qosOffset] & 0xF0) | UInt8(i % 16) }   // vary the TID
            let payload = seededBytes(size)
            let frame = CCMP.encrypt(tk: tk, header: header, pn: pn, keyID: keyID, payload: payload)
            expect(frame.count == header.count + 8 + size + 8, "\(kind.name) size \(size): frame length")
            expect(frame.count > 1 && frame[1] & 0x40 != 0, "Protected bit is set")
            guard let r = CCMP.decrypt(tk: tk, frame: frame) else { expect(false, "\(kind.name) size \(size): decrypt failed"); continue }
            expect(r.payload == payload && r.pn == pn && r.keyID == keyID, "\(kind.name) size \(size)")
            expect(r.header == Array(frame.prefix(header.count)))
            expect(r.header[0] == header[0] && r.header[1] == header[1] | 0x40 && r.header.dropFirst(2) == header.dropFirst(2),
                   "only the Protected bit of the header changes")
            expect(size < 4 || Array(frame[(header.count + 8)..<(header.count + 8 + size)]) != payload, "data is encrypted")
            expect(CCMP.decrypt(tk: seededBytes(16), frame: frame) == nil, "wrong key")
            count += 1
        }
    }
    expect(count == frameKinds.count * sizes.count)
}

test("CCMP: the nonce depends on TID, A2 and PN") {
    // Same all-zero payload everywhere, so only the keystream (set by the nonce) can differ.
    let tk = seededBytes(16)
    let kind = frameKinds[1]
    let payload = zeros(32)
    var otherTID = kind.header; otherTID[24] = (otherTID[24] & 0xF0) | 0x06
    var otherA2 = kind.header; otherA2[10] ^= 1
    func body(_ header: [UInt8], _ pn: UInt64) -> [UInt8] {
        let f = CCMP.encrypt(tk: tk, header: header, pn: pn, keyID: 0, payload: payload)
        return Array(f[(header.count + 8)..<(header.count + 8 + payload.count)])
    }
    let base = body(kind.header, 5)
    expect(base != body(otherTID, 5), "TID")
    expect(base != body(otherA2, 5), "A2")
    expect(base != body(kind.header, 6), "PN")
    expect(base == body(kind.header, 5), "deterministic")
}

test("CCMP: every single bit flip is rejected unless the standard leaves that bit unauthenticated") {
    let tk = seededBytes(16)
    for kind in frameKinds {
        let payload = seededBytes(45)
        let frame = CCMP.encrypt(tk: tk, header: kind.header, pn: 0x0102030405, keyID: 2, payload: payload)
        let headerLength = kind.header.count
        let qosOffset = kind.qosOffset
        let htcOffset = qosOffset + 2

        /// Bits that CCMP does not authenticate: Duration, subtype bits 4..6, Retry/PM/More Data,
        /// sequence number (but not fragment number), QoS control except the TID, HT Control,
        /// the reserved CCMP header byte and bits, and the key id (which only selects the key).
        func unauthenticated(_ byte: Int, _ mask: UInt8) -> Bool {
            switch byte {
            case 0: return mask & ~0x70 == 0
            case 1: return mask & ~(0x08 | 0x10 | 0x20) == 0
            case 2, 3: return true
            case 22: return mask & ~0xF0 == 0
            case 23: return true
            default: break
            }
            if kind.qos && byte == qosOffset { return mask & ~0xF0 == 0 }
            if kind.qos && byte == qosOffset + 1 { return true }
            if kind.name == "QoS+HTC" && byte >= htcOffset && byte < htcOffset + 4 { return true }
            if byte == headerLength + 2 { return true }
            if byte == headerLength + 3 { return mask & ~(0x1F | 0xC0) == 0 }
            return false
        }

        var unexpectedAccept = 0, unexpectedReject = 0
        for byte in 0..<frame.count {
            for bit in 0..<8 {
                let mask = UInt8(1 << bit)
                var t = frame
                t[byte] ^= mask
                let result = CCMP.decrypt(tk: tk, frame: t)
                if unauthenticated(byte, mask) {
                    if result?.payload != payload { unexpectedReject += 1 }
                } else if result != nil {
                    unexpectedAccept += 1
                }
            }
        }
        expect(unexpectedAccept == 0, "\(kind.name): \(unexpectedAccept) authenticated bit flips accepted")
        expect(unexpectedReject == 0, "\(kind.name): \(unexpectedReject) masked bit flips rejected")
    }
}

test("CCMP: malformed input never crashes and returns nil or empty") {
    let tk = seededBytes(16)
    for kind in frameKinds {
        let frame = CCMP.encrypt(tk: tk, header: kind.header, pn: 9, keyID: 0, payload: seededBytes(20))
        for n in 0..<frame.count - 1 {
            expect(CCMP.decrypt(tk: tk, frame: Array(frame.prefix(n))) == nil, "\(kind.name) truncated to \(n)")
        }
        var unprotected = frame; unprotected[1] &= ~0x40
        expect(CCMP.decrypt(tk: tk, frame: unprotected) == nil, "Protected bit clear")
        var noExtIV = frame; noExtIV[kind.header.count + 3] &= ~0x20
        expect(CCMP.decrypt(tk: tk, frame: noExtIV) == nil, "ExtIV clear")
        expect(CCMP.decrypt(tk: Array(tk.prefix(15)), frame: frame) == nil, "short key")
    }
    var management = frameKinds[0].header; management[0] = 0x80   // beacon
    expect(CCMP.encrypt(tk: tk, header: management, pn: 1, keyID: 0, payload: [1]).isEmpty, "management frames are not data frames")
    expect(CCMP.encrypt(tk: tk, header: Array(frameKinds[0].header.prefix(23)), pn: 1, keyID: 0, payload: [1]).isEmpty, "short header")
    expect(CCMP.encrypt(tk: tk, header: frameKinds[0].header + [0], pn: 1, keyID: 0, payload: [1]).isEmpty, "header with the wrong length")
    expect(CCMP.encrypt(tk: tk, header: frameKinds[1].header, pn: 1, keyID: 0, payload: [1]).count == 26 + 8 + 1 + 8)
    expect(CCMP.encrypt(tk: tk, header: frameKinds[0].header, pn: 1 << 48, keyID: 0, payload: [1]).isEmpty, "PN needs 49 bits")
    expect(CCMP.encrypt(tk: zeros(32), header: frameKinds[0].header, pn: 1, keyID: 0, payload: [1]).isEmpty, "key must be 16 bytes")
    expect(CCMP.encrypt(tk: tk, header: [], pn: 1, keyID: 0, payload: []).isEmpty)
    expect(CCMP.decrypt(tk: tk, frame: []) == nil)
    // Random garbage that happens to look like data frames.
    for _ in 0..<500 {
        var junk = seededBytes(Int.random(in: 0...120, using: &seededRNG))
        if junk.count >= 2 { junk[0] = 0x08 | (junk[0] & 0xF0); junk[1] |= 0x40 }
        expect(CCMP.decrypt(tk: tk, frame: junk) == nil)
    }
}

// MARK: - 4-way handshake

test("4-way handshake with a simulated authenticator, then CCMP traffic in both directions") {
    guard let s = establishSession() else { return }
    // Actions for Message 3, in the required order.
    expect(s.gtkActions.count == 4)
    if s.gtkActions.count == 4 {
        if case .send = s.gtkActions[0] {} else { expect(false, "action 0 is not send(Message 4)") }
        if case .installPTK = s.gtkActions[1] {} else { expect(false, "action 1 is not installPTK") }
        if case .installGTK = s.gtkActions[2] {} else { expect(false, "action 2 is not installGTK") }
        if case .complete = s.gtkActions[3] {} else { expect(false, "action 3 is not complete") }
    }
    expect(s.sta.isEstablished)
    guard let p = s.ap.ptk else { expect(false, "AP has no PTK"); return }
    expect(s.tk == p.tk, "both sides derive the same TK")
    let expectedPTK = WPA2.derivePTK(pmk: testPMK, aa: apAddress, spa: staAddress, anonce: s.ap.anonce, snonce: s.ap.snonce)
    expect(expectedPTK.tk == s.tk && expectedPTK.kck == p.kck && expectedPTK.kek == p.kek)
    expect(s.ap.snonce == [UInt8](repeating: 1, count: 32), "the injected SNonce source was used")
    let gtks = installedGTKs(s.gtkActions)
    expect(gtks.count == 1)
    if let g = gtks.first {
        expect(g.gtk == s.ap.gtk, "GTK delivered intact")
        expect(g.keyID == s.ap.gtkKeyID, "key id is the low two bits, the Tx bit is ignored")
        expect(g.rsc == s.ap.gtkRSC, "RSC passed through")
    }
    // Traffic from the AP to the station (FromDS) and back (ToDS), non-QoS and QoS.
    let fromAP = hex("0802" + "0000" + "b0b1b2b3b4b5" + "a0a1a2a3a4a5" + "c0c1c2c3c4c5" + "0010")
    let toAP = hex("0801" + "0000" + "a0a1a2a3a4a5" + "b0b1b2b3b4b5" + "c0c1c2c3c4c5" + "0020")
    let qosFromAP = hex("8802" + "0000" + "b0b1b2b3b4b5" + "a0a1a2a3a4a5" + "c0c1c2c3c4c5" + "0030" + "0600")
    for (i, header) in [fromAP, toAP, qosFromAP].enumerated() {
        let data = hex("aaaa03000000" + "0800") + seededBytes(64 + i)
        let sent = CCMP.encrypt(tk: p.tk, header: header, pn: UInt64(i + 1), keyID: 0, payload: data)
        let received = CCMP.decrypt(tk: s.tk, frame: sent)
        expect(received?.payload == data && received?.pn == UInt64(i + 1), "traffic frame \(i)")
        var flipped = sent; flipped[flipped.count - 3] ^= 0x10
        expect(CCMP.decrypt(tk: s.tk, frame: flipped) == nil, "tampered traffic frame \(i)")
    }
}

test("4-way handshake works with random nonces from the system generator") {
    for _ in 0..<5 {
        let ap = SimAuthenticator(pmk: testPMK, aa: apAddress, spa: staAddress)
        let sta = Supplicant(pmk: testPMK, aa: apAddress, spa: staAddress, ownRSN: ownRSN)
        let a1 = sta.handle(eapol: ap.message1())
        guard let m2 = sends(a1).first, ap.processMessage2(m2) else { expect(false, ap.lastError); return }
        let a3 = sta.handle(eapol: ap.message3())
        expect(hasComplete(a3) && installedPTKs(a3).first == ap.ptk?.tk)
        expect(ap.snonce.count == 32 && ap.snonce != zeros(32))
    }
}

test("4-way handshake with a Message 1 that starts at replay counter 0 and no PMKID") {
    let ap = SimAuthenticator(pmk: testPMK, aa: apAddress, spa: staAddress)
    let sta = Supplicant(pmk: testPMK, aa: apAddress, spa: staAddress, ownRSN: ownRSN)
    ap.anonce = systemBytes(32)
    let m1 = ap.frame(info: 0x008A, keyLength: 16, replay: 0, nonce: ap.anonce, keyData: [], kck: nil)
    guard let m2 = sends(sta.handle(eapol: m1)).first else { expect(false, "no Message 2"); return }
    ap.replay = 0
    expect(ap.processMessage2(m2), ap.lastError)
    let a3 = sta.handle(eapol: ap.message3())
    expect(hasComplete(a3), "\(a3)")
}

test("Key data padding forms: GTK only, lone 0xDD pad byte, unknown elements, extra RSN element") {
    let gtk = seededBytes(16)
    let kde = SimAuthenticator.gtkKDE(gtk, keyID: 3)
    let unknown: [UInt8] = [0x99, 5, 1, 2, 3, 4, 5]
    let variants: [(String, [UInt8])] = [
        ("GTK KDE only, already 24 bytes", kde),
        ("GTK KDE plus unknown element, 31 bytes then a lone 0xDD", SimAuthenticator.pad(kde + unknown)),
        ("RSN element plus GTK KDE", SimAuthenticator.pad(WPA2.makeRSNElement() + kde)),
        ("unknown elements before the GTK KDE", SimAuthenticator.pad(unknown + unknown + kde)),
    ]
    for (name, plain) in variants {
        guard let s = establishSessionForKeyData() else { return }
        let a = s.sta.handle(eapol: s.ap.message3(plainKeyData: plain))
        expect(hasComplete(a), "\(name): \(a)")
        expect(installedGTKs(a).first?.gtk == gtk && installedGTKs(a).first?.keyID == 3, name)
    }
}

test("Retransmitted Message 1: same ANonce gets the same SNonce, a new ANonce gets a new one") {
    let ap = SimAuthenticator(pmk: testPMK, aa: apAddress, spa: staAddress)
    let nonces = NonceSource()
    let sta = Supplicant(pmk: testPMK, aa: apAddress, spa: staAddress, ownRSN: ownRSN, randomBytes: nonces.next)
    let first = sta.handle(eapol: ap.message1())
    guard let m2a = sends(first).first, ap.processMessage2(m2a) else { expect(false, "first Message 2"); return }
    let snonce1 = ap.snonce

    // The AP did not get Message 2 and asks again with the same ANonce and the next replay counter.
    let again = sta.handle(eapol: ap.message1())
    guard let m2b = sends(again).first, ap.processMessage2(m2b) else { expect(false, "second Message 2: \(ap.lastError)"); return }
    expect(ap.snonce == snonce1, "same ANonce keeps the SNonce")
    expect(nonces.counter == 1, "no new random bytes were drawn")
    expect(installedPTKs(again).isEmpty)

    // The AP starts over with a fresh ANonce.
    let restart = sta.handle(eapol: ap.message1(newNonce: true))
    guard let m2c = sends(restart).first, ap.processMessage2(m2c) else { expect(false, "third Message 2: \(ap.lastError)"); return }
    expect(ap.snonce != snonce1 && nonces.counter == 2, "fresh SNonce for a fresh ANonce")

    // Message 3 of the abandoned attempt (built from an AP clone with the old ANonce) is refused.
    let stale = SimAuthenticator(pmk: testPMK, aa: apAddress, spa: staAddress)
    stale.anonce = (0..<32).map { UInt8($0) }
    stale.ptk = WPA2.derivePTK(pmk: testPMK, aa: apAddress, spa: staAddress, anonce: stale.anonce, snonce: snonce1)
    stale.replay = ap.replay
    let staleActions = sta.handle(eapol: stale.message3())
    expect(rejected(staleActions) && installedPTKs(staleActions).isEmpty, "\(staleActions)")
    // The current attempt still completes.
    let done = sta.handle(eapol: ap.message3())
    expect(hasComplete(done) && installedPTKs(done).first == ap.ptk?.tk)
}

test("Retransmitted Message 3: Message 4 is resent, nothing is installed twice") {
    guard let s = establishSession() else { return }
    // The AP never saw Message 4 and retransmits Message 3 with a higher replay counter.
    let again = s.ap.message3()
    let a = s.sta.handle(eapol: again)
    expect(a.count == 1, "\(a)")
    expect(s.ap.processMessage4(sends(a).first ?? [], expectedReplay: s.ap.replay), s.ap.lastError)
    expect(installedPTKs(a).isEmpty && installedGTKs(a).isEmpty && !hasComplete(a), "nothing is installed again")
    // A byte-identical duplicate is answered the same way.
    let dup = s.sta.handle(eapol: again)
    expect(sends(dup).count == 1 && installedPTKs(dup).isEmpty && installedGTKs(dup).isEmpty, "\(dup)")
    expect(sends(dup) == sends(a), "same Message 4 bytes for the same Message 3")
    // An older Message 3 (lower replay counter) is a replay and is refused.
    let old = s.ap.message3(replayOverride: 2)
    let r = s.sta.handle(eapol: old)
    expect(rejected(r), "\(r)")
}

test("Group key handshake: install on rekey, acknowledge retransmissions without reinstalling") {
    guard let s = establishSession() else { return }
    let newGTK = systemBytes(16)
    let g1 = s.ap.groupMessage1(gtk: newGTK, keyID: 2, rsc: [7, 0, 0, 0, 0, 0, 0, 0])
    let counter1 = s.ap.replay
    let a = s.sta.handle(eapol: g1)
    expect(a.count == 2, "\(a)")
    expect(s.ap.processGroupMessage2(sends(a).first ?? [], expectedReplay: counter1), s.ap.lastError)
    let gtks = installedGTKs(a)
    expect(gtks.count == 1 && gtks[0].gtk == newGTK && gtks[0].keyID == 2 && gtks[0].rsc == [7, 0, 0, 0, 0, 0, 0, 0])
    if a.count == 2, case .send = a[0], case .installGTK = a[1] {} else { expect(false, "order must be send, installGTK") }

    // Retransmission of the same GTK with the next counter: answered, not reinstalled.
    let g2 = s.ap.groupMessage1(gtk: newGTK, keyID: 2, rsc: [8, 0, 0, 0, 0, 0, 0, 0])
    let b = s.sta.handle(eapol: g2)
    expect(b.count == 1 && installedGTKs(b).isEmpty, "\(b)")
    expect(s.ap.processGroupMessage2(sends(b).first ?? [], expectedReplay: s.ap.replay), s.ap.lastError)

    // A second rekey to a different key id and key installs again.
    let third = systemBytes(16)
    let c = s.sta.handle(eapol: s.ap.groupMessage1(gtk: third, keyID: 3))
    expect(installedGTKs(c).first?.gtk == third && installedGTKs(c).first?.keyID == 3)

    // Replays, forged MIC, and bad key data are refused and install nothing.
    let replayed = s.sta.handle(eapol: g1)
    expect(rejected(replayed), "replayed group message: \(replayed)")
    let unsigned = s.sta.handle(eapol: s.ap.groupMessage1(gtk: systemBytes(16), keyID: 1, sign: false))
    expect(rejected(unsigned), "unsigned group message: \(unsigned)")
    let noGTK = s.sta.handle(eapol: s.ap.groupMessage1(gtk: systemBytes(16), keyID: 1, plainKeyData: SimAuthenticator.pad(WPA2.makeRSNElement())))
    expect(rejected(noGTK), "group message without GTK: \(noGTK)")
    let shortGTK = s.sta.handle(eapol: s.ap.groupMessage1(gtk: systemBytes(16), keyID: 1,
                                                          plainKeyData: SimAuthenticator.pad(SimAuthenticator.gtkKDE(systemBytes(15), keyID: 1))))
    expect(rejected(shortGTK), "15 byte GTK: \(shortGTK)")
    let ok = s.sta.handle(eapol: s.ap.groupMessage1(gtk: systemBytes(16), keyID: 1))
    expect(installedGTKs(ok).count == 1, "supplicant still works after the refused messages")

    // Group Message 1 before the pairwise handshake finished.
    let fresh = Supplicant(pmk: testPMK, aa: apAddress, spa: staAddress, ownRSN: ownRSN)
    expect(rejected(fresh.handle(eapol: g1)))
}

test("PTK rekey: a new Message 1 after the handshake installs a new key only after Message 3 verifies") {
    guard let s = establishSession() else { return }
    let oldTK = s.tk
    let a1 = s.sta.handle(eapol: s.ap.message1(newNonce: true))
    guard let m2 = sends(a1).first, s.ap.processMessage2(m2) else { expect(false, "rekey Message 2: \(s.ap.lastError)"); return }
    expect(installedPTKs(a1).isEmpty, "nothing is installed by Message 1")
    // Message 3 for the new ANonce completes the rekey.
    let a3 = s.sta.handle(eapol: s.ap.message3())
    expect(hasComplete(a3) && sends(a3).count == 1)
    guard let newTK = installedPTKs(a3).first else { expect(false, "no new PTK"); return }
    expect(newTK != oldTK && newTK == s.ap.ptk?.tk)
    expect(s.ap.processMessage4(sends(a3).first ?? [], expectedReplay: s.ap.replay), s.ap.lastError)
    let hdr = frameKinds[0].header
    let frame = CCMP.encrypt(tk: newTK, header: hdr, pn: 1, keyID: 0, payload: [1, 2, 3])
    expect(CCMP.decrypt(tk: newTK, frame: frame) != nil && CCMP.decrypt(tk: oldTK, frame: frame) == nil)
}

// MARK: - Rejection

test("Replay counters: Message 1 and Message 3 must increase") {
    let ap = SimAuthenticator(pmk: testPMK, aa: apAddress, spa: staAddress)
    let sta = Supplicant(pmk: testPMK, aa: apAddress, spa: staAddress, ownRSN: ownRSN)
    let m1 = ap.message1()                       // counter 1
    guard let m2 = sends(sta.handle(eapol: m1)).first, ap.processMessage2(m2) else { expect(false, "setup"); return }
    expect(rejected(sta.handle(eapol: m1)), "the same Message 1 again")
    expect(rejected(sta.handle(eapol: ap.message1(replayOverride: 0))), "a lower Message 1")

    let r1 = sta.handle(eapol: ap.message3(replayOverride: 1))
    expect(rejected(r1) && installedPTKs(r1).isEmpty, "Message 3 with the counter of Message 1: \(r1)")
    expect(failures(r1).first?.contains("replay") == true, "\(r1)")
    let r0 = sta.handle(eapol: ap.message3(replayOverride: 0))
    expect(rejected(r0) && installedPTKs(r0).isEmpty, "Message 3 with a lower counter")
    // Rejected frames do not latch: a correct Message 3 still completes.
    let good = sta.handle(eapol: ap.message3(replayOverride: 2))
    expect(hasComplete(good), "\(good)")
    // Afterwards an old Message 1 and an old Message 3 are both stale.
    expect(rejected(sta.handle(eapol: ap.message1(replayOverride: 2))), "stale Message 1 after the handshake")
    expect(rejected(sta.handle(eapol: ap.message3(replayOverride: 1))), "stale Message 3 after the handshake")
    // A huge counter is fine, the next one then has to be higher still.
    let big = sta.handle(eapol: ap.message3(replayOverride: UInt64.max))
    expect(sends(big).count == 1 && installedPTKs(big).isEmpty)
    expect(rejected(sta.handle(eapol: ap.message3(replayOverride: UInt64.max - 1))))
}

test("Bad MIC: every flipped MIC bit in Message 3 is refused, then the genuine frame works") {
    let ap = SimAuthenticator(pmk: testPMK, aa: apAddress, spa: staAddress)
    let sta = Supplicant(pmk: testPMK, aa: apAddress, spa: staAddress, ownRSN: ownRSN)
    guard let m2 = sends(sta.handle(eapol: ap.message1())).first, ap.processMessage2(m2) else { expect(false, "setup"); return }
    let m3 = ap.message3()
    var accepted = 0
    for byte in 81..<97 {
        for bit in 0..<8 {
            var t = m3
            t[byte] ^= UInt8(1 << bit)
            let a = sta.handle(eapol: t)
            if !rejected(a) || !installedPTKs(a).isEmpty { accepted += 1 }
            if failures(a).first?.contains("MIC") != true { accepted += 1 }
        }
    }
    expect(accepted == 0, "\(accepted) forged frames got through")
    // The same applies to a change anywhere else in the frame without resigning.
    var body = m3; body[100] ^= 0x01
    expect(rejected(sta.handle(eapol: body)))
    var counter = m3; counter[16] ^= 0x01
    expect(rejected(sta.handle(eapol: counter)))
    expect(!sta.isEstablished)
    expect(hasComplete(sta.handle(eapol: m3)), "the genuine Message 3 is still accepted")
}

test("Wrong passphrase: the AP's Message 2 check and the supplicant's Message 3 check both fail") {
    let wrongPMK = WPA2.pmk(passphrase: "ThisIsNotThePassword", ssid: bytes("ThisIsASSID"))
    let ap = SimAuthenticator(pmk: wrongPMK, aa: apAddress, spa: staAddress)
    let sta = Supplicant(pmk: testPMK, aa: apAddress, spa: staAddress, ownRSN: ownRSN)
    guard let m2 = sends(sta.handle(eapol: ap.message1())).first else { expect(false, "no Message 2"); return }
    expect(!ap.processMessage2(m2), "the AP must notice the bad MIC")
    let a = sta.handle(eapol: ap.message3())
    expect(rejected(a) && installedPTKs(a).isEmpty)
    expect(failures(a).first?.contains("MIC") == true && failures(a).first?.contains("passphrase") == true, "\(a)")
    expect(!sta.isEstablished)
}

test("Message 3 with a valid MIC but bad content is refused: key data, RSN element, GTK, ANonce") {
    func fresh() -> (SimAuthenticator, Supplicant)? {
        let ap = SimAuthenticator(pmk: testPMK, aa: apAddress, spa: staAddress)
        let sta = Supplicant(pmk: testPMK, aa: apAddress, spa: staAddress, ownRSN: ownRSN)
        sta.expectedAPRSN = ap.apRSN
        guard let m2 = sends(sta.handle(eapol: ap.message1())).first, ap.processMessage2(m2) else { return nil }
        return (ap, sta)
    }
    guard let (ap, sta) = fresh() else { expect(false, "setup"); return }

    // Corrupted wrapped key data, MIC recomputed so that only the unwrap integrity check can catch it.
    var wrapped = EAPOLKey.parse(ap.message3())!
    wrapped.keyData[3] ^= 0x01
    let resigned = wrapped.serializeSigned(kck: ap.ptk!.kck)
    var r = sta.handle(eapol: resigned)
    expect(rejected(r) && installedPTKs(r).isEmpty, "corrupted key data: \(r)")

    // Key data that is not a multiple of 8 or too short.
    for length in [0, 8, 16, 23, 25] {
        var odd = EAPOLKey.parse(ap.message3())!
        odd.keyData = seededBytes(length)
        r = sta.handle(eapol: odd.serializeSigned(kck: ap.ptk!.kck))
        expect(rejected(r) && installedPTKs(r).isEmpty, "key data of \(length) bytes: \(r)")
    }

    // Valid wrap, content problems.
    let truncatedElement = SimAuthenticator.pad([0x30, 0xFF, 1, 2, 3])
    let shortKDE = SimAuthenticator.pad([0xDD, 10, 0x00, 0x0F, 0xAC, 0x01, 0x01, 0x00, 1, 2, 3, 4])
    let oddGTK = SimAuthenticator.pad(SimAuthenticator.gtkKDE(seededBytes(20), keyID: 1))
    let noGTK = SimAuthenticator.pad(ap.apRSN)
    for (name, plain) in [("truncated element", truncatedElement), ("short GTK KDE", shortKDE),
                          ("20 byte GTK", oddGTK), ("no GTK", noGTK)] {
        r = sta.handle(eapol: ap.message3(plainKeyData: plain))
        expect(rejected(r) && installedPTKs(r).isEmpty && sends(r).isEmpty, "\(name): \(r)")
    }

    // Different ANonce than in Message 1.
    var other = EAPOLKey.parse(ap.message3())!
    other.nonce = systemBytes(32)
    r = sta.handle(eapol: other.serializeSigned(kck: ap.ptk!.kck))
    expect(rejected(r) && failures(r).first?.contains("ANonce") == true, "\(r)")
    expect(!sta.isEstablished)

    // After all that the genuine Message 3 still works.
    let ok = sta.handle(eapol: ap.message3())
    expect(hasComplete(ok), "\(ok)")
}

test("RSN element check: a Message 3 element that differs from the beacon is refused") {
    let ap = SimAuthenticator(pmk: testPMK, aa: apAddress, spa: staAddress)
    let beaconRSN = WPA2.makeRSNElement()
    ap.apRSN = WPA2.makeRSNElement(groupCipherCCMP: false)     // the AP "downgrades" in Message 3
    let sta = Supplicant(pmk: testPMK, aa: apAddress, spa: staAddress, ownRSN: ownRSN)
    sta.expectedAPRSN = beaconRSN
    guard let m2 = sends(sta.handle(eapol: ap.message1())).first, ap.processMessage2(m2) else { expect(false, "setup"); return }
    let bad = sta.handle(eapol: ap.message3())
    expect(rejected(bad) && sends(bad).isEmpty && installedPTKs(bad).isEmpty && !sta.isEstablished, "\(bad)")
    expect(failures(bad).first?.contains("RSN") == true)
    // Without an expectation the same frame is accepted, and with a matching one it is too.
    ap.apRSN = beaconRSN
    let good = sta.handle(eapol: ap.message3())
    expect(hasComplete(good), "\(good)")

    let ap2 = SimAuthenticator(pmk: testPMK, aa: apAddress, spa: staAddress)
    ap2.apRSN = WPA2.makeRSNElement(groupCipherCCMP: false)
    let sta2 = Supplicant(pmk: testPMK, aa: apAddress, spa: staAddress, ownRSN: ownRSN)
    guard let m2b = sends(sta2.handle(eapol: ap2.message1())).first, ap2.processMessage2(m2b) else { expect(false, "setup 2"); return }
    expect(hasComplete(sta2.handle(eapol: ap2.message3())), "no expectation set, no check")
}

test("Malformed and unexpected frames never crash and never install anything") {
    let ap = SimAuthenticator(pmk: testPMK, aa: apAddress, spa: staAddress)
    let sta = Supplicant(pmk: testPMK, aa: apAddress, spa: staAddress, ownRSN: ownRSN)
    let m1 = ap.message1()
    guard let m2 = sends(sta.handle(eapol: m1)).first, ap.processMessage2(m2) else { expect(false, "setup"); return }
    let m3 = ap.message3()

    // Every truncation of Message 3.
    for n in 0..<m3.count {
        let a = sta.handle(eapol: Array(m3.prefix(n)))
        expect(installedPTKs(a).isEmpty && installedGTKs(a).isEmpty && !hasComplete(a) && sends(a).isEmpty, "truncated to \(n): \(a)")
    }
    // Non-key EAPOL packets are ignored without a failure (EAP-Packet, Start, Logoff).
    for type: UInt8 in [0, 1, 2, 4] {
        expect(sta.handle(eapol: [2, type, 0, 0]).isEmpty, "packet type \(type)")
    }
    // Wrong descriptor type, wrong descriptor version, nonsense flag combinations.
    func variant(_ edit: (inout EAPOLKey) -> Void) -> [Supplicant.Action] {
        var k = EAPOLKey.parse(m3)!
        edit(&k)
        return sta.handle(eapol: k.serialize(mic: k.mic))
    }
    expect(rejected(variant { $0.descriptorType = 254 }), "WPA1 descriptor")
    expect(rejected(variant { $0.keyInfo = ($0.keyInfo & ~7) | 1 }), "descriptor version 1")
    expect(rejected(variant { $0.keyInfo = ($0.keyInfo & ~7) | 3 }), "descriptor version 3")
    expect(rejected(variant { $0.keyInfo = 0x0000 }), "no flags")
    expect(rejected(variant { $0.keyInfo = 0x010A }), "Message 2 shaped frame from the AP")
    expect(rejected(variant { $0.keyInfo = 0x030A }), "Message 4 shaped frame from the AP")
    expect(rejected(variant { $0.keyInfo &= ~EAPOLKey.KeyInfo.install }), "Message 3 without Install")
    expect(!sta.isEstablished)

    // Random frames, two thirds of them dressed up as Message 3 or group Message 1 with a consistent
    // length field, so they get past parsing and reach the MIC and key data checks.
    var installs = 0
    for i in 0..<3000 {
        var junk = seededBytes(Int.random(in: 0...200, using: &seededRNG))
        if junk.count >= 4 && i % 3 != 0 {
            junk[1] = 3
            if junk.count >= 99 {
                let body = junk.count - 4
                junk[2] = UInt8(body >> 8); junk[3] = UInt8(body & 0xFF)
                junk[97] = UInt8((body - 95) >> 8); junk[98] = UInt8((body - 95) & 0xFF)
                junk[4] = 2
                junk[5] = 0x13
                junk[6] = i % 2 == 0 ? 0xCA : 0x82       // Message 3 or group Message 1 key info
            }
        }
        let a = sta.handle(eapol: junk)
        installs += installedPTKs(a).count + installedGTKs(a).count
    }
    expect(installs == 0, "\(installs) installs from random junk")
    expect(!sta.isEstablished)
    // The genuine frame still completes after the junk.
    expect(hasComplete(sta.handle(eapol: m3)))
}

test("Message 1 shaped junk never installs anything and unexpected frames are described") {
    let sta = Supplicant(pmk: testPMK, aa: apAddress, spa: staAddress, ownRSN: ownRSN)
    var installs = 0, replies = 0
    for i in 0..<2000 {
        var junk = seededBytes(99 + Int.random(in: 0...60, using: &seededRNG))
        let body = junk.count - 4
        junk[1] = 3
        junk[2] = UInt8(body >> 8); junk[3] = UInt8(body & 0xFF)
        junk[97] = UInt8((body - 95) >> 8); junk[98] = UInt8((body - 95) & 0xFF)
        junk[4] = 2; junk[5] = 0x00; junk[6] = 0x8A
        if i % 4 == 0 { for k in 9..<16 { junk[k] = 0 } }      // small replay counters so that many get through
        let a = sta.handle(eapol: junk)
        installs += installedPTKs(a).count + installedGTKs(a).count
        for message in sends(a) { if EAPOLKey.parse(message)?.keyInfo == 0x010A { replies += 1 } }
    }
    expect(installs == 0, "\(installs) installs")
    expect(replies > 0, "some unauthenticated Message 1 frames are legitimately answered with Message 2")
    var k = EAPOLKey.parse(hex("0203007502010a00000000000000000001c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
                              + String(repeating: "00", count: 32) + "a043ae3e39b34ed81aaf9e14e34541c7"
                              + "001630140100000fac040100000fac040100000fac020000"))!
    k.keyInfo = 0x030A
    expect(failures(sta.handle(eapol: k.serialize(mic: nil))).first?.contains("0x030a") == true, "key info is reported")
}

test("Supplicant refuses bad construction parameters") {
    let a = Supplicant(pmk: zeros(31), aa: apAddress, spa: staAddress, ownRSN: ownRSN)
    expect(rejected(a.handle(eapol: [2, 3, 0, 0])), "short PMK")
    let b = Supplicant(pmk: testPMK, aa: [1, 2, 3], spa: staAddress, ownRSN: ownRSN)
    expect(rejected(b.handle(eapol: [])), "short AA")
    let ap = SimAuthenticator(pmk: testPMK, aa: apAddress, spa: staAddress)
    let c = Supplicant(pmk: testPMK, aa: apAddress, spa: staAddress, ownRSN: ownRSN, randomBytes: { _ in [1, 2, 3] })
    let r = c.handle(eapol: ap.message1())
    expect(rejected(r) && sends(r).isEmpty, "random source that returns too few bytes: \(r)")
}

// MARK: - Summary

print("")
print("\(passedTests) passed, \(failedTests) failed")
exit(failedTests == 0 ? 0 : 1)
