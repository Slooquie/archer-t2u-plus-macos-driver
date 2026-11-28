// Software AES-CCM and CCMP (IEEE 802.11-2020 12.5.3) for protected 802.11 data frames.
//
// CommonCrypto provides AES-CBC for the MAC and AES-ECB for the counter keystream.
// CCM uses an 8 byte MIC and 2 byte length field as CCMP requires.
// Everything is stateless and thread safe. Replay checking (PN must increase) is left to the caller.
import Foundation
import CommonCrypto

/// AES in ECB mode on one persistent CommonCrypto context. Used for CCM and for AES key wrap.
/// Input and output must be a multiple of 16 bytes.
final class AESECB {
    private var cryptor: CCCryptorRef?

    init?(key: [UInt8], encrypt: Bool = true) {
        guard key.count == 16 || key.count == 24 || key.count == 32 else { return nil }
        var ref: CCCryptorRef?
        let status = CCCryptorCreate(
            CCOperation(encrypt ? kCCEncrypt : kCCDecrypt),
            CCAlgorithm(kCCAlgorithmAES),
            CCOptions(kCCOptionECBMode),
            key, key.count, nil, &ref)
        guard status == Int32(kCCSuccess), let created = ref else { return nil }
        cryptor = created
    }

    deinit {
        if let cryptor = cryptor { CCCryptorRelease(cryptor) }
    }

    /// Transform `count` bytes. `input` and `output` must not overlap.
    func process(_ input: UnsafeRawPointer, _ output: UnsafeMutableRawPointer, count: Int) -> Bool {
        guard let cryptor = cryptor, count > 0, count % 16 == 0 else { return false }
        var moved = 0
        let status = CCCryptorUpdate(cryptor, input, count, output, count, &moved)
        return status == Int32(kCCSuccess) && moved == count
    }

    func process(_ data: [UInt8]) -> [UInt8]? {
        var out = [UInt8](repeating: 0, count: data.count)
        guard process(data, &out, count: data.count) else { return nil }
        return out
    }
}

enum CCMP {
    /// Length of the CCMP header inserted after the MAC header.
    static let headerLength = 8
    /// Length of the CCMP MIC appended after the ciphertext.
    static let micLength = 8

    // MARK: Constant time compare

    /// Compare two byte arrays without an early exit on the first difference.
    static func constantTimeEqual(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }

    // MARK: AES-CCM core (RFC 3610 with L = 2, 13 byte nonce)

    /// CCM encrypt. Returns ciphertext followed by the MIC (`micLength` bytes), or nil for bad parameters.
    /// `micLength` must be even and between 4 and 16. `aad.count` must be below 0xFF00 and
    /// `plaintext.count` at most 0xFFFF (the limits of the 2 byte length fields).
    static func ccmSeal(key: [UInt8], nonce: [UInt8], aad: [UInt8], plaintext: [UInt8],
                        micLength: Int = CCMP.micLength) -> [UInt8]? {
        guard parametersValid(nonce: nonce, aad: aad, messageLength: plaintext.count, micLength: micLength),
              let aes = AESECB(key: key, encrypt: true),
              let tag = cbcMAC(key: key, nonce: nonce, aad: aad, message: plaintext, micLength: micLength),
              let keystream = counterKeystream(aes: aes, nonce: nonce, blocks: blockCount(plaintext.count) + 1)
        else { return nil }
        var out = [UInt8](repeating: 0, count: plaintext.count + micLength)
        out.withUnsafeMutableBufferPointer { out in
            keystream.withUnsafeBufferPointer { keystream in
                plaintext.withUnsafeBufferPointer { plaintext in
                    for i in 0..<plaintext.count { out[i] = plaintext[i] ^ keystream[16 + i] }
                }
                for i in 0..<micLength { out[plaintext.count + i] = tag[i] ^ keystream[i] }
            }
        }
        return out
    }

    /// CCM decrypt. `sealed` is ciphertext followed by the MIC. Returns the plaintext, or nil if the
    /// MIC does not verify or the parameters are bad.
    static func ccmOpen(key: [UInt8], nonce: [UInt8], aad: [UInt8], sealed: [UInt8],
                        micLength: Int = CCMP.micLength) -> [UInt8]? {
        guard sealed.count >= micLength else { return nil }
        let length = sealed.count - micLength
        guard parametersValid(nonce: nonce, aad: aad, messageLength: length, micLength: micLength),
              let aes = AESECB(key: key, encrypt: true),
              let keystream = counterKeystream(aes: aes, nonce: nonce, blocks: blockCount(length) + 1)
        else { return nil }
        var plaintext = [UInt8](repeating: 0, count: length)
        plaintext.withUnsafeMutableBufferPointer { plaintext in
            keystream.withUnsafeBufferPointer { keystream in
                sealed.withUnsafeBufferPointer { sealed in
                    for i in 0..<length { plaintext[i] = sealed[i] ^ keystream[16 + i] }
                }
            }
        }
        guard let tag = cbcMAC(key: key, nonce: nonce, aad: aad, message: plaintext, micLength: micLength) else { return nil }
        var received = [UInt8](repeating: 0, count: micLength)
        for i in 0..<micLength { received[i] = sealed[length + i] ^ keystream[i] }
        return constantTimeEqual(tag, received) ? plaintext : nil
    }

    private static func blockCount(_ length: Int) -> Int { (length + 15) / 16 }

    private static func parametersValid(nonce: [UInt8], aad: [UInt8], messageLength: Int, micLength: Int) -> Bool {
        return nonce.count == 13
            && aad.count < 0xFF00
            && messageLength <= 0xFFFF
            && micLength >= 4 && micLength <= 16 && micLength % 2 == 0
    }

    /// CBC-MAC over B0 | encoded AAD | message, each part zero padded to a block.
    private static func cbcMAC(key: [UInt8], nonce: [UInt8], aad: [UInt8], message: [UInt8], micLength: Int) -> [UInt8]? {
        let messageOffset = 16 + (aad.isEmpty ? 0 : blockCount(aad.count + 2) * 16)
        let streamLength = messageOffset + blockCount(message.count) * 16
        var stream = [UInt8](repeating: 0, count: streamLength)
        stream.withUnsafeMutableBufferPointer { stream in
            let bytes = stream.baseAddress!
            // B0: flags | nonce | message length. Flags: Adata, (M - 2) / 2, L - 1.
            bytes[0] = (aad.isEmpty ? 0 : 0x40) | UInt8(((micLength - 2) / 2) << 3) | 0x01
            memcpy(bytes + 1, nonce, nonce.count)
            bytes[14] = UInt8(message.count >> 8)
            bytes[15] = UInt8(message.count & 0xFF)
            if !aad.isEmpty {
                bytes[16] = UInt8(aad.count >> 8)
                bytes[17] = UInt8(aad.count & 0xFF)
                memcpy(bytes + 18, aad, aad.count)
            }
            if !message.isEmpty { memcpy(bytes + messageOffset, message, message.count) }
        }

        var ciphertext = [UInt8](repeating: 0, count: streamLength)
        var moved = 0
        // Zero options select CBC without padding. A nil IV selects an all-zero IV.
        let status = CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), 0,
                             key, key.count, nil, stream, streamLength, &ciphertext, streamLength, &moved)
        guard status == Int32(kCCSuccess), moved == streamLength else { return nil }
        let lastBlock = streamLength - 16
        return Array(ciphertext[lastBlock..<(lastBlock + micLength)])
    }

    /// Keystream blocks S_0 ... S_(blocks - 1) for counter mode with a 2 byte counter.
    private static func counterKeystream(aes: AESECB, nonce: [UInt8], blocks: Int) -> [UInt8]? {
        guard blocks > 0, blocks <= 0x10000 else { return nil }
        var counters = [UInt8](repeating: 0, count: blocks * 16)
        counters.withUnsafeMutableBufferPointer { counters in
            nonce.withUnsafeBufferPointer { nonce in
                let bytes = counters.baseAddress!
                let nonceBytes = nonce.baseAddress!
                for i in 0..<blocks {
                    let block = bytes + i * 16
                    block[0] = 0x01  // flags: L - 1
                    (block + 1).update(from: nonceBytes, count: nonce.count)
                    block[14] = UInt8(i >> 8)
                    block[15] = UInt8(i & 0xFF)
                }
            }
        }
        return aes.process(counters)
    }

    // MARK: 802.11 framing

    /// What CCMP derives from the MAC header: header length, AAD and nonce.
    private struct FrameContext {
        var headerLength: Int
        var aad: [UInt8]
        var nonce: [UInt8]
    }

    /// Length of the MAC header of a data frame from its frame control field, or nil if the bytes are
    /// not a data frame header. QoS adds 2 bytes, Address4 (ToDS and FromDS) adds 6, and a QoS frame
    /// with the Order bit set carries a 4 byte HT Control field.
    private static func dataHeaderLength(_ fc0: UInt8, _ fc1: UInt8) -> Int? {
        let type = (fc0 >> 2) & 0x3
        guard type == 2 else { return nil }
        let qos = (fc0 & 0x80) != 0
        let hasAddress4 = (fc1 & 0x03) == 0x03
        let hasHTControl = qos && (fc1 & 0x80) != 0
        return 24 + (hasAddress4 ? 6 : 0) + (qos ? 2 : 0) + (hasHTControl ? 4 : 0)
    }

    /// Build the CCM nonce and AAD (802.11-2020 12.5.3.3.3 and 12.5.3.3.4).
    /// `header` may be longer than the MAC header, only the real header is read.
    private static func frameContext(header: [UInt8], pn: UInt64) -> FrameContext? {
        guard header.count >= 24,
              let length = dataHeaderLength(header[0], header[1]),
              header.count >= length else { return nil }
        let fc0 = header[0], fc1 = header[1]
        let qos = (fc0 & 0x80) != 0
        let hasAddress4 = (fc1 & 0x03) == 0x03
        let qosOffset = hasAddress4 ? 30 : 24

        // Frame control: subtype bits 4..6 cleared, Retry, Power Management and More Data cleared,
        // Order cleared for QoS data (it only signals HT Control), Protected set.
        var maskedFC1 = fc1 & ~UInt8(0x08 | 0x10 | 0x20)
        if qos { maskedFC1 &= ~UInt8(0x80) }
        maskedFC1 |= 0x40
        var aad: [UInt8] = [fc0 & 0x8F, maskedFC1]
        aad += header[4..<22]                       // A1, A2, A3
        aad += [header[22] & 0x0F, 0x00]            // sequence control: fragment number only
        if hasAddress4 { aad += header[24..<30] }   // A4
        var priority: UInt8 = 0
        if qos {
            priority = header[qosOffset] & 0x0F
            aad += [priority, 0x00]                 // QoS control: TID only
        }

        var nonce = [UInt8]()
        nonce.reserveCapacity(13)
        nonce.append(priority)
        nonce += header[10..<16]                    // A2
        for i in 0..<6 { nonce.append(UInt8((pn >> UInt64(8 * (5 - i))) & 0xFF)) }  // PN, most significant first
        return FrameContext(headerLength: length, aad: aad, nonce: nonce)
    }

    /// Protect a data frame. `header` is the plain MAC header (24 bytes, +2 for QoS, +6 for Address4,
    /// +4 for HT Control), `payload` the plaintext after the header. The Protected bit is set in the
    /// returned header copy. Returns an empty array if the key is not 16 bytes, the PN does not fit in
    /// 48 bits, the payload is above 65535 bytes, or the header is not a well formed data frame header.
    static func encrypt(tk: [UInt8], header: [UInt8], pn: UInt64, keyID: UInt8, payload: [UInt8]) -> [UInt8] {
        guard tk.count == 16, pn < (1 << 48),
              let context = frameContext(header: header, pn: pn),
              header.count == context.headerLength,
              let sealed = ccmSeal(key: tk, nonce: context.nonce, aad: context.aad, plaintext: payload)
        else { return [] }
        var out = header
        out[1] |= 0x40
        out += [
            UInt8(pn & 0xFF), UInt8((pn >> 8) & 0xFF),
            0x00, 0x20 | ((keyID & 0x03) << 6),     // reserved, ExtIV and key id
            UInt8((pn >> 16) & 0xFF), UInt8((pn >> 24) & 0xFF),
            UInt8((pn >> 32) & 0xFF), UInt8((pn >> 40) & 0xFF),
        ]
        out += sealed
        return out
    }

    /// Verify and decrypt a protected data frame (complete 802.11 frame without FCS). Returns the MAC
    /// header (Protected bit left set), the plaintext, the PN and the key id. Returns nil if the frame
    /// is malformed, not a protected data frame, or the MIC does not verify. The caller must still
    /// check that the PN is higher than the last accepted PN for this key and priority.
    static func decrypt(tk: [UInt8], frame: [UInt8]) -> (header: [UInt8], payload: [UInt8], pn: UInt64, keyID: UInt8)? {
        guard tk.count == 16, frame.count >= 24,
              (frame[1] & 0x40) != 0,
              let headerLength = dataHeaderLength(frame[0], frame[1]),
              frame.count >= headerLength + CCMP.headerLength + micLength
        else { return nil }
        let c = headerLength
        guard (frame[c + 3] & 0x20) != 0 else { return nil }    // ExtIV must be set for CCMP
        let keyID = (frame[c + 3] >> 6) & 0x03
        let pn = UInt64(frame[c]) | UInt64(frame[c + 1]) << 8
            | UInt64(frame[c + 4]) << 16 | UInt64(frame[c + 5]) << 24
            | UInt64(frame[c + 6]) << 32 | UInt64(frame[c + 7]) << 40
        let header = Array(frame[0..<headerLength])
        guard let context = frameContext(header: header, pn: pn),
              let payload = ccmOpen(key: tk, nonce: context.nonce, aad: context.aad,
                                    sealed: Array(frame[(c + CCMP.headerLength)...]))
        else { return nil }
        return (header, payload, pn, keyID)
    }
}
