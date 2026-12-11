import CryptoKit
import Foundation

enum ProtoOriginCryptoError: LocalizedError {
    case invalidKeyLength
    case truncatedCiphertext
    case decryptionFailed
    case invalidUTF8

    var errorDescription: String? {
        switch self {
        case .invalidKeyLength: return "密钥长度无效"
        case .truncatedCiphertext: return "密文数据被截断"
        case .decryptionFailed: return "密文解密或签名校验失败"
        case .invalidUTF8: return "解密结果编码无效"
        }
    }
}

/// 与 Rust `vault/crypto.rs` (`XChaCha20Poly1305`) 和 `crypto_box` (`SecretKey::unseal`) 字节级兼容的纯 Swift 密码学原语
enum ProtoOriginCrypto {
    // MARK: - XChaCha20-Poly1305 (与 src-tauri/src/vault/crypto.rs 100% 对齐)

    static func sealWith(key32: Data, vaultId: String, context: String, plaintext: Data) throws -> String {
        guard key32.count == 32 else { throw ProtoOriginCryptoError.invalidKeyLength }
        var nonce24 = [UInt8](repeating: 0, count: 24)
        _ = SecRandomCopyBytes(kSecRandomDefault, 24, &nonce24)
        let nonceData = Data(nonce24)

        let subkey = hChaCha20(key32: key32, nonce16: nonceData.prefix(16))
        let chachaNonce = try ChaChaPoly.Nonce(data: Data([0, 0, 0, 0]) + nonceData.suffix(8))
        let aad = makeRecordAAD(vaultId: vaultId, context: context)

        let sealed = try ChaChaPoly.seal(plaintext, using: SymmetricKey(data: subkey), nonce: chachaNonce, authenticating: aad)
        var out = Data()
        out.append(nonceData)
        out.append(sealed.ciphertext)
        out.append(sealed.tag)
        return out.base64EncodedString()
    }

    static func unsealWith(key32: Data, vaultId: String, context: String, bodyBase64: String) throws -> Data {
        guard key32.count == 32 else { throw ProtoOriginCryptoError.invalidKeyLength }
        guard let raw = Data(base64Encoded: bodyBase64), raw.count >= 40 else {
            throw ProtoOriginCryptoError.truncatedCiphertext
        }
        let nonce24 = raw.prefix(24)
        let ctAndTag = raw.dropFirst(24)
        let tagOffset = ctAndTag.count - 16
        let ciphertext = ctAndTag.prefix(tagOffset)
        let tag = ctAndTag.suffix(16)

        let subkey = hChaCha20(key32: key32, nonce16: nonce24.prefix(16))
        let chachaNonce = try ChaChaPoly.Nonce(data: Data([0, 0, 0, 0]) + nonce24.suffix(8))
        let aad = makeRecordAAD(vaultId: vaultId, context: context)
        let box = try ChaChaPoly.SealedBox(nonce: chachaNonce, ciphertext: ciphertext, tag: tag)
        return try ChaChaPoly.open(box, using: SymmetricKey(data: subkey), authenticating: aad)
    }

    /// 严格对齐 Rust `serde_json::to_vec(&("ProtoOrigin", 1, vault_id, context))`
    static func makeRecordAAD(vaultId: String, context: String) -> Data {
        let escapedVault = jsonEscape(vaultId)
        let escapedCtx = jsonEscape(context)
        return Data("[\"ProtoOrigin\",1,\"\(escapedVault)\",\"\(escapedCtx)\"]".utf8)
    }

    private static func jsonEscape(_ s: String) -> String {
        s.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
    }

    // MARK: - HChaCha20

    static func hChaCha20(key32: Data, nonce16: Data) -> Data {
        let k = loadLE32Array(key32, count: 8)
        let n = loadLE32Array(nonce16, count: 4)
        var s: [UInt32] = [
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
            k[0], k[1], k[2], k[3],
            k[4], k[5], k[6], k[7],
            n[0], n[1], n[2], n[3]
        ]

        func qr(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            s[a] = s[a] &+ s[b]; s[d] = rotl32(s[d] ^ s[a], 16)
            s[c] = s[c] &+ s[d]; s[b] = rotl32(s[b] ^ s[c], 12)
            s[a] = s[a] &+ s[b]; s[d] = rotl32(s[d] ^ s[a], 8)
            s[c] = s[c] &+ s[d]; s[b] = rotl32(s[b] ^ s[c], 7)
        }

        for _ in 0..<10 {
            qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
            qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
        }

        return storeLE32Array([s[0], s[1], s[2], s[3], s[12], s[13], s[14], s[15]])
    }

    // MARK: - NaCl crypto_box_seal_open (X25519 + HSalsa20 + BLAKE2b-24 + XSalsa20-Poly1305)

    static func unsealCryptoBox(sealed: Data, recipientPrivateKey: Curve25519.KeyAgreement.PrivateKey) throws -> Data {
        guard sealed.count >= 48 else { throw ProtoOriginCryptoError.truncatedCiphertext }

        let ephemeralPubRaw = sealed.prefix(32)
        let mac = sealed.dropFirst(32).prefix(16)
        let ciphertext = sealed.dropFirst(48)

        let ephemeralPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephemeralPubRaw)
        let sharedSecret = try recipientPrivateKey.sharedSecretFromKeyAgreement(with: ephemeralPub)
        let sharedBytes = sharedSecret.withUnsafeBytes { Data($0) }

        // crypto_box_beforenm: HSalsa20(sharedSecret, 0^16)
        let beforenmKey = hSalsa20(key32: sharedBytes, nonce16: Data(repeating: 0, count: 16))
        // crypto_box_seal nonce: BLAKE2b-24(ephemeral_pk || recipient_pk)
        let recipientPubRaw = recipientPrivateKey.publicKey.rawRepresentation
        let nonce24 = blake2b(message: Data(ephemeralPubRaw) + recipientPubRaw, outputLength: 24)

        return try xSalsa20Poly1305Open(key32: beforenmKey, nonce24: nonce24, mac16: Data(mac), ciphertext: Data(ciphertext))
    }

    static func xSalsa20Poly1305Seal(key32: Data, nonce24: Data, plaintext: Data) -> (mac16: Data, ciphertext: Data) {
        let subkey = hSalsa20(key32: key32, nonce16: nonce24.prefix(16))
        let nonce8 = Data(nonce24.suffix(8))
        let stream = salsa20Keystream(key32: subkey, nonce8: nonce8, byteCount: 32 + plaintext.count)
        let otk = stream.prefix(32)
        let bodyStream = stream.dropFirst(32)
        let ct = xorData(plaintext, bodyStream)
        let mac = poly1305Tag(message: ct, key32: otk)
        return (mac, ct)
    }

    static func xSalsa20Poly1305Open(key32: Data, nonce24: Data, mac16: Data, ciphertext: Data) throws -> Data {
        guard key32.count == 32, nonce24.count == 24, mac16.count == 16 else {
            throw ProtoOriginCryptoError.invalidKeyLength
        }
        let subkey = hSalsa20(key32: key32, nonce16: nonce24.prefix(16))
        let nonce8 = Data(nonce24.suffix(8))
        let stream = salsa20Keystream(key32: subkey, nonce8: nonce8, byteCount: 32 + ciphertext.count)
        let otk = stream.prefix(32)
        let expectedMac = poly1305Tag(message: ciphertext, key32: otk)
        guard constantTimeEqual(mac16, expectedMac) else {
            throw ProtoOriginCryptoError.decryptionFailed
        }
        return xorData(ciphertext, stream.dropFirst(32))
    }

    // MARK: - Salsa20 / HSalsa20

    static func hSalsa20(key32: Data, nonce16: Data) -> Data {
        let k = loadLE32Array(key32, count: 8)
        let n = loadLE32Array(nonce16, count: 4)
        var x: [UInt32] = [
            0x61707865, k[0], k[1], k[2],
            k[3], 0x3320646e, n[0], n[1],
            n[2], n[3], 0x79622d32, k[4],
            k[5], k[6], k[7], 0x6b206574
        ]
        salsa20Rounds(&x)
        return storeLE32Array([x[0], x[5], x[10], x[15], x[6], x[7], x[8], x[9]])
    }

    private static func salsa20Keystream(key32: Data, nonce8: Data, byteCount: Int) -> Data {
        let k = loadLE32Array(key32, count: 8)
        let n = loadLE32Array(nonce8, count: 2)
        var out = Data()
        out.reserveCapacity(byteCount)
        var counter: UInt64 = 0
        while out.count < byteCount {
            let c0 = UInt32(truncatingIfNeeded: counter)
            let c1 = UInt32(truncatingIfNeeded: counter >> 32)
            let initState: [UInt32] = [
                0x61707865, k[0], k[1], k[2],
                k[3], 0x3320646e, n[0], n[1],
                c0, c1, 0x79622d32, k[4],
                k[5], k[6], k[7], 0x6b206574
            ]
            var x = initState
            salsa20Rounds(&x)
            for i in 0..<16 { x[i] = x[i] &+ initState[i] }
            out.append(storeLE32Array(x))
            counter += 1
        }
        return out.prefix(byteCount)
    }

    private static func salsa20Rounds(_ x: inout [UInt32]) {
        func qr(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            x[b] ^= rotl32(x[a] &+ x[d], 7)
            x[c] ^= rotl32(x[b] &+ x[a], 9)
            x[d] ^= rotl32(x[c] &+ x[b], 13)
            x[a] ^= rotl32(x[d] &+ x[c], 18)
        }
        for _ in 0..<10 {
            qr(0, 4, 8, 12); qr(5, 9, 13, 1); qr(10, 14, 2, 6); qr(15, 3, 7, 11)
            qr(0, 1, 2, 3); qr(5, 6, 7, 4); qr(10, 11, 8, 9); qr(15, 12, 13, 14)
        }
    }

    // MARK: - Poly1305 (RFC 8439)

    static func poly1305Tag(message: Data, key32: Data) -> Data {
        var rBytes = [UInt8](key32.prefix(16))
        rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15
        rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252

        let r0 = UInt64(loadLE32(rBytes, 0) & 0x03ffffff)
        let r1 = UInt64((loadLE32(rBytes, 3) >> 2) & 0x03ffff03)
        let r2 = UInt64((loadLE32(rBytes, 6) >> 4) & 0x03ffc0ff)
        let r3 = UInt64((loadLE32(rBytes, 9) >> 6) & 0x03f03fff)
        let r4 = UInt64((loadLE32(rBytes, 12) >> 8) & 0x000fffff)

        let s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5
        var h0: UInt64 = 0, h1: UInt64 = 0, h2: UInt64 = 0, h3: UInt64 = 0, h4: UInt64 = 0

        let msg = [UInt8](message)
        var offset = 0
        while offset < msg.count {
            let chunkLen = min(16, msg.count - offset)
            var block = [UInt8](repeating: 0, count: 17)
            for i in 0..<chunkLen { block[i] = msg[offset + i] }
            block[chunkLen] = 1

            let t0 = UInt64(loadLE32(block, 0))
            let t1 = UInt64(loadLE32(block, 4))
            let t2 = UInt64(loadLE32(block, 8))
            let t3 = UInt64(loadLE32(block, 12))
            let hibit = UInt64(block[16]) << 24

            h0 += t0 & 0x3ffffff
            h1 += ((t0 >> 26) | (t1 << 6)) & 0x3ffffff
            h2 += ((t1 >> 20) | (t2 << 12)) & 0x3ffffff
            h3 += ((t2 >> 14) | (t3 << 18)) & 0x3ffffff
            h4 += (t3 >> 8) | hibit

            let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
            let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
            let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
            let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
            let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

            var c = d0 >> 26; h0 = d0 & 0x3ffffff
            let d1c = d1 + c; c = d1c >> 26; h1 = d1c & 0x3ffffff
            let d2c = d2 + c; c = d2c >> 26; h2 = d2c & 0x3ffffff
            let d3c = d3 + c; c = d3c >> 26; h3 = d3c & 0x3ffffff
            let d4c = d4 + c; c = d4c >> 26; h4 = d4c & 0x3ffffff
            h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff; h1 += c

            offset += chunkLen
        }

        var c = h1 >> 26; h1 &= 0x3ffffff
        h2 += c; c = h2 >> 26; h2 &= 0x3ffffff
        h3 += c; c = h3 >> 26; h3 &= 0x3ffffff
        h4 += c; c = h4 >> 26; h4 &= 0x3ffffff
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff
        h1 += c

        var g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff
        var g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff
        var g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff
        var g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff
        let g4 = h4 + c &- (1 << 26)

        let mask = (g4 >> 63) &- 1
        h0 = (h0 & ~mask) | (g0 & mask)
        h1 = (h1 & ~mask) | (g1 & mask)
        h2 = (h2 & ~mask) | (g2 & mask)
        h3 = (h3 & ~mask) | (g3 & mask)
        h4 = (h4 & ~mask) | (g4 & mask)

        let f0 = (h0 | (h1 << 26)) & 0xffffffff
        let f1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffff
        let f2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff
        let f3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffff

        let sBytes = [UInt8](key32.suffix(16))
        var w0 = f0 + UInt64(loadLE32(sBytes, 0))
        var w1 = f1 + UInt64(loadLE32(sBytes, 4)) + (w0 >> 32)
        var w2 = f2 + UInt64(loadLE32(sBytes, 8)) + (w1 >> 32)
        let w3 = f3 + UInt64(loadLE32(sBytes, 12)) + (w2 >> 32)
        w0 &= 0xffffffff; w1 &= 0xffffffff; w2 &= 0xffffffff

        return storeLE32Array([UInt32(w0), UInt32(w1), UInt32(w2), UInt32(truncatingIfNeeded: w3)])
    }

    // MARK: - BLAKE2b (RFC 7693)

    static func blake2b(message: Data, outputLength: Int) -> Data {
        let iv: [UInt64] = [
            0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
            0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179
        ]
        let sigma: [[Int]] = [
            [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
            [14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
            [11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],
            [7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],
            [9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],
            [2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],
            [12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],
            [13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],
            [6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],
            [10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0],
            [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
            [14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3]
        ]

        var h = iv
        h[0] ^= 0x01010000 ^ UInt64(outputLength)

        func rotr64(_ v: UInt64, _ n: UInt64) -> UInt64 { (v >> n) | (v << (64 - n)) }
        func compress(_ block: [UInt8], t: UInt64, last: Bool) {
            var m = [UInt64](repeating: 0, count: 16)
            for i in 0..<16 {
                var w: UInt64 = 0
                for j in 0..<8 { w |= UInt64(block[i * 8 + j]) << (j * 8) }
                m[i] = w
            }
            var v = h + iv
            v[12] ^= t
            if last { v[14] = ~v[14] }

            func g(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt64, _ y: UInt64) {
                v[a] = v[a] &+ v[b] &+ x; v[d] = rotr64(v[d] ^ v[a], 32)
                v[c] = v[c] &+ v[d];      v[b] = rotr64(v[b] ^ v[c], 24)
                v[a] = v[a] &+ v[b] &+ y; v[d] = rotr64(v[d] ^ v[a], 16)
                v[c] = v[c] &+ v[d];      v[b] = rotr64(v[b] ^ v[c], 63)
            }
            for r in 0..<12 {
                let s = sigma[r]
                g(0, 4,  8, 12, m[s[ 0]], m[s[ 1]])
                g(1, 5,  9, 13, m[s[ 2]], m[s[ 3]])
                g(2, 6, 10, 14, m[s[ 4]], m[s[ 5]])
                g(3, 7, 11, 15, m[s[ 6]], m[s[ 7]])
                g(0, 5, 10, 15, m[s[ 8]], m[s[ 9]])
                g(1, 6, 11, 12, m[s[10]], m[s[11]])
                g(2, 7,  8, 13, m[s[12]], m[s[13]])
                g(3, 4,  9, 14, m[s[14]], m[s[15]])
            }
            for i in 0..<8 { h[i] ^= v[i] ^ v[i + 8] }
        }

        let bytes = [UInt8](message)
        if bytes.isEmpty {
            compress([UInt8](repeating: 0, count: 128), t: 0, last: true)
        } else {
            var offset = 0
            while offset < bytes.count {
                let remaining = bytes.count - offset
                let chunkLen = min(128, remaining)
                var block = [UInt8](repeating: 0, count: 128)
                for i in 0..<chunkLen { block[i] = bytes[offset + i] }
                let isLast = (offset + chunkLen) == bytes.count
                compress(block, t: UInt64(offset + chunkLen), last: isLast)
                offset += chunkLen
            }
        }

        var out = Data()
        out.reserveCapacity(outputLength)
        for i in 0..<8 {
            var w = h[i]
            for _ in 0..<8 where out.count < outputLength {
                out.append(UInt8(truncatingIfNeeded: w))
                w >>= 8
            }
        }
        return out
    }

    // MARK: - Helpers

    private static func rotl32(_ v: UInt32, _ n: UInt32) -> UInt32 { (v << n) | (v >> (32 - n)) }

    private static func loadLE32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset]) |
        (UInt32(bytes[offset + 1]) << 8) |
        (UInt32(bytes[offset + 2]) << 16) |
        (UInt32(bytes[offset + 3]) << 24)
    }

    private static func loadLE32Array(_ data: Data, count: Int) -> [UInt32] {
        let b = [UInt8](data)
        return (0..<count).map { i in loadLE32(b, i * 4) }
    }

    private static func storeLE32Array(_ words: [UInt32]) -> Data {
        var out = Data(capacity: words.count * 4)
        for w in words {
            out.append(UInt8(truncatingIfNeeded: w))
            out.append(UInt8(truncatingIfNeeded: w >> 8))
            out.append(UInt8(truncatingIfNeeded: w >> 16))
            out.append(UInt8(truncatingIfNeeded: w >> 24))
        }
        return out
    }

    private static func xorData(_ a: Data, _ b: Data.SubSequence) -> Data {
        var out = Data(count: a.count)
        let aBytes = [UInt8](a)
        let bBytes = [UInt8](b)
        for i in 0..<aBytes.count {
            out[i] = aBytes[i] ^ bBytes[i]
        }
        return out
    }

    private static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }
}
