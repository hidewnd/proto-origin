import CryptoKit
import XCTest
@testable import ProtoOrigin

final class ProtoOriginCoreTests: XCTestCase {
    func testTOTPMatchesRFC6238SHA1Vector() {
        // RFC 6238 Test Vector: ASCII "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        // At t = 59s, SHA1 8-digit = 94287082, so 6-digit = 287082
        let date = Date(timeIntervalSince1970: 59)
        let res = TOTPGenerator.generate(secretInput: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", now: date, period: 30, digits: 6)
        XCTAssertNotNil(res)
        XCTAssertEqual(res?.code, "287082")
        XCTAssertEqual(res?.formatted, "287 082")
    }

    func testInitialPayloadHasZeroDemoData() {
        let initial = VaultViewModel.makeInitialPayload()
        XCTAssertTrue(initial.entries.isEmpty)
        XCTAssertTrue(initial.pendingApprovals.isEmpty)
        XCTAssertTrue(initial.auditLogs.isEmpty)
        XCTAssertTrue(initial.relayEndpoint.isEmpty)
        XCTAssertEqual(initial.devices.count, 1)
        XCTAssertTrue(initial.devices[0].isCurrentDevice)
    }

    func testVaultEncryptDecryptRoundtrip() throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("po-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let store = CryptoVaultStore(storageDirectory: tmpDir)
        var original = VaultViewModel.makeInitialPayload()
        original.entries = [
            VaultEntry(
                id: UUID(),
                templateId: "login",
                title: "Test Account",
                folder: "未分类",
                fields: ["username": "alice", "password": "secret-password"],
                notes: "",
                updatedAt: Date()
            )
        ]
        let wrappingKey = SymmetricKey(size: .bits256)

        try store.save(payload: original, masterPassword: "Strong!MasterPassword", wrappingKey: wrappingKey)
        XCTAssertTrue(store.hasExistingVault)

        let byPassword = try store.unlockWithMasterPassword("Strong!MasterPassword")
        XCTAssertEqual(byPassword.payload.entries.count, 1)
        XCTAssertEqual(byPassword.payload.entries.first?.fields["password"], "secret-password")

        let byBio = try store.unlockWithWrappingKey(wrappingKey)
        XCTAssertEqual(byBio.payload.vaultName, original.vaultName)

        XCTAssertThrowsError(try store.unlockWithMasterPassword("WrongPassword"))
    }

    func testTemplatesJsonLoadsAll16Templates() throws {
        let templates = VaultViewModel.loadTemplates()
        XCTAssertEqual(templates.count, 16)
        XCTAssertTrue(templates.contains { $0.id == "rsa" })
        XCTAssertTrue(templates.contains { $0.id == "totp" })
        XCTAssertNotNil(Bundle.main.url(forResource: "EndfieldByButan", withExtension: "ttf"))
    }

    func testPairingInviteRoundtripAndValidation() throws {
        let sampleFP = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        let invite = try RelaySyncService.makeInvite(relayURL: "https://relay.example.com/", fingerprint: sampleFP)
        XCTAssertTrue(invite.hasPrefix("po1:"))

        let parsed = try RelaySyncService.parseInvite(invite)
        XCTAssertEqual(parsed.relayURL, "https://relay.example.com")
        XCTAssertEqual(parsed.approverFingerprint, sampleFP)

        // Normalize fingerprint with colons, dashes, and spaces
        let normalized = try RelaySyncService.normalizeFingerprint("0123-4567:89AB CDEF 0123456789abcdef0123456789abcdef0123456789abcdef")
        XCTAssertEqual(normalized, sampleFP)

        XCTAssertThrowsError(try RelaySyncService.parseInvite("invalid:abc"))
        XCTAssertThrowsError(try RelaySyncService.normalizeFingerprint("deadbeef"))
    }

    func testBase64URLNoPadMatchesRelayProtocol() throws {
        let allowedChars = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")

        // 包含标准 Base64 会产出 '+'、'/'、'=' 的字节序列
        let sample = Data([0xfb, 0xff, 0xfe, 0x3f])
        let encoded = RelaySyncService.encodeBase64URLNoPad(sample)
        XCTAssertFalse(encoded.contains("+"))
        XCTAssertFalse(encoded.contains("/"))
        XCTAssertFalse(encoded.contains("="))
        XCTAssertTrue(encoded.unicodeScalars.allSatisfy { allowedChars.contains($0) })
        XCTAssertEqual(RelaySyncService.decodeBase64URLNoPad(encoded), sample)

        // 32 字节公钥也必须严格符合 [A-Za-z0-9_-]+ 且无填充
        let key32 = Data((0..<32).map { UInt8(($0 * 17 + 251) & 0xff) })
        let keyEncoded = RelaySyncService.encodeBase64URLNoPad(key32)
        XCTAssertEqual(keyEncoded.count, 43)
        XCTAssertTrue(keyEncoded.unicodeScalars.allSatisfy { allowedChars.contains($0) })
        XCTAssertEqual(RelaySyncService.decodeBase64URLNoPad(keyEncoded), key32)

        // 拒绝标准 Base64 符号与 '=' 填充，及非规范末尾编码
        XCTAssertNil(RelaySyncService.decodeBase64URLNoPad(sample.base64EncodedString()))
        XCTAssertNil(RelaySyncService.decodeBase64URLNoPad("ab+d"))
        XCTAssertNil(RelaySyncService.decodeBase64URLNoPad("ab/d"))
        XCTAssertNil(RelaySyncService.decodeBase64URLNoPad("AAAA="))

        // makeInvite 产出的 po1: 载荷同样需为 URL_SAFE_NO_PAD
        let sampleFP = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        let invite = try RelaySyncService.makeInvite(relayURL: "https://192.168.3.61:8743", fingerprint: sampleFP)
        let payloadPart = String(invite.dropFirst(4))
        XCTAssertTrue(payloadPart.unicodeScalars.allSatisfy { allowedChars.contains($0) })
        let parsed = try RelaySyncService.parseInvite(invite)
        XCTAssertEqual(parsed.relayURL, "https://192.168.3.61:8743")
        XCTAssertEqual(parsed.approverFingerprint, sampleFP)
    }

    func testXChaCha20Poly1305AndCryptoBoxInterop() throws {
        // 1. Test XChaCha20-Poly1305 record seal/unseal roundtrip with Rust-compatible AAD
        let vaultKey = Data((0..<32).map { UInt8($0) })
        let vaultId = "550e8400-e29b-41d4-a716-446655440000"
        let context = "record/11111111-1111-1111-1111-111111111111"
        let msg = Data(#"{"type":"item","data":{"id":"11111111-1111-1111-1111-111111111111","kind":"login","name":"Demo","fields":[]}}"#.utf8)

        let sealed = try ProtoOriginCrypto.sealWith(key32: vaultKey, vaultId: vaultId, context: context, plaintext: msg)
        let opened = try ProtoOriginCrypto.unsealWith(key32: vaultKey, vaultId: vaultId, context: context, bodyBase64: sealed)
        XCTAssertEqual(opened, msg)

        // Wrong context must fail AAD verification
        XCTAssertThrowsError(try ProtoOriginCrypto.unsealWith(key32: vaultKey, vaultId: vaultId, context: "record/wrong", bodyBase64: sealed))

        // 2. Test RFC 7693 BLAKE2b-512("abc") prefix -> ba80a53f981c4d0d...
        let b2b = ProtoOriginCrypto.blake2b(message: Data("abc".utf8), outputLength: 64)
        let b2bHex = b2b.map { String(format: "%02x", $0) }.joined()
        XCTAssertTrue(b2bHex.hasPrefix("ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"))

        // 3. Test full NaCl crypto_box_seal / crypto_box_seal_open roundtrip
        let recipientPriv = Curve25519.KeyAgreement.PrivateKey()
        let ephemeralPriv = Curve25519.KeyAgreement.PrivateKey()
        let shared = try ephemeralPriv.sharedSecretFromKeyAgreement(with: recipientPriv.publicKey)
        let beforenm = ProtoOriginCrypto.hSalsa20(key32: shared.withUnsafeBytes { Data($0) }, nonce16: Data(repeating: 0, count: 16))
        let nonce24 = ProtoOriginCrypto.blake2b(message: ephemeralPriv.publicKey.rawRepresentation + recipientPriv.publicKey.rawRepresentation, outputLength: 24)
        let delivery = Data(#"{"device_id":"abc","token":"tok"}"#.utf8)
        let (mac16, ct) = ProtoOriginCrypto.xSalsa20Poly1305Seal(key32: beforenm, nonce24: nonce24, plaintext: delivery)
        let sealedBox = ephemeralPriv.publicKey.rawRepresentation + mac16 + ct

        let unsealed = try ProtoOriginCrypto.unsealCryptoBox(sealed: sealedBox, recipientPrivateKey: recipientPriv)
        XCTAssertEqual(unsealed, delivery)
    }

    @MainActor
    func testAuditLogCapAndClear() {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("po-vm-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let vm = VaultViewModel(store: CryptoVaultStore(storageDirectory: tmpDir))

        for i in 0..<225 {
            vm.appendLog(action: "TEST_\(i)", detail: "Entry \(i)")
        }
        XCTAssertEqual(vm.payload.auditLogs.count, 200)

        vm.clearAuditLogs()
        XCTAssertEqual(vm.payload.auditLogs.count, 0)
    }
}
