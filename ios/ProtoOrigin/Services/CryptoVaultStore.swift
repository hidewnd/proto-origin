import CryptoKit
import Foundation

enum VaultStoreError: LocalizedError {
    case vaultNotInitialized
    case invalidPasswordOrCorrupted
    case invalidRecoveryFile

    var errorDescription: String? {
        switch self {
        case .vaultNotInitialized: return "保险库尚未初始化"
        case .invalidPasswordOrCorrupted: return "主密码错误或保险库密文已损坏"
        case .invalidRecoveryFile: return "无效的 .pokey 恢复凭据文件"
        }
    }
}

/// 密文容器（ChaCha20-Poly1305 AEAD + 主密码/生物包装密钥双通道解封）
struct EncryptedVaultEnvelope: Codable {
    var version: Int
    var saltBase64: String
    var sealedPayloadBase64: String
    var bioWrappedVaultKeyBase64: String?
    var updatedAt: Date
}

/// 本地加密保险库持久化引擎（禁止 iCloud 自动备份）
final class CryptoVaultStore {
    let storageDirectory: URL
    private let vaultFileName = "primary-vault.poenc"

    init(storageDirectory: URL? = nil) {
        if let storageDirectory {
            self.storageDirectory = storageDirectory
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            self.storageDirectory = appSupport.appendingPathComponent("ProtoOrigin", isDirectory: true)
        }
        prepareStorageDirectory()
    }

    var vaultFileURL: URL {
        storageDirectory.appendingPathComponent(vaultFileName)
    }

    var hasExistingVault: Bool {
        FileManager.default.fileExists(atPath: vaultFileURL.path)
    }

    private func prepareStorageDirectory() {
        var dir = storageDirectory
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? dir.setResourceValues(values)
    }

    /// 派生 256-bit 密钥（迭代拉伸 SHA256 + HKDF，单次入口派生）
    static func deriveKey(masterPassword: String, salt: Data) -> SymmetricKey {
        let pwdData = Data(masterPassword.utf8)
        var digest = Data(SHA256.hash(data: salt + pwdData))
        for _ in 0..<2048 {
            digest = Data(SHA256.hash(data: digest + salt))
        }
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: digest),
            salt: salt,
            info: Data("protoorigin-ios-vault-v1".utf8),
            outputByteCount: 32
        )
    }

    func save(payload: VaultPayload, masterPassword: String, wrappingKey: SymmetricKey?) throws {
        let salt: Data
        if let existing = try? loadEnvelope(),
           let oldSalt = Data(base64Encoded: existing.saltBase64), oldSalt.count == 16 {
            salt = oldSalt
        } else {
            salt = randomBytes(count: 16)
        }

        let vaultKey = Self.deriveKey(masterPassword: masterPassword, salt: salt)
        try save(payload: payload, vaultKey: vaultKey, salt: salt, wrappingKey: wrappingKey)
    }

    func save(payload: VaultPayload, vaultKey: SymmetricKey, salt: Data, wrappingKey: SymmetricKey?) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let plaintext = try encoder.encode(payload)

        let sealedBox = try ChaChaPoly.seal(plaintext, using: vaultKey)
        let bioWrapped: String?
        if let wrappingKey {
            let vaultKeyRaw = vaultKey.withUnsafeBytes { Data($0) }
            let wrappedBox = try ChaChaPoly.seal(vaultKeyRaw, using: wrappingKey)
            bioWrapped = wrappedBox.combined.base64EncodedString()
        } else {
            bioWrapped = nil
        }

        let envelope = EncryptedVaultEnvelope(
            version: 1,
            saltBase64: salt.base64EncodedString(),
            sealedPayloadBase64: sealedBox.combined.base64EncodedString(),
            bioWrappedVaultKeyBase64: bioWrapped,
            updatedAt: Date()
        )
        let data = try encoder.encode(envelope)
        try data.write(to: vaultFileURL, options: [.atomic, .completeFileProtection])
    }

    func unlockWithMasterPassword(_ password: String) throws -> (payload: VaultPayload, vaultKey: SymmetricKey, salt: Data) {
        let envelope = try loadEnvelope()
        guard let salt = Data(base64Encoded: envelope.saltBase64),
              let combined = Data(base64Encoded: envelope.sealedPayloadBase64) else {
            throw VaultStoreError.invalidPasswordOrCorrupted
        }
        let vaultKey = Self.deriveKey(masterPassword: password, salt: salt)
        let payload = try decryptPayload(combined: combined, vaultKey: vaultKey)
        return (payload, vaultKey, salt)
    }

    func unlockWithWrappingKey(_ wrappingKey: SymmetricKey) throws -> (payload: VaultPayload, vaultKey: SymmetricKey, salt: Data) {
        let envelope = try loadEnvelope()
        guard let salt = Data(base64Encoded: envelope.saltBase64),
              let combined = Data(base64Encoded: envelope.sealedPayloadBase64),
              let wrappedB64 = envelope.bioWrappedVaultKeyBase64,
              let wrappedData = Data(base64Encoded: wrappedB64) else {
            throw VaultStoreError.vaultNotInitialized
        }
        let wrappedBox = try ChaChaPoly.SealedBox(combined: wrappedData)
        let vaultKeyRaw = try ChaChaPoly.open(wrappedBox, using: wrappingKey)
        let vaultKey = SymmetricKey(data: vaultKeyRaw)
        let payload = try decryptPayload(combined: combined, vaultKey: vaultKey)
        return (payload, vaultKey, salt)
    }

    /// 导出 .pokey 恢复凭据文件（与桌面端离线恢复概念对齐）
    func exportPokeyRecoveryKey(vaultKey: SymmetricKey) -> Data {
        let keyHex = vaultKey.withUnsafeBytes { bytes in
            bytes.map { String(format: "%02x", $0) }.joined()
        }
        let content = """
        PROTOORIGIN-RECOVERY-V1
        vault=primary
        created=\(ISO8601DateFormatter().string(from: Date()))
        key=\(keyHex)
        """
        return Data(content.utf8)
    }

    private func loadEnvelope() throws -> EncryptedVaultEnvelope {
        guard hasExistingVault else { throw VaultStoreError.vaultNotInitialized }
        let data = try Data(contentsOf: vaultFileURL)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(EncryptedVaultEnvelope.self, from: data)
    }

    private func decryptPayload(combined: Data, vaultKey: SymmetricKey) throws -> VaultPayload {
        do {
            let sealedBox = try ChaChaPoly.SealedBox(combined: combined)
            let plaintext = try ChaChaPoly.open(sealedBox, using: vaultKey)
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            return try decoder.decode(VaultPayload.self, from: plaintext)
        } catch {
            throw VaultStoreError.invalidPasswordOrCorrupted
        }
    }

    private func randomBytes(count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        _ = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        return Data(bytes)
    }
}
