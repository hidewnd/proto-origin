import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum BiometricError: LocalizedError {
    case unavailable
    case failed(String)

    var errorDescription: String? {
        switch self {
        case .unavailable: return "当前设备不支持或未启用 Face ID"
        case .failed(let msg): return msg
        }
    }
}

/// 生物识别与 Keychain 包装服务（严格绑定 ThisDeviceOnly，避免随 iCloud 备份迁移）
final class BiometricAuthService {
    private let keychainAccount = "com.protoorigin.ios.vault.wrapping-key"

    func canEvaluateBiometrics() -> Bool {
        let context = LAContext()
        var err: NSError?
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    }

    func evaluateFaceID(reason: String) async throws {
        let context = LAContext()
        context.localizedCancelTitle = "使用主密码"
        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError) else {
            throw BiometricError.unavailable
        }

        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, error in
                if success {
                    cont.resume(returning: ())
                } else {
                    cont.resume(throwing: BiometricError.failed(error?.localizedDescription ?? "Face ID 未通过"))
                }
            }
        }
    }

    /// 保存本地随机会话包装密钥至 Keychain（仅当前设备可用）
    func saveWrappingKey(_ keyData: Data) {
        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: keychainAccount
        ]
        SecItemDelete(deleteQuery as CFDictionary)

        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: keychainAccount,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: keyData
        ]
        SecItemAdd(addQuery as CFDictionary, nil)
    }

    func loadWrappingKey() -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: keychainAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { return nil }
        return result as? Data
    }

    func ensureWrappingKey() -> SymmetricKey {
        if let existing = loadWrappingKey(), existing.count == 32 {
            return SymmetricKey(data: existing)
        }
        let key = SymmetricKey(size: .bits256)
        let data = key.withUnsafeBytes { Data($0) }
        saveWrappingKey(data)
        return key
    }
}
