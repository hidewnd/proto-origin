import CryptoKit
import Foundation

/// RFC 6238 TOTP 生成器（支持标准 Base32 密钥与 otpauth:// URI）
enum TOTPGenerator {
    struct CodeResult: Equatable {
        let code: String
        let formatted: String
        let remainingSeconds: Int
        let period: Int
    }

    static func generate(secretInput: String, now: Date = Date(), period: Int = 30, digits: Int = 6) -> CodeResult? {
        let rawSecret = extractSecret(from: secretInput)
        guard let keyData = decodeBase32(rawSecret), !keyData.isEmpty else {
            return nil
        }

        let elapsed = Int(now.timeIntervalSince1970)
        let counter = UInt64(elapsed / period)
        let remaining = period - (elapsed % period)

        var bigEndianCounter = counter.bigEndian
        let counterData = Data(bytes: &bigEndianCounter, count: MemoryLayout<UInt64>.size)

        let hmac = HMAC<Insecure.SHA1>.authenticationCode(for: counterData, using: SymmetricKey(data: keyData))
        let digest = Array(hmac)
        let offset = Int(digest[digest.count - 1] & 0x0F)
        let truncated =
            (UInt32(digest[offset] & 0x7F) << 24) |
            (UInt32(digest[offset + 1]) << 16) |
            (UInt32(digest[offset + 2]) << 8) |
            UInt32(digest[offset + 3])

        let modulo = UInt32(pow(10.0, Double(digits)))
        let otp = truncated % modulo
        let code = String(format: "%0\(digits)u", otp)
        let formatted = digits == 6 ? "\(code.prefix(3)) \(code.suffix(3))" : code

        return CodeResult(code: code, formatted: formatted, remainingSeconds: remaining, period: period)
    }

    private static func extractSecret(from input: String) -> String {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.lowercased().hasPrefix("otpauth://"),
           let components = URLComponents(string: trimmed),
           let secret = components.queryItems?.first(where: { $0.name.lowercased() == "secret" })?.value {
            return secret
        }
        return trimmed
    }

    static func decodeBase32(_ input: String) -> Data? {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        let map = Dictionary(uniqueKeysWithValues: alphabet.enumerated().map { ($0.element, UInt8($0.offset)) })
        let cleaned = input
            .uppercased()
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: "=", with: "")

        guard !cleaned.isEmpty else { return nil }

        var buffer: UInt32 = 0
        var bitsLeft = 0
        var output = Data()

        for ch in cleaned {
            guard let val = map[ch] else { return nil }
            buffer = (buffer << 5) | UInt32(val)
            bitsLeft += 5
            if bitsLeft >= 8 {
                bitsLeft -= 8
                output.append(UInt8((buffer >> bitsLeft) & 0xFF))
            }
        }
        return output
    }
}
