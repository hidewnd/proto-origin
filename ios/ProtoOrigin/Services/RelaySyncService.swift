import CryptoKit
import Foundation

enum PairingInviteError: LocalizedError, Equatable {
    case invalidPrefix
    case corruptedPayload
    case unsupportedVersion
    case invalidRelayURL
    case invalidFingerprint

    var errorDescription: String? {
        switch self {
        case .invalidPrefix: return "接入码格式无效，需以 po1: 开头"
        case .corruptedPayload: return "接入码内容损坏，请重新扫码或复制"
        case .unsupportedVersion: return "不支持的接入码版本，请升级客户端"
        case .invalidRelayURL: return "中继服务器地址无效（需为有效的 HTTPS/局域网地址）"
        case .invalidFingerprint: return "公钥指纹无效，需为完整的 64 位十六进制"
        }
    }
}

enum RelayAPIError: LocalizedError {
    case untrustedCertificate(host: String, sha256: String)
    case serverError(status: Int, code: String)
    case invalidResponse(String)
    case pairingDeliveryInvalid(String)

    var errorDescription: String? {
        switch self {
        case .untrustedCertificate:
            return "检测到局域网自签名证书，请先信任并钉扎证书"
        case .serverError(let status, let code):
            switch code {
            case "NOT_BOUND": return "中继尚未绑定任何协议库，请先在桌面端绑定"
            case "PAIRING_EXPIRED": return "配对请求已过期，请重新扫码配对"
            case "PAIRING_CANCELLED": return "配对请求已被取消"
            case "PAIRING_NOT_FOUND": return "未找到对应的配对请求"
            case "DEVICE_REVOKED": return "该设备同步权限已被撤销"
            case "AUTH_INVALID": return "设备认证失败，请重新配对"
            case "CURSOR_INVALID": return "同步游标失效，正在重新对齐"
            default: return "中继错误 (\(status)): \(code)"
            }
        case .invalidResponse(let msg), .pairingDeliveryInvalid(let msg):
            return msg
        }
    }
}

struct PairingInvite: Equatable {
    let relayURL: String
    let approverFingerprint: String
    let peerName: String?
}

enum PairingClaimResult {
    case pending
    case rejected
    case expired
    case cancelled
    case approved(SyncSession, approverFingerprint: String)
}

struct RelayRemoteRecord: Decodable {
    let id: String
    let version: Int
    let body: String
    let source: String?
}

struct RelayDeviceInfo: Decodable {
    let id: String
    let label: String
    let fingerprint: String
    let revoked: Bool
}

enum RelayHealthResult: Equatable {
    case connected
    case untrustedCertificate(host: String, sha256: String)
    case failed(String)
}

private final class RelayPinningSessionDelegate: NSObject, URLSessionDelegate {
    let pinnedSHA256: String?
    var capturedUntrustedCert: (host: String, sha256: String)?

    init(pinnedSHA256: String?) {
        self.pinnedSHA256 = pinnedSHA256?.lowercased()
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        var cfError: CFError?
        if SecTrustEvaluateWithError(trust, &cfError) {
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }

        let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate]
        if let leaf = chain?.first {
            let der = SecCertificateCopyData(leaf) as Data
            let sha256 = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
            if let pinnedSHA256, !pinnedSHA256.isEmpty, sha256 == pinnedSHA256 {
                completionHandler(.useCredential, URLCredential(trust: trust))
                return
            }
            capturedUntrustedCert = (challenge.protectionSpace.host, sha256)
        }

        completionHandler(.cancelAuthenticationChallenge, nil)
    }
}

/// 个人加密中继同步 & 跨端配对客户端（对齐 relay/server.py & src-tauri/src/sync.rs）
final class RelaySyncService {
    func checkHealth(endpoint: String, pinnedCertSHA256: String? = nil) async -> RelayHealthResult {
        let trimmed = endpoint.trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
        guard let url = URL(string: "\(trimmed)/health") else {
            return .failed("中继地址格式无效")
        }
        var req = URLRequest(url: url, timeoutInterval: 6.0)
        req.httpMethod = "GET"

        let delegate = RelayPinningSessionDelegate(pinnedSHA256: pinnedCertSHA256)
        let config = URLSessionConfiguration.ephemeral
        config.waitsForConnectivity = false
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        do {
            let (_, resp) = try await session.data(for: req)
            if let http = resp as? HTTPURLResponse {
                if (200...299).contains(http.statusCode) {
                    return .connected
                }
                return .failed("中继返回 HTTP \(http.statusCode)")
            }
            return .failed("未收到有效的 HTTP 响应")
        } catch {
            if let cert = delegate.capturedUntrustedCert {
                return .untrustedCertificate(host: cert.host, sha256: cert.sha256)
            }
            return .failed(Self.describeNetworkError(error, url: url))
        }
    }

    // MARK: - Pairing Handshake (/v1/pairings & /v1/pairings/{id}/claim)

    func startPairing(
        relayURL: String,
        label: String,
        expectedApproverFP: String,
        pinnedCertSHA256: String?
    ) async throws -> ActivePairingState {
        let deviceId = UUID().uuidString.lowercased()
        let signKey = Curve25519.Signing.PrivateKey()
        let boxKey = Curve25519.KeyAgreement.PrivateKey()
        let startOp = UUID().uuidString.lowercased()
        let claimOp = UUID().uuidString.lowercased()

        let signPkB64 = Self.encodeBase64URLNoPad(signKey.publicKey.rawRepresentation)
        let boxPkB64 = Self.encodeBase64URLNoPad(boxKey.publicKey.rawRepresentation)
        let proofMsg = "protoorigin-pair-v1\nstart\n\(deviceId)\n\(startOp)\n\(boxPkB64)"
        let proofSig = Self.encodeBase64URLNoPad(try signKey.signature(for: Data(proofMsg.utf8)))

        let body: [String: Any] = [
            "op": startOp,
            "id": deviceId,
            "label": label,
            "sign_pk": signPkB64,
            "box_pk": boxPkB64,
            "proof": proofSig
        ]

        let (status, json) = try await performJSONRequest(
            endpoint: relayURL,
            path: "/pairings",
            method: "POST",
            body: body,
            pinnedCertSHA256: pinnedCertSHA256
        )

        guard (200...299).contains(status) else {
            let code = json["error"] as? String ?? "RELAY_ERROR"
            throw RelayAPIError.serverError(status: status, code: code)
        }
        guard let returnedId = json["id"] as? String, returnedId == deviceId,
              let epoch = json["epoch"] as? String,
              let vaultId = json["vault"] as? String,
              let expiresAt = json["expires_at"] as? Int64 else {
            throw RelayAPIError.invalidResponse("中继配对响应缺少必要字段")
        }

        return ActivePairingState(
            deviceId: deviceId,
            signPrivateKeyBase64: signKey.rawRepresentation.base64EncodedString(),
            boxPrivateKeyBase64: boxKey.rawRepresentation.base64EncodedString(),
            startOp: startOp,
            claimOp: claimOp,
            relayURL: relayURL,
            epoch: epoch,
            vaultId: vaultId,
            expiresAt: expiresAt,
            expectedApproverFP: expectedApproverFP,
            peerName: ""
        )
    }

    func claimPairing(state: ActivePairingState, pinnedCertSHA256: String?) async throws -> PairingClaimResult {
        guard let signRaw = Data(base64Encoded: state.signPrivateKeyBase64),
              let boxRaw = Data(base64Encoded: state.boxPrivateKeyBase64) else {
            throw RelayAPIError.pairingDeliveryInvalid("本地配对密钥损坏")
        }
        let signKey = try Curve25519.Signing.PrivateKey(rawRepresentation: signRaw)
        let boxKey = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: boxRaw)

        let claimMsg = "protoorigin-pair-v1\nclaim\n\(state.deviceId)\n\(state.claimOp)"
        let claimSig = Self.encodeBase64URLNoPad(try signKey.signature(for: Data(claimMsg.utf8)))

        let (status, json) = try await performJSONRequest(
            endpoint: state.relayURL,
            path: "/pairings/\(state.deviceId)/claim",
            method: "POST",
            body: ["op": state.claimOp, "proof": claimSig],
            pinnedCertSHA256: pinnedCertSHA256
        )

        if !(200...299).contains(status) {
            let code = json["error"] as? String ?? "RELAY_ERROR"
            if code == "PAIRING_EXPIRED" { return .expired }
            if code == "PAIRING_CANCELLED" { return .cancelled }
            throw RelayAPIError.serverError(status: status, code: code)
        }

        let pStatus = json["status"] as? String ?? ""
        if pStatus == "pending" { return .pending }
        if pStatus == "rejected" { return .rejected }
        guard pStatus == "approved" else {
            throw RelayAPIError.invalidResponse("配对状态无效: \(pStatus)")
        }

        // 严格校验桌面端签名交付包 (verify_delivery_packet)
        guard let approverSignB64 = json["approver_sign_pk"] as? String,
              let approverBoxB64 = json["approver_box_pk"] as? String,
              let packetB64 = json["packet"] as? String,
              let sigB64 = json["signature"] as? String,
              let approverSignData = Self.decodeBase64URLNoPad(approverSignB64),
              let approverBoxData = Self.decodeBase64URLNoPad(approverBoxB64),
              let packetRaw = Self.decodeBase64URLNoPad(packetB64),
              let sigData = Self.decodeBase64URLNoPad(sigB64) else {
            throw RelayAPIError.pairingDeliveryInvalid("配对交付载荷字段不完整")
        }

        let actualFP = Self.computeDeviceFingerprint(signPublicKey: approverSignData, boxPublicKey: approverBoxData)
        guard actualFP == state.expectedApproverFP else {
            throw RelayAPIError.pairingDeliveryInvalid("授权端公钥指纹不匹配，已拦截")
        }

        let approverVerifyingKey = try Curve25519.Signing.PublicKey(rawRepresentation: approverSignData)
        let signedPayload = Data("protoorigin-delivery-v1\0".utf8) + packetRaw
        guard approverVerifyingKey.isValidSignature(sigData, for: signedPayload) else {
            throw RelayAPIError.pairingDeliveryInvalid("配对交付签名无效")
        }

        guard let packet = try? JSONSerialization.jsonObject(with: packetRaw) as? [String: Any],
              let pId = packet["id"] as? String, pId == state.deviceId,
              let pVault = packet["vault"] as? String, pVault == state.vaultId,
              let pEpoch = packet["epoch"] as? String, pEpoch == state.epoch,
              let pOrigin = packet["origin"] as? String, pOrigin == state.relayURL,
              let recSign = packet["recipient_sign_pk"] as? String,
              recSign == Self.encodeBase64URLNoPad(signKey.publicKey.rawRepresentation),
              let recBox = packet["recipient_box_pk"] as? String,
              recBox == Self.encodeBase64URLNoPad(boxKey.publicKey.rawRepresentation),
              let appSign = packet["approver_sign_pk"] as? String, appSign == approverSignB64,
              let appBox = packet["approver_box_pk"] as? String, appBox == approverBoxB64,
              let sealedB64 = packet["sealed"] as? String,
              let sealedData = Self.decodeBase64URLNoPad(sealedB64) else {
            throw RelayAPIError.pairingDeliveryInvalid("配对交付身份或中继不匹配")
        }

        // 用本机 X25519 私钥解封 crypto_box 密文，获取 Bearer Token 与共享 32 字节 Vault Key
        let plainDelivery = try ProtoOriginCrypto.unsealCryptoBox(sealed: sealedData, recipientPrivateKey: boxKey)
        guard let delivery = try? JSONSerialization.jsonObject(with: plainDelivery) as? [String: Any],
              let dDeviceId = delivery["device_id"] as? String, dDeviceId == state.deviceId,
              let token = delivery["token"] as? String,
              let material = delivery["material"] as? [String: Any],
              let mVaultId = material["id"] as? String, mVaultId == state.vaultId,
              let vaultKeyB64 = material["key"] as? String,
              let vaultKeyRaw = Data(base64Encoded: vaultKeyB64), vaultKeyRaw.count == 32 else {
            throw RelayAPIError.pairingDeliveryInvalid("无法解密或校验共享密钥材料")
        }

        let session = SyncSession(
            deviceId: state.deviceId,
            signPrivateKeyBase64: state.signPrivateKeyBase64,
            boxPrivateKeyBase64: state.boxPrivateKeyBase64,
            token: token,
            vaultId: state.vaultId,
            vaultKeyBase64: vaultKeyB64,
            epoch: state.epoch,
            cursor: ""
        )
        return .approved(session, approverFingerprint: actualFP)
    }

    // MARK: - Record Sync (/v1/changes & /v1/devices)

    func fetchChanges(
        endpoint: String,
        session: SyncSession,
        pinnedCertSHA256: String?
    ) async throws -> (changes: [RelayRemoteRecord], nextCursor: String) {
        var cursor = session.cursor
        var allChanges: [RelayRemoteRecord] = []

        while true {
            let path: String
            if cursor.isEmpty {
                path = "/changes"
            } else {
                let encoded = cursor.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? cursor
                path = "/changes?cursor=\(encoded)"
            }

            let (status, rawData) = try await performRawRequest(
                endpoint: endpoint,
                path: path,
                method: "GET",
                bearerToken: session.token,
                deviceId: session.deviceId,
                body: nil,
                pinnedCertSHA256: pinnedCertSHA256
            )

            if !(200...299).contains(status) {
                let errObj = (try? JSONSerialization.jsonObject(with: rawData) as? [String: Any]) ?? [:]
                let code = errObj["error"] as? String ?? "RELAY_ERROR"
                throw RelayAPIError.serverError(status: status, code: code)
            }

            struct ChangesPage: Decodable {
                let changes: [RelayRemoteRecord]
                let cursor: String
                let more: Bool
            }
            let page = try JSONDecoder().decode(ChangesPage.self, from: rawData)
            allChanges.append(contentsOf: page.changes)
            cursor = page.cursor
            if !page.more {
                break
            }
        }

        return (allChanges, cursor)
    }

    func pushChange(
        endpoint: String,
        session: SyncSession,
        recordId: String,
        baseVersion: Int,
        encryptedBody: String,
        pinnedCertSHA256: String?
    ) async throws -> Int {
        let body: [String: Any] = [
            "op": UUID().uuidString.lowercased(),
            "vault": session.vaultId,
            "epoch": session.epoch,
            "id": recordId,
            "base": baseVersion,
            "body": encryptedBody
        ]
        let (status, json) = try await performJSONRequest(
            endpoint: endpoint,
            path: "/changes",
            method: "POST",
            bearerToken: session.token,
            deviceId: session.deviceId,
            body: body,
            pinnedCertSHA256: pinnedCertSHA256
        )
        if status == 409, (json["error"] as? String) == "STALE_BASE" {
            throw RelayAPIError.serverError(status: 409, code: "STALE_BASE")
        }
        guard (200...299).contains(status) else {
            throw RelayAPIError.serverError(status: status, code: json["error"] as? String ?? "RELAY_ERROR")
        }
        return json["version"] as? Int ?? (baseVersion + 1)
    }

    func fetchDevices(
        endpoint: String,
        session: SyncSession,
        pinnedCertSHA256: String?
    ) async throws -> [RelayDeviceInfo] {
        let (status, rawData) = try await performRawRequest(
            endpoint: endpoint,
            path: "/devices",
            method: "GET",
            bearerToken: session.token,
            deviceId: session.deviceId,
            body: nil,
            pinnedCertSHA256: pinnedCertSHA256
        )
        guard (200...299).contains(status) else {
            let errObj = (try? JSONSerialization.jsonObject(with: rawData) as? [String: Any]) ?? [:]
            throw RelayAPIError.serverError(status: status, code: errObj["error"] as? String ?? "RELAY_ERROR")
        }
        return try JSONDecoder().decode([RelayDeviceInfo].self, from: rawData)
    }

    // MARK: - HTTP Transport (with TOFU Certificate Pinning)

    private func performJSONRequest(
        endpoint: String,
        path: String,
        method: String,
        bearerToken: String? = nil,
        deviceId: String? = nil,
        body: [String: Any]? = nil,
        pinnedCertSHA256: String?
    ) async throws -> (Int, [String: Any]) {
        let (status, data) = try await performRawRequest(
            endpoint: endpoint,
            path: path,
            method: method,
            bearerToken: bearerToken,
            deviceId: deviceId,
            body: body,
            pinnedCertSHA256: pinnedCertSHA256
        )
        let json = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
        return (status, json)
    }

    private func performRawRequest(
        endpoint: String,
        path: String,
        method: String,
        bearerToken: String?,
        deviceId: String?,
        body: [String: Any]?,
        pinnedCertSHA256: String?
    ) async throws -> (Int, Data) {
        let trimmed = endpoint.trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
        guard let url = URL(string: "\(trimmed)/v1\(path)") else {
            throw RelayAPIError.invalidResponse("中继地址无效")
        }

        var req = URLRequest(url: url, timeoutInterval: 8.0)
        req.httpMethod = method
        if let bearerToken, let deviceId {
            req.setValue("Bearer \(bearerToken)", forHTTPHeaderField: "Authorization")
            req.setValue(deviceId, forHTTPHeaderField: "X-Device-ID")
        }
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
        }

        let delegate = RelayPinningSessionDelegate(pinnedSHA256: pinnedCertSHA256)
        let config = URLSessionConfiguration.ephemeral
        config.waitsForConnectivity = false
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        do {
            let (data, resp) = try await session.data(for: req)
            guard let http = resp as? HTTPURLResponse else {
                throw RelayAPIError.invalidResponse("未收到有效 HTTP 响应")
            }
            return (http.statusCode, data)
        } catch let apiErr as RelayAPIError {
            throw apiErr
        } catch {
            if let cert = delegate.capturedUntrustedCert {
                throw RelayAPIError.untrustedCertificate(host: cert.host, sha256: cert.sha256)
            }
            throw RelayAPIError.invalidResponse(Self.describeNetworkError(error, url: url))
        }
    }

    private static func describeNetworkError(_ error: Error, url: URL) -> String {
        if let urlErr = error as? URLError {
            switch urlErr.code {
            case .timedOut:
                return "连接超时，请确认手机与中继在同一局域网"
            case .cannotConnectToHost, .networkConnectionLost, .notConnectedToInternet:
                return "无法连接 \(url.host ?? "中继"):\(url.port ?? 443)，请检查中继监听与本地网络权限"
            case .serverCertificateUntrusted, .secureConnectionFailed:
                return "TLS 证书校验失败：\(urlErr.localizedDescription)"
            default:
                return urlErr.localizedDescription
            }
        }
        return error.localizedDescription
    }

    // MARK: - Fingerprints & Invites

    /// 计算与桌面端完全一致的 64 位小写 hex 设备指纹：SHA256("protoorigin-device-v1\0" || sign_pk || box_pk)
    static func computeDeviceFingerprint(signPublicKey: Data, boxPublicKey: Data) -> String {
        var hasher = SHA256()
        hasher.update(data: Data("protoorigin-device-v1\0".utf8))
        hasher.update(data: signPublicKey)
        hasher.update(data: boxPublicKey)
        let digest = hasher.finalize()
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// 规范化公钥指纹：忽略空白、连字符与冒号并转小写，严格校验 64 位十六进制
    static func normalizeFingerprint(_ raw: String) throws -> String {
        let cleaned = raw
            .filter { !$0.isWhitespace && $0 != "-" && $0 != ":" }
            .lowercased()
        let isHex = cleaned.unicodeScalars.allSatisfy {
            (48...57).contains($0.value) || (97...102).contains($0.value)
        }
        guard cleaned.count == 64 && isHex else {
            throw PairingInviteError.invalidFingerprint
        }
        return cleaned
    }

    /// 解析 `po1:<base64>` 配对接入码（支持标准 Base64 与 Base64URL，兼容无 padding）
    static func parseInvite(_ raw: String) throws -> PairingInvite {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let jsonData: Data
        if trimmed.hasPrefix("{") {
            jsonData = Data(trimmed.utf8)
        } else if trimmed.hasPrefix("po1:") {
            let encoded = String(trimmed.dropFirst(4))
            guard let decoded = decodeBase64Flexible(encoded) else {
                throw PairingInviteError.corruptedPayload
            }
            jsonData = decoded
        } else {
            throw PairingInviteError.invalidPrefix
        }

        guard let obj = try? JSONSerialization.jsonObject(with: jsonData) as? [String: Any] else {
            throw PairingInviteError.corruptedPayload
        }
        guard let v = obj["v"] as? Int, v == 1 else {
            throw PairingInviteError.unsupportedVersion
        }
        guard let rawURL = obj["u"] as? String,
              let normalizedURL = normalizeRelayURL(rawURL) else {
            throw PairingInviteError.invalidRelayURL
        }
        guard let rawFP = obj["f"] as? String else {
            throw PairingInviteError.invalidFingerprint
        }
        let fp = try normalizeFingerprint(rawFP)
        let peerName = (obj["n"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        return PairingInvite(
            relayURL: normalizedURL,
            approverFingerprint: fp,
            peerName: (peerName?.isEmpty == false) ? peerName : nil
        )
    }

    /// 生成 `po1:<base64>` 配对接入码（不含任何私钥材料）
    static func makeInvite(relayURL: String, fingerprint: String) throws -> String {
        guard let normalizedURL = normalizeRelayURL(relayURL) else {
            throw PairingInviteError.invalidRelayURL
        }
        let fp = try normalizeFingerprint(fingerprint)
        let payload: [String: Any] = [
            "v": 1,
            "u": normalizedURL,
            "f": fp
        ]
        let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
        return "po1:\(encodeBase64URLNoPad(data))"
    }

    /// 将 64 位指纹按 4 字符分组（每行 4 组，共 4 行）便于双屏逐段核对
    static func formatFingerprintBlocks(_ hex64: String) -> String {
        let clean = hex64.filter { !$0.isWhitespace && $0 != "·" && $0 != "-" && $0 != ":" }.uppercased()
        var blocks: [String] = []
        var idx = clean.startIndex
        while idx < clean.endIndex {
            let next = clean.index(idx, offsetBy: 4, limitedBy: clean.endIndex) ?? clean.endIndex
            blocks.append(String(clean[idx..<next]))
            idx = next
        }
        var lines: [String] = []
        for i in stride(from: 0, to: blocks.count, by: 4) {
            let end = min(i + 4, blocks.count)
            lines.append(blocks[i..<end].joined(separator: " "))
        }
        return lines.joined(separator: "\n")
    }

    /// 列表行紧凑指纹预览（如 `A4F9 · 82C1 · … · 09E7`）
    static func compactFingerprint(_ hex64: String) -> String {
        let clean = hex64.filter { !$0.isWhitespace && $0 != "·" && $0 != "-" && $0 != ":" }.uppercased()
        guard clean.count >= 16 else { return clean }
        return "\(clean.prefix(4)) · \(clean.dropFirst(4).prefix(4)) · … · \(clean.suffix(4))"
    }

    private static func normalizeRelayURL(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              let host = url.host, !host.isEmpty else {
            return nil
        }
        if scheme == "https" {
            return trimmed
        }
        if scheme == "http", host == "localhost" || host == "127.0.0.1" || host.hasPrefix("192.168.") || host.hasPrefix("10.") {
            return trimmed
        }
        return nil
    }

    /// 按中继协议（URL_SAFE_NO_PAD）编码二进制字段，不输出 `+`、`/` 与 `=`
    static func encodeBase64URLNoPad(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// 严格按中继协议（URL_SAFE_NO_PAD）解码并校验规范回环，拒绝标准 Base64 字符或 `=` 填充
    static func decodeBase64URLNoPad(_ raw: String) -> Data? {
        guard !raw.isEmpty,
              raw.unicodeScalars.allSatisfy({
                  (65...90).contains($0.value) ||
                  (97...122).contains($0.value) ||
                  (48...57).contains($0.value) ||
                  $0.value == 45 || // '-'
                  $0.value == 95    // '_'
              }) else {
            return nil
        }
        var standard = raw
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = standard.count % 4
        if rem > 0 {
            standard += String(repeating: "=", count: 4 - rem)
        }
        guard let decoded = Data(base64Encoded: standard),
              encodeBase64URLNoPad(decoded) == raw else {
            return nil
        }
        return decoded
    }

    private static func decodeBase64Flexible(_ raw: String) -> Data? {
        var s = raw
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let rem = s.count % 4
        if rem > 0 {
            s += String(repeating: "=", count: 4 - rem)
        }
        return Data(base64Encoded: s)
    }

    func sealEphemeralPushPayload(entryTitle: String, secretValue: String) throws -> Data {
        let payload: [String: String] = [
            "title": entryTitle,
            "value": secretValue,
            "ttlSeconds": "30",
            "issuedAt": ISO8601DateFormatter().string(from: Date())
        ]
        let raw = try JSONEncoder().encode(payload)
        let ephemeralKey = SymmetricKey(size: .bits256)
        let box = try ChaChaPoly.seal(raw, using: ephemeralKey)
        return box.combined
    }
}
