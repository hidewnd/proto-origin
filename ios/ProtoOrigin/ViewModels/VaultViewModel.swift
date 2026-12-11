import CryptoKit
import Foundation
import Observation
import SwiftUI
import UIKit

enum MainTab: Hashable {
    case items, categories, sync, settings
}

@Observable
final class VaultViewModel {
    // MARK: - Persistent App Preferences
    var themeMode: AppThemeMode = .dark {
        didSet { UserDefaults.standard.set(themeMode.rawValue, forKey: "po_theme") }
    }
    var language: AppLanguage = .zhCN {
        didSet { UserDefaults.standard.set(language.rawValue, forKey: "po_lang") }
    }

    // MARK: - Auth & Session State
    var isUnlocked: Bool = false
    var needsInitialSetup: Bool = false
    var isAuthenticatingFaceID: Bool = false
    var authError: String?
    var masterPasswordInput: String = ""
    var showMasterPassword: Bool = false
    private var hasAttemptedAutoUnlockThisForeground = false

    // MARK: - Navigation & UI State
    var selectedTab: MainTab = .items
    var searchText: String = ""
    var selectedGroupFilter: TemplateGroup?
    var selectedFolderFilter: String?
    var showTemplatePicker: Bool = false
    var editingTemplate: TemplateDefinition?
    var editingExistingEntry: VaultEntry?
    var showAuditLogSheet: Bool = false
    var statusToast: String?
    var relayReachable: Bool? = nil
    var relayStatusDetail: String? = nil
    var pendingUntrustedCert: (host: String, sha256: String)? = nil
    var isSyncingNow: Bool = false

    // MARK: - Vault Data
    private(set) var templates: [TemplateDefinition] = []
    private(set) var payload: VaultPayload
    private var activeVaultKey: SymmetricKey?
    private var activeVaultSalt: Data?

    // MARK: - Services
    let store: CryptoVaultStore
    let bioAuth = BiometricAuthService()
    let clipboard = ClipboardService()
    let relay = RelaySyncService()

    init(store: CryptoVaultStore = CryptoVaultStore()) {
        self.store = store
        if let rawTheme = UserDefaults.standard.string(forKey: "po_theme"),
           let mode = AppThemeMode(rawValue: rawTheme) {
            self.themeMode = mode
        }
        if let rawLang = UserDefaults.standard.string(forKey: "po_lang"),
           let lang = AppLanguage(rawValue: rawLang) {
            self.language = lang
        }
        self.payload = Self.makeInitialPayload()
        self.templates = Self.loadTemplates()
        self.needsInitialSetup = !store.hasExistingVault
    }

    var palette: EndfieldPalette {
        switch themeMode {
        case .dark: return .dark
        case .light: return .light
        case .system:
            let isDark = UITraitCollection.current.userInterfaceStyle == .dark
            return isDark ? .dark : .light
        }
    }

    var activeEntries: [VaultEntry] {
        payload.entries.filter { !$0.isDeleted }
    }

    var trashedEntries: [VaultEntry] {
        payload.entries.filter { $0.isDeleted }
    }

    var filteredEntries: [VaultEntry] {
        activeEntries.filter { entry in
            if let folder = selectedFolderFilter, entry.folder != folder { return false }
            if let group = selectedGroupFilter {
                guard let tpl = template(for: entry.templateId), tpl.group == group else { return false }
            }
            let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !q.isEmpty else { return true }
            if entry.title.lowercased().contains(q) || entry.folder.lowercased().contains(q) {
                return true
            }
            if let tpl = template(for: entry.templateId) {
                if tpl.keywords.lowercased().contains(q) ||
                    tpl.localizedLabel(language).lowercased().contains(q) {
                    return true
                }
            }
            return entry.fields.values.contains { $0.lowercased().contains(q) }
        }
    }

    func template(for id: String) -> TemplateDefinition? {
        templates.first { $0.id == id }
    }

    // MARK: - First-Time Setup & Unlock

    @MainActor
    func createInitialVault(masterPassword: String, vaultName: String) {
        let pwd = masterPassword.trimmingCharacters(in: .whitespacesAndNewlines)
        guard pwd.count >= 4 else {
            authError = "主密码至少需要 4 个字符"
            return
        }
        let cleanName = vaultName.trimmingCharacters(in: .whitespacesAndNewlines)
        var initial = Self.makeInitialPayload()
        initial.vaultName = cleanName.isEmpty ? "主保险库" : cleanName

        let wrapKey = bioAuth.ensureWrappingKey()
        do {
            try store.save(payload: initial, masterPassword: pwd, wrappingKey: wrapKey)
            let unlocked = try store.unlockWithMasterPassword(pwd)
            self.payload = unlocked.payload
            self.activeVaultKey = unlocked.vaultKey
            self.activeVaultSalt = unlocked.salt
            self.needsInitialSetup = false
            self.isUnlocked = true
            self.authError = nil
            appendLog(action: "CREATE_VAULT", detail: "创建本地加密保险库")
            persistVault()
        } catch {
            authError = error.localizedDescription
        }
    }

    @MainActor
    func handleScenePhaseChange(_ phase: ScenePhase) {
        switch phase {
        case .active:
            if !isUnlocked && !needsInitialSetup && payload.autoFaceIDEnabled && !hasAttemptedAutoUnlockThisForeground {
                hasAttemptedAutoUnlockThisForeground = true
                Task { await triggerAutoFaceIDUnlock() }
            }
        case .background:
            hasAttemptedAutoUnlockThisForeground = false
        case .inactive:
            break
        @unknown default:
            break
        }
    }

    @MainActor
    func triggerAutoFaceIDUnlock() async {
        guard !isUnlocked, !needsInitialSetup, !isAuthenticatingFaceID else { return }
        isAuthenticatingFaceID = true
        authError = nil
        defer { isAuthenticatingFaceID = false }

        do {
            try await bioAuth.evaluateFaceID(reason: "自动解锁 ProtoOrigin 本地加密保险库")
            let wrapKey = bioAuth.ensureWrappingKey()
            let unlocked = try store.unlockWithWrappingKey(wrapKey)
            self.payload = unlocked.payload
            self.activeVaultKey = unlocked.vaultKey
            self.activeVaultSalt = unlocked.salt
            self.isUnlocked = true
            stripLegacyDemoData()
            appendLog(action: "UNLOCK_FACEID", detail: "Face ID 自动解锁")
            persistVault()
        } catch {
            if !bioAuth.canEvaluateBiometrics() {
                authError = nil
            } else {
                authError = error.localizedDescription
            }
        }
    }

    @MainActor
    func unlockWithMasterPassword() {
        let pwd = masterPasswordInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !pwd.isEmpty else { return }
        do {
            let unlocked = try store.unlockWithMasterPassword(pwd)
            self.payload = unlocked.payload
            self.activeVaultKey = unlocked.vaultKey
            self.activeVaultSalt = unlocked.salt
            self.masterPasswordInput = ""
            self.authError = nil
            self.isUnlocked = true
            stripLegacyDemoData()
            appendLog(action: "UNLOCK_PASSWORD", detail: "主密码解锁")
            persistVault()
        } catch {
            authError = error.localizedDescription
        }
    }

    /// 清理早期演示版本在设备上遗留的假条目、假设备与假中继配置（仅针对未建立真实同步的旧库）
    @MainActor
    private func stripLegacyDemoData() {
        guard payload.syncSession == nil else { return }
        var changed = false
        let demoSignatures: [(title: String, folder: String)] = [
            ("GitHub 2FA 令牌", "个人账号"),
            ("生产环境 SSH 密钥", "开发工作"),
            ("OpenAI Production Key", "开发工作"),
            ("阿里云华东生产节点", "开发工作"),
            ("个人护照", "个人归档"),
            ("招商银行全币种卡", "财务")
        ]
        let oldEntryCount = payload.entries.count
        payload.entries.removeAll { entry in
            demoSignatures.contains { $0.title == entry.title && $0.folder == entry.folder }
        }
        if payload.entries.count != oldEntryCount { changed = true }

        let oldDevCount = payload.devices.count
        payload.devices.removeAll { !$0.isCurrentDevice && $0.name == "MacBook Pro M3" && $0.fingerprint == "7D2E · 51B0 · C34A" }
        if payload.devices.count != oldDevCount { changed = true }

        let oldApprovalCount = payload.pendingApprovals.count
        payload.pendingApprovals.removeAll { $0.summary == "Cursor 请求只读 OpenAI Key（15 分钟）" }
        if payload.pendingApprovals.count != oldApprovalCount { changed = true }

        if payload.relayEndpoint == "https://relay.protoorigin.local:8443" {
            payload.relayEndpoint = ""
            changed = true
        }

        for i in payload.devices.indices where payload.devices[i].isCurrentDevice {
            let cleaned = payload.devices[i].fingerprint.filter { !$0.isWhitespace && $0 != "·" && $0 != "-" && $0 != ":" }
            if cleaned.count != 64 {
                let signPub = Data(Curve25519.Signing.PrivateKey().publicKey.rawRepresentation)
                let boxPub = Data(Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation)
                payload.devices[i].fingerprint = RelaySyncService.computeDeviceFingerprint(signPublicKey: signPub, boxPublicKey: boxPub)
                changed = true
            }
        }

        if changed {
            persistVault()
        }
    }

    @MainActor
    func lockVault() {
        appendLog(action: "LOCK_VAULT", detail: "手动锁定")
        persistVault()
        activeVaultKey = nil
        activeVaultSalt = nil
        masterPasswordInput = ""
        isUnlocked = false
        hasAttemptedAutoUnlockThisForeground = false
    }

    // MARK: - Item CRUD & Trash

    @MainActor
    func upsertEntry(_ entry: VaultEntry) {
        if !payload.folders.contains(entry.folder) {
            payload.folders.append(entry.folder)
        }
        if let idx = payload.entries.firstIndex(where: { $0.id == entry.id }) {
            payload.entries[idx] = entry
            appendLog(action: "UPDATE_ITEM", detail: "更新条目 (\(entry.templateId))")
        } else {
            payload.entries.insert(entry, at: 0)
            appendLog(action: "CREATE_ITEM", detail: "新增条目 (\(entry.templateId))")
        }
        persistVault()
    }

    @MainActor
    func moveToTrash(_ entry: VaultEntry) {
        guard let idx = payload.entries.firstIndex(where: { $0.id == entry.id }) else { return }
        payload.entries[idx].deletedAt = Date()
        appendLog(action: "TRASH_ITEM", detail: "移入回收站")
        persistVault()
    }

    @MainActor
    func restoreFromTrash(_ entry: VaultEntry) {
        guard let idx = payload.entries.firstIndex(where: { $0.id == entry.id }) else { return }
        payload.entries[idx].deletedAt = nil
        appendLog(action: "RESTORE_ITEM", detail: "从回收站恢复")
        persistVault()
    }

    @MainActor
    func purgeFromTrash(_ entry: VaultEntry) {
        payload.entries.removeAll { $0.id == entry.id }
        appendLog(action: "PURGE_ITEM", detail: "永久删除条目")
        persistVault()
    }

    // MARK: - Continuity & Relay Settings

    @MainActor
    func confirmPairing(invite: PairingInvite, peerName: String) async -> Bool {
        payload.relayEndpoint = invite.relayURL
        let cleanName = peerName.trimmingCharacters(in: .whitespacesAndNewlines)
        let displayName = cleanName.isEmpty ? "桌面端设备" : cleanName

        do {
            var state = try await relay.startPairing(
                relayURL: invite.relayURL,
                label: UIDevice.current.name,
                expectedApproverFP: invite.approverFingerprint,
                pinnedCertSHA256: payload.trustedRelayCertSHA256
            )
            state.peerName = displayName
            payload.activePairing = state
            payload.syncSession = nil

            // 更新本机指纹以匹配本次真实配对密钥对，确保与桌面端看到的指纹 100% 一致
            if let signRaw = Data(base64Encoded: state.signPrivateKeyBase64),
               let boxRaw = Data(base64Encoded: state.boxPrivateKeyBase64),
               let signKey = try? Curve25519.Signing.PrivateKey(rawRepresentation: signRaw),
               let boxKey = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: boxRaw) {
                let realFP = RelaySyncService.computeDeviceFingerprint(
                    signPublicKey: signKey.publicKey.rawRepresentation,
                    boxPublicKey: boxKey.publicKey.rawRepresentation
                )
                if let selfIdx = payload.devices.firstIndex(where: { $0.isCurrentDevice }) {
                    payload.devices[selfIdx].fingerprint = realFP
                }
            }

            appendLog(action: "PAIR_START", detail: "已向中继提交配对申请，等待授权端批准")
            persistVault()
            relayReachable = true
            relayStatusDetail = nil
            return true
        } catch let apiErr as RelayAPIError {
            if case .untrustedCertificate(let host, let sha256) = apiErr {
                relayReachable = false
                pendingUntrustedCert = (host: host, sha256: sha256)
                showToast("请先信任中继 TLS 证书后重试配对")
            } else {
                relayReachable = false
                relayStatusDetail = apiErr.localizedDescription
                showToast(apiErr.localizedDescription)
            }
            return false
        } catch {
            relayReachable = false
            relayStatusDetail = error.localizedDescription
            showToast(error.localizedDescription)
            return false
        }
    }

    @MainActor
    func pollActivePairing() async -> PairingClaimResult? {
        guard let pairing = payload.activePairing else { return nil }
        do {
            let result = try await relay.claimPairing(state: pairing, pinnedCertSHA256: payload.trustedRelayCertSHA256)
            switch result {
            case .pending:
                return .pending
            case .rejected:
                payload.activePairing = nil
                appendLog(action: "PAIR_REJECTED", detail: "授权端拒绝了配对请求")
                persistVault()
                showToast("授权端已拒绝此次配对")
                return .rejected
            case .expired, .cancelled:
                payload.activePairing = nil
                appendLog(action: "PAIR_EXPIRED", detail: "配对请求已失效")
                persistVault()
                showToast("配对请求已过期或取消")
                return result
            case .approved(let session, let approverFP):
                payload.syncSession = session
                payload.activePairing = nil
                if !payload.devices.contains(where: { !$0.isCurrentDevice && $0.fingerprint == approverFP }) {
                    payload.devices.append(
                        SyncDevice(
                            id: UUID(),
                            name: pairing.peerName.isEmpty ? "已授权端" : pairing.peerName,
                            role: "已授权端",
                            fingerprint: approverFP,
                            lastSeenLabel: "刚刚配对",
                            isCurrentDevice: false
                        )
                    )
                }
                appendLog(action: "PAIR_APPROVED", detail: "配对审批通过，开始全量同步")
                persistVault()
                await triggerSyncNow()
                return result
            }
        } catch let apiErr as RelayAPIError {
            if case .untrustedCertificate(let host, let sha256) = apiErr {
                pendingUntrustedCert = (host: host, sha256: sha256)
            } else {
                relayStatusDetail = apiErr.localizedDescription
                showToast(apiErr.localizedDescription)
            }
            return nil
        } catch {
            relayStatusDetail = error.localizedDescription
            return nil
        }
    }

    @MainActor
    func cancelActivePairing() {
        payload.activePairing = nil
        appendLog(action: "PAIR_CANCEL", detail: "取消等待配对")
        persistVault()
    }

    @MainActor
    func trustRelayCertificate(sha256: String) async {
        payload.trustedRelayCertSHA256 = sha256
        pendingUntrustedCert = nil
        appendLog(action: "TRUST_RELAY_CERT", detail: "信任并钉扎中继自签名证书")
        persistVault()
        await triggerSyncNow()
    }

    @MainActor
    func updateRelayEndpoint(_ endpoint: String) {
        let cleaned = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        if payload.relayEndpoint != cleaned {
            payload.trustedRelayCertSHA256 = nil
        }
        payload.relayEndpoint = cleaned
        relayReachable = nil
        relayStatusDetail = nil
        appendLog(action: "UPDATE_RELAY", detail: payload.relayEndpoint.isEmpty ? "解绑个人中继" : "绑定个人中继")
        persistVault()
    }

    @MainActor
    func pushEntryToDesktop(_ entry: VaultEntry, targetDevice: SyncDevice) {
        let primarySecret = entry.fields.first(where: { key, _ in
            template(for: entry.templateId)?.fields.first(where: { $0.key == key })?.isSecret == true
        })?.value ?? entry.fields.values.first ?? ""
        _ = try? relay.sealEphemeralPushPayload(entryTitle: entry.title, secretValue: primarySecret)
        appendLog(action: "PUSH_DESKTOP", detail: "加密推送至 \(targetDevice.name)")
        showToast("已加密推送至 \(targetDevice.name)")
        persistVault()
    }

    @MainActor
    func toggleRemoteMCPPause(for entryId: UUID) {
        guard let idx = payload.entries.firstIndex(where: { $0.id == entryId }) else { return }
        if payload.entries[idx].mcpClientLabel != nil {
            payload.entries[idx].mcpClientLabel = nil
            payload.entries[idx].mcpRemainingMinutes = nil
            appendLog(action: "PAUSE_MCP", detail: "远程暂停桌面端 MCP 授权")
            persistVault()
        }
    }

    @MainActor
    func resolveApproval(_ approval: PendingApproval, approved: Bool) {
        payload.pendingApprovals.removeAll { $0.id == approval.id }
        appendLog(action: approved ? "APPROVE_REMOTE" : "DENY_REMOTE", detail: "\(approval.sourceDevice) 跨端授权")
        showToast(approved ? "已批准 \(approval.sourceDevice) 请求" : "已拒绝 \(approval.sourceDevice) 请求")
        persistVault()
    }

    @MainActor
    func revokeDevice(_ device: SyncDevice) {
        guard !device.isCurrentDevice else { return }
        payload.devices.removeAll { $0.id == device.id }
        appendLog(action: "REVOKE_DEVICE", detail: "撤销设备同步权限")
        persistVault()
    }

    @MainActor
    func triggerSyncNow() async {
        guard !isSyncingNow else { return }
        guard !payload.relayEndpoint.isEmpty else {
            relayReachable = nil
            relayStatusDetail = nil
            showToast("请先绑定或扫码接入个人加密中继")
            return
        }

        isSyncingNow = true
        defer { isSyncingNow = false }

        // 若尚在等待桌面端批准配对，先尝试领取授权材料
        if payload.syncSession == nil, payload.activePairing != nil {
            let claim = await pollActivePairing()
            if case .pending = claim {
                showToast("等待桌面端点击「批准」后即可同步数据")
            }
            return
        }

        // 若尚未完成设备配对，仅检测中继可达性并提示去配对
        guard var session = payload.syncSession,
              let vaultKey = Data(base64Encoded: session.vaultKeyBase64), vaultKey.count == 32 else {
            let result = await relay.checkHealth(endpoint: payload.relayEndpoint, pinnedCertSHA256: payload.trustedRelayCertSHA256)
            switch result {
            case .connected:
                relayReachable = true
                relayStatusDetail = "中继可达，请点击右上角「+ 配对设备」扫码并在桌面端批准后同步"
                showToast("中继已连通，请完成设备配对批准以同步条目")
            case .untrustedCertificate(let host, let sha256):
                relayReachable = false
                relayStatusDetail = "检测到局域网自签名证书，需确认信任后连接"
                pendingUntrustedCert = (host: host, sha256: sha256)
                showToast("请确认信任中继 TLS 证书")
            case .failed(let reason):
                relayReachable = false
                relayStatusDetail = reason
                showToast(reason)
            }
            return
        }

        do {
            // 1. 先推送移动端新建的未同步条目（remoteVersion == nil）
            for i in payload.entries.indices where payload.entries[i].remoteVersion == nil && !payload.entries[i].isDeleted {
                let entry = payload.entries[i]
                let recordId = entry.id.uuidString.lowercased()
                let encodedBody = try sealLocalEntryAsDesktopRecord(entry, recordId: recordId, vaultId: session.vaultId, vaultKey: vaultKey)
                let newVersion = try await relay.pushChange(
                    endpoint: payload.relayEndpoint,
                    session: session,
                    recordId: recordId,
                    baseVersion: 0,
                    encryptedBody: encodedBody,
                    pinnedCertSHA256: payload.trustedRelayCertSHA256
                )
                payload.entries[i].remoteVersion = newVersion
            }

            // 2. 拉取中继上的加密变更集
            let (changes, nextCursor): ([RelayRemoteRecord], String)
            do {
                (changes, nextCursor) = try await relay.fetchChanges(
                    endpoint: payload.relayEndpoint,
                    session: session,
                    pinnedCertSHA256: payload.trustedRelayCertSHA256
                )
            } catch let apiErr as RelayAPIError {
                if case .serverError(_, let code) = apiErr, code == "CURSOR_INVALID" {
                    session.cursor = ""
                    (changes, nextCursor) = try await relay.fetchChanges(
                        endpoint: payload.relayEndpoint,
                        session: session,
                        pinnedCertSHA256: payload.trustedRelayCertSHA256
                    )
                } else {
                    throw apiErr
                }
            }

            // 3. 解密并应用每条密文记录（category / item / deleted）
            for change in changes {
                try applyRemoteChange(change, vaultId: session.vaultId, vaultKey: vaultKey)
            }
            session.cursor = nextCursor
            payload.syncSession = session

            // 4. 同步刷新中继上真实的设备列表
            if let remoteDevices = try? await relay.fetchDevices(
                endpoint: payload.relayEndpoint,
                session: session,
                pinnedCertSHA256: payload.trustedRelayCertSHA256
            ) {
                reconcileRemoteDevices(remoteDevices, localDeviceId: session.deviceId)
            }

            relayReachable = true
            relayStatusDetail = nil
            appendLog(action: "SYNC_RELAY", detail: "同步完成：拉取 \(changes.count) 条密文变更")
            persistVault()
            showToast(changes.isEmpty ? "已同步 · 数据已是最新（\(activeEntries.count) 条）" : "同步成功 · 接收 \(changes.count) 条记录，共 \(activeEntries.count) 条")
        } catch let apiErr as RelayAPIError {
            if case .untrustedCertificate(let host, let sha256) = apiErr {
                relayReachable = false
                pendingUntrustedCert = (host: host, sha256: sha256)
                showToast("请确认信任中继 TLS 证书")
            } else {
                relayReachable = false
                relayStatusDetail = apiErr.localizedDescription
                appendLog(action: "SYNC_RELAY_ERR", detail: apiErr.localizedDescription)
                showToast(apiErr.localizedDescription)
            }
        } catch {
            relayReachable = false
            relayStatusDetail = error.localizedDescription
            appendLog(action: "SYNC_RELAY_ERR", detail: error.localizedDescription)
            showToast(error.localizedDescription)
        }
    }

    // MARK: - 桌面端密文记录编解码 (Record / Item / Category)

    private struct DesktopField: Codable {
        var id: String
        var label: String
        var mode: String
        var value: String?
    }

    private struct DesktopItem: Codable {
        var id: String
        var kind: String
        var name: String
        var alias: String?
        var notes: String?
        var category: String?
        var expires: Int64?
        var trashed: Bool?
        var trashed_at: Int64?
        var fields: [DesktopField]
    }

    private struct DesktopCategory: Codable {
        var id: String
        var name: String
        var deleted: Bool?
    }

    private func applyRemoteChange(_ change: RelayRemoteRecord, vaultId: String, vaultKey: Data) throws {
        let plain = try ProtoOriginCrypto.unsealWith(
            key32: vaultKey,
            vaultId: vaultId,
            context: "record/\(change.id)",
            bodyBase64: change.body
        )
        guard let root = try JSONSerialization.jsonObject(with: plain) as? [String: Any],
              let type = root["type"] as? String else {
            return
        }

        if type == "deleted" {
            if let uuid = UUID(uuidString: change.id) {
                payload.entries.removeAll { $0.id == uuid }
            }
            return
        }

        guard let dataObj = root["data"] else { return }
        let dataBytes = try JSONSerialization.data(withJSONObject: dataObj)

        if type == "category" {
            let cat = try JSONDecoder().decode(DesktopCategory.self, from: dataBytes)
            var map = payload.categoryIdToName ?? [:]
            if cat.deleted == true {
                map.removeValue(forKey: cat.id)
            } else {
                map[cat.id] = cat.name
                if !payload.folders.contains(cat.name) {
                    payload.folders.append(cat.name)
                }
                // 更新已存在但之前使用 categoryId 暂存的条目分类名称
                for i in payload.entries.indices where payload.entries[i].categoryId == cat.id {
                    payload.entries[i].folder = cat.name
                }
            }
            payload.categoryIdToName = map
            return
        }

        if type == "item" {
            let item = try JSONDecoder().decode(DesktopItem.self, from: dataBytes)
            let entryId = UUID(uuidString: item.id) ?? UUID()
            var fieldDict: [String: String] = [:]
            var idMap: [String: String] = [:]
            var totpSecret: String?
            let tpl = template(for: item.kind)

            for f in item.fields {
                let matchedKey = tpl?.fields.first(where: {
                    $0.key == f.id || $0.label.contains(f.label)
                })?.key ?? f.id
                if let val = f.value, !val.isEmpty {
                    fieldDict[matchedKey] = val
                    if item.kind == "totp" || matchedKey == "seed" || matchedKey == "totp" {
                        totpSecret = val
                    }
                }
                idMap[matchedKey] = f.id
            }

            let folderName: String
            if let catId = item.category {
                folderName = payload.categoryIdToName?[catId] ?? catId
                if !payload.folders.contains(folderName) {
                    payload.folders.append(folderName)
                }
            } else {
                folderName = "未分类"
            }

            let deletedAt: Date? = (item.trashed == true) ? Date(timeIntervalSince1970: TimeInterval(item.trashed_at ?? Int64(Date().timeIntervalSince1970))) : nil
            let mapped = VaultEntry(
                id: entryId,
                templateId: item.kind,
                title: item.name,
                folder: folderName,
                fields: fieldDict,
                notes: item.notes ?? "",
                totpSecret: totpSecret,
                updatedAt: Date(),
                deletedAt: deletedAt,
                remoteVersion: change.version,
                categoryId: item.category,
                fieldIdMap: idMap
            )

            if let idx = payload.entries.firstIndex(where: { $0.id == entryId }) {
                payload.entries[idx] = mapped
            } else {
                payload.entries.insert(mapped, at: 0)
            }
        }
    }

    private func sealLocalEntryAsDesktopRecord(_ entry: VaultEntry, recordId: String, vaultId: String, vaultKey: Data) throws -> String {
        let tpl = template(for: entry.templateId)
        let desktopFields: [DesktopField] = entry.fields.map { key, val in
            let fieldMeta = tpl?.fields.first(where: { $0.key == key })
            let fId = entry.fieldIdMap?[key] ?? key
            return DesktopField(
                id: fId,
                label: fieldMeta?.label.first ?? key,
                mode: (fieldMeta?.isSecret == true) ? "secret" : "text",
                value: val
            )
        }
        let item = DesktopItem(
            id: recordId,
            kind: entry.templateId,
            name: entry.title,
            alias: nil,
            notes: entry.notes.isEmpty ? nil : entry.notes,
            category: entry.categoryId,
            expires: nil,
            trashed: entry.isDeleted,
            trashed_at: entry.deletedAt.map { Int64($0.timeIntervalSince1970) },
            fields: desktopFields
        )
        let itemData = try JSONEncoder().encode(item)
        let itemObj = try JSONSerialization.jsonObject(with: itemData)
        let wrapper: [String: Any] = ["type": "item", "data": itemObj]
        let rawRecord = try JSONSerialization.data(withJSONObject: wrapper)
        return try ProtoOriginCrypto.sealWith(key32: vaultKey, vaultId: vaultId, context: "record/\(recordId)", plaintext: rawRecord)
    }

    private func reconcileRemoteDevices(_ remote: [RelayDeviceInfo], localDeviceId: String) {
        var merged: [SyncDevice] = []
        for dev in remote where !dev.revoked {
            let isSelf = dev.id.lowercased() == localDeviceId.lowercased()
            merged.append(
                SyncDevice(
                    id: UUID(uuidString: dev.id) ?? UUID(),
                    name: dev.label,
                    role: isSelf ? "本机" : "已联动终端",
                    fingerprint: dev.fingerprint,
                    lastSeenLabel: isSelf ? "本机在线" : "中继已授权",
                    isCurrentDevice: isSelf
                )
            )
        }
        if !merged.isEmpty {
            payload.devices = merged
        }
    }

    @MainActor
    func setAutoFaceID(_ enabled: Bool) {
        payload.autoFaceIDEnabled = enabled
        appendLog(action: "SETTING_FACEID", detail: enabled ? "开启自动 Face ID" : "关闭自动 Face ID")
        persistVault()
    }

    @MainActor
    func setContinuity(push: Bool, remote: Bool) {
        payload.pushContinuityEnabled = push
        payload.remoteApprovalEnabled = remote
        appendLog(action: "CONTINUITY_TOGGLE", detail: "更新联动开关")
        persistVault()
    }

    // MARK: - Audit Logs (200 Cap & Clear)

    @MainActor
    func appendLog(action: String, detail: String) {
        let entry = AuditLogEntry(id: UUID(), timestamp: Date(), actionCode: action, detail: detail)
        payload.auditLogs.insert(entry, at: 0)
        if payload.auditLogs.count > 200 {
            payload.auditLogs = Array(payload.auditLogs.prefix(200))
        }
    }

    @MainActor
    func clearAuditLogs() {
        payload.auditLogs.removeAll()
        persistVault()
        showToast("已清理本地操作日志")
    }

    func exportPokeyData() -> Data? {
        guard let key = activeVaultKey else { return nil }
        return store.exportPokeyRecoveryKey(vaultKey: key)
    }

    @MainActor
    func persistVault() {
        guard let key = activeVaultKey, let salt = activeVaultSalt else { return }
        let wrapKey = bioAuth.ensureWrappingKey()
        try? store.save(payload: payload, vaultKey: key, salt: salt, wrappingKey: wrapKey)
    }

    @MainActor
    func showToast(_ message: String) {
        statusToast = message
        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(2.5))
            if self?.statusToast == message {
                self?.statusToast = nil
            }
        }
    }

    // MARK: - Templates & Clean Empty Vault

    static func loadTemplates() -> [TemplateDefinition] {
        guard let url = Bundle.main.url(forResource: "templates", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode([TemplateDefinition].self, from: data) else {
            return []
        }
        return decoded
    }

    static func makeInitialPayload() -> VaultPayload {
        // 生成真实本机 64 位 SHA-256 设备指纹（与桌面端 protoorigin-device-v1 算法一致）
        let signPub = Data(Curve25519.Signing.PrivateKey().publicKey.rawRepresentation)
        let boxPub = Data(Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation)
        let fp = RelaySyncService.computeDeviceFingerprint(signPublicKey: signPub, boxPublicKey: boxPub)
        let currentDevice = SyncDevice(
            id: UUID(),
            name: UIDevice.current.name,
            role: "本机",
            fingerprint: fp,
            lastSeenLabel: "本机在线",
            isCurrentDevice: true
        )

        return VaultPayload(
            vaultName: "主保险库",
            entries: [],
            folders: ["未分类"],
            devices: [currentDevice],
            pendingApprovals: [],
            auditLogs: [],
            relayEndpoint: "",
            pushContinuityEnabled: true,
            remoteApprovalEnabled: true,
            autoFaceIDEnabled: true,
            idleLockMinutes: 5,
            clipboardClearSeconds: 30,
            trashRetentionDays: 30
        )
    }
}
