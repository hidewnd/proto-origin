import Foundation

enum TemplateGroup: String, Codable, CaseIterable, Identifiable {
    case account
    case developer
    case personal
    case records

    var id: String { rawValue }
}

struct TemplateField: Codable, Hashable, Identifiable {
    let key: String
    let label: [String]
    let mode: String
    let placeholder: [String]?
    let lines: Int?
    let mono: Bool?

    var id: String { key }
    var isSecret: Bool { mode == "secret" }
    var isMultiline: Bool { (lines ?? 1) > 1 }
    var isMonospace: Bool { mono ?? false }

    func localizedLabel(_ lang: AppLanguage) -> String {
        lang == .en ? (label.last ?? key) : (label.first ?? key)
    }

    func localizedPlaceholder(_ lang: AppLanguage) -> String {
        guard let placeholder else { return "" }
        return lang == .en ? (placeholder.last ?? "") : (placeholder.first ?? "")
    }
}

struct TemplateDefinition: Codable, Hashable, Identifiable {
    let id: String
    let label: [String]
    let group: TemplateGroup
    let icon: String
    let description: [String]
    let nameExample: [String]
    let keywords: String
    let fields: [TemplateField]
    let required: [[String]]?

    func localizedLabel(_ lang: AppLanguage) -> String {
        lang == .en ? (label.last ?? id) : (label.first ?? id)
    }

    func localizedDescription(_ lang: AppLanguage) -> String {
        lang == .en ? (description.last ?? "") : (description.first ?? "")
    }

    func localizedExample(_ lang: AppLanguage) -> String {
        lang == .en ? (nameExample.last ?? "") : (nameExample.first ?? "")
    }
}

struct VaultEntry: Codable, Identifiable, Hashable {
    var id: UUID
    var templateId: String
    var title: String
    var folder: String
    var fields: [String: String]
    var notes: String
    var totpSecret: String?
    var mcpClientLabel: String?
    var mcpRemainingMinutes: Int?
    var updatedAt: Date
    var deletedAt: Date?
    var remoteVersion: Int?
    var categoryId: String?
    var fieldIdMap: [String: String]?

    var isDeleted: Bool { deletedAt != nil }
}

struct SyncSession: Codable, Equatable {
    var deviceId: String
    var signPrivateKeyBase64: String
    var boxPrivateKeyBase64: String
    var token: String
    var vaultId: String
    var vaultKeyBase64: String
    var epoch: String
    var cursor: String
}

struct ActivePairingState: Codable, Equatable {
    var deviceId: String
    var signPrivateKeyBase64: String
    var boxPrivateKeyBase64: String
    var startOp: String
    var claimOp: String
    var relayURL: String
    var epoch: String
    var vaultId: String
    var expiresAt: Int64
    var expectedApproverFP: String
    var peerName: String
}

struct SyncDevice: Codable, Identifiable, Hashable {
    var id: UUID
    var name: String
    var role: String
    var fingerprint: String
    var lastSeenLabel: String
    var isCurrentDevice: Bool
}

struct PendingApproval: Codable, Identifiable, Hashable {
    var id: UUID
    var sourceDevice: String
    var summary: String
    var requestedAt: Date
}

struct AuditLogEntry: Codable, Identifiable, Hashable {
    var id: UUID
    var timestamp: Date
    var actionCode: String
    var detail: String
}

enum AppThemeMode: String, Codable, CaseIterable, Identifiable {
    case system, dark, light
    var id: String { rawValue }
}

enum AppLanguage: String, Codable, CaseIterable, Identifiable {
    case zhCN = "zh-CN"
    case en = "en"
    case terra = "terra"

    var id: String { rawValue }
}

struct VaultPayload: Codable {
    var vaultName: String
    var entries: [VaultEntry]
    var folders: [String]
    var devices: [SyncDevice]
    var pendingApprovals: [PendingApproval]
    var auditLogs: [AuditLogEntry]
    var relayEndpoint: String
    var trustedRelayCertSHA256: String?
    var syncSession: SyncSession?
    var activePairing: ActivePairingState?
    var categoryIdToName: [String: String]?
    var pushContinuityEnabled: Bool
    var remoteApprovalEnabled: Bool
    var autoFaceIDEnabled: Bool
    var idleLockMinutes: Int
    var clipboardClearSeconds: Int
    var trashRetentionDays: Int
}
