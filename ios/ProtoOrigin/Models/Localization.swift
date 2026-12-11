import SwiftUI

enum L10nKey {
    case tabItems, tabCategories, tabSync, tabSettings
    case allItems, searchPlaceholder, filterAll
    case frequentAndAuth, infraAndIdentity
    case itemDetail, backToItems, edit, save, cancel, deleteToTrash
    case pushToDesktop, pushHint, sendNow, pushedBanner
    case syncStatus, synced, lastModified, mcpGrant
    case selectTemplate, searchTemplatesPlaceholder
    case groupAccount, groupConnection, groupIdentity, groupOther
    case devicesAndLinkage, pairDevice, personalRelay, connected, syncNow
    case pendingApproval, approve, deny, linkageCapabilities
    case crossDevicePush, remoteApproval, linkedDevices, thisDevice, revoke
    case localSettings, lockNow, securityAndUnlock, autoFaceID, idleLock, clipboardClear, multiDeviceLinkage
    case appearanceAndLanguage, themeSystem, themeDark, themeLight, interfaceLanguage
    case dataAndAudit, trash, backupAndRestore, localAuditLog, clearLogs, about
    case unlockHint, masterPasswordPlaceholder, switchVault, restoreOrJoin, footerSecurity
}

enum L10n {
    static func text(_ key: L10nKey, lang: AppLanguage) -> String {
        let entry: (zh: String, en: String, terra: String)
        switch key {
        case .tabItems: entry = ("条目", "Items", "ITEMS")
        case .tabCategories: entry = ("分类", "Vaults", "FOLDER")
        case .tabSync: entry = ("同步", "Sync", "SYNC")
        case .tabSettings: entry = ("设置", "Settings", "CONFIG")
        case .allItems: entry = ("全部条目", "All Items", "ALL ITEMS")
        case .searchPlaceholder: entry = ("搜索条目、模板、字段…", "Search items, templates, fields…", "SEARCH VAULT")
        case .filterAll: entry = ("全部", "All", "ALL")
        case .frequentAndAuth: entry = ("常用与验证", "FREQUENT & 2FA", "AUTH // TOTP")
        case .infraAndIdentity: entry = ("身份与基础设施", "INFRASTRUCTURE & IDENTITY", "NODES // ID")
        case .itemDetail: entry = ("条目详情", "Item Detail", "DETAIL")
        case .backToItems: entry = ("全部条目", "Items", "VAULT")
        case .edit: entry = ("编辑", "Edit", "EDIT")
        case .save: entry = ("保存到本机", "Save", "COMMIT")
        case .cancel: entry = ("取消", "Cancel", "ABORT")
        case .deleteToTrash: entry = ("移入回收站", "Move to Trash", "TRASH")
        case .pushToDesktop: entry = ("推送至已联动桌面端", "Push to Desktop", "PUSH // DESKTOP")
        case .pushHint: entry = ("端到端密文直推 · 桌面 30s 自动清空", "E2EE push · Auto-clears on desktop in 30s", "E2EE RELAY 30S")
        case .sendNow: entry = ("一键发送", "Send", "SEND")
        case .pushedBanner: entry = ("已加密推送至桌面端", "Encrypted payload sent", "RELAY PUSH OK")
        case .syncStatus: entry = ("端到端同步状态", "E2EE Sync", "E2EE SYNC")
        case .synced: entry = ("已同步", "Synced", "SYNCED")
        case .lastModified: entry = ("最近修改", "Updated", "UPDATED")
        case .mcpGrant: entry = ("字段级 MCP 授权", "Field MCP Grant", "MCP GRANT")
        case .selectTemplate: entry = ("选择条目模板", "Select Template", "TEMPLATE")
        case .searchTemplatesPlaceholder: entry = ("搜索模板：SSH、CVV、Wi-Fi、2FA…", "Search: SSH, CVV, Wi-Fi, 2FA…", "FILTER TEMPLATE")
        case .groupAccount: entry = ("账号与验证", "Accounts & Auth", "ACCOUNT")
        case .groupConnection: entry = ("开发与连接", "Dev & Connections", "DEV-OPS")
        case .groupIdentity: entry = ("身份与财务", "Identity & Finance", "IDENTITY")
        case .groupOther: entry = ("笔记与其他", "Notes & Other", "ARCHIVE")
        case .devicesAndLinkage: entry = ("设备与联动", "Devices & Sync", "CONTINUITY")
        case .pairDevice: entry = ("配对设备", "Pair Device", "PAIR")
        case .personalRelay: entry = ("个人加密中继", "Personal Encrypted Relay", "RELAY NODE")
        case .connected: entry = ("已连接", "Connected", "ONLINE")
        case .syncNow: entry = ("同步", "Sync", "SYNC")
        case .pendingApproval: entry = ("待审批多端请求", "Pending Continuity Request", "PENDING AUTH")
        case .approve: entry = ("批准", "Approve", "ALLOW")
        case .deny: entry = ("拒绝", "Deny", "DENY")
        case .linkageCapabilities: entry = ("多端联动能力", "Continuity Capabilities", "CAPABILITIES")
        case .crossDevicePush: entry = ("跨端密文推送", "Cross-Device Cipher Push", "CIPHER PUSH")
        case .remoteApproval: entry = ("远程审批", "Remote Approval", "REMOTE AUTH")
        case .linkedDevices: entry = ("已联动设备", "Linked Devices", "NODES")
        case .thisDevice: entry = ("本机", "This iPhone", "LOCAL")
        case .revoke: entry = ("撤销", "Revoke", "REVOKE")
        case .localSettings: entry = ("本机设置", "Local Settings", "CONFIG")
        case .lockNow: entry = ("立即锁定", "Lock Now", "LOCK")
        case .securityAndUnlock: entry = ("安全与解锁", "Security & Unlock", "SECURITY")
        case .autoFaceID: entry = ("Face ID 自动解锁", "Auto Face ID Unlock", "AUTO FACE ID")
        case .idleLock: entry = ("空闲自动锁定", "Idle Auto-Lock", "IDLE LOCK")
        case .clipboardClear: entry = ("剪贴板自动清除", "Clipboard Auto-Clear", "CLIP CLEAR")
        case .multiDeviceLinkage: entry = ("多端联动", "Multi-Device Continuity", "CONTINUITY")
        case .appearanceAndLanguage: entry = ("外观与语言", "Appearance & Language", "THEME // LANG")
        case .themeSystem: entry = ("跟随系统", "System", "AUTO")
        case .themeDark: entry = ("暗色终端", "Dark", "DIJIANG")
        case .themeLight: entry = ("亮色实验", "Light", "ENDFIELD")
        case .interfaceLanguage: entry = ("界面语言", "Language", "TERRA")
        case .dataAndAudit: entry = ("数据、备份与审计", "Data, Backup & Audit", "DATA // AUDIT")
        case .trash: entry = ("回收站", "Trash", "TRASH")
        case .backupAndRestore: entry = ("备份与恢复", "Backup & Restore", "BACKUP")
        case .localAuditLog: entry = ("本地操作日志", "Operation Log", "AUDIT LOG")
        case .clearLogs: entry = ("清理", "Clear", "PURGE")
        case .about: entry = ("关于 ProtoOrigin", "About ProtoOrigin", "ORIGINIUM")
        case .unlockHint: entry = ("Face ID 识别中", "Unlocking with Face ID", "FACE ID")
        case .masterPasswordPlaceholder: entry = ("主密码", "Master Password", "PASSPHRASE")
        case .switchVault: entry = ("切换保险库", "Switch Vault", "SWITCH")
        case .restoreOrJoin: entry = ("恢复 / 加入同步", "Restore / Join Sync", "RESTORE")
        case .footerSecurity: entry = ("ChaCha20-Poly1305 本地加密 · 支持 iOS / macOS / Windows 无感联动", "AES-256 / ChaCha20 Local Vault · iOS / macOS / Windows", "ORIGINIUM CRYPTO CORE")
        }

        switch lang {
        case .zhCN: return entry.zh
        case .en: return entry.en
        case .terra: return entry.terra
        }
    }
}

/// 当界面语言处于 TERRA 彩蛋模式时自动切换为 EndfieldByButan 字体
struct LocalizedLabel: View {
    let text: String
    let lang: AppLanguage
    var size: CGFloat = 14
    var weight: Font.Weight = .regular

    init(_ key: L10nKey, lang: AppLanguage, size: CGFloat = 14, weight: Font.Weight = .regular) {
        self.text = L10n.text(key, lang: lang)
        self.lang = lang
        self.size = size
        self.weight = weight
    }

    init(raw: String, lang: AppLanguage, size: CGFloat = 14, weight: Font.Weight = .regular) {
        self.text = raw
        self.lang = lang
        self.size = size
        self.weight = weight
    }

    var body: some View {
        if lang == .terra {
            Text(text)
                .font(EndfieldTypography.terraScript(size: max(10, size * 0.92)))
                .tracking(1.1)
        } else {
            Text(text)
                .font(.system(size: size, weight: weight))
        }
    }
}
