import SwiftUI

/// Screen 03 · 条目详情（剪贴板 30s 清空提示 + 一键推至桌面 + 远程 MCP 授权管理）
struct ItemDetailView: View {
    @Bindable var viewModel: VaultViewModel
    let entryId: UUID
    @Environment(\.palette) private var palette
    @Environment(\.dismiss) private var dismiss
    @State private var revealedKeys: Set<String> = []

    private var entry: VaultEntry? {
        viewModel.payload.entries.first { $0.id == entryId }
    }

    var body: some View {
        ScrollView {
            if let entry {
                let tpl = viewModel.template(for: entry.templateId)
                VStack(alignment: .leading, spacing: 11) {
                    // 头卡
                    HStack(spacing: 12) {
                        EndfieldIcon(templateIcon: tpl?.icon ?? "custom", size: 24, color: palette.isDark ? palette.volt : palette.ink)
                            .padding(12)
                            .background(palette.soft)
                            .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.volt, lineWidth: 1))
                            .clipShape(RoundedRectangle(cornerRadius: 12))

                        VStack(alignment: .leading, spacing: 5) {
                            EndfieldEyebrow(terraToken: "DETAIL", suffix: entry.templateId.uppercased())
                            Text(entry.title)
                                .font(.system(size: 17, weight: .bold))
                                .foregroundStyle(palette.ink)
                            HStack(spacing: 6) {
                                Text(tpl?.localizedLabel(viewModel.language) ?? entry.templateId)
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundStyle(palette.isDark ? palette.accent : palette.ink)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 2)
                                    .background(palette.selected)
                                    .clipShape(RoundedRectangle(cornerRadius: 6))

                                Text(entry.folder)
                                    .font(.system(size: 11))
                                    .foregroundStyle(palette.muted)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 2)
                                    .background(palette.soft)
                                    .clipShape(RoundedRectangle(cornerRadius: 6))
                            }
                        }
                        Spacer()
                    }
                    .padding(14)
                    .background(palette.panel)
                    .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.outline, lineWidth: 1))
                    .clipShape(RoundedRectangle(cornerRadius: 14))

                    // 剪贴板 30s 自动清空横幅
                    if let copied = viewModel.clipboard.copiedLabel, viewModel.clipboard.remainingSeconds > 0 {
                        HStack(spacing: 8) {
                            EndfieldIcon(.copy, size: 15, color: palette.ok)
                            Text("已复制\(copied) · \(viewModel.clipboard.remainingSeconds)s 后自动清空剪贴板")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(palette.ok)
                            Spacer()
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 9)
                        .background(palette.okBg)
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.ok, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                    }

                    // 跨端一键密文推送栏（仅当已配对其他桌面端设备时显示）
                    if viewModel.payload.pushContinuityEnabled,
                       let targetDevice = viewModel.payload.devices.first(where: { !$0.isCurrentDevice }) {
                        HStack(spacing: 10) {
                            EndfieldIcon(.sync, size: 17, color: palette.marker)
                                .padding(8)
                                .background(palette.soft)
                                .clipShape(RoundedRectangle(cornerRadius: 9))

                            VStack(alignment: .leading, spacing: 2) {
                                Text("推送至 \(targetDevice.name)")
                                    .font(.system(size: 13, weight: .bold))
                                    .foregroundStyle(palette.ink)
                                LocalizedLabel(.pushHint, lang: viewModel.language, size: 11)
                                    .foregroundStyle(palette.muted)
                            }
                            Spacer()
                            Button {
                                viewModel.pushEntryToDesktop(entry, targetDevice: targetDevice)
                            } label: {
                                LocalizedLabel(.sendNow, lang: viewModel.language, size: 12, weight: .bold)
                                    .foregroundStyle(palette.onAccent)
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 7)
                                    .background(palette.accent)
                                    .clipShape(RoundedRectangle(cornerRadius: 8))
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(12)
                        .background(palette.panel)
                        .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.accent, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                    }

                    // 结构化字段卡片
                    VStack(spacing: 0) {
                        let orderedFields = tpl?.fields ?? []
                        ForEach(Array(orderedFields.enumerated()), id: \.element.key) { idx, field in
                            let rawVal = entry.fields[field.key] ?? ""
                            if !rawVal.isEmpty {
                                fieldRow(
                                    label: field.localizedLabel(viewModel.language),
                                    value: rawVal,
                                    key: field.key,
                                    isSecret: field.isSecret,
                                    isMono: field.isMonospace || field.isSecret
                                )
                                if idx < orderedFields.count - 1 || !entry.notes.isEmpty {
                                    Divider().overlay(palette.line)
                                }
                            }
                        }

                        if !entry.notes.isEmpty {
                            fieldRow(label: "附加信息 / 备注", value: entry.notes, key: "_notes", isSecret: false, isMono: true)
                        }
                    }
                    .padding(.horizontal, 14)
                    .background(palette.panel)
                    .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.line, lineWidth: 1))
                    .clipShape(RoundedRectangle(cornerRadius: 14))

                    // 同步 & MCP 元数据卡
                    VStack(spacing: 8) {
                        HStack {
                            LocalizedLabel(.syncStatus, lang: viewModel.language, size: 12)
                                .foregroundStyle(palette.muted)
                            Spacer()
                            LocalizedLabel(.synced, lang: viewModel.language, size: 11, weight: .medium)
                                .foregroundStyle(palette.ok)
                                .padding(.horizontal, 9)
                                .padding(.vertical, 3)
                                .background(palette.okBg)
                                .overlay(Capsule().stroke(palette.ok, lineWidth: 0.75))
                                .clipShape(Capsule())
                        }
                        HStack {
                            LocalizedLabel(.lastModified, lang: viewModel.language, size: 12)
                                .foregroundStyle(palette.muted)
                            Spacer()
                            Text(entry.updatedAt.formatted(date: .abbreviated, time: .shortened))
                                .font(EndfieldTypography.mono(size: 12))
                                .foregroundStyle(palette.ink)
                        }
                        HStack {
                            LocalizedLabel(.mcpGrant, lang: viewModel.language, size: 12)
                                .foregroundStyle(palette.muted)
                            Spacer()
                            if let client = entry.mcpClientLabel, let mins = entry.mcpRemainingMinutes {
                                Button {
                                    viewModel.toggleRemoteMCPPause(for: entry.id)
                                } label: {
                                    Text("已授权 \(client) (\(mins)m) · 点击暂停")
                                        .font(.system(size: 12, weight: .medium))
                                        .foregroundStyle(palette.marker)
                                }
                            } else {
                                Text("桌面端只读管理")
                                    .font(.system(size: 12))
                                    .foregroundStyle(palette.faint)
                            }
                        }
                    }
                    .padding(14)
                    .background(palette.panel)
                    .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.line, lineWidth: 1))
                    .clipShape(RoundedRectangle(cornerRadius: 14))

                    // 移入回收站按钮
                    Button {
                        viewModel.moveToTrash(entry)
                        dismiss()
                    } label: {
                        LocalizedLabel(.deleteToTrash, lang: viewModel.language, size: 13, weight: .medium)
                            .foregroundStyle(palette.danger)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 11)
                            .background(palette.dangerBg)
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
            }
        }
        .background(palette.bg.ignoresSafeArea())
        .navigationTitle(L10n.text(.itemDetail, lang: viewModel.language))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                if let entry, let tpl = viewModel.template(for: entry.templateId) {
                    Button {
                        viewModel.editingExistingEntry = entry
                        viewModel.editingTemplate = tpl
                    } label: {
                        HStack(spacing: 4) {
                            EndfieldIcon(.edit, size: 13, color: palette.ink)
                            LocalizedLabel(.edit, lang: viewModel.language, size: 12, weight: .medium)
                                .foregroundStyle(palette.ink)
                        }
                    }
                }
            }
        }
    }

    private func fieldRow(label: String, value: String, key: String, isSecret: Bool, isMono: Bool) -> some View {
        let revealed = !isSecret || revealedKeys.contains(key)
        return HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(label)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(palette.muted)
                Text(revealed ? value : String(repeating: "•", count: min(24, max(8, value.count))))
                    .font(isMono ? EndfieldTypography.mono(size: 13) : .system(size: 13))
                    .foregroundStyle(palette.ink)
                    .lineLimit(3)
            }
            Spacer()
            HStack(spacing: 12) {
                if isSecret {
                    Button {
                        if revealedKeys.contains(key) {
                            revealedKeys.remove(key)
                        } else {
                            revealedKeys.insert(key)
                        }
                    } label: {
                        EndfieldIcon(revealed ? .eyeOff : .eye, size: 16, color: palette.muted)
                    }
                }
                Button {
                    viewModel.clipboard.copySecret(value, label: label, clearAfterSeconds: viewModel.payload.clipboardClearSeconds)
                } label: {
                    EndfieldIcon(.copy, size: 16, color: palette.marker)
                }
            }
        }
        .padding(.vertical, 10)
    }
}
