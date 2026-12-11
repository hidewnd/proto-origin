import SwiftUI

/// Screen 06 · 本机设置（无感 Face ID / 外观主题 / 下拉语言菜单含 TERRA 纯字形彩蛋 / 本地日志清理 / 关于）
struct SettingsView: View {
    @Bindable var viewModel: VaultViewModel
    @Environment(\.palette) private var palette
    @State private var showPokeyShare = false
    @State private var showAboutSheet = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                EndfieldEyebrow(terraToken: "CONFIG", suffix: "LOCAL")

                HStack(spacing: 10) {
                    EndfieldSpectrumBar(height: 22)
                    LocalizedLabel(.localSettings, lang: viewModel.language, size: 25, weight: .bold)
                        .foregroundStyle(palette.ink)
                }

                // 主保险库状态卡
                HStack(spacing: 12) {
                    EndfieldIcon(.crystal, size: 22, color: palette.volt)
                        .padding(9)
                        .background(palette.soft)
                        .clipShape(RoundedRectangle(cornerRadius: 10))

                    VStack(alignment: .leading, spacing: 2) {
                        Text(viewModel.payload.vaultName)
                            .font(.system(size: 15, weight: .bold))
                            .foregroundStyle(palette.ink)
                        Text("\(viewModel.activeEntries.count) 条条目 · 本地离线加密")
                            .font(.system(size: 11))
                            .foregroundStyle(palette.muted)
                    }
                    Spacer()
                    Button {
                        viewModel.lockVault()
                    } label: {
                        LocalizedLabel(.lockNow, lang: viewModel.language, size: 12, weight: .medium)
                            .foregroundStyle(palette.marker)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            .background(palette.soft)
                            .overlay(RoundedRectangle(cornerRadius: 8).stroke(palette.line, lineWidth: 1))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                    .buttonStyle(.plain)
                }
                .padding(14)
                .background(palette.panel)
                .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.outline, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: 14))

                // 安全与解锁
                LocalizedLabel(.securityAndUnlock, lang: viewModel.language, size: 11, weight: .bold)
                    .foregroundStyle(palette.faint)

                VStack(spacing: 0) {
                    Toggle(isOn: Binding(
                        get: { viewModel.payload.autoFaceIDEnabled },
                        set: { viewModel.setAutoFaceID($0) }
                    )) {
                        LocalizedLabel(.autoFaceID, lang: viewModel.language, size: 14, weight: .medium)
                            .foregroundStyle(palette.ink)
                    }
                    .tint(palette.accent)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 12)
                    .frame(minHeight: 48)

                    Divider().overlay(palette.line)
                    settingValueRow(.idleLock, value: "\(viewModel.payload.idleLockMinutes) 分钟")

                    Divider().overlay(palette.line)
                    settingValueRow(.clipboardClear, value: "\(viewModel.payload.clipboardClearSeconds) 秒")

                    Divider().overlay(palette.line)
                    Button {
                        viewModel.selectedTab = .sync
                    } label: {
                        settingValueRow(.multiDeviceLinkage, value: "已开启 · \(viewModel.payload.devices.count) 台设备")
                    }
                    .buttonStyle(.plain)
                }
                .background(palette.panel)
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.line, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: 12))

                // 外观与语言
                LocalizedLabel(.appearanceAndLanguage, lang: viewModel.language, size: 11, weight: .bold)
                    .foregroundStyle(palette.faint)

                HStack(spacing: 4) {
                    themeSegment(.system, title: .themeSystem)
                    themeSegment(.dark, title: .themeDark)
                    themeSegment(.light, title: .themeLight)
                }
                .padding(4)
                .background(palette.panel)
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: 10))

                // 下拉式语言选择器（纯 TERRA 泰拉语字形彩蛋，无中文、无源石绿框）
                HStack {
                    LocalizedLabel(.interfaceLanguage, lang: viewModel.language, size: 14, weight: .medium)
                        .foregroundStyle(palette.ink)
                    Spacer()
                    Menu {
                        Button {
                            viewModel.language = .zhCN
                        } label: {
                            HStack {
                                Text("简体中文")
                                if viewModel.language == .zhCN { Image(systemName: "checkmark") }
                            }
                        }

                        Button {
                            viewModel.language = .en
                        } label: {
                            HStack {
                                Text("English")
                                if viewModel.language == .en { Image(systemName: "checkmark") }
                            }
                        }

                        Button {
                            viewModel.language = .terra
                        } label: {
                            Text("TERRA")
                                .font(EndfieldTypography.terraScript(size: 13))
                        }
                    } label: {
                        HStack(spacing: 6) {
                            currentLanguageTriggerLabel
                            EndfieldIcon(.down, size: 12, color: palette.muted)
                        }
                        .padding(.vertical, 6)
                        .padding(.leading, 12)
                        .contentShape(Rectangle())
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .frame(minHeight: 48)
                .background(palette.panel)
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: 10))

                // 数据、备份与审计
                LocalizedLabel(.dataAndAudit, lang: viewModel.language, size: 11, weight: .bold)
                    .foregroundStyle(palette.faint)

                VStack(spacing: 0) {
                    Button {
                        viewModel.selectedTab = .categories
                    } label: {
                        dataRow(icon: .trash, title: .trash, rightText: "\(viewModel.trashedEntries.count) 项 · \(viewModel.payload.trashRetentionDays) 天")
                    }
                    .buttonStyle(.plain)

                    Divider().overlay(palette.line)
                    Button {
                        showPokeyShare = true
                    } label: {
                        dataRow(icon: .backup, title: .backupAndRestore, rightText: "加密快照 / .pokey")
                    }
                    .buttonStyle(.plain)

                    Divider().overlay(palette.line)
                    HStack(spacing: 10) {
                        Button {
                            viewModel.showAuditLogSheet = true
                        } label: {
                            HStack(spacing: 10) {
                                EndfieldIcon(.safe, size: 17, color: palette.muted)
                                LocalizedLabel(.localAuditLog, lang: viewModel.language, size: 14, weight: .medium)
                                    .foregroundStyle(palette.ink)
                                Spacer()
                                Text("\(viewModel.payload.auditLogs.count) 条")
                                    .font(.system(size: 12))
                                    .foregroundStyle(palette.muted)
                                EndfieldIcon(.right, size: 13, color: palette.faint)
                            }
                            .frame(maxWidth: .infinity, minHeight: 48)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)

                        Button {
                            viewModel.clearAuditLogs()
                        } label: {
                            LocalizedLabel(.clearLogs, lang: viewModel.language, size: 11, weight: .medium)
                                .foregroundStyle(palette.danger)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(palette.dangerBg)
                                .clipShape(RoundedRectangle(cornerRadius: 6))
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, 14)

                    Divider().overlay(palette.line)
                    Button {
                        showAboutSheet = true
                    } label: {
                        dataRow(icon: .about, title: .about, rightText: "v0.3.4")
                    }
                    .buttonStyle(.plain)
                }
                .background(palette.panel)
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.line, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: 12))
            }
            .padding(.horizontal, 16)
            .padding(.top, 10)
            .padding(.bottom, 24)
        }
        .background(palette.bg.ignoresSafeArea())
        .sheet(isPresented: $viewModel.showAuditLogSheet) {
            AuditLogSheetView(viewModel: viewModel)
                .environment(\.palette, palette)
        }
        .sheet(isPresented: $showAboutSheet) {
            AboutSheetView(viewModel: viewModel)
                .environment(\.palette, palette)
        }
        .alert("导出 .pokey 恢复凭据", isPresented: $showPokeyShare) {
            Button("复制恢复密钥") {
                if let data = viewModel.exportPokeyData(),
                   let str = String(data: data, encoding: .utf8) {
                    viewModel.clipboard.copySecret(str, label: ".pokey 恢复凭据", clearAfterSeconds: viewModel.payload.clipboardClearSeconds)
                    viewModel.showToast("已安全复制 .pokey 恢复凭据（30s 清空）")
                }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("请将 .pokey 恢复密钥与加密快照分开离线存放，切勿上传至公共云盘。")
        }
    }

    @ViewBuilder
    private var currentLanguageTriggerLabel: some View {
        switch viewModel.language {
        case .zhCN:
            Text("简体中文").font(.system(size: 13, weight: .medium)).foregroundStyle(palette.muted)
        case .en:
            Text("English").font(.system(size: 13, weight: .medium)).foregroundStyle(palette.muted)
        case .terra:
            TerraScriptText(text: "TERRA", size: 12, tracking: 1.2, color: palette.muted)
        }
    }

    private func themeSegment(_ mode: AppThemeMode, title: L10nKey) -> some View {
        let active = viewModel.themeMode == mode
        return Button {
            viewModel.themeMode = mode
        } label: {
            LocalizedLabel(title, lang: viewModel.language, size: 12, weight: active ? .bold : .medium)
                .foregroundStyle(active ? palette.onAccent : palette.muted)
                .frame(maxWidth: .infinity, minHeight: 34)
                .background(active ? palette.accent : palette.panel)
                .clipShape(RoundedRectangle(cornerRadius: 7))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func settingValueRow(_ title: L10nKey, value: String) -> some View {
        HStack {
            LocalizedLabel(title, lang: viewModel.language, size: 14, weight: .medium)
                .foregroundStyle(palette.ink)
            Spacer()
            Text(value)
                .font(.system(size: 12))
                .foregroundStyle(palette.muted)
            EndfieldIcon(.right, size: 13, color: palette.faint)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .frame(minHeight: 48)
        .contentShape(Rectangle())
    }

    private func dataRow(icon: EndfieldIconName, title: L10nKey, rightText: String) -> some View {
        HStack(spacing: 10) {
            EndfieldIcon(icon, size: 17, color: palette.muted)
            LocalizedLabel(title, lang: viewModel.language, size: 14, weight: .medium)
                .foregroundStyle(palette.ink)
            Spacer()
            Text(rightText)
                .font(.system(size: 12))
                .foregroundStyle(palette.muted)
            EndfieldIcon(.right, size: 13, color: palette.faint)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .frame(minHeight: 48)
        .contentShape(Rectangle())
    }
}

private struct AuditLogSheetView: View {
    @Bindable var viewModel: VaultViewModel
    @Environment(\.palette) private var palette
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Group {
                if viewModel.payload.auditLogs.isEmpty {
                    VStack(spacing: 12) {
                        EndfieldIcon(.safe, size: 28, color: palette.faint)
                        Text("暂无本地操作日志")
                            .font(.system(size: 14))
                            .foregroundStyle(palette.muted)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    List {
                        ForEach(viewModel.payload.auditLogs) { log in
                            HStack {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(log.actionCode)
                                        .font(EndfieldTypography.mono(size: 12, weight: .bold))
                                        .foregroundStyle(palette.marker)
                                    Text(log.detail)
                                        .font(.system(size: 13))
                                        .foregroundStyle(palette.ink)
                                }
                                Spacer()
                                Text(log.timestamp.formatted(date: .omitted, time: .standard))
                                    .font(EndfieldTypography.mono(size: 11))
                                    .foregroundStyle(palette.muted)
                            }
                            .padding(.vertical, 6)
                            .listRowBackground(palette.panel)
                        }
                    }
                    .scrollContentBackground(.hidden)
                }
            }
            .background(palette.bg.ignoresSafeArea())
            .navigationTitle("本地操作日志（最近 200 条）")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("关闭") { dismiss() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("清理") {
                        viewModel.clearAuditLogs()
                    }
                    .foregroundStyle(palette.danger)
                    .disabled(viewModel.payload.auditLogs.isEmpty)
                }
            }
        }
    }
}

private struct AboutSheetView: View {
    @Bindable var viewModel: VaultViewModel
    @Environment(\.palette) private var palette
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    VStack(spacing: 10) {
                        EndfieldIcon(.crystal, size: 36, color: palette.volt)
                            .padding(16)
                            .background(palette.panel)
                            .overlay(RoundedRectangle(cornerRadius: 18).stroke(palette.volt, lineWidth: 1.5))
                            .clipShape(RoundedRectangle(cornerRadius: 18))

                        Text("ProtoOrigin")
                            .font(.system(size: 22, weight: .bold))
                            .foregroundStyle(palette.ink)

                        Text("协议源石 · 离线优先个人密钥库")
                            .font(.system(size: 13))
                            .foregroundStyle(palette.muted)

                        TerraScriptText(text: "PROTOCOL-ORIGINIUM", size: 12, tracking: 1.4, color: palette.muted)
                    }
                    .padding(.top, 12)

                    VStack(spacing: 0) {
                        infoRow("当前版本", "v0.3.4 (iOS)")
                        Divider().overlay(palette.line)
                        infoRow("本地加密", "ChaCha20-Poly1305")
                        Divider().overlay(palette.line)
                        infoRow("开源协议", "MIT License")
                        Divider().overlay(palette.line)
                        infoRow("终末地字体", "EndfieldByButan (CC BY-NC 4.0)")
                    }
                    .background(palette.panel)
                    .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.line, lineWidth: 1))
                    .clipShape(RoundedRectangle(cornerRadius: 12))

                    Button {
                        dismiss()
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
                            viewModel.showAuditLogSheet = true
                        }
                    } label: {
                        HStack {
                            EndfieldIcon(.safe, size: 16, color: palette.marker)
                            Text("查看本地操作日志（\(viewModel.payload.auditLogs.count) 条）")
                                .font(.system(size: 14, weight: .medium))
                                .foregroundStyle(palette.ink)
                            Spacer()
                            EndfieldIcon(.right, size: 13, color: palette.faint)
                        }
                        .padding(.horizontal, 14)
                        .frame(minHeight: 48)
                        .background(palette.panel)
                        .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.line, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
                .padding(16)
            }
            .background(palette.bg.ignoresSafeArea())
            .navigationTitle("关于 ProtoOrigin")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }

    private func infoRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(palette.muted)
            Spacer()
            Text(value)
                .font(EndfieldTypography.mono(size: 12))
                .foregroundStyle(palette.ink)
        }
        .padding(.horizontal, 14)
        .frame(minHeight: 48)
    }
}
