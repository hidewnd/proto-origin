import SwiftUI

/// Screen 02 · 全部条目（实时 TOTP 倒计时 + 分类胶囊 + 快速复制）
struct VaultHomeView: View {
    @Bindable var viewModel: VaultViewModel
    @Environment(\.palette) private var palette
    @State private var selectedEntry: VaultEntry?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    // 顶部保险库状态栏 + 锁定 / 新建按钮
                    HStack {
                        HStack(spacing: 6) {
                            Circle().fill(palette.ok).frame(width: 7, height: 7)
                            LocalizedLabel(raw: "\(viewModel.payload.vaultName) · 已解锁", lang: viewModel.language, size: 12, weight: .medium)
                                .foregroundStyle(palette.ink)
                            EndfieldIcon(.down, size: 12, color: palette.muted)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(palette.panel)
                        .overlay(Capsule().stroke(palette.line, lineWidth: 1))
                        .clipShape(Capsule())

                        Spacer()

                        Button {
                            viewModel.lockVault()
                        } label: {
                            EndfieldIcon(.lock, size: 16, color: palette.muted)
                                .padding(9)
                                .background(palette.panel)
                                .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                                .clipShape(RoundedRectangle(cornerRadius: 10))
                        }

                        Button {
                            viewModel.editingExistingEntry = nil
                            viewModel.showTemplatePicker = true
                        } label: {
                            EndfieldIcon(.plus, size: 16, color: palette.onAccent, lineWidth: 2.2)
                                .padding(9)
                                .background(palette.accent)
                                .clipShape(RoundedRectangle(cornerRadius: 10))
                        }
                    }

                    // 终末地泰拉语眉标 + 主标题与频谱微条
                    EndfieldEyebrow(terraToken: "VAULT", suffix: "ALL ITEMS")

                    HStack(spacing: 10) {
                        EndfieldSpectrumBar(height: 24)
                        LocalizedLabel(.allItems, lang: viewModel.language, size: 26, weight: .bold)
                            .foregroundStyle(palette.ink)
                        Text("\(viewModel.activeEntries.count)")
                            .font(EndfieldTypography.mono(size: 12, weight: .bold))
                            .foregroundStyle(palette.muted)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2)
                            .background(palette.soft)
                            .overlay(Capsule().stroke(palette.line, lineWidth: 1))
                            .clipShape(Capsule())
                    }

                    // 搜索框
                    HStack(spacing: 8) {
                        EndfieldIcon(.search, size: 16, color: palette.faint)
                        TextField(L10n.text(.searchPlaceholder, lang: viewModel.language), text: $viewModel.searchText)
                            .font(.system(size: 13))
                            .foregroundStyle(palette.ink)
                            .textInputAutocapitalization(.never)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 10)
                    .background(palette.soft)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                    .clipShape(RoundedRectangle(cornerRadius: 10))

                    // 分类过滤胶囊
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            filterChip(title: L10n.text(.filterAll, lang: viewModel.language), active: viewModel.selectedGroupFilter == nil && viewModel.selectedFolderFilter == nil) {
                                viewModel.selectedGroupFilter = nil
                                viewModel.selectedFolderFilter = nil
                            }
                            filterChip(title: L10n.text(.groupAccount, lang: viewModel.language), active: viewModel.selectedGroupFilter == .account) {
                                viewModel.selectedFolderFilter = nil
                                viewModel.selectedGroupFilter = .account
                            }
                            filterChip(title: L10n.text(.groupConnection, lang: viewModel.language), active: viewModel.selectedGroupFilter == .developer) {
                                viewModel.selectedFolderFilter = nil
                                viewModel.selectedGroupFilter = .developer
                            }
                            filterChip(title: L10n.text(.groupIdentity, lang: viewModel.language), active: viewModel.selectedGroupFilter == .personal) {
                                viewModel.selectedFolderFilter = nil
                                viewModel.selectedGroupFilter = .personal
                            }
                        }
                    }

                    // 实时 TOTP + 常用条目列表
                    TimelineView(.periodic(from: .now, by: 1)) { ctx in
                        let totpAndDev = viewModel.filteredEntries.filter {
                            let g = viewModel.template(for: $0.templateId)?.group
                            return g == .account || g == .developer
                        }
                        let others = viewModel.filteredEntries.filter {
                            let g = viewModel.template(for: $0.templateId)?.group
                            return g != .account && g != .developer
                        }

                        VStack(alignment: .leading, spacing: 10) {
                            if viewModel.filteredEntries.isEmpty {
                                VStack(spacing: 12) {
                                    EndfieldIcon(.all, size: 28, color: palette.faint)
                                    Text(viewModel.activeEntries.isEmpty ? "暂无密钥条目" : "未找到匹配条目")
                                        .font(.system(size: 15, weight: .medium))
                                        .foregroundStyle(palette.ink)
                                    Text(viewModel.activeEntries.isEmpty ? "点击右上角 + 或下方按钮创建第一条本地加密凭据" : "请尝试调整搜索词或分类筛选")
                                        .font(.system(size: 12))
                                        .foregroundStyle(palette.muted)
                                        .multilineTextAlignment(.center)
                                    if viewModel.activeEntries.isEmpty {
                                        Button {
                                            viewModel.editingExistingEntry = nil
                                            viewModel.showTemplatePicker = true
                                        } label: {
                                            HStack(spacing: 6) {
                                                EndfieldIcon(.plus, size: 14, color: palette.onAccent, lineWidth: 2.2)
                                                Text("新建第一个条目")
                                                    .font(.system(size: 13, weight: .bold))
                                                    .foregroundStyle(palette.onAccent)
                                            }
                                            .padding(.horizontal, 16)
                                            .padding(.vertical, 10)
                                            .background(palette.accent)
                                            .clipShape(RoundedRectangle(cornerRadius: 10))
                                        }
                                        .buttonStyle(.plain)
                                        .padding(.top, 4)
                                    }
                                }
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 32)
                                .padding(.horizontal, 16)
                                .background(palette.panel)
                                .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.line, lineWidth: 1))
                                .clipShape(RoundedRectangle(cornerRadius: 14))
                            }

                            if !totpAndDev.isEmpty {
                                LocalizedLabel(.frequentAndAuth, lang: viewModel.language, size: 11, weight: .bold)
                                    .foregroundStyle(palette.faint)
                                ForEach(totpAndDev) { entry in
                                    entryRow(entry, now: ctx.date)
                                }
                            }

                            if !others.isEmpty {
                                LocalizedLabel(.infraAndIdentity, lang: viewModel.language, size: 11, weight: .bold)
                                    .foregroundStyle(palette.faint)
                                    .padding(.top, 4)
                                ForEach(others) { entry in
                                    entryRow(entry, now: ctx.date)
                                }
                            }
                        }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
                .padding(.bottom, 20)
            }
            .background(palette.bg.ignoresSafeArea())
            .navigationDestination(item: $selectedEntry) { entry in
                ItemDetailView(viewModel: viewModel, entryId: entry.id)
                    .environment(\.palette, palette)
            }
        }
    }

    private func filterChip(title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 12, weight: active ? .bold : .medium))
                .foregroundStyle(active ? palette.onAccent : palette.muted)
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(active ? palette.accent : palette.panel)
                .overlay(Capsule().stroke(active ? Color.clear : palette.line, lineWidth: 1))
                .clipShape(Capsule())
        }
    }

    private func entryRow(_ entry: VaultEntry, now: Date) -> some View {
        let tpl = viewModel.template(for: entry.templateId)
        let totp = entry.totpSecret.flatMap { TOTPGenerator.generate(secretInput: $0, now: now) }

        return Button {
            selectedEntry = entry
        } label: {
            HStack(spacing: 10) {
                EndfieldIcon(templateIcon: tpl?.icon ?? "custom", size: 18, color: palette.isDark ? (totp != nil ? palette.volt : palette.accent) : palette.ink)
                    .padding(9)
                    .background(palette.soft)
                    .clipShape(RoundedRectangle(cornerRadius: 10))

                VStack(alignment: .leading, spacing: 2) {
                    Text(entry.title)
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(palette.ink)
                        .lineLimit(1)
                    Text("\(tpl?.localizedLabel(viewModel.language) ?? entry.templateId) · \(entry.folder)")
                        .font(.system(size: 11))
                        .foregroundStyle(palette.muted)
                        .lineLimit(1)
                }

                Spacer()

                if let totp {
                    Button {
                        viewModel.clipboard.copySecret(totp.code, label: entry.title, clearAfterSeconds: viewModel.payload.clipboardClearSeconds)
                        viewModel.showToast("已复制动态码 · \(viewModel.payload.clipboardClearSeconds)s 后自动清空")
                    } label: {
                        VStack(alignment: .trailing, spacing: 1) {
                            Text(totp.formatted)
                                .font(EndfieldTypography.mono(size: 15, weight: .bold))
                                .foregroundStyle(palette.marker)
                            Text("\(totp.remainingSeconds)s")
                                .font(EndfieldTypography.mono(size: 10, weight: .medium))
                                .foregroundStyle(palette.ok)
                        }
                    }
                } else {
                    Button {
                        let firstVal = entry.fields.values.first ?? entry.title
                        viewModel.clipboard.copySecret(firstVal, label: entry.title, clearAfterSeconds: viewModel.payload.clipboardClearSeconds)
                        viewModel.showToast("已复制 · \(viewModel.payload.clipboardClearSeconds)s 后自动清空")
                    } label: {
                        EndfieldIcon(.copy, size: 16, color: palette.muted)
                            .padding(6)
                    }
                }
            }
            .padding(12)
            .background(palette.panel)
            .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.line, lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: 12))
        }
    }
}
