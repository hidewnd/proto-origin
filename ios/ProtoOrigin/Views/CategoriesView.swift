import SwiftUI

/// 分类文件夹与回收站管理视图
struct CategoriesView: View {
    @Bindable var viewModel: VaultViewModel
    @Environment(\.palette) private var palette

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                EndfieldEyebrow(terraToken: "VAULT", suffix: "FOLDERS & TRASH")

                HStack(spacing: 10) {
                    EndfieldSpectrumBar(height: 24)
                    LocalizedLabel(.tabCategories, lang: viewModel.language, size: 26, weight: .bold)
                        .foregroundStyle(palette.ink)
                }

                // 文件夹列表
                VStack(spacing: 0) {
                    ForEach(Array(viewModel.payload.folders.enumerated()), id: \.element) { idx, folder in
                        let count = viewModel.activeEntries.filter { $0.folder == folder }.count
                        Button {
                            viewModel.selectedGroupFilter = nil
                            viewModel.selectedFolderFilter = folder
                            viewModel.selectedTab = .items
                        } label: {
                            HStack(spacing: 10) {
                                EndfieldIcon(.folder, size: 17, color: palette.marker)
                                Text(folder)
                                    .font(.system(size: 14, weight: .medium))
                                    .foregroundStyle(palette.ink)
                                Spacer()
                                Text("\(count)")
                                    .font(EndfieldTypography.mono(size: 12))
                                    .foregroundStyle(palette.muted)
                                EndfieldIcon(.right, size: 13, color: palette.faint)
                            }
                            .padding(.horizontal, 14)
                            .padding(.vertical, 13)
                            .frame(minHeight: 48)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        if idx < viewModel.payload.folders.count - 1 {
                            Divider().overlay(palette.line)
                        }
                    }
                }
                .background(palette.panel)
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.line, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: 12))

                // 回收站
                HStack {
                    LocalizedLabel(.trash, lang: viewModel.language, size: 12, weight: .bold)
                        .foregroundStyle(palette.faint)
                    Spacer()
                    Text("\(viewModel.trashedEntries.count) 项 · \(viewModel.payload.trashRetentionDays) 天保留")
                        .font(.system(size: 11))
                        .foregroundStyle(palette.muted)
                }
                .padding(.top, 4)

                if viewModel.trashedEntries.isEmpty {
                    HStack(spacing: 10) {
                        EndfieldIcon(.trash, size: 16, color: palette.faint)
                        Text("回收站为空")
                            .font(.system(size: 13))
                            .foregroundStyle(palette.muted)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(14)
                    .background(palette.panel)
                    .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.line, lineWidth: 1))
                    .clipShape(RoundedRectangle(cornerRadius: 12))
                } else {
                    ForEach(viewModel.trashedEntries) { entry in
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(entry.title)
                                    .font(.system(size: 14, weight: .medium))
                                    .foregroundStyle(palette.ink)
                                Text(entry.folder)
                                    .font(.system(size: 11))
                                    .foregroundStyle(palette.muted)
                            }
                            Spacer()
                            Button("还原") {
                                viewModel.restoreFromTrash(entry)
                            }
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(palette.ok)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(palette.okBg)
                            .clipShape(RoundedRectangle(cornerRadius: 6))

                            Button("彻底删除") {
                                viewModel.purgeFromTrash(entry)
                            }
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(palette.danger)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(palette.dangerBg)
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                        }
                        .padding(12)
                        .background(palette.panel)
                        .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.line, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, 20)
        }
        .background(palette.bg.ignoresSafeArea())
    }
}
