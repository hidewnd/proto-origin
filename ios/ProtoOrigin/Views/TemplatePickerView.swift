import SwiftUI

/// Screen 04 · 16 类条目模板选择器（严格加载 templates.json）
struct TemplatePickerView: View {
    @Bindable var viewModel: VaultViewModel
    @Environment(\.palette) private var palette
    @Environment(\.dismiss) private var dismiss
    @State private var query: String = ""

    private var filteredTemplates: [TemplateDefinition] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return viewModel.templates }
        return viewModel.templates.filter { tpl in
            tpl.localizedLabel(viewModel.language).lowercased().contains(q) ||
            tpl.keywords.lowercased().contains(q) ||
            tpl.id.lowercased().contains(q)
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    EndfieldEyebrow(terraToken: "TEMPLATE", suffix: "\(viewModel.templates.count) TYPES")

                    // 搜索框
                    HStack(spacing: 8) {
                        EndfieldIcon(.search, size: 16, color: palette.faint)
                        TextField(L10n.text(.searchTemplatesPlaceholder, lang: viewModel.language), text: $query)
                            .font(.system(size: 13))
                            .foregroundStyle(palette.ink)
                            .textInputAutocapitalization(.never)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 10)
                    .background(palette.soft)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                    .clipShape(RoundedRectangle(cornerRadius: 10))

                    ForEach(TemplateGroup.allCases) { group in
                        let items = filteredTemplates.filter { $0.group == group }
                        if !items.isEmpty {
                            Text(groupTitle(group))
                                .font(.system(size: 11, weight: .bold))
                                .foregroundStyle(palette.faint)
                                .padding(.top, 4)

                            LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)], spacing: 8) {
                                ForEach(items) { tpl in
                                    Button {
                                        dismiss()
                                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
                                            viewModel.editingExistingEntry = nil
                                            viewModel.editingTemplate = tpl
                                        }
                                    } label: {
                                        HStack(spacing: 8) {
                                            EndfieldIcon(templateIcon: tpl.icon, size: 16, color: palette.muted)
                                            Text(tpl.localizedLabel(viewModel.language))
                                                .font(.system(size: 12, weight: .medium))
                                                .foregroundStyle(palette.ink)
                                                .lineLimit(1)
                                            Spacer()
                                        }
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 10)
                                        .background(palette.soft)
                                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                                        .clipShape(RoundedRectangle(cornerRadius: 10))
                                    }
                                }
                            }
                        }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .background(palette.panel.ignoresSafeArea())
            .navigationTitle(L10n.text(.selectTemplate, lang: viewModel.language))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button(L10n.text(.cancel, lang: viewModel.language)) { dismiss() }
                        .foregroundStyle(palette.muted)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Text("\(viewModel.templates.count) 类")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(palette.marker)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(palette.soft)
                        .clipShape(Capsule())
                }
            }
        }
    }

    private func groupTitle(_ group: TemplateGroup) -> String {
        switch group {
        case .account: return L10n.text(.groupAccount, lang: viewModel.language)
        case .developer: return L10n.text(.groupConnection, lang: viewModel.language)
        case .personal: return L10n.text(.groupIdentity, lang: viewModel.language)
        case .records: return L10n.text(.groupOther, lang: viewModel.language)
        }
    }
}
