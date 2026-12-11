import SwiftUI

/// 动态 16 类模板表单编辑器（支持新增与编辑）
struct ItemEditorView: View {
    @Bindable var viewModel: VaultViewModel
    let template: TemplateDefinition
    let existingEntry: VaultEntry?
    @Environment(\.palette) private var palette
    @Environment(\.dismiss) private var dismiss

    @State private var title: String = ""
    @State private var folder: String = "开发工作"
    @State private var fieldValues: [String: String] = [:]
    @State private var notes: String = ""
    @State private var revealedKeys: Set<String> = []

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    // 模板描述头
                    HStack(spacing: 10) {
                        EndfieldIcon(templateIcon: template.icon, size: 22, color: palette.marker)
                            .padding(10)
                            .background(palette.soft)
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                        VStack(alignment: .leading, spacing: 2) {
                            Text(template.localizedLabel(viewModel.language))
                                .font(.system(size: 16, weight: .bold))
                                .foregroundStyle(palette.ink)
                            Text(template.localizedDescription(viewModel.language))
                                .font(.system(size: 11))
                                .foregroundStyle(palette.muted)
                        }
                    }

                    // 名称 & 分类
                    VStack(alignment: .leading, spacing: 6) {
                        Text("条目名称 *")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(palette.muted)
                        TextField("例如：\(template.localizedExample(viewModel.language))", text: $title)
                            .font(.system(size: 14))
                            .foregroundStyle(palette.ink)
                            .padding(12)
                            .background(palette.soft)
                            .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.accent.opacity(0.65), lineWidth: 1))
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                    }

                    HStack {
                        Text("所属分类")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(palette.muted)
                        Spacer()
                        Picker("分类", selection: $folder) {
                            ForEach(viewModel.payload.folders, id: \.self) { f in
                                Text(f).tag(f)
                            }
                        }
                        .tint(palette.marker)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(palette.panel)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                    .clipShape(RoundedRectangle(cornerRadius: 10))

                    // 模板动态字段
                    ForEach(template.fields) { field in
                        let binding = Binding<String>(
                            get: { fieldValues[field.key] ?? "" },
                            set: { fieldValues[field.key] = $0 }
                        )
                        let revealed = !field.isSecret || revealedKeys.contains(field.key)

                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(field.localizedLabel(viewModel.language))
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(palette.muted)
                                Spacer()
                                if field.isSecret {
                                    Button {
                                        if revealedKeys.contains(field.key) {
                                            revealedKeys.remove(field.key)
                                        } else {
                                            revealedKeys.insert(field.key)
                                        }
                                    } label: {
                                        EndfieldIcon(revealed ? .eyeOff : .eye, size: 15, color: palette.muted)
                                    }
                                }
                            }

                            Group {
                                if field.isMultiline {
                                    TextEditor(text: binding)
                                        .frame(minHeight: 84)
                                        .scrollContentBackground(.hidden)
                                } else if !revealed {
                                    SecureField(field.localizedPlaceholder(viewModel.language), text: binding)
                                } else {
                                    TextField(field.localizedPlaceholder(viewModel.language), text: binding)
                                }
                            }
                            .font(field.isMonospace ? EndfieldTypography.mono(size: 13) : .system(size: 14))
                            .foregroundStyle(palette.ink)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .padding(11)
                            .background(palette.soft)
                            .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                        }
                    }

                    // 附加备注
                    VStack(alignment: .leading, spacing: 6) {
                        Text("附加信息 / 备注")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(palette.muted)
                        TextField("可选备注", text: $notes, axis: .vertical)
                            .font(.system(size: 13))
                            .foregroundStyle(palette.ink)
                            .lineLimit(2...4)
                            .padding(11)
                            .background(palette.soft)
                            .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                    }
                }
                .padding(16)
            }
            .background(palette.bg.ignoresSafeArea())
            .navigationTitle(existingEntry == nil ? "新建条目" : "编辑条目")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button(L10n.text(.cancel, lang: viewModel.language)) { dismiss() }
                        .foregroundStyle(palette.muted)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button(L10n.text(.save, lang: viewModel.language)) {
                        saveItem()
                    }
                    .font(.system(size: 14, weight: .bold))
                    .foregroundStyle(palette.marker)
                    .disabled(title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .onAppear {
                if let existingEntry {
                    title = existingEntry.title
                    folder = existingEntry.folder
                    fieldValues = existingEntry.fields
                    notes = existingEntry.notes
                } else {
                    folder = viewModel.payload.folders.first ?? "开发工作"
                }
            }
        }
    }

    private func saveItem() {
        let trimmedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedTitle.isEmpty else { return }

        let totpCandidate = template.id == "totp" ? fieldValues["seed"] : fieldValues["totp"]
        let entry = VaultEntry(
            id: existingEntry?.id ?? UUID(),
            templateId: template.id,
            title: trimmedTitle,
            folder: folder,
            fields: fieldValues,
            notes: notes,
            totpSecret: (totpCandidate?.isEmpty == false) ? totpCandidate : existingEntry?.totpSecret,
            mcpClientLabel: existingEntry?.mcpClientLabel,
            mcpRemainingMinutes: existingEntry?.mcpRemainingMinutes,
            updatedAt: Date(),
            deletedAt: nil
        )
        viewModel.upsertEntry(entry)
        dismiss()
    }
}
