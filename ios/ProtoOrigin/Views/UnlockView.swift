import SwiftUI

/// Screen 01 · 无感解锁 / 首次建库（无演示假数据）
struct UnlockView: View {
    @Bindable var viewModel: VaultViewModel
    @Environment(\.palette) private var palette
    @State private var newVaultName: String = "主保险库"
    @State private var setupPassword: String = ""
    @State private var confirmPassword: String = ""

    var body: some View {
        ZStack {
            palette.bg.ignoresSafeArea()

            // 低透明度终末地泰拉语背景水印 (.ef-watermark.ef-script)
            TerraScriptText(text: "ENDFIELD", size: 28, tracking: 3.5, color: palette.ink.opacity(0.055))
                .offset(y: 44)
                .allowsHitTesting(false)

            VStack(spacing: 0) {
                if !viewModel.needsInitialSetup {
                    // 顶部保险库状态 + 无感 Face ID 识别提示
                    HStack {
                        HStack(spacing: 6) {
                            Circle()
                                .fill(palette.accent)
                                .frame(width: 7, height: 7)
                            LocalizedLabel(raw: "\(viewModel.payload.vaultName) · 本地加密", lang: viewModel.language, size: 12, weight: .medium)
                                .foregroundStyle(palette.ink)
                            EndfieldIcon(.down, size: 12, color: palette.muted)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(palette.panel)
                        .overlay(Capsule().stroke(palette.line, lineWidth: 1))
                        .clipShape(Capsule())

                        Spacer()

                        Button {
                            Task { await viewModel.triggerAutoFaceIDUnlock() }
                        } label: {
                            HStack(spacing: 6) {
                                EndfieldIcon(.faceid, size: 14, color: palette.volt)
                                LocalizedLabel(.unlockHint, lang: viewModel.language, size: 11, weight: .medium)
                                    .foregroundStyle(palette.volt)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                            .background(Color.black)
                            .overlay(Capsule().stroke(palette.volt.opacity(0.8), lineWidth: 1))
                            .clipShape(Capsule())
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, 20)
                    .padding(.top, 12)
                }

                Spacer()

                // 品牌晶石徽章 + 终末地泰拉语副标
                VStack(spacing: 10) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 24)
                            .stroke(palette.volt.opacity(0.32), lineWidth: 1)
                            .frame(width: 88, height: 88)
                        RoundedRectangle(cornerRadius: 20)
                            .fill(palette.panel)
                            .overlay(RoundedRectangle(cornerRadius: 20).stroke(palette.volt, lineWidth: 1.5))
                            .frame(width: 74, height: 74)
                        EndfieldIcon(.crystal, size: 38, color: palette.volt)
                    }

                    Text("ProtoOrigin")
                        .font(.system(size: 28, weight: .bold))
                        .foregroundStyle(palette.ink)

                    Text("协议源石")
                        .font(.system(size: 13, weight: .regular))
                        .foregroundStyle(palette.muted)

                    TerraScriptText(text: "PROTOCOL-ORIGINIUM", size: 12, tracking: 1.4, color: palette.muted.opacity(0.8))
                }

                Spacer().frame(height: 24)

                if viewModel.needsInitialSetup {
                    // 首次使用：创建本地加密保险库
                    VStack(spacing: 12) {
                        TextField("保险库名称（默认：主保险库）", text: $newVaultName)
                            .font(.system(size: 14))
                            .foregroundStyle(palette.ink)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 12)
                            .background(palette.soft)
                            .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                            .clipShape(RoundedRectangle(cornerRadius: 10))

                        SecureField("设置主密码（至少 4 位）", text: $setupPassword)
                            .font(.system(size: 14))
                            .foregroundStyle(palette.ink)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .padding(.horizontal, 14)
                            .padding(.vertical, 12)
                            .background(palette.soft)
                            .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                            .clipShape(RoundedRectangle(cornerRadius: 10))

                        SecureField("确认主密码", text: $confirmPassword)
                            .font(.system(size: 14))
                            .foregroundStyle(palette.ink)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .padding(.horizontal, 14)
                            .padding(.vertical, 12)
                            .background(palette.soft)
                            .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                            .clipShape(RoundedRectangle(cornerRadius: 10))

                        if let err = viewModel.authError {
                            Text(err)
                                .font(.system(size: 11))
                                .foregroundStyle(palette.danger)
                        }

                        Button {
                            guard setupPassword == confirmPassword else {
                                viewModel.authError = "两次输入的主密码不一致"
                                return
                            }
                            viewModel.createInitialVault(masterPassword: setupPassword, vaultName: newVaultName)
                        } label: {
                            Text("创建本地加密保险库")
                                .font(.system(size: 15, weight: .bold))
                                .foregroundStyle(palette.onAccent)
                                .frame(maxWidth: .infinity, minHeight: 48)
                                .background(palette.accent)
                                .clipShape(RoundedRectangle(cornerRadius: 10))
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(16)
                    .background(palette.panel)
                    .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.outline, lineWidth: 1))
                    .clipShape(RoundedRectangle(cornerRadius: 14))
                    .padding(.horizontal, 20)
                } else {
                    // 多端联动待审批卡（仅真实收到请求时显示）
                    if let pending = viewModel.payload.pendingApprovals.first {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                HStack(spacing: 6) {
                                    EndfieldIcon(.sync, size: 14, color: palette.marker)
                                    LocalizedLabel(.pendingApproval, lang: viewModel.language, size: 12, weight: .bold)
                                        .foregroundStyle(palette.marker)
                                }
                                Spacer()
                                Text(pending.sourceDevice)
                                    .font(.system(size: 10, weight: .medium))
                                    .foregroundStyle(palette.marker)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 2)
                                    .background(palette.selected)
                                    .clipShape(Capsule())
                            }
                            Text(pending.summary)
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(palette.ink)
                        }
                        .padding(14)
                        .background(palette.panel)
                        .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.accent, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 14))
                        .padding(.horizontal, 20)
                    }

                    Spacer()

                    // 低摩擦主密码兜底区
                    VStack(spacing: 12) {
                        HStack(spacing: 8) {
                            Group {
                                if viewModel.showMasterPassword {
                                    TextField(L10n.text(.masterPasswordPlaceholder, lang: viewModel.language), text: $viewModel.masterPasswordInput)
                                } else {
                                    SecureField(L10n.text(.masterPasswordPlaceholder, lang: viewModel.language), text: $viewModel.masterPasswordInput)
                                }
                            }
                            .font(.system(size: 14))
                            .foregroundStyle(palette.ink)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .submitLabel(.go)
                            .onSubmit { viewModel.unlockWithMasterPassword() }

                            Button {
                                viewModel.showMasterPassword.toggle()
                            } label: {
                                EndfieldIcon(viewModel.showMasterPassword ? .eyeOff : .eye, size: 16, color: palette.faint)
                            }
                            .buttonStyle(.plain)

                            if !viewModel.masterPasswordInput.isEmpty {
                                Button {
                                    viewModel.unlockWithMasterPassword()
                                } label: {
                                    EndfieldIcon(.right, size: 16, color: palette.accent)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 12)
                        .frame(minHeight: 48)
                        .background(palette.soft)
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 10))

                        if let err = viewModel.authError {
                            Text(err)
                                .font(.system(size: 11))
                                .foregroundStyle(palette.danger)
                        }

                        HStack(spacing: 16) {
                            LocalizedLabel(.switchVault, lang: viewModel.language, size: 12, weight: .medium)
                                .foregroundStyle(palette.muted)
                            Text("·").foregroundStyle(palette.faint)
                            LocalizedLabel(.restoreOrJoin, lang: viewModel.language, size: 12, weight: .medium)
                                .foregroundStyle(palette.muted)
                        }
                    }
                    .padding(.horizontal, 20)
                }

                Spacer().frame(height: 22)

                // 底部终末地编号与安全说明
                VStack(spacing: 8) {
                    HStack(spacing: 7) {
                        TerraScriptText(text: "PO-01", size: 10.5, tracking: 1.1, color: palette.faint)
                        Text("//")
                            .font(EndfieldTypography.mono(size: 10, weight: .medium))
                            .foregroundStyle(palette.faint)
                        TerraScriptText(text: "ORIGINIUM", size: 10.5, tracking: 1.1, color: palette.faint)
                    }
                    LocalizedLabel(.footerSecurity, lang: viewModel.language, size: 11)
                        .foregroundStyle(palette.faint)
                        .multilineTextAlignment(.center)
                }
                .padding(.horizontal, 20)
                .padding(.bottom, 16)
            }
        }
        .onTapGesture {
            UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
        }
    }
}
