import SwiftUI

/// Screen 05 · 设备与多端联动（个人加密中继 + 待审批请求 + 双向联动开关 + 指纹列表）
struct DevicesSyncView: View {
    @Bindable var viewModel: VaultViewModel
    @Environment(\.palette) private var palette
    @State private var showPairSheet = false
    @State private var relayInput: String = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 11) {
                EndfieldEyebrow(terraToken: "SYNC", suffix: "RELAY")

                HStack {
                    HStack(spacing: 10) {
                        EndfieldSpectrumBar(height: 22)
                        LocalizedLabel(.devicesAndLinkage, lang: viewModel.language, size: 25, weight: .bold)
                            .foregroundStyle(palette.ink)
                    }
                    Spacer()
                    Button {
                        showPairSheet = true
                    } label: {
                        HStack(spacing: 5) {
                            EndfieldIcon(.plus, size: 13, color: palette.onAccent, lineWidth: 2.2)
                            LocalizedLabel(.pairDevice, lang: viewModel.language, size: 12, weight: .bold)
                                .foregroundStyle(palette.onAccent)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(palette.accent)
                        .clipShape(Capsule())
                    }
                }

                // 个人加密中继状态卡
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        LocalizedLabel(.personalRelay, lang: viewModel.language, size: 14, weight: .bold)
                            .foregroundStyle(palette.ink)
                        Spacer()
                        let hasRelay = !viewModel.payload.relayEndpoint.isEmpty
                        let badgeStyle: (dot: Color, text: String, fg: Color, bg: Color, border: Color) = {
                            if !hasRelay {
                                return (palette.faint, "未绑定", palette.muted, palette.soft, palette.line)
                            }
                            switch viewModel.relayReachable {
                            case true:
                                return (palette.ok, L10n.text(.connected, lang: viewModel.language), palette.ok, palette.okBg, palette.ok)
                            case false:
                                return (palette.danger, "连接失败", palette.danger, palette.dangerBg, palette.danger)
                            case nil:
                                return (palette.warn, "待验证", palette.muted, palette.soft, palette.line)
                            }
                        }()
                        HStack(spacing: 5) {
                            Circle().fill(badgeStyle.dot).frame(width: 6, height: 6)
                            Text(badgeStyle.text)
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(badgeStyle.fg)
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 3)
                        .background(badgeStyle.bg)
                        .overlay(Capsule().stroke(badgeStyle.border, lineWidth: 0.75))
                        .clipShape(Capsule())
                    }

                    if viewModel.payload.relayEndpoint.isEmpty {
                        HStack(spacing: 8) {
                            TextField("输入个人中继 HTTPS 地址", text: $relayInput)
                                .font(EndfieldTypography.mono(size: 12))
                                .foregroundStyle(palette.ink)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .padding(.horizontal, 10)
                                .padding(.vertical, 9)
                                .background(palette.soft)
                                .overlay(RoundedRectangle(cornerRadius: 8).stroke(palette.line, lineWidth: 1))
                                .clipShape(RoundedRectangle(cornerRadius: 8))

                            Button {
                                viewModel.updateRelayEndpoint(relayInput)
                                Task { await viewModel.triggerSyncNow() }
                            } label: {
                                Text("绑定")
                                    .font(.system(size: 12, weight: .bold))
                                    .foregroundStyle(palette.onAccent)
                                    .padding(.horizontal, 14)
                                    .padding(.vertical, 9)
                                    .background(palette.accent)
                                    .clipShape(RoundedRectangle(cornerRadius: 8))
                            }
                            .buttonStyle(.plain)
                            .disabled(relayInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                    } else {
                        HStack {
                            Text("\(viewModel.payload.relayEndpoint) · \(viewModel.activeEntries.count) 条已对齐")
                                .font(EndfieldTypography.mono(size: 11))
                                .foregroundStyle(palette.muted)
                                .lineLimit(1)
                            Spacer()
                            Button {
                                Task { await viewModel.triggerSyncNow() }
                            } label: {
                                HStack(spacing: 4) {
                                    EndfieldIcon(.sync, size: 12, color: palette.marker)
                                    LocalizedLabel(.syncNow, lang: viewModel.language, size: 11, weight: .medium)
                                        .foregroundStyle(palette.ink)
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .background(palette.soft)
                                .overlay(RoundedRectangle(cornerRadius: 7).stroke(palette.line, lineWidth: 1))
                                .clipShape(RoundedRectangle(cornerRadius: 7))
                            }
                            .buttonStyle(.plain)
                        }

                        if let detail = viewModel.relayStatusDetail {
                            Text(detail)
                                .font(.system(size: 11))
                                .foregroundStyle(palette.danger)
                        }
                    }
                }
                .padding(14)
                .background(palette.panel)
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.line, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: 12))

                // 等待桌面端批准配对横幅
                if viewModel.payload.activePairing != nil && viewModel.payload.syncSession == nil {
                    HStack(spacing: 10) {
                        ProgressView().tint(palette.accent)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("正在等待授权端批准配对")
                                .font(.system(size: 13, weight: .bold))
                                .foregroundStyle(palette.ink)
                            Text("请在桌面端「添加新终端」核对指纹并批准")
                                .font(.system(size: 11))
                                .foregroundStyle(palette.muted)
                        }
                        Spacer()
                        Button("检查") {
                            Task { _ = await viewModel.pollActivePairing() }
                        }
                        .font(.system(size: 12, weight: .bold))
                        .foregroundStyle(palette.onAccent)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(palette.accent)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .buttonStyle(.plain)
                    }
                    .padding(12)
                    .background(palette.panel)
                    .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.accent, lineWidth: 1))
                    .clipShape(RoundedRectangle(cornerRadius: 12))
                }

                // 待审批多端请求（简明 批准 / 拒绝）
                ForEach(viewModel.payload.pendingApprovals) { req in
                    VStack(alignment: .leading, spacing: 9) {
                        HStack {
                            HStack(spacing: 6) {
                                EndfieldIcon(.faceid, size: 14, color: palette.marker)
                                LocalizedLabel(.pendingApproval, lang: viewModel.language, size: 12, weight: .bold)
                                    .foregroundStyle(palette.marker)
                            }
                            Spacer()
                            Text(req.sourceDevice)
                                .font(.system(size: 11))
                                .foregroundStyle(palette.muted)
                        }

                        Text(req.summary)
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(palette.ink)

                        HStack(spacing: 8) {
                            Button {
                                Task {
                                    if viewModel.bioAuth.canEvaluateBiometrics() {
                                        try? await viewModel.bioAuth.evaluateFaceID(reason: "批准跨端授权请求")
                                    }
                                    viewModel.resolveApproval(req, approved: true)
                                }
                            } label: {
                                LocalizedLabel(.approve, lang: viewModel.language, size: 12, weight: .bold)
                                    .foregroundStyle(palette.onAccent)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 8)
                                    .background(palette.accent)
                                    .clipShape(RoundedRectangle(cornerRadius: 8))
                            }

                            Button {
                                viewModel.resolveApproval(req, approved: false)
                            } label: {
                                LocalizedLabel(.deny, lang: viewModel.language, size: 12, weight: .medium)
                                    .foregroundStyle(palette.danger)
                                    .padding(.horizontal, 16)
                                    .padding(.vertical, 8)
                                    .background(palette.dangerBg)
                                    .clipShape(RoundedRectangle(cornerRadius: 8))
                            }
                        }
                    }
                    .padding(13)
                    .background(palette.panel)
                    .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.accent, lineWidth: 1.25))
                    .clipShape(RoundedRectangle(cornerRadius: 14))
                }

                // 多端联动能力开关
                LocalizedLabel(.linkageCapabilities, lang: viewModel.language, size: 11, weight: .bold)
                    .foregroundStyle(palette.faint)

                VStack(spacing: 0) {
                    Toggle(isOn: Binding(
                        get: { viewModel.payload.pushContinuityEnabled },
                        set: { newVal in
                            var p = viewModel.payload
                            p.pushContinuityEnabled = newVal
                            // 通过 ViewModel 持久化
                            updateContinuity(push: newVal, remote: p.remoteApprovalEnabled)
                        }
                    )) {
                        LocalizedLabel(.crossDevicePush, lang: viewModel.language, size: 12, weight: .medium)
                            .foregroundStyle(palette.ink)
                    }
                    .tint(palette.accent)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 12)
                    .frame(minHeight: 48)

                    Divider().overlay(palette.line)

                    Toggle(isOn: Binding(
                        get: { viewModel.payload.remoteApprovalEnabled },
                        set: { newVal in
                            updateContinuity(push: viewModel.payload.pushContinuityEnabled, remote: newVal)
                        }
                    )) {
                        LocalizedLabel(.remoteApproval, lang: viewModel.language, size: 12, weight: .medium)
                            .foregroundStyle(palette.ink)
                    }
                    .tint(palette.accent)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 12)
                    .frame(minHeight: 48)
                }
                .background(palette.panel)
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.line, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: 12))

                // 已联动设备列表
                LocalizedLabel(raw: "\(L10n.text(.linkedDevices, lang: viewModel.language)) (\(viewModel.payload.devices.count))", lang: viewModel.language, size: 11, weight: .bold)
                    .foregroundStyle(palette.faint)

                ForEach(viewModel.payload.devices) { dev in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            HStack(spacing: 8) {
                                Text(dev.name)
                                    .font(.system(size: 13, weight: .bold))
                                    .foregroundStyle(palette.ink)
                                Text(dev.role)
                                    .font(.system(size: 10, weight: .medium))
                                    .foregroundStyle(dev.isCurrentDevice ? palette.marker : palette.muted)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(dev.isCurrentDevice ? palette.selected : palette.soft)
                                    .clipShape(Capsule())
                            }
                            Spacer()
                            if !dev.isCurrentDevice {
                                Button {
                                    viewModel.revokeDevice(dev)
                                } label: {
                                    LocalizedLabel(.revoke, lang: viewModel.language, size: 11, weight: .medium)
                                        .foregroundStyle(palette.danger)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(palette.dangerBg)
                                        .clipShape(RoundedRectangle(cornerRadius: 6))
                                }
                            }
                        }

                        HStack {
                            Text("指纹 \(RelaySyncService.compactFingerprint(dev.fingerprint))")
                                .font(EndfieldTypography.mono(size: 11))
                                .foregroundStyle(palette.muted)
                            Spacer()
                            Text(dev.lastSeenLabel)
                                .font(.system(size: 11))
                                .foregroundStyle(palette.faint)
                        }
                    }
                    .padding(12)
                    .background(palette.panel)
                    .overlay(RoundedRectangle(cornerRadius: 12).stroke(dev.isCurrentDevice ? palette.accent : palette.line, lineWidth: 1))
                    .clipShape(RoundedRectangle(cornerRadius: 12))
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 10)
            .padding(.bottom, 20)
        }
        .background(palette.bg.ignoresSafeArea())
        .sheet(isPresented: $showPairSheet) {
            PairingSheetView(viewModel: viewModel)
                .environment(\.palette, palette)
        }
        .alert(
            "信任局域网自签名证书",
            isPresented: Binding(
                get: { viewModel.pendingUntrustedCert != nil },
                set: { if !$0 { viewModel.pendingUntrustedCert = nil } }
            )
        ) {
            Button("信任并钉扎") {
                if let cert = viewModel.pendingUntrustedCert {
                    Task { await viewModel.trustRelayCertificate(sha256: cert.sha256) }
                }
            }
            Button("取消", role: .cancel) {
                viewModel.pendingUntrustedCert = nil
            }
        } message: {
            if let cert = viewModel.pendingUntrustedCert {
                Text("中继主机 \(cert.host) 使用了未在系统受信任根列表内的自签名证书。\n\nSHA-256 指纹：\n\(RelaySyncService.formatFingerprintBlocks(cert.sha256))\n\n确认这是你部署的个人中继后可钉扎信任。")
            }
        }
    }

    private func updateContinuity(push: Bool, remote: Bool) {
        viewModel.setContinuity(push: push, remote: remote)
    }
}
