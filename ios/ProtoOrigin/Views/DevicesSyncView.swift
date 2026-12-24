import SwiftUI

/// Screen 05 · 设备与多端联动（个人加密中继 + 待审批请求 + 双向联动开关 + 指纹列表）
struct DevicesSyncView: View {
    @Bindable var viewModel: VaultViewModel
    @Environment(\.palette) private var palette
    @State private var showPairSheet = false
    @State private var relayInput: String = ""

    @State private var revoking: SyncDevice?
    @State private var disconnecting = false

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
                                Task { await viewModel.updateRelayEndpoint(relayInput) }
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
                            Text("\(viewModel.payload.relayEndpoint) · \(viewModel.payload.journal.dirty.count) 项待上传")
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

                        if viewModel.payload.activePairing == nil {
                            Button("断开中继", role: .destructive) { disconnecting = true }.font(.caption)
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

                ForEach(viewModel.payload.journal.conflicts.keys.sorted(), id: \.self) { id in
                    if let remote = viewModel.payload.journal.conflicts[id] {
                        ConflictView(viewModel: viewModel, remote: remote)
                    }
                }
                ForEach(viewModel.remoteGrants) { grant in
                    HStack {
                        Text(grant.summary).font(.caption).foregroundStyle(palette.ink)
                        Spacer()
                        Button(grant.paused ? "恢复" : "暂停") {
                            Task { await viewModel.manageGrant(grant, action: grant.paused ? .resume : .pause) }
                        }
                        Button("撤销", role: .destructive) { Task { await viewModel.manageGrant(grant, action: .revoke) } }
                    }
                }
                // 手动授权码沿用原确认流程，按需请求的选择按申请编号隔离。
                ForEach(viewModel.pendingApprovals) { req in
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

                        if let demand = req.demand {
                            DemandApprovalControls(viewModel: viewModel, req: req, demand: demand)
                        } else {
                            Text(req.summary)
                                .font(.system(size: 13, weight: .medium))
                                .foregroundStyle(palette.ink)

                            HStack(spacing: 8) {
                                Button {
                                    Task { await viewModel.resolveApproval(req, approved: true) }
                                } label: {
                                    LocalizedLabel(.approve, lang: viewModel.language, size: 12, weight: .bold)
                                        .foregroundStyle(palette.onAccent)
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 8)
                                        .background(palette.accent)
                                        .clipShape(RoundedRectangle(cornerRadius: 8))
                                }

                                Button {
                                    Task { await viewModel.resolveApproval(req, approved: false) }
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
                        set: { enabled in viewModel.update("CONTINUITY_PUSH") { $0.pushContinuityEnabled = enabled } }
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
                        set: { enabled in
                            if viewModel.update("CONTINUITY_APPROVAL", { $0.remoteApprovalEnabled = enabled }), !enabled {
                                viewModel.pendingApprovals = []
                                viewModel.remoteGrants = []
                            }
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
                                    revoking = dev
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
        .confirmationDialog("断开中继并保留本机条目？未上传的更改将保留在本机，重新配对时会重新比对。", isPresented: $disconnecting, titleVisibility: .visible) {
            Button("断开中继", role: .destructive) { viewModel.disconnect() }
        }
        .confirmationDialog("撤销设备", isPresented: Binding(get: { revoking != nil }, set: { if !$0 { revoking = nil } }),
                            presenting: revoking) { device in
            Button("撤销设备", role: .destructive) { Task { await viewModel.revokeDevice(device) } }
        } message: { device in
            Text("「\(device.name)」将无法继续同步，已下载的条目仍保留在该设备。")
        }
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
}

private struct DemandApprovalControls: View {
    let viewModel: VaultViewModel
    let req: PendingApproval
    let demand: DemandApproval
    @State private var minutes = 0
    @State private var scope = ""
    @State private var cooldown = 0

    var body: some View {
        let labels = ["exact": "仅相同操作", "fields": "已选字段", "metadata": "可见元数据",
                      "server": "此服务器 SSH 访问（按桌面策略）", "method": "同站点同方法", "site": "同站点全部请求"]
        Text(demand.client + " · " + demand.tool).font(.subheadline.bold())
        Text(verbatim: demand.summary).font(.system(.footnote, design: .monospaced))
            .fixedSize(horizontal: false, vertical: true)
        if demand.tool == "read_fields" {
            Text("明文会发送给 AI，授权到期无法收回。").foregroundStyle(.red)
        }
        if demand.max_minutes > 0 {
            Picker("授权时长", selection: $minutes) {
                Text("仅本次").tag(0)
                ForEach(1...demand.max_minutes, id: \.self) { value in Text("\(value) 分钟").tag(value) }
            }
            if minutes > 0 {
                Picker("同客户端所有任务共享", selection: $scope) {
                    ForEach(demand.scopes, id: \.self) { key in Text(labels[key] ?? key).tag(key) }
                }
            }
        }
        Picker("拒绝后冷却", selection: $cooldown) {
            Text("\(demand.cooldown) 秒").tag(0)
            ForEach([300, 900, 3600].filter { $0 > demand.cooldown }, id: \.self) { value in
                Text("\(value / 60) 分钟").tag(value)
            }
        }
        HStack {
            Button("拒绝", role: .destructive) {
                Task { await viewModel.resolveApproval(req, approved: false, cooldown: cooldown == 0 ? nil : cooldown) }
            }
            Spacer()
            Text(Date(timeIntervalSince1970: TimeInterval(req.expires)), style: .timer).font(.caption.monospacedDigit())
            Button("批准") {
                Task { await viewModel.resolveApproval(req, approved: true, minutes: minutes, scope: scope) }
            }.buttonStyle(.borderedProminent)
        }
        .onAppear { scope = demand.scopes.first ?? "exact" }
    }
}
