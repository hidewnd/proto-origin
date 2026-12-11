import CoreImage
import CoreImage.CIFilterBuiltins
import SwiftUI

/// 二维码扫码 + 双向公钥指纹核对 + 确认配对弹窗
struct PairingSheetView: View {
    enum Mode: String, CaseIterable, Identifiable {
        case scan = "扫码配对"
        case manual = "输入接入码"
        case myQR = "本机二维码"
        var id: String { rawValue }
    }

    @Bindable var viewModel: VaultViewModel
    @Environment(\.palette) private var palette
    @Environment(\.dismiss) private var dismiss

    @State private var mode: Mode = .scan
    @State private var inviteInput: String = ""
    @State private var parsedInvite: PairingInvite?
    @State private var peerDeviceName: String = "桌面端设备"
    @State private var parseError: String?
    @State private var isConfirming: Bool = false

    private var localDevice: SyncDevice? {
        viewModel.payload.devices.first(where: { $0.isCurrentDevice })
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if let active = viewModel.payload.activePairing {
                        waitingApprovalView(active: active)
                    } else if let invite = parsedInvite {
                        confirmationView(invite: invite)
                    } else {
                        EndfieldEyebrow(terraToken: "PAIRING", suffix: "QR & FINGERPRINT")

                        // 模式切换条
                        HStack(spacing: 4) {
                            ForEach(Mode.allCases) { m in
                                let active = mode == m
                                Button {
                                    parseError = nil
                                    mode = m
                                } label: {
                                    Text(m.rawValue)
                                        .font(.system(size: 12, weight: active ? .bold : .medium))
                                        .foregroundStyle(active ? palette.onAccent : palette.muted)
                                        .frame(maxWidth: .infinity, minHeight: 34)
                                        .background(active ? palette.accent : palette.panel)
                                        .clipShape(RoundedRectangle(cornerRadius: 7))
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(4)
                        .background(palette.panel)
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 10))

                        switch mode {
                        case .scan:
                            QRScannerView(
                                onScan: { code in
                                    handleScannedOrPasted(code)
                                },
                                onSwitchToManual: {
                                    mode = .manual
                                }
                            )

                        case .manual:
                            VStack(alignment: .leading, spacing: 10) {
                                Text("粘贴桌面端生成的配对接入码（po1:...）")
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(palette.muted)

                                TextEditor(text: $inviteInput)
                                    .font(EndfieldTypography.mono(size: 12))
                                    .foregroundStyle(palette.ink)
                                    .frame(minHeight: 110)
                                    .scrollContentBackground(.hidden)
                                    .padding(10)
                                    .background(palette.soft)
                                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                                    .clipShape(RoundedRectangle(cornerRadius: 10))

                                HStack(spacing: 8) {
                                    Button {
                                        if let str = UIPasteboard.general.string {
                                            inviteInput = str
                                        }
                                    } label: {
                                        Text("从剪贴板粘贴")
                                            .font(.system(size: 13, weight: .medium))
                                            .foregroundStyle(palette.ink)
                                            .frame(maxWidth: .infinity, minHeight: 44)
                                            .background(palette.soft)
                                            .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                                            .clipShape(RoundedRectangle(cornerRadius: 10))
                                    }
                                    .buttonStyle(.plain)

                                    Button {
                                        handleScannedOrPasted(inviteInput)
                                    } label: {
                                        Text("解析接入码")
                                            .font(.system(size: 13, weight: .bold))
                                            .foregroundStyle(palette.onAccent)
                                            .frame(maxWidth: .infinity, minHeight: 44)
                                            .background(palette.accent)
                                            .clipShape(RoundedRectangle(cornerRadius: 10))
                                    }
                                    .buttonStyle(.plain)
                                    .disabled(inviteInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                                }
                            }

                        case .myQR:
                            localQRView
                        }

                        if let parseError {
                            HStack(spacing: 8) {
                                EndfieldIcon(.about, size: 15, color: palette.danger)
                                Text(parseError)
                                    .font(.system(size: 12))
                                    .foregroundStyle(palette.danger)
                            }
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(palette.dangerBg)
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                        }
                    }
                }
                .padding(16)
            }
            .background(palette.bg.ignoresSafeArea())
            .navigationTitle(viewModel.payload.activePairing != nil ? "等待批准" : (parsedInvite == nil ? "配对设备" : "确认配对"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("关闭") { dismiss() }
                        .foregroundStyle(palette.muted)
                }
            }
            .onChange(of: viewModel.payload.syncSession) { _, newSession in
                if newSession != nil {
                    dismiss()
                }
            }
        }
    }

    // MARK: - 等待桌面端在「添加新终端 → 核验并批准新终端」点击批准
    private func waitingApprovalView(active: ActivePairingState) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            EndfieldEyebrow(terraToken: "PAIRING", suffix: "WAITING APPROVAL")

            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    ProgressView()
                        .tint(palette.accent)
                    Text("已向中继提交接入申请，等待桌面端批准…")
                        .font(.system(size: 14, weight: .bold))
                        .foregroundStyle(palette.ink)
                }

                Text("请在 Mac / Windows「终端与同步 → 添加新终端」第二步核对以下本机 64 位公钥指纹并点击「批准」。")
                    .font(.system(size: 12))
                    .foregroundStyle(palette.muted)

                if let localDevice {
                    Text(RelaySyncService.formatFingerprintBlocks(localDevice.fingerprint))
                        .font(EndfieldTypography.mono(size: 12, weight: .bold))
                        .foregroundStyle(palette.marker)
                        .lineSpacing(4)
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(palette.soft)
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                }
            }
            .padding(14)
            .background(palette.panel)
            .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.accent, lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: 14))

            HStack(spacing: 10) {
                Button {
                    viewModel.cancelActivePairing()
                    parsedInvite = nil
                } label: {
                    Text("取消配对")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(palette.danger)
                        .frame(maxWidth: .infinity, minHeight: 48)
                        .background(palette.dangerBg)
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                }
                .buttonStyle(.plain)

                Button {
                    Task {
                        let res = await viewModel.pollActivePairing()
                        if case .approved = res {
                            dismiss()
                        }
                    }
                } label: {
                    Text("立即检查状态")
                        .font(.system(size: 14, weight: .bold))
                        .foregroundStyle(palette.onAccent)
                        .frame(maxWidth: .infinity, minHeight: 48)
                        .background(palette.accent)
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                }
                .buttonStyle(.plain)
            }
        }
        .task(id: active.deviceId) {
            while !Task.isCancelled && viewModel.payload.activePairing != nil && viewModel.payload.syncSession == nil {
                try? await Task.sleep(for: .seconds(2.5))
                if Task.isCancelled { break }
                let res = await viewModel.pollActivePairing()
                if case .approved = res {
                    dismiss()
                    break
                }
            }
        }
    }

    // MARK: - 双向核对确认配对视图
    private func confirmationView(invite: PairingInvite) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            EndfieldEyebrow(terraToken: "PAIRING", suffix: "VERIFY FINGERPRINT")

            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("中继服务器")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(palette.muted)
                    Text(invite.relayURL)
                        .font(EndfieldTypography.mono(size: 12))
                        .foregroundStyle(palette.ink)
                }

                Divider().overlay(palette.line)

                VStack(alignment: .leading, spacing: 4) {
                    Text("授权端公钥指纹（64 位）")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(palette.muted)
                    Text(RelaySyncService.formatFingerprintBlocks(invite.approverFingerprint))
                        .font(EndfieldTypography.mono(size: 12, weight: .bold))
                        .foregroundStyle(palette.marker)
                        .lineSpacing(4)
                }

                if let localDevice {
                    Divider().overlay(palette.line)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("本机公钥指纹（请与对方屏幕核对）")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(palette.muted)
                        Text(RelaySyncService.formatFingerprintBlocks(localDevice.fingerprint))
                            .font(EndfieldTypography.mono(size: 12))
                            .foregroundStyle(palette.ink)
                            .lineSpacing(4)
                    }
                }
            }
            .padding(14)
            .background(palette.panel)
            .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.accent, lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: 14))

            VStack(alignment: .leading, spacing: 6) {
                Text("对方设备备注名称")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(palette.muted)
                TextField("例如：MacBook Pro / 办公室台式机", text: $peerDeviceName)
                    .font(.system(size: 14))
                    .foregroundStyle(palette.ink)
                    .padding(12)
                    .background(palette.soft)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                    .clipShape(RoundedRectangle(cornerRadius: 10))
            }

            HStack(spacing: 10) {
                Button {
                    parsedInvite = nil
                    parseError = nil
                } label: {
                    Text("重新扫码")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(palette.ink)
                        .frame(maxWidth: .infinity, minHeight: 48)
                        .background(palette.soft)
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                }
                .buttonStyle(.plain)

                Button {
                    Task {
                        isConfirming = true
                        defer { isConfirming = false }
                        if viewModel.payload.autoFaceIDEnabled && viewModel.bioAuth.canEvaluateBiometrics() {
                            do {
                                try await viewModel.bioAuth.evaluateFaceID(reason: "验证 Face ID 以确认配对新设备")
                            } catch {
                                parseError = error.localizedDescription
                                return
                            }
                        }
                        let ok = await viewModel.confirmPairing(invite: invite, peerName: peerDeviceName)
                        if !ok, let detail = viewModel.relayStatusDetail {
                            parseError = detail
                        }
                    }
                } label: {
                    Text(isConfirming ? "配对中…" : "确认配对")
                        .font(.system(size: 14, weight: .bold))
                        .foregroundStyle(palette.onAccent)
                        .frame(maxWidth: .infinity, minHeight: 48)
                        .background(palette.accent)
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                }
                .buttonStyle(.plain)
                .disabled(isConfirming)
            }
        }
    }

    // MARK: - 本机配对二维码（当已绑定中继时供其他设备扫码）
    private var localQRView: some View {
        VStack(spacing: 14) {
            if !viewModel.payload.relayEndpoint.isEmpty,
               let fp = localDevice?.fingerprint,
               let invite = try? RelaySyncService.makeInvite(relayURL: viewModel.payload.relayEndpoint, fingerprint: fp),
               let qrImg = generateQRCode(from: invite) {
                Image(uiImage: qrImg)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 210, height: 210)
                    .padding(14)
                    .background(Color.white)
                    .clipShape(RoundedRectangle(cornerRadius: 14))

                Text("其他设备可扫描此二维码核对指纹并接入同步")
                    .font(.system(size: 12))
                    .foregroundStyle(palette.muted)

                Button {
                    viewModel.clipboard.copySecret(invite, label: "配对接入码", clearAfterSeconds: viewModel.payload.clipboardClearSeconds)
                    viewModel.showToast("已复制配对接入码")
                } label: {
                    Text("复制 po1: 接入码")
                        .font(.system(size: 13, weight: .bold))
                        .foregroundStyle(palette.onAccent)
                        .padding(.horizontal, 18)
                        .padding(.vertical, 10)
                        .background(palette.accent)
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                }
                .buttonStyle(.plain)
            } else {
                VStack(spacing: 10) {
                    EndfieldIcon(.sync, size: 28, color: palette.faint)
                    Text("尚未绑定个人加密中继")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(palette.ink)
                    Text("请先扫描已配对桌面端二维码，或在「设备与联动」中输入个人中继地址。")
                        .font(.system(size: 12))
                        .foregroundStyle(palette.muted)
                        .multilineTextAlignment(.center)
                }
                .padding(.vertical, 36)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(16)
        .background(palette.panel)
        .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.line, lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: 14))
    }

    private func handleScannedOrPasted(_ raw: String) {
        do {
            let invite = try RelaySyncService.parseInvite(raw)
            parseError = nil
            peerDeviceName = invite.peerName ?? "桌面端设备"
            parsedInvite = invite
        } catch {
            parseError = error.localizedDescription
        }
    }

    private func generateQRCode(from string: String) -> UIImage? {
        let context = CIContext()
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(string.utf8)
        filter.correctionLevel = "M"
        guard let outputImage = filter.outputImage else { return nil }
        let scaled = outputImage.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cgimg = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgimg)
    }
}
