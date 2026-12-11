import AVFoundation
import SwiftUI
import UIKit

/// 原生 AVFoundation 二维码扫描视图（真机实时扫码 + 工业取景框 + 闪光灯控制）
struct QRScannerView: View {
    let onScan: (String) -> Void
    let onSwitchToManual: () -> Void
    @Environment(\.palette) private var palette

    @State private var authStatus: AVAuthorizationStatus = AVCaptureDevice.authorizationStatus(for: .video)
    @State private var torchOn: Bool = false
    @State private var cameraAvailable: Bool = AVCaptureDevice.default(for: .video) != nil

    var body: some View {
        ZStack {
            if !cameraAvailable {
                fallbackView(
                    title: "当前设备无可用相机",
                    subtitle: "请切换至「输入接入码」手动粘贴桌面端生成的 po1: 配对码。",
                    actionTitle: "输入接入码",
                    action: onSwitchToManual
                )
            } else if authStatus == .authorized {
                ZStack {
                    QRCameraRepresentable(torchOn: torchOn, onCodeScanned: onScan)
                        .clipShape(RoundedRectangle(cornerRadius: 16))

                    // Endfield 工业取景框覆盖层
                    ScannerReticleOverlay(accent: palette.accent)

                    VStack {
                        Spacer()
                        HStack(spacing: 12) {
                            Text("对准桌面端「设备与同步」配对二维码")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(.white)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 7)
                                .background(Color.black.opacity(0.65))
                                .clipShape(Capsule())

                            Button {
                                torchOn.toggle()
                            } label: {
                                Image(systemName: torchOn ? "flashlight.on.fill" : "flashlight.off.fill")
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundStyle(torchOn ? palette.onAccent : .white)
                                    .padding(10)
                                    .background(torchOn ? palette.accent : Color.black.opacity(0.65))
                                    .clipShape(Circle())
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.bottom, 16)
                    }
                }
            } else if authStatus == .notDetermined {
                fallbackView(
                    title: "需要相机权限以扫码配对",
                    subtitle: "ProtoOrigin 仅在扫码时调用相机，不会保存或上传任何画面。",
                    actionTitle: "允许使用相机"
                ) {
                    Task {
                        let granted = await AVCaptureDevice.requestAccess(for: .video)
                        await MainActor.run {
                            authStatus = granted ? .authorized : .denied
                        }
                    }
                }
            } else {
                fallbackView(
                    title: "未开启相机权限",
                    subtitle: "可在系统设置中开启相机权限，或直接粘贴 po1: 配对接入码。",
                    actionTitle: "打开系统设置"
                ) {
                    if let url = URL(string: UIApplication.openSettingsURLString) {
                        UIApplication.shared.open(url)
                    }
                }
            }
        }
        .frame(height: 320)
        .onAppear {
            authStatus = AVCaptureDevice.authorizationStatus(for: .video)
            cameraAvailable = AVCaptureDevice.default(for: .video) != nil
            if authStatus == .notDetermined && cameraAvailable {
                Task {
                    let granted = await AVCaptureDevice.requestAccess(for: .video)
                    await MainActor.run {
                        authStatus = granted ? .authorized : .denied
                    }
                }
            }
        }
    }

    private func fallbackView(title: String, subtitle: String, actionTitle: String, action: @escaping () -> Void) -> some View {
        VStack(spacing: 12) {
            EndfieldIcon(.mcp, size: 28, color: palette.marker)
            Text(title)
                .font(.system(size: 15, weight: .bold))
                .foregroundStyle(palette.ink)
            Text(subtitle)
                .font(.system(size: 12))
                .foregroundStyle(palette.muted)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 20)
            HStack(spacing: 10) {
                Button(actionTitle, action: action)
                    .font(.system(size: 13, weight: .bold))
                    .foregroundStyle(palette.onAccent)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(palette.accent)
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                    .buttonStyle(.plain)

                if actionTitle != "输入接入码" {
                    Button("输入接入码", action: onSwitchToManual)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(palette.ink)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                        .background(palette.soft)
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.line, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                        .buttonStyle(.plain)
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(palette.soft)
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.line, lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }
}

private struct ScannerReticleOverlay: View {
    let accent: Color

    var body: some View {
        GeometryReader { geo in
            let box = min(geo.size.width, geo.size.height) * 0.62
            let x = (geo.size.width - box) / 2
            let y = (geo.size.height - box) / 2 - 10
            let len: CGFloat = 22

            Path { path in
                // Top-left
                path.move(to: CGPoint(x: x, y: y + len))
                path.addLine(to: CGPoint(x: x, y: y))
                path.addLine(to: CGPoint(x: x + len, y: y))
                // Top-right
                path.move(to: CGPoint(x: x + box - len, y: y))
                path.addLine(to: CGPoint(x: x + box, y: y))
                path.addLine(to: CGPoint(x: x + box, y: y + len))
                // Bottom-right
                path.move(to: CGPoint(x: x + box, y: y + box - len))
                path.addLine(to: CGPoint(x: x + box, y: y + box))
                path.addLine(to: CGPoint(x: x + box - len, y: y + box))
                // Bottom-left
                path.move(to: CGPoint(x: x + len, y: y + box))
                path.addLine(to: CGPoint(x: x, y: y + box))
                path.addLine(to: CGPoint(x: x, y: y + box - len))
            }
            .stroke(accent, style: StrokeStyle(lineWidth: 3, lineCap: .square))
        }
        .allowsHitTesting(false)
    }
}

private struct QRCameraRepresentable: UIViewControllerRepresentable {
    let torchOn: Bool
    let onCodeScanned: (String) -> Void

    func makeUIViewController(context: Context) -> QRCameraViewController {
        let vc = QRCameraViewController()
        vc.onCodeScanned = onCodeScanned
        return vc
    }

    func updateUIViewController(_ uiViewController: QRCameraViewController, context: Context) {
        uiViewController.setTorch(torchOn)
    }
}

private final class QRCameraViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onCodeScanned: ((String) -> Void)?
    private let session = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var lastScanned: String?
    private var lastScanTime: Date = .distantPast

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        configureSession()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if self?.session.isRunning == false {
                self?.session.startRunning()
            }
        }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if self?.session.isRunning == true {
                self?.session.stopRunning()
            }
        }
    }

    private func configureSession() {
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else {
            return
        }
        session.addInput(input)

        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]

        let preview = AVCaptureVideoPreviewLayer(session: session)
        preview.videoGravity = .resizeAspectFill
        preview.frame = view.bounds
        view.layer.addSublayer(preview)
        previewLayer = preview
    }

    func setTorch(_ on: Bool) {
        guard let device = AVCaptureDevice.default(for: .video), device.hasTorch else { return }
        try? device.lockForConfiguration()
        device.torchMode = on ? .on : .off
        device.unlockForConfiguration()
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput metadataObjects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              obj.type == .qr,
              let value = obj.stringValue, !value.isEmpty else {
            return
        }
        let now = Date()
        if value == lastScanned && now.timeIntervalSince(lastScanTime) < 2.0 {
            return
        }
        lastScanned = value
        lastScanTime = now
        UIImpactFeedbackGenerator(style: .medium).impactOccurred()
        onCodeScanned?(value)
    }
}
