import SwiftUI

@main
struct ProtoOriginApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var viewModel = VaultViewModel()
    @State private var showPrivacyShield = false

    var body: some Scene {
        WindowGroup {
            ZStack {
                Group {
                    if viewModel.isUnlocked {
                        MainTabView(viewModel: viewModel)
                    } else {
                        UnlockView(viewModel: viewModel)
                    }
                }
                .environment(\.palette, viewModel.palette)
                .preferredColorScheme(preferredScheme)

                if showPrivacyShield {
                    PrivacyShieldOverlay()
                        .environment(\.palette, viewModel.palette)
                        .transition(.opacity)
                }

                if let toast = viewModel.statusToast {
                    VStack {
                        Spacer()
                        Text(toast)
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(viewModel.palette.onAccent)
                            .padding(.horizontal, 16)
                            .padding(.vertical, 10)
                            .background(viewModel.palette.accent)
                            .clipShape(Capsule())
                            .padding(.bottom, 96)
                    }
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                    .animation(.easeOut(duration: 0.2), value: viewModel.statusToast)
                }
            }
            .onChange(of: scenePhase) { _, newPhase in
                withAnimation(.easeInOut(duration: 0.15)) {
                    showPrivacyShield = (newPhase != .active)
                }
                viewModel.handleScenePhaseChange(newPhase)
            }
        }
    }

    private var preferredScheme: ColorScheme? {
        switch viewModel.themeMode {
        case .system: return nil
        case .dark: return .dark
        case .light: return .light
        }
    }
}

private struct PrivacyShieldOverlay: View {
    @Environment(\.palette) private var palette

    var body: some View {
        ZStack {
            palette.bg.ignoresSafeArea()
            VStack(spacing: 14) {
                EndfieldIcon(.crystal, size: 42, color: palette.volt)
                TerraScriptText(text: "PROTOCOL-ORIGINIUM", size: 13, tracking: 1.5, color: palette.muted)
            }
        }
    }
}
