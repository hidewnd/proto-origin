import SwiftUI
import UIKit

/// ProtoOrigin 双主题配色系统（严格对齐 ui/styles.css 与 Figma 设计稿）
struct EndfieldPalette {
    let isDark: Bool
    let bg: Color
    let panel: Color
    let soft: Color
    let rail: Color
    let line: Color
    let outline: Color
    let ink: Color
    let muted: Color
    let faint: Color
    let accent: Color
    let volt: Color
    let onAccent: Color
    let selected: Color
    let marker: Color
    let ok: Color
    let okBg: Color
    let warn: Color
    let danger: Color
    let dangerBg: Color

    static let dark = EndfieldPalette(
        isDark: true,
        bg: Color(hex: 0x15171B),
        panel: Color(hex: 0x1C1F25),
        soft: Color(hex: 0x242830),
        rail: Color(hex: 0x101216),
        line: Color.white.opacity(0.10),
        outline: Color.white.opacity(0.24),
        ink: Color(hex: 0xF3F4F6),
        muted: Color(hex: 0x9AA0AB),
        faint: Color(hex: 0x6C727E),
        accent: Color(hex: 0xFFD800),
        volt: Color(hex: 0xCBFF40),
        onAccent: Color(hex: 0x111214),
        selected: Color(hex: 0xFFD800).opacity(0.13),
        marker: Color(hex: 0xFFD800),
        ok: Color(hex: 0x48D2A0),
        okBg: Color(hex: 0x48D2A0).opacity(0.13),
        warn: Color(hex: 0xF5A623),
        danger: Color(hex: 0xF96F68),
        dangerBg: Color(hex: 0xF96F68).opacity(0.15)
    )

    static let light = EndfieldPalette(
        isDark: false,
        bg: Color(hex: 0xF8F7F3),
        panel: Color(hex: 0xFFFFFF),
        soft: Color(hex: 0xF5F4EF),
        rail: Color(hex: 0xFFFFFF),
        line: Color(hex: 0x191919).opacity(0.08),
        outline: Color(hex: 0x191919).opacity(0.14),
        ink: Color(hex: 0x191919),
        muted: Color(hex: 0x686B70),
        faint: Color(hex: 0x9B9EA4),
        accent: Color(hex: 0xFFD800),
        volt: Color(hex: 0xCBFF40),
        onAccent: Color(hex: 0x111214),
        selected: Color(hex: 0xFFF6BD),
        marker: Color(hex: 0xA87E00),
        ok: Color(hex: 0x1D9A6C),
        okBg: Color(hex: 0x1D9A6C).opacity(0.11),
        warn: Color(hex: 0xB77400),
        danger: Color(hex: 0xC63832),
        dangerBg: Color(hex: 0xF96F68).opacity(0.14)
    )
}

private struct PaletteEnvironmentKey: EnvironmentKey {
    static let defaultValue: EndfieldPalette = .dark
}

extension EnvironmentValues {
    var palette: EndfieldPalette {
        get { self[PaletteEnvironmentKey.self] }
        set { self[PaletteEnvironmentKey.self] = newValue }
    }
}

extension Color {
    init(hex: UInt32, opacity: Double = 1.0) {
        let r = Double((hex >> 16) & 0xFF) / 255.0
        let g = Double((hex >> 8) & 0xFF) / 255.0
        let b = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: opacity)
    }
}

enum EndfieldTypography {
    /// PostScript 名称来自 EndfieldByButan.ttf 的 nameID=6
    static let terraFontName = "EndfieldByButan"

    static func terraScript(size: CGFloat) -> Font {
        Font.custom(terraFontName, size: size)
    }

    static func mono(size: CGFloat, weight: Font.Weight = .regular) -> Font {
        Font.system(size: size, weight: weight, design: .monospaced)
    }
}

/// 终末地通用泰拉语文本视图（严格对应 CSS .ef-script）
struct TerraScriptText: View {
    let text: String
    var size: CGFloat = 11
    var tracking: CGFloat = 1.2
    var color: Color

    var body: some View {
        Text(text)
            .font(EndfieldTypography.terraScript(size: size))
            .tracking(tracking)
            .foregroundStyle(color)
    }
}

/// 三色频谱竖条（严格对应 CSS .ef-spectrum：品红 / 源石绿 / 工业黄）
struct EndfieldSpectrumBar: View {
    var height: CGFloat = 24

    var body: some View {
        VStack(spacing: 0) {
            Color(hex: 0xE84C88)
            Color(hex: 0x48D2A0)
            Color(hex: 0xFFD800)
        }
        .frame(width: 3, height: height)
        .clipShape(RoundedRectangle(cornerRadius: 2))
    }
}

/// 边缘泰拉语眉标：↘ [EndfieldScript] // SUFFIX
struct EndfieldEyebrow: View {
    let terraToken: String
    let suffix: String
    @Environment(\.palette) private var palette

    var body: some View {
        HStack(spacing: 6) {
            Text("↘")
                .font(EndfieldTypography.mono(size: 10, weight: .medium))
                .foregroundStyle(palette.marker)
            TerraScriptText(text: terraToken, size: 11, tracking: 1.2, color: palette.muted)
            Text("// \(suffix)")
                .font(EndfieldTypography.mono(size: 10, weight: .medium))
                .foregroundStyle(palette.muted)
        }
    }
}
