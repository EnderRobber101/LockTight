import AppKit
import SwiftUI

/// The app's pastel palette. Each tint has a `base` (icons, bars, accents: readable on light and
/// dark backgrounds) and a `soft` fill for card backgrounds. Plain colors only: no materials,
/// blur, shadows or animation, so pages stay cheap to draw.
enum Tint: CaseIterable {
    case sky, mint, lavender, peach, rose, butter, slate

    var base: Color {
        switch self {
        case .sky: return .adaptive(light: 0x3B8FD9, dark: 0x79B8F0)
        case .mint: return .adaptive(light: 0x2E9E73, dark: 0x6FD3A8)
        case .lavender: return .adaptive(light: 0x8569D4, dark: 0xB29CF0)
        case .peach: return .adaptive(light: 0xDB7B3F, dark: 0xF2A878)
        case .rose: return .adaptive(light: 0xD4566F, dark: 0xF08DA2)
        case .butter: return .adaptive(light: 0xB98A10, dark: 0xE8C463)
        case .slate: return .adaptive(light: 0x66768C, dark: 0x9AA7B8)
        }
    }

    var soft: Color {
        switch self {
        case .sky: return .adaptive(light: 0xEAF3FC, dark: 0x1B2A3B)
        case .mint: return .adaptive(light: 0xE6F6EE, dark: 0x1A3229)
        case .lavender: return .adaptive(light: 0xF1ECFC, dark: 0x27223B)
        case .peach: return .adaptive(light: 0xFDF0E6, dark: 0x382719)
        case .rose: return .adaptive(light: 0xFCEAEE, dark: 0x382026)
        case .butter: return .adaptive(light: 0xFCF5DD, dark: 0x332C16)
        case .slate: return .adaptive(light: 0xF0F2F6, dark: 0x23272E)
        }
    }
}

extension Color {
    /// A color that follows the system's light or dark appearance.
    static func adaptive(light: UInt32, dark: UInt32) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            return NSColor(hex: isDark ? dark : light)
        })
    }

    /// The app's accent: buttons, selection and links.
    static let ltAccent = Tint.sky.base
}

extension NSColor {
    convenience init(hex: UInt32) {
        self.init(srgbRed: CGFloat((hex >> 16) & 0xFF) / 255,
                  green: CGFloat((hex >> 8) & 0xFF) / 255,
                  blue: CGFloat(hex & 0xFF) / 255, alpha: 1)
    }
}

/// A white symbol on a rounded pastel square, as in System Settings.
struct TintIcon: View {
    let symbol: String
    let tint: Tint
    var size: CGFloat = 22

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: size * 0.52, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(RoundedRectangle(cornerRadius: size * 0.28, style: .continuous).fill(tint.base))
            .accessibilityHidden(true)
    }
}

/// A rounded card with a soft pastel background, an optional titled header and an optional
/// accessory (buttons, a caption) on the header's right.
struct Card<Content: View, Accessory: View>: View {
    var title: String?
    var symbol: String?
    var tint: Tint = .slate
    @ViewBuilder var accessory: Accessory
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let title {
                HStack(spacing: 8) {
                    if let symbol { TintIcon(symbol: symbol, tint: tint, size: 20) }
                    Text(title).font(.headline)
                    Spacer(minLength: 8)
                    accessory
                }
            }
            content
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(tint.soft))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(tint.base.opacity(0.18), lineWidth: 1)
        )
    }
}

extension Card where Accessory == EmptyView {
    init(_ title: String? = nil, symbol: String? = nil, tint: Tint = .slate,
         @ViewBuilder content: () -> Content)
    {
        self.title = title
        self.symbol = symbol
        self.tint = tint
        self.accessory = EmptyView()
        self.content = content()
    }
}

extension Card {
    init(_ title: String, symbol: String? = nil, tint: Tint = .slate,
         @ViewBuilder content: () -> Content, @ViewBuilder accessory: () -> Accessory)
    {
        self.title = title
        self.symbol = symbol
        self.tint = tint
        self.accessory = accessory()
        self.content = content()
    }
}

/// A label and value row used inside cards.
struct InfoRow<Value: View>: View {
    let label: String
    @ViewBuilder var value: Value

    var body: some View {
        GridRow(alignment: .firstTextBaseline) {
            Text(label).foregroundStyle(.secondary).gridColumnAlignment(.leading)
            value
        }
    }
}

/// A small rounded tag ("On", "40+2", "3 files").
struct Pill: View {
    let text: String
    var tint: Tint = .slate

    var body: some View {
        Text(text)
            .font(.caption.weight(.semibold))
            .lineLimit(1)
            .foregroundStyle(tint.base)
            .padding(.horizontal, 8)
            .padding(.vertical, 2)
            .background(Capsule().fill(tint.base.opacity(0.14)))
    }
}
