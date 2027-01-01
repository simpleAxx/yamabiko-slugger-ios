import SwiftUI
import UIKit
import YamabikoShared

// MARK: - Direction A: Precision Instrument Dashboard palette
//
// Single source of truth for the Gemini "精密仪表盘" design language.
// Surfaces are exact hex in both appearances; semantic colors are shared
// (success / warning / danger / violet) so status reads identically on the
// dashboard, node list, rules, modules and every detail page. The per-line
// accent (ShinkansenLine) is untouched and still drives selection/tint.

extension Color {
    /// Page background: dark #0B0F17 / light #F4F6F9.
    static let ybBackground = Color(uiColor: UIColor { trait in
        trait.userInterfaceStyle == .dark
            ? UIColor(red: 0x0B / 255, green: 0x0F / 255, blue: 0x17 / 255, alpha: 1)
            : UIColor(red: 0xF4 / 255, green: 0xF6 / 255, blue: 0xF9 / 255, alpha: 1)
    })
    /// Card / list-row surface: dark #131A26 / light #FFFFFF.
    static let ybCard = Color(uiColor: UIColor { trait in
        trait.userInterfaceStyle == .dark
            ? UIColor(red: 0x13 / 255, green: 0x1A / 255, blue: 0x26 / 255, alpha: 1)
            : UIColor(red: 0xFF / 255, green: 0xFF / 255, blue: 0xFF / 255, alpha: 1)
    })
    /// Inset tile / chip surface inside a card.
    static let ybSurfaceMuted = Color(uiColor: UIColor { trait in
        trait.userInterfaceStyle == .dark
            ? UIColor(red: 0x1A / 255, green: 0x23 / 255, blue: 0x33 / 255, alpha: 1)
            : UIColor(red: 0xE8 / 255, green: 0xED / 255, blue: 0xF3 / 255, alpha: 1)
    })
    /// Hairline border / separator on the precision surfaces.
    static let ybBorder = Color(uiColor: UIColor { trait in
        trait.userInterfaceStyle == .dark
            ? UIColor(red: 0x24 / 255, green: 0x31 / 255, blue: 0x45 / 255, alpha: 1)
            : UIColor(red: 0xD9 / 255, green: 0xE1 / 255, blue: 0xEC / 255, alpha: 1)
    })

    /// Semantic status colors (same value in light and dark).
    static let ybSuccess = Color(red: 0x10 / 255, green: 0xB9 / 255, blue: 0x81 / 255) // #10B981
    static let ybWarning = Color(red: 0xF5 / 255, green: 0x9E / 255, blue: 0x0B / 255) // #F59E0B
    static let ybDanger = Color(red: 0xEF / 255, green: 0x44 / 255, blue: 0x44 / 255) // #EF4444
    static let ybViolet = Color(red: 0x8B / 255, green: 0x5C / 255, blue: 0xF6 / 255) // #8B5CF6
    /// Categorical colors for icon badges / pills, tuned to the same family.
    static let ybInfo = Color(red: 0x3B / 255, green: 0x82 / 255, blue: 0xF6 / 255) // #3B82F6
    static let ybTeal = Color(red: 0x14 / 255, green: 0xB8 / 255, blue: 0xA6 / 255) // #14B8A6
    static let ybPink = Color(red: 0xEC / 255, green: 0x48 / 255, blue: 0x99 / 255) // #EC4899
    static let ybSlate = Color(red: 0x64 / 255, green: 0x74 / 255, blue: 0x8B / 255) // #64748B
}

/// Allow `.foregroundStyle(.ybDanger)` etc.: implicit-member lookup for
/// ShapeStyle does not see the Color extension above.
extension ShapeStyle where Self == Color {
    static var ybBackground: Color { .ybBackground }
    static var ybCard: Color { .ybCard }
    static var ybSurfaceMuted: Color { .ybSurfaceMuted }
    static var ybBorder: Color { .ybBorder }
    static var ybSuccess: Color { .ybSuccess }
    static var ybWarning: Color { .ybWarning }
    static var ybDanger: Color { .ybDanger }
    static var ybViolet: Color { .ybViolet }
    static var ybInfo: Color { .ybInfo }
    static var ybTeal: Color { .ybTeal }
    static var ybPink: Color { .ybPink }
    static var ybSlate: Color { .ybSlate }
}

/// Precision-dashboard layout constants: 16pt cards, 44pt minimum hit area.
enum YBLayout {
    static let cardCornerRadius: CGFloat = 16
    static let cardPadding: CGFloat = 12
    static let minHitHeight: CGFloat = 44
    /// Compact list row height (pre-Build106 density); interactive
    /// controls keep 44pt hit areas via minHitHeight frames.
    static let compactRowHeight: CGFloat = 36
}

// MARK: - Authentic iOS 26/27 Liquid Glass Controls (Navigation/Action Layer ONLY)

extension View {
    /// Applies authentic Apple iOS 26+ Liquid Glass (`glassEffect`) to floating controls,
    /// with a clean translucent material fallback on iOS 17–25.
    @ViewBuilder
    func yamabikoGlassCapsule(tint: Color? = nil, interactive: Bool = true) -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            if let tint {
                self.glassEffect(
                    interactive ? .regular.tint(tint).interactive() : .regular.tint(tint),
                    in: Capsule()
                )
            } else {
                self.glassEffect(
                    interactive ? .regular.interactive() : .regular,
                    in: Capsule()
                )
            }
        } else {
            self
                .background(.ultraThinMaterial, in: Capsule())
                .overlay(Capsule().strokeBorder(Color.ybBorder, lineWidth: 0.5))
        }
        #else
        self
            .background(.ultraThinMaterial, in: Capsule())
            .overlay(Capsule().strokeBorder(Color.ybBorder, lineWidth: 0.5))
        #endif
    }

    /// Precision-dashboard card: 16pt radius / 16pt padding on the exact
    /// card surface (#131A26 dark, #FFFFFF light) with a hairline border.
    func yamabikoContentCard(cornerRadius: CGFloat = YBLayout.cardCornerRadius) -> some View {
        self
            .padding(YBLayout.cardPadding)
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(Color.ybCard)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(Color.ybBorder, lineWidth: 0.5)
            )
    }

    /// Precision-dashboard list: inset-grouped cards on the page
    /// background, hairline separators, 44pt minimum row / hit height.
    /// Density is kept through compact section spacing and typography,
    /// not through sub-44pt rows. Row surfaces come from
    /// `.listRowBackground(Color.ybCard)` on each Section.
    func yamabikoCompactList() -> some View {
        self
            .listStyle(.insetGrouped)
            .listSectionSpacing(.compact)
            .scrollContentBackground(.hidden)
            .background(Color.ybBackground)
            .listRowSeparatorTint(Color.ybBorder)
            .environment(\.defaultMinListRowHeight, YBLayout.compactRowHeight)
    }

    /// Row insets matching the compact custom-rules list rows, so dense
    /// pages (rules, geo databases) share one row height/padding rhythm.
    func yamabikoCompactRow() -> some View {
        self.listRowInsets(EdgeInsets(top: 3, leading: 12, bottom: 3, trailing: 12))
    }
}

// MARK: - Apple iOS Settings HIG Reusable List Components

/// Compact SF Symbol badge (24×24 pt) for high-density rows.
struct HIGIconBadge: View {
    let systemName: String
    let color: Color
    var isLoading: Bool = false

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .fill(color)
                .frame(width: 24, height: 24)
            if isLoading {
                ProgressView()
                    .tint(.white)
                    .scaleEffect(0.62)
            } else {
                Image(systemName: systemName)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(.white)
            }
        }
        .accessibilityHidden(true)
    }
}

/// Compact row with 24×24 icon badge, aligned title/subtitle, and separator aligned to text leading edge.
struct HIGRow<Trailing: View>: View {
    let icon: String
    let iconColor: Color
    let title: String
    var subtitle: String? = nil
    var titleColor: Color = .primary
    var isLoading: Bool = false
    @ViewBuilder var trailing: () -> Trailing

    var body: some View {
        HStack(spacing: 10) {
            HIGIconBadge(systemName: icon, color: iconColor, isLoading: isLoading)

            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.subheadline)
                    .foregroundStyle(titleColor)
                    .lineLimit(1)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            }
            .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }

            Spacer(minLength: 6)

            trailing()
        }
        .frame(minHeight: YBLayout.compactRowHeight)
    }
}

extension HIGRow where Trailing == EmptyView {
    init(
        icon: String,
        iconColor: Color,
        title: String,
        subtitle: String? = nil,
        titleColor: Color = .primary,
        isLoading: Bool = false
    ) {
        self.icon = icon
        self.iconColor = iconColor
        self.title = title
        self.subtitle = subtitle
        self.titleColor = titleColor
        self.isLoading = isLoading
        self.trailing = { EmptyView() }
    }
}

/// Full-width tappable action row matching Apple Settings HIG.
struct HIGActionRow: View {
    let title: String
    var subtitle: String? = nil
    let icon: String
    let iconColor: Color
    var role: ButtonRole? = nil
    var titleColor: Color? = nil
    var isLoading: Bool = false
    var showChevron: Bool = false
    var trailingText: String? = nil
    var trailingIcon: String? = nil
    let action: () -> Void

    private var resolvedTitleColor: Color {
        if let titleColor { return titleColor }
        return role == .destructive ? .ybDanger : .primary
    }

    var body: some View {
        Button(role: role, action: action) {
            HIGRow(
                icon: icon,
                iconColor: iconColor,
                title: title,
                subtitle: subtitle,
                titleColor: resolvedTitleColor,
                isLoading: isLoading
            ) {
                HStack(spacing: 6) {
                    if let trailingText, !trailingText.isEmpty {
                        Text(trailingText)
                            .font(.subheadline.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    if let trailingIcon {
                        Image(systemName: trailingIcon)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(.secondary)
                    }
                    if showChevron {
                        Image(systemName: "chevron.right")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

/// Collapsible section/group header row with rotating chevron matching Apple HIG disclosure styling.
struct HIGCollapsibleHeaderRow: View {
    let icon: String
    let iconColor: Color
    let title: String
    var subtitle: String? = nil
    var badgeText: String? = nil
    let isExpanded: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HIGRow(
                icon: icon,
                iconColor: iconColor,
                title: title,
                subtitle: subtitle
            ) {
                HStack(spacing: 6) {
                    if let badgeText, !badgeText.isEmpty {
                        Text(badgeText)
                            .font(.subheadline.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    Image(systemName: "chevron.right")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(.tertiary)
                        .rotationEffect(.degrees(isExpanded ? 90 : 0))
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

/// Shadowrocket-style compact collapsible group header with leading rotating chevron.
struct CompactGroupHeader<Trailing: View>: View {
    let title: String
    var subtitle: String? = nil
    var countText: String? = nil
    let isExpanded: Bool
    let action: () -> Void
    @ViewBuilder var trailing: () -> Trailing

    var body: some View {
        HStack(spacing: 8) {
            Button(action: action) {
                HStack(spacing: 8) {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 12, weight: .bold))
                        .foregroundStyle(.secondary)
                        .frame(width: 14, height: 14)
                        .rotationEffect(.degrees(isExpanded ? 90 : 0))

                    VStack(alignment: .leading, spacing: 1) {
                        Text(title)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        if let subtitle, !subtitle.isEmpty {
                            Text(subtitle)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }

                    Spacer(minLength: 4)

                    if let countText, !countText.isEmpty {
                        Text(countText)
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            trailing()
        }
        .frame(minHeight: YBLayout.compactRowHeight)
    }
}

extension CompactGroupHeader where Trailing == EmptyView {
    init(
        title: String,
        subtitle: String? = nil,
        countText: String? = nil,
        isExpanded: Bool,
        action: @escaping () -> Void
    ) {
        self.title = title
        self.subtitle = subtitle
        self.countText = countText
        self.isExpanded = isExpanded
        self.action = action
        self.trailing = { EmptyView() }
    }
}

/// Input row with 24×24 icon badge and separator aligned to the text field leading edge.
struct HIGTextFieldRow<Content: View>: View {
    let icon: String
    let iconColor: Color
    @ViewBuilder var content: () -> Content

    var body: some View {
        HStack(spacing: 10) {
            HIGIconBadge(systemName: icon, color: iconColor)
            content()
                .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }
        }
        .frame(minHeight: YBLayout.compactRowHeight)
    }
}

/// Uniform trailing icon button inside list rows.
struct HIGTrailingIconButton: View {
    let systemName: String
    var color: Color = .secondary
    var accessibilityLabel: String = ""
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: systemName)
                .font(.system(size: 14, weight: .regular))
                .foregroundStyle(color)
                .frame(width: YBLayout.compactRowHeight, height: YBLayout.compactRowHeight)
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .accessibilityLabel(accessibilityLabel)
    }
}

/// Uniform compact capsule status badge/pill.
struct HIGPill: View {
    let text: String
    let color: Color

    var body: some View {
        Text(text)
            .font(.caption2.weight(.semibold).monospacedDigit())
            .foregroundStyle(color)
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.14)))
            .overlay(Capsule().strokeBorder(color.opacity(0.28), lineWidth: 0.5))
    }
}
