import SwiftUI
import YamabikoShared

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
                .overlay(Capsule().strokeBorder(.white.opacity(0.22), lineWidth: 0.5))
        }
        #else
        self
            .background(.ultraThinMaterial, in: Capsule())
            .overlay(Capsule().strokeBorder(.white.opacity(0.22), lineWidth: 0.5))
        #endif
    }

    /// Clean opaque grouped content card surface following Apple iOS HIG.
    func yamabikoContentCard(cornerRadius: CGFloat = 16) -> some View {
        self
            .padding(14)
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(Color(uiColor: .secondarySystemGroupedBackground))
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(Color(uiColor: .separator).opacity(0.22), lineWidth: 0.5)
            )
    }

    /// Compact inset-grouped list styling inspired by Shadowrocket density.
    func yamabikoCompactList() -> some View {
        self
            .listStyle(.insetGrouped)
            .listSectionSpacing(.compact)
            .environment(\.defaultMinListRowHeight, 36)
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
            RoundedRectangle(cornerRadius: 6, style: .continuous)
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
        .frame(minHeight: 24)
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
        return role == .destructive ? .red : .primary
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
        .frame(minHeight: 24)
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
        .frame(minHeight: 24)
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
                .frame(width: 26, height: 26)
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
            .font(.caption2.weight(.semibold))
            .foregroundStyle(color)
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.14)))
    }
}
