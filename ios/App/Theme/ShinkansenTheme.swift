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
            .padding(16)
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(Color(uiColor: .secondarySystemGroupedBackground))
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(Color(uiColor: .separator).opacity(0.22), lineWidth: 0.5)
            )
    }
}

// MARK: - Apple iOS Settings HIG Reusable List Components

/// Standard Apple Settings 29×29 pt rounded-square SF Symbol badge.
struct HIGIconBadge: View {
    let systemName: String
    let color: Color
    var isLoading: Bool = false

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .fill(color)
                .frame(width: 29, height: 29)
            if isLoading {
                ProgressView()
                    .tint(.white)
                    .scaleEffect(0.72)
            } else {
                Image(systemName: systemName)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(.white)
            }
        }
        .accessibilityHidden(true)
    }
}

/// Standard Apple Settings row with 29×29 icon badge, aligned title/subtitle, and separator aligned to text leading edge.
struct HIGRow<Trailing: View>: View {
    let icon: String
    let iconColor: Color
    let title: String
    var subtitle: String? = nil
    var titleColor: Color = .primary
    var isLoading: Bool = false
    @ViewBuilder var trailing: () -> Trailing

    var body: some View {
        HStack(spacing: 12) {
            HIGIconBadge(systemName: icon, color: iconColor, isLoading: isLoading)

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.body)
                    .foregroundStyle(titleColor)
                    .lineLimit(1)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            }
            .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }

            Spacer(minLength: 8)

            trailing()
        }
        .frame(minHeight: 30)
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

/// Input row with 29×29 icon badge and separator aligned to the text field leading edge.
struct HIGTextFieldRow<Content: View>: View {
    let icon: String
    let iconColor: Color
    @ViewBuilder var content: () -> Content

    var body: some View {
        HStack(spacing: 12) {
            HIGIconBadge(systemName: icon, color: iconColor)
            content()
                .alignmentGuide(.listRowSeparatorLeading) { d in d[.leading] }
        }
        .frame(minHeight: 30)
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
                .font(.system(size: 15, weight: .regular))
                .foregroundStyle(color)
                .frame(width: 28, height: 28)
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
