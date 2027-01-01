import SwiftUI
import UIKit

/// Severity of a floating toast. Drives the icon, tint, VoiceOver prefix and
/// how long the toast stays on screen (errors linger longer than confirmations
/// so there is time to actually read them).
enum ToastKind: Equatable {
    case info
    case success
    case warning
    case error

    var systemImage: String {
        switch self {
        case .info: return "info.circle.fill"
        case .success: return "checkmark.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        }
    }

    var tint: Color {
        switch self {
        case .info: return .ybInfo
        case .success: return .ybSuccess
        case .warning: return .ybWarning
        case .error: return .ybDanger
        }
    }

    var accessibilityPrefix: String {
        switch self {
        case .info: return "提示"
        case .success: return "成功"
        case .warning: return "警告"
        case .error: return "错误"
        }
    }

    /// Floor for the on-screen time; long messages extend it (see
    /// `VPNManager.showToast`).
    var minimumDuration: TimeInterval {
        switch self {
        case .info, .success: return 2.4
        case .warning: return 3.6
        case .error: return 4.5
        }
    }
}

/// One floating toast. A fresh `id` per presentation lets the UI animate a
/// replacement toast in even when the text happens to be identical.
struct ToastMessage: Identifiable, Equatable {
    let id = UUID()
    let text: String
    let kind: ToastKind
}

/// App-wide floating toast, pinned to the top of the screen above every tab.
/// This replaces both the fixed error card that used to sit on the dashboard
/// and modal `.alert` popups for interaction results: the message floats in
/// from the top, auto-dismisses, and can be tapped or swiped up to dismiss
/// early. It never blocks the underlying UI except on the toast itself.
struct GlobalToastView: View {
    let toast: ToastMessage
    let onDismiss: () -> Void

    @State private var dragOffset: CGFloat = 0

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: toast.kind.systemImage)
                .font(.system(size: 17, weight: .semibold))
                .foregroundStyle(toast.kind.tint)
                .accessibilityHidden(true)

            Text(toast.text)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(.primary)
                .multilineTextAlignment(.leading)
                .lineLimit(5)
                .fixedSize(horizontal: false, vertical: true)

            Spacer(minLength: 0)

            Button(action: onDismiss) {
                Image(systemName: "xmark")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.secondary)
                    .frame(width: YBLayout.minHitHeight, height: YBLayout.minHitHeight)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("关闭提示")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .frame(maxWidth: 520, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(Color.ybCard)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(toast.kind.tint.opacity(0.35), lineWidth: 1)
        )
        .shadow(color: .black.opacity(0.16), radius: 14, y: 5)
        .offset(y: dragOffset)
        .contentShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
        .onTapGesture { onDismiss() }
        .gesture(
            DragGesture(minimumDistance: 12)
                .onChanged { value in
                    dragOffset = min(0, value.translation.height)
                }
                .onEnded { value in
                    if value.translation.height < -24 {
                        onDismiss()
                    } else {
                        withAnimation(.spring(response: 0.3, dampingFraction: 0.85)) {
                            dragOffset = 0
                        }
                    }
                }
        )
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(toast.kind.accessibilityPrefix)：\(toast.text)")
        .accessibilityHint("点按关闭")
        .onAppear {
            UIAccessibility.post(
                notification: .announcement,
                argument: "\(toast.kind.accessibilityPrefix)：\(toast.text)"
            )
        }
    }
}

extension View {
    /// Overlays the global toast at the top of the screen. Attach once, at the
    /// root (`ContentView`), so every tab presents interaction results the
    /// same way instead of each page growing its own alert/card.
    func globalToast(_ toast: ToastMessage?, onDismiss: @escaping (UUID) -> Void) -> some View {
        overlay(alignment: .top) {
            if let toast {
                GlobalToastView(toast: toast) { onDismiss(toast.id) }
                    .padding(.horizontal, 16)
                    .padding(.top, 8)
                    .transition(.move(edge: .top).combined(with: .opacity))
                    .id(toast.id)
                    .zIndex(100)
            }
        }
        .animation(.spring(response: 0.32, dampingFraction: 0.85), value: toast?.id)
    }
}
