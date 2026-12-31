import SwiftUI
import UIKit

/// Tap recognizer installed on the app window: tapping anywhere outside a
/// text input resigns first responder, so the keyboard dismisses.
///
/// Window-level (rather than a SwiftUI gesture on the root view) because most
/// inputs live in sheets, which a root-view gesture never sees. The recognizer
/// never cancels touches, so buttons, lists and scrolling keep working; taps
/// that land on a text field / text view (including search fields) are
/// ignored so switching between fields keeps the keyboard up.
private final class TapOutsideKeyboardDismissRecognizer: UITapGestureRecognizer,
    UIGestureRecognizerDelegate
{
    static let recognizerName = "yamabiko.tapOutsideKeyboardDismiss"

    init() {
        super.init(target: nil, action: nil)
        name = Self.recognizerName
        delegate = self
        cancelsTouchesInView = false
        addTarget(self, action: #selector(handleTap))
    }

    @objc private func handleTap() {
        // `view` is the window this recognizer is attached to; ending editing
        // there resigns whichever input is first responder, sheet or not.
        view?.endEditing(true)
    }

    func gestureRecognizer(
        _ gestureRecognizer: UIGestureRecognizer,
        shouldReceive touch: UITouch
    ) -> Bool {
        var hit = touch.view
        while let view = hit {
            if view is UITextField || view is UITextView {
                return false
            }
            hit = view.superview
        }
        return true
    }

    func gestureRecognizer(
        _ gestureRecognizer: UIGestureRecognizer,
        shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
    ) -> Bool {
        true
    }
}

/// Invisible, non-interactive view whose only job is to install the
/// tap-outside recognizer on its window once it joins the hierarchy.
private struct KeyboardDismissInstaller: UIViewRepresentable {
    private final class InstallerView: UIView {
        override func didMoveToWindow() {
            super.didMoveToWindow()
            guard let window else { return }
            let alreadyInstalled = window.gestureRecognizers?.contains {
                $0.name == TapOutsideKeyboardDismissRecognizer.recognizerName
            } ?? false
            if !alreadyInstalled {
                window.addGestureRecognizer(TapOutsideKeyboardDismissRecognizer())
            }
        }
    }

    func makeUIView(context: Context) -> UIView {
        let view = InstallerView()
        view.isUserInteractionEnabled = false
        view.backgroundColor = .clear
        return view
    }

    func updateUIView(_ uiView: UIView, context: Context) {}
}

extension View {
    /// Global keyboard dismissal: tapping outside any input closes the
    /// keyboard, and dragging a scrollable list dismisses it interactively.
    /// Attach once at the root (`ContentView`); sheets are covered too.
    func dismissKeyboardOnTapOutside() -> some View {
        background(KeyboardDismissInstaller())
            .scrollDismissesKeyboard(.interactively)
    }
}
