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
/// tap-outside recognizer on its window once it joins the hierarchy, and to
/// force the layout back into place when the keyboard goes away.
///
/// Layout restoration: SwiftUI shrinks the hosting view's safe area while the
/// keyboard is up, and after a programmatic dismissal (tap-outside
/// `endEditing`, interactive scroll-dismiss) that shrunken safe area /
/// list content inset occasionally sticks — the UI stays shifted up with a
/// blank band where the keyboard was, tab bar included. Animating a layout
/// pass in sync with the keyboard-hide animation, plus one more pass after
/// it lands, makes the root view (and any presented sheet) recompute its
/// safe area and settle back to the full-screen layout.
private struct KeyboardDismissInstaller: UIViewRepresentable {
    private final class InstallerView: UIView {
        private var hideObservers: [NSObjectProtocol] = []

        override func didMoveToWindow() {
            super.didMoveToWindow()
            guard let window else {
                removeHideObservers()
                return
            }
            let alreadyInstalled = window.gestureRecognizers?.contains {
                $0.name == TapOutsideKeyboardDismissRecognizer.recognizerName
            } ?? false
            if !alreadyInstalled {
                window.addGestureRecognizer(TapOutsideKeyboardDismissRecognizer())
            }
            installHideObserversIfNeeded()
        }

        deinit {
            removeHideObservers()
        }

        private func installHideObserversIfNeeded() {
            guard hideObservers.isEmpty else { return }
            let center = NotificationCenter.default
            hideObservers.append(center.addObserver(
                forName: UIResponder.keyboardWillHideNotification,
                object: nil,
                queue: .main
            ) { [weak self] note in
                self?.restoreLayout(animatingWith: note)
            })
            hideObservers.append(center.addObserver(
                forName: UIResponder.keyboardDidHideNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                // One final pass once the keyboard is fully gone, in case the
                // will-hide animation raced SwiftUI's own safe-area update.
                DispatchQueue.main.async { [weak self] in
                    self?.restoreLayout(animatingWith: nil)
                }
            })
        }

        private func removeHideObservers() {
            for observer in hideObservers {
                NotificationCenter.default.removeObserver(observer)
            }
            hideObservers = []
        }

        private func restoreLayout(animatingWith note: Notification?) {
            guard let window else { return }
            let layout = {
                window.setNeedsLayout()
                var controller = window.rootViewController
                while let current = controller {
                    current.view.setNeedsLayout()
                    current.view.layoutIfNeeded()
                    controller = current.presentedViewController
                }
                window.layoutIfNeeded()
            }
            if let note,
               let duration = note.userInfo?[UIResponder.keyboardAnimationDurationUserInfoKey] as? Double,
               duration > 0 {
                let curveRaw = note.userInfo?[UIResponder.keyboardAnimationCurveUserInfoKey] as? UInt ?? 0
                UIView.animate(
                    withDuration: duration,
                    delay: 0,
                    options: UIView.AnimationOptions(rawValue: curveRaw << 16)
                ) {
                    layout()
                }
            } else {
                layout()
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
    /// keyboard, dragging a scrollable list dismisses it interactively, and
    /// the layout is forced back to full-screen when the keyboard hides.
    /// Attach once at the root (`ContentView`); sheets are covered too.
    func dismissKeyboardOnTapOutside() -> some View {
        background(KeyboardDismissInstaller())
            .scrollDismissesKeyboard(.interactively)
    }
}
