#if os(macOS)
import AppKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI

/// Helper classifying macOS `LAAuthenticationView` presentation incompatibility errors
/// (e.g. `LAError.invalidDimensions` and `LAErrorDomain -1007` observed on macOS seeds)
/// so callers cleanly fall back to standard `LAContext.evaluatePolicy` system dialogs (§3.7, §12).
public enum MacEmbeddedTouchIDCompatibility: Sendable {
    public static func isIncompatiblePresentationError(_ error: any Error) -> Bool {
        let nsError = error as NSError
        guard nsError.domain == LAError.errorDomain else {
            return false
        }
        return nsError.code == LAError.invalidDimensions.rawValue || nsError.code == -1007
    }
}

/// SwiftUI bridge around macOS AppKit's native `LAAuthenticationView(context:controlSize:)`.
///
/// AppKit's `LAAuthenticationView` renders at a fixed `fittingSize` per control size
/// (`.mini`: 16×16, `.small`: 32×32, `.regular`: 64×64, `.large`: 128×128) and ignores smaller
/// SwiftUI frame constraints. Call sites should match their container `.frame` to the chosen
/// control size so the fingerprint glyph never overflows adjacent labels.
///
/// Always pair with `.id(ObjectIdentifier(context))` at the call site so each fresh
/// `LAContext` mounts a new `LAAuthenticationView`, and yield one layout turn before
/// invoking `evaluatePolicy` so the view is attached to its host window.
public struct MacEmbeddedTouchIDView: NSViewRepresentable {
    public let context: LAContext
    public let controlSize: NSControl.ControlSize

    public init(
        context: LAContext,
        controlSize: NSControl.ControlSize = .regular
    ) {
        self.context = context
        self.controlSize = controlSize
    }

    public func makeNSView(context _: Context) -> LAAuthenticationView {
        let view = LAAuthenticationView(context: self.context, controlSize: controlSize)
        view.setContentHuggingPriority(.required, for: .horizontal)
        view.setContentHuggingPriority(.required, for: .vertical)
        return view
    }

    public func updateNSView(_ nsView: LAAuthenticationView, context _: Context) {}
}
#endif
