#if os(macOS)
import AppKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI

/// SwiftUI bridge around macOS AppKit's native `LAAuthenticationView(context:controlSize:)`.
///
/// `LAAuthenticationView` renders at a fixed `fittingSize` per control size
/// (`.mini`: 16×16, `.small`: 32×32, `.regular`: 64×64, `.large`: 128×128) and ignores smaller
/// SwiftUI frame constraints. Call sites should match their container `.frame` to the chosen
/// control size and pair with `.id(ObjectIdentifier(context))` so each fresh `LAContext` mounts
/// a new authentication view.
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
