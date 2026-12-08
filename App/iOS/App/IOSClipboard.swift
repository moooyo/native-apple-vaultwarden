import Foundation
import UIKit

/// Privacy-preserving iOS/iPadOS pasteboard helper.
///
/// Copies secrets exclusively with `.localOnly` (preventing Handoff / Universal Clipboard
/// propagation) and an OS-enforced `.expirationDate` so the system clears copied credentials
/// even if OpenVault is suspended or terminated.
@MainActor
struct IOSClipboard: Sendable {
    init() {}

    /// Copies a secret string to the local pasteboard with optional OS-level expiration.
    func copySecret(_ value: String, lifetime: TimeInterval?) {
        var options: [UIPasteboard.OptionsKey: Any] = [
            .localOnly: true,
        ]
        if let lifetime, lifetime > 0 {
            options[.expirationDate] = Date().addingTimeInterval(lifetime)
        }
        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: value]],
            options: options
        )
    }

    /// Copies a non-secret share link or identifier without local-only expiration constraints.
    func copyPlaintext(_ value: String) {
        UIPasteboard.general.string = value
    }
}
