import Foundation
import UIKit

/// Privacy-preserving iOS/iPadOS pasteboard helper.
///
/// Copies secrets exclusively with `.localOnly` (preventing Handoff / Universal Clipboard
/// propagation) and an OS-enforced `.expirationDate` so the system clears copied credentials
/// even if OpenVault is suspended or terminated. Tracks `lastOwnedChangeCount` so vault lock
/// and sign-out can immediately wipe owned secrets without disturbing unrelated clipboard data.
@MainActor
final class IOSClipboard: Sendable {
    private var lastOwnedChangeCount: Int?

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
        lastOwnedChangeCount = UIPasteboard.general.changeCount
    }

    /// Copies a non-secret share link or identifier without local-only expiration constraints.
    func copyPlaintext(_ value: String) {
        lastOwnedChangeCount = nil
        UIPasteboard.general.string = value
    }

    /// Clears `UIPasteboard.general` immediately only if OpenVault still owns the current
    /// secret entry (matching `lastOwnedChangeCount`).
    func clearIfOwned() {
        guard let expectedChangeCount = lastOwnedChangeCount else { return }
        lastOwnedChangeCount = nil
        if UIPasteboard.general.changeCount == expectedChangeCount {
            UIPasteboard.general.items = []
        }
    }
}
