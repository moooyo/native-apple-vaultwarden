import UIKit
import UniformTypeIdentifiers
import AppShared

@MainActor
enum Clipboard {
    static func copy(_ value: String) {
        var options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true]
        if let seconds = AppShared.Preference.clipboardLifetime(in: AppShared.Preference.defaults) {
            options[.expirationDate] = Date().addingTimeInterval(seconds)
        }
        UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: value]], options: options)
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
    }
}
