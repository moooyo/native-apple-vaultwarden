import SwiftUI
import VaultDesignSystem

/// Opaque full-screen privacy shield covering the UI whenever the scene is inactive,
/// backgrounded, or awaiting foreground SQLCipher reopen and monotonic auto-lock evaluation.
///
/// Appears instantaneously (zero animation delay) so the OS app-switcher snapshot never
/// captures unredacted vault content, and fades smoothly when dismissed.
struct IOSPrivacyShield: View {
    let isVisible: Bool

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Group {
            if isVisible {
                ZStack {
                    VaultTokens.Colors.groupedBackground
                        .ignoresSafeArea()

                    VStack(spacing: VaultTokens.Spacing.md) {
                        OpenVaultMark(size: 76)

                        Text("OpenVault")
                            .font(VaultTokens.Typography.title)
                            .foregroundStyle(.primary)
                    }
                    .accessibilityHidden(true)
                }
                .contentShape(Rectangle())
                .allowsHitTesting(true)
                .accessibilityElement(children: .ignore)
                .accessibilityHidden(true)
                .transition(.opacity)
            }
        }
        .transaction { transaction in
            if isVisible {
                transaction.animation = nil
            } else {
                transaction.animation = VaultMotion.standard(reduceMotion: reduceMotion)
            }
        }
    }
}
