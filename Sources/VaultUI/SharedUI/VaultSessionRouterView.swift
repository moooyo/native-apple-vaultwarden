import SwiftUI
import VaultCore

/// Shared root session phase router with interruptible lock/unlock transitions.
public struct VaultSessionRouterView<UnlockedContent: View>: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private let store: VaultStore
    private let isBiometricAutoTriggerPaused: Bool
    private let onAuthenticated: () -> Void
    private let onSignOut: () -> Void
    @ViewBuilder private let unlockedContent: (AccountInfo) -> UnlockedContent

    @State private var loginViewModel: LoginViewModel

    public init(
        store: VaultStore,
        isBiometricAutoTriggerPaused: Bool = false,
        onAuthenticated: @escaping () -> Void = {},
        onSignOut: @escaping () -> Void,
        @ViewBuilder unlockedContent: @escaping (AccountInfo) -> UnlockedContent
    ) {
        self.store = store
        self.isBiometricAutoTriggerPaused = isBiometricAutoTriggerPaused
        self.onAuthenticated = onAuthenticated
        self.onSignOut = onSignOut
        self.unlockedContent = unlockedContent
        self._loginViewModel = State(initialValue: LoginViewModel(store: store))
    }

    public var body: some View {
        ZStack {
            switch store.phase {
            case .signedOut:
                LoginScreen(viewModel: loginViewModel, onAuthenticated: onAuthenticated)
                    .transition(.opacity)

            case .locked(let account):
                UnlockScreen(
                    store: store,
                    account: account,
                    isBiometricAutoTriggerPaused: isBiometricAutoTriggerPaused,
                    onSignOut: onSignOut
                )
                .transition(VaultMotion.lockScreenRemovalTransition(reduceMotion: reduceMotion))

            case .unlocked(let account):
                unlockedContent(account)
                    .transition(.opacity)
            }
        }
        .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.30), value: store.phase)
        .onChange(of: store.phase) { _, newPhase in
            if case .signedOut = newPhase {
                loginViewModel = LoginViewModel(store: store)
            }
        }
    }
}
