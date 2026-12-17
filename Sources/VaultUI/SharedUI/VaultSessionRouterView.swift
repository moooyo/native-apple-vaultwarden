import SwiftUI
import VaultCore

/// Shared root session phase router used by both macOS and iOS host apps.
public struct VaultSessionRouterView<UnlockedContent: View>: View {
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
        Group {
            switch store.phase {
            case .signedOut:
                LoginScreen(viewModel: loginViewModel, onAuthenticated: onAuthenticated)

            case .locked(let account):
                UnlockScreen(
                    store: store,
                    account: account,
                    isBiometricAutoTriggerPaused: isBiometricAutoTriggerPaused,
                    onSignOut: onSignOut
                )

            case .unlocked(let account):
                unlockedContent(account)
            }
        }
        .onChange(of: store.phase) { _, newPhase in
            if case .signedOut = newPhase {
                loginViewModel = LoginViewModel(store: store)
            }
        }
    }
}
