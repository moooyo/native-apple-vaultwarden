import SwiftUI
import VaultCore

/// Shared root session phase router with interruptible lock/unlock transitions.
public struct VaultSessionRouterView<UnlockedContent: View>: View {
    private enum PhaseKind: Equatable {
        case signedOut
        case locked(String)
        case unlocked(String)
    }

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorSchemeContrast) private var contrast

    private let store: VaultStore
    private let isBiometricAutoTriggerPaused: Bool
    private let animatePhaseTransitions: Bool
    private let onAuthenticated: () -> Void
    private let onSignOut: () -> Void
    @ViewBuilder private let unlockedContent: (AccountInfo) -> UnlockedContent

    @State private var loginViewModel: LoginViewModel
    @State private var loginGeneration: UInt64 = 0
    @State private var reauthViewModel: LoginViewModel?
    @State private var dismissedReauthBannerForAccountID: String?

    public init(
        store: VaultStore,
        isBiometricAutoTriggerPaused: Bool = false,
        animatePhaseTransitions: Bool = true,
        onAuthenticated: @escaping () -> Void = {},
        onSignOut: @escaping () -> Void,
        @ViewBuilder unlockedContent: @escaping (AccountInfo) -> UnlockedContent
    ) {
        self.store = store
        self.isBiometricAutoTriggerPaused = isBiometricAutoTriggerPaused
        self.animatePhaseTransitions = animatePhaseTransitions
        self.onAuthenticated = onAuthenticated
        self.onSignOut = onSignOut
        self.unlockedContent = unlockedContent
        self._loginViewModel = State(initialValue: LoginViewModel(store: store))
    }

    private var phaseKind: PhaseKind {
        switch store.phase {
        case .signedOut: .signedOut
        case .locked(let account): .locked(account.id)
        case .unlocked(let account): .unlocked(account.id)
        }
    }

    private var reauthenticationAccount: AccountInfo? {
        switch store.phase {
        case .signedOut:
            return nil
        case .locked(let account), .unlocked(let account):
            return account.sessionStatus == .reauthenticationRequired ? account : nil
        }
    }

    private var isReauthSheetPresented: Binding<Bool> {
        Binding(
            get: { reauthViewModel != nil },
            set: { presented in
                if !presented {
                    dismissReauthentication()
                }
            }
        )
    }

    public var body: some View {
        ZStack {
            switch store.phase {
            case .signedOut:
                LoginScreen(viewModel: loginViewModel, onAuthenticated: onAuthenticated)
                    .id(loginGeneration)
                    .transition(.opacity)

            case .locked(let account):
                UnlockScreen(
                    store: store,
                    account: account,
                    isBiometricAutoTriggerPaused: isBiometricAutoTriggerPaused || reauthViewModel != nil,
                    onSignOut: onSignOut
                )
                .transition(VaultMotion.lockScreenRemovalTransition(reduceMotion: reduceMotion))

            case .unlocked(let account):
                unlockedContent(account)
                    .transition(.opacity)
            }
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            if let account = reauthenticationAccount,
               dismissedReauthBannerForAccountID != account.id {
                reauthenticationBanner(for: account)
            }
        }
        .animation(
            animatePhaseTransitions ? VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.30) : nil,
            value: phaseKind
        )
        .sheet(isPresented: isReauthSheetPresented, onDismiss: dismissReauthentication) {
            if let vm = reauthViewModel {
                reauthenticationSheet(viewModel: vm)
            }
        }
        .onChange(of: phaseKind) { oldKind, newKind in
            if oldKind == .signedOut && newKind != .signedOut {
                loginViewModel.clearSecretsOnBackground()
                loginViewModel = LoginViewModel(store: store)
                loginGeneration &+= 1
            } else if newKind == .signedOut {
                dismissReauthentication()
                dismissedReauthBannerForAccountID = nil
            }
        }
        .onChange(of: reauthenticationAccount?.id) { _, accountID in
            if accountID == nil {
                dismissReauthentication()
                dismissedReauthBannerForAccountID = nil
            }
        }
    }

    private func presentReauthentication(for account: AccountInfo) {
        let vm = LoginViewModel(store: store, initialServerURL: account.serverURL)
        vm.email = account.email
        reauthViewModel = vm
    }

    private func dismissReauthentication() {
        reauthViewModel?.clearSecretsOnBackground()
        reauthViewModel = nil
    }

    private func reauthenticationBanner(for account: AccountInfo) -> some View {
        HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(VaultTokens.Colors.fair)
                .accessibilityHidden(true)

            Text("Your session expired. Sign in again to reconnect.", bundle: .module)
                .font(VaultTokens.Typography.footnote)
                .fixedSize(horizontal: false, vertical: true)

            Spacer(minLength: VaultTokens.Spacing.xs)

            Button {
                presentReauthentication(for: account)
            } label: {
                Text("Sign In Again", bundle: .module)
                    .font(VaultTokens.Typography.footnote.weight(.semibold))
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .controlSize(.small)

            if store.isUnlocked {
                Button {
                    dismissedReauthBannerForAccountID = account.id
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        #if !os(macOS)
                        .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                        .contentShape(Rectangle())
                        #endif
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(Text("Dismiss", bundle: .module))
            }
        }
        .padding(.horizontal, VaultTokens.Spacing.md)
        .padding(.vertical, VaultTokens.Spacing.sm)
        .background(VaultTokens.Colors.fair.opacity(contrast == .increased ? 0.20 : 0.14))
        .overlay(alignment: .bottom) {
            Divider()
        }
    }

    @ViewBuilder
    private func reauthenticationSheet(viewModel: LoginViewModel) -> some View {
        #if os(macOS)
        ZStack(alignment: .topTrailing) {
            LoginScreen(viewModel: viewModel) {
                dismissReauthentication()
                dismissedReauthBannerForAccountID = nil
                onAuthenticated()
            }
            Button(role: .cancel) {
                dismissReauthentication()
            } label: {
                Text("Cancel", bundle: .module)
            }
            .buttonStyle(.bordered)
            .buttonBorderShape(.capsule)
            .keyboardShortcut(viewModel.twoFactorChallenge == nil ? .cancelAction : nil)
            .padding(16)
        }
        .frame(width: 560, height: 500)
        #else
        NavigationStack {
            LoginScreen(viewModel: viewModel) {
                dismissReauthentication()
                dismissedReauthBannerForAccountID = nil
                onAuthenticated()
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel) {
                        dismissReauthentication()
                    } label: {
                        Image(systemName: "xmark")
                    }
                    .accessibilityLabel(Text("Cancel", bundle: .module))
                }
            }
        }
        #endif
    }
}
