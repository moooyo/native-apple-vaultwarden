import SwiftUI
import VaultCore
import VaultUI
#if os(macOS)
import AppKit
#endif

/// Normalized outcome of a single AutoFill biometric unlock attempt.
enum AutoFillBiometricAttemptResult: Sendable {
    case succeeded
    case cancelled
    case userFallback
    case embeddedUnavailable
    case biometricInvalidated(String)
    case authFailed(String?)
    case otherError(String)

    static func mapError(_ error: Error) -> AutoFillBiometricAttemptResult {
        if error is CancellationError {
            return .cancelled
        }
        if let coreError = error as? VaultCoreError {
            switch coreError {
            case .cancelled, .securityBridge(.userCancelled):
                return .cancelled
            case .securityBridge(.userFallback):
                return .userFallback
            case .securityBridge(.embeddedPresentationUnavailable):
                return .embeddedUnavailable
            case .securityBridge(.biometricInvalidated):
                return .biometricInvalidated(coreError.localizedDescription)
            case .securityBridge(.authenticationFailed):
                return .authFailed(nil)
            default:
                return .otherError(coreError.localizedDescription)
            }
        }
        if let bridgeError = error as? SecurityBridgeError {
            switch bridgeError {
            case .userCancelled:
                return .cancelled
            case .userFallback:
                return .userFallback
            case .embeddedPresentationUnavailable:
                return .embeddedUnavailable
            case .biometricInvalidated:
                return .biometricInvalidated(bridgeError.localizedDescription)
            case .authenticationFailed:
                return .authFailed(nil)
            default:
                return .otherError(bridgeError.localizedDescription)
            }
        }
        return .otherError(error.localizedDescription)
    }
}

/// Shared circular Liquid Glass close button used in AutoFill sheet headers.
struct AutoFillCloseButton: View {
    let cancelsWithEscape: Bool
    let action: () -> Void

    init(cancelsWithEscape: Bool = true, action: @escaping () -> Void) {
        self.cancelsWithEscape = cancelsWithEscape
        self.action = action
    }

    var body: some View {
        Button(action: action) {
            Image(systemName: "xmark")
                .font(.system(size: 16, weight: .semibold))
                .frame(width: 36, height: 36)
                .glassEffect(.regular.interactive(), in: Circle())
                .frame(width: 44, height: 44)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .keyboardShortcut(cancelsWithEscape ? .cancelAction : nil)
        .accessibilityLabel(Text("Close", bundle: .vaultUI))
    }
}

/// Shared biometric + Master Password unlock control used by both direct AutoFill auth
/// and the locked credential picker so both surfaces share identical styling and behavior.
struct AutoFillUnlockControl: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    #if os(macOS)
    @Environment(\.controlActiveState) private var controlActiveState
    #endif

    let canUseBiometrics: Bool
    @Binding var showPasswordInput: Bool
    let submitTitleKey: LocalizedStringKey
    let initialError: String?
    let onUnlockWithBiometrics: (@MainActor @Sendable (BiometricContextBox?) async -> AutoFillBiometricAttemptResult)?
    let onUnlockWithPassword: @MainActor @Sendable (String) async throws -> Void
    let onBiometricsInvalidated: (@MainActor @Sendable () -> Void)?
    let onCancel: @MainActor @Sendable () -> Void

    @State private var password = ""
    @State private var isPasswordBusy = false
    @State private var biometricsInvalidated = false
    @State private var errorMessage: String?
    @State private var biometricFailed = false
    @State private var shakeTrigger = 0
    @State private var passwordTask: Task<Void, Never>?

    #if os(macOS)
    @State private var biometrics = MacEmbeddedBiometricController()
    @State private var hostWindow: NSWindow?
    @State private var hostWindowIsKey: Bool?
    @State private var isPasswordFieldFocused = false
    @State private var passwordFocusTrigger = 0
    @FocusState private var isKeyCaptureFocused: Bool
    #else
    @State private var revealPassword = false
    @State private var isBiometricBusy = false
    @State private var biometricTask: Task<Void, Never>?
    @FocusState private var isIOSPasswordFocused: Bool
    #endif

    init(
        canUseBiometrics: Bool,
        showPasswordInput: Binding<Bool>,
        submitTitleKey: LocalizedStringKey = "Unlock",
        initialError: String? = nil,
        onUnlockWithBiometrics: (@MainActor @Sendable (BiometricContextBox?) async -> AutoFillBiometricAttemptResult)?,
        onUnlockWithPassword: @escaping @MainActor @Sendable (String) async throws -> Void,
        onBiometricsInvalidated: (@MainActor @Sendable () -> Void)? = nil,
        onCancel: @escaping @MainActor @Sendable () -> Void
    ) {
        self.canUseBiometrics = canUseBiometrics
        self._showPasswordInput = showPasswordInput
        self.submitTitleKey = submitTitleKey
        self.initialError = initialError
        self.onUnlockWithBiometrics = onUnlockWithBiometrics
        self.onUnlockWithPassword = onUnlockWithPassword
        self.onBiometricsInvalidated = onBiometricsInvalidated
        self.onCancel = onCancel
        _errorMessage = State(initialValue: initialError)
    }

    private var effectiveBiometrics: Bool {
        canUseBiometrics && !biometricsInvalidated && onUnlockWithBiometrics != nil
    }

    private var passwordVisible: Bool {
        showPasswordInput || !effectiveBiometrics
    }

    private var canReturnToBiometrics: Bool {
        passwordVisible && effectiveBiometrics && !isPasswordBusy
    }

    var body: some View {
        #if os(macOS)
        macBody
        #else
        iosBody
        #endif
    }

    // MARK: - macOS Embedded Touch ID + Implicit Master Password

    #if os(macOS)
    private static let isAppExtension: Bool =
        Bundle.main.bundleURL.pathExtension == "appex"

    private var isWindowForeground: Bool {
        (hostWindowIsKey ?? (controlActiveState == .key))
            || (Self.isAppExtension && controlActiveState == .key)
    }

    private var supportsEmbeddedBiometrics: Bool {
        effectiveBiometrics && !biometrics.fallbackActive
    }

    private var isShowingEmbeddedTouchID: Bool {
        isWindowForeground
            && supportsEmbeddedBiometrics
            && !passwordVisible
            && biometrics.contextBox != nil
    }

    private var isBusy: Bool {
        isPasswordBusy || biometrics.isRunning
    }

    private var macBody: some View {
        let fieldShape = RoundedRectangle(cornerRadius: 18, style: .continuous)

        return VStack(spacing: 0) {
            if effectiveBiometrics && !passwordVisible {
                macTouchIDGlyph
                    .padding(.top, 4)
            }

            // Shared 40pt slot: Touch ID status when idle, Master Password capsule on typing or fallback.
            ZStack {
                if !passwordVisible {
                    Group {
                        if biometrics.isRunning && !isShowingEmbeddedTouchID {
                            Text("Unlocking…", bundle: .vaultUI)
                        } else if biometricFailed {
                            Text("Try Again", bundle: .vaultUI)
                        } else {
                            Text("Unlock with Touch ID", bundle: .vaultUI)
                        }
                    }
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(.primary)
                    .contentTransition(.opacity)
                    .transition(.opacity.combined(with: .offset(y: -6)))
                } else {
                    let showsFocusRing = isPasswordFieldFocused && isWindowForeground
                    HStack(spacing: 6) {
                        MacSecurePasswordField(
                            text: $password,
                            isFocused: $isPasswordFieldFocused,
                            focusTrigger: passwordFocusTrigger,
                            autoFocus: true,
                            isDisabled: isPasswordBusy,
                            accessibilityLabel: String(localized: "Master Password", bundle: .vaultUI),
                            onSubmit: { submitPassword() },
                            onCancel: {
                                if canReturnToBiometrics {
                                    returnToMacTouchID()
                                    return true
                                }
                                cancelAllAuth()
                                onCancel()
                                return true
                            }
                        )
                        .macPlaceholder(when: password.isEmpty) {
                            Text("Master Password", bundle: .vaultUI)
                                .font(.system(size: 14))
                        }
                        .privacySensitive()
                        .onChange(of: password) { _, newValue in
                            if !newValue.isEmpty {
                                errorMessage = nil
                            }
                        }

                        Button(action: submitPassword) {
                            Group {
                                if isPasswordBusy {
                                    ProgressView()
                                        .controlSize(.mini)
                                } else {
                                    Image(systemName: "arrow.right")
                                        .font(.system(size: 13, weight: .semibold))
                                }
                            }
                            .foregroundStyle(
                                (password.isEmpty && !isPasswordBusy)
                                    ? AnyShapeStyle(colorScheme == .dark ? Color.white.opacity(0.45) : Color.black.opacity(0.40))
                                    : AnyShapeStyle(VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast))
                            )
                            .frame(width: 28, height: 28)
                            .background(
                                (password.isEmpty && !isPasswordBusy)
                                    ? (colorScheme == .dark ? VaultTokens.Colors.subtleFill : Color.black.opacity(0.08))
                                    : Color.accentColor,
                                in: Circle()
                            )
                        }
                        .buttonStyle(.plain)
                        .disabled(password.isEmpty || isPasswordBusy)
                        .accessibilityLabel(Text(submitTitleKey, bundle: .vaultUI))
                    }
                    .padding(.leading, 14)
                    .padding(.trailing, 4)
                    .frame(width: 280, height: 36)
                    .background(VaultTokens.Colors.cardBackground, in: fieldShape)
                    .clipShape(fieldShape)
                    .overlay {
                        fieldShape.strokeBorder(
                            showsFocusRing ? Color.accentColor.opacity(0.80) : VaultTokens.Colors.separator,
                            lineWidth: showsFocusRing ? 1.75 : (contrast == .increased ? 1 : 0.5)
                        )
                    }
                    .overlay {
                        if showsFocusRing {
                            fieldShape
                                .stroke(Color.accentColor.opacity(colorScheme == .dark ? 0.30 : 0.24), lineWidth: 3.5)
                                .padding(-1.5)
                        }
                    }
                    .vaultShake(trigger: biometricFailed ? 0 : shakeTrigger)
                    .transition(reduceMotion ? .opacity : .scale(scale: 0.94).combined(with: .opacity))
                }
            }
            .frame(width: 280, height: 40)
            .padding(.top, (effectiveBiometrics && !passwordVisible) ? 8 : 6)
            .animation(VaultMotion.smooth(reduceMotion: reduceMotion), value: passwordVisible)

            if canReturnToBiometrics {
                Button {
                    returnToMacTouchID()
                } label: {
                    Text("Use Touch ID", bundle: .vaultUI)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(Color.accentColor)
                        .padding(.vertical, 2)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .padding(.top, 8)
            }

            Group {
                if let errorMessage, !errorMessage.isEmpty {
                    Text(errorMessage)
                        .font(VaultTokens.Typography.macSubheadline)
                        .foregroundStyle(VaultTokens.Colors.error)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 300)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(minHeight: 20, alignment: .top)
            .padding(.top, 8)
        }
        .frame(maxWidth: .infinity)
        .contentShape(Rectangle())
        .onTapGesture {
            if canReturnToBiometrics {
                returnToMacTouchID()
            }
        }
        .focusable(effectiveBiometrics && !passwordVisible)
        .focused($isKeyCaptureFocused)
        .focusEffectDisabled()
        .macWindowKeyFocusObserver(window: $hostWindow, isKey: $hostWindowIsKey)
        .onAppear {
            biometrics.resetFallback()
            if passwordVisible {
                passwordFocusTrigger &+= 1
            } else {
                isKeyCaptureFocused = true
                armMacTouchIDIfForeground(automatic: true)
            }
        }
        .onDisappear {
            cancelAllAuth()
        }
        .onChange(of: initialError) { _, newValue in
            if let newValue, !newValue.isEmpty {
                errorMessage = newValue
            }
        }
        .onChange(of: isWindowForeground) { _, isForeground in
            if isForeground {
                if effectiveBiometrics && !passwordVisible {
                    isKeyCaptureFocused = true
                }
                if supportsEmbeddedBiometrics && !passwordVisible {
                    biometrics.resetRetries()
                    armMacTouchIDIfForeground(automatic: true)
                }
            } else {
                if !isPasswordBusy {
                    password = ""
                }
                if supportsEmbeddedBiometrics {
                    biometrics.cancel()
                }
            }
        }
        .onChange(of: showPasswordInput) { _, showingPassword in
            if showingPassword {
                biometrics.cancel()
                passwordFocusTrigger &+= 1
            } else if effectiveBiometrics {
                password = ""
                errorMessage = nil
                biometricFailed = false
                isKeyCaptureFocused = true
                biometrics.resetRetries()
                armMacTouchIDIfForeground(automatic: true)
            }
        }
        .onKeyPress { press in
            if press.key == .escape {
                if canReturnToBiometrics {
                    returnToMacTouchID()
                    return .handled
                }
                cancelAllAuth()
                onCancel()
                return .handled
            }
            let isBlockingBusy = isBusy && !isShowingEmbeddedTouchID
            guard !passwordVisible, !isBlockingBusy else { return .ignored }
            if press.key == .return {
                if !isShowingEmbeddedTouchID {
                    biometrics.resetRetries()
                    startMacBiometricAuth(automatic: false)
                }
                return .handled
            }
            let ch = press.characters
            if press.modifiers.isDisjoint(with: [.command, .control]),
               !ch.isEmpty, ch != " ", ch != "\t", ch != "\r", ch != "\n",
               ch.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }) {
                biometrics.cancel()
                biometricFailed = false
                errorMessage = nil
                password = ch
                withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                    showPasswordInput = true
                }
                passwordFocusTrigger &+= 1
                return .handled
            }
            return .ignored
        }
    }

    @ViewBuilder
    private var macTouchIDGlyph: some View {
        if isShowingEmbeddedTouchID, let box = biometrics.contextBox {
            MacEmbeddedTouchIDView(context: box.context, controlSize: .regular)
                .id(ObjectIdentifier(box.context))
                .frame(width: 64, height: 64)
                .transaction { $0.animation = nil }
                .accessibilityLabel(Text("Unlock with Touch ID", bundle: .vaultUI))
        } else {
            Button {
                biometrics.resetRetries()
                startMacBiometricAuth(automatic: false)
            } label: {
                ZStack {
                    if biometrics.isRunning {
                        ProgressView().controlSize(.regular)
                    } else {
                        Image(systemName: "touchid")
                            .font(.system(size: 46, weight: .light))
                            .foregroundStyle(
                                LinearGradient(
                                    colors: [
                                        Color(red: 1.0, green: 0.361, blue: 0.510),
                                        Color(red: 0.878, green: 0.141, blue: 0.298),
                                    ],
                                    startPoint: .top,
                                    endPoint: .bottom
                                )
                            )
                            .opacity(isWindowForeground ? 1.0 : 0.32)
                            .saturation(isWindowForeground ? 1.0 : 0.0)
                    }
                }
                .frame(width: 64, height: 64)
                .contentShape(Rectangle())
                .vaultShake(trigger: biometricFailed ? shakeTrigger : 0)
            }
            .buttonStyle(.plain)
            .disabled(isBusy)
            .accessibilityLabel(Text("Unlock with Touch ID", bundle: .vaultUI))
        }
    }

    private func returnToMacTouchID() {
        guard canReturnToBiometrics else { return }
        password = ""
        errorMessage = nil
        biometricFailed = false
        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
            showPasswordInput = false
        }
        isKeyCaptureFocused = true
        biometrics.resetRetries()
        armMacTouchIDIfForeground(automatic: true)
    }

    private func armMacTouchIDIfForeground(automatic: Bool) {
        guard effectiveBiometrics,
              isWindowForeground,
              !passwordVisible,
              !isBusy else {
            return
        }
        startMacBiometricAuth(automatic: automatic)
    }

    private func startMacBiometricAuth(automatic: Bool) {
        guard effectiveBiometrics,
              let onUnlockWithBiometrics,
              !isBusy else {
            return
        }
        errorMessage = nil
        biometricFailed = false
        let useEmbedded = supportsEmbeddedBiometrics && isWindowForeground && !passwordVisible
        biometrics.start(
            automatic: automatic,
            useEmbedded: useEmbedded,
            allowAutomaticSystemFallback: true,
            canRearm: { effectiveBiometrics && isWindowForeground && !passwordVisible },
            evaluate: { box in
                let result = await onUnlockWithBiometrics(box)
                switch result {
                case .succeeded:
                    return .succeeded
                case .cancelled:
                    return .cancelled
                case .userFallback:
                    return .userFallback
                case .embeddedUnavailable:
                    return .embeddedUnavailable
                case .biometricInvalidated(let message):
                    self.biometricsInvalidated = true
                    self.onBiometricsInvalidated?()
                    return .otherError(message)
                case .authFailed(let message):
                    return .authFailed(message)
                case .otherError(let message):
                    return .otherError(message)
                }
            },
            onOutcome: { outcome, _ in
                switch outcome {
                case .succeeded:
                    errorMessage = nil
                    biometricFailed = false
                case .cancelled, .embeddedUnavailable:
                    break
                case .userFallback:
                    biometricFailed = false
                    errorMessage = nil
                    withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                        showPasswordInput = true
                    }
                    passwordFocusTrigger &+= 1
                case .authFailed(let message):
                    biometricFailed = true
                    errorMessage = message ?? String(localized: "Touch ID not recognized", bundle: .vaultUI)
                    shakeTrigger &+= 1
                case .otherError(let message):
                    biometricFailed = true
                    errorMessage = message
                    shakeTrigger &+= 1
                    if biometricsInvalidated {
                        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                            showPasswordInput = true
                        }
                        passwordFocusTrigger &+= 1
                    }
                }
            }
        )
    }
    #endif

    // MARK: - iOS / iPadOS Biometric + Master Password

    #if os(iOS)
    private var iosBody: some View {
        let biometry = VaultBiometryDisplay.current
        return VStack(spacing: 12) {
            if passwordVisible {
                HStack(spacing: 8) {
                    Group {
                        if revealPassword {
                            TextField("", text: $password, prompt: Text("Master Password", bundle: .vaultUI))
                                .autocorrectionDisabled()
                                .textInputAutocapitalization(.never)
                        } else {
                            SecureField("", text: $password, prompt: Text("Master Password", bundle: .vaultUI))
                        }
                    }
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .disablePasswordAutoFill()
                    .privacySensitive()
                    .focused($isIOSPasswordFocused)
                    .onSubmit { submitPassword() }

                    Button {
                        revealPassword.toggle()
                        isIOSPasswordFocused = true
                    } label: {
                        Image(systemName: revealPassword ? "eye.slash" : "eye")
                            .foregroundStyle(.secondary)
                            .frame(
                                minWidth: VaultTokens.Spacing.minTouchTarget,
                                minHeight: VaultTokens.Spacing.minTouchTarget
                            )
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(Text(revealPassword ? "Hide password" : "Show password", bundle: .vaultUI))
                }
                .padding(.leading, 12)
                .padding(.trailing, 4)
                .frame(minHeight: 44)
                .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay {
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                }
                .frame(maxWidth: 300)
                .vaultShake(trigger: biometricFailed ? 0 : shakeTrigger)

                if let errorMessage, !errorMessage.isEmpty {
                    ErrorBannerView(message: errorMessage)
                        .frame(maxWidth: 300)
                }

                Button(action: submitPassword) {
                    if isPasswordBusy {
                        ProgressView().controlSize(.small)
                            .frame(maxWidth: .infinity)
                    } else {
                        Text(submitTitleKey, bundle: .vaultUI)
                            .frame(maxWidth: .infinity)
                    }
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .controlSize(.large)
                .frame(maxWidth: 300)
                .disabled(isPasswordBusy || password.isEmpty)

                if canReturnToBiometrics {
                    Button {
                        password = ""
                        revealPassword = false
                        errorMessage = nil
                        showPasswordInput = false
                        triggerIOSBiometrics()
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: biometry.symbolName)
                            biometry.unlockTitle
                        }
                        .font(.subheadline)
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(Color.accentColor)
                    .padding(.top, 2)
                }
            } else {
                if let errorMessage, !errorMessage.isEmpty {
                    ErrorBannerView(message: errorMessage)
                        .frame(maxWidth: 300)
                }

                Button(action: triggerIOSBiometrics) {
                    HStack(spacing: 8) {
                        if isBiometricBusy {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: biometry.symbolName)
                        }
                        biometry.unlockTitle
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .controlSize(.large)
                .frame(maxWidth: 280)
                .disabled(isBiometricBusy)

                Button {
                    errorMessage = nil
                    showPasswordInput = true
                    isIOSPasswordFocused = true
                } label: {
                    Text("Use Master Password", bundle: .vaultUI)
                        .font(.subheadline)
                }
                .buttonStyle(.plain)
                .foregroundStyle(Color.accentColor)
                .padding(.top, 2)
            }
        }
        .onAppear {
            if passwordVisible {
                isIOSPasswordFocused = true
            }
        }
        .onDisappear {
            cancelAllAuth()
        }
        .onChange(of: initialError) { _, newValue in
            if let newValue, !newValue.isEmpty {
                errorMessage = newValue
            }
        }
    }

    private func triggerIOSBiometrics() {
        guard effectiveBiometrics, let onUnlockWithBiometrics, !isBiometricBusy else { return }
        biometricTask?.cancel()
        isBiometricBusy = true
        errorMessage = nil
        biometricFailed = false
        biometricTask = Task { @MainActor in
            let result = await onUnlockWithBiometrics(nil)
            guard !Task.isCancelled else { return }
            isBiometricBusy = false
            biometricTask = nil
            switch result {
            case .succeeded, .cancelled, .embeddedUnavailable:
                break
            case .userFallback:
                showPasswordInput = true
                isIOSPasswordFocused = true
            case .biometricInvalidated(let message):
                biometricsInvalidated = true
                onBiometricsInvalidated?()
                errorMessage = message
                showPasswordInput = true
                isIOSPasswordFocused = true
            case .authFailed(let message):
                biometricFailed = true
                errorMessage = message ?? String(localized: "Biometric authentication failed.", bundle: .vaultUI)
                shakeTrigger &+= 1
            case .otherError(let message):
                biometricFailed = true
                errorMessage = message
                shakeTrigger &+= 1
            }
        }
    }
    #endif

    // MARK: - Shared Password Submission & Teardown

    private func submitPassword() {
        let candidate = password
        guard !candidate.isEmpty, !isPasswordBusy else { return }
        isPasswordBusy = true
        biometricFailed = false
        errorMessage = nil
        password = ""
        #if os(iOS)
        revealPassword = false
        #endif
        passwordTask?.cancel()
        passwordTask = Task { @MainActor in
            do {
                try await onUnlockWithPassword(candidate)
                passwordTask = nil
            } catch {
                guard !Task.isCancelled else { return }
                passwordTask = nil
                isPasswordBusy = false
                errorMessage = error.localizedDescription
                shakeTrigger &+= 1
                #if os(macOS)
                passwordFocusTrigger &+= 1
                #else
                isIOSPasswordFocused = true
                #endif
            }
        }
    }

    private func cancelAllAuth() {
        #if os(macOS)
        biometrics.cancel()
        #else
        biometricTask?.cancel()
        biometricTask = nil
        isBiometricBusy = false
        revealPassword = false
        #endif
        passwordTask?.cancel()
        passwordTask = nil
        isPasswordBusy = false
        password = ""
    }
}

/// Unified direct unlock / Master Password reprompt view presented for QuickType fill,
/// passkey assertion/registration, password save, and reprompt verification.
struct AutoFillDirectUnlockView: View {
    let domain: String
    let titleKey: LocalizedStringKey
    let subtitle: String?
    let submitTitleKey: LocalizedStringKey
    let canUseBiometrics: Bool
    let initialError: String?
    let onUnlockWithBiometrics: (@MainActor @Sendable (BiometricContextBox?) async -> AutoFillBiometricAttemptResult)?
    let onUnlockWithPassword: @MainActor @Sendable (String) async throws -> Void
    let onCancel: @MainActor @Sendable () -> Void

    @State private var showPasswordInput: Bool
    @State private var biometricsInvalidated = false
    @State private var didComplete = false

    init(
        domain: String,
        titleKey: LocalizedStringKey = "Unlock OpenVault",
        subtitle: String? = nil,
        submitTitleKey: LocalizedStringKey = "Unlock",
        canUseBiometrics: Bool = false,
        initialShowPassword: Bool? = nil,
        initialError: String? = nil,
        onUnlockWithBiometrics: (@MainActor @Sendable (BiometricContextBox?) async -> AutoFillBiometricAttemptResult)? = nil,
        onUnlockWithPassword: @escaping @MainActor @Sendable (String) async throws -> Void,
        onCancel: @escaping @MainActor @Sendable () -> Void
    ) {
        self.domain = domain
        self.titleKey = titleKey
        self.subtitle = subtitle
        self.submitTitleKey = submitTitleKey
        self.canUseBiometrics = canUseBiometrics
        self.initialError = initialError
        self.onUnlockWithBiometrics = onUnlockWithBiometrics
        self.onUnlockWithPassword = onUnlockWithPassword
        self.onCancel = onCancel
        let bioEnabled = canUseBiometrics && onUnlockWithBiometrics != nil
        _showPasswordInput = State(initialValue: initialShowPassword ?? !bioEnabled)
    }

    private var canReturnToBiometrics: Bool {
        showPasswordInput && canUseBiometrics && !biometricsInvalidated && onUnlockWithBiometrics != nil
    }

    private var wrappedBiometricHandler: (@MainActor @Sendable (BiometricContextBox?) async -> AutoFillBiometricAttemptResult)? {
        guard let handler = onUnlockWithBiometrics else { return nil }
        return { @MainActor @Sendable box in
            let result = await handler(box)
            if case .succeeded = result {
                didComplete = true
            }
            return result
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Spacer(minLength: 8)
                AutoFillCloseButton(cancelsWithEscape: !canReturnToBiometrics) {
                    guard !didComplete else { return }
                    didComplete = true
                    onCancel()
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 16)

            GeometryReader { proxy in
                ScrollView {
                    VStack(spacing: 16) {
                        OpenVaultLockBadgeIcon(size: 64, isLocked: true)

                        VStack(spacing: 4) {
                            Text(titleKey, bundle: .vaultUI)
                                .font(.title3.weight(.semibold))
                                .foregroundStyle(.primary)
                                .multilineTextAlignment(.center)
                            if let subtitle, !subtitle.isEmpty {
                                Text(subtitle)
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)
                                    .frame(maxWidth: 320)
                            } else if !domain.isEmpty {
                                Text(domain)
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }

                        AutoFillUnlockControl(
                            canUseBiometrics: canUseBiometrics && !biometricsInvalidated,
                            showPasswordInput: $showPasswordInput,
                            submitTitleKey: submitTitleKey,
                            initialError: initialError,
                            onUnlockWithBiometrics: wrappedBiometricHandler,
                            onUnlockWithPassword: { password in
                                try await onUnlockWithPassword(password)
                                didComplete = true
                            },
                            onBiometricsInvalidated: {
                                biometricsInvalidated = true
                            },
                            onCancel: {
                                guard !didComplete else { return }
                                didComplete = true
                                onCancel()
                            }
                        )
                        .padding(.top, 8)
                    }
                    .padding(.horizontal, 24)
                    .padding(.bottom, 32)
                    .frame(maxWidth: .infinity, minHeight: proxy.size.height)
                }
                .scrollDismissesKeyboard(.interactively)
            }
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        #if os(macOS)
        .frame(minWidth: 380, idealWidth: 420, minHeight: 420, idealHeight: 480)
        #endif
        .onDisappear {
            if !didComplete {
                didComplete = true
                onCancel()
            }
        }
    }
}
