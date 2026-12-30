#if os(macOS)
import AppKit
import SwiftUI
import VaultBase
import VaultCore

/// Presentation model for the macOS floating SSH approval panel (`Mac-SSHApprove` & `Mac-SSHApprove-Locked`).
public struct MacSSHApprovalPrompt: Sendable {
    public let callingAppName: String
    public let callingAppBundlePath: String?
    public let commandDescription: String
    public let keyName: String
    public let keyAlgorithm: String
    public let fingerprint: String
    public let isVaultLocked: Bool
    public let requiresReprompt: Bool
    public let defaultPolicy: SSHApprovalPolicyPreference

    public init(
        callingAppName: String,
        callingAppBundlePath: String?,
        commandDescription: String,
        keyName: String,
        keyAlgorithm: String,
        fingerprint: String,
        isVaultLocked: Bool,
        requiresReprompt: Bool = false,
        defaultPolicy: SSHApprovalPolicyPreference
    ) {
        self.callingAppName = callingAppName
        self.callingAppBundlePath = callingAppBundlePath
        self.commandDescription = commandDescription
        self.keyName = keyName
        self.keyAlgorithm = keyAlgorithm
        self.fingerprint = fingerprint
        self.isVaultLocked = isVaultLocked
        self.requiresReprompt = requiresReprompt
        self.defaultPolicy = defaultPolicy
    }
}

/// Result of a biometric or presence authentication attempt inside the SSH approval panel.
public enum MacSSHApprovalAuthResult: Sendable, Equatable {
    case approved
    case cancelled
    case userFallback
    case embeddedPresentationUnavailable
    case failed(String)
}

/// Reusable macOS SSH approval dialog content aligned with `Mac-SSHApprove.dc.html` & `Mac-SSHApprove-Locked.dc.html` (400 × 444 pt).
public struct MacSSHApprovalPanelContent: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.controlActiveState) private var controlActiveState

    private let prompt: MacSSHApprovalPrompt
    private let canUseBiometrics: Bool
    private let autoPromptBiometrics: Bool
    private let forceActiveAppearance: Bool
    private let isPanelKey: Bool?
    private let onRequestFocus: (@MainActor () -> Void)?
    private let onAuthenticateUnlocked: @MainActor (BiometricContextBox?) async -> MacSSHApprovalAuthResult
    private let onUnlockWithBiometrics: @MainActor (BiometricContextBox?) async -> MacSSHApprovalAuthResult
    private let onUnlockWithPassword: @MainActor (String) async -> String?
    private let onApprove: @MainActor (SSHApprovalPolicyPreference) -> Void
    private let onCancel: @MainActor () -> Void

    @State private var selectedTTL: SSHApprovalPolicyPreference
    @State private var password = ""
    @State private var showPasswordField: Bool
    @State private var isPasswordBusy = false
    @State private var passwordUnlockTask: Task<Void, Never>?
    @State private var hasAttemptedUnlockedFallback = false
    @State private var biometrics = MacEmbeddedBiometricController()
    @State private var callingAppIcon: NSImage
    @State private var errorMessage: String?
    @State private var shakeTrigger = 0
    @State private var isPasswordFieldFocused = false
    @State private var passwordFocusTrigger = 0
    @FocusState private var isKeyCaptureFocused: Bool

    public init(
        prompt: MacSSHApprovalPrompt,
        canUseBiometrics: Bool,
        initialShowPasswordField: Bool? = nil,
        autoPromptBiometrics: Bool = true,
        forceActiveAppearance: Bool = false,
        isPanelKey: Bool? = nil,
        onRequestFocus: (@MainActor () -> Void)? = nil,
        onAuthenticateUnlocked: @escaping @MainActor (BiometricContextBox?) async -> MacSSHApprovalAuthResult,
        onUnlockWithBiometrics: @escaping @MainActor (BiometricContextBox?) async -> MacSSHApprovalAuthResult,
        onUnlockWithPassword: @escaping @MainActor (String) async -> String?,
        onApprove: @escaping @MainActor (SSHApprovalPolicyPreference) -> Void,
        onCancel: @escaping @MainActor () -> Void
    ) {
        self.prompt = prompt
        self.canUseBiometrics = canUseBiometrics
        self.autoPromptBiometrics = autoPromptBiometrics
        self.forceActiveAppearance = forceActiveAppearance
        self.isPanelKey = isPanelKey
        self.onRequestFocus = onRequestFocus
        self.onAuthenticateUnlocked = onAuthenticateUnlocked
        self.onUnlockWithBiometrics = onUnlockWithBiometrics
        self.onUnlockWithPassword = onUnlockWithPassword
        self.onApprove = onApprove
        self.onCancel = onCancel
        _selectedTTL = State(initialValue: prompt.requiresReprompt ? .askEveryTime : prompt.defaultPolicy)
        _showPasswordField = State(initialValue: initialShowPasswordField ?? (prompt.requiresReprompt || (prompt.isVaultLocked && !canUseBiometrics)))
        let iconPath = prompt.callingAppBundlePath ?? "/System/Applications/Utilities/Terminal.app"
        _callingAppIcon = State(initialValue: NSWorkspace.shared.icon(forFile: iconPath))
    }

    private var isWindowForeground: Bool {
        forceActiveAppearance || (isPanelKey ?? (controlActiveState == .key))
    }

    private var isBusy: Bool {
        isPasswordBusy || biometrics.isRunning
    }

    private var isPasswordFieldVisible: Bool {
        (prompt.isVaultLocked || prompt.requiresReprompt) && showPasswordField
    }

    private var canReturnToTouchID: Bool {
        isPasswordFieldVisible && !prompt.requiresReprompt && canUseBiometrics && !isPasswordBusy
    }

    private var supportsEmbeddedBiometrics: Bool {
        canUseBiometrics && !biometrics.fallbackActive
    }

    private var isShowingEmbeddedTouchID: Bool {
        isWindowForeground
            && supportsEmbeddedBiometrics
            && !isPasswordFieldVisible
            && biometrics.contextBox != nil
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            topBar
            unifiedRequestCard
            Spacer(minLength: 0)
            authSection
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 20)
        .padding(.top, 20)
        .padding(.bottom, 18)
        .frame(width: 400, height: 444)
        .background(VaultTokens.Colors.groupedBackground)
        .ignoresSafeArea(.container, edges: .top)
        .focusable(!isPasswordFieldVisible)
        .focused($isKeyCaptureFocused)
        .focusEffectDisabled()
        .onAppear {
            if isPasswordFieldVisible {
                passwordFocusTrigger &+= 1
            } else {
                isKeyCaptureFocused = true
                armBiometricsIfForeground(automatic: true)
            }
        }
        .onDisappear {
            cancelAllAuth()
        }
        .onChange(of: isWindowForeground) { _, isForeground in
            if isForeground {
                if !isPasswordFieldVisible { isKeyCaptureFocused = true }
                if supportsEmbeddedBiometrics && !isPasswordFieldVisible {
                    biometrics.resetRetries()
                    armBiometricsIfForeground(automatic: true)
                }
            } else if supportsEmbeddedBiometrics {
                biometrics.cancel()
            }
        }
        .onKeyPress { keyPress in
            if keyPress.key == .escape {
                if canReturnToTouchID {
                    returnToTouchID()
                    return .handled
                }
                cancelAllAuth()
                onCancel()
                return .handled
            }
            let isBlockingBusy = isBusy && !isShowingEmbeddedTouchID
            guard !isPasswordFieldVisible, !isBlockingBusy else { return .ignored }
            if keyPress.key == .return {
                if !isShowingEmbeddedTouchID {
                    biometrics.resetRetries()
                    startBiometricAuth(automatic: false)
                }
                return .handled
            }
            let ch = keyPress.characters
            if keyPress.modifiers.isDisjoint(with: [.command, .control]),
               !ch.isEmpty, ch != " ", ch != "\t", ch != "\r", ch != "\n",
               ch.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }) {
                if prompt.isVaultLocked || prompt.requiresReprompt {
                    biometrics.cancel()
                    errorMessage = nil
                    password = ch
                    showPasswordField = true
                    passwordFocusTrigger &+= 1
                } else if !isShowingEmbeddedTouchID {
                    startBiometricAuth(automatic: false)
                }
                return .handled
            }
            return .ignored
        }
    }

    // Top bar: 20pt Bold "OpenVault" + capsule "Cancel" (`Mac-SSHApprove.dc.html:28-31`)
    private var topBar: some View {
        HStack(alignment: .center) {
            Text("OpenVault")
                .font(.system(size: 20, weight: .bold))
                .foregroundStyle(.primary)
            Spacer()
            if canReturnToTouchID {
                cancelButton
            } else {
                cancelButton
                    .keyboardShortcut(.cancelAction)
            }
        }
    }

    private var cancelButton: some View {
        Button {
            cancelAllAuth()
            onCancel()
        } label: {
            Text("Cancel", bundle: .module)
                .font(.system(size: 13, weight: .medium))
        }
        .buttonStyle(.bordered)
        .buttonBorderShape(.capsule)
        .controlSize(.regular)
    }

    // Single unified 22pt-radius 3-row opaque card (`Mac-SSHApprove.dc.html:34-56`)
    private var unifiedRequestCard: some View {
        let shape = RoundedRectangle(cornerRadius: 22, style: .continuous)
        return VStack(spacing: 0) {
            // Row 1: Calling app 44pt icon + request headline & command
            HStack(alignment: .center, spacing: 14) {
                let iconShape = RoundedRectangle(cornerRadius: 10, style: .continuous)
                Image(nsImage: callingAppIcon)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 44, height: 44)
                    .clipShape(iconShape)
                    .overlay {
                        if colorScheme == .dark {
                            iconShape.strokeBorder(Color.white.opacity(0.14), lineWidth: 0.5)
                        }
                    }

                VStack(alignment: .leading, spacing: 2) {
                    Text(prompt.callingAppName)
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(prompt.commandDescription)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Group {
                        if prompt.isVaultLocked {
                            Text("Unlock OpenVault to sign SSH request", bundle: .module)
                        } else {
                            Text("\(prompt.callingAppName) wants to use your SSH key", bundle: .module)
                        }
                    }
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)

            Divider().padding(.horizontal, 16)

            // Row 2: Key name · algorithm + full SHA256 fingerprint
            VStack(alignment: .leading, spacing: 4) {
                Text("\(prompt.keyName) · \(prompt.keyAlgorithm)")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Text(prompt.fingerprint)
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 16)
            .padding(.vertical, 12)

            Divider().padding(.horizontal, 16)

            // Row 3: Approval duration inline popup menu
            HStack(spacing: 12) {
                Text("Allow For", bundle: .module)
                    .font(.system(size: 14))
                    .foregroundStyle(.primary)
                Spacer(minLength: 0)
                if prompt.requiresReprompt {
                    Text("Ask Every Time (Reprompt)", bundle: .module)
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                } else {
                    Picker("", selection: $selectedTTL) {
                        ForEach(SSHApprovalPolicyPreference.allCases, id: \.self) { option in
                            option.labelText.tag(option)
                        }
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                    .fixedSize()
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
        }
        .background(VaultTokens.Colors.cardBackground, in: shape)
        .overlay(
            shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5)
        )
    }

    private var authActionTitleKey: LocalizedStringKey {
        if prompt.isVaultLocked {
            return "Unlock with Touch ID & Approve"
        }
        return canUseBiometrics ? "Approve with Touch ID" : "Authenticate to Approve"
    }

    private var authSection: some View {
        VStack(spacing: 10) {
            if isPasswordFieldVisible {
                passwordFieldCapsule

                if canReturnToTouchID {
                    Button {
                        returnToTouchID()
                    } label: {
                        Text("Use Touch ID", bundle: .module)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(Color.accentColor)
                            .padding(.vertical, 2)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            } else {
                VStack(spacing: 8) {
                    touchIDGlyphView

                    Text(authActionTitleKey, bundle: .module)
                        .font(.system(size: 15, weight: .medium))
                        .foregroundStyle(.primary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 4)
            }

            if let errorMessage {
                Text(LocalizedStringKey(errorMessage), bundle: .module)
                    .font(.system(size: 11))
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: .infinity)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.bottom, 6)
    }

    @ViewBuilder
    private var touchIDGlyphView: some View {
        if isShowingEmbeddedTouchID, let box = biometrics.contextBox {
            MacEmbeddedTouchIDView(context: box.context, controlSize: .regular)
                .id(ObjectIdentifier(box.context))
                .frame(width: 64, height: 64)
                .transaction { $0.animation = nil }
                .accessibilityLabel(Text(authActionTitleKey, bundle: .module))
        } else {
            Button {
                biometrics.resetRetries()
                if !isWindowForeground, let onRequestFocus {
                    onRequestFocus()
                    if !supportsEmbeddedBiometrics || !autoPromptBiometrics {
                        startBiometricAuth(automatic: false)
                    }
                } else {
                    startBiometricAuth(automatic: false)
                }
            } label: {
                ZStack {
                    if isBusy {
                        ProgressView().controlSize(.regular)
                    } else if canUseBiometrics {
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
                    } else {
                        Image(systemName: "lock.fill")
                            .font(.system(size: 28, weight: .medium))
                            .foregroundStyle(Color.accentColor)
                            .frame(width: 56, height: 56)
                            .background(Color.accentColor.opacity(0.12), in: Circle())
                            .opacity(isWindowForeground ? 1.0 : 0.32)
                            .saturation(isWindowForeground ? 1.0 : 0.0)
                    }
                }
                .frame(width: 64, height: 64)
                .contentShape(Rectangle())
                .vaultShake(trigger: shakeTrigger)
            }
            .buttonStyle(.plain)
            .disabled(isBusy)
            .accessibilityLabel(Text(authActionTitleKey, bundle: .module))
        }
    }

    private var passwordFieldCapsule: some View {
        let fieldShape = RoundedRectangle(cornerRadius: 18, style: .continuous)
        let showsFocusRing = isPasswordFieldFocused && isWindowForeground
        return HStack(spacing: 6) {
            MacSecurePasswordField(
                text: $password,
                isFocused: $isPasswordFieldFocused,
                focusTrigger: passwordFocusTrigger,
                autoFocus: true,
                isDisabled: isPasswordBusy,
                accessibilityLabel: String(localized: "Master Password", bundle: .module),
                onSubmit: { triggerPasswordUnlock() },
                onCancel: {
                    if canReturnToTouchID {
                        returnToTouchID()
                        return true
                    }
                    cancelAllAuth()
                    onCancel()
                    return true
                }
            )
            .macPlaceholder(when: password.isEmpty) {
                Text("Master Password", bundle: .module)
                    .font(.system(size: 14))
            }
            .privacySensitive()

            Button { triggerPasswordUnlock() } label: {
                Group {
                    if isPasswordBusy {
                        ProgressView().controlSize(.mini)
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
            .disabled(isPasswordBusy || password.isEmpty)
            .keyboardShortcut(.defaultAction)
            .accessibilityLabel(Text("Unlock & Approve", bundle: .module))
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
        .vaultShake(trigger: shakeTrigger)
    }

    private func returnToTouchID() {
        guard canReturnToTouchID else { return }
        password = ""
        errorMessage = nil
        showPasswordField = false
        isKeyCaptureFocused = true
        biometrics.resetRetries()
        armBiometricsIfForeground(automatic: true)
    }

    private func armBiometricsIfForeground(automatic: Bool) {
        guard autoPromptBiometrics,
              isWindowForeground,
              !isPasswordFieldVisible,
              !isBusy else {
            return
        }
        if supportsEmbeddedBiometrics {
            startBiometricAuth(automatic: automatic)
        } else if !prompt.isVaultLocked && !hasAttemptedUnlockedFallback {
            // No Touch ID / Apple Watch available on an unlocked vault: prompt once for macOS login password.
            hasAttemptedUnlockedFallback = true
            startBiometricAuth(automatic: automatic)
        }
    }

    private func cancelAllAuth() {
        biometrics.cancel()
        passwordUnlockTask?.cancel()
        passwordUnlockTask = nil
        password = ""
    }

    private func startBiometricAuth(automatic: Bool) {
        guard !isBusy else { return }
        errorMessage = nil
        let useEmbedded = supportsEmbeddedBiometrics && isWindowForeground && !isPasswordFieldVisible
        biometrics.start(
            automatic: automatic,
            useEmbedded: useEmbedded,
            allowAutomaticSystemFallback: true,
            canRearm: { isWindowForeground && !isPasswordFieldVisible },
            evaluate: { box in
                let result: MacSSHApprovalAuthResult = prompt.isVaultLocked
                    ? await onUnlockWithBiometrics(box)
                    : await onAuthenticateUnlocked(box)
                switch result {
                case .approved: return .succeeded
                case .cancelled: return .cancelled
                case .userFallback: return .userFallback
                case .embeddedPresentationUnavailable: return .embeddedUnavailable
                case .failed(let message): return .authFailed(message)
                }
            },
            onOutcome: { outcome, willRearm in
                switch outcome {
                case .succeeded:
                    password = ""
                    onApprove(selectedTTL)
                case .cancelled, .embeddedUnavailable:
                    break
                case .userFallback:
                    if prompt.isVaultLocked {
                        showPasswordField = true
                        passwordFocusTrigger &+= 1
                    }
                case .authFailed(let message), .otherError(let message):
                    errorMessage = message
                    shakeTrigger &+= 1
                    if !willRearm && prompt.isVaultLocked {
                        showPasswordField = true
                        passwordFocusTrigger &+= 1
                    }
                }
            }
        )
    }

    private func triggerPasswordUnlock() {
        let pw = password
        guard !pw.isEmpty, !isBusy else { return }
        biometrics.cancel()
        passwordUnlockTask?.cancel()
        isPasswordBusy = true
        errorMessage = nil
        password = ""
        passwordUnlockTask = Task {
            let error = await onUnlockWithPassword(pw)
            isPasswordBusy = false
            passwordUnlockTask = nil
            guard !Task.isCancelled else { return }
            if let error {
                errorMessage = error
                shakeTrigger &+= 1
                passwordFocusTrigger &+= 1
            } else {
                onApprove(selectedTTL)
            }
        }
    }
}
#endif
