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
    public let defaultPolicy: SSHApprovalPolicyPreference

    public init(
        callingAppName: String,
        callingAppBundlePath: String?,
        commandDescription: String,
        keyName: String,
        keyAlgorithm: String,
        fingerprint: String,
        isVaultLocked: Bool,
        defaultPolicy: SSHApprovalPolicyPreference
    ) {
        self.callingAppName = callingAppName
        self.callingAppBundlePath = callingAppBundlePath
        self.commandDescription = commandDescription
        self.keyName = keyName
        self.keyAlgorithm = keyAlgorithm
        self.fingerprint = fingerprint
        self.isVaultLocked = isVaultLocked
        self.defaultPolicy = defaultPolicy
    }
}

/// Result of a biometric or presence authentication attempt inside the SSH approval panel.
public enum MacSSHApprovalAuthResult: Sendable, Equatable {
    case approved
    case cancelled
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
    @State private var isBusy = false
    @State private var hasAttemptedFallbackAutoPrompt = false
    @State private var embeddedFallbackActive = false
    @State private var embeddedRetryCount = 0
    @State private var biometricBox: BiometricContextBox?
    @State private var biometricTask: Task<Void, Never>?
    @State private var rearmTask: Task<Void, Never>?
    @State private var activeAttemptID: UUID?
    @State private var errorMessage: String?
    @State private var shakeTrigger = 0
    @FocusState private var isKeyCaptureFocused: Bool
    @FocusState private var isPasswordFocused: Bool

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
        _selectedTTL = State(initialValue: prompt.defaultPolicy)
        _showPasswordField = State(initialValue: initialShowPasswordField ?? (prompt.isVaultLocked && !canUseBiometrics))
    }

    private var callingAppIcon: NSImage {
        if let bundlePath = prompt.callingAppBundlePath {
            return NSWorkspace.shared.icon(forFile: bundlePath)
        }
        return NSWorkspace.shared.icon(forFile: "/System/Applications/Utilities/Terminal.app")
    }

    private var isWindowForeground: Bool {
        forceActiveAppearance || (isPanelKey ?? (controlActiveState == .key))
    }

    private var supportsEmbeddedBiometrics: Bool {
        canUseBiometrics && !embeddedFallbackActive
    }

    private var isShowingEmbeddedTouchID: Bool {
        isWindowForeground
            && supportsEmbeddedBiometrics
            && !showPasswordField
            && biometricBox != nil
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
        .focusable(!showPasswordField)
        .focused($isKeyCaptureFocused)
        .focusEffectDisabled()
        .onAppear {
            if showPasswordField {
                isPasswordFocused = true
            } else {
                isKeyCaptureFocused = true
                armBiometricsIfForeground(automatic: true)
            }
        }
        .onDisappear {
            cancelBiometricAttempt()
        }
        .onChange(of: isWindowForeground) { _, isForeground in
            if isForeground {
                if !showPasswordField { isKeyCaptureFocused = true }
                if supportsEmbeddedBiometrics {
                    embeddedRetryCount = 0
                    armBiometricsIfForeground(automatic: true)
                }
            } else if supportsEmbeddedBiometrics {
                cancelBiometricAttempt()
            }
        }
        .onKeyPress { keyPress in
            let isBlockingBusy = isBusy && !isShowingEmbeddedTouchID
            guard !showPasswordField, !isBlockingBusy else { return .ignored }
            if keyPress.key == .escape {
                cancelBiometricAttempt()
                onCancel()
                return .handled
            }
            if keyPress.key == .return {
                if !isShowingEmbeddedTouchID {
                    embeddedRetryCount = 0
                    startBiometricAuth(automatic: false)
                }
                return .handled
            }
            let ch = keyPress.characters
            if keyPress.modifiers.isDisjoint(with: [.command, .control]),
               !ch.isEmpty, ch != " ", ch != "\t", ch != "\r", ch != "\n",
               ch.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }) {
                if prompt.isVaultLocked {
                    cancelBiometricAttempt()
                    password = ch
                    showPasswordField = true
                    isPasswordFocused = true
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
            Button {
                cancelBiometricAttempt()
                onCancel()
            } label: {
                Text("Cancel", bundle: .module)
                    .font(.system(size: 13, weight: .medium))
            }
            .buttonStyle(.bordered)
            .buttonBorderShape(.capsule)
            .controlSize(.regular)
            .keyboardShortcut(.cancelAction)
        }
    }

    // Single unified 22pt-radius 3-row opaque card (`Mac-SSHApprove.dc.html:34-56`)
    private var unifiedRequestCard: some View {
        let shape = RoundedRectangle(cornerRadius: 22, style: .continuous)
        return VStack(spacing: 0) {
            // Row 1: Calling app 44pt icon + request headline & command
            HStack(alignment: .center, spacing: 14) {
                Image(nsImage: callingAppIcon)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 44, height: 44)
                    .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))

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

            // Row 2: Key name · algorithm + full wrapping SHA256 fingerprint
            VStack(alignment: .leading, spacing: 4) {
                Text("\(prompt.keyName) · \(prompt.keyAlgorithm)")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Text(prompt.fingerprint)
                    .font(.system(size: 12, design: .monospaced))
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
                Picker("", selection: $selectedTTL) {
                    ForEach(SSHApprovalPolicyPreference.allCases, id: \.self) { option in
                        option.labelText.tag(option)
                    }
                }
                .labelsHidden()
                .pickerStyle(.menu)
                .fixedSize()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
        }
        .background(VaultTokens.Colors.cardBackground, in: shape)
        .overlay(
            shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5)
        )
    }

    private var authSection: some View {
        VStack(spacing: 10) {
            if prompt.isVaultLocked && showPasswordField {
                HStack(spacing: 6) {
                    SecureField("", text: $password)
                        .labelsHidden()
                        .textFieldStyle(.plain)
                        .font(.system(size: 14))
                        .macPlaceholder(when: password.isEmpty) {
                            Text("Master Password", bundle: .module)
                                .font(.system(size: 14))
                        }
                        .accessibilityLabel(Text("Master Password", bundle: .module))
                        .disablePasswordAutoFill()
                        .privacySensitive()
                        .focused($isPasswordFocused)
                        .onSubmit { triggerPasswordUnlock() }
                        .onExitCommand {
                            if canUseBiometrics && password.isEmpty {
                                showPasswordField = false
                                isKeyCaptureFocused = true
                                embeddedRetryCount = 0
                                armBiometricsIfForeground(automatic: true)
                            }
                        }

                    Button { triggerPasswordUnlock() } label: {
                        Group {
                            if isBusy {
                                ProgressView().controlSize(.mini)
                            } else {
                                Image(systemName: "arrow.right")
                                    .font(.system(size: 13, weight: .semibold))
                            }
                        }
                        .foregroundStyle(
                            (password.isEmpty && !isBusy)
                                ? AnyShapeStyle(.secondary)
                                : AnyShapeStyle(VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast))
                        )
                        .frame(width: 28, height: 28)
                        .background(
                            (password.isEmpty && !isBusy)
                                ? VaultTokens.Colors.secondaryFill
                                : Color.accentColor,
                            in: Circle()
                        )
                    }
                    .buttonStyle(.plain)
                    .disabled(isBusy || password.isEmpty)
                    .keyboardShortcut(.defaultAction)
                    .accessibilityLabel(Text("Unlock & Approve", bundle: .module))
                }
                .padding(.leading, 14)
                .padding(.trailing, 4)
                .frame(width: 280, height: 36)
                .background(
                    VaultTokens.Colors.cardBackground,
                    in: RoundedRectangle(cornerRadius: 18, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 18, style: .continuous)
                        .strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5)
                )
                .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                .vaultShake(trigger: shakeTrigger)
            } else {
                VStack(spacing: 10) {
                    if isShowingEmbeddedTouchID, let box = biometricBox {
                        MacEmbeddedTouchIDView(context: box.context, controlSize: .regular)
                            .id(ObjectIdentifier(box.context))
                            .frame(width: 64, height: 64)
                            .transaction { $0.animation = nil }
                            .accessibilityLabel(
                                Text(
                                    prompt.isVaultLocked
                                        ? "Unlock with Touch ID & Approve"
                                        : "Approve with Touch ID",
                                    bundle: .module
                                )
                            )

                        Text(
                            prompt.isVaultLocked
                                ? "Unlock with Touch ID & Approve"
                                : "Approve with Touch ID",
                            bundle: .module
                        )
                        .font(.system(size: 15, weight: .medium))
                        .foregroundStyle(.primary)
                    } else {
                        Button {
                            embeddedRetryCount = 0
                            if !isWindowForeground, let onRequestFocus {
                                onRequestFocus()
                            } else {
                                startBiometricAuth(automatic: false)
                            }
                        } label: {
                            VStack(spacing: 10) {
                                ZStack {
                                    if isBusy {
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
                                .vaultShake(trigger: shakeTrigger)

                                Text(
                                    prompt.isVaultLocked
                                        ? "Unlock with Touch ID & Approve"
                                        : "Approve with Touch ID",
                                    bundle: .module
                                )
                                .font(.system(size: 15, weight: .medium))
                                .foregroundStyle(.primary)
                            }
                            .frame(maxWidth: .infinity)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .disabled(isBusy)
                    }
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

    private func armBiometricsIfForeground(automatic: Bool) {
        guard autoPromptBiometrics,
              isWindowForeground,
              !showPasswordField,
              !isBusy,
              biometricTask == nil else {
            return
        }
        if supportsEmbeddedBiometrics {
            startBiometricAuth(automatic: automatic)
        } else if !prompt.isVaultLocked && !hasAttemptedFallbackAutoPrompt {
            // No Touch ID / Apple Watch available on an unlocked vault: prompt once for macOS login password.
            hasAttemptedFallbackAutoPrompt = true
            startBiometricAuth(automatic: automatic)
        }
    }

    private func cancelBiometricAttempt() {
        rearmTask?.cancel()
        rearmTask = nil
        activeAttemptID = nil
        biometricTask?.cancel()
        biometricTask = nil
        biometricBox?.invalidate()
        biometricBox = nil
        isBusy = false
    }

    private func startBiometricAuth(automatic: Bool, preserveError: Bool = false) {
        guard !isBusy else { return }
        cancelBiometricAttempt()
        isBusy = true
        if !preserveError {
            errorMessage = nil
        }

        let attemptID = UUID()
        activeAttemptID = attemptID

        let useEmbeddedView = supportsEmbeddedBiometrics && isWindowForeground && !showPasswordField
        let box: BiometricContextBox? = useEmbeddedView ? BiometricContextBox() : nil
        biometricBox = box

        biometricTask = Task {
            var shouldRetryWithSystemDialog = false
            defer {
                if activeAttemptID == attemptID {
                    activeAttemptID = nil
                    isBusy = false
                    biometricTask = nil
                    if let box, biometricBox === box {
                        biometricBox = nil
                    }
                }
            }

            if useEmbeddedView {
                // Wait one main RunLoop turn so LAAuthenticationView attaches to the floating NSPanel
                // before LocalAuthentication evaluates the paired LAContext.
                await withCheckedContinuation { continuation in
                    DispatchQueue.main.async {
                        continuation.resume()
                    }
                }
                guard !Task.isCancelled else { return }
            }

            let result: MacSSHApprovalAuthResult
            if prompt.isVaultLocked {
                result = await onUnlockWithBiometrics(box)
            } else {
                result = await onAuthenticateUnlocked(box)
            }
            guard !Task.isCancelled else { return }

            switch result {
            case .approved:
                onApprove(selectedTTL)
            case .cancelled:
                break
            case .embeddedPresentationUnavailable:
                embeddedFallbackActive = true
                if !automatic || !hasAttemptedFallbackAutoPrompt {
                    hasAttemptedFallbackAutoPrompt = true
                    shouldRetryWithSystemDialog = true
                }
            case .failed(let message):
                errorMessage = message
                shakeTrigger &+= 1
                if useEmbeddedView && isWindowForeground && !showPasswordField && embeddedRetryCount < 3 {
                    embeddedRetryCount += 1
                    rearmTask = Task {
                        try? await Task.sleep(for: .milliseconds(350))
                        guard !Task.isCancelled,
                              isWindowForeground,
                              !showPasswordField,
                              supportsEmbeddedBiometrics,
                              !isBusy else { return }
                        startBiometricAuth(automatic: true, preserveError: true)
                    }
                } else if prompt.isVaultLocked {
                    showPasswordField = true
                    isPasswordFocused = true
                }
            }

            if shouldRetryWithSystemDialog && !showPasswordField {
                if activeAttemptID == attemptID {
                    activeAttemptID = nil
                    isBusy = false
                    biometricTask = nil
                    if let box, biometricBox === box {
                        biometricBox = nil
                    }
                }
                startBiometricAuth(automatic: false)
            }
        }
    }

    private func triggerPasswordUnlock() {
        let pw = password
        guard !pw.isEmpty, !isBusy else { return }
        cancelBiometricAttempt()
        isBusy = true
        errorMessage = nil
        Task {
            defer { isBusy = false }
            password = ""
            if let error = await onUnlockWithPassword(pw) {
                errorMessage = error
                shakeTrigger &+= 1
            } else {
                onApprove(selectedTTL)
            }
        }
    }
}
#endif
