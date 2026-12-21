#if os(macOS)
import AppKit
#endif
import LocalAuthentication
import SwiftUI
import VaultBase
import VaultCore

/// Cross-platform vault lock/unlock screen aligned with `iPhone-Unlock`, `iPad-Unlock`, `Mac-Locked`, and `Mac-Unlock`.
public struct UnlockScreen: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    #if os(macOS)
    @Environment(\.controlActiveState) private var controlActiveState
    #endif

    private let store: VaultStore
    private let account: AccountInfo
    private let isBiometricAutoTriggerPaused: Bool
    private let onSignOut: () -> Void
    private let onUnlocked: (() -> Void)?

    @State private var password = ""
    @State private var showPasswordInput = false
    @State private var isUnlocking = false
    @State private var didUnlock = false
    @State private var biometricFailed = false
    @State private var passwordFailed = false
    @State private var errorMessage: String?
    @State private var showSignOutAlert = false
    @State private var hasAttemptedAutoBiometrics = false
    @State private var successCount = 0
    @State private var failCount = 0
    @State private var biometricBox: BiometricContextBox?
    @State private var biometricTask: Task<Void, Never>?
    @State private var activeBiometricAttemptID: UUID?
    #if os(macOS)
    @State private var embeddedBiometricsFallbackActive = false
    @State private var macEmbeddedRetryCount = 0
    @State private var macRearmTask: Task<Void, Never>?
    @State private var macHostWindow: NSWindow?
    @State private var macWindowIsKey: Bool?
    #endif
    @FocusState private var isPasswordFieldFocused: Bool
    @FocusState private var isMacKeyCaptureFocused: Bool

    public init(
        store: VaultStore,
        account: AccountInfo,
        isBiometricAutoTriggerPaused: Bool = false,
        onSignOut: @escaping () -> Void,
        onUnlocked: (() -> Void)? = nil
    ) {
        self.store = store
        self.account = account
        self.isBiometricAutoTriggerPaused = isBiometricAutoTriggerPaused
        self.onSignOut = onSignOut
        self.onUnlocked = onUnlocked
    }

    private var canUseBiometrics: Bool {
        account.biometricUnlockEnabled && store.biometricAvailable
    }

    public var body: some View {
        Group {
            #if os(macOS)
            macUnlockBody
            #else
            iosUnlockBody
            #endif
        }
        .sensoryFeedback(.success, trigger: successCount)
        .sensoryFeedback(.error, trigger: failCount)
        .alert(Text("Sign Out?", bundle: .module), isPresented: $showSignOutAlert) {
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
            Button(role: .destructive) { onSignOut() } label: { Text("Sign Out", bundle: .module) }
        } message: {
            Text(signOutConsequenceMessage)
        }
        .onDisappear {
            cancelBiometricAttempt()
        }
    }

    private var signOutConsequenceMessage: String {
        #if os(macOS)
        String(localized: "The cached vault on this Mac will be removed. Any unsynced changes will be lost.", bundle: .module)
        #else
        if UIDevice.current.userInterfaceIdiom == .pad {
            return String(localized: "The cached vault on this iPad will be removed. Any unsynced changes will be lost.", bundle: .module)
        }
        return String(localized: "The cached vault on this iPhone will be removed. Any unsynced changes will be lost.", bundle: .module)
        #endif
    }

    // MARK: - iPhone & iPad Layout (`iPhone-Unlock` & `iPad-Unlock`)

    #if !os(macOS)
    private var iosUnlockBody: some View {
        let biometry = VaultBiometryDisplay()
        let isPad = UIDevice.current.userInterfaceIdiom == .pad
        let fieldShape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)

        return ZStack(alignment: .topTrailing) {
            VaultTokens.Colors.groupedBackground.ignoresSafeArea()

            VStack(spacing: 0) {
                Spacer()

                VStack(spacing: 0) {
                    OpenVaultLockBadgeIcon(size: 96, isLocked: !didUnlock, unlockTrigger: successCount)
                        .vaultShake(trigger: biometricFailed ? failCount : 0)

                    Text(account.email)
                        .font(.callout.weight(.medium))
                        .foregroundStyle(.primary)
                        .padding(.top, 18)
                        .accessibilityLabel(Text("Vault locked: \(account.email)", bundle: .module))

                    if biometricFailed && !showPasswordInput {
                        HStack(spacing: 6) {
                            Image(systemName: "exclamationmark.circle")
                                .font(.subheadline.weight(.medium))
                            Text(biometryFailureText)
                                .font(.subheadline)
                        }
                        .foregroundStyle(.primary)
                        .padding(.top, 18)
                        .transition(.opacity)
                    }
                }
                .padding(.horizontal, 32)

                if isPad {
                    Spacer().frame(height: 44)
                } else {
                    Spacer()
                }

                VStack(spacing: 12) {
                    if !showPasswordInput && canUseBiometrics {
                        Button(action: triggerBiometricUnlock) {
                            HStack(spacing: 8) {
                                Image(systemName: biometry.symbolName)
                                if biometricFailed {
                                    Text("Try Again", bundle: .module)
                                } else {
                                    biometry.unlockTitle
                                }
                            }
                            .font(.body.weight(.semibold))
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .buttonBorderShape(.capsule)
                        .controlSize(.extraLarge)
                        .disabled(isUnlocking || didUnlock)

                        Button {
                            cancelBiometricAttempt()
                            withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                                showPasswordInput = true
                                biometricFailed = false
                                passwordFailed = false
                                errorMessage = nil
                            }
                            isPasswordFieldFocused = true
                        } label: {
                            Text("Use Master Password", bundle: .module)
                                .font(.body.weight(.semibold))
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                        .controlSize(.extraLarge)
                    } else {
                        // Out-of-flow error above the password field so controls never jump
                        ZStack(alignment: .top) {
                            VStack(spacing: 12) {
                                SecureField(text: $password, prompt: Text("Master Password", bundle: .module)) {
                                    Text("Master Password", bundle: .module)
                                }
                                .font(.body)
                                .textFieldStyle(.plain)
                                .disablePasswordAutoFill()
                                .privacySensitive()
                                .submitLabel(.go)
                                .focused($isPasswordFieldFocused)
                                .onSubmit { submitPassword() }
                                .onChange(of: password) { _, newValue in
                                    if !newValue.isEmpty {
                                        passwordFailed = false
                                        errorMessage = nil
                                    }
                                }
                                .padding(.horizontal, 16)
                                .frame(minHeight: 56)
                                .background(VaultTokens.Colors.cardBackground, in: fieldShape)
                                .overlay {
                                    if contrast == .increased {
                                        fieldShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                                    }
                                }
                                .vaultShake(trigger: passwordFailed ? failCount : 0)

                                Button(action: submitPassword) {
                                    HStack(spacing: 8) {
                                        if didUnlock {
                                            Image(systemName: "checkmark")
                                                .fontWeight(.bold)
                                            Text("Unlocked", bundle: .module)
                                        } else if isUnlocking {
                                            ProgressView().controlSize(.small)
                                            Text("Unlocking…", bundle: .module)
                                        } else {
                                            Text("Unlock", bundle: .module)
                                        }
                                    }
                                    .font(.body.weight(.semibold))
                                    .frame(maxWidth: .infinity)
                                }
                                .buttonStyle(.borderedProminent)
                                .buttonBorderShape(.capsule)
                                .controlSize(.extraLarge)
                                .disabled(password.isEmpty || isUnlocking || didUnlock)

                                if canUseBiometrics {
                                    Button {
                                        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                                            showPasswordInput = false
                                            password = ""
                                            passwordFailed = false
                                            errorMessage = nil
                                        }
                                        triggerBiometricUnlock()
                                    } label: {
                                        Text(biometryShortLabel)
                                            .font(.body.weight(.semibold))
                                            .frame(maxWidth: .infinity)
                                    }
                                    .buttonStyle(.bordered)
                                    .buttonBorderShape(.capsule)
                                    .controlSize(.extraLarge)
                                }
                            }
                        }
                        .overlay(alignment: .top) {
                            if passwordFailed {
                                HStack(spacing: 6) {
                                    Image(systemName: "exclamationmark.circle")
                                        .font(.subheadline.weight(.medium))
                                    Text(errorMessage ?? String(localized: "Incorrect master password", bundle: .module))
                                        .font(.subheadline)
                                }
                                .foregroundStyle(.primary)
                                .offset(y: -34)
                                .transition(.opacity)
                            }
                        }
                    }
                }
                .frame(maxWidth: isPad ? 400 : .infinity)
                .padding(.horizontal, 16)
                .padding(.bottom, isPad ? 0 : 34)

                if isPad {
                    Spacer()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            // Top-right glass "..." menu for Sign Out
            Menu {
                Button(role: .destructive) {
                    showSignOutAlert = true
                } label: {
                    Text("Sign Out", bundle: .module)
                }
            } label: {
                Image(systemName: "ellipsis")
                    .font(.system(size: 18, weight: .semibold))
                    .frame(width: 44, height: 44)
            }
            .buttonStyle(.plain)
            .glassEffect(.regular.interactive(), in: Circle())
            .accessibilityLabel(Text("More: Sign Out", bundle: .module))
            .padding(.trailing, 16)
            .padding(.top, 12)
        }
        .task(id: account.id) {
            hasAttemptedAutoBiometrics = false
            showPasswordInput = !canUseBiometrics
            guard canUseBiometrics, !isBiometricAutoTriggerPaused, scenePhase == .active else { return }
            hasAttemptedAutoBiometrics = true
            try? await Task.sleep(for: .milliseconds(200))
            guard !Task.isCancelled, !showPasswordInput else { return }
            triggerBiometricUnlock()
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                password = ""
                cancelBiometricAttempt()
            } else if !hasAttemptedAutoBiometrics && canUseBiometrics && !isBiometricAutoTriggerPaused && !showPasswordInput {
                hasAttemptedAutoBiometrics = true
                triggerBiometricUnlock()
            }
        }
    }

    private var biometryFailureText: String {
        VaultBiometryDisplay.current.biometryType == .touchID
            ? String(localized: "Touch ID not recognized", bundle: .module)
            : String(localized: "Face not recognized", bundle: .module)
    }

    private var biometryShortLabel: String {
        VaultBiometryDisplay.current.biometryType == .touchID
            ? String(localized: "Use Touch ID", bundle: .module)
            : String(localized: "Use Face ID", bundle: .module)
    }
    #endif

    // MARK: - macOS Locked & Unlock Layout (`Mac-Locked` & `Mac-Unlock`)

    #if os(macOS)
    private var isWindowForeground: Bool {
        macWindowIsKey ?? (controlActiveState == .key)
    }

    private var isShowingEmbeddedTouchID: Bool {
        isWindowForeground
            && canUseBiometrics
            && !embeddedBiometricsFallbackActive
            && !showPasswordInput
            && !didUnlock
            && biometricBox != nil
    }

    private var macUnlockBody: some View {
        let fieldShape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        let passwordVisible = showPasswordInput || !canUseBiometrics

        return ZStack {
            // Frosted 3-column app skeleton — never renders real item content while locked
            VaultSkeletonView()
                .blur(radius: 12)
                .overlay(
                    Color(nsColor: .windowBackgroundColor)
                        .opacity(contrast == .increased ? 0.80 : 0.46)
                )
                .allowsHitTesting(false)
                .accessibilityHidden(true)

            VStack(spacing: 0) {
                Spacer()

                OpenVaultLockBadgeIcon(size: 84, isLocked: !didUnlock, unlockTrigger: successCount)

                Text(account.email)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(.primary)
                    .padding(.top, 16)

                if canUseBiometrics {
                    macTouchIDGlyph
                        .padding(.top, 44)
                }

                // Shared 40pt slot: status line when idle, drops in Master Password field on any keypress
                ZStack {
                    if !passwordVisible {
                        if isWindowForeground {
                            Group {
                                if didUnlock {
                                    Text("Unlocked", bundle: .module)
                                } else if isUnlocking && !isShowingEmbeddedTouchID {
                                    Text("Unlocking…", bundle: .module)
                                } else if biometricFailed {
                                    Text("Try Again", bundle: .module)
                                } else {
                                    Text("Unlock with Touch ID", bundle: .module)
                                }
                            }
                            .font(.system(size: 15, weight: .medium))
                            .foregroundStyle(.primary)
                            .contentTransition(.opacity)
                            .transition(.opacity.combined(with: .offset(y: -8)))
                        }
                    } else {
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
                            .focused($isPasswordFieldFocused)
                            .onSubmit { submitPassword() }
                            .onExitCommand {
                                if canUseBiometrics && password.isEmpty {
                                    withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                                        showPasswordInput = false
                                        passwordFailed = false
                                    }
                                    isMacKeyCaptureFocused = true
                                    armMacTouchIDIfForeground()
                                }
                            }
                            .onChange(of: password) { _, newValue in
                                if !newValue.isEmpty {
                                    passwordFailed = false
                                    errorMessage = nil
                                }
                            }

                            Button(action: submitPassword) {
                                Group {
                                    if didUnlock {
                                        Image(systemName: "checkmark")
                                            .font(.system(size: 13, weight: .bold))
                                    } else if isUnlocking {
                                        ProgressView()
                                            .controlSize(.mini)
                                    } else {
                                        Image(systemName: "arrow.right")
                                            .font(.system(size: 13, weight: .semibold))
                                    }
                                }
                                .foregroundStyle(
                                    (password.isEmpty && !isUnlocking && !didUnlock)
                                        ? AnyShapeStyle(.secondary)
                                        : AnyShapeStyle(VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast))
                                )
                                .frame(width: 28, height: 28)
                                .background(
                                    (password.isEmpty && !isUnlocking && !didUnlock)
                                        ? VaultTokens.Colors.secondaryFill
                                        : Color.accentColor,
                                    in: Circle()
                                )
                            }
                            .buttonStyle(.plain)
                            .disabled(password.isEmpty || isUnlocking || didUnlock)
                            .accessibilityLabel(Text("Unlock", bundle: .module))
                        }
                        .padding(.leading, 14)
                        .padding(.trailing, 5)
                        .frame(width: 280, height: 36)
                        .background(VaultTokens.Colors.cardBackground, in: fieldShape)
                        .overlay(
                            fieldShape.strokeBorder(
                                isPasswordFieldFocused ? Color.accentColor.opacity(0.65) : VaultTokens.Colors.separator,
                                lineWidth: isPasswordFieldFocused ? 2 : 0.5
                            )
                        )
                        .vaultShake(trigger: passwordFailed ? failCount : 0)
                        .transition(reduceMotion ? .opacity : .scale(scale: 0.94).combined(with: .opacity))
                    }
                }
                .frame(width: 280, height: 40)
                .padding(.top, canUseBiometrics ? 8 : 32)
                .animation(VaultMotion.smooth(reduceMotion: reduceMotion), value: passwordVisible)

                // Error line slot
                Group {
                    if passwordFailed {
                        Text(errorMessage ?? String(localized: "Incorrect master password", bundle: .module))
                            .font(VaultTokens.Typography.macSubheadline)
                            .foregroundStyle(.primary)
                    }
                }
                .frame(height: 24)

                Spacer()

                Button {
                    showSignOutAlert = true
                } label: {
                    Text("Sign Out…", bundle: .module)
                        .font(VaultTokens.Typography.macSubheadline)
                        .foregroundStyle(.secondary)
                        .underline(color: VaultTokens.Colors.placeholderText)
                }
                .buttonStyle(.plain)
                .padding(.bottom, 26)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .focusable(canUseBiometrics && !passwordVisible)
        .focused($isMacKeyCaptureFocused)
        .focusEffectDisabled()
        .onKeyPress { press in
            if press.key == .escape {
                if showPasswordInput && canUseBiometrics && password.isEmpty {
                    withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                        showPasswordInput = false
                        passwordFailed = false
                    }
                    isMacKeyCaptureFocused = true
                    armMacTouchIDIfForeground()
                    return .handled
                }
                return .ignored
            }
            if !passwordVisible && !press.characters.isEmpty && press.characters != " " && press.modifiers.isDisjoint(with: [.command, .control]) {
                let scalars = press.characters.unicodeScalars
                if scalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }) {
                    cancelBiometricAttempt()
                    password = press.characters
                    withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                        showPasswordInput = true
                        biometricFailed = false
                    }
                    isPasswordFieldFocused = true
                    return .handled
                }
            }
            return .ignored
        }
        .onAppear {
            if !canUseBiometrics {
                showPasswordInput = true
                isPasswordFieldFocused = true
            } else {
                isMacKeyCaptureFocused = true
                armMacTouchIDIfForeground()
            }
        }
        .macWindowKeyFocusObserver(window: $macHostWindow, isKey: $macWindowIsKey)
        .onChange(of: isWindowForeground) { _, isForeground in
            if isForeground {
                if canUseBiometrics && !passwordVisible { isMacKeyCaptureFocused = true }
                if !embeddedBiometricsFallbackActive {
                    macEmbeddedRetryCount = 0
                    armMacTouchIDIfForeground()
                }
            } else if !embeddedBiometricsFallbackActive {
                cancelBiometricAttempt()
            }
        }
    }

    private var macTouchIDGlyph: some View {
        Group {
            if isShowingEmbeddedTouchID, let box = biometricBox {
                MacEmbeddedTouchIDView(context: box.context, controlSize: .regular)
                    .id(ObjectIdentifier(box.context))
                    .frame(width: 64, height: 64)
                    .transaction { $0.animation = nil }
                    .accessibilityLabel(Text("Unlock with Touch ID", bundle: .module))
            } else {
                Button {
                    if showPasswordInput {
                        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                            showPasswordInput = false
                            password = ""
                            passwordFailed = false
                        }
                    }
                    macEmbeddedRetryCount = 0
                    if !isWindowForeground, let window = macHostWindow {
                        NSApp.activate(ignoringOtherApps: true)
                        window.makeKeyAndOrderFront(nil)
                    } else {
                        startBiometricUnlock(automatic: false)
                    }
                } label: {
                    ZStack {
                        if didUnlock {
                            Image(systemName: "checkmark.circle")
                                .font(.system(size: 46, weight: .regular))
                                .foregroundStyle(Color.accentColor)
                        } else if isUnlocking {
                            ProgressView()
                                .controlSize(.regular)
                        } else {
                            Image(systemName: "touchid")
                                .font(.system(size: 48, weight: .light))
                                .foregroundStyle(
                                    LinearGradient(
                                        colors: [Color(red: 1.0, green: 0.361, blue: 0.510), Color(red: 0.878, green: 0.141, blue: 0.298)],
                                        startPoint: .top,
                                        endPoint: .bottom
                                    )
                                )
                        }
                    }
                    .frame(width: 64, height: 64)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(isUnlocking || didUnlock)
                .opacity(isWindowForeground ? 1.0 : 0.32)
                .saturation(isWindowForeground ? 1.0 : 0.0)
                .vaultShake(trigger: biometricFailed ? failCount : 0)
                .accessibilityLabel(Text("Unlock with Touch ID", bundle: .module))
            }
        }
    }

    private func armMacTouchIDIfForeground() {
        guard isWindowForeground,
              canUseBiometrics,
              !isBiometricAutoTriggerPaused,
              !embeddedBiometricsFallbackActive,
              !showPasswordInput,
              !didUnlock else {
            return
        }
        if biometricTask == nil && !isUnlocking {
            startBiometricUnlock(automatic: true)
        }
    }
    #endif

    // MARK: - Actions

    private func cancelBiometricAttempt() {
        #if os(macOS)
        macRearmTask?.cancel()
        macRearmTask = nil
        #endif
        activeBiometricAttemptID = nil
        biometricTask?.cancel()
        biometricTask = nil
        biometricBox?.invalidate()
        biometricBox = nil
        isUnlocking = false
    }

    private func triggerBiometricUnlock() {
        startBiometricUnlock(automatic: false)
    }

    private func startBiometricUnlock(automatic: Bool, preserveFailureLabel: Bool = false) {
        guard canUseBiometrics, !isUnlocking, !didUnlock else { return }
        cancelBiometricAttempt()
        isUnlocking = true
        if !preserveFailureLabel {
            biometricFailed = false
        }
        errorMessage = nil

        let attemptID = UUID()
        activeBiometricAttemptID = attemptID

        #if os(macOS)
        let useEmbeddedView = !embeddedBiometricsFallbackActive && isWindowForeground && !showPasswordInput
        let box: BiometricContextBox? = useEmbeddedView ? BiometricContextBox() : nil
        biometricBox = box
        #else
        let useEmbeddedView = false
        let box: BiometricContextBox? = BiometricContextBox()
        biometricBox = box
        #endif

        biometricTask = Task {
            var shouldRetryWithSystemDialog = false
            defer {
                if activeBiometricAttemptID == attemptID {
                    activeBiometricAttemptID = nil
                    isUnlocking = false
                    biometricTask = nil
                    if let box, biometricBox === box {
                        biometricBox = nil
                    }
                }
            }
            do {
                if useEmbeddedView {
                    // Wait one main RunLoop turn so LAAuthenticationView is attached to the host NSWindow
                    // before LocalAuthentication evaluates the paired LAContext.
                    await withCheckedContinuation { continuation in
                        DispatchQueue.main.async {
                            continuation.resume()
                        }
                    }
                    guard !Task.isCancelled else { return }
                }
                try await store.unlockWithBiometrics(context: box)
                guard !Task.isCancelled else { return }
                didUnlock = true
                successCount &+= 1
                try? await Task.sleep(for: VaultMotion.unlockExitDelay)
                onUnlocked?()
            } catch let error as VaultCoreError {
                guard !Task.isCancelled else { return }
                switch error {
                case .securityBridge(.embeddedPresentationUnavailable):
                    #if os(macOS)
                    embeddedBiometricsFallbackActive = true
                    if !automatic || !hasAttemptedAutoBiometrics {
                        hasAttemptedAutoBiometrics = true
                        shouldRetryWithSystemDialog = true
                    }
                    #endif
                case .cancelled, .securityBridge(.userCancelled):
                    // User cancelled: no error message, stay calm
                    break
                case .securityBridge(.authenticationFailed):
                    biometricFailed = true
                    failCount &+= 1
                    #if os(macOS)
                    if useEmbeddedView
                        && isWindowForeground
                        && !showPasswordInput
                        && !didUnlock
                        && macEmbeddedRetryCount < 3 {
                        macEmbeddedRetryCount += 1
                        macRearmTask = Task {
                            try? await Task.sleep(for: .milliseconds(350))
                            guard !Task.isCancelled,
                                  isWindowForeground,
                                  !showPasswordInput,
                                  !didUnlock,
                                  !embeddedBiometricsFallbackActive,
                                  !isUnlocking else { return }
                            startBiometricUnlock(automatic: true, preserveFailureLabel: true)
                        }
                    }
                    #endif
                default:
                    biometricFailed = true
                    failCount &+= 1
                }
            } catch {
                guard !Task.isCancelled else { return }
                biometricFailed = true
                failCount &+= 1
            }

            #if os(macOS)
            if shouldRetryWithSystemDialog && !didUnlock && !showPasswordInput {
                if activeBiometricAttemptID == attemptID {
                    activeBiometricAttemptID = nil
                    isUnlocking = false
                    biometricTask = nil
                    if let box, biometricBox === box {
                        biometricBox = nil
                    }
                }
                startBiometricUnlock(automatic: false)
            }
            #endif
        }
    }

    private func submitPassword() {
        guard !password.isEmpty, !isUnlocking, !didUnlock else { return }
        let candidate = password
        isUnlocking = true
        passwordFailed = false
        errorMessage = nil

        Task {
            do {
                try await store.unlockWithPassword(candidate)
                isUnlocking = false
                didUnlock = true
                successCount &+= 1
                password = ""
                try? await Task.sleep(for: VaultMotion.unlockExitDelay)
                onUnlocked?()
            } catch {
                isUnlocking = false
                passwordFailed = true
                errorMessage = String(localized: "Incorrect master password", bundle: .module)
                failCount &+= 1
                if !reduceMotion {
                    try? await Task.sleep(for: .milliseconds(500))
                }
                if passwordFailed {
                    password = ""
                }
                isPasswordFieldFocused = true
            }
        }
    }
}

#if os(macOS)
/// Shape-only frosted 3-column vault skeleton rendered behind the macOS lock/unlock overlay.
/// Never reads or renders any vault items.
public struct VaultSkeletonView: View {
    public init() {}

    public var body: some View {
        HStack(spacing: 0) {
            // Sidebar skeleton
            VStack(alignment: .leading, spacing: 10) {
                Spacer().frame(height: 32)
                ForEach([70, 44, 56, 36, 52, 36, 64, 60, 44, 48], id: \.self) { w in
                    HStack(spacing: 8) {
                        RoundedRectangle(cornerRadius: 5).fill(Color.primary.opacity(0.10)).frame(width: 16, height: 16)
                        Capsule().fill(Color.primary.opacity(0.10)).frame(width: CGFloat(w), height: 9)
                    }
                }
                Spacer()
                HStack(spacing: 8) {
                    Circle().fill(Color.primary.opacity(0.10)).frame(width: 26, height: 26)
                    Capsule().fill(Color.primary.opacity(0.10)).frame(width: 128, height: 9)
                }
            }
            .padding(14)
            .frame(width: 232)
            .background(VaultTokens.Colors.subtleFill.opacity(0.6), in: RoundedRectangle(cornerRadius: 18, style: .continuous))
            .padding(8)

            // List skeleton
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Capsule().fill(Color.primary.opacity(0.12)).frame(width: 88, height: 12)
                    Spacer()
                    Capsule().fill(Color.primary.opacity(0.08)).frame(width: 72, height: 28)
                }
                .padding(.horizontal, 12)
                .padding(.top, 12)

                ForEach(0..<10, id: \.self) { i in
                    HStack(spacing: 10) {
                        RoundedRectangle(cornerRadius: 8).fill(Color.primary.opacity(0.10)).frame(width: 30, height: 30)
                        VStack(alignment: .leading, spacing: 6) {
                            Capsule().fill(Color.primary.opacity(0.11)).frame(width: CGFloat(70 + (i * 19) % 60), height: 9)
                            Capsule().fill(Color.primary.opacity(0.07)).frame(width: CGFloat(90 + (i * 23) % 60), height: 7)
                        }
                    }
                    .padding(.horizontal, 12)
                }
                Spacer()
            }
            .frame(width: 300)

            Divider()

            // Detail skeleton
            VStack(alignment: .leading, spacing: 20) {
                HStack(spacing: 16) {
                    RoundedRectangle(cornerRadius: 16).fill(Color.primary.opacity(0.10)).frame(width: 56, height: 56)
                    Capsule().fill(Color.primary.opacity(0.12)).frame(width: 160, height: 16)
                }
                VStack(spacing: 0) {
                    ForEach(0..<4, id: \.self) { i in
                        HStack(spacing: 36) {
                            Capsule().fill(Color.primary.opacity(0.07)).frame(width: 48, height: 9)
                            Capsule().fill(Color.primary.opacity(0.10)).frame(width: CGFloat(120 + i * 24), height: 9)
                            Spacer()
                        }
                        .frame(height: 44)
                        .padding(.horizontal, 16)
                    }
                }
                .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 12))
                RoundedRectangle(cornerRadius: 12)
                    .fill(VaultTokens.Colors.cardBackground)
                    .frame(height: 76)
                Spacer()
            }
            .frame(maxWidth: 560)
            .padding(.top, 88)
            .padding(.horizontal, 48)
            .frame(maxWidth: .infinity, alignment: .top)
        }
        .background(VaultTokens.Colors.groupedBackground)
    }
}
#endif
