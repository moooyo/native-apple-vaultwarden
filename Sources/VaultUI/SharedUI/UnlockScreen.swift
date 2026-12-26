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
    @State private var showPassword = false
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
    @State private var passwordUnlockTask: Task<Void, Never>?
    @State private var unlockExitTask: Task<Void, Never>?
    #if os(macOS)
    @State private var macBiometrics = MacEmbeddedBiometricController()
    @State private var macHostWindow: NSWindow?
    @State private var macWindowIsKey: Bool?
    @State private var isMacPasswordFieldFocused = false
    @State private var macPasswordFocusTrigger = 0
    #else
    @State private var biometricBox: BiometricContextBox?
    @State private var biometricTask: Task<Void, Never>?
    @State private var activeBiometricAttemptID: UUID?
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
            Button(role: .destructive) {
                password = ""
                showPassword = false
                passwordUnlockTask?.cancel()
                passwordUnlockTask = nil
                unlockExitTask?.cancel()
                unlockExitTask = nil
                cancelBiometricAttempt()
                onSignOut()
            } label: { Text("Sign Out", bundle: .module) }
        } message: {
            Text(vaultSignOutConsequenceMessage())
        }
        #if os(macOS)
        .onChange(of: showSignOutAlert) { wasPresented, isPresented in
            if wasPresented && !isPresented {
                if canUseBiometrics && !showPasswordInput {
                    isMacKeyCaptureFocused = true
                } else {
                    macPasswordFocusTrigger &+= 1
                }
            }
        }
        #endif
        .onDisappear {
            password = ""
            showPassword = false
            passwordUnlockTask?.cancel()
            passwordUnlockTask = nil
            unlockExitTask?.cancel()
            unlockExitTask = nil
            cancelBiometricAttempt()
        }
    }

    // MARK: - iPhone & iPad Layout (`iPhone-Unlock` & `iPad-Unlock`)

    #if !os(macOS)
    private var iosUnlockBody: some View {
        let biometry = VaultBiometryDisplay()
        let isPad = UIDevice.current.userInterfaceIdiom == .pad
        let fieldShape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)

        return ZStack(alignment: .topTrailing) {
            VaultTokens.Colors.groupedBackground.ignoresSafeArea()

            GeometryReader { proxy in
                ScrollView {
                    VStack(spacing: 0) {
                        Spacer(minLength: 44)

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
                                    Image(systemName: "exclamationmark.circle.fill")
                                        .font(.subheadline.weight(.medium))
                                    Text(errorMessage ?? biometryFailureText)
                                        .font(.subheadline)
                                        .multilineTextAlignment(.center)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                .foregroundStyle(VaultTokens.Colors.error)
                                .padding(.top, 18)
                                .transition(.opacity)
                            }
                        }
                        .padding(.horizontal, 32)

                        if isPad {
                            Spacer().frame(height: 44)
                        } else {
                            Spacer(minLength: 24)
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
                                VStack(spacing: 12) {
                                    if passwordFailed || errorMessage != nil {
                                        HStack(spacing: 6) {
                                            Image(systemName: "exclamationmark.circle.fill")
                                                .font(.subheadline.weight(.medium))
                                            Text(errorMessage ?? String(localized: "Incorrect master password", bundle: .module))
                                                .font(.subheadline)
                                                .multilineTextAlignment(.center)
                                                .fixedSize(horizontal: false, vertical: true)
                                        }
                                        .foregroundStyle(VaultTokens.Colors.error)
                                        .padding(.horizontal, 8)
                                        .transition(.opacity)
                                    }

                                    HStack(spacing: 8) {
                                        Group {
                                            if showPassword {
                                                TextField(text: $password, prompt: Text("Master Password", bundle: .module)) {
                                                    Text("Master Password", bundle: .module)
                                                }
                                                .textInputAutocapitalization(.never)
                                                .autocorrectionDisabled()
                                            } else {
                                                SecureField(text: $password, prompt: Text("Master Password", bundle: .module)) {
                                                    Text("Master Password", bundle: .module)
                                                }
                                            }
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

                                        Button {
                                            showPassword.toggle()
                                            Task { @MainActor in isPasswordFieldFocused = true }
                                        } label: {
                                            Image(systemName: showPassword ? "eye.slash" : "eye")
                                                .foregroundStyle(Color.secondary)
                                                .frame(width: 40, height: 44)
                                                .contentShape(Rectangle())
                                        }
                                        .buttonStyle(.plain)
                                        .accessibilityLabel(showPassword ? Text("Hide master password", bundle: .module) : Text("Show master password", bundle: .module))
                                    }
                                    .padding(.leading, 16)
                                    .padding(.trailing, 6)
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
                                                showPassword = false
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
                        }
                        .frame(maxWidth: isPad ? 400 : .infinity)
                        .padding(.horizontal, 16)
                        .padding(.bottom, isPad ? 32 : 34)

                        if isPad {
                            Spacer(minLength: 32)
                        }
                    }
                    .frame(maxWidth: .infinity, minHeight: proxy.size.height)
                }
                .scrollBounceBehavior(.basedOnSize)
                .scrollDismissesKeyboard(.interactively)
            }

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
            if !canUseBiometrics {
                isPasswordFieldFocused = true
                return
            }
            guard !isBiometricAutoTriggerPaused, scenePhase == .active else { return }
            hasAttemptedAutoBiometrics = true
            try? await Task.sleep(for: .milliseconds(200))
            guard !Task.isCancelled, !showPasswordInput else { return }
            triggerBiometricUnlock()
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                password = ""
                showPassword = false
                cancelBiometricAttempt()
                if phase == .background {
                    hasAttemptedAutoBiometrics = false
                }
            } else if !hasAttemptedAutoBiometrics && canUseBiometrics && !isBiometricAutoTriggerPaused && !showPasswordInput {
                hasAttemptedAutoBiometrics = true
                triggerBiometricUnlock()
            } else if showPasswordInput && !canUseBiometrics {
                isPasswordFieldFocused = true
            }
        }
        .onChange(of: isBiometricAutoTriggerPaused) { _, paused in
            if !paused && scenePhase == .active && !hasAttemptedAutoBiometrics && canUseBiometrics && !showPasswordInput {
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
            && !macBiometrics.fallbackActive
            && !showPasswordInput
            && !didUnlock
            && macBiometrics.contextBox != nil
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
                            MacSecurePasswordField(
                                text: $password,
                                isFocused: $isMacPasswordFieldFocused,
                                focusTrigger: macPasswordFocusTrigger,
                                autoFocus: true,
                                isDisabled: isUnlocking || didUnlock,
                                accessibilityLabel: String(localized: "Master Password", bundle: .module),
                                onSubmit: { submitPassword() },
                                onCancel: {
                                    guard canUseBiometrics && !isUnlocking && !didUnlock else { return false }
                                    returnToMacTouchID()
                                    return true
                                }
                            )
                            .macPlaceholder(when: password.isEmpty) {
                                Text("Master Password", bundle: .module)
                                    .font(.system(size: 14))
                            }
                            .privacySensitive()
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
                                isMacPasswordFieldFocused ? Color.accentColor.opacity(0.65) : VaultTokens.Colors.separator,
                                lineWidth: isMacPasswordFieldFocused ? 2 : 0.5
                            )
                        )
                        .contentShape(fieldShape)
                        .onTapGesture {}
                        .vaultShake(trigger: passwordFailed ? failCount : 0)
                        .transition(reduceMotion ? .opacity : .scale(scale: 0.94).combined(with: .opacity))
                    }
                }
                .frame(width: 280, height: 40)
                .padding(.top, canUseBiometrics ? 8 : 32)
                .animation(VaultMotion.smooth(reduceMotion: reduceMotion), value: passwordVisible)

                // Error line & Touch ID -> Master Password fallback slot
                VStack(spacing: 8) {
                    if let displayError = macVisibleErrorMessage {
                        Text(displayError)
                            .font(VaultTokens.Typography.macSubheadline)
                            .foregroundStyle(VaultTokens.Colors.error)
                            .multilineTextAlignment(.center)
                            .frame(maxWidth: 320)
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    if canUseBiometrics && !passwordVisible && !didUnlock {
                        Button {
                            cancelBiometricAttempt()
                            withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                                showPasswordInput = true
                                biometricFailed = false
                                passwordFailed = false
                                errorMessage = nil
                            }
                            macPasswordFocusTrigger &+= 1
                        } label: {
                            Text("Use Master Password", bundle: .module)
                                .font(VaultTokens.Typography.macSubheadline)
                        }
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                        .controlSize(.small)
                    }
                }
                .frame(minHeight: 36, alignment: .top)
                .padding(.top, 8)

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
        .contentShape(Rectangle())
        .onTapGesture {
            if showPasswordInput && canUseBiometrics && !isUnlocking && !didUnlock {
                returnToMacTouchID()
            }
        }
        .focusable(canUseBiometrics && !passwordVisible)
        .focused($isMacKeyCaptureFocused)
        .focusEffectDisabled()
        .onKeyPress { press in
            if press.key == .escape {
                if showPasswordInput && canUseBiometrics && !isUnlocking && !didUnlock {
                    returnToMacTouchID()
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
                    return .handled
                }
            }
            return .ignored
        }
        .onAppear {
            macBiometrics.resetFallback()
            if !canUseBiometrics {
                showPasswordInput = true
                macPasswordFocusTrigger &+= 1
            } else {
                isMacKeyCaptureFocused = true
                armMacTouchIDIfForeground()
            }
        }
        .macWindowKeyFocusObserver(window: $macHostWindow, isKey: $macWindowIsKey)
        .onChange(of: isWindowForeground) { _, isForeground in
            if isForeground {
                if canUseBiometrics && !passwordVisible { isMacKeyCaptureFocused = true }
                if !macBiometrics.fallbackActive {
                    macBiometrics.resetRetries()
                    armMacTouchIDIfForeground()
                }
            } else {
                password = ""
                passwordFailed = false
                if !macBiometrics.fallbackActive {
                    cancelBiometricAttempt()
                }
            }
        }
        .onChange(of: isBiometricAutoTriggerPaused) { _, paused in
            if !paused {
                armMacTouchIDIfForeground()
            }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                password = ""
                passwordFailed = false
            }
        }
    }

    private var macVisibleErrorMessage: String? {
        if passwordFailed {
            return errorMessage ?? String(localized: "Incorrect master password", bundle: .module)
        }
        return errorMessage
    }

    private var macTouchIDGlyph: some View {
        Group {
            if isShowingEmbeddedTouchID, let box = macBiometrics.contextBox {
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
                            errorMessage = nil
                        }
                        isMacKeyCaptureFocused = true
                    } else {
                        errorMessage = nil
                    }
                    macBiometrics.resetRetries()
                    if !isWindowForeground, let window = macHostWindow {
                        NSApp.activate(ignoringOtherApps: true)
                        window.makeKeyAndOrderFront(nil)
                        if macBiometrics.fallbackActive {
                            startBiometricUnlock(automatic: false)
                        }
                    } else {
                        startBiometricUnlock(automatic: false)
                    }
                } label: {
                    ZStack {
                        if didUnlock {
                            Image(systemName: "checkmark.circle")
                                .font(.system(size: 46, weight: .regular))
                                .foregroundStyle(Color.accentColor)
                        } else if isUnlocking || macBiometrics.isRunning {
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
                .disabled(isUnlocking || macBiometrics.isRunning || didUnlock)
                .opacity(isWindowForeground ? 1.0 : 0.32)
                .saturation(isWindowForeground ? 1.0 : 0.0)
                .vaultShake(trigger: biometricFailed ? failCount : 0)
                .accessibilityLabel(Text("Unlock with Touch ID", bundle: .module))
            }
        }
        .transaction { $0.animation = nil }
    }

    private func returnToMacTouchID() {
        guard showPasswordInput, canUseBiometrics, !isUnlocking, !didUnlock else { return }
        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
            showPasswordInput = false
            password = ""
            passwordFailed = false
            errorMessage = nil
        }
        isMacKeyCaptureFocused = true
        macBiometrics.resetRetries()
        armMacTouchIDIfForeground()
    }

    private func armMacTouchIDIfForeground() {
        guard isWindowForeground,
              canUseBiometrics,
              !isBiometricAutoTriggerPaused,
              !macBiometrics.fallbackActive,
              !showPasswordInput,
              !didUnlock else {
            return
        }
        if !macBiometrics.isRunning && !isUnlocking {
            startBiometricUnlock(automatic: true)
        }
    }
    #endif

    // MARK: - Actions

    private func cancelBiometricAttempt() {
        #if os(macOS)
        macBiometrics.cancel()
        #else
        activeBiometricAttemptID = nil
        biometricTask?.cancel()
        biometricTask = nil
        biometricBox?.invalidate()
        biometricBox = nil
        #endif
        isUnlocking = false
    }

    private func triggerBiometricUnlock() {
        startBiometricUnlock(automatic: false)
    }

    private func startBiometricUnlock(automatic: Bool) {
        guard canUseBiometrics, !isUnlocking, !didUnlock else { return }
        biometricFailed = false
        errorMessage = nil

        #if os(macOS)
        guard !macBiometrics.isRunning else { return }
        let useEmbedded = isWindowForeground && !showPasswordInput
        macBiometrics.start(
            automatic: automatic,
            useEmbedded: useEmbedded,
            allowAutomaticSystemFallback: true,
            canRearm: { isWindowForeground && !showPasswordInput && !didUnlock },
            evaluate: { box in
                do {
                    try await store.unlockWithBiometrics(context: box)
                    return .succeeded
                } catch let error as VaultCoreError {
                    switch error {
                    case .securityBridge(.embeddedPresentationUnavailable): return .embeddedUnavailable
                    case .cancelled, .securityBridge(.userCancelled): return .cancelled
                    case .securityBridge(.userFallback): return .userFallback
                    case .securityBridge(.authenticationFailed): return .authFailed(nil)
                    default: return .otherError(error.localizedDescription)
                    }
                } catch {
                    return .otherError(VaultCoreError.map(error).localizedDescription)
                }
            },
            onOutcome: { outcome, willRearm in
                switch outcome {
                case .succeeded:
                    guard !didUnlock else { return }
                    password = ""
                    didUnlock = true
                    successCount &+= 1
                    unlockExitTask?.cancel()
                    unlockExitTask = Task {
                        try? await Task.sleep(for: VaultMotion.unlockExitDelay)
                        guard !Task.isCancelled else { return }
                        onUnlocked?()
                    }
                case .cancelled, .embeddedUnavailable:
                    break
                case .userFallback:
                    withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                        showPasswordInput = true
                        biometricFailed = false
                        passwordFailed = false
                        errorMessage = nil
                    }
                    macPasswordFocusTrigger &+= 1
                case .authFailed(let msg):
                    biometricFailed = true
                    failCount &+= 1
                    if !willRearm {
                        errorMessage = msg ?? String(localized: "Touch ID failed. Enter your master password to unlock.", bundle: .module)
                        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                            showPasswordInput = true
                        }
                        macPasswordFocusTrigger &+= 1
                    }
                case .otherError(let msg):
                    biometricFailed = true
                    failCount &+= 1
                    errorMessage = msg ?? String(localized: "Biometric authentication unavailable. Enter your master password to unlock.", bundle: .module)
                    withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                        showPasswordInput = true
                    }
                    macPasswordFocusTrigger &+= 1
                }
            }
        )
        #else
        cancelBiometricAttempt()
        isUnlocking = true
        let attemptID = UUID()
        activeBiometricAttemptID = attemptID
        let box = BiometricContextBox()
        biometricBox = box

        biometricTask = Task {
            defer {
                if activeBiometricAttemptID == attemptID {
                    activeBiometricAttemptID = nil
                    isUnlocking = false
                    biometricTask = nil
                    if biometricBox === box { biometricBox = nil }
                }
            }
            do {
                try await store.unlockWithBiometrics(context: box)
                guard !Task.isCancelled, !didUnlock else { return }
                didUnlock = true
                successCount &+= 1
                try? await Task.sleep(for: VaultMotion.unlockExitDelay)
                guard !Task.isCancelled else { return }
                onUnlocked?()
            } catch let error as VaultCoreError {
                guard !Task.isCancelled else { return }
                switch error {
                case .cancelled, .securityBridge(.userCancelled):
                    break
                case .securityBridge(.userFallback):
                    withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                        showPasswordInput = true
                        biometricFailed = false
                        passwordFailed = false
                        errorMessage = nil
                    }
                    isPasswordFieldFocused = true
                case .securityBridge(.authenticationFailed):
                    biometricFailed = true
                    errorMessage = nil
                    failCount &+= 1
                case .securityBridge(.biometricInvalidated):
                    biometricFailed = true
                    errorMessage = error.localizedDescription
                    withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion)) {
                        showPasswordInput = true
                    }
                    failCount &+= 1
                    isPasswordFieldFocused = true
                default:
                    biometricFailed = true
                    errorMessage = error.localizedDescription
                    failCount &+= 1
                }
            } catch {
                guard !Task.isCancelled else { return }
                biometricFailed = true
                errorMessage = VaultCoreError.map(error).localizedDescription
                failCount &+= 1
            }
        }
        #endif
    }

    private func submitPassword() {
        guard !password.isEmpty, !isUnlocking, !didUnlock else { return }
        let candidate = password
        password = ""
        showPassword = false
        cancelBiometricAttempt()
        isUnlocking = true
        passwordFailed = false
        errorMessage = nil

        passwordUnlockTask?.cancel()
        passwordUnlockTask = Task {
            do {
                try await store.unlockWithPassword(candidate)
                isUnlocking = false
                passwordUnlockTask = nil
                guard !Task.isCancelled, !didUnlock else { return }
                didUnlock = true
                successCount &+= 1
                try? await Task.sleep(for: VaultMotion.unlockExitDelay)
                guard !Task.isCancelled else { return }
                onUnlocked?()
            } catch {
                isUnlocking = false
                passwordUnlockTask = nil
                guard !Task.isCancelled else { return }
                passwordFailed = true
                let mapped = VaultCoreError.map(error)
                if mapped == .invalidCredentials {
                    errorMessage = String(localized: "Incorrect master password", bundle: .module)
                } else {
                    errorMessage = mapped.localizedDescription
                }
                failCount &+= 1
                #if os(macOS)
                macPasswordFocusTrigger &+= 1
                #else
                isPasswordFieldFocused = true
                #endif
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
