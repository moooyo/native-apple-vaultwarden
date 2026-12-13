#if os(macOS)
import LocalAuthentication
#endif
import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Vault lock screen aligned with the 2026-12-09 Liquid Glass & motion handoff:
/// - No "Vault Locked" heading; displays the folded-key logo with an animated lock badge
///   and the account email.
/// - On iPhone/iPad: automatically starts Face ID on appearance and foreground return,
///   places password errors above the field without shifting layout, shakes for 0.5s and
///   clears wrong passwords while keeping focus, and immediately triggers biometrics when
///   tapping "Use Face ID" from password mode.
/// - On macOS: renders over a frosted pure-shape skeleton (`VaultSkeletonBackdrop`),
///   activates passive Touch ID when the window is `.key` (dimming when `.inactive`),
///   and reveals the hidden-by-default master password field on the first printable keystroke
///   while preserving that character.
public struct UnlockScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.locale) private var locale
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast
    #if os(macOS)
    @Environment(\.controlActiveState) private var controlActiveState
    #else
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let viewModel: UnlockViewModel
    private let showsFrostedBackdrop: Bool
    private let isBiometricAutoTriggerPaused: Bool
    private let onSignOut: () -> Void
    private let onUnlocked: (() -> Void)?

    @State private var showSignOutConfirmation = false
    @State private var showPassword = false
    @State private var hasAttemptedAutoBiometrics = false
    @State private var wasBackgrounded = false
    @State private var isBiometricScanning = false
    @State private var localBiometricError: String?
    @State private var localBiometricFailCount = 0
    @State private var biometricGeneration = 0
    @State private var passwordClearTask: Task<Void, Never>?
    @State private var biometricTask: Task<Void, Never>?
    @FocusState private var isPasswordFieldFocused: Bool
    @FocusState private var isMacStageFocused: Bool

    public init(
        viewModel: UnlockViewModel,
        showsFrostedBackdrop: Bool = true,
        isBiometricAutoTriggerPaused: Bool = false,
        onSignOut: @escaping () -> Void,
        onUnlocked: (() -> Void)? = nil
    ) {
        self.viewModel = viewModel
        self.showsFrostedBackdrop = showsFrostedBackdrop
        self.isBiometricAutoTriggerPaused = isBiometricAutoTriggerPaused
        self.onSignOut = onSignOut
        self.onUnlocked = onUnlocked
    }

    private var activeBiometricFailTrigger: Int {
        viewModel.biometricFailureCount + localBiometricFailCount
    }

    private var combinedErrorCount: Int {
        activeBiometricFailTrigger + viewModel.passwordFailureCount
    }

    private var biometricErrorText: String? {
        if let localBiometricError {
            return localBiometricError
        }
        guard !viewModel.showPasswordInput, let vmError = viewModel.errorMessage else {
            return nil
        }
        if vmError == VaultCoreError.biometricFailed.localizedDescription {
            #if os(macOS)
            return VaultSharedStrings.localized("Touch ID Not Recognized", locale: locale)
            #else
            return VaultSharedStrings.localized("Face ID Not Recognized", locale: locale)
            #endif
        }
        return vmError
    }

    private var passwordErrorText: String? {
        guard viewModel.showPasswordInput, let error = viewModel.errorMessage else {
            return nil
        }
        if error == VaultCoreError.invalidCredentials.localizedDescription {
            return VaultSharedStrings.localized("Incorrect master password", locale: locale)
        }
        return error
    }

    public var body: some View {
        Group {
            #if os(macOS)
            macUnlockBody
            #else
            iosUnlockBody
            #endif
        }
        .vaultHaptic(.success, trigger: viewModel.unlockSuccessCount)
        .vaultHaptic(.error, trigger: combinedErrorCount)
        .onChange(of: passwordErrorText) { _, newError in
            if let newError {
                VaultAccessibility.announce(newError)
            }
        }
        .onChange(of: biometricErrorText) { _, newError in
            if let newError {
                VaultAccessibility.announce(newError)
            }
        }
        .task(id: viewModel.account.id) {
            hasAttemptedAutoBiometrics = false
            localBiometricError = nil
            localBiometricFailCount = 0
            #if os(macOS)
            isMacStageFocused = !viewModel.showPasswordInput
            if viewModel.showPasswordInput {
                isPasswordFieldFocused = true
            } else if controlActiveState == .key {
                startBiometricEvaluation(automatic: true)
            }
            #else
            if viewModel.showPasswordInput {
                // Auto-focus password input on entry when biometrics are disabled (§5.2, §9.1)
                isPasswordFieldFocused = true
            } else if !isBiometricAutoTriggerPaused {
                startBiometricEvaluation(automatic: true)
            }
            #endif
        }
        .onChange(of: isBiometricAutoTriggerPaused) { _, paused in
            #if !os(macOS)
            if !paused && scenePhase == .active && !hasAttemptedAutoBiometrics && !viewModel.showPasswordInput && !viewModel.didUnlock {
                startBiometricEvaluation(automatic: true)
            }
            #endif
        }
        .onChange(of: scenePhase) { _, newPhase in
            switch newPhase {
            case .background:
                wasBackgrounded = true
                cancelBiometricScan()
            case .active:
                if wasBackgrounded {
                    wasBackgrounded = false
                    hasAttemptedAutoBiometrics = false
                    localBiometricFailCount = 0
                    viewModel.resetBiometricRetries()
                    #if os(macOS)
                    if controlActiveState == .key {
                        startBiometricEvaluation(automatic: true)
                    }
                    #else
                    if !viewModel.showPasswordInput && !isBiometricAutoTriggerPaused {
                        startBiometricEvaluation(automatic: true)
                    }
                    #endif
                }
            default:
                break
            }
        }
        #if os(macOS)
        .onChange(of: controlActiveState) { _, newState in
            if newState == .key {
                isMacStageFocused = !viewModel.showPasswordInput
                if viewModel.showPasswordInput {
                    Task { @MainActor in
                        isPasswordFieldFocused = true
                    }
                } else if !viewModel.didUnlock
                    && viewModel.account.biometricEnabled
                    && viewModel.canRetryBiometrics
                    && !isBiometricScanning {
                    startBiometricEvaluation(automatic: false)
                }
            } else {
                cancelBiometricScan()
            }
        }
        #endif
        .onChange(of: viewModel.showPasswordInput) { _, showingPassword in
            if showingPassword {
                #if !os(macOS)
                cancelBiometricScan()
                #endif
                Task { @MainActor in
                    isPasswordFieldFocused = true
                }
            } else {
                isPasswordFieldFocused = false
                #if os(macOS)
                isMacStageFocused = true
                #endif
            }
        }
        .onChange(of: viewModel.passwordFailureCount) { _, newCount in
            guard newCount > 0 else { return }
            scheduleClearAfterShake()
        }
        .onDisappear {
            cancelBiometricScan()
            passwordClearTask?.cancel()
        }
        .alert(
            Text("Sign Out of OpenVault?", bundle: .module),
            isPresented: $showSignOutConfirmation
        ) {
            Button(role: .cancel) {
            } label: {
                Text("Cancel", bundle: .module)
            }
            Button(role: .destructive) {
                onSignOut()
            } label: {
                Text("Sign Out", bundle: .module)
            }
        } message: {
            Text(
                "Signing out removes the locally cached vault and encryption keys for \(viewModel.account.email) from this device.",
                bundle: .module
            )
        }
    }

    // MARK: - iOS / iPadOS Layout (§5.2, §6.2, §3.4)

    #if !os(macOS)
    private var iosUnlockBody: some View {
        ZStack {
            VaultTokens.Colors.groupedBackground
                .ignoresSafeArea()

            GeometryReader { proxy in
                ScrollView(.vertical) {
                    VStack(spacing: 0) {
                        // Top trailing More glass menu containing Sign Out
                        HStack {
                            Spacer()
                            Menu {
                                Button(role: .destructive) {
                                    showSignOutConfirmation = true
                                } label: {
                                    Label {
                                        Text("Sign Out", bundle: .module)
                                    } icon: {
                                        Image(systemName: "rectangle.portrait.and.arrow.forward")
                                    }
                                }
                            } label: {
                                GlassScrim(in: Circle(), interactive: true) {
                                    Image(systemName: "ellipsis")
                                        .font(.body.weight(.semibold))
                                        .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                                        .foregroundStyle(.primary)
                                        .frame(width: 44, height: 44)
                                        .contentShape(Circle())
                                }
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(Text("More", bundle: .module))
                            .accessibilityIdentifier("unlock-more-menu")
                        }
                        .padding(.horizontal, VaultTokens.Spacing.lg)
                        .padding(.top, VaultTokens.Spacing.sm)

                        Spacer(minLength: VaultTokens.Spacing.xl)

                        // Centered hero: app icon tile + animated lock badge + email only (no "Vault Locked" text)
                        VStack(spacing: 0) {
                            OpenVaultLockBadgeIcon(
                                size: 96,
                                isUnlocked: viewModel.didUnlock,
                                unlockTrigger: viewModel.unlockSuccessCount
                            )
                            .vaultShake(trigger: activeBiometricFailTrigger)

                            Text(viewModel.account.email)
                                .font(.callout.weight(.medium))
                                .foregroundStyle(.primary)
                                .multilineTextAlignment(.center)
                                .padding(.top, 18)
                                .accessibilityAddTraits(.isHeader)
                                .accessibilityLabel(
                                    Text("Vault Locked: \(viewModel.account.email)", bundle: .module)
                                )

                            // Fixed-height slot under email for biometric failure message (no layout jump)
                            Group {
                                if let bioError = biometricErrorText, !viewModel.showPasswordInput {
                                    Label(bioError, systemImage: "exclamationmark.circle")
                                        .font(VaultTokens.Typography.subheadline)
                                        .foregroundStyle(.primary)
                                        .multilineTextAlignment(.center)
                                        .transition(reduceMotion ? .opacity : .opacity.combined(with: .offset(y: 4)))
                                }
                            }
                            .frame(minHeight: 28)
                            .padding(.top, 12)
                            .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.28), value: biometricErrorText)
                        }
                        .padding(.horizontal, VaultTokens.Spacing.xxl)

                        if horizontalSizeClass == .regular {
                            // iPad centered column: buttons sit 44pt below email instead of pinned to bottom (§6.2)
                            Spacer().frame(height: 44)
                        } else {
                            Spacer(minLength: VaultTokens.Spacing.xl)
                        }

                        // Action stack
                        Group {
                            if viewModel.account.biometricEnabled && !viewModel.showPasswordInput {
                                iosBiometricActions
                                    .transition(
                                        reduceMotion
                                            ? .opacity
                                            : .opacity.combined(with: .offset(y: 12))
                                    )
                            } else {
                                iosPasswordActions
                                    .transition(
                                        reduceMotion
                                            ? .opacity
                                            : .opacity.combined(with: .offset(y: 12))
                                    )
                            }
                        }
                        .frame(maxWidth: 400)
                        .padding(.horizontal, VaultTokens.Spacing.lg)
                        .padding(.bottom, horizontalSizeClass == .regular ? VaultTokens.Spacing.lg : 42)
                        .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.34), value: viewModel.showPasswordInput)

                        if horizontalSizeClass == .regular {
                            Spacer(minLength: VaultTokens.Spacing.xl)
                        }
                    }
                    .frame(maxWidth: .infinity, minHeight: proxy.size.height)
                }
                .scrollBounceBehavior(.basedOnSize)
            }
        }
    }

    private var iosBiometricActions: some View {
        let hasFailed = biometricErrorText != nil
        let isBusy = isBiometricScanning || viewModel.isVerifying || viewModel.didUnlock
        let useGlassButtons = GlassResolution.resolve(
            reduceTransparency: reduceTransparency,
            colorSchemeContrast: colorSchemeContrast
        ) == .glass

        return VStack(spacing: VaultTokens.Spacing.md) {
            if useGlassButtons {
                Button {
                    startBiometricEvaluation(automatic: false)
                } label: {
                    HStack(spacing: VaultTokens.Spacing.sm) {
                        if isBusy {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Image(systemName: "faceid")
                        }
                        Text(hasFailed ? "Try Again" : "Unlock with Face ID", bundle: .module)
                            .fontWeight(.semibold)
                    }
                    .frame(maxWidth: .infinity)
                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                }
                .buttonStyle(.glassProminent)
                .controlSize(.large)
                .buttonBorderShape(.capsule)
                .disabled(!viewModel.canRetryBiometrics || isBusy)
            } else {
                ProminentActionButton(
                    hasFailed ? "Try Again" : "Unlock with Face ID",
                    bundle: .module,
                    systemImage: "faceid",
                    isLoading: isBusy
                ) {
                    startBiometricEvaluation(automatic: false)
                }
                .disabled(!viewModel.canRetryBiometrics || isBusy)
            }

            if useGlassButtons {
                Button {
                    cancelBiometricScan()
                    withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.34)) {
                        viewModel.switchToPasswordInput()
                    }
                } label: {
                    Text("Use Master Password", bundle: .module)
                        .font(.body.weight(.semibold))
                        .frame(maxWidth: .infinity)
                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                }
                .buttonStyle(.glass)
                .controlSize(.large)
                .buttonBorderShape(.capsule)
                .disabled(viewModel.isVerifying || viewModel.didUnlock)
            } else {
                Button {
                    cancelBiometricScan()
                    withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.34)) {
                        viewModel.switchToPasswordInput()
                    }
                } label: {
                    Text("Use Master Password", bundle: .module)
                        .font(.body.weight(.semibold))
                        .frame(maxWidth: .infinity)
                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
                .disabled(viewModel.isVerifying || viewModel.didUnlock)
            }
        }
    }

    private var iosPasswordActions: some View {
        @Bindable var viewModel = viewModel
        let isBusy = viewModel.isVerifying || viewModel.didUnlock
        let inputShape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        let useGlassButtons = GlassResolution.resolve(
            reduceTransparency: reduceTransparency,
            colorSchemeContrast: colorSchemeContrast
        ) == .glass

        return VStack(spacing: VaultTokens.Spacing.md) {
            if dynamicTypeSize.isAccessibilitySize, let error = passwordErrorText {
                Label(error, systemImage: "exclamationmark.circle")
                    .font(VaultTokens.Typography.subheadline)
                    .foregroundStyle(VaultTokens.Colors.weak)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isStaticText)
            }

            HStack(spacing: VaultTokens.Spacing.xs) {
                Group {
                    if showPassword {
                        TextField(
                            text: $viewModel.password,
                            prompt: Text("Enter master password", bundle: .module)
                        ) {
                            Text("Master Password", bundle: .module)
                        }
                    } else {
                        SecureField(
                            text: $viewModel.password,
                            prompt: Text("Enter master password", bundle: .module)
                        ) {
                            Text("Master Password", bundle: .module)
                        }
                    }
                }
                .textContentType(.password)
                .privacySensitive()
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
                .submitLabel(.go)
                .focused($isPasswordFieldFocused)
                .onSubmit {
                    submitPassword()
                }

                Button {
                    let wasFocused = isPasswordFieldFocused
                    showPassword.toggle()
                    if wasFocused {
                        Task { @MainActor in
                            isPasswordFieldFocused = true
                        }
                    }
                } label: {
                    Image(systemName: showPassword ? "eye.slash" : "eye")
                        .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                        .foregroundStyle(.secondary)
                        .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(
                    showPassword
                        ? Text("Hide password", bundle: .module)
                        : Text("Show password", bundle: .module)
                )
            }
            .padding(.horizontal, VaultTokens.Spacing.lg)
            .frame(minHeight: 56)
            .background(VaultTokens.Colors.cardBackground, in: inputShape)
            .overlay {
                if isPasswordFieldFocused {
                    inputShape.strokeBorder(Color.accentColor.opacity(0.85), lineWidth: 1.5)
                } else if colorSchemeContrast == .increased {
                    inputShape.strokeBorder(VaultTokens.Colors.highContrastBorder, lineWidth: 1)
                }
            }
            .vaultShake(trigger: viewModel.passwordFailureCount)
            // Error anchors its bottom edge 10pt above the field out of layout flow so field and buttons never shift, even at AX1-AX5 (§9.6 #3)
            .overlay(alignment: .top) {
                if !dynamicTypeSize.isAccessibilitySize, let error = passwordErrorText {
                    Label(error, systemImage: "exclamationmark.circle")
                        .font(VaultTokens.Typography.subheadline)
                        .foregroundStyle(.primary)
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                        .alignmentGuide(.top) { dimensions in
                            dimensions[.bottom] + 10
                        }
                        .transition(reduceMotion ? .opacity : .opacity.combined(with: .offset(y: 4)))
                        .accessibilityAddTraits(.isStaticText)
                }
            }
            .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.24), value: passwordErrorText)

            let unlockEnabled = !viewModel.password.isEmpty && !isBusy
            let onAccent = VaultTokens.Colors.onAccentForeground(
                colorScheme: colorScheme,
                contrast: colorSchemeContrast
            )
            let unlockLabel = HStack(spacing: VaultTokens.Spacing.sm) {
                if viewModel.didUnlock {
                    Image(systemName: "checkmark")
                        .fontWeight(.bold)
                    Text("Unlocked", bundle: .module)
                        .fontWeight(.semibold)
                } else if viewModel.isVerifying {
                    ProgressView()
                        .controlSize(.small)
                        .tint(onAccent)
                    Text("Unlocking…", bundle: .module)
                        .fontWeight(.semibold)
                } else {
                    Text("Unlock Vault", bundle: .module)
                        .fontWeight(.semibold)
                }
            }
            .frame(maxWidth: .infinity)
            .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
            .contentTransition(.opacity)

            if useGlassButtons {
                Button {
                    submitPassword()
                } label: {
                    unlockLabel
                }
                .buttonStyle(.glassProminent)
                .controlSize(.large)
                .buttonBorderShape(.capsule)
                .disabled(viewModel.password.isEmpty || isBusy)
            } else {
                Button {
                    submitPassword()
                } label: {
                    unlockLabel
                        .foregroundStyle((unlockEnabled || viewModel.didUnlock || viewModel.isVerifying) ? onAccent : Color.secondary)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(viewModel.password.isEmpty || isBusy)
            }

            if viewModel.canRetryBiometrics {
                let faceIDLabel = Label {
                    Text("Use Face ID", bundle: .module)
                        .fontWeight(.semibold)
                } icon: {
                    Image(systemName: "faceid")
                }
                .frame(maxWidth: .infinity)
                .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)

                if useGlassButtons {
                    Button {
                        localBiometricFailCount = 0
                        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.30)) {
                            viewModel.switchToBiometricInput()
                        }
                        // Immediately trigger Face ID per §0
                        startBiometricEvaluation(automatic: false)
                    } label: {
                        faceIDLabel
                    }
                    .buttonStyle(.glass)
                    .controlSize(.large)
                    .buttonBorderShape(.capsule)
                    .disabled(isBusy)
                } else {
                    Button {
                        localBiometricFailCount = 0
                        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.30)) {
                            viewModel.switchToBiometricInput()
                        }
                        // Immediately trigger Face ID per §0
                        startBiometricEvaluation(automatic: false)
                    } label: {
                        faceIDLabel
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .disabled(isBusy)
                }
            }
        }
    }
    #endif

    // MARK: - macOS Layout (§3.5, §7.2)

    #if os(macOS)
    private var macUnlockBody: some View {
        let isWindowActive = controlActiveState == .key

        return ZStack {
            if showsFrostedBackdrop {
                let useOpaqueBackdrop = !GlassResolution.resolve(
                    reduceTransparency: reduceTransparency,
                    colorSchemeContrast: colorSchemeContrast
                ).isTranslucent
                if useOpaqueBackdrop {
                    Color(nsColor: .windowBackgroundColor)
                        .ignoresSafeArea()
                } else {
                    // Pure-shape frosted workspace skeleton (NEVER renders real vault items)
                    VaultSkeletonBackdrop()
                        .blur(radius: 12)
                        .scaleEffect(reduceMotion ? 1.0 : 1.015)

                    Color(nsColor: .windowBackgroundColor)
                        .opacity(0.46)
                        .ignoresSafeArea()
                }
            }

            GeometryReader { proxy in
                // Keep hero top-aligned gently above vertical midline on 800pt windows while
                // leaving comfortable breathing room down to the 540pt minimum height (§7.2).
                let heroTopOffset = min(210, max(40, (proxy.size.height - 340) * 0.45))

                VStack(spacing: 0) {
                    Spacer()
                        .frame(height: heroTopOffset)

                    // Hero icon + email (stable position across active/inactive)
                    VStack(spacing: 0) {
                        OpenVaultLockBadgeIcon(
                            size: 84,
                            isUnlocked: viewModel.didUnlock,
                            unlockTrigger: viewModel.unlockSuccessCount
                        )

                        Text(viewModel.account.email)
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(.primary)
                            .padding(.top, 16)
                            .accessibilityAddTraits(.isHeader)
                            .accessibilityLabel(
                                Text("Vault Locked: \(viewModel.account.email)", bundle: .module)
                            )
                    }

                    // Passive Touch ID glyph + shared status/password slot
                    VStack(spacing: 0) {
                        if viewModel.account.biometricEnabled {
                            macTouchIDGlyph
                                .padding(.top, 36)
                                .opacity(isWindowActive ? 1.0 : 0.32)
                                .saturation(isWindowActive ? 1.0 : 0.0)
                                .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.20), value: isWindowActive)
                                .onTapGesture {
                                    guard isWindowActive else { return }
                                    startBiometricEvaluation(automatic: false)
                                }
                                .accessibilityElement(children: .ignore)
                                .accessibilityLabel(Text("Unlock with Touch ID", bundle: .module))
                                .accessibilityAddTraits(.isButton)
                                .accessibilityAction {
                                    guard isWindowActive else { return }
                                    startBiometricEvaluation(automatic: false)
                                }
                                .accessibilityHidden(!isWindowActive)
                        }

                        // 280x40 shared slot: status line rises/fades immediately while password box springs in after 0.06s (§7.2)
                        ZStack {
                            if !viewModel.showPasswordInput {
                                Text(macStatusTitle, bundle: .module)
                                    .font(.system(size: 15, weight: .medium))
                                    .foregroundStyle(.primary)
                                    .contentTransition(.opacity)
                                    .opacity(isWindowActive ? 1.0 : 0.0)
                                    .transition(
                                        reduceMotion
                                            ? .opacity
                                            : .opacity.combined(with: .offset(y: -10))
                                    )
                                    .animation(
                                        VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.22),
                                        value: viewModel.showPasswordInput
                                    )
                                    .onTapGesture {
                                        revealMacPasswordField(initialCharacter: nil)
                                    }
                                    .accessibilityLabel(Text("Use Master Password", bundle: .module))
                                    .accessibilityValue(Text(macStatusTitle, bundle: .module))
                                    .accessibilityAddTraits(.isButton)
                                    .accessibilityHint(Text("Type your master password or click to enter it", bundle: .module))
                                    .accessibilityAction {
                                        revealMacPasswordField(initialCharacter: nil)
                                    }
                                    .accessibilityHidden(!isWindowActive)
                            }

                            if viewModel.showPasswordInput {
                                macPasswordBox
                                    .transition(
                                        reduceMotion
                                            ? .opacity
                                            : .opacity
                                                .combined(with: .offset(y: 12))
                                                .combined(with: .scale(scale: 0.94))
                                    )
                                    .animation(
                                        VaultMotion.passwordFieldReveal(reduceMotion: reduceMotion),
                                        value: viewModel.showPasswordInput
                                    )
                            }
                        }
                        .frame(width: 280, height: 40)
                        .padding(.top, viewModel.account.biometricEnabled ? 14 : 36)

                        // Fixed 24pt reserved error row (zero layout shift per §9.6 #3)
                        Group {
                            if let error = passwordErrorText {
                                Text(error)
                                    .font(.system(size: 12))
                                    .foregroundStyle(.primary)
                                    .multilineTextAlignment(.center)
                                    .lineLimit(2)
                                    .transition(.opacity)
                            }
                        }
                        .frame(maxWidth: 320, minHeight: 24)
                        .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.22), value: passwordErrorText)
                    }

                    Spacer(minLength: 24)

                    // Bottom-centered Sign Out link
                    Button {
                        showSignOutConfirmation = true
                    } label: {
                        Text("Sign Out…", bundle: .module)
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .padding(.bottom, 26)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .focusable()
        .focusEffectDisabled()
        .focused($isMacStageFocused)
        .onKeyPress(phases: .down) { press in
            handleMacStageKeyPress(press)
        }
    }

    private var macStatusTitle: LocalizedStringKey {
        if viewModel.didUnlock {
            return "Unlocked"
        }
        if viewModel.isVerifying || isBiometricScanning {
            return "Unlocking…"
        }
        if biometricErrorText != nil {
            return "Try Again"
        }
        return "Unlock with Touch ID"
    }

    private var macTouchIDGlyph: some View {
        let isDone = viewModel.didUnlock
        let isBusy = viewModel.isVerifying || isBiometricScanning

        return ZStack {
            Image(systemName: "touchid")
                .font(.system(size: 46, weight: .regular))
                .foregroundStyle(colorScheme == .dark ? Color.pink.opacity(0.95) : Color.pink)
                .opacity((isBusy || isDone) ? 0 : 1)
                .scaleEffect((isBusy || isDone) && !reduceMotion ? 0.86 : 1)
                .vaultShake(trigger: activeBiometricFailTrigger)

            if isBusy && !isDone {
                ProgressView()
                    .controlSize(.regular)
                    .transition(.opacity)
            }

            if isDone {
                Image(systemName: "checkmark.circle")
                    .font(.system(size: 42, weight: .light))
                    .foregroundStyle(Color.accentColor)
                    .transition(reduceMotion ? .opacity : .scale(scale: 0.7).combined(with: .opacity))
            }
        }
        .frame(width: 64, height: 64)
        .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.22), value: isBusy)
        .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.22), value: isDone)
        .accessibilityLabel(Text("Unlock with Touch ID", bundle: .module))
    }

    private var macPasswordBox: some View {
        @Bindable var viewModel = viewModel
        let isBusy = viewModel.isVerifying || viewModel.didUnlock

        return HStack(spacing: 6) {
            SecureField(
                text: $viewModel.password,
                prompt: Text("Master Password", bundle: .module)
            ) {
                Text("Master Password", bundle: .module)
            }
            .textFieldStyle(.plain)
            .font(.system(size: 13))
            .focused($isPasswordFieldFocused)
            .onSubmit {
                submitPassword()
            }
            .onKeyPress(.escape) {
                if viewModel.password.isEmpty
                    && viewModel.account.biometricEnabled
                    && viewModel.canRetryBiometrics {
                    withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.28)) {
                        viewModel.switchToBiometricInput()
                    }
                    if controlActiveState == .key && !isBiometricScanning && !viewModel.didUnlock {
                        startBiometricEvaluation(automatic: false)
                    }
                    return .handled
                }
                return .ignored
            }
            .privacySensitive()

            Button {
                submitPassword()
            } label: {
                let onAccent = VaultTokens.Colors.onAccentForeground(
                    colorScheme: colorScheme,
                    contrast: colorSchemeContrast
                )
                ZStack {
                    Circle()
                        .fill(
                            (viewModel.password.isEmpty && !viewModel.didUnlock)
                                ? VaultTokens.Colors.subtleFill
                                : Color.accentColor
                        )
                    if viewModel.didUnlock {
                        Image(systemName: "checkmark")
                            .font(.system(size: 11, weight: .bold))
                            .foregroundStyle(onAccent)
                    } else if viewModel.isVerifying {
                        ProgressView()
                            .controlSize(.mini)
                            .tint(onAccent)
                    } else {
                        Image(systemName: "arrow.forward")
                            .font(.system(size: 11, weight: .bold))
                            .foregroundStyle(viewModel.password.isEmpty ? Color.secondary : onAccent)
                    }
                }
                .frame(width: 28, height: 28)
            }
            .buttonStyle(.plain)
            .disabled(viewModel.password.isEmpty || isBusy)
            .accessibilityLabel(Text("Unlock Vault", bundle: .module))
        }
        .padding(.leading, 12)
        .padding(.trailing, 5)
        .frame(width: 280, height: 36)
        .background(
            VaultTokens.Colors.cardBackground,
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .overlay {
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(
                    isPasswordFieldFocused
                        ? Color.accentColor.opacity(0.85)
                        : (colorSchemeContrast == .increased ? VaultTokens.Colors.highContrastBorder : VaultTokens.Colors.separator),
                    lineWidth: isPasswordFieldFocused ? 1.5 : (colorSchemeContrast == .increased ? 1 : 0.5)
                )
        }
        .vaultShake(trigger: viewModel.passwordFailureCount)
    }

    private func handleMacStageKeyPress(_ press: KeyPress) -> KeyPress.Result {
        guard controlActiveState == .key,
              !viewModel.isVerifying,
              !viewModel.didUnlock else {
            return .ignored
        }

        // Ignore shortcuts with Command, Control, or Option modifiers
        let disallowedModifiers: EventModifiers = [.command, .control, .option]
        guard press.modifiers.intersection(disallowedModifiers).isEmpty else {
            return .ignored
        }

        // Ignore spacebar and non-printable control characters (§7.2)
        guard press.characters.count == 1,
              let scalar = press.characters.unicodeScalars.first,
              scalar != " ",
              !CharacterSet.controlCharacters.contains(scalar),
              !CharacterSet.newlines.contains(scalar) else {
            return .ignored
        }

        if viewModel.showPasswordInput {
            // Preserve rapid keystrokes typed before SecureField finishes focusing (§7.2)
            guard !isPasswordFieldFocused else { return .ignored }
            viewModel.password.append(press.characters)
            isPasswordFieldFocused = true
            return .handled
        }

        revealMacPasswordField(initialCharacter: press.characters)
        return .handled
    }

    private func revealMacPasswordField(initialCharacter: String?) {
        // Touch ID stays active while the password field is expanded (§7.2).
        // Status line carries its own immediate 0.22s lift/fade animation while the password box
        // carries its own 0.06s delayed spring animation.
        if let initialCharacter, !initialCharacter.isEmpty {
            viewModel.password.append(initialCharacter)
        }
        viewModel.switchToPasswordInput()
        Task { @MainActor in
            isPasswordFieldFocused = true
        }
    }
    #endif

    // MARK: - Actions & Timing

    private func submitPassword() {
        guard !viewModel.password.isEmpty, !viewModel.isVerifying, !viewModel.didUnlock else { return }
        passwordClearTask?.cancel()
        Task {
            let unlocked = await viewModel.unlockWithPassword()
            if unlocked != nil {
                await finishUnlockTransition()
            }
        }
    }

    private func scheduleClearAfterShake() {
        passwordClearTask?.cancel()
        // Keep focus on the password field immediately on failure so rapid re-typing is never dropped (§0, §3.4, §7.2).
        isPasswordFieldFocused = true
        let submittedRevision = viewModel.passwordRevision
        passwordClearTask = Task {
            if !reduceMotion {
                try? await Task.sleep(for: .milliseconds(500))
            }
            guard !Task.isCancelled else { return }
            if viewModel.passwordRevision == submittedRevision && !viewModel.password.isEmpty {
                let savedError = viewModel.errorMessage
                viewModel.password = ""
                // Preserve the error prompt until the user types again (§0, §3.4)
                viewModel.errorMessage = savedError
            }
            isPasswordFieldFocused = true
        }
    }

    private func cancelBiometricScan() {
        biometricGeneration &+= 1
        biometricTask?.cancel()
        biometricTask = nil
        isBiometricScanning = false
    }

    private func startBiometricEvaluation(automatic: Bool, preserveError: Bool = false) {
        guard viewModel.account.biometricEnabled,
              viewModel.canRetryBiometrics,
              !viewModel.isVerifying,
              !viewModel.didUnlock,
              !isBiometricScanning else {
            return
        }
        if automatic && hasAttemptedAutoBiometrics {
            return
        }
        if automatic {
            hasAttemptedAutoBiometrics = true
        }

        if !preserveError {
            localBiometricError = nil
        }
        isBiometricScanning = true
        biometricGeneration &+= 1
        let myGeneration = biometricGeneration

        let reason = VaultSharedStrings.localized(
            "Unlock OpenVault to access your vault",
            locale: locale
        )

        biometricTask?.cancel()

        biometricTask = Task {
            defer {
                if biometricGeneration == myGeneration {
                    isBiometricScanning = false
                }
            }
            do {
                let externalizedContext = try await platformBridge.evaluateBiometricsForUnlock(reason: reason)
                guard !Task.isCancelled else { return }
                let unlocked = await viewModel.unlockWithBiometrics(
                    reason: reason,
                    externalizedContext: externalizedContext
                )
                if unlocked != nil {
                    await finishUnlockTransition()
                }
            } catch let coreError as VaultCoreError {
                guard !Task.isCancelled else { return }
                switch coreError {
                case .biometricCanceled:
                    // Silent cancel: remain on lock screen without error (§3.4)
                    localBiometricError = nil
                case .biometricFallbackToPassword:
                    // System "Use Master Password" button: switch silently to password input without error/shake.
                    localBiometricError = nil
                    viewModel.switchToPasswordInput()
                case .biometricUnavailable:
                    // Unavailable / lockout: hide Touch/Face ID retry and open master-password input directly (§3.4)
                    viewModel.markBiometricsUnavailable()
                case .biometricFailed:
                    localBiometricFailCount &+= 1
                    #if os(macOS)
                    let message = VaultSharedStrings.localized(
                        "Try Again",
                        locale: locale
                    )
                    localBiometricError = message
                    viewModel.recordLocalBiometricFailure(message: message)
                    #else
                    let message = VaultSharedStrings.localized(
                        "Face ID Not Recognized",
                        locale: locale
                    )
                    localBiometricError = message
                    viewModel.recordLocalBiometricFailure(message: message)
                    #endif
                default:
                    if !automatic {
                        viewModel.switchToPasswordInput()
                    }
                }
            } catch {
                guard !Task.isCancelled else { return }
                if !automatic {
                    viewModel.switchToPasswordInput()
                }
            }
        }
    }

    private func finishUnlockTransition() async {
        // Begin exit within 0.14s of auth callback so lock badge shackle swings open
        // without blocking on any system HUD dismissal (§0, §3.4, §3.5)
        if !reduceMotion {
            try? await Task.sleep(for: VaultMotion.unlockExitDelay)
        }
        onUnlocked?()
    }
}

