#if os(macOS)
import SwiftUI
import VaultCore

extension UnlockScreen {
    var macUnlockBody: some View {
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
                    VaultSkeletonBackdrop()
                        .blur(radius: 12)
                        .scaleEffect(reduceMotion ? 1.0 : 1.015)

                    Color(nsColor: .windowBackgroundColor)
                        .opacity(0.46)
                        .ignoresSafeArea()
                }
            }

            GeometryReader { proxy in
                let heroTopOffset = min(210, max(40, (proxy.size.height - 340) * 0.45))

                VStack(spacing: 0) {
                    Spacer()
                        .frame(height: heroTopOffset)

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

        let disallowedModifiers: EventModifiers = [.command, .control, .option]
        guard press.modifiers.intersection(disallowedModifiers).isEmpty else {
            return .ignored
        }

        guard press.characters.count == 1,
              let scalar = press.characters.unicodeScalars.first,
              scalar != " ",
              !CharacterSet.controlCharacters.contains(scalar),
              !CharacterSet.newlines.contains(scalar) else {
            return .ignored
        }

        if viewModel.showPasswordInput {
            guard !isPasswordFieldFocused else { return .ignored }
            viewModel.password.append(press.characters)
            isPasswordFieldFocused = true
            return .handled
        }

        revealMacPasswordField(initialCharacter: press.characters)
        return .handled
    }

    private func revealMacPasswordField(initialCharacter: String?) {
        if let initialCharacter, !initialCharacter.isEmpty {
            viewModel.password.append(initialCharacter)
        }
        viewModel.switchToPasswordInput()
        Task { @MainActor in
            isPasswordFieldFocused = true
        }
    }
}
#endif
