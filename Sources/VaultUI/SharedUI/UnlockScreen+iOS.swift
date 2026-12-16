#if !os(macOS)
import SwiftUI
import VaultCore

extension UnlockScreen {
    var iosUnlockBody: some View {
        ZStack {
            VaultTokens.Colors.groupedBackground
                .ignoresSafeArea()

            GeometryReader { proxy in
                ScrollView(.vertical) {
                    VStack(spacing: 0) {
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
                            Spacer().frame(height: 44)
                        } else {
                            Spacer(minLength: VaultTokens.Spacing.xl)
                        }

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

        return VStack(spacing: VaultTokens.Spacing.md) {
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
            .vaultAdaptiveGlassButton(prominent: true)
            .controlSize(.large)
            .buttonBorderShape(.capsule)
            .disabled(!viewModel.canRetryBiometrics || isBusy)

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
            .vaultAdaptiveGlassButton(prominent: false)
            .controlSize(.large)
            .buttonBorderShape(.capsule)
            .disabled(viewModel.isVerifying || viewModel.didUnlock)
        }
    }

    private var iosPasswordActions: some View {
        @Bindable var viewModel = viewModel
        let isBusy = viewModel.isVerifying || viewModel.didUnlock
        let inputShape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        let onAccent = VaultTokens.Colors.onAccentForeground(
            colorScheme: colorScheme,
            contrast: colorSchemeContrast
        )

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

            Button {
                submitPassword()
            } label: {
                HStack(spacing: VaultTokens.Spacing.sm) {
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
            }
            .vaultAdaptiveGlassButton(prominent: true)
            .controlSize(.large)
            .buttonBorderShape(.capsule)
            .disabled(viewModel.password.isEmpty || isBusy)

            if viewModel.canRetryBiometrics {
                Button {
                    withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.30)) {
                        viewModel.switchToBiometricInput()
                    }
                    startBiometricEvaluation(automatic: false)
                } label: {
                    Label {
                        Text("Use Face ID", bundle: .module)
                            .fontWeight(.semibold)
                    } icon: {
                        Image(systemName: "faceid")
                    }
                    .frame(maxWidth: .infinity)
                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                }
                .vaultAdaptiveGlassButton(prominent: false)
                .controlSize(.large)
                .buttonBorderShape(.capsule)
                .disabled(isBusy)
            }
        }
    }
}
#endif
