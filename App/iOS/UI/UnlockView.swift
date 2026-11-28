import Accessibility
import SwiftUI
import UIKit
import LocalAuthentication
import UIShared
import DesignSystem
import VaultRepository

@available(iOS 27.0, *)
public struct UnlockView: View {
    private enum Request { case biometrics, password, signOut }
    private struct SuccessPresentation: Equatable {
        let ready: Bool
        let session: AccountSessionLease?
    }

    @State private var model: UnlockModel
    @State private var prefersPassword = false
    @State private var confirmingLogout = false
    @State private var biometry: UnlockBiometry?
    @State private var automaticAttemptPending = true
    @State private var operation: Task<Void, Never>?
    @State private var request: Request?
    @State private var visible = false
    @State private var activeAndReady = false
    @State private var focusPasswordWhenReady = false
    @State private var showingSuccess = false
    @State private var biometricFailureCount = 0
    @State private var passwordFailureCount = 0
    @State private var passwordFocused = false
    @Environment(\.horizontalSizeClass) private var widthClass
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.unlockForegroundReady) private var foregroundReady
    @Environment(\.unlockBiometryOverride) private var biometryOverride
    @Environment(\.locale) private var locale

    private let biometricsEnabled: Bool
    private let allowVaultEntry: (AccountSessionLease) async -> Bool
    private let onLoggedOut: () -> Void
    private let onUnlocked: () -> Void

    public init(model: UnlockModel, biometricsEnabled: Bool = true,
                allowVaultEntry: @escaping (AccountSessionLease) async -> Bool = { _ in true },
                onLoggedOut: @escaping () -> Void = {}, onUnlocked: @escaping () -> Void) {
        _model = State(initialValue: model)
        self.biometricsEnabled = biometricsEnabled
        self.allowVaultEntry = allowVaultEntry
        self.onLoggedOut = onLoggedOut
        self.onUnlocked = onUnlocked
    }

    private var canInteract: Bool { scenePhase == .active && foregroundReady }
    private var isBusy: Bool { request != nil || model.state == .unlocked }
    private var evaluating: Bool { request == .biometrics }
    private var showsPassword: Bool { biometry == nil || prefersPassword }
    private var secondaryInk: Color { contrast == .increased ? Palette.primaryText : Palette.secondaryText }
    private var modeAnimation: Animation { reduceMotion ? .easeInOut(duration: 0.2) : .smooth(duration: 0.38) }
    private var modeTransition: AnyTransition {
        reduceMotion ? .opacity : .opacity.combined(with: .offset(y: 14))
    }

    public var body: some View {
        NavigationStack {
            GeometryReader { geometry in
                ScrollViewReader { scroll in
                    ScrollView {
                        VStack(spacing: 0) {
                            if widthClass == .regular {
                                Spacer(minLength: Spacing.xl)
                                header
                                actions.padding(.top, passwordFocused ? Spacing.sm : 48)
                                Spacer(minLength: Spacing.xl)
                            } else {
                                Spacer(minLength: passwordFocused ? Spacing.lg : max(Spacing.lg, geometry.size.height * 0.25))
                                header
                                Spacer(minLength: Spacing.xl)
                                actions
                            }
                        }
                        .padding(.horizontal, Spacing.lg)
                        .padding(.bottom, widthClass == .regular ? 0 : max(Spacing.sm, 42 - geometry.safeAreaInsets.bottom))
                        .frame(maxWidth: .infinity, minHeight: geometry.size.height)
                    }
                    .scrollBounceBehavior(.basedOnSize)
                    .scrollDismissesKeyboard(.interactively)
                    .onChange(of: geometry.size.height) { previous, current in
                        if passwordFocused, current < previous { scroll.scrollTo("unlock.submit", anchor: .bottom) }
                    }
                }
            }
            .background(Palette.groupedBackground)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Button(role: .destructive) {
                            confirmingLogout = true
                            passwordFocused = false
                        } label: {
                            Label { text("Sign Out") } icon: { Image(systemName: "rectangle.portrait.and.arrow.right") }
                        }
                    } label: {
                        Image(systemName: "ellipsis").accessibilityLabel(text("More"))
                    }
                    .accessibilityIdentifier("unlock.more")
                    .disabled(isBusy || !canInteract)
                }
            }
            .alert(text("Sign Out?"), isPresented: $confirmingLogout) {
                Button(role: .cancel) { } label: { text("Cancel") }
                Button(role: .destructive) { start(.signOut) } label: { text("Sign Out") }
            } message: {
                text("This device will remove your sign-in credentials and generator history. Sign in again to access your vault.")
            }
        }
        .task { await model.loadAccount() }
        .onAppear {
            visible = true
            automaticAttemptPending = true
            activeAndReady = canInteract
            considerAutomaticAttempt()
        }
        .onDisappear {
            visible = false
            activeAndReady = false
            clearSensitiveInput()
            operation?.cancel()
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                clearSensitiveInput()
                confirmingLogout = false
                operation?.cancel()
                automaticAttemptPending = true
            }
            // LocalAuthentication can make the scene temporarily inactive. Only a genuine
            // background visit opens another automatic attempt, never the prompt's dismissal.
        }
        .onChange(of: canInteract) { _, ready in
            activeAndReady = ready
            if ready {
                if focusPasswordWhenReady {
                    focusPasswordWhenReady = false
                    passwordFocused = true
                }
                considerAutomaticAttempt()
            }
        }
        .onChange(of: biometricsEnabled) { _, enabled in
            if !enabled {
                biometry = nil
                if evaluating { operation?.cancel() }
            }
        }
        .task(id: SuccessPresentation(ready: canInteract, session: model.unlockedSession)) {
            await presentUnlockSuccess()
        }
        .sensoryFeedback(.success, trigger: showingSuccess) { _, success in success }
        .sensoryFeedback(.error, trigger: biometricFailureCount)
        .sensoryFeedback(.error, trigger: passwordFailureCount)
    }

    private var header: some View {
        VStack(spacing: 6) {
            UnlockShield(unlocked: showingSuccess)
                .modifier(UnlockShake(trigger: biometricFailureCount))
                .padding(.bottom, 20)
            Text("Vault Locked", tableName: "Unlock")
                .font(.title2.bold())
                .accessibilityAddTraits(.isHeader)
            if let email = model.email {
                Text(verbatim: email)
                    .font(.callout)
                    .foregroundStyle(secondaryInk)
                    .privacySensitive()
            }
            if model.state == .biometricFailed, let biometry, !prefersPassword {
                inlineMessage(Text(verbatim: String(localized: biometry.failure, table: "Unlock", locale: locale)))
                    .padding(.top, 12)
                    .transition(.opacity)
            }
        }
        .multilineTextAlignment(.center)
        .animation(reduceMotion ? .easeInOut(duration: 0.2) : .smooth(duration: 0.34), value: model.state == .biometricFailed)
    }

    private var actions: some View {
        VStack(spacing: Spacing.md) {
            if model.state == .logoutFailed {
                inlineMessage(text("OpenVault could not remove the local session. Try again."))
            } else if case .error(let message) = model.state {
                inlineMessage(Text(verbatim: message))
            }
            ZStack(alignment: .bottom) {
                if showsPassword {
                    passwordActions.transition(modeTransition)
                } else if let biometry {
                    biometricActions(biometry).transition(modeTransition)
                }
            }
            .animation(modeAnimation, value: showsPassword)
        }
        .frame(maxWidth: 400)
        .fixedSize(horizontal: false, vertical: true)
        .buttonBorderShape(.capsule)
        .animation(reduceMotion ? .easeInOut(duration: 0.2) : .smooth(duration: 0.34), value: model.state == .passwordWrong)
    }

    private func biometricActions(_ biometry: UnlockBiometry) -> some View {
        VStack(spacing: Spacing.md) {
            Button { start(.biometrics) } label: {
                Label {
                    text(model.state == .biometricFailed ? "Try Again" : biometry.unlockTitle)
                        .contentTransition(.opacity)
                } icon: { Image(systemName: biometry.icon) }
                    .frame(maxWidth: .infinity, minHeight: 44)
            }
            .vaultProminentButtonStyle()
            .accessibilityIdentifier("unlock.biometric")
            Button { showPassword(focus: true) } label: {
                text("Use Master Password").frame(maxWidth: .infinity, minHeight: 44)
            }
            .buttonStyle(.bordered)
            .accessibilityIdentifier("unlock.use-password")
        }
        .opacity(evaluating ? 0.4 : 1)
        .disabled(isBusy || !canInteract)
    }

    private var passwordActions: some View {
        VStack(alignment: .leading, spacing: Spacing.md) {
            OpenVaultCard(padding: 0) {
                UnlockPasswordEditor(text: $model.password, focused: $passwordFocused,
                                     prompt: String(localized: "Master Password", table: "Unlock", locale: locale),
                                     increasesContrast: contrast == .increased) { start(.password) }
                    .privacySensitive()
                    .disabled((!canInteract && scenePhase == .background) || model.state == .unlocked || request == .signOut)
                    .padding(.horizontal, Spacing.lg)
                    .frame(minHeight: 56)
            }
            .modifier(UnlockShake(trigger: passwordFailureCount))
            if model.state == .passwordWrong {
                inlineMessage(text("Incorrect Master Password"))
                    .transition(.opacity)
            }
            Button { start(.password) } label: {
                HStack(spacing: Spacing.sm) {
                    if showingSuccess {
                        Image(systemName: "checkmark").accessibilityHidden(true)
                        text("Unlocked")
                    } else if request == .password {
                        ProgressView().controlSize(.small).accessibilityHidden(true)
                        text("Unlocking…")
                    } else {
                        text("Unlock")
                    }
                }
                .contentTransition(.opacity)
                .animation(reduceMotion ? .easeInOut(duration: 0.2) : .smooth(duration: 0.34), value: request)
                .animation(reduceMotion ? .easeInOut(duration: 0.2) : .smooth(duration: 0.34), value: showingSuccess)
                .frame(maxWidth: .infinity, minHeight: 44)
            }
            .vaultProminentButtonStyle()
            .disabled(isBusy || !canInteract || model.password.isEmpty)
            .accessibilityIdentifier("unlock.submit")
            .id("unlock.submit")
            if let biometry {
                Button {
                    clearSensitiveInput()
                    prefersPassword = false
                } label: {
                    text(biometry.useTitle).frame(maxWidth: .infinity, minHeight: 44)
                }
                .buttonStyle(.bordered)
                .disabled(isBusy || !canInteract)
                .accessibilityIdentifier("unlock.use-biometry")
            }
        }
    }

    private func text(_ key: LocalizedStringKey) -> Text { Text(key, tableName: "Unlock") }

    private func inlineMessage(_ message: Text) -> some View {
        Label { message } icon: { Image(systemName: "exclamationmark.circle").accessibilityHidden(true) }
            .font(.callout)
            .foregroundStyle(Palette.primaryText)
    }

    private func showPassword(focus: Bool) {
        prefersPassword = true
        if focus && activeAndReady { passwordFocused = true }
        else { focusPasswordWhenReady = focus }
    }

    private func clearSensitiveInput() {
        model.password = ""
        focusPasswordWhenReady = false
        passwordFocused = false
    }

    private func considerAutomaticAttempt() {
        guard visible, activeAndReady, operation == nil, !confirmingLogout,
              automaticAttemptPending, model.state != .unlocked else { return }
        automaticAttemptPending = false
        biometry = biometricsEnabled ? (biometryOverride ?? UnlockBiometry.systemAvailability()) : nil
        guard biometry != nil else { return }
        prefersPassword = false
        start(.biometrics)
    }

    private func start(_ request: Request) {
        guard visible, activeAndReady, !isBusy else { return }
        switch request {
        case .biometrics: guard biometricsEnabled, biometry != nil && !showsPassword else { return }
        case .password: guard showsPassword, !model.password.isEmpty else { return }
        case .signOut: break
        }
        automaticAttemptPending = false
        if request != .password { passwordFocused = false }
        self.request = request
        operation = Task {
            var loggedOut = false
            switch request {
            case .biometrics:
                await model.unlockWithBiometrics(reason: String(localized: "Unlock OpenVault", table: "Unlock", locale: locale))
            case .password:
                await model.unlockWithPassword()
            case .signOut:
                loggedOut = await model.logout()
            }
            let interrupted = Task.isCancelled
            operation = nil
            self.request = nil
            guard visible else { return }
            if loggedOut { onLoggedOut(); return }
            if model.state == .unlocked { clearSensitiveInput() }
            if !interrupted { applyResult() }
            // A foreground event can occur while a cancelled request is still unwinding.
            considerAutomaticAttempt()
        }
    }

    private func applyResult() {
        switch model.state {
        case .biometricFailed:
            biometricFailureCount &+= 1
            if let biometry {
                AccessibilityNotification.Announcement(String(localized: biometry.failure, table: "Unlock", locale: locale)).post()
            }
        case .passwordWrong:
            passwordFailureCount &+= 1
            AccessibilityNotification.Announcement(String(localized: "Incorrect Master Password", table: "Unlock", locale: locale)).post()
        case .passwordFallback:
            showPassword(focus: true)
        case .biometricUnavailable:
            biometry = nil
            showPassword(focus: false)
        default:
            break
        }
    }

    private func presentUnlockSuccess() async {
        guard canInteract, let lease = model.unlockedSession, !Task.isCancelled else { return }
        let current = await allowVaultEntry(lease)
        guard !Task.isCancelled, visible, activeAndReady else { return }
        guard current else { discardUnlockResult(); return }
        automaticAttemptPending = false

        if !showingSuccess {
            showingSuccess = true
            // This hold is for our shield animation only; the OS prompt has already replied.
            do { try await Task.sleep(for: reduceMotion ? .milliseconds(200) : .milliseconds(700)) }
            catch { return }
        }
        let stillCurrent = await allowVaultEntry(lease)
        guard !Task.isCancelled, visible, activeAndReady else { return }
        if stillCurrent { onUnlocked() }
        else { discardUnlockResult() }
    }

    private func discardUnlockResult() {
        showingSuccess = false
        model.discardUnlockResult()
        considerAutomaticAttempt()
    }
}

/// SwiftUI's SecureField ends editing on Return and may replace the value on the next
/// keystroke. A native delegate allows retrying and correcting in one secure editing session.
@available(iOS 27.0, *)
private struct UnlockPasswordEditor: UIViewRepresentable {
    @Binding var text: String
    @Binding var focused: Bool
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.layoutDirection) private var layoutDirection
    let prompt: String
    let increasesContrast: Bool
    let onSubmit: () -> Void

    func makeUIView(context: Context) -> UITextField {
        let field = UITextField()
        field.delegate = context.coordinator
        field.isSecureTextEntry = true
        field.clearsOnBeginEditing = false
        field.textContentType = .password
        field.returnKeyType = .go
        field.font = .preferredFont(forTextStyle: .body)
        field.adjustsFontForContentSizeCategory = true
        field.autocapitalizationType = .none
        field.autocorrectionType = .no
        field.spellCheckingType = .no
        field.accessibilityIdentifier = "unlock.password"
        field.setContentHuggingPriority(.defaultLow, for: .horizontal)
        field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        field.addTarget(context.coordinator, action: #selector(Coordinator.edit(_:)), for: .editingChanged)
        return field
    }

    func updateUIView(_ field: UITextField, context: Context) {
        let coordinator = context.coordinator
        coordinator.editor = self
        coordinator.updating = true
        defer { coordinator.updating = false }
        if field.text != text { field.text = text }
        field.isEnabled = isEnabled
        field.semanticContentAttribute = layoutDirection == .rightToLeft ? .forceRightToLeft : .forceLeftToRight
        field.textAlignment = layoutDirection == .rightToLeft ? .right : .left
        field.attributedPlaceholder = NSAttributedString(string: prompt, attributes: [
            .foregroundColor: increasesContrast ? UIColor.label : UIColor.secondaryLabel
        ])
        field.accessibilityLabel = prompt
        if focused && isEnabled && !field.isFirstResponder {
            field.becomeFirstResponder()
        } else if (!focused || !isEnabled) && field.isFirstResponder {
            field.resignFirstResponder()
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(editor: self) }

    static func dismantleUIView(_ field: UITextField, coordinator: Coordinator) {
        field.delegate = nil
        field.text = nil
        field.resignFirstResponder()
    }

    final class Coordinator: NSObject, UITextFieldDelegate {
        var editor: UnlockPasswordEditor
        var updating = false

        init(editor: UnlockPasswordEditor) { self.editor = editor }

        @objc func edit(_ field: UITextField) { editor.text = field.text ?? "" }

        func textFieldDidBeginEditing(_ textField: UITextField) {
            if !updating { editor.focused = true }
        }

        func textFieldDidEndEditing(_ textField: UITextField) {
            if !updating { editor.focused = false }
        }

        func textFieldShouldReturn(_ textField: UITextField) -> Bool {
            editor.onSubmit()
            return false
        }
    }
}

@available(iOS 27.0, *)
enum UnlockBiometry {
    case faceID, touchID

    static func systemAvailability() -> Self? {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else { return nil }
        switch context.biometryType {
        case .faceID: return .faceID
        case .touchID: return .touchID
        default: return nil
        }
    }

    var icon: String { self == .faceID ? "faceid" : "touchid" }
    var unlockTitle: LocalizedStringKey { self == .faceID ? "Unlock with Face ID" : "Unlock with Touch ID" }
    var useTitle: LocalizedStringKey { self == .faceID ? "Use Face ID" : "Use Touch ID" }
    var failure: String.LocalizationValue { self == .faceID ? "Face Not Recognized" : "Fingerprint Not Recognized" }
}

@available(iOS 27.0, *)
extension EnvironmentValues {
    @Entry var unlockForegroundReady = true
    @Entry var unlockBiometryOverride: UnlockBiometry?
}
