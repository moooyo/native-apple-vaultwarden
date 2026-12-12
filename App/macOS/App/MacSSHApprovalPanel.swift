import AppKit
import LocalAuthentication
import Observation
import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultProtocol

// MARK: - Non-Activating Glass NSPanel

private final class SSHApprovalNSPanel: NSPanel {
    init(contentRect: NSRect) {
        super.init(
            contentRect: contentRect,
            styleMask: [.nonactivatingPanel, .titled, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )

        isFloatingPanel = true
        level = .floating
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient]
        hidesOnDeactivate = false
        isReleasedWhenClosed = false
        isOpaque = false
        backgroundColor = .clear
        hasShadow = true
        titleVisibility = .hidden
        titlebarAppearsTransparent = true
        isMovableByWindowBackground = true

        standardWindowButton(.closeButton)?.isHidden = true
        standardWindowButton(.miniaturizeButton)?.isHidden = true
        standardWindowButton(.zoomButton)?.isHidden = true
    }

    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
}

// MARK: - Presenter

/// Presents a non-activating 400 x 444 Liquid Glass approval panel whenever `OpenVaultCore.xpc`
/// receives an SSH signing request, starting fresh Touch ID immediately on appearance,
/// supporting type-to-reveal password fallback without shifting layout, and enforcing a silent
/// 30-second idle deadline (§7.14).
@MainActor
final class MacSSHApprovalPresenter {
    private static let panelSize = NSSize(width: 400, height: 444)
    private static let defaultTimeoutSeconds: TimeInterval = 30

    private var activePanel: NSPanel?
    private var activeTimeoutTask: Task<Void, Never>?
    private var activeRequestID: UUID?
    private var activeResolution: ((XPCSSHApprovalDecisionDTO) -> Void)?
    private var activeTimeoutTrigger: (() -> Void)?
    private var pendingWaiters: [CheckedContinuation<Void, Never>] = []
    private var isPresenting: Bool = false

    /// Unlock hooks wired by `MacAppState` so locked-vault SSH approvals unlock the vault before signing (§7.14).
    var onUnlockWithMasterPassword: ((_ accountID: String, _ password: String) async throws -> Void)?
    var onUnlockWithBiometrics: ((_ accountID: String, _ reason: String, _ externalizedContext: Data?) async throws -> Void)?
    var localeProvider: (() -> Locale?)?

    func present(_ request: XPCSSHApprovalRequestDTO) async -> XPCSSHApprovalDecisionDTO {
        await acquirePresentationSlot()
        defer { releasePresentationSlot() }

        guard !Task.isCancelled else {
            return .denied
        }

        guard request.remainingTimeoutSeconds > 0 else {
            return .denied
        }

        let effectiveTimeout = min(request.remainingTimeoutSeconds, Self.defaultTimeoutSeconds)

        let deadline = Date().addingTimeInterval(effectiveTimeout)
        let requestID = UUID()

        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<XPCSSHApprovalDecisionDTO, Never>) in
                var hasResumed = false
                let resolve: @MainActor (XPCSSHApprovalDecisionDTO) -> Void = { [weak self] decision in
                    guard !hasResumed else { return }
                    hasResumed = true
                    self?.tearDownActivePanel()
                    continuation.resume(returning: decision)
                }

                self.activeRequestID = requestID
                self.activeResolution = resolve

                let panel = SSHApprovalNSPanel(
                    contentRect: NSRect(origin: .zero, size: Self.panelSize)
                )
                let localeOverride = self.localeProvider?()
                let panelTitle: String = {
                    if let localeOverride {
                        var res = LocalizedStringResource("OpenVault SSH Approval", bundle: .main)
                        res.locale = localeOverride
                        return String(localized: res)
                    }
                    return String(localized: "OpenVault SSH Approval")
                }()
                panel.title = panelTitle
                panel.setAccessibilityTitle(panelTitle)

                let timeoutSignal = SSHApprovalTimeoutSignal()
                self.activeTimeoutTrigger = {
                    timeoutSignal.trigger()
                }

                let contentView = SSHApprovalPanelView(
                    request: request,
                    deadline: deadline,
                    timeoutSignal: timeoutSignal,
                    onUnlockWithMasterPassword: self.onUnlockWithMasterPassword,
                    onUnlockWithBiometrics: self.onUnlockWithBiometrics,
                    onApprovalCommitted: { [weak self] in
                        self?.activeTimeoutTask?.cancel()
                        self?.activeTimeoutTask = nil
                    },
                    onApprove: { duration in
                        resolve(.approved(duration: duration))
                    },
                    onDeny: {
                        resolve(.denied)
                    }
                )
                .environment(\.locale, localeOverride ?? .current)

                let hostingView = NSHostingView(rootView: contentView)
                hostingView.frame = NSRect(origin: .zero, size: Self.panelSize)
                panel.contentView = hostingView
                Self.positionPanel(panel)

                self.activePanel = panel
                panel.orderFrontRegardless()
                panel.makeKey()
                VaultAccessibility.announce(panelTitle)

                self.activeTimeoutTask = Task { [weak self] in
                    let clock = ContinuousClock()
                    do {
                        try await clock.sleep(for: .seconds(effectiveTimeout))
                    } catch {
                        return
                    }
                    guard !Task.isCancelled, let self, self.activeRequestID == requestID else { return }
                    if let trigger = self.activeTimeoutTrigger {
                        trigger()
                    } else {
                        self.activeResolution?(.denied)
                    }
                }
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                guard let self, self.activeRequestID == requestID else { return }
                self.activeResolution?(.denied)
            }
        }
    }

    private func tearDownActivePanel() {
        activeTimeoutTask?.cancel()
        activeTimeoutTask = nil
        activeRequestID = nil
        activeTimeoutTrigger = nil
        activeResolution = nil

        if let panel = activePanel {
            panel.orderOut(nil)
            panel.close()
            activePanel = nil
        }
    }

    private func acquirePresentationSlot() async {
        if !isPresenting {
            isPresenting = true
            return
        }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            pendingWaiters.append(continuation)
        }
    }

    private func releasePresentationSlot() {
        if let next = pendingWaiters.first {
            pendingWaiters.removeFirst()
            next.resume()
        } else {
            isPresenting = false
        }
    }

    private static func positionPanel(_ panel: NSPanel) {
        let mouseLocation = NSEvent.mouseLocation
        let targetScreen = NSScreen.screens.first { NSMouseInRect(mouseLocation, $0.frame, false) }
            ?? NSScreen.main
            ?? NSScreen.screens.first

        guard let visibleFrame = targetScreen?.visibleFrame else {
            panel.center()
            return
        }

        let originX = visibleFrame.midX - (panelSize.width / 2)
        let originY = visibleFrame.midY - (panelSize.height / 2) + (visibleFrame.height * 0.08)
        panel.setFrameOrigin(NSPoint(x: round(originX), y: round(originY)))
    }
}

// MARK: - Approval Duration Option

@MainActor
@Observable
private final class SSHApprovalTimeoutSignal {
    var didTimeOut: Bool = false

    func trigger() {
        didTimeOut = true
    }
}

private enum SSHDurationChoice: Int, CaseIterable, Identifiable {
    case once
    case fifteenMinutes
    case untilLock

    static func defaultFromSettings() -> SSHDurationChoice {
        switch OpenVaultConstants.Preference.defaults.string(forKey: "openvault.ssh.approvalPolicy") {
        case "cache15Minutes":
            return .fifteenMinutes
        case "untilVaultLocks":
            return .untilLock
        default:
            return .once
        }
    }

    var id: Int { rawValue }

    var title: LocalizedStringKey {
        switch self {
        case .once:
            return "Once"
        case .fifteenMinutes:
            return "15 Minutes"
        case .untilLock:
            return "Until Vault Locks"
        }
    }

    var dto: XPCSSHApprovalDurationDTO {
        switch self {
        case .once:
            return .once
        case .fifteenMinutes:
            return .minutes(15)
        case .untilLock:
            return .untilLock
        }
    }
}

// MARK: - SwiftUI Liquid Glass Approval Sheet (§7.14)

private enum SSHApprovalPhase: Equatable {
    case waiting
    case verifying
    case approved
    case failed
}

private struct SSHApprovalPanelView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.locale) private var locale

    let request: XPCSSHApprovalRequestDTO
    let deadline: Date
    let timeoutSignal: SSHApprovalTimeoutSignal
    let onUnlockWithMasterPassword: ((_ accountID: String, _ password: String) async throws -> Void)?
    let onUnlockWithBiometrics: ((_ accountID: String, _ reason: String, _ externalizedContext: Data?) async throws -> Void)?
    let onApprovalCommitted: () -> Void
    let onApprove: (XPCSSHApprovalDurationDTO) -> Void
    let onDeny: () -> Void

    @State private var selectedDuration: SSHDurationChoice = SSHDurationChoice.defaultFromSettings()
    @State private var phase: SSHApprovalPhase = .waiting
    @State private var failCount: Int = 0
    @State private var isClosing: Bool = false
    @State private var showPasswordField: Bool = false
    @State private var passwordDraft: String = ""
    @State private var passwordError: String?
    @State private var passwordFailCount: Int = 0
    @State private var authTask: Task<Void, Never>?
    @State private var clearTask: Task<Void, Never>?
    @State private var embeddedTouchIDContext: LAContext?
    @State private var embeddedTouchIDFallbackActive = false
    @FocusState private var isPasswordFocused: Bool
    @FocusState private var isPanelFocused: Bool

    var body: some View {
        GlassScrim(cornerRadius: 30) {
            VStack(spacing: 0) {
                // Header: "OpenVault" 20pt bold + trailing glass capsule "Cancel" (no countdown)
                HStack(alignment: .center) {
                    Text("OpenVault")
                        .font(.system(size: 20, weight: .bold))
                        .foregroundStyle(.primary)
                        .accessibilityAddTraits(.isHeader)

                    Spacer()

                    Button {
                        dismissWithAnimation { onDeny() }
                    } label: {
                        Text("Cancel")
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundStyle(.primary)
                            .padding(.horizontal, 14)
                            .frame(height: 30)
                    }
                    .buttonStyle(.plain)
                    .background {
                        if reduceTransparency || contrast == .increased {
                            Capsule()
                                .fill(VaultTokens.Colors.cardBackground)
                                .overlay {
                                    Capsule()
                                        .strokeBorder(
                                            contrast == .increased
                                                ? VaultTokens.Colors.highContrastBorder
                                                : VaultTokens.Colors.separator,
                                            lineWidth: contrast == .increased ? 1 : 0.5
                                        )
                                }
                        }
                    }
                    .modifier(SSHConditionalGlassCapsuleModifier(enabled: !reduceTransparency && contrast != .increased))
                    .keyboardShortcut(.cancelAction)
                    .disabled(phase == .approved || isClosing)
                }
                .frame(height: 30)

                // Single grouped opaque card (cornerRadius 22, all text 15pt per §7.14)
                VStack(spacing: 0) {
                    peerRow
                    cardDivider
                    keyRow
                    cardDivider
                    durationRow
                }
                .background(
                    VaultTokens.Colors.cardBackground.opacity(contrast == .increased ? 1.0 : 0.88),
                    in: RoundedRectangle(cornerRadius: 22, style: .continuous)
                )
                .overlay {
                    RoundedRectangle(cornerRadius: 22, style: .continuous)
                        .strokeBorder(
                            contrast == .increased
                                ? VaultTokens.Colors.highContrastBorder
                                : VaultTokens.Colors.separator.opacity(0.45),
                            lineWidth: contrast == .increased ? 1 : 0.5
                        )
                }
                .padding(.top, 16)

                // Passive Touch ID indicator (64pt matches LAAuthenticationView .regular) + shared status / password slot
                VStack(spacing: 8) {
                    touchIDIndicator
                        .onTapGesture {
                            if phase == .waiting || phase == .failed {
                                startBiometricApproval()
                            }
                        }
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel(Text(statusTitle))
                        .accessibilityAddTraits(.isButton)
                        .accessibilityAction {
                            if phase == .waiting || phase == .failed {
                                startBiometricApproval()
                            }
                        }

                    ZStack {
                        if !showPasswordField {
                            Text(statusTitle)
                                .font(.system(size: 15, weight: .medium))
                                .foregroundStyle(.primary)
                                .contentTransition(.opacity)
                                .transition(
                                    reduceMotion
                                        ? .opacity
                                        : .opacity.combined(with: .offset(y: -10))
                                )
                                .onTapGesture {
                                    if request.isVaultLocked {
                                        revealPasswordInput(initialCharacter: nil)
                                    } else {
                                        triggerSystemAuthenticationFallback()
                                    }
                                }
                                .accessibilityAddTraits(.isButton)
                                .accessibilityAction {
                                    if request.isVaultLocked {
                                        revealPasswordInput(initialCharacter: nil)
                                    } else {
                                        triggerSystemAuthenticationFallback()
                                    }
                                }
                        }

                        if showPasswordField {
                            passwordBox
                                .transition(
                                    reduceMotion
                                        ? .opacity
                                        : .opacity
                                            .combined(with: .offset(y: 12))
                                            .combined(with: .scale(scale: 0.94))
                                )
                        }
                    }
                    .frame(width: 280, height: 36)
                    .animation(
                        VaultMotion.passwordFieldReveal(reduceMotion: reduceMotion),
                        value: showPasswordField
                    )
                    // Error overlays beneath the slot without pushing layout (§9.6 #3)
                    .overlay(alignment: .bottom) {
                        if let passwordError {
                            Text(passwordError)
                                .font(.system(size: 12))
                                .foregroundStyle(.primary)
                                .offset(y: 20)
                                .transition(.opacity)
                        }
                    }
                    .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.2), value: passwordError)
                }
                .padding(.top, 12)

                Spacer(minLength: 0)
            }
            .padding(.top, 20)
            .padding(.horizontal, 20)
            .padding(.bottom, 18)
            .frame(width: 400, height: 444)
        }
        .frame(width: 400, height: 444)
        .scaleEffect(isClosing && !reduceMotion ? 0.96 : 1.0)
        .opacity(isClosing ? 0 : 1)
        .animation(
            VaultMotion.smooth(reduceMotion: reduceMotion, duration: VaultMotion.sshApprovalCloseDuration),
            value: isClosing
        )
        .focusable()
        .focusEffectDisabled()
        .focused($isPanelFocused)
        .onKeyPress(phases: .down) { press in
            handleKeyPress(press)
        }
        .onAppear {
            isPanelFocused = true
            startBiometricApproval()
        }
        .onChange(of: timeoutSignal.didTimeOut) { _, timedOut in
            if timedOut {
                dismissWithAnimation { onDeny() }
            }
        }
        .onDisappear {
            authTask?.cancel()
            clearTask?.cancel()
        }
    }

    // MARK: - Card Rows (All 15pt per §7.14)

    private var peerRow: some View {
        HStack(alignment: .center, spacing: 14) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [Color(white: 0.23), Color(white: 0.11)],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    )
                Image(systemName: "terminal.fill")
                    .font(.system(size: 19, weight: .semibold))
                    .foregroundStyle(.white)
            }
            .frame(width: 44, height: 44)
            .overlay {
                if contrast == .increased {
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(VaultTokens.Colors.highContrastBorder, lineWidth: 1)
                }
            }
            .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 2) {
                Text(request.peer.displayName)
                    .font(.system(size: 15, weight: .regular))
                    .foregroundStyle(.primary)
                    .lineLimit(1)

                if let host = request.verifiedHostName, !host.isEmpty {
                    Text("Connecting to \(host)")
                        .font(.system(size: 15))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Text("Requesting SSH key")
                    .font(.system(size: 15))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 14)
        .accessibilityElement(children: .combine)
    }

    private var keyRow: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(request.itemName)
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(.primary)
                .lineLimit(1)

            // Display full SHA256 fingerprint without truncation (§7.14)
            Text(request.publicKeyFingerprint)
                .font(.system(size: 15))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .environment(\.layoutDirection, .leftToRight)
                .textSelection(.enabled)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 18)
        .padding(.vertical, 14)
    }

    private var durationRow: some View {
        HStack(spacing: 12) {
            Text("Approval Duration")
                .font(.system(size: 15))
                .foregroundStyle(.primary)
                .accessibilityHidden(true)

            Spacer()

            Menu {
                ForEach(SSHDurationChoice.allCases) { choice in
                    Button {
                        selectedDuration = choice
                    } label: {
                        if choice == selectedDuration {
                            Label(choice.title, systemImage: "checkmark")
                        } else {
                            Text(choice.title)
                        }
                    }
                }
            } label: {
                HStack(spacing: 4) {
                    Text(selectedDuration.title)
                        .font(.system(size: 15))
                        .foregroundStyle(.secondary)
                    Image(systemName: "chevron.up.chevron.down")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                }
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .accessibilityLabel("Approval Duration")
            .accessibilityValue(Text(selectedDuration.title))
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 13)
    }

    private var cardDivider: some View {
        Divider()
            .padding(.horizontal, 18)
    }

    // MARK: - Touch ID & Password Slot

    private var statusTitle: LocalizedStringKey {
        switch phase {
        case .waiting:
            return request.isVaultLocked
                ? "Unlock & Approve with Touch ID"
                : "Approve with Touch ID"
        case .verifying:
            return "Verifying…"
        case .approved:
            return "Approved"
        case .failed:
            return "Try Again"
        }
    }

    private var touchIDIndicator: some View {
        let showEmbeddedView = !embeddedTouchIDFallbackActive
            && phase != .approved
            && !isClosing
            && embeddedTouchIDContext != nil

        return ZStack {
            if showEmbeddedView, let ctx = embeddedTouchIDContext {
                MacEmbeddedTouchIDView(context: ctx, controlSize: .regular)
                    .id(ObjectIdentifier(ctx))
                    .frame(width: 64, height: 64)
                    .vaultShake(trigger: failCount)
                    .transition(.opacity)
            } else {
                Image(systemName: "touchid")
                    .font(.system(size: 42, weight: .light))
                    .foregroundStyle(Color.pink)
                    .opacity((phase == .verifying || phase == .approved) ? 0 : 1)
                    .scaleEffect((phase == .verifying || phase == .approved) && !reduceMotion ? 0.86 : 1)
                    .vaultShake(trigger: failCount)

                if phase == .verifying {
                    ProgressView()
                        .controlSize(.regular)
                        .transition(.opacity)
                }
            }

            if phase == .approved {
                Image(systemName: "checkmark.circle")
                    .font(.system(size: 42, weight: .light))
                    .foregroundStyle(Color.accentColor)
                    .transition(reduceMotion ? .opacity : .scale(scale: 0.7).combined(with: .opacity))
            }
        }
        .frame(width: 64, height: 64)
        .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.20), value: phase)
        .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.20), value: showEmbeddedView)
        .accessibilityLabel(statusTitle)
    }

    private var passwordBox: some View {
        let placeholder: LocalizedStringKey = "Master Password"

        return HStack(spacing: 6) {
            SecureField(placeholder, text: $passwordDraft)
                .textFieldStyle(.plain)
                .font(.system(size: 13))
                .focused($isPasswordFocused)
                .disabled(phase == .verifying || phase == .approved)
                .onChange(of: passwordDraft) { _, newValue in
                    if !newValue.isEmpty {
                        passwordError = nil
                    }
                }
                .onSubmit {
                    submitPasswordFallback()
                }
                .onKeyPress(.escape) {
                    if passwordDraft.isEmpty {
                        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.24)) {
                            showPasswordField = false
                        }
                        isPanelFocused = true
                        startBiometricApproval()
                        return .handled
                    }
                    return .ignored
                }

            Button {
                submitPasswordFallback()
            } label: {
                let onAccent = VaultTokens.Colors.onAccentForeground(
                    colorScheme: colorScheme,
                    contrast: contrast
                )
                ZStack {
                    Circle()
                        .fill(passwordDraft.isEmpty ? VaultTokens.Colors.subtleFill : Color.accentColor)
                    if phase == .verifying {
                        ProgressView()
                            .controlSize(.mini)
                            .tint(onAccent)
                    } else if phase == .approved {
                        Image(systemName: "checkmark")
                            .font(.system(size: 11, weight: .bold))
                            .foregroundStyle(onAccent)
                    } else {
                        Image(systemName: "arrow.forward")
                            .font(.system(size: 11, weight: .bold))
                            .foregroundStyle(passwordDraft.isEmpty ? Color.secondary : onAccent)
                    }
                }
                .frame(width: 28, height: 28)
            }
            .buttonStyle(.plain)
            .disabled(passwordDraft.isEmpty || phase == .verifying || phase == .approved)
            .accessibilityLabel(
                request.isVaultLocked
                    ? LocalizedStringKey("Unlock and Approve")
                    : LocalizedStringKey("Approve")
            )
        }
        .padding(.leading, 12)
        .padding(.trailing, 5)
        .frame(width: 280, height: 36)
        .background(
            VaultTokens.Colors.cardBackground.opacity(0.92),
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .overlay {
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(
                    isPasswordFocused ? Color.accentColor.opacity(0.65) : VaultTokens.Colors.separator,
                    lineWidth: isPasswordFocused ? 1.5 : 0.5
                )
        }
        .vaultShake(trigger: passwordFailCount)
    }

    // MARK: - Authentication & Transitions

    private func invalidateEmbeddedTouchID() {
        embeddedTouchIDContext?.invalidate()
        embeddedTouchIDContext = nil
    }

    private func startBiometricApproval() {
        guard phase != .approved && !isClosing else { return }
        guard Date() < deadline else {
            dismissWithAnimation { onDeny() }
            return
        }

        authTask?.cancel()
        invalidateEmbeddedTouchID()

        let reason = localizedString(
            "Approve SSH signing for \(request.peer.displayName) using \"\(request.itemName)\""
        )
        let useEmbedded = !embeddedTouchIDFallbackActive
            && MacBiometricAuth.canEvaluateEmbeddedBiometrics(for: .deviceOwnerAuthenticationWithBiometricsOrCompanion)
        let activeContext: LAContext? = useEmbedded ? MacBiometricAuth.makeFreshContext() : nil
        embeddedTouchIDContext = activeContext

        authTask = Task { @MainActor in
            if activeContext == nil {
                phase = .verifying
            }
            defer {
                if let ctx = activeContext, embeddedTouchIDContext === ctx {
                    embeddedTouchIDContext = nil
                }
            }
            do {
                let externalizedContext: Data?
                if let ctx = activeContext {
                    await Task.yield()
                    guard !Task.isCancelled else { return }
                    externalizedContext = try await MacBiometricAuth.evaluateForSSHApproval(
                        embeddedContext: ctx,
                        reason: reason,
                        onFallbackToSystemDialog: {
                            embeddedTouchIDFallbackActive = true
                            embeddedTouchIDContext = nil
                            phase = .verifying
                        }
                    )
                } else {
                    externalizedContext = try await MacBiometricAuth.evaluateForSSHApproval(reason: reason)
                }
                guard !Task.isCancelled else { return }
                guard Date() < deadline else {
                    dismissWithAnimation { onDeny() }
                    return
                }
                if request.isVaultLocked, let onUnlockWithBiometrics {
                    phase = .verifying
                    try await onUnlockWithBiometrics(request.accountID, reason, externalizedContext)
                }
                guard !Task.isCancelled else { return }
                completeApproval()
            } catch let coreError as VaultCoreError {
                guard !Task.isCancelled else { return }
                switch coreError {
                case .biometricCanceled:
                    phase = .waiting
                case .biometricUnavailable:
                    phase = .waiting
                    if request.isVaultLocked {
                        revealPasswordInput(initialCharacter: nil)
                    } else {
                        triggerSystemAuthenticationFallback()
                    }
                default:
                    failCount &+= 1
                    phase = .failed
                    // Automatic retry on embedded Touch ID mismatch without resetting the idle deadline (§7.14).
                    if !embeddedTouchIDFallbackActive && Date() < deadline && !showPasswordField {
                        Task { @MainActor in
                            try? await Task.sleep(for: .milliseconds(350))
                            if phase == .failed && !isClosing && Date() < deadline && !showPasswordField {
                                startBiometricApproval()
                            }
                        }
                    }
                }
            } catch {
                guard !Task.isCancelled else { return }
                failCount &+= 1
                phase = .failed
            }
        }
    }

    private func triggerSystemAuthenticationFallback() {
        guard phase != .approved, !isClosing else { return }
        guard Date() < deadline else {
            dismissWithAnimation { onDeny() }
            return
        }
        authTask?.cancel()
        invalidateEmbeddedTouchID()
        embeddedTouchIDFallbackActive = true
        let reason = localizedString(
            "Approve SSH signing for \(request.peer.displayName) using \"\(request.itemName)\""
        )

        authTask = Task { @MainActor in
            phase = .verifying
            do {
                _ = try await MacBiometricAuth.evaluateForSSHApproval(reason: reason)
                guard !Task.isCancelled else { return }
                guard Date() < deadline else {
                    dismissWithAnimation { onDeny() }
                    return
                }
                completeApproval()
            } catch let coreError as VaultCoreError {
                guard !Task.isCancelled else { return }
                if coreError == .biometricCanceled {
                    phase = .waiting
                } else {
                    failCount &+= 1
                    phase = .failed
                }
            } catch {
                guard !Task.isCancelled else { return }
                failCount &+= 1
                phase = .failed
            }
        }
    }

    private func submitPasswordFallback() {
        let enteredPassword = passwordDraft
        guard !enteredPassword.isEmpty, phase != .verifying, phase != .approved else { return }
        guard Date() < deadline else {
            dismissWithAnimation { onDeny() }
            return
        }

        authTask?.cancel()
        invalidateEmbeddedTouchID()

        authTask = Task { @MainActor in
            phase = .verifying
            do {
                guard let onUnlockWithMasterPassword else {
                    throw VaultCoreError.invalidCredentials
                }
                try await onUnlockWithMasterPassword(request.accountID, enteredPassword)
                guard !Task.isCancelled else { return }
                guard Date() < deadline else {
                    dismissWithAnimation { onDeny() }
                    return
                }
                completeApproval()
            } catch {
                guard !Task.isCancelled else { return }
                phase = .waiting
                passwordFailCount &+= 1
                let errorText = localizedString("Incorrect master password")
                passwordError = errorText
                VaultAccessibility.announce(errorText)
                clearTask?.cancel()
                clearTask = Task { @MainActor in
                    if !reduceMotion {
                        try? await Task.sleep(for: .milliseconds(500))
                    }
                    guard !Task.isCancelled else { return }
                    let err = passwordError
                    passwordDraft = ""
                    passwordError = err
                    isPasswordFocused = true
                }
            }
        }
    }

    private func localizedString(_ key: String.LocalizationValue) -> String {
        var resource = LocalizedStringResource(key, bundle: .main)
        resource.locale = locale
        return String(localized: resource)
    }

    private func completeApproval() {
        onApprovalCommitted()
        let chosen = selectedDuration.dto
        phase = .approved
        Task { @MainActor in
            try? await Task.sleep(for: VaultMotion.sshApprovalDwellDuration)
            dismissWithAnimation {
                onApprove(chosen)
            }
        }
    }

    private func dismissWithAnimation(completion: @escaping () -> Void) {
        guard !isClosing else { return }
        isClosing = true
        authTask?.cancel()
        invalidateEmbeddedTouchID()
        Task { @MainActor in
            if !reduceMotion {
                try? await Task.sleep(for: .milliseconds(280))
            }
            completion()
        }
    }

    private func handleKeyPress(_ press: KeyPress) -> KeyPress.Result {
        guard phase != .approved, !isClosing else {
            return .ignored
        }
        let disallowed: EventModifiers = [.command, .control, .option]
        guard press.modifiers.intersection(disallowed).isEmpty else { return .ignored }
        guard press.characters.count == 1,
              let scalar = press.characters.unicodeScalars.first,
              scalar != " ",
              !CharacterSet.controlCharacters.contains(scalar),
              !CharacterSet.newlines.contains(scalar) else {
            return .ignored
        }
        if showPasswordField {
            guard !isPasswordFocused else { return .ignored }
            passwordDraft.append(press.characters)
            isPasswordFocused = true
            return .handled
        }
        if request.isVaultLocked {
            // Keep passive Touch ID active while the master-password field is revealed (§7.14, §7.2).
            revealPasswordInput(initialCharacter: press.characters)
        } else {
            // Cancel active Touch ID only before opening macOS system password authentication dialog.
            authTask?.cancel()
            invalidateEmbeddedTouchID()
            phase = .waiting
            triggerSystemAuthenticationFallback()
        }
        return .handled
    }

    private func revealPasswordInput(initialCharacter: String?) {
        if let initialCharacter, !initialCharacter.isEmpty {
            passwordDraft.append(initialCharacter)
        }
        withAnimation(VaultMotion.passwordFieldReveal(reduceMotion: reduceMotion)) {
            showPasswordField = true
        }
        Task { @MainActor in
            isPasswordFocused = true
        }
    }
}

private struct SSHConditionalGlassCapsuleModifier: ViewModifier {
    let enabled: Bool

    func body(content: Content) -> some View {
        if enabled {
            content.glassEffect(.regular.interactive(), in: Capsule())
        } else {
            content
        }
    }
}

