import AppKit
import Observation
import SwiftUI
import VaultCore
import VaultCoreAPI
import VaultUI
import VaultPrimitives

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
        sharingType = .none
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

/// Presents a non-activating Liquid Glass approval panel whenever the in-process
/// `SSHAgentServer` receives an SSH signing request, displaying full peer executable path
/// and code-signing status, enforcing a 450 ms anti-clickjacking cooldown, supporting
/// master-password fallback without shifting layout, and enforcing an uncancelled idle deadline (§7.14).
@MainActor
final class MacSSHApprovalPresenter {
    /// Shared presenter instance. All live instances also register weakly so cancellation
    /// hooks always dismiss the active or queued panel.
    static let shared = MacSSHApprovalPresenter()

    private struct WeakPresenterBox {
        weak var value: MacSSHApprovalPresenter?
    }

    private struct PendingWaiter {
        let requestID: UUID
        let continuation: CheckedContinuation<Bool, Never>
    }

    private static var livePresenters: [WeakPresenterBox] = []
    private static let panelSize = NSSize(width: 420, height: 504)
    private static let defaultTimeoutSeconds: TimeInterval = 30

    private var activePanel: NSPanel?
    private var dwellingPanels: [NSPanel] = []
    private var dwellingFallbackTasks: [ObjectIdentifier: Task<Void, Never>] = [:]
    private var activeTimeoutTask: Task<Void, Never>?
    private var activeRequestID: UUID?
    private var activeResolution: ((SSHApprovalDecision) -> Void)?
    private var activeTimeoutTrigger: (() -> Void)?
    private var pendingWaiters: [PendingWaiter] = []
    private var cancelledRequestIDs: Set<UUID> = []
    private var isPresenting: Bool = false

    /// Unlock hooks wired by `MacAppState` so locked-vault SSH approvals unlock the vault before signing (§7.14).
    var onUnlockWithMasterPassword: ((_ accountID: String, _ password: String) async throws -> Void)?
    var onUnlockWithBiometrics: ((_ accountID: String, _ reason: String) async throws -> Void)?
    var localeProvider: (() -> Locale?)?

    init() {
        Self.livePresenters.removeAll { $0.value == nil }
        Self.livePresenters.append(WeakPresenterBox(value: self))
    }

    /// Cancels an active or queued SSH approval matching `requestID` across all live presenters.
    static func cancelActive(requestID: String) {
        livePresenters.removeAll { $0.value == nil }
        for box in livePresenters {
            box.value?.cancel(requestID: requestID)
        }
    }

    /// Immediately dismisses the active panel or cancels a queued waiter matching `requestID`
    /// with `.denied` when notified by `OpenVaultCore.xpc`.
    func cancel(requestID: String) {
        guard let uuid = UUID(uuidString: requestID) else { return }

        if activeRequestID == uuid {
            activeResolution?(.denied)
            return
        }

        if let index = pendingWaiters.firstIndex(where: { $0.requestID == uuid }) {
            let waiter = pendingWaiters.remove(at: index)
            waiter.continuation.resume(returning: false)
            return
        }

        cancelledRequestIDs.insert(uuid)
        if cancelledRequestIDs.count > 64 {
            cancelledRequestIDs.removeAll(keepingCapacity: false)
            cancelledRequestIDs.insert(uuid)
        }
    }

    /// Immediately cancels every active, dwelling, or queued SSH approval panel (e.g. on lock,
    /// sign-out, or account switch) so stale approval UI cannot survive session rotation.
    func cancelAll() {
        let waiters = pendingWaiters
        pendingWaiters.removeAll()
        for waiter in waiters {
            waiter.continuation.resume(returning: false)
        }
        if let activeResolution {
            activeResolution(.denied)
        } else {
            tearDownActivePanel()
        }
        tearDownDwellingPanels()
    }

    func present(
        _ request: SSHApprovalRequest,
        defaultPolicy: SSHApprovalPolicyPreference = .askEveryTime
    ) async -> SSHApprovalDecision {
        let requestID = request.requestID

        if cancelledRequestIDs.remove(requestID) != nil {
            return .denied
        }

        let acquired = await acquirePresentationSlot(for: requestID)
        guard acquired else {
            return .denied
        }
        defer { releasePresentationSlot() }

        if cancelledRequestIDs.remove(requestID) != nil {
            return .denied
        }

        guard !Task.isCancelled else {
            return .denied
        }

        let remainingDuration = ContinuousClock.now.duration(to: request.deadline)
        let remainingSeconds = Double(remainingDuration.components.seconds)
            + Double(remainingDuration.components.attoseconds) / 1e18
        guard remainingSeconds > 0 else {
            return .denied
        }

        let effectiveTimeout = min(remainingSeconds, Self.defaultTimeoutSeconds)

        let deadline = Date().addingTimeInterval(effectiveTimeout)

        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<SSHApprovalDecision, Never>) in
                var hasResumed = false
                let resolve: @MainActor (SSHApprovalDecision) -> Void = { [weak self] decision in
                    guard !hasResumed else { return }
                    hasResumed = true
                    if case .approved = decision, request.isVaultLocked {
                        // Detach the panel so the approved checkmark dwells on screen after
                        // locked-vault authentication succeeded, while SSH signing proceeds immediately.
                        self?.detachActivePanelForDwell()
                    } else {
                        // For denied/canceled decisions and unlocked-vault Touch ID handoffs
                        // (where `MacInProcessSSHPrompter` evaluates fresh Touch ID), tear down immediately.
                        self?.tearDownActivePanel()
                    }
                    continuation.resume(returning: decision)
                }

                self.tearDownDwellingPanels()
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
                    defaultDuration: SSHDurationChoice(policy: defaultPolicy),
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
                    onDismissCompleted: { [weak self, weak panel] in
                        guard let panel else { return }
                        self?.closeDwellingPanel(panel)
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

    private func detachActivePanelForDwell() {
        activeTimeoutTask?.cancel()
        activeTimeoutTask = nil
        activeRequestID = nil
        activeTimeoutTrigger = nil
        activeResolution = nil

        guard let panel = activePanel else { return }
        activePanel = nil
        dwellingPanels.append(panel)

        let panelID = ObjectIdentifier(panel)
        dwellingFallbackTasks[panelID]?.cancel()
        dwellingFallbackTasks[panelID] = Task { @MainActor [weak self, weak panel] in
            let fallbackDuration = VaultMotion.sshApprovalDwellDuration + .milliseconds(650)
            try? await Task.sleep(for: fallbackDuration)
            guard !Task.isCancelled, let self, let panel else { return }
            self.closeDwellingPanel(panel)
        }
    }

    private func closeDwellingPanel(_ panel: NSPanel) {
        let panelID = ObjectIdentifier(panel)
        dwellingFallbackTasks.removeValue(forKey: panelID)?.cancel()
        dwellingPanels.removeAll { $0 === panel }
        if activePanel === panel {
            activePanel = nil
        }
        panel.orderOut(nil)
        panel.close()
    }

    private func tearDownDwellingPanels() {
        let panels = dwellingPanels
        dwellingPanels.removeAll()
        for task in dwellingFallbackTasks.values {
            task.cancel()
        }
        dwellingFallbackTasks.removeAll()
        for panel in panels {
            panel.orderOut(nil)
            panel.close()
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

    private func acquirePresentationSlot(for requestID: UUID) async -> Bool {
        if !isPresenting {
            isPresenting = true
            return true
        }
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
                if Task.isCancelled || cancelledRequestIDs.remove(requestID) != nil {
                    continuation.resume(returning: false)
                    return
                }
                pendingWaiters.append(PendingWaiter(requestID: requestID, continuation: continuation))
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let index = self.pendingWaiters.firstIndex(where: { $0.requestID == requestID }) {
                    let waiter = self.pendingWaiters.remove(at: index)
                    waiter.continuation.resume(returning: false)
                }
            }
        }
    }

    private func releasePresentationSlot() {
        if let next = pendingWaiters.first {
            pendingWaiters.removeFirst()
            next.continuation.resume(returning: true)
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

    init(policy: SSHApprovalPolicyPreference) {
        switch policy {
        case .askEveryTime:
            self = .once
        case .cache15Minutes:
            self = .fifteenMinutes
        case .untilVaultLocks:
            self = .untilLock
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

    var approvalDuration: SSHApprovalDuration {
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
    private static let antiClickjackingCooldown: Duration = .milliseconds(450)

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.locale) private var locale

    let request: SSHApprovalRequest
    let deadline: Date
    let timeoutSignal: SSHApprovalTimeoutSignal
    let onUnlockWithMasterPassword: ((_ accountID: String, _ password: String) async throws -> Void)?
    let onUnlockWithBiometrics: ((_ accountID: String, _ reason: String) async throws -> Void)?
    let onApprovalCommitted: () -> Void
    let onApprove: (SSHApprovalDuration) -> Void
    let onDismissCompleted: () -> Void
    let onDeny: () -> Void

    @State private var selectedDuration: SSHDurationChoice
    @State private var presentedAt: ContinuousClock.Instant = .now

    init(
        request: SSHApprovalRequest,
        defaultDuration: SSHDurationChoice,
        deadline: Date,
        timeoutSignal: SSHApprovalTimeoutSignal,
        onUnlockWithMasterPassword: ((_ accountID: String, _ password: String) async throws -> Void)?,
        onUnlockWithBiometrics: ((_ accountID: String, _ reason: String) async throws -> Void)?,
        onApprovalCommitted: @escaping () -> Void,
        onApprove: @escaping (SSHApprovalDuration) -> Void,
        onDismissCompleted: @escaping () -> Void,
        onDeny: @escaping () -> Void
    ) {
        self.request = request
        self.deadline = deadline
        self.timeoutSignal = timeoutSignal
        self.onUnlockWithMasterPassword = onUnlockWithMasterPassword
        self.onUnlockWithBiometrics = onUnlockWithBiometrics
        self.onApprovalCommitted = onApprovalCommitted
        self.onApprove = onApprove
        self.onDismissCompleted = onDismissCompleted
        self.onDeny = onDeny
        self._selectedDuration = State(initialValue: defaultDuration)
    }
    @State private var phase: SSHApprovalPhase = .waiting
    @State private var failCount: Int = 0
    @State private var isClosing: Bool = false
    @State private var showPasswordField: Bool = false
    @State private var passwordDraft: String = ""
    @State private var passwordRevision: Int = 0
    @State private var passwordError: String?
    @State private var passwordFailCount: Int = 0
    @State private var authTask: Task<Void, Never>?
    @State private var clearTask: Task<Void, Never>?
    @FocusState private var isPasswordFocused: Bool
    @FocusState private var isPanelFocused: Bool

    private var isWithinApprovalCooldown: Bool {
        presentedAt.duration(to: .now) < Self.antiClickjackingCooldown
    }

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
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(.primary)
                            .padding(.horizontal, 14)
                            .frame(height: 30)
                            .background(
                                contrast == .increased
                                    ? VaultTokens.Colors.cardBackground
                                    : VaultTokens.Colors.subtleFill,
                                in: Capsule()
                            )
                            .overlay {
                                Capsule()
                                    .strokeBorder(
                                        contrast == .increased
                                            ? VaultTokens.Colors.highContrastBorder
                                            : VaultTokens.Colors.separator.opacity(0.7),
                                        lineWidth: contrast == .increased ? 1 : 0.5
                                    )
                            }
                    }
                    .buttonStyle(.plain)
                    .keyboardShortcut(.cancelAction)
                    .disabled(phase == .approved || isClosing)
                }
                .frame(height: 30)

                // Single grouped opaque card (cornerRadius 22, all text 15pt per §7.14).
                // Scrollable only when very long peer paths exceed available vertical space so
                // the Touch ID / password / error slot below is never clipped.
                ScrollView(.vertical) {
                    VStack(spacing: 0) {
                        peerRow
                        cardDivider
                        keyRow
                        cardDivider
                        durationRow
                    }
                }
                .scrollIndicators(.hidden)
                .scrollBounceBehavior(.basedOnSize)
                .frame(maxHeight: 280)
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
                                    guard !isWithinApprovalCooldown else { return }
                                    if request.isVaultLocked {
                                        revealPasswordInput(initialCharacter: nil)
                                    } else {
                                        startBiometricApproval()
                                    }
                                }
                                .accessibilityAddTraits(.isButton)
                                .accessibilityAction {
                                    guard !isWithinApprovalCooldown else { return }
                                    if request.isVaultLocked {
                                        revealPasswordInput(initialCharacter: nil)
                                    } else {
                                        startBiometricApproval()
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
            .frame(width: 420, height: 504)
        }
        .frame(width: 420, height: 504)
        .scaleEffect(isClosing && !reduceMotion ? 0.96 : 1.0)
        .opacity(isClosing ? 0 : (phase == .verifying ? 0.65 : 1))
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
            // M-10: Start the 450 ms anti-clickjacking cooldown on actual presentation.
            presentedAt = .now
            if !request.peer.isCodeSigned {
                selectedDuration = .once
            }
            // When Core wakes UI for a locked-vault SSH request (biometrics disabled or user
            // selected master-password fallback), present the password box immediately.
            if request.isVaultLocked {
                showPasswordField = true
                Task { @MainActor in
                    isPasswordFocused = true
                }
            } else {
                isPanelFocused = true
            }
        }
        .onChange(of: timeoutSignal.didTimeOut) { _, timedOut in
            if timedOut {
                dismissWithAnimation { onDeny() }
            }
        }
        .onDisappear {
            authTask?.cancel()
            clearTask?.cancel()
            passwordDraft = ""
        }
    }

    // MARK: - Card Rows (All 15pt per §7.14)

    private var peerRow: some View {
        HStack(alignment: .top, spacing: 14) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: request.peer.isCodeSigned
                                ? [Color(white: 0.23), Color(white: 0.11)]
                                : [Color.orange.opacity(0.85), Color.red.opacity(0.80)],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    )
                Image(systemName: request.peer.isCodeSigned ? "terminal.fill" : "exclamationmark.triangle.fill")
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

            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .center, spacing: 6) {
                    Text(request.peer.displayName)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)

                    peerSigningBadge
                }

                // M-9: Always display the full executable path without truncation so `/tmp/ssh`
                // cannot spoof `/usr/bin/ssh`.
                if let executablePath = request.peer.executablePath, !executablePath.isEmpty {
                    Text(executablePath)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .environment(\.layoutDirection, .leftToRight)
                        .textSelection(.enabled)
                } else {
                    Text("PID \(request.peer.pid)")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(.secondary)
                }

                if let host = request.verifiedHostName, !host.isEmpty {
                    Text("Connecting to \(host)")
                        .font(.system(size: 14))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                } else if let hostFingerprint = request.verifiedHostKeyFingerprint, !hostFingerprint.isEmpty {
                    Text("Host \(hostFingerprint)")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                } else {
                    Text("Unbound signing request")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(Color.orange)
                        .lineLimit(1)
                }

                Text("Requesting SSH key")
                    .font(.system(size: 14))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 14)
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private var peerSigningBadge: some View {
        if !request.peer.isCodeSigned {
            HStack(spacing: 3) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 10, weight: .semibold))
                Text("Unsigned Process")
                    .font(.system(size: 11, weight: .semibold))
            }
            .foregroundStyle(Color.orange)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(
                Color.orange.opacity(0.16),
                in: Capsule()
            )
            .overlay {
                Capsule()
                    .strokeBorder(Color.orange.opacity(0.55), lineWidth: 0.75)
            }
        } else if let teamID = request.peer.teamIdentifier, !teamID.isEmpty {
            HStack(spacing: 3) {
                Image(systemName: "checkmark.seal.fill")
                    .font(.system(size: 10, weight: .semibold))
                Text("Team \(teamID)")
                    .font(.system(size: 11, weight: .medium))
            }
            .foregroundStyle(.secondary)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(
                VaultTokens.Colors.subtleFill,
                in: Capsule()
            )
        } else {
            HStack(spacing: 3) {
                Image(systemName: "checkmark.seal.fill")
                    .font(.system(size: 10, weight: .semibold))
                Text("Apple Platform")
                    .font(.system(size: 11, weight: .medium))
            }
            .foregroundStyle(.secondary)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(
                VaultTokens.Colors.subtleFill,
                in: Capsule()
            )
        }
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

            if request.peer.isCodeSigned {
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
            } else {
                Text(SSHDurationChoice.once.title)
                    .font(.system(size: 15))
                    .foregroundStyle(.secondary)
                    .accessibilityLabel("Approval Duration")
                    .accessibilityValue(Text(SSHDurationChoice.once.title))
            }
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
        ZStack {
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

            if phase == .approved {
                Image(systemName: "checkmark.circle")
                    .font(.system(size: 42, weight: .light))
                    .foregroundStyle(Color.accentColor)
                    .transition(reduceMotion ? .opacity : .scale(scale: 0.7).combined(with: .opacity))
            }
        }
        .frame(width: 64, height: 64)
        .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.20), value: phase)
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
                    passwordRevision &+= 1
                    if !newValue.isEmpty {
                        passwordError = nil
                    }
                }
                .onSubmit {
                    submitPasswordFallback()
                }
                .onKeyPress(.escape) {
                    // When the vault is locked, Escape should cancel the panel via the Cancel
                    // button's `.cancelAction` shortcut instead of hiding the password box.
                    guard !request.isVaultLocked else { return .ignored }
                    if passwordDraft.isEmpty {
                        withAnimation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.24)) {
                            showPasswordField = false
                        }
                        isPanelFocused = true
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
                    isPasswordFocused
                        ? Color.accentColor.opacity(0.85)
                        : (contrast == .increased ? VaultTokens.Colors.highContrastBorder : VaultTokens.Colors.separator),
                    lineWidth: isPasswordFocused ? 1.5 : (contrast == .increased ? 1 : 0.5)
                )
        }
        .vaultShake(trigger: passwordFailCount)
    }

    // MARK: - Authentication & Transitions

    private func startBiometricApproval() {
        guard phase != .approved && !isClosing else { return }
        guard !isWithinApprovalCooldown else { return }
        guard Date() < deadline else {
            dismissWithAnimation { onDeny() }
            return
        }

        // For unlocked vaults, `MacInProcessSSHPrompter` evaluates fresh hardware Touch ID
        // immediately after this panel returns the user's chosen approval duration.
        if !request.isVaultLocked {
            onApprovalCommitted()
            passwordDraft = ""
            let chosen = request.peer.isCodeSigned ? selectedDuration.approvalDuration : .once
            phase = .verifying
            onApprove(chosen)
            return
        }

        authTask?.cancel()

        let reason = localizedString(
            "Approve SSH signing for \(request.peer.displayName) using \"\(request.itemName)\""
        )

        authTask = Task { @MainActor in
            phase = .verifying
            do {
                guard let onUnlockWithBiometrics else {
                    phase = .waiting
                    revealPasswordInput(initialCharacter: nil)
                    return
                }
                try await onUnlockWithBiometrics(request.accountID, reason)
                guard !Task.isCancelled, !isClosing, !timeoutSignal.didTimeOut else { return }
                guard Date() < deadline else {
                    dismissWithAnimation { onDeny() }
                    return
                }
                completeApproval()
            } catch let coreError as VaultCoreError {
                guard !Task.isCancelled else { return }
                switch coreError {
                case .biometricCanceled:
                    phase = .waiting
                case .biometricFallbackToPassword, .biometricUnavailable:
                    phase = .waiting
                    revealPasswordInput(initialCharacter: nil)
                default:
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
        guard !enteredPassword.isEmpty, phase != .verifying, phase != .approved, !isClosing else { return }
        guard !isWithinApprovalCooldown else { return }
        guard Date() < deadline else {
            dismissWithAnimation { onDeny() }
            return
        }

        authTask?.cancel()

        authTask = Task { @MainActor in
            phase = .verifying
            do {
                guard let onUnlockWithMasterPassword else {
                    throw VaultCoreError.invalidCredentials
                }
                // H-8: Keep the approval deadline alive while verifying the master password so
                // an incorrect password never disables auto-deny timeout.
                try await onUnlockWithMasterPassword(request.accountID, enteredPassword)
                guard !Task.isCancelled, !isClosing, !timeoutSignal.didTimeOut else { return }
                guard Date() < deadline else {
                    passwordDraft = ""
                    dismissWithAnimation { onDeny() }
                    return
                }
                passwordDraft = ""
                completeApproval()
            } catch {
                guard !Task.isCancelled else { return }
                phase = .waiting
                passwordFailCount &+= 1
                let errorText: String
                if let coreError = error as? VaultCoreError {
                    switch coreError {
                    case .invalidCredentials:
                        errorText = localizedString("Incorrect master password")
                    default:
                        errorText = coreError.localizedDescription
                    }
                } else {
                    errorText = error.localizedDescription
                }
                passwordError = errorText
                VaultAccessibility.announce(errorText)
                let failedRevision = passwordRevision
                clearTask?.cancel()
                clearTask = Task { @MainActor in
                    if !reduceMotion {
                        try? await Task.sleep(for: .milliseconds(500))
                    }
                    guard !Task.isCancelled, passwordRevision == failedRevision else { return }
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
        passwordDraft = ""
        let chosen = request.peer.isCodeSigned ? selectedDuration.approvalDuration : .once
        phase = .approved
        // Deliver approval immediately so SSH handshake doesn't stall behind the dwell & dismissal animation.
        onApprove(chosen)
        Task { @MainActor in
            try? await Task.sleep(for: VaultMotion.sshApprovalDwellDuration)
            dismissWithAnimation {
                onDismissCompleted()
            }
        }
    }

    private func dismissWithAnimation(completion: @escaping () -> Void) {
        guard !isClosing else { return }
        isClosing = true
        authTask?.cancel()
        passwordDraft = ""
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
        if showPasswordField && isPasswordFocused {
            return .ignored
        }
        // M-10: Swallow keyboard triggers during the initial 450 ms anti-clickjacking cooldown.
        guard !isWithinApprovalCooldown else {
            return .handled
        }
        let disallowed: EventModifiers = [.command, .control, .option]
        guard press.modifiers.intersection(disallowed).isEmpty else {
            return .ignored
        }
        // M-10: Never trigger Touch ID or system authentication on arbitrary printable characters;
        // require an explicit Enter/Return key press or explicit button tap after cooldown.
        if press.key == .return {
            if showPasswordField {
                submitPasswordFallback()
            } else if phase == .waiting || phase == .failed {
                startBiometricApproval()
            }
            return .handled
        }
        return .ignored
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

