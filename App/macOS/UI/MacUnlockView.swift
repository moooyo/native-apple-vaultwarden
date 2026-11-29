import AppKit
import DesignSystem
import KeychainBridge
import LocalAuthentication
import SwiftUI
import UIShared
import VaultRepository

struct MacUnlockView: View {
    typealias AuthenticateTouchID = @MainActor (MacTouchIDRequest, String, @escaping @MainActor @Sendable () -> Void) async throws -> Void

    private enum Phase { case idle, touchID, retryTouchID, passwordRequired, deriving, signingOut, unlocked }
    private enum Failure { case password, unlock, signOut }

    let auth: any AuthService
    var biometricsEnabled = false
    var timeoutSignOutFailed = false
    var onCredentialActivity: () -> Void = {}
    var onVerificationChanged: (Bool) -> Void = { _ in }
    var onLoggedOut: () -> Void = {}
    var authenticateTouchID: AuthenticateTouchID = { _, _, _ in throw KeychainError.unavailable }
    var authenticatePassword: (@MainActor (String) async throws -> Void)?
    var touchIDCoordinator: MacUnlockTouchIDCoordinator?
    var isApplicationActive: () -> Bool = { NSApp.isActive }
    let onUnlocked: () -> Void

    @State private var phase = Phase.idle
    @State private var email: String?
    @State private var windowActivity = MacUnlockWindowActivity.State.detached
    @State private var touchIDAvailable = false
    @State private var touchIDRequest: MacTouchIDRequest?
    @State private var touchIDRetriesLeft = 2
    @State private var offeredSystemFallback = false
    @State private var committingTouchID = false
    @State private var touchIDTask: Task<Void, Never>?
    @State private var verifying: Task<Void, Never>?
    @State private var showsPassword = false
    @State private var password = ""
    @State private var failure: Failure?
    @State private var errorCount = 0
    @State private var confirmingLogout = false
    @Environment(\.locale) private var locale
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorSchemeContrast) private var contrast

    private var isBusy: Bool { committingTouchID || phase == .deriving || phase == .signingOut || phase == .unlocked }
    private var allowsPassword: Bool { !isBusy && !confirmingLogout }
    private var offersTouchID: Bool { touchIDAvailable && phase != .passwordRequired }
    private var passwordBinding: Binding<String> {
        Binding(get: { password }, set: {
            onCredentialActivity()
            password = $0
            failure = nil
        })
    }

    var body: some View {
        GeometryReader { geometry in
            VStack(spacing: 0) {
                mark
                Text(verbatim: email ?? "")
                    .font(.system(size: 13, weight: .medium))
                    .lineLimit(1).truncationMode(.middle).frame(height: 17)
                    .privacySensitive().padding(.top, 16)
                touchID.padding(.top, 48)
                credentialSlot.padding(.top, 8)
                errorLine
                Spacer(minLength: 0)
                Button("退出登录…") {
                    onCredentialActivity()
                    pauseTouchID()
                    confirmingLogout = true
                }
                .buttonStyle(.link)
                .font(.system(size: 12)).foregroundStyle(.secondary)
                .disabled(isBusy)
                .padding(.bottom, 26)
            }
            .padding(.top, max(16, min(geometry.size.height * 0.295, geometry.size.height - 338)))
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        }
        .background {
            Color(nsColor: .windowBackgroundColor)
            if contrast != .increased {
                RadialGradient(colors: [Color.accentColor.opacity(0.13), .clear], center: .top,
                               startRadius: 0, endRadius: 490)
                    .accessibilityHidden(true)
            }
        }
        .background {
            MacUnlockWindowActivity(isApplicationActive: isApplicationActive, onChange: windowActivityChanged)
        }
        .modifier(MacTouchIDAvailability(isAvailable: $touchIDAvailable, enabled: biometricsEnabled))
        .onChange(of: touchIDAvailable) { _, available in
            if available {
                // A real sensor availability change may recover an earlier outage.
                if phase == .passwordRequired, touchIDRetriesLeft > 0, !offeredSystemFallback { phase = .idle }
                armTouchID()
            } else {
                pauseTouchID()
            }
        }
        .onChange(of: confirmingLogout) { _, presented in
            if !presented { armTouchID() }
        }
        .onChange(of: touchIDCoordinator?.canStart) { _, canStart in
            if canStart == true { armTouchID() }
        }
        .task { email = await auth.accountEmail() }
        .alert("退出登录？", isPresented: $confirmingLogout) {
            Button("取消", role: .cancel) {}
            Button("退出登录", role: .destructive, action: signOut)
        } message: { Text("下次访问保险库时需要重新登录。") }
        .onDisappear { windowActivityChanged(.detached) }
    }

    @ViewBuilder private var mark: some View {
        let icon = OpenVaultMark(size: 84)
            .overlay(alignment: .bottomTrailing) {
                MacUnlockBadge(opened: phase == .unlocked)
                    .offset(x: 4, y: 4)
            }
            .accessibilityHidden(true)
        if reduceMotion {
            icon
        } else {
            icon.keyframeAnimator(initialValue: 1.0, trigger: phase == .unlocked) { content, scale in
                content.scaleEffect(scale)
            } keyframes: { _ in
                KeyframeTrack {
                    SpringKeyframe(1.08, duration: 0.21, spring: .snappy)
                    SpringKeyframe(1.0, duration: 0.34, spring: .snappy)
                }
            }
        }
    }

    private var touchID: some View {
        ZStack {
            if let request = touchIDRequest, request.isEmbedded {
                MacEmbeddedTouchID(request: request, controlSize: .large, onReady: startTouchID)
                    .id(ObjectIdentifier(request))
                if phase == .idle { MacTouchIDGlyph(size: 52) }
            } else if phase == .unlocked, touchIDAvailable {
                Image(systemName: "checkmark").font(.system(size: 27, weight: .semibold))
            } else if phase == .touchID {
                ProgressView()
            } else if offersTouchID {
                MacTouchIDGlyph(size: 52)
            }
        }
        .frame(width: 56, height: 56)
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }

    private var credentialSlot: some View {
        MacCredentialSlot(password: passwordBinding, showsPassword: showsPassword, acceptsPassword: allowsPassword,
                          progress: phase == .unlocked ? .succeeded : isBusy ? .checking : .idle,
                          prompt: text("Master password"), submitLabel: text("Unlock"), status: text(status),
                          passwordAffordance: !offersTouchID && allowsPassword,
                          identifier: "unlock", errorCount: errorCount, onReveal: revealPassword,
                          onHide: hidePassword, onSubmit: unlockWithPassword)
            .font(.system(size: 15, weight: .medium))
    }

    private var status: String {
        switch phase {
        case .touchID where committingTouchID: "Unlocking…"
        case .idle, .touchID: offersTouchID ? "Unlock with Touch ID" : "Use Master Password"
        case .deriving: "Unlocking…"
        case .retryTouchID: "Try Touch ID Again"
        case .passwordRequired: "Use Master Password"
        case .unlocked: "Unlocked"
        case .signingOut: "Signing out…"
        }
    }

    private var errorLine: some View {
        Group {
            if let failure {
                let message = switch failure {
                case .password: "The master password is incorrect."
                case .unlock: "OpenVault could not unlock the vault. Try again."
                case .signOut: "OpenVault could not remove the local session. Try again."
                }
                MacCredentialError(message: text(message), highContrast: contrast == .increased, identifier: "unlock.error")
            } else if timeoutSignOutFailed {
                Text("Automatic sign-out did not complete. The vault is locked. To retry, select Sign Out.", tableName: "MacSettings")
                    .foregroundStyle(.secondary)
            }
        }
        .font(.system(size: 12)).frame(height: 24)
    }

    private func revealPassword(_ first: String) -> Bool {
        guard allowsPassword, !showsPassword else { return false }
        onCredentialActivity()
        failure = nil
        password = first
        showsPassword = true
        return true
    }

    private func hidePassword() {
        guard allowsPassword, password.isEmpty else { return }
        failure = nil
        showsPassword = false
    }

    private func unlockWithPassword() {
        guard allowsPassword, showsPassword, !password.isEmpty else { return }
        pauseTouchID()
        onCredentialActivity()
        onVerificationChanged(true)
        failure = nil
        let previousPhase = phase
        phase = .deriving
        let input = password
        verifying = Task { @MainActor in
            do {
                try Task.checkCancellation()
                if let authenticatePassword { try await authenticatePassword(input) }
                else { try await auth.unlockWithMasterPassword(input) }
                try Task.checkCancellation()
                await showSuccess()
            } catch {
                guard !Task.isCancelled else { return }
                phase = previousPhase
                if error as? RepositoryError == .authenticationFailed {
                    failure = .password
                    errorCount += 1
                    AccessibilityNotification.Announcement(text("The master password is incorrect.")).post()
                } else {
                    failure = .unlock
                }
                onVerificationChanged(false)
                armTouchID()
            }
        }
    }

    private func windowActivityChanged(_ activity: MacUnlockWindowActivity.State) {
        guard windowActivity != activity else { return }
        let previousActivity = windowActivity
        windowActivity = activity
        switch activity {
        case .active:
            if previousActivity != .covered {
                touchIDRetriesLeft = 2
                offeredSystemFallback = false
                if phase == .passwordRequired { phase = .idle }
            }
            armTouchID()
        case .inactive:
            pauseTouchID()
        case .covered:
            // Ordinary LocalAuthentication can put a system sheet over this window.
            if touchIDRequest?.isEmbedded != false { pauseTouchID() }
        case .detached:
            // Closing the window also interrupts success feedback, if it has already begun.
            discardTouchID()
            verifying?.cancel()
            if phase == .deriving || (phase == .unlocked && !committingTouchID) { onVerificationChanged(false) }
            releaseTouchIDCommit()
            phase = .idle
            password = ""
            showsPassword = false
        }
    }

    private var mayStartTouchID: Bool {
        windowActivity == .active && offersTouchID && allowsPassword && phase == .idle
            && touchIDCoordinator?.canStart != false
    }

    private func armTouchID() {
        guard mayStartTouchID, touchIDRequest == nil, touchIDTask == nil else { return }
        touchIDRequest = MacTouchIDRequest(embedded: true)
    }

    private func startTouchID(_ request: MacTouchIDRequest) {
        guard touchIDRequest === request else { return }
        guard mayStartTouchID, touchIDCoordinator?.claim(request) != false else {
            // The attachment callback runs once per context, so a paused request cannot be reused.
            discardTouchID()
            return
        }
        phase = .touchID
        let task = Task { @MainActor in
            do {
                try await verifyTouchID(request)
                try Task.checkCancellation()
                onCredentialActivity()
                await showSuccess()
            } catch {
                if !Task.isCancelled { await touchIDFailed(error) }
            }
            touchIDTask = nil
            touchIDCoordinator?.finish(request)
            armTouchID()
        }
        touchIDTask = task
        touchIDCoordinator?.track(task, request: request, cancel: pauseTouchID)
    }

    private func verifyTouchID(_ request: MacTouchIDRequest) async throws {
        try Task.checkCancellation()
        let reason = text("Unlock OpenVault with Touch ID")
        let beginCommit: @MainActor @Sendable () -> Void = {
            // Waiting for a finger must not hold back a workspace unlocked elsewhere.
            guard !Task.isCancelled else { return }
            committingTouchID = true
            onVerificationChanged(true)
        }
        do {
            try await authenticateTouchID(request, reason, beginCommit)
        } catch is MacTouchIDRequest.IncompatiblePresentation where !committingTouchID {
            try Task.checkCancellation()
            guard windowActivity == .active, !showsPassword, !offeredSystemFallback else { throw KeychainError.passwordFallback }
            offeredSystemFallback = true
            request.cancel()
            let ordinaryRequest = MacTouchIDRequest(embedded: false)
            touchIDRequest = ordinaryRequest
            try await authenticateTouchID(ordinaryRequest, reason, beginCommit)
        }
        // The repository may return without installing keys if another surface already unlocked.
        guard committingTouchID else { throw CancellationError() }
    }

    private func touchIDFailed(_ error: Error) async {
        let retry = error as? KeychainError == .authenticationFailed && touchIDRequest?.isEmbedded == true
            && touchIDRetriesLeft > 0 && windowActivity == .active
        phase = retry ? .retryTouchID : .passwordRequired
        releaseTouchIDCommit()
        if retry {
            touchIDRetriesLeft -= 1
            AccessibilityNotification.Announcement(text("Try Touch ID Again")).post()
            // Let the native failure animation finish, but never loop indefinitely on policy errors.
            do { try await Task.sleep(for: reduceMotion ? .milliseconds(200) : .milliseconds(500)) }
            catch { return }
            discardTouchID()
            phase = .idle
            armTouchID()
        } else {
            discardTouchID()
        }
    }

    private func pauseTouchID() {
        guard phase != .unlocked else { return }
        let wasVerifying = phase == .touchID
        discardTouchID()
        if wasVerifying || phase == .retryTouchID { phase = .idle }
        releaseTouchIDCommit()
    }

    private func releaseTouchIDCommit() {
        guard committingTouchID else { return }
        committingTouchID = false
        onVerificationChanged(false)
    }

    private func discardTouchID() {
        touchIDTask?.cancel()
        touchIDRequest?.cancel()
        touchIDRequest = nil
    }

    private func showSuccess() async {
        phase = .unlocked
        password = ""
        do { try await Task.sleep(for: reduceMotion ? .milliseconds(200) : .milliseconds(700)) }
        catch { return }
        onUnlocked()
    }

    private func signOut() {
        guard !isBusy else { return }
        pauseTouchID()
        onCredentialActivity()
        password = ""
        phase = .signingOut
        verifying = Task { @MainActor in
            let signedOut = await auth.logout()
            guard !Task.isCancelled else { return }
            if signedOut { onLoggedOut() }
            else {
                phase = .passwordRequired
                failure = .signOut
            }
        }
    }

    private func text(_ key: String) -> String { MacLocalization.text(key, locale: locale) }
}

/// An explicit credential flow has priority over the lock window's passive request.
/// Drain the cancelled repository call before the competing flow starts a policy.
@MainActor @Observable
final class MacUnlockTouchIDCoordinator {
    private var pauseCount = 0
    private var owner: MacTouchIDRequest?
    @ObservationIgnored private var current: (task: Task<Void, Never>, cancel: () -> Void)?

    var canStart: Bool { pauseCount == 0 && owner == nil }

    func claim(_ request: MacTouchIDRequest) -> Bool {
        guard canStart else { return false }
        owner = request
        return true
    }

    func track(_ task: Task<Void, Never>, request: MacTouchIDRequest, cancel: @escaping () -> Void) {
        guard owner === request else { task.cancel(); return }
        current = (task, cancel)
    }

    func finish(_ request: MacTouchIDRequest) {
        guard owner === request else { return }
        current = nil
        owner = nil
    }

    func pause() async {
        pauseCount += 1
        guard let current else { return }
        current.cancel()
        await current.task.value
    }

    func resume() { pauseCount -= 1 }
}

/// Only the foreground vault window may arm its embedded policy. The SSH panel has its own lifecycle.
private struct MacUnlockWindowActivity: NSViewRepresentable {
    enum State { case detached, inactive, active, covered }

    let isApplicationActive: () -> Bool
    let onChange: (State) -> Void

    func makeNSView(context: Context) -> Host { Host(frame: .zero) }

    func updateNSView(_ host: Host, context: Context) {
        host.isApplicationActive = isApplicationActive
        host.onChange = onChange
        host.reportAfterLayout()
    }

    final class Host: NSView {
        var isApplicationActive: () -> Bool = { false }
        var onChange: ((State) -> Void)?
        private var state = State.detached
        private var isClosing = false
        private var reporting = false
        private var blockedUntilActivity = false

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            let center = NotificationCenter.default
            center.removeObserver(self)
            isClosing = false
            blockedUntilActivity = false
            if let window {
                for name in [NSWindow.didBecomeKeyNotification, NSWindow.didResignKeyNotification,
                             NSWindow.willBeginSheetNotification, NSWindow.didEndSheetNotification,
                             NSWindow.didMiniaturizeNotification, NSWindow.didDeminiaturizeNotification,
                             NSWindow.willCloseNotification] {
                    center.addObserver(self, selector: #selector(activityChanged(_:)), name: name, object: window)
                }
                for name in [NSApplication.didBecomeActiveNotification, NSApplication.willResignActiveNotification] {
                    center.addObserver(self, selector: #selector(activityChanged(_:)), name: name, object: NSApp)
                }
            }
            reportAfterLayout()
        }

        @objc private func activityChanged(_ notification: Notification) {
            switch notification.name {
            case NSWindow.willCloseNotification:
                isClosing = true
                report(.detached)
            case NSApplication.willResignActiveNotification, NSWindow.didMiniaturizeNotification:
                blockedUntilActivity = true
                report(.inactive)
            case NSWindow.willBeginSheetNotification:
                blockedUntilActivity = true
                if state == .active { report(.covered) }
            case NSWindow.didResignKeyNotification:
                blockedUntilActivity = true
                if state != .covered || !isApplicationActive() { report(.inactive) }
            default:
                if notification.name == NSWindow.didBecomeKeyNotification { isClosing = false }
                blockedUntilActivity = false
                reportAfterLayout()
            }
        }

        func reportAfterLayout() {
            guard !reporting else { return }
            reporting = true
            Task { @MainActor [weak self] in
                guard let self else { return }
                reporting = false
                guard let window, !isClosing else { report(.detached); return }
                guard !blockedUntilActivity else { return }
                guard isApplicationActive(), window.isVisible, !window.isMiniaturized else { report(.inactive); return }
                if window.attachedSheet != nil { report(.covered) }
                else { report(window.isKeyWindow ? .active : .inactive) }
            }
        }

        private func report(_ value: State) {
            guard value != state, let onChange else { return }
            state = value
            onChange(value)
        }
    }
}

private struct MacUnlockBadge: View {
    let opened: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack {
            Circle().fill(Color(nsColor: .windowBackgroundColor))
                .overlay { Circle().strokeBorder(Color(nsColor: .separatorColor), lineWidth: 0.5) }
                .shadow(color: .black.opacity(0.12), radius: 10, y: 3)
            ZStack {
                Path { path in
                    path.move(to: CGPoint(x: 4.5, y: 8))
                    path.addLine(to: CGPoint(x: 4.5, y: 5))
                    path.addQuadCurve(to: CGPoint(x: 7.5, y: 1.5), control: CGPoint(x: 4.5, y: 1.5))
                    path.addQuadCurve(to: CGPoint(x: 10.5, y: 5), control: CGPoint(x: 10.5, y: 1.5))
                    path.addLine(to: CGPoint(x: 10.5, y: 8))
                }
                .stroke(style: StrokeStyle(lineWidth: 1.8, lineCap: .round))
                .rotationEffect(.degrees(opened && !reduceMotion ? 24 : 0), anchor: UnitPoint(x: 0.7, y: 0.53))
                .offset(y: opened && !reduceMotion ? -1.6 : 0)
                RoundedRectangle(cornerRadius: 2).frame(width: 11, height: 7).offset(y: 3)
            }
            .frame(width: 15, height: 15)
            .foregroundStyle(opened ? Color.accentColor : .primary)
        }
        .frame(width: 30, height: 30)
        .animation(reduceMotion ? .easeInOut(duration: 0.2) : .spring(duration: 0.45), value: opened)
    }
}

/// Refresh when a window or menu returns, not on each vault lock-state poll.
struct MacTouchIDAvailability: ViewModifier {
    @Binding var isAvailable: Bool
    var enabled = true
    @Environment(\.appearsActive) private var appearsActive
    @Environment(\.macTouchIDAvailabilityOverride) private var availabilityOverride
    @State private var observer: MacTouchIDAvailabilityObserver?

    func body(content: Content) -> some View {
        content
            .onAppear(perform: observe)
            .onChange(of: enabled) { _, _ in observe() }
            .onChange(of: availabilityOverride) { _, _ in observe() }
            .onChange(of: appearsActive) { _, active in if active { refresh() } }
            .onDisappear { observer = nil }
    }

    private func observe() {
        observer = nil
        if enabled, availabilityOverride == nil {
            observer = MacTouchIDAvailabilityObserver { [availability = $isAvailable] in
                availability.wrappedValue = MacTouchIDRequest.isAvailable
            }
        }
        refresh()
    }

    private func refresh() {
        guard enabled else { isAvailable = false; return }
        isAvailable = availabilityOverride ?? MacTouchIDRequest.isAvailable
    }
}

/// Recheck when macOS reports a sensor, enrollment, or lockout change, even if a window stays key.
/// The observer has no mutable state and dispatches its callback to the main actor.
private final class MacTouchIDAvailabilityObserver: NSObject, LAEnvironment.Observer, @unchecked Sendable {
    private let refresh: @MainActor @Sendable () -> Void

    init(refresh: @escaping @MainActor @Sendable () -> Void) {
        self.refresh = refresh
        super.init()
        LAEnvironment.currentUser.addObserver(self)
    }

    func environment(_ environment: LAEnvironment, stateDidChangeFromOldState oldState: LAEnvironment.State) {
        Task { @MainActor [weak self] in self?.refresh() }
    }
}

extension EnvironmentValues {
    @Entry var macTouchIDAvailabilityOverride: Bool?
}
