import Accessibility
import Foundation
import KeychainBridge
import Observation
import Synchronization
import VaultRepository

enum MacSSHApprovalDuration: String, CaseIterable, Sendable {
    case once, minutes15, untilVaultLock

    var label: String {
        switch self {
        case .once: "Only Once"
        case .minutes15: "15 Minutes"
        case .untilVaultLock: "Until the Vault Locks"
        }
    }
}

enum MacSSHAgentPolicy: String, CaseIterable, Sendable {
    case askEveryTime
    case remember15Min = "sameApp15Min" // Existing preference value; the label and cache scope are independent.
    case untilVaultUnlockedPeriod

    var defaultDuration: MacSSHApprovalDuration {
        switch self {
        case .askEveryTime: .once
        case .remember15Min: .minutes15
        case .untilVaultUnlockedPeriod: .untilVaultLock
        }
    }

    var label: String {
        switch self {
        case .askEveryTime: "Ask Every Time"
        case .remember15Min: "Remember for 15 Minutes"
        case .untilVaultUnlockedPeriod: "Don't Ask Again While the Vault Is Unlocked"
        }
    }
}

struct MacSSHAgentApproval: Sendable {
    let id = UUID()
    let keyName: String
    let keyAlgorithm: String
    let fingerprint: String
    let destination: MacSSHAgentProtocol.Destination
    let peer: MacSSHAgentPeer
    let locked: Bool
    let lease: AccountSessionLease
    let defaultDuration: MacSSHApprovalDuration
}

/// The repository can check the same deadline while committing an unlock, even if
/// the panel's timer or native callback has not yet been delivered on the main actor.
final class MacSSHApprovalValidity: Sendable {
    let deadline = Mutex<ContinuousClock.Instant?>(nil)

    func check() throws {
        try Task.checkCancellation()
        guard let expires = deadline.withLock({ $0 }), ContinuousClock.now < expires else { throw CancellationError() }
    }
}

@MainActor @Observable
final class MacSSHApprovalPanelModel {
    enum Phase { case waiting, touchID, retryingTouchID, needsPassword, checkingPassword, authorizing, approved }
    enum Factor { case touchID(MacTouchIDRequest, MacSSHApprovalValidity), password(String, MacSSHApprovalValidity) }
    enum Verification { case verified, cancelled, touchIDRejected, incompatiblePresentation, passwordRequired, passwordRejected }
    typealias Authenticate = @MainActor (MacSSHAgentApproval, Factor) async -> Verification

    private static let maximumTouchIDRearms = 2
    private static let touchIDFailureFeedback: Duration = .milliseconds(350)

    let approval: MacSSHAgentApproval
    private(set) var phase: Phase
    private(set) var touchIDRequest: MacTouchIDRequest?
    private(set) var offersSystemTouchID = false
    private(set) var showsPassword = false
    private(set) var passwordRejected = false
    private(set) var errorCount = 0
    private(set) var isDismissing = false
    var duration: MacSSHApprovalDuration { didSet { if duration != oldValue { recordInteraction() } } }
    var password = "" {
        didSet {
            if !password.utf8.elementsEqual(oldValue.utf8), canEnterPassword {
                passwordRejected = false
                if showsPassword { recordInteraction() }
            }
        }
    }

    var isAuthorized: Bool { phase == .authorizing || phase == .approved }
    var canEnterPassword: Bool { !isAuthorized && !isDismissing && phase != .checkingPassword }
    var passwordFailureMessage: String { approval.locked ? "The master password is incorrect." : "The Mac login password is incorrect." }

    @ObservationIgnored private let authenticate: Authenticate
    @ObservationIgnored private let decide: (MacSSHApprovalDuration?) -> Void
    @ObservationIgnored private let now: () -> ContinuousClock.Instant
    @ObservationIgnored private let timeout: Duration
    @ObservationIgnored private let announce: (String) -> Void
    @ObservationIgnored private let validity = MacSSHApprovalValidity()
    private var deadline: ContinuousClock.Instant? { validity.deadline.withLock { $0 } }
    @ObservationIgnored private var timeoutTask: Task<Void, Never>?
    @ObservationIgnored private var attempt: (id: UUID, task: Task<Void, Never>)?
    @ObservationIgnored private var touchIDRearms = 0

    init(approval: MacSSHAgentApproval, authenticate: @escaping Authenticate, decide: @escaping (MacSSHApprovalDuration?) -> Void,
         touchIDAvailable: Bool = MacTouchIDRequest.isAvailable, now: @escaping () -> ContinuousClock.Instant = { .now },
         timeout: Duration = .seconds(30), announce: @escaping (String) -> Void = { AccessibilityNotification.Announcement($0).post() }) {
        self.approval = approval
        self.authenticate = authenticate
        self.decide = decide
        self.now = now
        self.timeout = timeout
        self.announce = announce
        phase = touchIDAvailable ? .waiting : .needsPassword
        duration = approval.defaultDuration
    }

    func begin() {
        guard deadline == nil, !isDismissing else { return }
        setDeadline()
        if phase == .waiting { touchIDRequest = MacTouchIDRequest(embedded: true) }
    }

    func touchIDViewDidAttach(_ request: MacTouchIDRequest) {
        guard phase == .waiting, request === touchIDRequest else { return }
        startTouchID(request)
    }

    func useSystemTouchID() {
        // Unlike the embedded policy, a system dialog requires an explicit action.
        guard phase == .needsPassword, offersSystemTouchID, !showsPassword, checkPending() else { return }
        offersSystemTouchID = false
        setDeadline()
        let request = MacTouchIDRequest(embedded: false)
        touchIDRequest = request
        startTouchID(request)
    }

    @discardableResult
    func revealPassword(_ first: String = "") -> Bool {
        guard canEnterPassword, !showsPassword, checkPending() else { return false }
        setDeadline()
        password = first
        showsPassword = true
        return true
    }

    func hidePassword() {
        guard canEnterPassword, showsPassword, password.isEmpty, checkPending() else { return }
        setDeadline()
        showsPassword = false
    }

    func submitPassword() {
        guard canEnterPassword, showsPassword, !password.isEmpty, checkPending() else { return }
        setDeadline()
        cancelAttempt()
        offersSystemTouchID = false
        passwordRejected = false
        phase = .checkingPassword
        verify(.password(password, validity))
    }

    func deny() {
        guard !isAuthorized, !isDismissing else { return }
        dismiss()
        decide(nil)
    }

    @discardableResult
    func complete(approved: Bool) -> Bool {
        guard approved, phase == .authorizing, !isDismissing else { dismiss(); return false }
        phase = .approved
        showsPassword = false
        announce(macSSHAgentText("Approved"))
        return true
    }

    func dismiss() {
        guard !isDismissing else { return }
        isDismissing = true
        stopTimeout()
        // Leave the completed native glyph up for the success fade.
        if phase != .approved { cancelAttempt() }
        password = ""
    }

    private func startTouchID(_ request: MacTouchIDRequest) {
        guard checkPending() else { return }
        phase = .touchID
        verify(.touchID(request, validity))
    }

    private func verify(_ factor: Factor) {
        let id = UUID()
        let task = Task { [weak self, authenticate, approval] in
            guard !Task.isCancelled else { return }
            let result = await authenticate(approval, factor)
            guard let self, !Task.isCancelled, attempt?.id == id, checkPending() else { return }
            attempt = nil
            switch result {
            case .verified:
                phase = .authorizing
                password = ""
                stopTimeout()
                decide(duration)
            case .cancelled:
                deny()
            case .touchIDRejected:
                scheduleTouchIDRearm()
            case .incompatiblePresentation:
                let wasEmbedded = touchIDRequest?.isEmbedded == true
                requirePassword(offersSystemTouchID: wasEmbedded)
            case .passwordRequired:
                requirePassword()
            case .passwordRejected:
                phase = .needsPassword
                passwordRejected = true
                errorCount += 1
                announce(macSSHAgentText(passwordFailureMessage))
            }
        }
        attempt = (id, task)
    }

    private func scheduleTouchIDRearm() {
        guard touchIDRequest?.isEmbedded == true, touchIDRearms < Self.maximumTouchIDRearms else {
            requirePassword()
            return
        }
        touchIDRearms += 1
        phase = .retryingTouchID
        announce(macSSHAgentText("Try Touch ID Again"))
        let id = UUID()
        let task = Task { [weak self] in
            // Keep the native mismatch feedback briefly before replacing the consumed context.
            do { try await Task.sleep(for: Self.touchIDFailureFeedback) }
            catch { return }
            guard let self, !Task.isCancelled, attempt?.id == id, checkPending() else { return }
            attempt = nil
            touchIDRequest?.cancel()
            touchIDRequest = MacTouchIDRequest(embedded: true)
            phase = .waiting
            // A retry is not user input. The original inactivity deadline still applies.
        }
        attempt = (id, task)
    }

    private func requirePassword(offersSystemTouchID: Bool = false) {
        touchIDRequest?.cancel()
        touchIDRequest = nil
        self.offersSystemTouchID = offersSystemTouchID
        phase = .needsPassword
    }

    private func checkPending() -> Bool {
        guard !isAuthorized, !isDismissing, let deadline else { return false }
        guard now() < deadline else { deny(); return false }
        return true
    }

    private func recordInteraction() {
        if checkPending() { setDeadline() }
    }

    private func setDeadline() {
        let expires = now().advanced(by: timeout)
        validity.deadline.withLock { $0 = expires }
        timeoutTask?.cancel()
        timeoutTask = Task { [weak self] in
            do { try await ContinuousClock().sleep(until: expires) } catch { return }
            guard self?.deadline == expires, !Task.isCancelled else { return }
            self?.deny()
        }
    }

    private func stopTimeout() {
        timeoutTask?.cancel()
        timeoutTask = nil
        validity.deadline.withLock { $0 = nil }
    }

    private func cancelAttempt() {
        attempt?.task.cancel()
        attempt = nil
        touchIDRequest?.cancel()
        touchIDRequest = nil
    }
}

func macSSHAgentText(_ key: String, _ arguments: CVarArg..., locale: Locale = MacLocalization.interfaceLocale) -> String {
    String(format: MacLocalization.text(key, table: "MacSSHAgent", locale: locale), locale: locale, arguments: arguments)
}
