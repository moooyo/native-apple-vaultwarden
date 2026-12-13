import AppKit
import Darwin
import Foundation
import LocalAuthentication
import os
import VaultCore
import VaultCoreAPI
import VaultPrimitives
import VaultAutoFillEngine

// MARK: - Process Lifecycle Exit Helpers

enum CoreProcessLifecycle {
    private static let exitedFlag = OSAllocatedUnfairLock(initialState: false)

    static func exitProcessOnce() {
        let shouldExit = exitedFlag.withLock { alreadyExited -> Bool in
            if alreadyExited { return false }
            alreadyExited = true
            return true
        }
        if shouldExit {
            Darwin._exit(0)
        }
    }

    /// Safety fallback timer in case connection invalidation or shutdown teardown stalls.
    static func scheduleFallbackExit(after delay: DispatchTimeInterval = .milliseconds(500)) {
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + delay) {
            exitProcessOnce()
        }
    }
}

// MARK: - Core-Owned Hardware Touch ID Presence Evaluator

/// Evaluates fresh hardware user presence (Touch ID / system authentication) strictly inside
/// `OpenVaultCore.app` so `OpenVault.app` UI can never spoof or bypass SSH approval presence.
enum CoreBiometricPresenceEvaluator {
    private final class SendableLAContextBox: @unchecked Sendable {
        let context: LAContext
        init(_ context: LAContext) { self.context = context }
    }

    /// Evaluates fresh Touch ID (falling back to `.deviceOwnerAuthentication` only if biometry
    /// is unavailable on this Mac, e.g. clamshell mode without Touch ID sensor).
    static func evaluateForUnlockedSSHApproval(reason: String) async throws {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0

        let policy: LAPolicy
        var availabilityError: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &availabilityError) {
            policy = .deviceOwnerAuthenticationWithBiometrics
            context.localizedFallbackTitle = ""
        } else if context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &availabilityError) {
            policy = .deviceOwnerAuthentication
        } else {
            throw mapLAError(availabilityError, defaultError: .biometricUnavailable)
        }

        let box = SendableLAContextBox(context)
        try await withTaskCancellationHandler {
            try Task.checkCancellation()
            do {
                let succeeded = try await box.context.evaluatePolicy(policy, localizedReason: reason)
                guard succeeded else {
                    throw VaultCoreError.biometricFailed
                }
            } catch let coreError as VaultCoreError {
                throw coreError
            } catch {
                throw mapLAError(error, defaultError: .biometricFailed)
            }
        } onCancel: {
            box.context.invalidate()
        }
    }

    private static func mapLAError(
        _ error: (any Error)?,
        defaultError: VaultCoreError
    ) -> VaultCoreError {
        guard let nsError = error as NSError?,
              nsError.domain == LAError.errorDomain,
              let code = LAError.Code(rawValue: nsError.code) else {
            return defaultError
        }
        switch code {
        case .userCancel, .appCancel, .systemCancel:
            return .biometricCanceled
        case .userFallback:
            return .biometricFallbackToPassword
        case .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout, .passcodeNotSet:
            return .biometricUnavailable
        case .authenticationFailed, .invalidContext, .notInteractive:
            return .biometricFailed
        default:
            return defaultError
        }
    }
}

// MARK: - Connected UI Client Registry

/// Thread-safe handle wrapping an accepted `NSXPCConnection` from `OpenVault.app` on `core-ui`.
final class XPCClientHandle: @unchecked Sendable {
    let id: UUID
    let connection: NSXPCConnection
    let processIdentifier: pid_t

    init(
        id: UUID = UUID(),
        connection: NSXPCConnection,
        processIdentifier: pid_t? = nil
    ) {
        self.id = id
        self.connection = connection
        self.processIdentifier = processIdentifier ?? connection.processIdentifier
    }

    func sendSessionEvent(_ eventData: Data) {
        let proxy = connection.remoteObjectProxyWithErrorHandler { _ in
            // Connection teardown is handled by the connection's interruption/invalidation handlers.
        } as? OpenVaultClientCallbackXPCProtocol
        proxy?.didEmitSessionEvent(eventData)
    }

    func cancelSSHApproval(_ requestID: String) {
        let proxy = connection.remoteObjectProxyWithErrorHandler { _ in
            // Connection teardown is handled by the connection's interruption/invalidation handlers.
        } as? OpenVaultClientCallbackXPCProtocol
        proxy?.cancelSSHApproval(requestID)
    }

    func requestSSHApproval(
        _ requestData: Data,
        completion: @escaping @Sendable (Data?) -> Void
    ) {
        let completed = OSAllocatedUnfairLock(initialState: false)
        let finishOnce: @Sendable (Data?) -> Void = { data in
            let shouldInvoke = completed.withLock { alreadyCompleted -> Bool in
                if alreadyCompleted { return false }
                alreadyCompleted = true
                return true
            }
            if shouldInvoke {
                completion(data)
            }
        }

        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in
            finishOnce(nil)
        }) as? OpenVaultClientCallbackXPCProtocol else {
            finishOnce(nil)
            return
        }

        proxy.requestSSHApproval(requestData) { decisionData in
            finishOnce(decisionData)
        }
    }

    func publishCredentialIdentities(
        _ commandData: Data,
        completion: @escaping @Sendable () -> Void
    ) {
        let completed = OSAllocatedUnfairLock(initialState: false)
        let finishOnce: @Sendable () -> Void = {
            let shouldInvoke = completed.withLock { alreadyCompleted -> Bool in
                if alreadyCompleted { return false }
                alreadyCompleted = true
                return true
            }
            if shouldInvoke {
                completion()
            }
        }

        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in
            finishOnce()
        }) as? OpenVaultClientCallbackXPCProtocol else {
            finishOnce()
            return
        }

        proxy.publishCredentialIdentities(commandData) {
            finishOnce()
        }
    }
}

/// Lock-protected registry of currently connected UI clients (`core-ui`), supporting single-PID
/// pinning, zero-polling session event broadcasting, and SSH fallback UI wake waiters.
final class XPCClientRegistry: Sendable {
    private struct State: Sendable {
        var clients: [XPCClientHandle] = []
        var connectWaiters: [UUID: CheckedContinuation<XPCClientHandle?, Never>] = [:]
    }

    private let state = OSAllocatedUnfairLock(initialState: State())

    /// Atomically verifies the single-host-PID invariant, registers the client handle, and wakes
    /// any pending `openvault://ssh-approval/<requestID>` waiters.
    func tryRegisterClient(_ handle: XPCClientHandle) -> XPCClientHandle? {
        let pendingWaiters: [CheckedContinuation<XPCClientHandle?, Never>]? = state.withLock { s in
            if let existing = s.clients.last, existing.processIdentifier != handle.processIdentifier {
                return nil
            }
            s.clients.append(handle)
            let waiters = Array(s.connectWaiters.values)
            s.connectWaiters.removeAll()
            return waiters
        }
        guard let pendingWaiters else { return nil }
        for waiter in pendingWaiters {
            waiter.resume(returning: handle)
        }
        return handle
    }

    /// Idempotently unregisters `id`, returning whether an entry was removed and the remaining count.
    @discardableResult
    func unregister(id: UUID) -> (removed: Bool, remainingCount: Int) {
        state.withLock { s in
            let before = s.clients.count
            s.clients.removeAll { $0.id == id }
            return (s.clients.count < before, s.clients.count)
        }
    }

    func failAllConnectWaiters() {
        let waiters = state.withLock { s -> [CheckedContinuation<XPCClientHandle?, Never>] in
            let all = Array(s.connectWaiters.values)
            s.connectWaiters.removeAll()
            return all
        }
        for waiter in waiters {
            waiter.resume(returning: nil)
        }
    }

    var clientCount: Int {
        state.withLock { $0.clients.count }
    }

    func activeClient() -> XPCClientHandle? {
        state.withLock { $0.clients.last }
    }

    /// Waits for a `core-ui` client to connect (or returns the currently connected client immediately).
    func waitForActiveClient(timeout: Duration) async -> XPCClientHandle? {
        guard !Task.isCancelled else { return nil }
        if let existing = activeClient() {
            return existing
        }

        let waiterID = UUID()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<XPCClientHandle?, Never>) in
                let immediate: XPCClientHandle? = state.withLock { s in
                    if let existing = s.clients.last {
                        return existing
                    }
                    s.connectWaiters[waiterID] = continuation
                    return nil
                }
                if let immediate {
                    continuation.resume(returning: immediate)
                    return
                }
                Task.detached { [weak self] in
                    try? await Task.sleep(for: timeout)
                    guard let self else { return }
                    let timedOut = self.state.withLock { $0.connectWaiters.removeValue(forKey: waiterID) }
                    timedOut?.resume(returning: nil)
                }
            }
        } onCancel: {
            let cancelled = state.withLock { $0.connectWaiters.removeValue(forKey: waiterID) }
            cancelled?.resume(returning: nil)
        }
    }

    func broadcastSessionEvent(_ event: VaultSessionEvent) {
        guard let eventData = try? XPCWireCodec.encode(event) else {
            return
        }
        let snapshot = state.withLock { $0.clients }
        for client in snapshot {
            client.sendSessionEvent(eventData)
        }
    }
}

/// Lock-protected single-PID registry for `OpenVaultSSHBridge` connections on `core-ssh`.
final class SSHBridgeClientRegistry: Sendable {
    private struct Entry: Sendable {
        let id: UUID
        let pid: pid_t
    }

    private let entries = OSAllocatedUnfairLock(initialState: [Entry]())

    func tryRegister(pid: pid_t) -> UUID? {
        let id = UUID()
        return entries.withLock { list in
            if let existing = list.last, existing.pid != pid {
                return nil
            }
            list.append(Entry(id: id, pid: pid))
            return id
        }
    }

    @discardableResult
    func unregister(id: UUID) -> Bool {
        entries.withLock { list in
            let before = list.count
            list.removeAll { $0.id == id }
            return list.count < before
        }
    }
}

// MARK: - Core-Owned SSH Approval Prompter (Headless Touch ID + UI Duration + URL Fallback)

/// Enforces Core-owned hardware presence for all SSH signing requests:
/// - **Unlocked + UI connected**: UI `MacSSHApprovalPanel` selects duration (`Once`/`15m`/`Until Lock`),
///   then Core itself evaluates `LAContext` Touch ID before approving.
/// - **Locked + biometric enabled**: Core evaluates headless Touch ID via `unlockWithBiometrics`
///   directly inside `OpenVaultCore.app` without waking `OpenVault.app`.
/// - **Master-password fallback**: uses connected `core-ui` client or wakes `OpenVault.app` via
///   `openvault://ssh-approval/<requestID>` and forwards the locked approval prompt once connected.
final class CoreSSHApprovalPrompter: SSHApprovalPrompter, @unchecked Sendable {
    private final class ContinuationBox: @unchecked Sendable {
        private struct State {
            var continuation: CheckedContinuation<SSHApprovalDecision, Never>?
            var earlyResult: SSHApprovalDecision?
            var isCompleted: Bool = false
        }

        private let state = OSAllocatedUnfairLock(initialState: State())

        @discardableResult
        func install(_ continuation: CheckedContinuation<SSHApprovalDecision, Never>) -> Bool {
            let immediate: SSHApprovalDecision? = state.withLock { s in
                if s.isCompleted {
                    return s.earlyResult ?? .denied
                }
                s.continuation = continuation
                return nil
            }
            if let immediate {
                continuation.resume(returning: immediate)
                return false
            }
            return true
        }

        @discardableResult
        func resume(_ decision: SSHApprovalDecision) -> Bool {
            let result: (completed: Bool, pending: CheckedContinuation<SSHApprovalDecision, Never>?) = state.withLock { s in
                guard !s.isCompleted else { return (false, nil) }
                s.isCompleted = true
                if let existing = s.continuation {
                    s.continuation = nil
                    return (true, existing)
                } else {
                    s.earlyResult = decision
                    return (true, nil)
                }
            }
            result.pending?.resume(returning: decision)
            return result.completed
        }
    }

    private let clientRegistry: XPCClientRegistry
    private let containerBox = OSAllocatedUnfairLock<VaultContainer?>(initialState: nil)
    private let logger = Logger(
        subsystem: OpenVaultConstants.xpcServiceName,
        category: "SSHApproval"
    )

    init(clientRegistry: XPCClientRegistry) {
        self.clientRegistry = clientRegistry
    }

    func attachContainer(_ container: VaultContainer?) {
        containerBox.withLock { $0 = container }
    }

    func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
        guard !Task.isCancelled else {
            return .denied
        }

        let reason = Self.localizedBiometricReason(for: request)

        if !request.isVaultLocked {
            // Case 1: Vault is already unlocked.
            if let client = clientRegistry.activeClient() {
                // UI panel collects duration choice; Core — never UI — enforces hardware Touch ID.
                let uiDecision = await requestUIApproval(request, on: client)
                guard case .approved(let duration) = uiDecision else {
                    return .denied
                }
                guard !Task.isCancelled else { return .denied }
                do {
                    try await CoreBiometricPresenceEvaluator.evaluateForUnlockedSSHApproval(reason: reason)
                    return .approved(duration: duration)
                } catch {
                    return .denied
                }
            } else {
                // Defensive headless path if unlocked without an active UI connection.
                do {
                    try await CoreBiometricPresenceEvaluator.evaluateForUnlockedSSHApproval(reason: reason)
                    return .approved(duration: .once)
                } catch {
                    return .denied
                }
            }
        }

        // Case 2: Vault is locked.
        if let container = containerBox.withLock({ $0 }),
           await container.isBiometricUnlockEnabled(accountID: request.accountID) {
            do {
                _ = try await container.unlockWithBiometrics(
                    accountID: request.accountID,
                    reason: reason,
                    externalizedContext: nil
                )
                guard !Task.isCancelled else { return .denied }
                return .approved(duration: .once)
            } catch VaultCoreError.biometricCanceled {
                return .denied
            } catch VaultCoreError.biometricFallbackToPassword, VaultCoreError.biometricUnavailable {
                logger.notice("Falling back from headless Touch ID to master-password UI prompt for SSH request \(request.requestID.uuidString, privacy: .public)")
            } catch {
                logger.error("Headless Touch ID unlock failed for SSH request: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
                return .denied
            }
        }

        // Case 3: Master-password fallback (biometrics disabled or user selected fallback).
        guard !Task.isCancelled else { return .denied }
        let container = containerBox.withLock { $0 }
        let unlockGenBeforePrompt: UInt64
        if let container {
            unlockGenBeforePrompt = await container.masterPasswordUnlockGeneration(for: request.accountID)
        } else {
            unlockGenBeforePrompt = 0
        }

        let targetClient: XPCClientHandle?
        if let existing = clientRegistry.activeClient() {
            targetClient = existing
        } else {
            let remaining = Self.remainingDuration(until: request.deadline)
            guard remaining > .zero else { return .denied }
            openMasterPasswordApprovalURL(requestID: request.requestID)
            targetClient = await clientRegistry.waitForActiveClient(timeout: remaining)
        }

        guard !Task.isCancelled, let targetClient else {
            return .denied
        }

        let uiDecision = await requestUIApproval(request, on: targetClient)
        guard case .approved(let duration) = uiDecision else {
            return .denied
        }
        guard !Task.isCancelled else { return .denied }

        // Bind Case 3 approval to proof of fresh Core-verified authentication during this request:
        // either a fresh `unlockWithMasterPassword` incremented the monotonic generation, or Core
        // enforces hardware Touch ID before accepting `.approved` (blocking concurrent-unlock spoofing).
        if let container {
            let unlockGenAfterPrompt = await container.masterPasswordUnlockGeneration(for: request.accountID)
            if unlockGenAfterPrompt > unlockGenBeforePrompt {
                return .approved(duration: duration)
            }
        }
        do {
            try await CoreBiometricPresenceEvaluator.evaluateForUnlockedSSHApproval(reason: reason)
            return .approved(duration: duration)
        } catch {
            return .denied
        }
    }

    private func requestUIApproval(
        _ request: SSHApprovalRequest,
        on client: XPCClientHandle
    ) async -> SSHApprovalDecision {
        guard !Task.isCancelled else { return .denied }

        let requestDTO = XPCSSHApprovalRequestDTO(request)
        guard let requestData = try? XPCWireCodec.encode(requestDTO) else {
            return .denied
        }

        let requestID = request.requestID.uuidString
        let box = ContinuationBox()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<SSHApprovalDecision, Never>) in
                guard box.install(continuation) else {
                    return
                }
                client.requestSSHApproval(requestData) { decisionData in
                    guard let decisionData,
                          let decoded = try? XPCWireCodec.decode(
                              XPCSSHApprovalDecisionDTO.self,
                              from: decisionData
                          ) else {
                        box.resume(.denied)
                        return
                    }
                    box.resume(decoded.domainValue)
                }
            }
        } onCancel: {
            if box.resume(.denied) {
                client.cancelSSHApproval(requestID)
            }
        }
    }

    private func openMasterPasswordApprovalURL(requestID: UUID) {
        guard let url = URL(string: "openvault://ssh-approval/\(requestID.uuidString)") else {
            return
        }
        DispatchQueue.main.async { [logger] in
            let config = NSWorkspace.OpenConfiguration()
            config.activates = true
            NSWorkspace.shared.open(url, configuration: config) { _, error in
                if let error {
                    logger.error("Failed to open master-password SSH approval URL: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
                }
            }
        }
    }

    private static func remainingDuration(until deadline: ContinuousClock.Instant) -> Duration {
        let delta = ContinuousClock.now.duration(to: deadline)
        return delta > .zero ? delta : .zero
    }

    static func localizedBiometricReason(for request: SSHApprovalRequest) -> String {
        let host = request.verifiedHostName ?? request.verifiedHostKeyFingerprint
        if let host, !host.isEmpty {
            return "Approve SSH signing for \(request.peer.displayName) connecting to \(host) using \"\(request.itemName)\""
        }
        return "Approve SSH signing for \(request.peer.displayName) using \"\(request.itemName)\""
    }
}

// MARK: - XPC Credential Identity Publisher

/// Relays AutoFill credential identity publishing from `OpenVaultCore.app` to the connected
/// `OpenVault.app` host process so `ASCredentialIdentityStore.shared` runs inside the containing
/// app bundle that embeds `OpenVaultAutoFill.appex`.
final class XPCCredentialIdentityPublisher: CredentialIdentityPublishing, Sendable {
    private let clientRegistry: XPCClientRegistry

    init(clientRegistry: XPCClientRegistry) {
        self.clientRegistry = clientRegistry
    }

    func replaceAll(_ identities: [PublishedCredentialIdentity]) async {
        await send(.replaceAll(identities.map(XPCCredentialIdentityDTO.init)))
    }

    func applyIncremental(
        add: [PublishedCredentialIdentity],
        remove: [PublishedCredentialIdentity]
    ) async {
        guard !add.isEmpty || !remove.isEmpty else { return }
        await send(.applyIncremental(
            add: add.map(XPCCredentialIdentityDTO.init),
            remove: remove.map(XPCCredentialIdentityDTO.init)
        ))
    }

    func removeAll() async {
        await send(.removeAll)
    }

    private func send(_ command: XPCCredentialIdentityCommandDTO) async {
        guard !Task.isCancelled,
              let client = clientRegistry.activeClient(),
              let payload = try? XPCWireCodec.encode(command) else {
            return
        }

        let finished = OSAllocatedUnfairLock(initialState: false)
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let resumeOnce: @Sendable () -> Void = {
                    let shouldResume = finished.withLock { done -> Bool in
                        if done { return false }
                        done = true
                        return true
                    }
                    if shouldResume {
                        continuation.resume()
                    }
                }

                // Bound callback wait to 10 seconds so a stalled UI process can never deadlock SyncEngine.
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .seconds(10)) {
                    resumeOnce()
                }

                client.publishCredentialIdentities(payload) {
                    resumeOnce()
                }
            }
        } onCancel: {
            // Continuation completes via timeout or reply.
        }
    }
}

// MARK: - Isolated CoreSSH Service Implementation

/// Dedicated `CoreSSHService` implementation bound strictly to Listener B (`core-ssh`),
/// routing signing and cancellation through `CoreServiceCompositionRoot` for ephemeral
/// unlock cleanup and task cancellation.
struct CompositionRootSSHService: CoreSSHService, Sendable {
    let compositionRoot: CoreServiceCompositionRoot

    func fetchSSHIdentitySnapshot() async throws -> SSHPublicIdentitySnapshot {
        compositionRoot.fetchSSHIdentitySnapshot()
    }

    func signSSHRequest(_ request: SSHBridgeSignRequest) async throws -> SSHBridgeSignResponse {
        try await compositionRoot.performSSHSignRequest(request)
    }

    func cancelSSHRequest(requestID: UUID) async {
        compositionRoot.cancelSSHSignRequest(requestID: requestID)
    }
}

// MARK: - Core Service Composition Root

/// Signed-only composition root inside the nested `OpenVaultCore.app` Mach Agent.
///
/// Lazily initializes `VaultDatabase` and `VaultContainer` on first RPC from either `core-ui`
/// or `core-ssh`, broadcasts session events to connected UI clients without polling, owns
/// hardware Touch ID evaluation for SSH signing, and enforces the unified exit invariant:
/// `canExit = !anyAccountUnlocked && activeUIConnections == 0 && activeSSHSignRequests == 0`.
actor CoreServiceCompositionRoot {
    private struct ProfileDependencies: Sendable {
        let privateDataDirectory: URL
        let sharedGroupDirectory: URL
        let keychain: KeychainBridge
        let privateKeychain: KeychainBridge
        let databaseKeyProvider: DatabaseKeyProvider
        let identityPublisher: any CredentialIdentityPublishing
        let snapshotStore: AutoFillSnapshotStore
        let sshIdentitySnapshotStore: SSHPublicIdentitySnapshotStore
        let eventInbox: AutoFillEventInbox
        let sshAgentSocketPath: String
        let sshAgentCompatSocketPath: String?
    }

    private struct LifecycleState: Sendable {
        var activeSSHSignRequests: Int = 0
        var pendingLockAndExitAfterSSH: Bool = false
        var teardownClaimed: Bool = false
    }

    nonisolated let clientRegistry: XPCClientRegistry
    nonisolated let sshBridgeRegistry: SSHBridgeClientRegistry
    private let sshApprovalPrompter: CoreSSHApprovalPrompter
    private let rateLimiter = CoreRPCSlidingWindowRateLimiter()
    private let lifecycleState = OSAllocatedUnfairLock(initialState: LifecycleState())
    private let shuttingDownFlag = OSAllocatedUnfairLock(initialState: false)
    private let activeSSHSignTasks = OSAllocatedUnfairLock<[UUID: Task<SSHBridgeSignResponse, Error>]>(initialState: [:])

    private let logger = Logger(
        subsystem: OpenVaultConstants.xpcServiceName,
        category: "CompositionRoot"
    )
    private var activeContainer: VaultContainer?
    private var activeRPCDispatcher: CoreUIServiceRPCDispatcher<VaultCoreUIServiceAdapter>?
    private var activeSSHDispatcher: CoreSSHServiceRPCDispatcher<CompositionRootSSHService>?
    private var bootstrapTask: Task<VaultContainer, Error>?
    private var eventForwardingTask: Task<Void, Never>?
    private var isShuttingDown = false

    init(
        clientRegistry: XPCClientRegistry = XPCClientRegistry(),
        sshBridgeRegistry: SSHBridgeClientRegistry = SSHBridgeClientRegistry()
    ) {
        self.clientRegistry = clientRegistry
        self.sshBridgeRegistry = sshBridgeRegistry
        self.sshApprovalPrompter = CoreSSHApprovalPrompter(clientRegistry: clientRegistry)
        Self.sweepStagedFilesOnStartup()
    }

    private static func sweepStagedFilesOnStartup() {
        let stagingDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-xpc-staging", isDirectory: true)
        guard let entries = try? FileManager.default.contentsOfDirectory(
            at: stagingDirectory,
            includingPropertiesForKeys: nil
        ) else {
            return
        }
        for url in entries {
            try? FileManager.default.removeItem(at: url)
        }
    }

    // MARK: - Synchronous Lifecycle & Connection State

    nonisolated var isShuttingDownNow: Bool {
        shuttingDownFlag.withLock { $0 }
    }

    nonisolated func markShuttingDown() {
        shuttingDownFlag.withLock { $0 = true }
    }

    nonisolated var activeClientCount: Int {
        clientRegistry.clientCount
    }

    nonisolated var activeSSHSignRequestCount: Int {
        lifecycleState.withLock { $0.activeSSHSignRequests }
    }

    nonisolated func tryRegisterUIClient(connection: NSXPCConnection, pid: pid_t) -> XPCClientHandle? {
        let handle = XPCClientHandle(connection: connection, processIdentifier: pid)
        return lifecycleState.withLock { state -> XPCClientHandle? in
            guard !state.teardownClaimed, !isShuttingDownNow else {
                return nil
            }
            guard let registered = clientRegistry.tryRegisterClient(handle) else {
                return nil
            }
            // A fresh UI connection supersedes any deferred lock-after-SSH request.
            state.pendingLockAndExitAfterSSH = false
            return registered
        }
    }

    nonisolated func handleUIClientDisconnected(id: UUID) {
        let shouldTriggerExitCheck: Bool = lifecycleState.withLock { state in
            let result = clientRegistry.unregister(id: id)
            guard result.removed, result.remainingCount == 0 else {
                return false
            }
            state.pendingLockAndExitAfterSSH = true
            return true
        }
        if shouldTriggerExitCheck {
            Task { [weak self] in
                await self?.evaluateUnifiedExitIfNeeded(reason: "all core-ui clients disconnected")
            }
        }
    }

    nonisolated func tryRegisterSSHBridgeClient(pid: pid_t) -> UUID? {
        lifecycleState.withLock { state -> UUID? in
            guard !state.teardownClaimed, !isShuttingDownNow else {
                return nil
            }
            return sshBridgeRegistry.tryRegister(pid: pid)
        }
    }

    nonisolated func unregisterSSHBridgeClient(id: UUID) {
        _ = sshBridgeRegistry.unregister(id: id)
    }

    nonisolated func beginSSHSignRequest() -> Bool {
        lifecycleState.withLock { state in
            guard !state.teardownClaimed, !isShuttingDownNow else {
                return false
            }
            state.activeSSHSignRequests += 1
            return true
        }
    }

    nonisolated func endSSHSignRequest() {
        let shouldCheckExit: Bool = lifecycleState.withLock { state in
            state.activeSSHSignRequests = max(0, state.activeSSHSignRequests - 1)
            return state.activeSSHSignRequests == 0 && clientRegistry.clientCount == 0
        }
        if shouldCheckExit {
            Task { [weak self] in
                await self?.evaluateUnifiedExitIfNeeded(reason: "SSH sign request completed")
            }
        }
    }

    nonisolated func requestLockShutdownFromUI() {
        let shouldExitImmediately: Bool = lifecycleState.withLock { state in
            state.pendingLockAndExitAfterSSH = true
            return state.activeSSHSignRequests == 0
        }
        if shouldExitImmediately {
            markShuttingDown()
        }
    }

    /// Evaluates the unified exit invariant:
    /// `canExit = !anyAccountUnlocked && activeUIConnections == 0 && activeSSHSignRequests == 0`
    /// (also enforcing unconditional lock + exit whenever `pendingLockAndExitAfterSSH` was set
    /// by `core-ui` dropping to zero clients).
    func evaluateUnifiedExitIfNeeded(reason: String) async {
        let snapshot = lifecycleState.withLock { state in
            (
                uiCount: clientRegistry.clientCount,
                sshCount: state.activeSSHSignRequests,
                pendingLock: state.pendingLockAndExitAfterSSH,
                alreadyClaimed: state.teardownClaimed
            )
        }
        guard !snapshot.alreadyClaimed,
              snapshot.uiCount == 0,
              snapshot.sshCount == 0 else {
            return
        }

        let anyUnlocked = await hasAnyUnlockedAccount()
        guard !anyUnlocked || snapshot.pendingLock else {
            return
        }

        let claimed = lifecycleState.withLock { state -> Bool in
            guard !state.teardownClaimed,
                  clientRegistry.clientCount == 0,
                  state.activeSSHSignRequests == 0 else {
                return false
            }
            state.teardownClaimed = true
            return true
        }
        guard claimed else { return }

        markShuttingDown()
        logger.notice("Unified exit triggered (\(reason, privacy: .public)); locking vault and exiting.")
        CoreProcessLifecycle.scheduleFallbackExit(after: .seconds(5))
        await shutdownForLock()
        CoreProcessLifecycle.exitProcessOnce()
    }

    func hasAnyUnlockedAccount() async -> Bool {
        guard let activeContainer else { return false }
        return await activeContainer.hasAnyUnlockedAccount()
    }

    // MARK: - Container & Dispatchers

    /// Returns the initialized `VaultContainer`, coalescing concurrent cold-start RPCs
    /// onto a single bootstrap task.
    func container() async throws -> VaultContainer {
        guard !isShuttingDown, !isShuttingDownNow else {
            throw VaultCoreError.locked
        }
        if let activeContainer {
            return activeContainer
        }
        if let bootstrapTask {
            let initialized = try await bootstrapTask.value
            guard !isShuttingDown, !isShuttingDownNow else {
                throw VaultCoreError.locked
            }
            return initialized
        }

        let registry = clientRegistry
        let prompter = sshApprovalPrompter
        let task = Task<VaultContainer, Error> {
            try await Self.bootstrapContainer(clientRegistry: registry, prompter: prompter)
        }
        bootstrapTask = task

        do {
            let initialized = try await task.value
            if isShuttingDown || isShuttingDownNow {
                await Self.teardownContainer(initialized)
                bootstrapTask = nil
                throw VaultCoreError.locked
            }
            activeContainer = initialized
            sshApprovalPrompter.attachContainer(initialized)
            bootstrapTask = nil
            await startEventForwarding(from: initialized)
            logger.notice("OpenVaultCore container initialized.")
            return initialized
        } catch {
            bootstrapTask = nil
            logger.error(
                "OpenVaultCore bootstrap failed: \(LogRedaction.redact(error.localizedDescription), privacy: .public)"
            )
            throw error
        }
    }

    /// Returns the lazily initialized `CoreUIServiceRPCDispatcher` hosting `container()`.
    func rpcDispatcher() async throws -> CoreUIServiceRPCDispatcher<VaultCoreUIServiceAdapter> {
        let container = try await self.container()
        if let activeRPCDispatcher {
            return activeRPCDispatcher
        }
        let dispatcher = CoreUIServiceRPCDispatcher(
            service: VaultCoreUIServiceAdapter(service: container),
            rateLimiter: rateLimiter
        )
        activeRPCDispatcher = dispatcher
        return dispatcher
    }

    /// Returns the lazily initialized `CoreSSHServiceRPCDispatcher` for Listener B (`core-ssh`).
    func sshRPCDispatcher() -> CoreSSHServiceRPCDispatcher<CompositionRootSSHService> {
        if let activeSSHDispatcher {
            return activeSSHDispatcher
        }
        let dispatcher = CoreSSHServiceRPCDispatcher(
            service: CompositionRootSSHService(compositionRoot: self)
        )
        activeSSHDispatcher = dispatcher
        return dispatcher
    }

    // MARK: - Isolated SSH Public Identities & Signing + Ephemeral Unlock Cleanup

    /// Returns the latest Core-private public-key identity snapshot (`OpenVaultCore/ssh/identities.bin`)
    /// over `core-ssh` without exposing the shared App Group to `OpenVaultSSHBridge` or forcing
    /// SQLCipher initialization on cold `ssh-add -l` calls.
    nonisolated func fetchSSHIdentitySnapshot() -> SSHPublicIdentitySnapshot {
        if let appSupportURL = try? FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: false
        ) {
            let identitiesURL = appSupportURL
                .appendingPathComponent("OpenVaultCore", isDirectory: true)
                .appendingPathComponent("ssh", isDirectory: true)
                .appendingPathComponent(SSHPublicIdentitySnapshotStore.fileName, isDirectory: false)
            if let snapshot = SSHPublicIdentitySnapshotStore.readSynchronously(from: identitiesURL) {
                return snapshot
            }
        }
        return SSHPublicIdentitySnapshot(
            generation: 0,
            lockEpoch: 0,
            isEnabled: false,
            useBitwardenCompatPath: false,
            activeAccountID: nil,
            identities: [],
            isVaultUnlocked: false
        )
    }

    func performSSHSignRequest(_ request: SSHBridgeSignRequest) async throws -> SSHBridgeSignResponse {
        let container = try await self.container()
        let wasUnlockedBeforeSign = await container.isAccountUnlocked(accountID: request.accountID)
        let requestID = request.requestID

        let task = Task<SSHBridgeSignResponse, Error> {
            try await container.signSSHBridgeRequest(request)
        }
        activeSSHSignTasks.withLock { $0[requestID] = task }
        defer {
            activeSSHSignTasks.withLock { _ = $0.removeValue(forKey: requestID) }
        }

        let response: SSHBridgeSignResponse
        do {
            response = try await withTaskCancellationHandler {
                try await task.value
            } onCancel: {
                task.cancel()
            }
        } catch {
            if !wasUnlockedBeforeSign,
               clientRegistry.clientCount == 0,
               await container.isAccountUnlocked(accountID: request.accountID) {
                _ = await container.lock(accountID: request.accountID)
            }
            throw error
        }

        // Ephemeral headless unlock cleanup: if Core unlocked solely to serve this SSH sign
        // request without an active OpenVault.app UI session, re-lock immediately before returning.
        if !wasUnlockedBeforeSign,
           clientRegistry.clientCount == 0,
           await container.isAccountUnlocked(accountID: request.accountID) {
            _ = await container.lock(accountID: request.accountID)
        }

        return response
    }

    nonisolated func cancelSSHSignRequest(requestID: UUID) {
        let task = activeSSHSignTasks.withLock { $0.removeValue(forKey: requestID) }
        task?.cancel()
        if let activeUI = clientRegistry.activeClient() {
            activeUI.cancelSSHApproval(requestID.uuidString)
        }
    }

    // MARK: - Shutdown & Teardown

    /// Locks every account, wipes key material, checkpoints and closes SQLCipher cleanly,
    /// and cancels event forwarding in preparation for `Darwin._exit(0)`.
    func shutdownForLock() async {
        markShuttingDown()
        isShuttingDown = true
        activeRPCDispatcher = nil
        activeSSHDispatcher = nil
        clientRegistry.failAllConnectWaiters()

        let inFlightSSHTasks = activeSSHSignTasks.withLock { tasks -> [Task<SSHBridgeSignResponse, Error>] in
            let list = Array(tasks.values)
            tasks.removeAll()
            return list
        }
        for task in inFlightSSHTasks {
            task.cancel()
        }

        if let task = bootstrapTask {
            if let bootstrapped = try? await task.value, activeContainer == nil {
                activeContainer = bootstrapped
            }
            bootstrapTask = nil
        }

        sshApprovalPrompter.attachContainer(nil)

        if let container = activeContainer {
            await Self.teardownContainer(container)
            activeContainer = nil
        }

        eventForwardingTask?.cancel()
        eventForwardingTask = nil
        logger.notice("OpenVaultCore locked and closed SQLCipher for clean process exit.")
    }

    // MARK: - Private Bootstrap & Teardown

    private func startEventForwarding(from container: VaultContainer) async {
        eventForwardingTask?.cancel()
        let stream = await container.events()
        let registry = clientRegistry
        eventForwardingTask = Task {
            for await event in stream {
                if Task.isCancelled { break }
                registry.broadcastSessionEvent(event)
            }
        }
    }

    private static func teardownContainer(_ container: VaultContainer) async {
        await container.stopSSHAgentForTeardown()
        _ = await container.lockAll()
        try? await container.suspendForBackground()
    }

    private static func bootstrapContainer(
        clientRegistry: XPCClientRegistry,
        prompter: CoreSSHApprovalPrompter
    ) async throws -> VaultContainer {
        let profile = try makeProfileDependencies(clientRegistry: clientRegistry)
        let databaseURL = profile.privateDataDirectory.appendingPathComponent(
            "openvault.sqlite",
            isDirectory: false
        )

        var passphrase: Data
        do {
            passphrase = try await profile.databaseKeyProvider.loadOrCreate(for: databaseURL)
        } catch {
            throw mapBootstrapError(error)
        }
        defer { passphrase.withUnsafeMutableBytes(SecureBytes.erase) }

        let database: VaultDatabase
        do {
            database = try VaultDatabase(
                databaseURL: databaseURL,
                passphrase: passphrase,
                mode: .readWrite
            )
        } catch {
            throw mapBootstrapError(error)
        }

        let sessionTokenStore = KeychainSessionTokenStore(keychain: profile.privateKeychain)

        let keyring = VaultKeyring()
        let autoFillLease = LockFreeAutoFillLease(keychain: profile.keychain)
        let initialAutoFillMode: AutoFillAccessMode =
            OpenVaultConstants.Preference.isIndependentBiometricAutoFillEnabled()
            ? .independentBiometric
            : .activeAppSession
        let configuration = VaultContainerConfiguration(
            deviceMetadata: persistentDeviceMetadata(),
            sshAgentSocketPath: profile.sshAgentSocketPath,
            sshAgentCompatSocketPath: profile.sshAgentCompatSocketPath,
            useExternalSSHBridge: true,
            autoFillAccessMode: initialAutoFillMode
        )

        let container = VaultContainer(
            database: database,
            keyring: keyring,
            keychain: profile.keychain,
            sessionTokenStore: sessionTokenStore,
            autoFillLease: autoFillLease,
            snapshotStore: profile.snapshotStore,
            sshIdentitySnapshotStore: profile.sshIdentitySnapshotStore,
            eventInbox: profile.eventInbox,
            identityPublisher: profile.identityPublisher,
            sshApprovalPrompter: prompter,
            configuration: configuration
        )
        // Hydrate persisted SSH Agent enabled/compat policy on cold start so subsequent
        // unlocks, syncs, and cipher mutations always keep `identities.bin` up to date.
        await container.restoreSSHAgentListenerIfPersisted()
        return container
    }

    private static func makeProfileDependencies(
        clientRegistry: XPCClientRegistry
    ) throws -> ProfileDependencies {
        let homeDir = resolveRealUserHomeDirectory()
        let primarySocketPath = homeDir
            .appendingPathComponent(SSHBridgeRuntimeContract.primarySocketFilename, isDirectory: false)
            .path
        let compatSocketPath = homeDir
            .appendingPathComponent(SSHBridgeRuntimeContract.compatSocketFilename, isDirectory: false)
            .path

        guard let groupURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: OpenVaultConstants.appGroupID
        ) else {
            throw VaultCoreError.storage(
                "Shared App Group container '\(OpenVaultConstants.appGroupID)' is unavailable."
            )
        }

        // Core-private SQLCipher database directory (never exposed in the shared App Group).
        let appSupportURL: URL
        do {
            appSupportURL = try FileManager.default.url(
                for: .applicationSupportDirectory,
                in: .userDomainMask,
                appropriateFor: nil,
                create: true
            )
        } catch {
            throw VaultCoreError.storage(
                "Core private Application Support directory unavailable: \(LogRedaction.redact(error.localizedDescription))"
            )
        }
        let privateDataDirectory = appSupportURL.appendingPathComponent("OpenVaultCore", isDirectory: true)
        do {
            try FileManager.default.createDirectory(
                at: privateDataDirectory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
            )
            var excludedValues = URLResourceValues()
            excludedValues.isExcludedFromBackup = true
            var mutableDir = privateDataDirectory
            try? mutableDir.setResourceValues(excludedValues)
        } catch {
            throw VaultCoreError.storage(
                "Unable to create Core private data directory: \(LogRedaction.redact(error.localizedDescription))"
            )
        }

        let accessGroup = OpenVaultConstants.keychainAccessGroup
        let privateAccessGroup = OpenVaultConstants.privateKeychainAccessGroup
        let service = OpenVaultConstants.keychainService
        let keychain = KeychainBridge(
            configuration: .dataProtection(
                accessGroup: accessGroup,
                service: service
            )
        )
        // Core-private Keychain bound exclusively to OpenVaultCore.app's own application-identifier
        // access group (never granted to OpenVault.app or OpenVaultAutoFill-macOS).
        let privateKeychain = KeychainBridge(
            configuration: .dataProtection(
                accessGroup: privateAccessGroup,
                service: service + ".core-session"
            )
        )
        // SQLCipher master passphrase lives strictly in Core's private Keychain.
        let databaseKeyProvider = DatabaseKeyProvider(
            storage: .shared(accessGroup: privateAccessGroup, service: service + ".core-db")
        )
        let snapshotsDirectory = groupURL.appendingPathComponent("snapshots", isDirectory: true)
        let watermarkStore = SnapshotGenerationWatermarkStore(keychain: keychain)
        let snapshotStore = AutoFillSnapshotStore(
            directoryURL: snapshotsDirectory,
            watermarkStore: watermarkStore
        )
        // Store SSH public identity projections strictly inside Core's private container
        // (never in the shared App Group) and serve them to `OpenVaultSSHBridge` over `core-ssh`.
        let sshDirectory = privateDataDirectory.appendingPathComponent("ssh", isDirectory: true)
        let sshIdentitySnapshotStore = SSHPublicIdentitySnapshotStore(directoryURL: sshDirectory)
        let inboxDirectory = groupURL.appendingPathComponent("inbox", isDirectory: true)
        let eventInbox = AutoFillEventInbox(
            directoryURL: inboxDirectory,
            keychain: keychain
        )

        let sshSocketPath = primarySocketPath.utf8.count <= 103
            ? primarySocketPath
            : VaultContainerConfiguration.defaultSSHAgentSocketPath()

        return ProfileDependencies(
            privateDataDirectory: privateDataDirectory,
            sharedGroupDirectory: groupURL,
            keychain: keychain,
            privateKeychain: privateKeychain,
            databaseKeyProvider: databaseKeyProvider,
            identityPublisher: XPCCredentialIdentityPublisher(clientRegistry: clientRegistry),
            snapshotStore: snapshotStore,
            sshIdentitySnapshotStore: sshIdentitySnapshotStore,
            eventInbox: eventInbox,
            sshAgentSocketPath: sshSocketPath,
            sshAgentCompatSocketPath: compatSocketPath
        )
    }

    private static func persistentDeviceMetadata() -> DeviceMetadata {
        let defaultsKey = "dev.moooyo.openvault.core.device-identifier"
        let defaults = UserDefaults.standard
        let identifier: String
        if let existing = defaults.string(forKey: defaultsKey), !existing.isEmpty {
            identifier = existing
        } else {
            let generated = UUID().uuidString.lowercased()
            defaults.set(generated, forKey: defaultsKey)
            identifier = generated
        }

        return DeviceMetadata(
            type: DeviceMetadata.DeviceType.macOSDesktop,
            identifier: identifier,
            name: "OpenVault macOS"
        )
    }

    private static func resolveRealUserHomeDirectory() -> URL {
        if let passwdEntry = Darwin.getpwuid(Darwin.getuid()),
           let dirPointer = passwdEntry.pointee.pw_dir {
            let homePath = String(cString: dirPointer)
            if !homePath.isEmpty {
                return URL(fileURLWithPath: homePath, isDirectory: true)
            }
        }
        return FileManager.default.homeDirectoryForCurrentUser
    }

    private static func mapBootstrapError(_ error: any Error) -> VaultCoreError {
        if let coreError = error as? VaultCoreError {
            return coreError
        }
        if let bridgeError = error as? SecurityBridgeError {
            return .storage(
                LogRedaction.redact(bridgeError.errorDescription ?? String(describing: bridgeError))
            )
        }
        if let storageError = error as? VaultStorageError {
            return .storage(LogRedaction.redact(String(describing: storageError)))
        }
        return .storage(LogRedaction.redact(error.localizedDescription))
    }
}
