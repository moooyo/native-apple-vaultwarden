import Darwin
import Foundation
import os
import SSHAgentCore
import VaultCore
import VaultCoreAPI
import VaultCrypto
import VaultKeyring
import VaultProtocol
import VaultSecurityBridge
import VaultStorage
import VaultSync

// MARK: - Connected UI Client Registry

/// Thread-safe handle wrapping an accepted `NSXPCConnection` from `OpenVault.app`.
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
            // Connection teardown is handled by the connection's invalidationHandler.
        } as? OpenVaultClientCallbackXPCProtocol
        proxy?.didEmitSessionEvent(eventData)
    }

    func cancelSSHApproval(_ requestID: String) {
        let proxy = connection.remoteObjectProxyWithErrorHandler { _ in
            // Connection teardown is handled by the connection's invalidationHandler.
        } as? OpenVaultExtendedClientCallbackXPCProtocol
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

/// Lock-protected registry of currently connected UI clients, used for zero-polling
/// session event broadcasting and SSH signing approval forwarding.
final class XPCClientRegistry: Sendable {
    private let clients = OSAllocatedUnfairLock(initialState: [XPCClientHandle]())

    /// Atomically verifies the single-host-PID invariant and registers a new client handle
    /// under one lock so concurrent `shouldAcceptNewConnection` calls can never race past
    /// the PID check.
    func tryRegisterClient(connection: NSXPCConnection, pid: pid_t) -> XPCClientHandle? {
        let handle = XPCClientHandle(connection: connection, processIdentifier: pid)
        return clients.withLock { list in
            if let existing = list.last, existing.processIdentifier != pid {
                return nil
            }
            list.append(handle)
            return handle
        }
    }

    func register(_ client: XPCClientHandle) {
        clients.withLock { list in
            list.removeAll { $0.id == client.id }
            list.append(client)
        }
    }

    func unregister(id: UUID) {
        clients.withLock { list in
            list.removeAll { $0.id == id }
        }
    }

    var clientCount: Int {
        clients.withLock { $0.count }
    }

    func activeClient() -> XPCClientHandle? {
        clients.withLock { list in
            list.last
        }
    }

    func broadcastSessionEvent(_ event: VaultSessionEvent) {
        guard let eventData = try? XPCWireCodec.encode(event) else {
            return
        }
        let snapshot = clients.withLock { $0 }
        for client in snapshot {
            client.sendSessionEvent(eventData)
        }
    }
}

// MARK: - XPC SSH Approval Prompter

/// Bridges `SSHApprovalPrompter` inside `OpenVaultCore.xpc` to the active connected
/// `OpenVault.app` UI client over `OpenVaultClientCallbackXPCProtocol`.
///
/// Fails closed (`.denied`) whenever no UI client is connected, the XPC callback fails,
/// the reply cannot be decoded, or the calling task is cancelled (e.g. approval timeout).
final class XPCSSHApprovalPrompter: SSHApprovalPrompter, Sendable {
    private final class ContinuationBox: @unchecked Sendable {
        private struct State {
            var continuation: CheckedContinuation<SSHApprovalDecision, Never>?
            var earlyResult: SSHApprovalDecision?
            var isCompleted: Bool = false
        }

        private let state = OSAllocatedUnfairLock(initialState: State())

        /// Installs the continuation and returns `true` if still pending, or `false` if already completed.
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

        /// Resumes the continuation if not already completed. Returns `true` if this call completed it.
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

    init(clientRegistry: XPCClientRegistry) {
        self.clientRegistry = clientRegistry
    }

    func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
        guard !Task.isCancelled else {
            return .denied
        }
        guard let client = clientRegistry.activeClient() else {
            return .denied
        }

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
}

// MARK: - XPC Credential Identity Publisher

/// Relays AutoFill credential identity publishing from `OpenVaultCore.xpc` to the connected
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
            // Note: continuation will be released via timeout or reply; mark finished to avoid double resume.
        }
    }
}

// MARK: - Core Service Composition Root

/// Signed-only composition root inside `OpenVaultCore.xpc`.
///
/// Lazily initializes `VaultDatabase` and `VaultContainer` on first RPC, subscribes to
/// `VaultContainer.events()` to push session updates to all connected UI clients without polling,
/// and coordinates clean teardown on `shutdownForLock`.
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

    nonisolated let clientRegistry: XPCClientRegistry
    nonisolated let distributedActorSystem = XPCDistributedActorSystem()

    private let logger = Logger(
        subsystem: OpenVaultConstants.xpcServiceName,
        category: "CompositionRoot"
    )
    private var activeContainer: VaultContainer?
    private var activeDistributedActor: VaultCoreDistributedActor?
    private var bootstrapTask: Task<VaultContainer, Error>?
    private var eventForwardingTask: Task<Void, Never>?
    private var sshBridgeConnection: NSXPCConnection?
    private var sshBridgeConnectionID: UUID?
    private var sshBridgeReconnectTask: Task<Void, Never>?
    private var isShuttingDown = false
    private let shuttingDownFlag = OSAllocatedUnfairLock(initialState: false)

    init(clientRegistry: XPCClientRegistry = XPCClientRegistry()) {
        self.clientRegistry = clientRegistry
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

    nonisolated var isShuttingDownNow: Bool {
        shuttingDownFlag.withLock { $0 }
    }

    nonisolated func markShuttingDown() {
        shuttingDownFlag.withLock { $0 = true }
    }

    nonisolated var activeClientCount: Int {
        clientRegistry.clientCount
    }

    nonisolated var activeClientPID: pid_t? {
        clientRegistry.activeClient()?.processIdentifier
    }

    nonisolated func tryRegisterClient(connection: NSXPCConnection, pid: pid_t) -> XPCClientHandle? {
        clientRegistry.tryRegisterClient(connection: connection, pid: pid)
    }

    nonisolated func registerClient(_ client: XPCClientHandle) {
        clientRegistry.register(client)
    }

    nonisolated func unregisterClient(id: UUID) {
        clientRegistry.unregister(id: id)
    }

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
        let task = Task<VaultContainer, Error> {
            try await Self.bootstrapContainer(clientRegistry: registry)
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
            bootstrapTask = nil
            await startEventForwarding(from: initialized)
            connectToExternalSSHBridge(container: initialized)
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

    /// Returns the lazily initialized `VaultCoreDistributedActor` hosting `container()`.
    func distributedActor() async throws -> VaultCoreDistributedActor {
        let container = try await self.container()
        if let activeDistributedActor {
            return activeDistributedActor
        }
        let actor = VaultCoreDistributedActor(
            service: container,
            actorSystem: distributedActorSystem
        )
        activeDistributedActor = actor
        return actor
    }

    /// Locks every account, wipes key material, stops the SSH agent, checkpoints and closes
    /// SQLCipher cleanly, and cancels event forwarding in preparation for `exit(0)`.
    func shutdownForLock() async {
        markShuttingDown()
        isShuttingDown = true
        activeDistributedActor = nil
        disconnectExternalSSHBridge()

        if let task = bootstrapTask {
            if let bootstrapped = try? await task.value, activeContainer == nil {
                activeContainer = bootstrapped
            }
            bootstrapTask = nil
        }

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
        clientRegistry: XPCClientRegistry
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
        let prompter = XPCSSHApprovalPrompter(clientRegistry: clientRegistry)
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

        return VaultContainer(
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
    }

    /// Connects `OpenVaultCore.xpc` to the independent `OpenVaultSSHBridge` LaunchAgent Mach
    /// service (code-signing verified) so incoming `SIGN_REQUEST`s execute JIT inside Core.
    private func connectToExternalSSHBridge(container: VaultContainer) {
        guard !isShuttingDown, !isShuttingDownNow else {
            return
        }
        guard let machService = Bundle.main.object(forInfoDictionaryKey: "OpenVaultSSHBridgeMachService") as? String,
              let bridgeBundleID = Bundle.main.object(forInfoDictionaryKey: "OpenVaultSSHBridgeBundleID") as? String,
              let teamID = Bundle.main.object(forInfoDictionaryKey: "OpenVaultDevelopmentTeam") as? String,
              !machService.isEmpty,
              !machService.contains("$("),
              !bridgeBundleID.isEmpty,
              !bridgeBundleID.contains("$("),
              teamID.count == 10,
              teamID.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else {
            return
        }

        final class BridgeCallback: NSObject, OpenVaultSSHBridgeHostCallbackXPCProtocol, @unchecked Sendable {
            let container: VaultContainer
            init(container: VaultContainer) { self.container = container }

            func performSSHSign(_ requestData: Data, reply: @escaping @Sendable (Data) -> Void) {
                guard let request = try? XPCWireCodec.decode(SSHBridgeSignRequest.self, from: requestData) else {
                    let denied = (try? XPCWireCodec.encode(SSHBridgeSignResponse.denied("Invalid sign request."))) ?? Data()
                    reply(denied)
                    return
                }
                Task { [container] in
                    let response: SSHBridgeSignResponse
                    do {
                        response = try await container.signSSHBridgeRequest(request)
                    } catch {
                        response = .denied(LogRedaction.redact(error.localizedDescription))
                    }
                    let encoded = (try? XPCWireCodec.encode(response)) ?? Data()
                    reply(encoded)
                }
            }
        }

        disconnectExternalSSHBridge()

        let conn = NSXPCConnection(machServiceName: machService, options: [])
        let requirement = "anchor apple generic and identifier \"\(bridgeBundleID)\" and certificate leaf[subject.OU] = \"\(teamID)\""
        conn.setCodeSigningRequirement(requirement)
        conn.remoteObjectInterface = NSXPCInterface(with: OpenVaultSSHBridgeXPCProtocol.self)
        conn.exportedInterface = NSXPCInterface(with: OpenVaultSSHBridgeHostCallbackXPCProtocol.self)
        conn.exportedObject = BridgeCallback(container: container)

        let connectionID = UUID()
        sshBridgeConnection = conn
        sshBridgeConnectionID = connectionID

        conn.interruptionHandler = { [weak self] in
            Task { [weak self] in
                await self?.handleSSHBridgeConnectionClosed(connectionID: connectionID, invalidated: false)
            }
        }
        conn.invalidationHandler = { [weak self] in
            Task { [weak self] in
                await self?.handleSSHBridgeConnectionClosed(connectionID: connectionID, invalidated: true)
            }
        }

        conn.resume()

        let proxy = conn.remoteObjectProxyWithErrorHandler { [weak self] error in
            let message = LogRedaction.redact(error.localizedDescription)
            Task { [weak self] in
                await self?.handleSSHBridgeRegistrationError(connectionID: connectionID, message: message)
            }
        } as? OpenVaultSSHBridgeXPCProtocol
        proxy?.registerHostSigner { _ in }
    }

    private func disconnectExternalSSHBridge() {
        sshBridgeReconnectTask?.cancel()
        sshBridgeReconnectTask = nil
        sshBridgeConnectionID = nil
        if let existing = sshBridgeConnection {
            sshBridgeConnection = nil
            existing.interruptionHandler = nil
            existing.invalidationHandler = nil
            existing.invalidate()
        }
    }

    private func handleSSHBridgeConnectionClosed(connectionID: UUID, invalidated: Bool) {
        guard sshBridgeConnectionID == connectionID else { return }
        if let existing = sshBridgeConnection {
            sshBridgeConnection = nil
            sshBridgeConnectionID = nil
            existing.interruptionHandler = nil
            existing.invalidationHandler = nil
            if !invalidated {
                existing.invalidate()
            }
        }
        guard !isShuttingDown, !isShuttingDownNow else { return }
        logger.notice(
            "OpenVaultSSHBridge XPC connection \(invalidated ? "invalidated" : "interrupted", privacy: .public); scheduling reconnect check."
        )
        scheduleSSHBridgeReconnect()
    }

    private func handleSSHBridgeRegistrationError(connectionID: UUID, message: String) {
        guard sshBridgeConnectionID == connectionID else { return }
        logger.warning("OpenVaultSSHBridge registerHostSigner failed: \(message, privacy: .public)")
        handleSSHBridgeConnectionClosed(connectionID: connectionID, invalidated: false)
    }

    private func scheduleSSHBridgeReconnect() {
        guard !isShuttingDown, !isShuttingDownNow, sshBridgeReconnectTask == nil else { return }
        sshBridgeReconnectTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled, let self else { return }
            await self.attemptSSHBridgeReconnectIfEnabled()
        }
    }

    private func attemptSSHBridgeReconnectIfEnabled() async {
        sshBridgeReconnectTask = nil
        guard !isShuttingDown, !isShuttingDownNow,
              sshBridgeConnection == nil,
              let container = activeContainer else {
            return
        }
        let status = await container.sshAgentStatus()
        guard status.isEnabled, !isShuttingDown, !isShuttingDownNow, sshBridgeConnection == nil else {
            return
        }
        connectToExternalSSHBridge(container: container)
    }

    private static func makeProfileDependencies(
        clientRegistry: XPCClientRegistry
    ) throws -> ProfileDependencies {
        let compatSocketPath = resolveRealUserHomeDirectory()
            .appendingPathComponent(".bitwarden-ssh-agent.sock", isDirectory: false)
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
        // Core-private Keychain bound exclusively to OpenVaultCore.xpc's own application-identifier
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
        let snapshotStore = AutoFillSnapshotStore(directoryURL: snapshotsDirectory)
        let sshDirectory = groupURL.appendingPathComponent("ssh", isDirectory: true)
        let sshIdentitySnapshotStore = SSHPublicIdentitySnapshotStore(directoryURL: sshDirectory)
        let inboxDirectory = groupURL.appendingPathComponent("inbox", isDirectory: true)
        let eventInbox = AutoFillEventInbox(
            directoryURL: inboxDirectory,
            keychain: keychain
        )

        let groupSocketPath = groupURL
            .appendingPathComponent("ssh-agent.sock", isDirectory: false)
            .path
        let sshSocketPath = groupSocketPath.utf8.count <= 103
            ? groupSocketPath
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
