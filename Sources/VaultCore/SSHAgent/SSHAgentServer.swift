import Darwin
import Dispatch
import Foundation
import os
import VaultPrimitives
import VaultAutoFillEngine

/// Configuration for `SSHAgentServer`.
public struct SSHAgentConfiguration: Sendable, Equatable {
    public let socketPath: String
    public let compatibilitySymlinkPath: String?
    public let maxConcurrentConnections: Int
    public let maxPacketsPerConnection: Int
    public let idleTimeout: Duration
    public let ioTimeout: Duration
    public let approvalTimeout: Duration
    public let knownHosts: SSHKnownHosts

    public init(
        socketPath: String,
        compatibilitySymlinkPath: String? = nil,
        maxConcurrentConnections: Int = 8,
        maxPacketsPerConnection: Int = 96,
        idleTimeout: Duration = .seconds(30),
        ioTimeout: Duration = .seconds(3),
        approvalTimeout: Duration = .seconds(60),
        knownHosts: SSHKnownHosts = .empty
    ) {
        self.socketPath = socketPath
        self.compatibilitySymlinkPath = compatibilitySymlinkPath
        self.maxConcurrentConnections = max(1, maxConcurrentConnections)
        self.maxPacketsPerConnection = max(1, maxPacketsPerConnection)
        self.idleTimeout = idleTimeout
        self.ioTimeout = ioTimeout
        self.approvalTimeout = approvalTimeout
        self.knownHosts = knownHosts
    }
}

/// Headless OpenSSH Unix-domain socket agent server backed by `VaultDatabase` and `VaultKeyring`.
///
/// Enforces read-only OpenSSH agent semantics (`REQUEST_IDENTITIES`, `SIGN_REQUEST`,
/// `session-bind@openssh.com`), rejects forwarded sessions, authenticates local peers,
/// serializes approval prompts FIFO, caches approvals scoped by `(account, cipher, hostKey, peer)`,
/// clears cached approvals automatically on `VaultLockEvent`, and performs single-item JIT
/// private key decryption with immediate `SecretBox` / `memset_s` erasure.
public actor SSHAgentServer {
    private struct FileIdentity: Equatable, Sendable {
        let dev: dev_t
        let ino: ino_t
    }

    private struct ResolvedSSHIdentity: Sendable {
        let cipherID: String
        let itemName: String
        let publicKeyBlob: Data
    }

    private struct PromptWaiter {
        let id: UUID
        let continuation: CheckedContinuation<Bool, Never>
    }

    public let configuration: SSHAgentConfiguration
    public let approvalCache: SSHApprovalCache

    private let database: VaultDatabase
    private let keyring: VaultKeyring
    private let prompter: any SSHApprovalPrompter
    private let accountIDProvider: @Sendable () async -> String?
    private let peerResolver: @Sendable (Int32) throws -> SSHPeerIdentity
    private let ephemeralRelockHandler: (@Sendable (_ accountID: String) async -> Void)?
    private let ioQueue = DispatchQueue(
        label: "dev.moooyo.openvault.ssh-agent.io",
        qos: .userInitiated
    )
    private let peerResolutionQueue = DispatchQueue(
        label: "dev.moooyo.openvault.ssh-agent.peer-auth",
        qos: .userInitiated,
        attributes: .concurrent
    )

    private var listenFD: Int32 = -1
    private var acceptSource: DispatchSourceRead?
    private var boundSocketIdentity: FileIdentity?
    private var createdSymlinkPath: String?
    private var activeConnections: [UUID: Task<Void, Never>] = [:]
    private var isStarted = false

    // Per-account snapshot of `[cipherID: revisionDate]` captured when `ssh_public_identities`
    // was last refreshed while unlocked, detecting item renames and key rotations.
    private var cachedIdentityRevisions: [String: [String: String]] = [:]

    // FIFO approval prompt serialization queue with cancellation support.
    private var promptBusy = false
    private var promptWaiters: [PromptWaiter] = []
    private var cancelledPromptWaiterIDs: Set<UUID> = []

    public var isRunning: Bool { isStarted }
    public var activeConnectionCount: Int { activeConnections.count }

    public init(
        configuration: SSHAgentConfiguration,
        database: VaultDatabase,
        keyring: VaultKeyring,
        prompter: any SSHApprovalPrompter,
        approvalCache: SSHApprovalCache = SSHApprovalCache(),
        accountIDProvider: (@Sendable () async -> String?)? = nil,
        ephemeralRelockHandler: (@Sendable (_ accountID: String) async -> Void)? = nil
    ) {
        self.init(
            configuration: configuration,
            database: database,
            keyring: keyring,
            prompter: prompter,
            approvalCache: approvalCache,
            accountIDProvider: accountIDProvider,
            peerResolver: SSHPeerIdentity.resolve(socketFD:),
            ephemeralRelockHandler: ephemeralRelockHandler
        )
    }

    init(
        configuration: SSHAgentConfiguration,
        database: VaultDatabase,
        keyring: VaultKeyring,
        prompter: any SSHApprovalPrompter,
        approvalCache: SSHApprovalCache = SSHApprovalCache(),
        accountIDProvider: (@Sendable () async -> String?)? = nil,
        peerResolver: @escaping @Sendable (Int32) throws -> SSHPeerIdentity,
        ephemeralRelockHandler: (@Sendable (_ accountID: String) async -> Void)? = nil
    ) {
        self.configuration = configuration
        self.database = database
        self.keyring = keyring
        self.prompter = prompter
        self.approvalCache = approvalCache
        self.peerResolver = peerResolver
        self.ephemeralRelockHandler = ephemeralRelockHandler
        if let accountIDProvider {
            self.accountIDProvider = accountIDProvider
        } else {
            self.accountIDProvider = { [database] in
                try? await database.activeSession()?.accountID
            }
        }
    }

    /// Binds the Unix domain socket, installs any optional compatibility symlink,
    /// subscribes `approvalCache` to `VaultKeyring.events()`, and begins accepting connections.
    public func start() async throws {
        guard !isStarted else {
            throw SSHAgentError.serverAlreadyRunning
        }

        let socketPath = configuration.socketPath
        try Self.validateSocketPathLength(socketPath)
        try Self.prepareSecureParentDirectory(for: socketPath)
        try Self.removeStaleSocketIfOwned(at: socketPath)

        let fd = try Self.createAndBindListeningSocket(at: socketPath)
        do {
            let boundIdentity = try Self.verifyBoundSocketIdentity(at: socketPath)
            // Assign immediately so any subsequent startup failure preserves `dev:ino` verification
            // when unlinking the newly bound socket.
            self.boundSocketIdentity = boundIdentity
            let symlinkPath: String?
            if let requestedSymlink = configuration.compatibilitySymlinkPath {
                try Self.installCompatibilitySymlink(
                    at: requestedSymlink,
                    target: socketPath,
                    expectedTargetIdentity: boundIdentity
                )
                symlinkPath = requestedSymlink
            } else {
                symlinkPath = nil
            }

            await approvalCache.subscribe(to: keyring)

            self.listenFD = fd
            self.createdSymlinkPath = symlinkPath
            self.isStarted = true

            let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
            source.setEventHandler { [weak self] in
                guard let self else { return }
                Task {
                    await self.acceptPendingConnections()
                }
            }
            self.acceptSource = source
            source.resume()
        } catch {
            _ = Darwin.close(fd)
            Self.unlinkSocketIfOwned(at: socketPath, expectedIdentity: boundSocketIdentity)
            self.boundSocketIdentity = nil
            throw error
        }
    }

    /// Stops accepting connections, cancels and awaits all active client handlers,
    /// stops lock-event observation, clears cached approvals, and unlinks owned socket/symlink files.
    public func stop() async {
        guard isStarted || listenFD >= 0 else { return }
        isStarted = false

        let fdToClose = listenFD
        listenFD = -1

        if let source = acceptSource {
            acceptSource = nil
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                source.setCancelHandler {
                    if fdToClose >= 0 {
                        _ = Darwin.close(fdToClose)
                    }
                    continuation.resume()
                }
                source.cancel()
            }
        } else if fdToClose >= 0 {
            _ = Darwin.close(fdToClose)
        }

        // Immediately release any queued prompt waiters before awaiting tasks so stop() never stalls.
        let queuedWaiters = promptWaiters
        promptWaiters.removeAll()
        for waiter in queuedWaiters {
            waiter.continuation.resume(returning: false)
        }
        cancelledPromptWaiterIDs.removeAll()

        let tasks = Array(activeConnections.values)
        for task in tasks {
            task.cancel()
        }
        for task in tasks {
            await task.value
        }
        activeConnections.removeAll()
        cachedIdentityRevisions.removeAll()

        await approvalCache.stopObserving()
        await approvalCache.clearAll()

        if let symlinkPath = createdSymlinkPath {
            Self.removeCompatibilitySymlinkIfOwned(
                at: symlinkPath,
                expectedTargetPath: configuration.socketPath,
                expectedTargetIdentity: boundSocketIdentity
            )
            createdSymlinkPath = nil
        }

        if let identity = boundSocketIdentity {
            Self.unlinkSocketIfOwned(at: configuration.socketPath, expectedIdentity: identity)
            boundSocketIdentity = nil
        }
    }

    // MARK: - Accept Loop

    private func acceptPendingConnections() {
        guard isStarted, listenFD >= 0 else { return }

        while true {
            var addr = sockaddr_un()
            var addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
            let clientFD = withUnsafeMutablePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.accept(listenFD, sockPtr, &addrLen)
                }
            }

            if clientFD < 0 {
                if errno == EINTR { continue }
                // EAGAIN / EWOULDBLOCK or socket closed: stop draining.
                break
            }

            guard activeConnections.count < configuration.maxConcurrentConnections else {
                _ = Darwin.close(clientFD)
                continue
            }

            do {
                try Self.configureAcceptedClientSocket(clientFD)
                let connectionID = UUID()
                let socket = AsyncUnixSocket(fd: clientFD, queue: ioQueue)
                let config = configuration
                let resolver = peerResolver
                let resolutionQueue = peerResolutionQueue

                let task = Task { [weak self] in
                    guard let self else {
                        socket.close()
                        return
                    }
                    defer {
                        socket.close()
                    }
                    // Offload blocking Security.framework code-signing resolution off the
                    // actor executor and Swift cooperative thread pool.
                    let peer: SSHPeerIdentity
                    do {
                        peer = try await Self.resolvePeerOffActor(
                            socketFD: clientFD,
                            queue: resolutionQueue,
                            resolver: resolver
                        )
                    } catch {
                        await self.connectionDidFinish(id: connectionID)
                        return
                    }
                    if !Task.isCancelled {
                        await self.runConnection(
                            socket: socket,
                            peer: peer,
                            configuration: config
                        )
                    }
                    await self.connectionDidFinish(id: connectionID)
                }
                activeConnections[connectionID] = task
            } catch {
                _ = Darwin.close(clientFD)
            }
        }
    }

    private nonisolated static func resolvePeerOffActor(
        socketFD: Int32,
        queue: DispatchQueue,
        resolver: @escaping @Sendable (Int32) throws -> SSHPeerIdentity
    ) async throws -> SSHPeerIdentity {
        try await withCheckedThrowingContinuation { continuation in
            queue.async {
                do {
                    continuation.resume(returning: try resolver(socketFD))
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private func connectionDidFinish(id: UUID) {
        activeConnections.removeValue(forKey: id)
    }

    // MARK: - Connection Loop (Nonisolated Async I/O)

    private nonisolated func runConnection(
        socket: AsyncUnixSocket,
        peer: SSHPeerIdentity,
        configuration: SSHAgentConfiguration
    ) async {
        var sessionBinding: SSHSessionBinding?
        var packetCount = 0

        while !Task.isCancelled && packetCount < configuration.maxPacketsPerConnection {
            let header: Data
            do {
                header = try await socket.readExact(4, timeout: configuration.idleTimeout, allowEOFAtStart: true)
            } catch {
                break
            }
            if header.isEmpty {
                // Clean client EOF.
                break
            }

            let payloadLength: Int
            do {
                payloadLength = try SSHAgentProtocol.decodeFrameHeader(header)
            } catch {
                if let failureFrame = try? SSHAgentProtocol.encodeResponse(.failure) {
                    try? await socket.writeAll(failureFrame, timeout: configuration.ioTimeout)
                }
                break
            }

            let payload: Data
            do {
                payload = try await socket.readExact(
                    payloadLength,
                    timeout: configuration.ioTimeout,
                    allowEOFAtStart: false
                )
            } catch {
                break
            }

            packetCount += 1

            let request: SSHAgentRequest
            do {
                request = try SSHAgentProtocol.decodeRequestPayload(payload)
            } catch {
                if let failureFrame = try? SSHAgentProtocol.encodeResponse(.failure) {
                    try? await socket.writeAll(failureFrame, timeout: configuration.ioTimeout)
                }
                break
            }

            let response: SSHAgentResponse
            var shouldCloseAfterResponse = false

            switch request {
            case .requestIdentities:
                let identities = await handleRequestIdentities()
                response = .identitiesAnswer(identities)

            case .sessionBind(let bindRequest):
                if bindRequest.isForwarding {
                    // Reject forwarded sessions immediately and close the connection.
                    response = .failure
                    shouldCloseAfterResponse = true
                } else if sessionBinding != nil {
                    // Disallow rebinding an already-bound connection.
                    response = .failure
                    shouldCloseAfterResponse = true
                } else {
                    do {
                        sessionBinding = try SSHAgentProtocol.verifySessionBind(bindRequest)
                        response = .success
                    } catch SSHAgentError.forwardingRejected {
                        response = .failure
                        shouldCloseAfterResponse = true
                    } catch {
                        response = .failure
                    }
                }

            case .signRequest(let signRequest):
                response = await handleSignRequest(
                    signRequest,
                    peer: peer,
                    sessionBinding: sessionBinding
                )

            case .unsupportedExtension:
                response = .extensionFailure

            case .unsupported:
                response = .failure
            }

            do {
                let frame = try SSHAgentProtocol.encodeResponse(response)
                try await socket.writeAll(frame, timeout: configuration.ioTimeout)
            } catch {
                break
            }

            if shouldCloseAfterResponse {
                break
            }
        }
    }

    // MARK: - Protocol Request Handlers

    private func handleRequestIdentities() async -> [SSHAgentIdentity] {
        guard let accountID = await accountIDProvider(), !accountID.isEmpty else {
            return []
        }

        let isUnlocked = await keyring.isUnlocked(accountID: accountID)
        if !isUnlocked {
            // Locked mode: serve ONLY public key blobs from the public identity cache whose
            // backing cipher is still eligible (not trashed, archived, reprompted, or hidden),
            // with strictly empty comments so vault item names are never leaked.
            let rows = (try? await database.sshPublicIdentities(accountID: accountID)) ?? []
            var identities: [SSHAgentIdentity] = []
            identities.reserveCapacity(rows.count)
            for row in rows {
                guard let cipherRow = try? await database.cipher(id: row.cipherID, accountID: accountID),
                      Self.isEligibleSSHCipher(cipherRow),
                      let parsed = try? SSHKeyEncoding.parseAuthorizedPublicKey(row.publicKey) else {
                    continue
                }
                identities.append(SSHAgentIdentity(publicKeyBlob: parsed.blob, comment: ""))
            }
            return identities
        }

        // Unlocked mode: serve indexed public keys together with item names.
        let resolved = await loadOrRefreshUnlockedIdentities(accountID: accountID)
        return resolved.map {
            SSHAgentIdentity(publicKeyBlob: $0.publicKeyBlob, comment: $0.itemName)
        }
    }

    private func handleSignRequest(
        _ request: SSHSignRequest,
        peer: SSHPeerIdentity,
        sessionBinding: SSHSessionBinding?
    ) async -> SSHAgentResponse {
        // 1. Validate public key algorithm and flags (reject RSA SHA-1 before prompting).
        do {
            try SSHKeyEncoding.validatePublicKeyBlob(request.keyBlob)
            let algoName = try SSHKeyEncoding.algorithmName(fromPublicKeyBlob: request.keyBlob)
            guard let algorithm = SSHKeyAlgorithm(rawValue: algoName) else {
                return .failure
            }
            _ = try algorithm.resolvedSignatureAlgorithm(flags: request.flags)
        } catch {
            return .failure
        }

        // 2. If session-bound, strictly validate SSH_MSG_USERAUTH_REQUEST binding.
        if let sessionBinding {
            do {
                _ = try SSHUserAuthRequest.validate(
                    data: request.data,
                    binding: sessionBinding,
                    userKeyBlob: request.keyBlob,
                    flags: request.flags
                )
            } catch {
                return .failure
            }
        }

        // 3. Resolve active account and matching SSH identity.
        guard let accountID = await accountIDProvider(), !accountID.isEmpty else {
            return .failure
        }
        guard let matched = await resolveIdentity(forPublicKeyBlob: request.keyBlob, accountID: accountID) else {
            return .failure
        }

        let fingerprint = SSHKeyEncoding.fingerprint(forPublicKeyBlob: request.keyBlob)
        let hostKeyFP = sessionBinding?.hostKeyFingerprint

        // 4. Fast path: unlocked vault + cache-eligible peer (validly signed & library validation
        // enforced) + valid cached approval for (account, cipher, hostKey, peer).
        // M-9: Unsigned, ad-hoc, or library-validation-disabled peers are never eligible for cached approvals.
        let unlockedBeforePrompt = await keyring.isUnlocked(accountID: accountID)
        let hasCachedApproval: Bool
        if unlockedBeforePrompt && peer.canCacheApproval {
            hasCachedApproval = await approvalCache.isApproved(
                accountID: accountID,
                cipherID: matched.cipherID,
                verifiedHostKeyFingerprint: hostKeyFP,
                peer: peer
            )
        } else {
            hasCachedApproval = false
        }

        // 5. Slow path: FIFO-serialized interactive approval prompt.
        var approvedDuration: SSHApprovalDuration?
        var wasLockedAtPrompt = false
        if !hasCachedApproval {
            guard let approval = await requestSerializedApproval(
                accountID: accountID,
                matched: matched,
                publicKeyFingerprint: fingerprint,
                peer: peer,
                sessionBinding: sessionBinding
            ) else {
                return .failure
            }
            approvedDuration = approval.duration
            wasLockedAtPrompt = approval.wasLockedAtPrompt
        }

        // When the vault was locked at the time this prompt ran and approved strictly `.once`
        // (e.g. headless Touch ID while locked), immediately re-lock after signing.
        let shouldRelockEphemerally = wasLockedAtPrompt && approvedDuration == .once

        // 6. Verify vault is unlocked and perform single-item JIT decrypt + sign + wipe.
        guard await keyring.isUnlocked(accountID: accountID) else {
            return .failure
        }

        let response: SSHAgentResponse
        do {
            let signatureBlob = try await signWithJITDecrypt(
                accountID: accountID,
                cipherID: matched.cipherID,
                expectedPublicKeyBlob: request.keyBlob,
                data: request.data,
                flags: request.flags
            )
            response = .signResponse(signatureBlob)
        } catch {
            response = .failure
        }

        if shouldRelockEphemerally, let ephemeralRelockHandler {
            await ephemeralRelockHandler(accountID)
        }
        return response
    }

    private func requestSerializedApproval(
        accountID: String,
        matched: ResolvedSSHIdentity,
        publicKeyFingerprint: String,
        peer: SSHPeerIdentity,
        sessionBinding: SSHSessionBinding?
    ) async -> (duration: SSHApprovalDuration, wasLockedAtPrompt: Bool)? {
        await withSerializedPrompt {
            let hostKeyFP = sessionBinding?.hostKeyFingerprint
            let unlockedNow = await keyring.isUnlocked(accountID: accountID)
            let wasLockedAtPrompt = !unlockedNow

            // Re-check cache after waiting in FIFO queue (an earlier prompt may have cached approval).
            if unlockedNow,
               peer.canCacheApproval,
               await approvalCache.isApproved(
                   accountID: accountID,
                   cipherID: matched.cipherID,
                   verifiedHostKeyFingerprint: hostKeyFP,
                   peer: peer
               ) {
                return (duration: .untilLock, wasLockedAtPrompt: false)
            }

            let verifiedHostName: String? = sessionBinding.flatMap { binding in
                configuration.knownHosts.verifiedHostName(forPublicKeyBlob: binding.hostKeyBlob)
            }
            let deadline = ContinuousClock.now.advanced(by: configuration.approvalTimeout)
            let approvalRequest = SSHApprovalRequest(
                accountID: accountID,
                cipherID: matched.cipherID,
                itemName: matched.itemName,
                publicKeyFingerprint: publicKeyFingerprint,
                peer: peer,
                verifiedHostKeyFingerprint: hostKeyFP,
                verifiedHostName: verifiedHostName,
                isVaultLocked: wasLockedAtPrompt,
                deadline: deadline
            )

            let decision = await promptWithTimeout(
                request: approvalRequest,
                timeout: configuration.approvalTimeout
            )

            switch decision {
            case .denied:
                return nil
            case .approved(let duration):
                // The prompter may have unlocked the vault during approval; confirm unlocked now.
                guard await keyring.isUnlocked(accountID: accountID) else {
                    return nil
                }
                // M-9: Never cache approvals for unsigned, ad-hoc, or library-validation-disabled
                // peers; clamp to `.once`.
                let effectiveDuration: SSHApprovalDuration = peer.canCacheApproval ? duration : .once
                await approvalCache.recordApproval(
                    accountID: accountID,
                    cipherID: matched.cipherID,
                    verifiedHostKeyFingerprint: hostKeyFP,
                    peer: peer,
                    duration: effectiveDuration
                )
                return (duration: effectiveDuration, wasLockedAtPrompt: wasLockedAtPrompt)
            }
        }
    }

    private func withSerializedPrompt<T: Sendable>(
        _ body: () async -> T?
    ) async -> T? {
        guard !Task.isCancelled else {
            return nil
        }

        if promptBusy {
            let waiterID = UUID()
            let acquired = await withTaskCancellationHandler {
                await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
                    if Task.isCancelled || cancelledPromptWaiterIDs.remove(waiterID) != nil {
                        continuation.resume(returning: false)
                        return
                    }
                    promptWaiters.append(PromptWaiter(id: waiterID, continuation: continuation))
                }
            } onCancel: {
                Task { [weak self] in
                    await self?.cancelPromptWaiter(id: waiterID)
                }
            }
            guard acquired, !Task.isCancelled else {
                if acquired {
                    releasePromptSlot()
                }
                return nil
            }
        } else {
            promptBusy = true
        }

        defer {
            releasePromptSlot()
        }

        return await body()
    }

    private func cancelPromptWaiter(id: UUID) {
        if let index = promptWaiters.firstIndex(where: { $0.id == id }) {
            let waiter = promptWaiters.remove(at: index)
            waiter.continuation.resume(returning: false)
            return
        }
        cancelledPromptWaiterIDs.insert(id)
        if cancelledPromptWaiterIDs.count > 64 {
            cancelledPromptWaiterIDs.removeAll(keepingCapacity: false)
            cancelledPromptWaiterIDs.insert(id)
        }
    }

    private func releasePromptSlot() {
        while !promptWaiters.isEmpty {
            let next = promptWaiters.removeFirst()
            next.continuation.resume(returning: true)
            return
        }
        promptBusy = false
    }

    private nonisolated func promptWithTimeout(
        request: SSHApprovalRequest,
        timeout: Duration
    ) async -> SSHApprovalDecision {
        await withTaskGroup(of: SSHApprovalDecision.self) { group in
            group.addTask { [prompter] in
                await prompter.requestApproval(request)
            }
            group.addTask {
                try? await Task.sleep(for: timeout)
                return .denied
            }
            let first = await group.next() ?? .denied
            group.cancelAll()
            return first
        }
    }

    // MARK: - Vault Identity Indexing & JIT Signing

    private func loadOrRefreshUnlockedIdentities(accountID: String) async -> [ResolvedSSHIdentity] {
        let activeCiphers = (try? await database.ciphers(accountID: accountID, scope: .active)) ?? []
        let eligibleCiphers = activeCiphers.filter(Self.isEligibleSSHCipher)
        let eligibleIDs = Set(eligibleCiphers.map(\.id))
        let currentRevisions = Dictionary(
            uniqueKeysWithValues: eligibleCiphers.map { ($0.id, $0.revisionDate) }
        )

        let cachedRows = (try? await database.sshPublicIdentities(accountID: accountID)) ?? []
        let cachedIDs = Set(cachedRows.map(\.cipherID))

        if !eligibleIDs.isEmpty
            && cachedIDs == eligibleIDs
            && cachedIdentityRevisions[accountID] == currentRevisions {
            var resolved: [ResolvedSSHIdentity] = []
            resolved.reserveCapacity(cachedRows.count)
            var allValid = true
            for row in cachedRows {
                if let parsed = try? SSHKeyEncoding.parseAuthorizedPublicKey(row.publicKey) {
                    resolved.append(
                        ResolvedSSHIdentity(
                            cipherID: row.cipherID,
                            itemName: row.name,
                            publicKeyBlob: parsed.blob
                        )
                    )
                } else {
                    allValid = false
                    break
                }
            }
            if allValid {
                return resolved
            }
        }

        // Cold or invalidated cache: decrypt ONLY item name and public key (never privateKey).
        var resolved: [ResolvedSSHIdentity] = []
        var rowsToPersist: [SSHPublicIdentityRow] = []
        resolved.reserveCapacity(eligibleCiphers.count)
        rowsToPersist.reserveCapacity(eligibleCiphers.count)

        for cipher in eligibleCiphers {
            guard let encNameRaw = cipher.encName,
                  let encName = try? EncString(parsing: encNameRaw),
                  let encBlob = cipher.encBlob,
                  let payload = try? CipherPayload.decode(from: encBlob),
                  let encPublicKey = payload.sshKey?.publicKey else {
                continue
            }

            let itemKey: SymmetricCryptoKey?
            if let rawCipherKey = cipher.encCipherKey,
               let encCipherKey = try? EncString(parsing: rawCipherKey) {
                guard let unwrapped = try? await keyring.unwrapCipherKey(
                    encCipherKey,
                    accountID: accountID,
                    organizationID: cipher.organizationID
                ) else {
                    continue
                }
                itemKey = unwrapped
            } else {
                itemKey = nil
            }
            defer { itemKey?.erase() }

            guard let name = try? await keyring.decryptString(
                      encName,
                      accountID: accountID,
                      organizationID: cipher.organizationID,
                      cipherKey: itemKey
                  ),
                  let publicKeyLine = try? await keyring.decryptString(
                      encPublicKey,
                      accountID: accountID,
                      organizationID: cipher.organizationID,
                      cipherKey: itemKey
                  ),
                  let parsed = try? SSHKeyEncoding.parseAuthorizedPublicKey(publicKeyLine) else {
                continue
            }

            resolved.append(
                ResolvedSSHIdentity(
                    cipherID: cipher.id,
                    itemName: name,
                    publicKeyBlob: parsed.blob
                )
            )
            rowsToPersist.append(
                SSHPublicIdentityRow(
                    accountID: accountID,
                    cipherID: cipher.id,
                    name: name,
                    publicKey: publicKeyLine
                )
            )
        }

        // Record observed revisions and best-effort update the public identity cache.
        cachedIdentityRevisions[accountID] = currentRevisions
        try? await database.replaceSSHPublicIdentities(rowsToPersist, accountID: accountID)
        return resolved
    }

    private func resolveIdentity(
        forPublicKeyBlob keyBlob: Data,
        accountID: String
    ) async -> ResolvedSSHIdentity? {
        let isUnlocked = await keyring.isUnlocked(accountID: accountID)
        let cachedRows = (try? await database.sshPublicIdentities(accountID: accountID)) ?? []

        for row in cachedRows {
            if let parsed = try? SSHKeyEncoding.parseAuthorizedPublicKey(row.publicKey),
               parsed.blob == keyBlob {
                // Verify the backing cipher is still eligible (not trashed, archived, reprompted,
                // or hidden) BEFORE prompting the user / Touch ID.
                guard let cipherRow = try? await database.cipher(id: row.cipherID, accountID: accountID),
                      Self.isEligibleSSHCipher(cipherRow) else {
                    continue
                }
                if isUnlocked, cachedIdentityRevisions[accountID]?[row.cipherID] != cipherRow.revisionDate {
                    break
                }
                return ResolvedSSHIdentity(
                    cipherID: row.cipherID,
                    itemName: row.name,
                    publicKeyBlob: parsed.blob
                )
            }
        }

        // If unlocked and cache missed or revision changed, refresh from encrypted cipher rows.
        guard isUnlocked else {
            return nil
        }
        let refreshed = await loadOrRefreshUnlockedIdentities(accountID: accountID)
        return refreshed.first { $0.publicKeyBlob == keyBlob }
    }

    private func signWithJITDecrypt(
        accountID: String,
        cipherID: String,
        expectedPublicKeyBlob: Data,
        data: Data,
        flags: UInt32
    ) async throws -> Data {
        guard let row = try await database.cipher(id: cipherID, accountID: accountID),
              Self.isEligibleSSHCipher(row),
              let encBlob = row.encBlob,
              let payload = try? CipherPayload.decode(from: encBlob),
              let encPrivateKey = payload.sshKey?.privateKey else {
            throw SSHAgentError.identityNotFound
        }

        let itemKey: SymmetricCryptoKey?
        if let rawCipherKey = row.encCipherKey {
            let encCipherKey = try EncString(parsing: rawCipherKey)
            itemKey = try await keyring.unwrapCipherKey(
                encCipherKey,
                accountID: accountID,
                organizationID: row.organizationID
            )
        } else {
            itemKey = nil
        }
        defer { itemKey?.erase() }

        // Decrypt raw UTF-8 private key bytes directly into Data -> SecretBox and wipe Data in defer
        // (avoids creating an immutable Swift String copy of private key material).
        var rawPEMData: Data
        do {
            rawPEMData = try await keyring.decrypt(
                encPrivateKey,
                accountID: accountID,
                organizationID: row.organizationID,
                cipherKey: itemKey
            )
        } catch {
            throw SSHAgentError.decryptionFailed
        }
        let pemBox = SecretBox(copying: rawPEMData)
        rawPEMData.withUnsafeMutableBytes(SecureBytes.erase)

        var signingKey = try SSHSigningKey.parse(privateKeyPEMBox: pemBox)
        defer { signingKey.erase() }

        guard signingKey.publicKeyBlob == expectedPublicKeyBlob else {
            throw SSHAgentError.publicKeyMismatch
        }

        return try signingKey.sign(data: data, flags: flags)
    }

    private static func isEligibleSSHCipher(_ row: CipherRow) -> Bool {
        row.type == CipherType.sshKey.rawValue
            && row.deletedDate == nil
            && row.archivedDate == nil
            && row.viewPassword
            && row.reprompt == 0
    }

    // MARK: - Unix Domain Socket & Symlink Security Helpers

    private static func validateSocketPathLength(_ path: String) throws {
        let maxSunPath = MemoryLayout.size(ofValue: sockaddr_un().sun_path)
        guard !path.isEmpty, path.utf8.count < maxSunPath else {
            throw SSHAgentError.socketPathTooLong
        }
    }

    private static func prepareSecureParentDirectory(for socketPath: String) throws {
        let dirURL = URL(fileURLWithPath: socketPath).deletingLastPathComponent()
        let dirPath = dirURL.path

        var st = stat()
        if Darwin.lstat(dirPath, &st) != 0 {
            if errno == ENOENT {
                do {
                    try FileManager.default.createDirectory(
                        atPath: dirPath,
                        withIntermediateDirectories: true,
                        attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
                    )
                } catch {
                    throw SSHAgentError.socketDirectoryInsecure
                }
                guard Darwin.lstat(dirPath, &st) == 0 else {
                    throw SSHAgentError.socketDirectoryInsecure
                }
            } else {
                throw SSHAgentError.socketDirectoryInsecure
            }
        }

        guard (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == Darwin.geteuid() else {
            throw SSHAgentError.socketDirectoryInsecure
        }

        if (st.st_mode & 0o077) != 0 {
            guard Darwin.chmod(dirPath, 0o700) == 0 else {
                throw SSHAgentError.socketDirectoryInsecure
            }
        }
    }

    private static func removeStaleSocketIfOwned(at socketPath: String) throws {
        var st = stat()
        guard Darwin.lstat(socketPath, &st) == 0 else {
            if errno == ENOENT { return }
            throw SSHAgentError.socketInUse
        }

        // Only consider unlinking an existing Unix domain socket owned by the current user.
        guard (st.st_mode & S_IFMT) == S_IFSOCK, st.st_uid == Darwin.geteuid() else {
            throw SSHAgentError.socketInUse
        }

        let probeFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard probeFD >= 0 else {
            throw SSHAgentError.socketBindFailed(errno)
        }
        defer { _ = Darwin.close(probeFD) }

        var addr = try makeSockAddrUn(path: socketPath)
        let connectResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(probeFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }

        if connectResult == 0 {
            // An active server accepted the probe connection.
            throw SSHAgentError.socketInUse
        }

        let err = errno
        guard err == ECONNREFUSED else {
            throw SSHAgentError.socketInUse
        }

        // Stale socket confirmed (ECONNREFUSED) and owned by current UID: safe to unlink.
        guard Darwin.unlink(socketPath) == 0 else {
            throw SSHAgentError.socketBindFailed(errno)
        }
    }

    private static func createAndBindListeningSocket(at socketPath: String) throws -> Int32 {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw SSHAgentError.socketBindFailed(errno)
        }

        do {
            try configureNonBlockingAndSafeFlags(fd)

            var addr = try makeSockAddrUn(path: socketPath)
            let bindRC = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard bindRC == 0 else {
                throw SSHAgentError.socketBindFailed(errno)
            }

            guard Darwin.chmod(socketPath, 0o600) == 0 else {
                throw SSHAgentError.socketBindFailed(errno)
            }

            guard Darwin.listen(fd, 16) == 0 else {
                throw SSHAgentError.socketBindFailed(errno)
            }

            return fd
        } catch {
            _ = Darwin.close(fd)
            throw error
        }
    }

    private static func verifyBoundSocketIdentity(at socketPath: String) throws -> FileIdentity {
        var st = stat()
        guard Darwin.lstat(socketPath, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFSOCK,
              st.st_uid == Darwin.geteuid() else {
            throw SSHAgentError.socketBindFailed(errno)
        }
        return FileIdentity(dev: st.st_dev, ino: st.st_ino)
    }

    private static func unlinkSocketIfOwned(at socketPath: String, expectedIdentity: FileIdentity?) {
        var st = stat()
        guard Darwin.lstat(socketPath, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFSOCK,
              st.st_uid == Darwin.geteuid() else {
            return
        }
        if let expectedIdentity,
           st.st_dev != expectedIdentity.dev || st.st_ino != expectedIdentity.ino {
            return
        }
        _ = Darwin.unlink(socketPath)
    }

    private static func installCompatibilitySymlink(
        at symlinkPath: String,
        target: String,
        expectedTargetIdentity: FileIdentity
    ) throws {
        var st = stat()
        if Darwin.lstat(symlinkPath, &st) == 0 {
            // Never overwrite a non-symlink or another user's entry.
            guard (st.st_mode & S_IFMT) == S_IFLNK, st.st_uid == Darwin.geteuid() else {
                throw SSHAgentError.symlinkOwnershipMismatch
            }
            guard Darwin.unlink(symlinkPath) == 0 else {
                throw SSHAgentError.symlinkCreationFailed(errno)
            }
        } else if errno != ENOENT {
            throw SSHAgentError.symlinkOwnershipMismatch
        }

        guard Darwin.symlink(target, symlinkPath) == 0 else {
            throw SSHAgentError.symlinkCreationFailed(errno)
        }

        // Verify symlink metadata (`S_IFLNK` + UID) and resolved target (`dev:ino`).
        var linkStat = stat()
        var targetStat = stat()
        guard Darwin.lstat(symlinkPath, &linkStat) == 0,
              (linkStat.st_mode & S_IFMT) == S_IFLNK,
              linkStat.st_uid == Darwin.geteuid(),
              Darwin.fstatat(AT_FDCWD, symlinkPath, &targetStat, 0) == 0,
              targetStat.st_dev == expectedTargetIdentity.dev,
              targetStat.st_ino == expectedTargetIdentity.ino else {
            _ = Darwin.unlink(symlinkPath)
            throw SSHAgentError.symlinkOwnershipMismatch
        }
    }

    private static func removeCompatibilitySymlinkIfOwned(
        at symlinkPath: String,
        expectedTargetPath: String,
        expectedTargetIdentity: FileIdentity?
    ) {
        var linkStat = stat()
        guard Darwin.lstat(symlinkPath, &linkStat) == 0,
              (linkStat.st_mode & S_IFMT) == S_IFLNK,
              linkStat.st_uid == Darwin.geteuid() else {
            return
        }

        // Verify target still matches our socket via dev:ino or readlink target.
        var matches = false
        if let expectedTargetIdentity {
            var targetStat = stat()
            if Darwin.fstatat(AT_FDCWD, symlinkPath, &targetStat, 0) == 0,
               targetStat.st_dev == expectedTargetIdentity.dev,
               targetStat.st_ino == expectedTargetIdentity.ino {
                matches = true
            }
        }
        if !matches {
            var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
            let len = Darwin.readlink(symlinkPath, &buffer, buffer.count - 1)
            if len > 0 {
                let targetBytes = buffer.prefix(len).map { UInt8(bitPattern: $0) }
                if String(bytes: targetBytes, encoding: .utf8) == expectedTargetPath {
                    matches = true
                }
            }
        }
        if matches {
            _ = Darwin.unlink(symlinkPath)
        }
    }

    private static func configureAcceptedClientSocket(_ fd: Int32) throws {
        try configureNonBlockingAndSafeFlags(fd)
    }

    private static func configureNonBlockingAndSafeFlags(_ fd: Int32) throws {
        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSigPipe,
            socklen_t(MemoryLayout<Int32>.size)
        )

        let fdFlags = Darwin.fcntl(fd, F_GETFD, 0)
        if fdFlags >= 0 {
            _ = Darwin.fcntl(fd, F_SETFD, fdFlags | FD_CLOEXEC)
        }

        let statusFlags = Darwin.fcntl(fd, F_GETFL, 0)
        guard statusFlags >= 0,
              Darwin.fcntl(fd, F_SETFL, statusFlags | O_NONBLOCK) == 0 else {
            throw SSHAgentError.socketIOFailed(errno)
        }
    }

    private static func makeSockAddrUn(path: String) throws -> sockaddr_un {
        try validateSocketPathLength(path)
        var addr = sockaddr_un()
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        addr.sun_family = sa_family_t(AF_UNIX)
        let utf8 = Array(path.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            buf.initializeMemory(as: UInt8.self, repeating: 0)
            for (index, byte) in utf8.enumerated() {
                buf[index] = byte
            }
        }
        return addr
    }
}

// MARK: - Non-Blocking Async Unix Socket Helper

private final class AsyncUnixSocket: @unchecked Sendable {
    private enum EventKind {
        case read
        case write
    }

    private enum WaitOutcome: Sendable {
        case ready
        case timedOut
        case cancelled
    }

    private struct SendableDispatchSource: @unchecked Sendable {
        let raw: any DispatchSourceProtocol
        func cancel() { raw.cancel() }
    }

    private struct WaitState: @unchecked Sendable {
        var outcome: WaitOutcome?
        var source: SendableDispatchSource?
        var timer: SendableDispatchSource?
        var earlyCancelled = false
    }

    private let fdLock = OSAllocatedUnfairLock<Int32>(initialState: -1)
    private let queue: DispatchQueue

    init(fd: Int32, queue: DispatchQueue) {
        self.queue = queue
        self.fdLock.withLock { $0 = fd }
    }

    deinit {
        close()
    }

    func close() {
        let fd = fdLock.withLock { current -> Int32 in
            let old = current
            current = -1
            return old
        }
        if fd >= 0 {
            _ = Darwin.close(fd)
        }
    }

    private func currentFD() throws -> Int32 {
        let fd = fdLock.withLock { $0 }
        guard fd >= 0 else {
            throw SSHAgentError.socketIOFailed(EBADF)
        }
        return fd
    }

    func readExact(
        _ count: Int,
        timeout: Duration,
        allowEOFAtStart: Bool
    ) async throws -> Data {
        guard count > 0 else { return Data() }
        var buffer = [UInt8](repeating: 0, count: count)
        var totalRead = 0
        let deadline = ContinuousClock.now.advanced(by: timeout)

        while totalRead < count {
            try Task.checkCancellation()
            let fd = try currentFD()

            let n: Int = buffer.withUnsafeMutableBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return -1 }
                return Darwin.read(fd, base.advanced(by: totalRead), count - totalRead)
            }

            if n > 0 {
                totalRead += n
                continue
            }
            if n == 0 {
                if totalRead == 0 && allowEOFAtStart {
                    return Data()
                }
                throw SSHAgentError.truncatedPacket
            }

            let err = errno
            if err == EINTR { continue }
            if err == EAGAIN || err == EWOULDBLOCK {
                let remaining = ContinuousClock.now.duration(to: deadline)
                guard remaining > .zero else {
                    throw SSHAgentError.socketIOFailed(ETIMEDOUT)
                }
                let outcome = await waitForEvent(fd: fd, kind: .read, timeout: remaining)
                switch outcome {
                case .ready:
                    continue
                case .timedOut:
                    throw SSHAgentError.socketIOFailed(ETIMEDOUT)
                case .cancelled:
                    throw CancellationError()
                }
            }
            throw SSHAgentError.socketIOFailed(err)
        }

        return Data(buffer)
    }

    func writeAll(_ data: Data, timeout: Duration) async throws {
        guard !data.isEmpty else { return }
        let bytes = Array(data)
        var totalWritten = 0
        let deadline = ContinuousClock.now.advanced(by: timeout)

        while totalWritten < bytes.count {
            try Task.checkCancellation()
            let fd = try currentFD()

            let n: Int = bytes.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return -1 }
                return Darwin.write(fd, base.advanced(by: totalWritten), bytes.count - totalWritten)
            }

            if n > 0 {
                totalWritten += n
                continue
            }

            let err = errno
            if err == EINTR { continue }
            if err == EAGAIN || err == EWOULDBLOCK {
                let remaining = ContinuousClock.now.duration(to: deadline)
                guard remaining > .zero else {
                    throw SSHAgentError.socketIOFailed(ETIMEDOUT)
                }
                let outcome = await waitForEvent(fd: fd, kind: .write, timeout: remaining)
                switch outcome {
                case .ready:
                    continue
                case .timedOut:
                    throw SSHAgentError.socketIOFailed(ETIMEDOUT)
                case .cancelled:
                    throw CancellationError()
                }
            }
            throw SSHAgentError.socketIOFailed(err)
        }
    }

    private func waitForEvent(
        fd: Int32,
        kind: EventKind,
        timeout: Duration
    ) async -> WaitOutcome {
        if Task.isCancelled {
            return .cancelled
        }

        let state = OSAllocatedUnfairLock<WaitState>(initialState: WaitState())

        @Sendable func finish(_ outcome: WaitOutcome) {
            let sourceToCancel: SendableDispatchSource? = state.withLock { s in
                guard s.outcome == nil else { return nil }
                if let src = s.source {
                    s.outcome = outcome
                    return src
                } else {
                    if outcome == .cancelled {
                        s.earlyCancelled = true
                    }
                    return nil
                }
            }
            sourceToCancel?.cancel()
        }

        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<WaitOutcome, Never>) in
                let rawSource: any DispatchSourceProtocol = switch kind {
                case .read:
                    DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
                case .write:
                    DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
                }
                let rawTimer = DispatchSource.makeTimerSource(queue: queue)
                let wrappedSource = SendableDispatchSource(raw: rawSource)
                let wrappedTimer = SendableDispatchSource(raw: rawTimer)

                rawSource.setEventHandler {
                    finish(.ready)
                }
                rawTimer.setEventHandler {
                    finish(.timedOut)
                }
                // Resume continuation ONLY inside cancelHandler so libdispatch has fully
                // unregistered the kevent before the caller can close `fd`.
                rawSource.setCancelHandler {
                    wrappedTimer.cancel()
                    let finalOutcome = state.withLock { s -> WaitOutcome in
                        s.source = nil
                        s.timer = nil
                        return s.outcome ?? .cancelled
                    }
                    continuation.resume(returning: finalOutcome)
                }

                let nanos = Self.nanoseconds(from: timeout)
                rawTimer.schedule(deadline: .now() + .nanoseconds(nanos), leeway: .milliseconds(5))

                let wasEarlyCancelled = state.withLock { s -> Bool in
                    s.source = wrappedSource
                    s.timer = wrappedTimer
                    return s.earlyCancelled
                }

                rawTimer.resume()
                rawSource.resume()

                if wasEarlyCancelled {
                    finish(.cancelled)
                }
            }
        } onCancel: {
            finish(.cancelled)
        }
    }

    private static func nanoseconds(from duration: Duration) -> Int {
        let components = duration.components
        let secNanos = components.seconds.multipliedReportingOverflow(by: 1_000_000_000)
        if secNanos.overflow { return Int.max }
        let attoNanos = components.attoseconds / 1_000_000_000
        let total = secNanos.partialValue.addingReportingOverflow(attoNanos)
        if total.overflow || total.partialValue <= 0 {
            return total.overflow ? Int.max : 1
        }
        return Int(min(total.partialValue, Int64(Int.max)))
    }
}
