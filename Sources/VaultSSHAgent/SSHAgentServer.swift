#if os(macOS)
import Darwin
import Foundation
import Synchronization
import VaultBase
import VaultCore

public struct SSHAgentConfiguration: Sendable, Equatable {
    public let socketPath: String
    public let bitwardenCompatSocketPath: String?
    public let approvalTimeout: Duration
    public let maxConcurrentConnections: Int

    public init(
        socketPath: String = OpenVaultConstants.defaultSSHAgentSocketPath(),
        bitwardenCompatSocketPath: String? = OpenVaultConstants.defaultBitwardenSSHAgentSocketPath(),
        approvalTimeout: Duration = .seconds(30),
        maxConcurrentConnections: Int = 16
    ) {
        self.socketPath = socketPath
        self.bitwardenCompatSocketPath = bitwardenCompatSocketPath
        self.approvalTimeout = approvalTimeout
        self.maxConcurrentConnections = max(1, maxConcurrentConnections)
    }
}

/// Lightweight in-process macOS Unix-domain OpenSSH agent server (pure CryptoKit Ed25519 + ECDSA).
/// Conforms directly to `SSHAgentManaging`, owning socket lifecycle, approval cache, and Touch ID presence.
public actor SSHAgentServer: SSHAgentManaging {
    private struct ApprovalKey: Hashable, Sendable {
        let cipherID: String
        let hostScope: String
        let peerIdentity: String
        let operationScope: String
    }

    private enum ApprovalExpiration: Sendable {
        case until(ContinuousClock.Instant)
        case untilVaultLocks
    }

    public let configuration: SSHAgentConfiguration
    private let database: VaultDatabase
    private weak var engine: VaultEngine?
    private let authorizeUnlockedOverride: (@Sendable (String) async -> Bool)?
    private var approvalHandler: SSHApprovalHandler?

    private struct CachedPublicIdentity: Sendable {
        let record: SSHPublicIdentityRecord
        let wireBlob: Data
    }

    private var approvalPolicy: SSHApprovalPolicyPreference
    private var lastErrorMessage: String?
    private let acceptQueue = DispatchQueue(label: "dev.moooyo.openvault.ssh-agent.accept")
    private let ioQueue = DispatchQueue(label: "dev.moooyo.openvault.ssh-agent.io")

    private var listenFD: Int32 = -1
    private var didBindSocket = false
    private var acceptSource: (any DispatchSourceRead)?
    private var compatListenFD: Int32 = -1
    private var didBindCompatSocket = false
    private var compatAcceptSource: (any DispatchSourceRead)?
    private var bitwardenCompatEnabled = false
    private var bitwardenCompatConflict = false
    private var connections: [Int32: Task<Void, Never>] = [:]
    private var approvals: [ApprovalKey: ApprovalExpiration] = [:]
    private var promptInFlight = false
    private var promptWaiters: [CheckedContinuation<Void, Never>] = []
    private var didIndexEmptyVault = false
    /// In-memory cache of non-secret SSH public identities (private keys are NEVER cached).
    private var cachedPublicIdentities: [CachedPublicIdentity]?
    private var cachedIdentityByBlob: [Data: SSHPublicIdentityRecord] = [:]

    public var isRunning: Bool { listenFD >= 0 }
    public var isBitwardenCompatRunning: Bool { compatListenFD >= 0 }

    public init(
        configuration: SSHAgentConfiguration = SSHAgentConfiguration(),
        database: VaultDatabase,
        engine: VaultEngine,
        approvalPolicy: SSHApprovalPolicyPreference = .cache15Minutes,
        authorizeUnlockedOverride: (@Sendable (String) async -> Bool)? = nil,
        approvalHandler: SSHApprovalHandler? = nil
    ) {
        self.configuration = configuration
        self.database = database
        self.engine = engine
        self.approvalPolicy = approvalPolicy
        self.authorizeUnlockedOverride = authorizeUnlockedOverride
        self.approvalHandler = approvalHandler
    }

    isolated deinit {
        acceptSource?.cancel()
        acceptSource = nil
        compatAcceptSource?.cancel()
        compatAcceptSource = nil
        for (fd, task) in connections {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            task.cancel()
        }
        connections.removeAll()
        for waiter in promptWaiters {
            waiter.resume()
        }
        promptWaiters.removeAll()
        if didBindSocket {
            _ = Darwin.unlink(configuration.socketPath)
        }
        if didBindCompatSocket, let compatPath = configuration.bitwardenCompatSocketPath {
            _ = Darwin.unlink(compatPath)
        }
    }

    public func setApprovalHandler(_ handler: SSHApprovalHandler?) {
        self.approvalHandler = handler
    }

    // MARK: - SSHAgentManaging

    public func status(approvalPolicy: SSHApprovalPolicyPreference) async -> SSHAgentStatus {
        let running = isRunning
        let count: Int
        if let cachedPublicIdentities {
            count = cachedPublicIdentities.count
        } else {
            let loaded = (try? await database.loadLocalState().sshPublicIdentities) ?? []
            setCachedIdentities(loaded)
            count = loaded.count
        }
        return SSHAgentStatus(
            enabled: running,
            running: running,
            socketPath: configuration.socketPath,
            bitwardenCompatEnabled: bitwardenCompatEnabled,
            bitwardenCompatRunning: isBitwardenCompatRunning,
            bitwardenCompatSocketPath: configuration.bitwardenCompatSocketPath ?? "",
            bitwardenCompatConflict: bitwardenCompatConflict,
            identityCount: count,
            approvalPolicy: approvalPolicy,
            errorMessage: lastErrorMessage
        )
    }

    @discardableResult
    public func applyEnabled(
        _ enabled: Bool,
        bitwardenCompatEnabled: Bool = false,
        approvalPolicy: SSHApprovalPolicyPreference
    ) async throws -> SSHAgentStatus {
        self.approvalPolicy = approvalPolicy
        self.bitwardenCompatEnabled = bitwardenCompatEnabled
        if !enabled {
            await stop()
            lastErrorMessage = nil
            return await status(approvalPolicy: approvalPolicy)
        }
        do {
            try await start()
            if bitwardenCompatEnabled {
                startBitwardenCompatListenerIfAvailable()
            } else {
                stopBitwardenCompatListener()
            }
            if let engine, await engine.isUnlocked {
                let indexed = await Self.indexUnlockedIdentities(database: database, engine: engine)
                setCachedIdentities(indexed)
                didIndexEmptyVault = indexed.isEmpty
            } else {
                invalidatePublicIdentityCache()
            }
            lastErrorMessage = nil
            return await status(approvalPolicy: approvalPolicy)
        } catch {
            lastErrorMessage = error.localizedDescription
            throw error
        }
    }

    public func updateApprovalPolicy(_ policy: SSHApprovalPolicyPreference) async {
        approvalPolicy = policy
        if policy == .askEveryTime { approvals.removeAll() }
    }

    public func clearApprovals() async {
        approvals.removeAll()
        didIndexEmptyVault = false
        invalidatePublicIdentityCache()
    }

    public func stopForTeardown() async {
        await stop()
    }

    public func refreshPublicIdentities() async {
        didIndexEmptyVault = false
        guard let engine, await engine.isUnlocked else {
            invalidatePublicIdentityCache()
            return
        }
        let indexed = await Self.indexUnlockedIdentities(database: database, engine: engine)
        setCachedIdentities(indexed)
        didIndexEmptyVault = indexed.isEmpty
    }

    // MARK: - Socket Lifecycle

    public func start() async throws {
        guard listenFD < 0 else { return }
        let fd = try createListeningSocket(at: configuration.socketPath, restrictParentDirectoryPermissions: true)
        listenFD = fd
        didBindSocket = true
        acceptSource = makeAcceptSource(for: fd)
        acceptSource?.resume()
    }

    private func startBitwardenCompatListenerIfAvailable() {
        guard compatListenFD < 0 else {
            bitwardenCompatConflict = false
            return
        }
        guard let compatPath = configuration.bitwardenCompatSocketPath,
              !compatPath.isEmpty,
              compatPath != configuration.socketPath else {
            bitwardenCompatConflict = false
            return
        }

        switch Self.probeExistingSocketPath(compatPath) {
        case .activeListener, .occupiedByOther:
            // Respect any active listener (e.g. official Bitwarden Desktop) or non-socket file.
            bitwardenCompatConflict = true
            return
        case .absent, .staleRemovable:
            break
        }

        do {
            let fd = try createListeningSocket(at: compatPath, restrictParentDirectoryPermissions: false)
            compatListenFD = fd
            didBindCompatSocket = true
            bitwardenCompatConflict = false
            compatAcceptSource = makeAcceptSource(for: fd)
            compatAcceptSource?.resume()
        } catch {
            bitwardenCompatConflict = true
        }
    }

    private func stopBitwardenCompatListener() {
        let shouldUnlink = didBindCompatSocket
        didBindCompatSocket = false
        bitwardenCompatConflict = false
        let source = compatAcceptSource
        compatAcceptSource = nil
        compatListenFD = -1
        source?.cancel()
        if shouldUnlink, let compatPath = configuration.bitwardenCompatSocketPath {
            _ = Darwin.unlink(compatPath)
        }
    }

    private func makeAcceptSource(for fd: Int32) -> any DispatchSourceRead {
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: acceptQueue)
        source.setEventHandler { [weak self] in
            guard let self else { return }
            while true {
                var addr = sockaddr_un()
                var addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
                let clientFD = withUnsafeMutablePointer(to: &addr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.accept(fd, $0, &addrLen)
                    }
                }
                if clientFD < 0 { break }

                var one: Int32 = 1
                _ = setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
                _ = fcntl(clientFD, F_SETFD, FD_CLOEXEC)
                let flags = fcntl(clientFD, F_GETFL, 0)
                if flags >= 0 {
                    _ = fcntl(clientFD, F_SETFL, flags | O_NONBLOCK)
                }

                guard let peer = try? SSHPeerIdentity.inspectBasic(socketFD: clientFD) else {
                    Darwin.close(clientFD)
                    continue
                }
                Task { [weak self] in
                    guard let self else { Darwin.close(clientFD); return }
                    await self.acceptConnection(clientFD, peer: peer)
                }
            }
        }
        source.setCancelHandler { Darwin.close(fd) }
        return source
    }

    public func stop() async {
        stopBitwardenCompatListener()

        let shouldUnlink = didBindSocket
        didBindSocket = false
        let source = acceptSource
        acceptSource = nil
        listenFD = -1
        source?.cancel()

        let active = connections
        connections.removeAll()
        for (fd, task) in active {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            task.cancel()
        }
        for task in active.values { await task.value }

        approvals.removeAll()
        didIndexEmptyVault = false
        invalidatePublicIdentityCache()
        if shouldUnlink {
            _ = Darwin.unlink(configuration.socketPath)
        }
    }

    // MARK: - Public Identity Indexing (Never Decrypts Private Keys)

    @discardableResult
    public static func indexUnlockedIdentities(
        database: VaultDatabase,
        engine: VaultEngine
    ) async -> [SSHPublicIdentityRecord] {
        guard let userKey = try? await engine.copyUnlockedUserKeyForSSHAgent() else { return [] }
        defer { userKey.erase() }

        guard let sshCiphers = try? await database.ciphers(ofType: .sshKey) else { return [] }

        var indexed: [SSHPublicIdentityRecord] = []
        for cipher in sshCiphers where cipher.organizationId == nil && cipher.deletedDate == nil && cipher.archivedDate == nil {
            guard let pair = try? VaultCrypto.decryptSSHPublicKeyAndName(cipher, using: userKey),
                  let parsed = try? SSHKeyEncoding.parseAuthorizedPublicKey(pair.publicKey),
                  Self.isSupportedKeyType(parsed.keyType) else {
                continue
            }
            indexed.append(SSHPublicIdentityRecord(
                cipherID: cipher.id,
                itemName: pair.name,
                publicKeyBlobBase64: parsed.wireBlob.base64EncodedString(),
                revisionDate: BitwardenJSON.formatISO8601Date(cipher.revisionDate),
                reprompt: cipher.reprompt
            ))
        }
        indexed.sort { $0.itemName.localizedCaseInsensitiveCompare($1.itemName) == .orderedAscending }
        let snapshot = indexed
        let current = (try? await database.loadLocalState().sshPublicIdentities) ?? []
        if current != snapshot {
            _ = try? await database.mutateLocalState { $0.sshPublicIdentities = snapshot }
        }
        return snapshot
    }

    private static func isSupportedKeyType(_ type: String) -> Bool {
        type == "ssh-ed25519"
            || type == "ecdsa-sha2-nistp256"
            || type == "ecdsa-sha2-nistp384"
            || type == "ecdsa-sha2-nistp521"
    }

    private func setCachedIdentities(_ records: [SSHPublicIdentityRecord]) {
        var entries: [CachedPublicIdentity] = []
        var byBlob: [Data: SSHPublicIdentityRecord] = Dictionary(minimumCapacity: records.count)
        entries.reserveCapacity(records.count)
        for rec in records {
            guard let blob = Data(base64Encoded: rec.publicKeyBlobBase64) else { continue }
            entries.append(CachedPublicIdentity(record: rec, wireBlob: blob))
            byBlob[blob] = rec
        }
        cachedPublicIdentities = entries
        cachedIdentityByBlob = byBlob
    }

    private func invalidatePublicIdentityCache() {
        cachedPublicIdentities = nil
        cachedIdentityByBlob.removeAll(keepingCapacity: true)
    }

    private func loadCachedIdentities() async -> [CachedPublicIdentity] {
        if let cachedPublicIdentities, !cachedPublicIdentities.isEmpty || didIndexEmptyVault {
            return cachedPublicIdentities
        }
        let persisted = (try? await database.loadLocalState().sshPublicIdentities) ?? []
        if !persisted.isEmpty || didIndexEmptyVault {
            setCachedIdentities(persisted)
            return cachedPublicIdentities ?? []
        }
        guard let engine, await engine.isUnlocked else {
            return persisted.compactMap { rec in
                Data(base64Encoded: rec.publicKeyBlobBase64).map { CachedPublicIdentity(record: rec, wireBlob: $0) }
            }
        }
        let indexed = await Self.indexUnlockedIdentities(database: database, engine: engine)
        didIndexEmptyVault = indexed.isEmpty
        setCachedIdentities(indexed)
        return cachedPublicIdentities ?? []
    }

    // MARK: - Connection Loop (Non-Blocking kqueue DispatchSource I/O)

    private func acceptConnection(_ fd: Int32, peer: SSHPeerIdentity) {
        guard listenFD >= 0, connections.count < configuration.maxConcurrentConnections else {
            Darwin.close(fd)
            return
        }
        let queue = ioQueue
        connections[fd] = Task { [weak self] in
            await self?.serveConnection(fd: fd, peer: peer, queue: queue)
            await self?.unregisterConnection(fd)
            Darwin.close(fd)
        }
    }

    private func unregisterConnection(_ fd: Int32) {
        connections.removeValue(forKey: fd)
    }

    private nonisolated func serveConnection(fd: Int32, peer: SSHPeerIdentity, queue: DispatchQueue) async {
        var resolvedSignPeer: SSHPeerIdentity?
        var sessionBind = SSHSessionBindState()
        while !Task.isCancelled {
            guard let payload = await readFrameNonBlocking(fd: fd, queue: queue, timeoutSeconds: 60) else { break }
            let response: SSHAgentResponse
            if let req = try? SSHAgentProtocol.decodeRequestPayload(payload) {
                switch req {
                case .extensionRequest(let name, let contents) where name == SSHSessionBindState.extensionName:
                    response = sessionBind.apply(payload: contents) ? .success : .failure
                case .signRequest:
                    let signPeer: SSHPeerIdentity
                    if let existing = resolvedSignPeer {
                        signPeer = existing
                    } else {
                        let resolved = peer.resolvingCallingGUIApp()
                        resolvedSignPeer = resolved
                        signPeer = resolved
                    }
                    response = await handleRequest(req, peer: signPeer, sessionBind: sessionBind)
                default:
                    response = await handleRequest(req, peer: peer, sessionBind: sessionBind)
                }
            } else {
                response = .failure
            }
            guard let encoded = try? SSHAgentProtocol.encodeResponse(response),
                  await writeExactNonBlocking(fd: fd, data: encoded, queue: queue, timeoutSeconds: 15) else {
                break
            }
        }
    }

    private nonisolated func readFrameNonBlocking(
        fd: Int32,
        queue: DispatchQueue,
        timeoutSeconds: TimeInterval
    ) async -> Data? {
        let deadline = ContinuousClock.now + .seconds(timeoutSeconds)
        guard let header = await readExactNonBlocking(fd: fd, count: 4, queue: queue, deadline: deadline),
              let frameLen = try? SSHAgentProtocol.decodeFrameHeader(header) else {
            return nil
        }
        return await readExactNonBlocking(fd: fd, count: frameLen, queue: queue, deadline: deadline)
    }

    private nonisolated func readExactNonBlocking(
        fd: Int32,
        count: Int,
        queue: DispatchQueue,
        deadline: ContinuousClock.Instant
    ) async -> Data? {
        var buffer = Data(count: count)
        var total = 0
        while total < count {
            if Task.isCancelled { return nil }
            let n: Int = buffer.withUnsafeMutableBytes { raw in
                guard let base = raw.baseAddress else { return -2 }
                return Darwin.read(fd, base.advanced(by: total), count - total)
            }
            if n > 0 {
                total += n
                continue
            }
            if n == 0 { return nil }
            let err = errno
            if err == EINTR { continue }
            if err == EAGAIN || err == EWOULDBLOCK {
                let remaining = deadline - ContinuousClock.now
                let secs = Double(remaining.components.seconds) + Double(remaining.components.attoseconds) / 1e18
                guard secs > 0 else { return nil }
                guard await waitForSocketEvent(fd: fd, isRead: true, queue: queue, timeoutSeconds: secs) else {
                    return nil
                }
                continue
            }
            return nil
        }
        return buffer
    }

    private nonisolated func writeExactNonBlocking(
        fd: Int32,
        data: Data,
        queue: DispatchQueue,
        timeoutSeconds: TimeInterval
    ) async -> Bool {
        guard !data.isEmpty else { return true }
        let deadline = ContinuousClock.now + .seconds(timeoutSeconds)
        var total = 0
        let count = data.count
        while total < count {
            if Task.isCancelled { return false }
            let n: Int = data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return -2 }
                return Darwin.write(fd, base.advanced(by: total), count - total)
            }
            if n > 0 {
                total += n
                continue
            }
            let err = errno
            if n < 0 && err == EINTR { continue }
            if n < 0 && (err == EAGAIN || err == EWOULDBLOCK) {
                let remaining = deadline - ContinuousClock.now
                let secs = Double(remaining.components.seconds) + Double(remaining.components.attoseconds) / 1e18
                guard secs > 0 else { return false }
                guard await waitForSocketEvent(fd: fd, isRead: false, queue: queue, timeoutSeconds: secs) else {
                    return false
                }
                continue
            }
            return false
        }
        return true
    }

    private final class SocketWaitBox: @unchecked Sendable {
        var continuation: CheckedContinuation<Bool, Never>?
        var outcome: Bool?
        var cancelSource: (@Sendable () -> Void)?
        var timer: (any DispatchSourceTimer)?
    }

    private nonisolated func waitForSocketEvent(
        fd: Int32,
        isRead: Bool,
        queue: DispatchQueue,
        timeoutSeconds: TimeInterval
    ) async -> Bool {
        let state = Mutex<SocketWaitBox>(SocketWaitBox())

        let triggerCancel: @Sendable (Bool) -> Void = { ready in
            let (cancelFn, timer) = state.withLock { box -> ((@Sendable () -> Void)?, (any DispatchSourceTimer)?) in
                guard box.outcome == nil else { return (nil, nil) }
                box.outcome = ready
                let fn = box.cancelSource
                let t = box.timer
                box.timer = nil
                return (fn, t)
            }
            timer?.cancel()
            cancelFn?()
        }

        let finishFromCancelHandler: @Sendable () -> Void = {
            let (cont, result) = state.withLock { box -> (CheckedContinuation<Bool, Never>?, Bool) in
                let c = box.continuation
                box.continuation = nil
                box.cancelSource = nil
                let r = box.outcome ?? false
                return (c, r)
            }
            cont?.resume(returning: result)
        }

        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
                let alreadyCancelled = state.withLock { box -> Bool in
                    if Task.isCancelled { return true }
                    box.continuation = continuation
                    return false
                }
                if alreadyCancelled {
                    continuation.resume(returning: false)
                    return
                }

                let timer = DispatchSource.makeTimerSource(queue: queue)
                timer.schedule(deadline: .now() + max(0.01, timeoutSeconds))
                timer.setEventHandler { triggerCancel(false) }

                let cancelFn: @Sendable () -> Void
                let resumeSource: () -> Void

                if isRead {
                    let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
                    src.setEventHandler { triggerCancel(true) }
                    src.setCancelHandler { finishFromCancelHandler() }
                    cancelFn = { src.cancel() }
                    resumeSource = { src.resume() }
                } else {
                    let src = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
                    src.setEventHandler { triggerCancel(true) }
                    src.setCancelHandler { finishFromCancelHandler() }
                    cancelFn = { src.cancel() }
                    resumeSource = { src.resume() }
                }

                let shouldCancelImmediately = state.withLock { box -> Bool in
                    box.cancelSource = cancelFn
                    box.timer = timer
                    if box.outcome != nil || Task.isCancelled {
                        if box.outcome == nil { box.outcome = false }
                        box.timer = nil
                        return true
                    }
                    return false
                }

                if shouldCancelImmediately {
                    timer.cancel()
                    resumeSource()
                    cancelFn()
                } else {
                    timer.resume()
                    resumeSource()
                }
            }
        } onCancel: {
            triggerCancel(false)
        }
    }

    // MARK: - Protocol Handlers

    private func handleRequest(
        _ request: SSHAgentRequest,
        peer: SSHPeerIdentity,
        sessionBind: SSHSessionBindState
    ) async -> SSHAgentResponse {
        switch request {
        case .requestIdentities:
            let entries = await loadCachedIdentities()
            let identities = entries.map { SSHAgentIdentity(keyBlob: $0.wireBlob, comment: $0.record.itemName) }
            return .identitiesAnswer(identities)

        case .signRequest(let keyBlob, let data, _):
            return await handleSignRequest(keyBlob: keyBlob, data: data, peer: peer, sessionBind: sessionBind)

        case .extensionRequest:
            // Standard OpenSSH PROTOCOL.agent response for unsupported extensions.
            return .extensionFailure

        case .unsupported:
            return .failure
        }
    }

    private func acquirePromptSlot() async -> Bool {
        while promptInFlight {
            if Task.isCancelled { return false }
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                promptWaiters.append(continuation)
            }
        }
        if Task.isCancelled { return false }
        promptInFlight = true
        return true
    }

    private func releasePromptSlot() {
        promptInFlight = false
        if !promptWaiters.isEmpty {
            let next = promptWaiters.removeFirst()
            next.resume()
        }
    }

    private func handleSignRequest(
        keyBlob: Data,
        data: Data,
        peer: SSHPeerIdentity,
        sessionBind: SSHSessionBindState
    ) async -> SSHAgentResponse {
        guard let engine else { return .failure }
        _ = await loadCachedIdentities()

        guard let matched = cachedIdentityByBlob[keyBlob] else {
            return .failure
        }

        // Check live SQLite cipher reprompt flag as source of truth (never rely solely on cached index).
        let liveCipherReprompt = (try? await database.cipher(id: matched.cipherID))?.reprompt ?? matched.reprompt
        let requiresReprompt = liveCipherReprompt != 0

        let summary = SSHSignSummary.describe(data)
        let approvalKey = ApprovalKey(
            cipherID: matched.cipherID,
            hostScope: sessionBind.authorizationScopeKey,
            peerIdentity: peer.peerIdentityKey,
            operationScope: summary.cacheKey
        )
        let fingerprint = SSHPublicKey.sha256Fingerprint(for: keyBlob)
        let operationLabel = sessionBind.isForwarding ? "\(summary.label) (Forwarded)" : summary.label

        var ephemeralUserKey: SymmetricCryptoKey?
        defer { ephemeralUserKey?.erase() }
        var verifiedRepromptPassword: String?

        let wasInitiallyLocked = !(await engine.isUnlocked)
        let initiallyCached = !requiresReprompt && !wasInitiallyLocked && checkCachedApproval(for: approvalKey)
        if !initiallyCached {
            guard await acquirePromptSlot() else { return .failure }
            defer { releasePromptSlot() }

            // Re-check after acquiring slot: an earlier concurrent request for the same key/peer/host
            // may have just unlocked the vault and populated the approval cache.
            let wasLocked = !(await engine.isUnlocked)
            let isCachedNow = !requiresReprompt && !wasLocked && checkCachedApproval(for: approvalKey)
            if !isCachedNow {
                let reason = "Sign \(summary.label) for \(peer.displayName) using \"\(matched.itemName)\" (\(fingerprint))"
                if let handler = approvalHandler, authorizeUnlockedOverride == nil {
                    let algorithmLabel = Self.shortAlgorithmLabel(for: keyBlob)
                    let request = SSHApprovalRequest(
                        peer: peer,
                        keyName: matched.itemName,
                        keyAlgorithm: algorithmLabel,
                        fingerprint: fingerprint,
                        operationSummary: operationLabel,
                        isVaultLocked: wasLocked,
                        requiresReprompt: requiresReprompt,
                        defaultPolicy: requiresReprompt ? .askEveryTime : approvalPolicy
                    )
                    let decision = await authorizeWithPanelTimeout(handler: handler, request: request)
                    guard decision.approved else {
                        decision.unlockedUserKey?.erase()
                        return .failure
                    }
                    if let unlockedKey = decision.unlockedUserKey {
                        ephemeralUserKey = unlockedKey
                    }
                    verifiedRepromptPassword = decision.repromptPassword
                    if !requiresReprompt, await engine.isUnlocked {
                        recordCachedApproval(for: approvalKey, policy: decision.ttl)
                    }
                } else if requiresReprompt {
                    // Fail closed: reprompt-protected SSH keys require interactive Master Password verification.
                    return .failure
                } else if wasLocked {
                    guard await engine.isBiometricUnlockAvailable() else { return .failure }
                    guard let unwrapped = await authorizeLockedWithTimeout(engine: engine, reason: reason) else { return .failure }
                    ephemeralUserKey = unwrapped
                } else {
                    guard await authorizeUnlockedWithTimeout(reason: reason) else { return .failure }
                    if await engine.isUnlocked {
                        recordCachedApproval(for: approvalKey, policy: approvalPolicy)
                    }
                }
            }
        }

        let signingKey: SymmetricCryptoKey
        if let ephemeralUserKey {
            signingKey = ephemeralUserKey
        } else if let copy = try? await engine.copyUnlockedUserKeyForSSHAgent() {
            ephemeralUserKey = copy
            signingKey = copy
        } else {
            return .failure
        }

        guard let cipher = try? await database.cipher(id: matched.cipherID),
              cipher.organizationId == nil,
              cipher.type == .sshKey,
              cipher.deletedDate == nil,
              cipher.archivedDate == nil else {
            return .failure
        }
        if cipher.reprompt != 0 {
            guard let pw = verifiedRepromptPassword, !pw.isEmpty,
                  (try? await engine.verifyMasterPassword(pw)) == true else {
                return .failure
            }
        }
        guard let privBox = try? VaultCrypto.decryptSSHPrivateKey(cipher, using: signingKey) else {
            return .failure
        }
        defer { privBox.erase() }

        guard let parsedKey = try? privBox.withLiveBytes({ try SSHSigningKey.parse(privateKeyPEMBytes: $0) }),
              parsedKey.publicKey.wireBlob == keyBlob,
              let signature = try? parsedKey.sign(data) else {
            return .failure
        }
        return .signResponse(signature: signature)
    }

    private func checkCachedApproval(for key: ApprovalKey) -> Bool {
        guard let entry = approvals[key] else { return false }
        switch entry {
        case .until(let expiresAt):
            if expiresAt <= .now {
                approvals.removeValue(forKey: key)
                return false
            }
            return true
        case .untilVaultLocks:
            return true
        }
    }

    private func recordCachedApproval(for key: ApprovalKey, policy: SSHApprovalPolicyPreference) {
        switch policy {
        case .askEveryTime:
            break
        case .cache15Minutes, .cache30Minutes, .cache1Hour, .cache6Hours:
            if let seconds = policy.cacheDurationSeconds {
                approvals[key] = .until(ContinuousClock.now + .seconds(seconds))
            }
        case .untilVaultLocks:
            approvals[key] = .untilVaultLocks
        }
    }

    private func authorizeWithPanelTimeout(
        handler: @escaping SSHApprovalHandler,
        request: SSHApprovalRequest
    ) async -> SSHApprovalDecision {
        let timeout = configuration.approvalTimeout
        return await withTaskGroup(of: SSHApprovalDecision.self) { group in
            group.addTask { await handler(request) }
            group.addTask {
                try? await Task.sleep(for: timeout)
                return SSHApprovalDecision(approved: false)
            }
            let first = await group.next() ?? SSHApprovalDecision(approved: false)
            group.cancelAll()
            while let trailing = await group.next() {
                trailing.unlockedUserKey?.erase()
            }
            return first
        }
    }

    private static func shortAlgorithmLabel(for keyBlob: Data) -> String {
        var reader = SSHWireReader(data: keyBlob)
        let type = (try? reader.readString()) ?? ""
        switch type {
        case "ssh-ed25519": return "ed25519"
        case "ecdsa-sha2-nistp256": return "ecdsa-p256"
        case "ecdsa-sha2-nistp384": return "ecdsa-p384"
        case "ecdsa-sha2-nistp521": return "ecdsa-p521"
        default: return type.isEmpty ? "ssh" : type
        }
    }

    private func authorizeUnlockedWithTimeout(reason: String) async -> Bool {
        let timeout = configuration.approvalTimeout
        let override = authorizeUnlockedOverride
        return await withTaskGroup(of: Bool.self) { group in
            group.addTask {
                if let override { return await override(reason) }
                return await SSHDeviceOwnerAuth.evaluatePresence(reason: reason)
            }
            group.addTask {
                try? await Task.sleep(for: timeout)
                return false
            }
            let first = await group.next() ?? false
            group.cancelAll()
            return first
        }
    }

    private func authorizeLockedWithTimeout(engine: VaultEngine, reason: String) async -> SymmetricCryptoKey? {
        let timeout = configuration.approvalTimeout
        let keychain = engine.keychain
        return await withTaskGroup(of: SymmetricCryptoKey?.self) { group in
            group.addTask { try? await keychain.unlockWithBiometrics(reason: reason, fallbackTitle: nil) }
            group.addTask {
                try? await Task.sleep(for: timeout)
                return nil
            }
            let first = await group.next() ?? nil
            group.cancelAll()
            while let trailing = await group.next() { trailing?.erase() }
            return first
        }
    }

    // MARK: - Socket Setup

    private enum ExistingSocketPathState {
        case absent
        case staleRemovable
        case activeListener
        case occupiedByOther
    }

    private static func probeExistingSocketPath(_ path: String) -> ExistingSocketPathState {
        var st = stat()
        if Darwin.lstat(path, &st) != 0 {
            return errno == ENOENT ? .absent : .occupiedByOther
        }
        let fileType = st.st_mode & S_IFMT
        guard fileType == S_IFSOCK || fileType == S_IFLNK else {
            return .occupiedByOther
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathUTF8 = Array(path.utf8)
        guard pathUTF8.count < MemoryLayout.size(ofValue: addr.sun_path) else {
            return .occupiedByOther
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (i, byte) in pathUTF8.enumerated() { raw[i] = byte }
            raw[pathUTF8.count] = 0
        }

        let probeFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard probeFD >= 0 else { return .occupiedByOther }
        defer { Darwin.close(probeFD) }
        _ = fcntl(probeFD, F_SETFD, FD_CLOEXEC)
        let flags = fcntl(probeFD, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(probeFD, F_SETFL, flags | O_NONBLOCK) }

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(probeFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if rc == 0 {
            return .activeListener
        }
        switch errno {
        case EINPROGRESS, EAGAIN, EISCONN:
            return .activeListener
        case ECONNREFUSED, ENOENT, ENOTSOCK:
            return .staleRemovable
        default:
            return .occupiedByOther
        }
    }

    private func createListeningSocket(
        at path: String,
        restrictParentDirectoryPermissions: Bool
    ) throws -> Int32 {
        let dir = URL(fileURLWithPath: path).deletingLastPathComponent()
        if restrictParentDirectoryPermissions {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            _ = Darwin.chmod(dir.path, 0o700)
        } else {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathUTF8 = Array(path.utf8)
        guard pathUTF8.count < MemoryLayout.size(ofValue: addr.sun_path) else {
            throw SSHAgentError.socketPathTooLong(pathUTF8.count)
        }
        _ = Darwin.unlink(path)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SSHAgentError.socketSetupFailed("socket() failed (errno=\(errno))") }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)

        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (i, byte) in pathUTF8.enumerated() { raw[i] = byte }
            raw[pathUTF8.count] = 0
        }
        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindResult == 0 else {
            let err = errno
            Darwin.close(fd)
            throw SSHAgentError.socketSetupFailed("bind() failed (errno=\(err))")
        }
        guard Darwin.chmod(path, 0o600) == 0 else {
            let err = errno
            Darwin.close(fd)
            _ = Darwin.unlink(path)
            throw SSHAgentError.socketSetupFailed("chmod(0600) failed (errno=\(err))")
        }
        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            _ = Darwin.unlink(path)
            throw SSHAgentError.socketSetupFailed("listen() failed (errno=\(err))")
        }
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
        return fd
    }
}
#endif
