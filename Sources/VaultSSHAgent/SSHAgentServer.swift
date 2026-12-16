#if os(macOS)
import Darwin
import Foundation
import os
import VaultAutoFillEngine
import VaultCore
import VaultPrimitives

public struct SSHAgentConfiguration: Sendable, Equatable {
    public let socketPath: String
    public let approvalTimeout: Duration
    public let maxConcurrentConnections: Int

    public init(
        socketPath: String,
        approvalTimeout: Duration = .seconds(30),
        maxConcurrentConnections: Int = 16
    ) {
        self.socketPath = socketPath
        self.approvalTimeout = approvalTimeout
        self.maxConcurrentConnections = max(1, maxConcurrentConnections)
    }
}

/// Lightweight, non-blocking event-driven macOS Unix-domain OpenSSH agent server.
///
/// - Uses `DispatchSource` non-blocking I/O for both accept and per-connection reads,
///   plus `Darwin.shutdown(fd, SHUT_RDWR)` on `stop()` for instant (<1ms) teardown.
/// - Caches public identities in memory (invalidated on SQLite revision bump or explicit refresh).
/// - Supports `REQUEST_IDENTITIES`, `SIGN_REQUEST` (Ed25519, ECDSA, RSA `rsa-sha2-256`/`512`),
///   and `SSH_AGENTC_EXTENSION` (`session-bind@openssh.com`) with destination-aware approval
///   prompts and enforced 30-second approval deadlines.
public actor SSHAgentServer {
    public let configuration: SSHAgentConfiguration
    public let approvalCache: SSHApprovalCache

    private let fileStore: VaultSQLiteStore
    private let keyring: VaultKeyring
    private let prompter: any SSHApprovalPrompter
    private let ephemeralRelockHandler: (@Sendable (_ accountID: String) async -> Void)?

    private var approvalPolicy: SSHApprovalPolicyPreference
    private let acceptQueue = DispatchQueue(label: "dev.moooyo.openvault.ssh-agent.accept")
    private let ioQueue = DispatchQueue(label: "dev.moooyo.openvault.ssh-agent.io", attributes: .concurrent)

    private var listenFD: Int32 = -1
    private var acceptSource: (any DispatchSourceRead)?
    private var activeConnections: Set<UUID> = []
    private var activeClientFDs: [UUID: Int32] = [:]
    private var connectionTasks: [UUID: Task<Void, Never>] = [:]
    private var promptInFlight = false
    private var promptWaiters: [CheckedContinuation<Void, Never>] = []

    // In-memory public-key cache invalidated on SQLite revision bump or explicit refresh.
    private var cachedIdentities: (accountID: String, revision: String?, records: [SSHPublicIdentityRecord])?

    public var isRunning: Bool { listenFD >= 0 }
    public var activeConnectionCount: Int { activeConnections.count }

    public init(
        configuration: SSHAgentConfiguration,
        fileStore: VaultSQLiteStore,
        keyring: VaultKeyring,
        prompter: any SSHApprovalPrompter,
        approvalPolicy: SSHApprovalPolicyPreference = .cache15Minutes,
        approvalCache: SSHApprovalCache = SSHApprovalCache(),
        ephemeralRelockHandler: (@Sendable (_ accountID: String) async -> Void)? = nil
    ) {
        self.configuration = configuration
        self.fileStore = fileStore
        self.keyring = keyring
        self.prompter = prompter
        self.approvalPolicy = approvalPolicy
        self.approvalCache = approvalCache
        self.ephemeralRelockHandler = ephemeralRelockHandler
    }

    public func setApprovalPolicy(_ policy: SSHApprovalPolicyPreference) async {
        approvalPolicy = policy
        if policy == .askEveryTime {
            await approvalCache.clearAll()
        }
    }

    public func invalidateIdentityCache() {
        cachedIdentities = nil
    }

    public func start() async throws {
        guard listenFD < 0 else { return }

        await approvalCache.subscribe(to: keyring)
        let fd = try createListeningSocket(at: configuration.socketPath)
        listenFD = fd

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
                if clientFD < 0 {
                    if errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR { break }
                    break
                }
                var one: Int32 = 1
                _ = setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
                _ = fcntl(clientFD, F_SETFD, FD_CLOEXEC)
                let flags = fcntl(clientFD, F_GETFL, 0)
                if flags >= 0 {
                    _ = fcntl(clientFD, F_SETFL, flags | O_NONBLOCK)
                }
                Task { [weak self] in
                    await self?.acceptConnection(clientFD)
                }
            }
        }
        source.setCancelHandler {
            Darwin.close(fd)
        }
        acceptSource = source
        source.resume()
    }

    public func stop() async {
        let source = acceptSource
        acceptSource = nil
        listenFD = -1
        source?.cancel()

        // Force instant wake-up of all connected peers before cancelling tasks.
        for fd in activeClientFDs.values {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
        }
        activeClientFDs.removeAll()

        for task in connectionTasks.values {
            task.cancel()
        }
        connectionTasks.removeAll()
        activeConnections.removeAll()
        cachedIdentities = nil

        await approvalCache.stopObserving()
        await approvalCache.clearAll()
        unlinkSocketIfOwned(at: configuration.socketPath)
    }

    // MARK: - Public Identity Indexing & Cache

    public func refreshUnlockedIdentities(accountID: String) async {
        let indexed = await Self.indexUnlockedIdentities(accountID: accountID, fileStore: fileStore, keyring: keyring)
        let rev = (try? await fileStore.loadSyncMetadata(accountID: accountID).syncState.lastRevisionDate) ?? nil
        cachedIdentities = (accountID, rev, indexed)
    }

    @discardableResult
    public static func indexUnlockedIdentities(
        accountID: String,
        fileStore: VaultSQLiteStore,
        keyring: VaultKeyring
    ) async -> [SSHPublicIdentityRecord] {
        guard await keyring.isUnlocked(accountID: accountID),
              let sshCiphers = try? await fileStore.ciphers(accountID: accountID, type: .sshKey) else {
            return []
        }

        var indexed: [SSHPublicIdentityRecord] = []
        for cipher in sshCiphers where cipher.organizationId == nil
            && cipher.deletedDate == nil
            && cipher.archivedDate == nil
        {
            guard let detail = try? await keyring.decryptDetail(accountID: accountID, cipher: cipher),
                  let pubLine = detail.sshKey?.publicKey,
                  let parsed = try? SSHKeyEncoding.parseAuthorizedPublicKey(pubLine) else {
                continue
            }
            let itemName = detail.name.trimmingCharacters(in: .whitespacesAndNewlines)
            indexed.append(
                SSHPublicIdentityRecord(
                    cipherID: cipher.id,
                    itemName: itemName.isEmpty ? "SSH Key" : itemName,
                    publicKeyBlobBase64: parsed.wireBlob.base64EncodedString(),
                    revisionDate: BitwardenJSON.formatISO8601Date(cipher.revisionDate)
                )
            )
        }
        indexed.sort { $0.itemName.localizedCaseInsensitiveCompare($1.itemName) == .orderedAscending }
        _ = try? await fileStore.mutateLocalState(accountID: accountID) { state in
            state.sshPublicIdentities = indexed
        }
        return indexed
    }

    private func loadCachedIdentities(accountID: String, isUnlocked: Bool) async -> [SSHPublicIdentityRecord] {
        let rev = (try? await fileStore.loadSyncMetadata(accountID: accountID).syncState.lastRevisionDate) ?? nil
        if let cached = cachedIdentities,
           cached.accountID == accountID,
           cached.revision == rev,
           !cached.records.isEmpty {
            return cached.records
        }

        let records: [SSHPublicIdentityRecord]
        if isUnlocked {
            records = await Self.indexUnlockedIdentities(accountID: accountID, fileStore: fileStore, keyring: keyring)
        } else {
            records = (try? await fileStore.loadLocalState(accountID: accountID).sshPublicIdentities) ?? []
        }
        cachedIdentities = (accountID, rev, records)
        return records
    }

    // MARK: - Non-Blocking Connection Lifecycle

    private func acceptConnection(_ fd: Int32) {
        guard listenFD >= 0, activeConnections.count < configuration.maxConcurrentConnections else {
            Darwin.close(fd)
            return
        }
        guard let peer = try? SSHPeerIdentity.inspect(socketFD: fd) else {
            Darwin.close(fd)
            return
        }

        let connID = UUID()
        activeConnections.insert(connID)
        activeClientFDs[connID] = fd
        let queue = ioQueue
        let task = Task { [weak self] in
            defer {
                Darwin.close(fd)
                Task { [weak self] in
                    await self?.finishConnection(connID)
                }
            }
            await self?.serveConnection(fd: fd, peer: peer, queue: queue)
        }
        connectionTasks[connID] = task
    }

    private func finishConnection(_ id: UUID) {
        activeConnections.remove(id)
        activeClientFDs.removeValue(forKey: id)
        connectionTasks.removeValue(forKey: id)
    }

    private nonisolated func serveConnection(fd: Int32, peer: SSHPeerIdentity, queue: DispatchQueue) async {
        var sessionBindings: [SSHSessionBinding] = []

        while !Task.isCancelled {
            guard let header = await readExactNonBlocking(fd: fd, count: 4, queue: queue),
                  let frameLen = try? SSHAgentProtocol.decodeFrameHeader(header),
                  let payload = await readExactNonBlocking(fd: fd, count: frameLen, queue: queue) else {
                break
            }
            let response: SSHAgentResponse
            if let req = try? SSHAgentProtocol.decodeRequestPayload(payload) {
                switch req {
                case .extensionRequest(let name, let contents):
                    if name == "session-bind@openssh.com" {
                        if let binding = try? SSHSessionBinding.parseAndVerify(contents: contents) {
                            sessionBindings.append(binding)
                            response = .success
                        } else {
                            response = .failure
                        }
                    } else {
                        response = .extensionFailure
                    }
                default:
                    response = await handleRequest(req, peer: peer, sessionBindings: sessionBindings)
                }
            } else {
                response = .failure
            }
            guard let encoded = try? SSHAgentProtocol.encodeResponse(response),
                  await writeExactNonBlocking(fd: fd, data: encoded, queue: queue) else {
                break
            }
        }
    }

    private nonisolated func readExactNonBlocking(fd: Int32, count: Int, queue: DispatchQueue) async -> Data? {
        guard count > 0 else { return Data() }
        var buffer = Data(count: count)
        var total = 0

        while total < count && !Task.isCancelled {
            let chunkResult: Int = buffer.withUnsafeMutableBytes { raw in
                guard let base = raw.baseAddress else { return -2 }
                return Darwin.read(fd, base.advanced(by: total), count - total)
            }
            if chunkResult > 0 {
                total += chunkResult
                continue
            }
            if chunkResult == 0 {
                return nil
            }
            let err = errno
            if err == EINTR { continue }
            if err != EAGAIN && err != EWOULDBLOCK {
                return nil
            }
            // Wait event-driven via DispatchSourceRead without blocking any thread.
            let ready = await waitForSocketEvent(fd: fd, isWrite: false, queue: queue)
            if !ready { return nil }
        }
        return total == count ? buffer : nil
    }

    private nonisolated func writeExactNonBlocking(fd: Int32, data: Data, queue: DispatchQueue) async -> Bool {
        var total = 0
        let count = data.count

        while total < count && !Task.isCancelled {
            let written: Int = data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return -2 }
                return Darwin.write(fd, base.advanced(by: total), count - total)
            }
            if written > 0 {
                total += written
                continue
            }
            let err = errno
            if err == EINTR { continue }
            if err != EAGAIN && err != EWOULDBLOCK {
                return false
            }
            let ready = await waitForSocketEvent(fd: fd, isWrite: true, queue: queue)
            if !ready { return false }
        }
        return total == count
    }

    private nonisolated func waitForSocketEvent(fd: Int32, isWrite: Bool, queue: DispatchQueue) async -> Bool {
        final class SourceWaiter: @unchecked Sendable {
            private let lock = NSLock()
            private var resumed = false
            private var source: (any DispatchSourceProtocol)?
            private var continuation: CheckedContinuation<Bool, Never>?

            func start(
                fd: Int32,
                isWrite: Bool,
                queue: DispatchQueue,
                continuation: CheckedContinuation<Bool, Never>
            ) {
                let alreadyCancelled: Bool = lock.withLock {
                    if resumed { return true }
                    self.continuation = continuation
                    return false
                }
                if alreadyCancelled {
                    continuation.resume(returning: false)
                    return
                }

                let src: any DispatchSourceProtocol
                if isWrite {
                    src = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
                } else {
                    src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
                }
                src.setEventHandler { [weak self] in
                    self?.complete(with: true)
                }
                src.setCancelHandler { [weak self] in
                    self?.complete(with: false)
                }
                let cancelledDuringSetup: Bool = lock.withLock {
                    if resumed { return true }
                    self.source = src
                    return false
                }
                // Always resume before cancelling so libdispatch never traps on dealloc of a suspended source.
                src.resume()
                if cancelledDuringSetup {
                    src.cancel()
                }
            }

            func cancel() {
                complete(with: false)
            }

            private func complete(with value: Bool) {
                let (cont, src): (CheckedContinuation<Bool, Never>?, (any DispatchSourceProtocol)?) = lock.withLock {
                    guard !resumed else { return (nil, nil) }
                    resumed = true
                    let c = continuation
                    let s = source
                    continuation = nil
                    source = nil
                    return (c, s)
                }
                src?.cancel()
                cont?.resume(returning: value)
            }
        }

        let waiter = SourceWaiter()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                waiter.start(fd: fd, isWrite: isWrite, queue: queue, continuation: continuation)
            }
        } onCancel: {
            waiter.cancel()
        }
    }

    // MARK: - Protocol Handlers

    private func handleRequest(
        _ request: SSHAgentRequest,
        peer: SSHPeerIdentity,
        sessionBindings: [SSHSessionBinding]
    ) async -> SSHAgentResponse {
        switch request {
        case .requestIdentities:
            return await handleRequestIdentities()
        case .signRequest(let keyBlob, let data, let flags):
            return await handleSignRequest(
                keyBlob: keyBlob,
                data: data,
                flags: flags,
                peer: peer,
                sessionBindings: sessionBindings
            )
        case .extensionRequest:
            return .extensionFailure
        case .unsupported:
            return .failure
        }
    }

    private func handleRequestIdentities() async -> SSHAgentResponse {
        guard let accountID = try? await fileStore.activeAccountID() else {
            return .identitiesAnswer([])
        }
        let unlocked = await keyring.isUnlocked(accountID: accountID)
        let records = await loadCachedIdentities(accountID: accountID, isUnlocked: unlocked)
        let identities: [SSHAgentIdentity] = records.compactMap { rec in
            guard let blob = Data(base64Encoded: rec.publicKeyBlobBase64) else { return nil }
            return SSHAgentIdentity(keyBlob: blob, comment: rec.itemName)
        }
        return .identitiesAnswer(identities)
    }

    private func handleSignRequest(
        keyBlob: Data,
        data: Data,
        flags: UInt32,
        peer: SSHPeerIdentity,
        sessionBindings: [SSHSessionBinding]
    ) async -> SSHAgentResponse {
        guard let accountID = try? await fileStore.activeAccountID() else {
            return .failure
        }
        let wasLocked = !(await keyring.isUnlocked(accountID: accountID))
        let records = await loadCachedIdentities(accountID: accountID, isUnlocked: !wasLocked)

        let targetB64 = keyBlob.base64EncodedString()
        guard let matched = records.first(where: { $0.publicKeyBlobBase64 == targetB64 }) else {
            return .failure
        }

        let signContext = SSHSignContext.parse(signData: data, sessionBindings: sessionBindings)
        let destinationKey = signContext.destinationCacheKey
        let fingerprint = SSHPublicKey(keyType: "", wireBlob: keyBlob).sha256Fingerprint

        let cachedApproval: Bool
        if !wasLocked && approvalPolicy != .askEveryTime {
            cachedApproval = await approvalCache.isApproved(
                accountID: accountID,
                cipherID: matched.cipherID,
                peer: peer,
                destinationKey: destinationKey
            )
        } else {
            cachedApproval = false
        }

        let approved: Bool
        var ephemeralUserKey: SymmetricCryptoKey?
        defer { ephemeralUserKey?.erase() }

        if cachedApproval {
            approved = true
        } else {
            let decision = await requestApprovalSerializedWithDeadline(
                SSHApprovalRequest(
                    accountID: accountID,
                    cipherID: matched.cipherID,
                    itemName: matched.itemName,
                    publicKeyFingerprint: fingerprint,
                    peer: peer,
                    signContext: signContext,
                    isVaultLocked: wasLocked,
                    deadline: .now + configuration.approvalTimeout
                )
            )
            switch decision {
            case .denied:
                approved = false
            case .approvedWithEphemeralKey(let key):
                approved = true
                ephemeralUserKey = key
            case .approved(let requestedDuration):
                approved = true
                let effective = clampDuration(requestedDuration, to: approvalPolicy)
                if !wasLocked && effective != .once {
                    await approvalCache.recordApproval(
                        accountID: accountID,
                        cipherID: matched.cipherID,
                        peer: peer,
                        destinationKey: destinationKey,
                        duration: effective
                    )
                }
            }
        }

        let response: SSHAgentResponse
        if approved {
            let signingKeyring: VaultKeyring
            let ownsEphemeralKeyring: Bool
            if let ephemeralUserKey {
                let tempKeyring = VaultKeyring()
                if (try? await tempKeyring.unlock(accountID: accountID, userKey: ephemeralUserKey)) != nil {
                    signingKeyring = tempKeyring
                    ownsEphemeralKeyring = true
                } else {
                    await tempKeyring.lockAll()
                    signingKeyring = keyring
                    ownsEphemeralKeyring = false
                }
            } else {
                signingKeyring = keyring
                ownsEphemeralKeyring = false
            }

            if await signingKeyring.isUnlocked(accountID: accountID),
               let cipher = try? await fileStore.cipher(accountID: accountID, id: matched.cipherID),
               cipher.organizationId == nil,
               cipher.type == .sshKey,
               cipher.deletedDate == nil,
               cipher.archivedDate == nil,
               let detail = try? await signingKeyring.decryptDetail(accountID: accountID, cipher: cipher),
               let pem = detail.sshKey?.privateKey,
               let signingKey = try? SSHSigningKey.parse(privateKeyPEM: pem),
               signingKey.publicKey.wireBlob == keyBlob,
               let signature = try? signingKey.sign(data, flags: flags) {
                response = .signResponse(signature: signature)
            } else {
                response = .failure
            }

            if ownsEphemeralKeyring {
                await signingKeyring.lockAll()
                await fileStore.closeConnection()
            }
        } else {
            response = .failure
        }

        // Relock synchronously on BOTH approved and denied/timed-out paths whenever the vault
        // started locked and an ephemeral single-use key wasn't used, so a late-completing
        // prompter can NEVER leave the shared keyring or host VaultSession unlocked.
        if wasLocked && ephemeralUserKey == nil {
            if await keyring.isUnlocked(accountID: accountID) {
                if let relock = ephemeralRelockHandler {
                    await relock(accountID)
                } else {
                    await keyring.lock(accountID: accountID)
                }
            }
            await fileStore.closeConnection()
        }
        return response
    }

    private func clampDuration(
        _ requested: SSHApprovalDuration,
        to policy: SSHApprovalPolicyPreference
    ) -> SSHApprovalDuration {
        switch policy {
        case .askEveryTime:
            return .once
        case .cache15Minutes:
            switch requested {
            case .once: return .once
            case .minutes(let m): return .minutes(min(max(1, m), 15))
            case .untilLock: return .minutes(15)
            }
        case .untilVaultLocks:
            return requested
        }
    }

    /// Serializes concurrent biometric prompts AND enforces `configuration.approvalTimeout` (default 30s)
    /// so a hung or dismissed dialog never deadlocks the agent.
    private func requestApprovalSerializedWithDeadline(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
        while promptInFlight {
            await withCheckedContinuation { continuation in
                promptWaiters.append(continuation)
            }
        }
        promptInFlight = true
        defer {
            promptInFlight = false
            if !promptWaiters.isEmpty {
                let next = promptWaiters.removeFirst()
                next.resume()
            }
        }

        let prompter = self.prompter
        let timeout = configuration.approvalTimeout
        return await withTaskGroup(of: SSHApprovalDecision.self) { group in
            group.addTask {
                await prompter.requestApproval(request)
            }
            group.addTask {
                try? await Task.sleep(for: timeout)
                return .denied
            }
            let first = await group.next() ?? .denied
            group.cancelAll()
            // Drain and erase any ephemeral key produced by a trailing cancelled prompter task.
            for await trailing in group {
                trailing.eraseEphemeralKeyIfNeeded()
            }
            return first
        }
    }

    // MARK: - Socket Setup

    private func createListeningSocket(at path: String) throws -> Int32 {
        let dir = URL(fileURLWithPath: path).deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        let pathUTF8 = Array(path.utf8)
        guard pathUTF8.count < maxLen else {
            throw SSHAgentError.socketPathTooLong(pathUTF8.count)
        }

        unlinkSocketIfOwned(at: path)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw SSHAgentError.socketSetupFailed("socket() failed (errno=\(errno))")
        }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }

        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (i, byte) in pathUTF8.enumerated() {
                raw[i] = byte
            }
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
            throw SSHAgentError.socketSetupFailed("bind(\(path)) failed (errno=\(err))")
        }
        _ = Darwin.chmod(path, 0o600)

        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            Darwin.unlink(path)
            throw SSHAgentError.socketSetupFailed("listen() failed (errno=\(err))")
        }
        return fd
    }

    private func unlinkSocketIfOwned(at path: String) {
        var st = stat()
        if Darwin.lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFSOCK {
            _ = Darwin.unlink(path)
        }
    }
}
#endif
