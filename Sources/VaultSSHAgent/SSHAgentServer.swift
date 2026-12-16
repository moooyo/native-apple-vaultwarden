#if os(macOS)
import Darwin
import Foundation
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

/// Lightweight, event-driven macOS Unix-domain OpenSSH agent server.
///
/// Serves read-only `REQUEST_IDENTITIES` and `SIGN_REQUEST` using `DispatchSource` (zero polling),
/// advertises cached public identities while locked, and gates signing behind system Touch ID.
public actor SSHAgentServer {
    public let configuration: SSHAgentConfiguration
    public let approvalCache: SSHApprovalCache

    private let fileStore: VaultFileStore
    private let keyring: VaultKeyring
    private let prompter: any SSHApprovalPrompter
    private let ephemeralRelockHandler: (@Sendable (_ accountID: String) async -> Void)?

    private var approvalPolicy: SSHApprovalPolicyPreference
    private let acceptQueue = DispatchQueue(label: "dev.moooyo.openvault.ssh-agent.accept")
    private let ioQueue = DispatchQueue(label: "dev.moooyo.openvault.ssh-agent.io", attributes: .concurrent)

    private var listenFD: Int32 = -1
    private var acceptSource: (any DispatchSourceRead)?
    private var activeConnections: Set<UUID> = []
    private var connectionTasks: [UUID: Task<Void, Never>] = [:]
    private var promptInFlight = false
    private var promptWaiters: [CheckedContinuation<Void, Never>] = []

    public var isRunning: Bool { listenFD >= 0 }
    public var activeConnectionCount: Int { activeConnections.count }

    public init(
        configuration: SSHAgentConfiguration,
        fileStore: VaultFileStore,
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

        for task in connectionTasks.values {
            task.cancel()
        }
        connectionTasks.removeAll()
        activeConnections.removeAll()

        await approvalCache.stopObserving()
        await approvalCache.clearAll()
        unlinkSocketIfOwned(at: configuration.socketPath)
    }

    // MARK: - Public Identity Indexing

    public func refreshUnlockedIdentities(accountID: String) async {
        _ = await Self.indexUnlockedIdentities(accountID: accountID, fileStore: fileStore, keyring: keyring)
    }

    @discardableResult
    public static func indexUnlockedIdentities(
        accountID: String,
        fileStore: VaultFileStore,
        keyring: VaultKeyring
    ) async -> [SSHPublicIdentityRecord] {
        guard await keyring.isUnlocked(accountID: accountID),
              let cache = try? await fileStore.loadVaultCache(accountID: accountID) else {
            return []
        }

        var indexed: [SSHPublicIdentityRecord] = []
        for cipher in cache.ciphers.values where cipher.organizationId == nil
            && cipher.type == .sshKey
            && cipher.deletedDate == nil
            && cipher.archivedDate == nil
        {
            guard let record = try? CipherRecordInput(accountID: accountID, response: cipher),
                  let detail = try? await keyring.decryptDetail(accountID: accountID, record: record),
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

    // MARK: - Connection Lifecycle

    private func acceptConnection(_ fd: Int32) {
        guard activeConnections.count < configuration.maxConcurrentConnections else {
            Darwin.close(fd)
            return
        }
        guard let peer = try? SSHPeerIdentity.inspect(socketFD: fd) else {
            Darwin.close(fd)
            return
        }

        let connID = UUID()
        activeConnections.insert(connID)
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
        connectionTasks.removeValue(forKey: id)
    }

    private nonisolated func serveConnection(fd: Int32, peer: SSHPeerIdentity, queue: DispatchQueue) async {
        // Set blocking mode with 30s read/write timeout on dedicated concurrent GCD I/O queue.
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)
        }
        var tv = timeval(tv_sec: 30, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        while !Task.isCancelled {
            guard let header = await readExact(fd: fd, count: 4, queue: queue),
                  let frameLen = try? SSHAgentProtocol.decodeFrameHeader(header),
                  let payload = await readExact(fd: fd, count: frameLen, queue: queue) else {
                break
            }
            let response: SSHAgentResponse
            if let req = try? SSHAgentProtocol.decodeRequestPayload(payload) {
                response = await handleRequest(req, peer: peer)
            } else {
                response = .failure
            }
            guard let encoded = try? SSHAgentProtocol.encodeResponse(response),
                  await writeExact(fd: fd, data: encoded, queue: queue) else {
                break
            }
        }
    }

    private nonisolated func readExact(fd: Int32, count: Int, queue: DispatchQueue) async -> Data? {
        await withCheckedContinuation { continuation in
            queue.async {
                var buffer = Data(count: count)
                var total = 0
                let ok: Bool = buffer.withUnsafeMutableBytes { raw in
                    guard let base = raw.baseAddress else { return false }
                    while total < count {
                        let n = Darwin.read(fd, base.advanced(by: total), count - total)
                        if n > 0 {
                            total += n
                        } else if n == 0 {
                            return false
                        } else if errno == EINTR {
                            continue
                        } else {
                            return false
                        }
                    }
                    return true
                }
                continuation.resume(returning: ok ? buffer : nil)
            }
        }
    }

    private nonisolated func writeExact(fd: Int32, data: Data, queue: DispatchQueue) async -> Bool {
        await withCheckedContinuation { continuation in
            queue.async {
                var total = 0
                let count = data.count
                let ok: Bool = data.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress else { return false }
                    while total < count {
                        let n = Darwin.write(fd, base.advanced(by: total), count - total)
                        if n > 0 {
                            total += n
                        } else if n < 0 && errno == EINTR {
                            continue
                        } else {
                            return false
                        }
                    }
                    return true
                }
                continuation.resume(returning: ok)
            }
        }
    }

    // MARK: - Protocol Handlers

    private func handleRequest(_ request: SSHAgentRequest, peer: SSHPeerIdentity) async -> SSHAgentResponse {
        switch request {
        case .requestIdentities:
            return await handleRequestIdentities()
        case .signRequest(let keyBlob, let data, let flags):
            return await handleSignRequest(keyBlob: keyBlob, data: data, flags: flags, peer: peer)
        case .unsupported:
            return .failure
        }
    }

    private func handleRequestIdentities() async -> SSHAgentResponse {
        guard let accountID = try? await fileStore.activeAccountID() else {
            return .identitiesAnswer([])
        }
        let records: [SSHPublicIdentityRecord]
        if await keyring.isUnlocked(accountID: accountID) {
            records = await Self.indexUnlockedIdentities(accountID: accountID, fileStore: fileStore, keyring: keyring)
        } else {
            records = (try? await fileStore.loadLocalState(accountID: accountID).sshPublicIdentities) ?? []
        }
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
        peer: SSHPeerIdentity
    ) async -> SSHAgentResponse {
        guard let accountID = try? await fileStore.activeAccountID() else {
            return .failure
        }
        let wasLocked = !(await keyring.isUnlocked(accountID: accountID))

        let records: [SSHPublicIdentityRecord]
        if wasLocked {
            records = (try? await fileStore.loadLocalState(accountID: accountID).sshPublicIdentities) ?? []
        } else {
            records = await Self.indexUnlockedIdentities(accountID: accountID, fileStore: fileStore, keyring: keyring)
        }

        let targetB64 = keyBlob.base64EncodedString()
        guard let matched = records.first(where: { $0.publicKeyBlobBase64 == targetB64 }) else {
            return .failure
        }

        let fingerprint = SSHPublicKey(keyType: "", wireBlob: keyBlob).sha256Fingerprint
        let cachedApproval: Bool
        if !wasLocked && approvalPolicy != .askEveryTime {
            cachedApproval = await approvalCache.isApproved(accountID: accountID, cipherID: matched.cipherID, peer: peer)
        } else {
            cachedApproval = false
        }
        let approved: Bool
        if cachedApproval {
            approved = true
        } else {
            let decision = await requestApprovalSerialized(
                SSHApprovalRequest(
                    accountID: accountID,
                    cipherID: matched.cipherID,
                    itemName: matched.itemName,
                    publicKeyFingerprint: fingerprint,
                    peer: peer,
                    isVaultLocked: wasLocked,
                    deadline: .now + configuration.approvalTimeout
                )
            )
            switch decision {
            case .denied:
                approved = false
            case .approved(let requestedDuration):
                approved = true
                let effective = clampDuration(requestedDuration, to: approvalPolicy)
                if !wasLocked && effective != .once {
                    await approvalCache.recordApproval(
                        accountID: accountID,
                        cipherID: matched.cipherID,
                        peer: peer,
                        duration: effective
                    )
                }
            }
        }

        guard approved else { return .failure }
        defer {
            if wasLocked, let relock = ephemeralRelockHandler {
                Task { await relock(accountID) }
            }
        }

        guard await keyring.isUnlocked(accountID: accountID),
              let cache = try? await fileStore.loadVaultCache(accountID: accountID),
              let cipher = cache.ciphers[matched.cipherID],
              cipher.organizationId == nil,
              cipher.type == .sshKey,
              cipher.deletedDate == nil,
              cipher.archivedDate == nil,
              let record = try? CipherRecordInput(accountID: accountID, response: cipher),
              let detail = try? await keyring.decryptDetail(accountID: accountID, record: record),
              let pem = detail.sshKey?.privateKey,
              let signingKey = try? SSHSigningKey.parse(privateKeyPEM: pem),
              signingKey.publicKey.wireBlob == keyBlob,
              let signature = try? signingKey.sign(data, flags: flags) else {
            return .failure
        }
        return .signResponse(signature: signature)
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

    private func requestApprovalSerialized(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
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
        return await prompter.requestApproval(request)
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
