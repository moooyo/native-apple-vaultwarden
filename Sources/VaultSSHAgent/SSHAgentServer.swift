#if os(macOS)
import Darwin
import Foundation
import VaultBase
import VaultCore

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

/// Lightweight in-process macOS Unix-domain OpenSSH agent server (pure CryptoKit Ed25519 + ECDSA).
public actor SSHAgentServer {
    private static let maxSessionBindingsPerConnection = 16

    public let configuration: SSHAgentConfiguration
    public let approvalCache: SSHApprovalCache

    private let database: VaultDatabase
    private let engine: VaultEngine
    private let prompter: any SSHApprovalPrompter

    private var approvalPolicy: SSHApprovalPolicyPreference
    private let acceptQueue = DispatchQueue(label: "dev.moooyo.openvault.ssh-agent.accept")
    private let ioQueue = DispatchQueue(label: "dev.moooyo.openvault.ssh-agent.io", attributes: .concurrent)

    private var listenFD: Int32 = -1
    private var acceptSource: (any DispatchSourceRead)?
    private var boundSocketIdentity: (dev: dev_t, ino: ino_t)?
    private var activeConnections: Set<UUID> = []
    private var activeClientFDs: [UUID: Int32] = [:]
    private var connectionTasks: [UUID: Task<Void, Never>] = [:]
    private var promptInFlight = false
    private var promptWaiters: [CheckedContinuation<Void, Never>] = []

    private var cachedIdentities: (revision: String?, unlocked: Bool, records: [SSHPublicIdentityRecord])?

    public var isRunning: Bool { listenFD >= 0 }
    public var activeConnectionCount: Int { activeConnections.count }

    public init(
        configuration: SSHAgentConfiguration,
        database: VaultDatabase,
        engine: VaultEngine,
        prompter: any SSHApprovalPrompter,
        approvalPolicy: SSHApprovalPolicyPreference = .cache15Minutes,
        approvalCache: SSHApprovalCache = SSHApprovalCache()
    ) {
        self.configuration = configuration
        self.database = database
        self.engine = engine
        self.prompter = prompter
        self.approvalPolicy = approvalPolicy
        self.approvalCache = approvalCache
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

        let (fd, identity) = try createListeningSocket(at: configuration.socketPath)
        listenFD = fd
        boundSocketIdentity = identity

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
                let clientFlags = fcntl(clientFD, F_GETFL, 0)
                if clientFlags >= 0 && (clientFlags & O_NONBLOCK) != 0 {
                    _ = fcntl(clientFD, F_SETFL, clientFlags & ~O_NONBLOCK)
                }

                var rcvTimeout = timeval(tv_sec: 60, tv_usec: 0)
                var sndTimeout = timeval(tv_sec: 15, tv_usec: 0)
                _ = setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, &rcvTimeout, socklen_t(MemoryLayout<timeval>.size))
                _ = setsockopt(clientFD, SOL_SOCKET, SO_SNDTIMEO, &sndTimeout, socklen_t(MemoryLayout<timeval>.size))

                guard let peer = try? SSHPeerIdentity.inspect(socketFD: clientFD) else {
                    Darwin.close(clientFD)
                    continue
                }
                Task { [weak self] in
                    guard let self else {
                        Darwin.close(clientFD)
                        return
                    }
                    await self.acceptConnection(clientFD, peer: peer)
                }
            }
        }
        source.setCancelHandler { Darwin.close(fd) }
        acceptSource = source
        source.resume()
    }

    public func stop() async {
        let source = acceptSource
        acceptSource = nil
        listenFD = -1
        source?.cancel()

        let fdsToWake = Array(activeClientFDs.values)
        activeClientFDs.removeAll()
        for fd in fdsToWake {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
        }

        let tasks = Array(connectionTasks.values)
        connectionTasks.removeAll()
        activeConnections.removeAll()
        for task in tasks { task.cancel() }
        for task in tasks { await task.value }

        cachedIdentities = nil
        await approvalCache.clearAll()
        unlinkSocketIfOwned(at: configuration.socketPath, expectedIdentity: boundSocketIdentity)
        boundSocketIdentity = nil
    }

    // MARK: - Public Identity Indexing & Cache

    public func refreshUnlockedIdentities() async {
        let indexed = await Self.indexUnlockedIdentities(database: database, engine: engine)
        let rev = (try? await database.loadAccount()?.lastRevisionDate) ?? nil
        cachedIdentities = (rev, true, indexed)
    }

    @discardableResult
    public static func indexUnlockedIdentities(
        database: VaultDatabase,
        engine: VaultEngine
    ) async -> [SSHPublicIdentityRecord] {
        guard let userKey = try? await engine.copyUnlockedUserKeyForSSHAgent() else {
            return []
        }
        defer { userKey.erase() }

        guard let sshCiphers = try? await database.ciphers(ofType: .sshKey) else {
            return []
        }

        var indexed: [SSHPublicIdentityRecord] = []
        for cipher in sshCiphers where cipher.organizationId == nil
            && cipher.deletedDate == nil
            && cipher.archivedDate == nil
        {
            guard let detail = try? VaultCrypto.decryptCipher(cipher, using: userKey),
                  let pubLine = detail.sshKey?.publicKey,
                  let parsed = try? SSHKeyEncoding.parseAuthorizedPublicKey(pubLine),
                  Self.isSupportedKeyType(parsed.keyType) else {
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
        let snapshot = indexed
        _ = try? await database.mutateLocalState { $0.sshPublicIdentities = snapshot }
        return snapshot
    }

    private static func isSupportedKeyType(_ type: String) -> Bool {
        type == "ssh-ed25519"
            || type == "ecdsa-sha2-nistp256"
            || type == "ecdsa-sha2-nistp384"
            || type == "ecdsa-sha2-nistp521"
    }

    private func loadCachedIdentities(isUnlocked: Bool) async -> [SSHPublicIdentityRecord] {
        let rev = (try? await database.loadAccount()?.lastRevisionDate) ?? nil
        if let cached = cachedIdentities,
           cached.revision == rev,
           cached.unlocked == isUnlocked {
            return cached.records
        }

        let records: [SSHPublicIdentityRecord]
        if isUnlocked {
            records = await Self.indexUnlockedIdentities(database: database, engine: engine)
        } else {
            records = (try? await database.loadLocalState().sshPublicIdentities) ?? []
        }
        cachedIdentities = (rev, isUnlocked, records)
        return records
    }

    // MARK: - Blocking Connection Lifecycle

    private func acceptConnection(_ fd: Int32, peer: SSHPeerIdentity) {
        guard listenFD >= 0, activeConnections.count < configuration.maxConcurrentConnections else {
            Darwin.close(fd)
            return
        }

        let connID = UUID()
        activeConnections.insert(connID)
        activeClientFDs[connID] = fd
        let queue = ioQueue
        let task = Task { [weak self] in
            await self?.serveConnection(fd: fd, peer: peer, queue: queue)
            await self?.unregisterConnection(connID)
            Darwin.close(fd)
        }
        connectionTasks[connID] = task
    }

    private func unregisterConnection(_ id: UUID) {
        activeConnections.remove(id)
        activeClientFDs.removeValue(forKey: id)
        connectionTasks.removeValue(forKey: id)
    }

    private nonisolated func serveConnection(fd: Int32, peer: SSHPeerIdentity, queue: DispatchQueue) async {
        var sessionBindings: [SSHSessionBinding] = []

        while !Task.isCancelled {
            guard let header = await readExactOnQueue(fd: fd, count: 4, queue: queue),
                  let frameLen = try? SSHAgentProtocol.decodeFrameHeader(header),
                  let payload = await readExactOnQueue(fd: fd, count: frameLen, queue: queue) else {
                break
            }
            let response: SSHAgentResponse
            if let req = try? SSHAgentProtocol.decodeRequestPayload(payload) {
                switch req {
                case .extensionRequest(let name, let contents):
                    if name == "session-bind@openssh.com" {
                        // OpenSSH PROTOCOL.agent monotonicity: forwarding binds (isForwarding == true)
                        // may be chained and terminated by a single non-forwarding authentication bind
                        // (isForwarding == false). Once a non-forwarding bind is present, reject all further binds.
                        if sessionBindings.count < Self.maxSessionBindingsPerConnection,
                           !sessionBindings.contains(where: { !$0.isForwarding }),
                           let binding = try? SSHSessionBinding.parseAndVerify(contents: contents) {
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
                  await writeExactOnQueue(fd: fd, data: encoded, queue: queue) else {
                break
            }
        }
    }

    private nonisolated func readExactOnQueue(fd: Int32, count: Int, queue: DispatchQueue) async -> Data? {
        guard count > 0 else { return Data() }
        return await withCheckedContinuation { continuation in
            queue.async {
                var buffer = Data(count: count)
                var total = 0
                while total < count {
                    let n: Int = buffer.withUnsafeMutableBytes { raw in
                        guard let base = raw.baseAddress else { return -2 }
                        return Darwin.read(fd, base.advanced(by: total), count - total)
                    }
                    if n > 0 { total += n; continue }
                    if n < 0 && errno == EINTR { continue }
                    continuation.resume(returning: nil)
                    return
                }
                continuation.resume(returning: buffer)
            }
        }
    }

    private nonisolated func writeExactOnQueue(fd: Int32, data: Data, queue: DispatchQueue) async -> Bool {
        guard !data.isEmpty else { return true }
        return await withCheckedContinuation { continuation in
            queue.async {
                var total = 0
                let count = data.count
                while total < count {
                    let n: Int = data.withUnsafeBytes { raw in
                        guard let base = raw.baseAddress else { return -2 }
                        return Darwin.write(fd, base.advanced(by: total), count - total)
                    }
                    if n > 0 { total += n; continue }
                    if n < 0 && errno == EINTR { continue }
                    continuation.resume(returning: false)
                    return
                }
                continuation.resume(returning: true)
            }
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
            let unlocked = await engine.isUnlocked
            let records = await loadCachedIdentities(isUnlocked: unlocked)
            let identities: [SSHAgentIdentity] = records.compactMap { rec in
                guard let blob = Data(base64Encoded: rec.publicKeyBlobBase64) else { return nil }
                return SSHAgentIdentity(keyBlob: blob, comment: rec.itemName)
            }
            return .identitiesAnswer(identities)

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

    private func handleSignRequest(
        keyBlob: Data,
        data: Data,
        flags: UInt32,
        peer: SSHPeerIdentity,
        sessionBindings: [SSHSessionBinding]
    ) async -> SSHAgentResponse {
        let wasLocked = !(await engine.isUnlocked)
        let records = await loadCachedIdentities(isUnlocked: !wasLocked)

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
                cipherID: matched.cipherID,
                peer: peer,
                destinationKey: destinationKey
            )
        } else {
            cachedApproval = false
        }

        var ephemeralUserKey: SymmetricCryptoKey?
        defer { ephemeralUserKey?.erase() }

        let approved: Bool
        if cachedApproval {
            approved = true
        } else {
            let decision = await requestApprovalSerializedWithDeadline(
                SSHApprovalRequest(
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
                if wasLocked {
                    approved = false
                } else {
                    approved = true
                    let effective = clampDuration(requestedDuration, to: approvalPolicy)
                    if effective != .once, await engine.isUnlocked {
                        await approvalCache.recordApproval(
                            cipherID: matched.cipherID,
                            peer: peer,
                            destinationKey: destinationKey,
                            duration: effective
                        )
                    }
                }
            }
        }

        guard approved else { return .failure }

        let signingKey: SymmetricCryptoKey
        if let ephemeralUserKey {
            signingKey = ephemeralUserKey
        } else if let copy = try? await engine.copyUnlockedUserKeyForSSHAgent() {
            ephemeralUserKey = copy // ensures defer wipes the copy
            signingKey = copy
        } else {
            return .failure
        }

        guard let cipher = try? await database.cipher(id: matched.cipherID),
              cipher.organizationId == nil,
              cipher.type == .sshKey,
              cipher.deletedDate == nil,
              cipher.archivedDate == nil,
              let detail = try? VaultCrypto.decryptCipher(cipher, using: signingKey),
              let pem = detail.sshKey?.privateKey,
              let parsedKey = try? SSHSigningKey.parse(privateKeyPEM: pem),
              parsedKey.publicKey.wireBlob == keyBlob,
              let signature = try? parsedKey.sign(data, flags: flags) else {
            return .failure
        }
        return .signResponse(signature: signature)
    }

    private func clampDuration(_ requested: SSHApprovalDuration, to policy: SSHApprovalPolicyPreference) -> SSHApprovalDuration {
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

    private func requestApprovalSerializedWithDeadline(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
        while promptInFlight {
            await withCheckedContinuation { continuation in
                promptWaiters.append(continuation)
            }
            if Task.isCancelled { return .denied }
        }
        guard !Task.isCancelled else { return .denied }
        let remaining = ContinuousClock.now.duration(to: request.deadline)
        guard remaining > .zero else { return .denied }

        promptInFlight = true
        defer {
            promptInFlight = false
            if !promptWaiters.isEmpty {
                promptWaiters.removeFirst().resume()
            }
        }

        let prompter = self.prompter
        return await withTaskGroup(of: SSHApprovalDecision.self) { group in
            group.addTask { await prompter.requestApproval(request) }
            group.addTask {
                do { try await Task.sleep(for: remaining) } catch { return .denied }
                return .denied
            }
            let first = await group.next() ?? .denied
            group.cancelAll()
            while let trailing = await group.next() {
                trailing.eraseEphemeralKeyIfNeeded()
            }
            return first
        }
    }

    // MARK: - Socket Setup

    private func createListeningSocket(at path: String) throws -> (fd: Int32, identity: (dev: dev_t, ino: ino_t)?) {
        let dir = URL(fileURLWithPath: path).deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )

        var dirStat = stat()
        guard Darwin.lstat(dir.path, &dirStat) == 0,
              (dirStat.st_mode & S_IFMT) == S_IFDIR,
              dirStat.st_uid == geteuid() else {
            throw SSHAgentError.socketSetupFailed("Socket parent directory must be a real user-owned directory")
        }
        _ = Darwin.chmod(dir.path, 0o700)

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        let pathUTF8 = Array(path.utf8)
        guard pathUTF8.count < maxLen else {
            throw SSHAgentError.socketPathTooLong(pathUTF8.count)
        }

        unlinkSocketIfOwned(at: path, expectedIdentity: nil)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw SSHAgentError.socketSetupFailed("socket() failed (errno=\(errno))")
        }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }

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
            throw SSHAgentError.socketSetupFailed("bind(\(path)) failed (errno=\(err))")
        }
        _ = Darwin.chmod(path, 0o600)

        var sockStat = stat()
        let identity: (dev: dev_t, ino: ino_t)? = Darwin.lstat(path, &sockStat) == 0
            ? (sockStat.st_dev, sockStat.st_ino)
            : nil

        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            Darwin.unlink(path)
            throw SSHAgentError.socketSetupFailed("listen() failed (errno=\(err))")
        }
        return (fd, identity)
    }

    private func unlinkSocketIfOwned(at path: String, expectedIdentity: (dev: dev_t, ino: ino_t)?) {
        var st = stat()
        guard Darwin.lstat(path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFSOCK,
              st.st_uid == geteuid() else {
            return
        }
        if let expected = expectedIdentity, (st.st_dev != expected.dev || st.st_ino != expected.ino) {
            return
        }
        _ = Darwin.unlink(path)
    }
}
#endif
