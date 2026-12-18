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
        socketPath: String = OpenVaultConstants.defaultSSHAgentSocketPath(),
        approvalTimeout: Duration = .seconds(30),
        maxConcurrentConnections: Int = 16
    ) {
        self.socketPath = socketPath
        self.approvalTimeout = approvalTimeout
        self.maxConcurrentConnections = max(1, maxConcurrentConnections)
    }
}

/// Lightweight in-process macOS Unix-domain OpenSSH agent server (pure CryptoKit Ed25519 + ECDSA).
/// Conforms directly to `SSHAgentManaging`, owning socket lifecycle, approval cache, and Touch ID presence.
public actor SSHAgentServer: SSHAgentManaging {
    private struct ApprovalKey: Hashable, Sendable {
        let cipherID: String
        let peerIdentityKey: String
        let contextKey: String
    }

    public let configuration: SSHAgentConfiguration
    private let database: VaultDatabase
    private weak var engine: VaultEngine?
    private let authorizeUnlockedOverride: (@Sendable (String) async -> Bool)?
    private var approvalHandler: SSHApprovalHandler?

    private var approvalPolicy: SSHApprovalPolicyPreference
    private var lastErrorMessage: String?
    private let acceptQueue = DispatchQueue(label: "dev.moooyo.openvault.ssh-agent.accept")
    private let ioQueue = DispatchQueue(label: "dev.moooyo.openvault.ssh-agent.io", attributes: .concurrent)

    private var listenFD: Int32 = -1
    private var didBindSocket = false
    private var acceptSource: (any DispatchSourceRead)?
    private var connections: [Int32: Task<Void, Never>] = [:]
    private var approvals: [ApprovalKey: ContinuousClock.Instant?] = [:]
    private var promptInFlight = false
    private var didIndexEmptyVault = false

    public var isRunning: Bool { listenFD >= 0 }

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

    public func setApprovalHandler(_ handler: SSHApprovalHandler?) {
        self.approvalHandler = handler
    }

    // MARK: - SSHAgentManaging

    public func status(approvalPolicy: SSHApprovalPolicyPreference) async -> SSHAgentStatus {
        let running = isRunning
        let count = ((try? await database.loadLocalState().sshPublicIdentities) ?? []).count
        return SSHAgentStatus(
            enabled: running,
            running: running,
            socketPath: configuration.socketPath,
            identityCount: count,
            approvalPolicy: approvalPolicy,
            errorMessage: lastErrorMessage
        )
    }

    @discardableResult
    public func applyEnabled(_ enabled: Bool, approvalPolicy: SSHApprovalPolicyPreference) async throws -> SSHAgentStatus {
        self.approvalPolicy = approvalPolicy
        if !enabled {
            await stop()
            lastErrorMessage = nil
            return await status(approvalPolicy: approvalPolicy)
        }
        do {
            try await start()
            if let engine, await engine.isUnlocked {
                let indexed = await Self.indexUnlockedIdentities(database: database, engine: engine)
                didIndexEmptyVault = indexed.isEmpty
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
    }

    public func stopForTeardown() async {
        await stop()
    }

    public func refreshPublicIdentities() async {
        didIndexEmptyVault = false
        guard let engine, await engine.isUnlocked else { return }
        let indexed = await Self.indexUnlockedIdentities(database: database, engine: engine)
        didIndexEmptyVault = indexed.isEmpty
    }

    // MARK: - Socket Lifecycle

    public func start() async throws {
        guard listenFD < 0 else { return }
        let fd = try createListeningSocket(at: configuration.socketPath)
        listenFD = fd
        didBindSocket = true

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
                if flags >= 0 && (flags & O_NONBLOCK) != 0 {
                    _ = fcntl(clientFD, F_SETFL, flags & ~O_NONBLOCK)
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
                    guard let self else { Darwin.close(clientFD); return }
                    await self.acceptConnection(clientFD, peer: peer)
                }
            }
        }
        source.setCancelHandler { Darwin.close(fd) }
        acceptSource = source
        source.resume()
    }

    public func stop() async {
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
                revisionDate: BitwardenJSON.formatISO8601Date(cipher.revisionDate)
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

    private func loadIdentities() async -> [SSHPublicIdentityRecord] {
        let cached = (try? await database.loadLocalState().sshPublicIdentities) ?? []
        if !cached.isEmpty || didIndexEmptyVault { return cached }
        guard let engine, await engine.isUnlocked else { return cached }
        let indexed = await Self.indexUnlockedIdentities(database: database, engine: engine)
        didIndexEmptyVault = indexed.isEmpty
        return indexed
    }

    // MARK: - Connection Loop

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
        while !Task.isCancelled {
            guard let payload = await readFrameOnQueue(fd: fd, queue: queue) else { break }
            let response: SSHAgentResponse
            if let req = try? SSHAgentProtocol.decodeRequestPayload(payload) {
                response = await handleRequest(req, peer: peer)
            } else {
                response = .failure
            }
            guard let encoded = try? SSHAgentProtocol.encodeResponse(response),
                  await writeExactOnQueue(fd: fd, data: encoded, queue: queue) else {
                break
            }
        }
    }

    private nonisolated func readFrameOnQueue(fd: Int32, queue: DispatchQueue) async -> Data? {
        await withCheckedContinuation { continuation in
            queue.async {
                func readExact(_ count: Int) -> Data? {
                    var buffer = Data(count: count)
                    var total = 0
                    while total < count {
                        let n: Int = buffer.withUnsafeMutableBytes { raw in
                            guard let base = raw.baseAddress else { return -2 }
                            return Darwin.read(fd, base.advanced(by: total), count - total)
                        }
                        if n > 0 { total += n; continue }
                        if n < 0 && errno == EINTR { continue }
                        return nil
                    }
                    return buffer
                }
                guard let header = readExact(4),
                      let frameLen = try? SSHAgentProtocol.decodeFrameHeader(header),
                      let payload = readExact(frameLen) else {
                    continuation.resume(returning: nil)
                    return
                }
                continuation.resume(returning: payload)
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

    private func handleRequest(_ request: SSHAgentRequest, peer: SSHPeerIdentity) async -> SSHAgentResponse {
        switch request {
        case .requestIdentities:
            let records = await loadIdentities()
            let identities: [SSHAgentIdentity] = records.compactMap { rec in
                guard let blob = Data(base64Encoded: rec.publicKeyBlobBase64) else { return nil }
                return SSHAgentIdentity(keyBlob: blob, comment: rec.itemName)
            }
            return .identitiesAnswer(identities)

        case .signRequest(let keyBlob, let data, _):
            return await handleSignRequest(keyBlob: keyBlob, data: data, peer: peer)

        case .extensionRequest:
            // Standard OpenSSH PROTOCOL.agent response for unsupported extensions (including session-bind).
            return .extensionFailure

        case .unsupported:
            return .failure
        }
    }

    private func handleSignRequest(
        keyBlob: Data,
        data: Data,
        peer: SSHPeerIdentity
    ) async -> SSHAgentResponse {
        guard let engine else { return .failure }
        let wasLocked = !(await engine.isUnlocked)
        let records = await loadIdentities()

        let targetB64 = keyBlob.base64EncodedString()
        guard let matched = records.first(where: { $0.publicKeyBlobBase64 == targetB64 }) else {
            return .failure
        }

        let summary = SSHSignSummary.describe(data)
        let approvalKey = ApprovalKey(cipherID: matched.cipherID, peerIdentityKey: peer.peerIdentityKey, contextKey: summary.cacheKey)
        let fingerprint = SSHPublicKey.sha256Fingerprint(for: keyBlob)

        var ephemeralUserKey: SymmetricCryptoKey?
        defer { ephemeralUserKey?.erase() }

        let isCachedApproved = !wasLocked && approvalPolicy != .askEveryTime && checkCachedApproval(for: approvalKey)
        if !isCachedApproved {
            guard !promptInFlight else { return .failure }
            promptInFlight = true
            defer { promptInFlight = false }

            let reason = "Sign \(summary.label) for \(peer.displayName) using \"\(matched.itemName)\" (\(fingerprint))"
            if let handler = approvalHandler, authorizeUnlockedOverride == nil {
                let algorithmLabel = Self.shortAlgorithmLabel(for: keyBlob)
                let request = SSHApprovalRequest(
                    peer: peer,
                    keyName: matched.itemName,
                    keyAlgorithm: algorithmLabel,
                    fingerprint: fingerprint,
                    operationSummary: summary.label,
                    isVaultLocked: wasLocked,
                    defaultPolicy: approvalPolicy
                )
                let decision = await authorizeWithPanelTimeout(handler: handler, request: request)
                guard decision.approved else {
                    decision.unlockedUserKey?.erase()
                    return .failure
                }
                if let unlockedKey = decision.unlockedUserKey {
                    ephemeralUserKey = unlockedKey
                }
                if await engine.isUnlocked {
                    recordCachedApproval(for: approvalKey, policy: decision.ttl)
                }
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
              cipher.archivedDate == nil,
              let privBox = try? VaultCrypto.decryptSSHPrivateKey(cipher, using: signingKey) else {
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
        if let expiresAt = entry, expiresAt <= .now {
            approvals.removeValue(forKey: key)
            return false
        }
        return true
    }

    private func recordCachedApproval(for key: ApprovalKey, policy: SSHApprovalPolicyPreference) {
        switch policy {
        case .askEveryTime: break
        case .cache15Minutes: approvals[key] = ContinuousClock.now + .seconds(15 * 60)
        case .untilVaultLocks: approvals[key] = nil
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

    private func createListeningSocket(at path: String) throws -> Int32 {
        let dir = URL(fileURLWithPath: path).deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        _ = Darwin.chmod(dir.path, 0o700)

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
