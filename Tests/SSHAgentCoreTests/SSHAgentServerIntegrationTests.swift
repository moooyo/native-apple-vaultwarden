#if os(macOS)
import CryptoKit
import Darwin
import Foundation
import os
import Testing
import VaultAutoFillEngine
import VaultCore
import VaultPrimitives
@testable import VaultSSHAgent

@Suite("SSHAgentServer Integration", .serialized)
struct SSHAgentServerIntegrationTests {
    private final class MockPrompter: SSHApprovalPrompter, @unchecked Sendable {
        private let state = OSAllocatedUnfairLock<(
            decision: SSHApprovalDecision,
            requests: [SSHApprovalRequest],
            onPrompt: (@Sendable (SSHApprovalRequest) async -> Void)?
        )>(initialState: (.denied, [], nil))

        init(decision: SSHApprovalDecision, onPrompt: (@Sendable (SSHApprovalRequest) async -> Void)? = nil) {
            state.withLock { $0 = (decision, [], onPrompt) }
        }

        func setDecision(_ decision: SSHApprovalDecision) {
            state.withLock { $0.decision = decision }
        }

        var recordedRequests: [SSHApprovalRequest] {
            state.withLock { $0.requests }
        }

        func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
            let (decision, hook) = state.withLock { s in
                s.requests.append(request)
                return (s.decision, s.onPrompt)
            }
            if let hook { await hook(request) }
            return decision
        }
    }

    private struct POSIXAgentClient {
        let fd: Int32

        init(socketPath: String) throws {
            let sock = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            guard sock >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let bytes = Array(socketPath.utf8)
            withUnsafeMutableBytes(of: &addr.sun_path) { raw in
                for (i, b) in bytes.enumerated() where i < raw.count - 1 { raw[i] = b }
                raw[min(bytes.count, raw.count - 1)] = 0
            }
            let connected = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(sock, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard connected == 0 else {
                let err = errno
                Darwin.close(sock)
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
            }
            self.fd = sock
        }

        func close() { Darwin.close(fd) }

        func send(_ request: SSHAgentRequest) throws -> SSHAgentResponse {
            let frame = try SSHAgentProtocol.encodeRequest(request)
            try writeAll(frame)
            let header = try readExact(4)
            let len = try SSHAgentProtocol.decodeFrameHeader(header)
            let payload = try readExact(len)
            return try SSHAgentProtocol.decodeResponsePayload(payload)
        }

        private func writeAll(_ data: Data) throws {
            try data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var offset = 0
                while offset < data.count {
                    let n = Darwin.write(fd, base.advanced(by: offset), data.count - offset)
                    if n < 0 {
                        if errno == EINTR { continue }
                        throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
                    }
                    offset += n
                }
            }
        }

        private func readExact(_ count: Int) throws -> Data {
            var buf = [UInt8](repeating: 0, count: count)
            var offset = 0
            while offset < count {
                let n = buf.withUnsafeMutableBytes { raw in
                    Darwin.read(fd, raw.baseAddress!.advanced(by: offset), count - offset)
                }
                if n < 0 {
                    if errno == EINTR { continue }
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
                }
                if n == 0 { throw NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNRESET)) }
                offset += n
            }
            return Data(buf)
        }
    }

    private struct TestContext {
        let rootDir: URL
        let socketPath: String
        let fileStore: VaultSQLiteStore
        let keyring: VaultKeyring
        let userKey: SymmetricCryptoKey
        let accountID: String

        static func make() async throws -> TestContext {
            let shortID = String(UUID().uuidString.prefix(8))
            let rootDir = URL(fileURLWithPath: "/tmp", isDirectory: true)
                .appendingPathComponent("ov-ssh-\(shortID)", isDirectory: true)
            try FileManager.default.createDirectory(at: rootDir, withIntermediateDirectories: true)
            let fileStore = try VaultSQLiteStore(rootDirectory: rootDir)
            let accountID = "acct-\(shortID)"
            try await fileStore.upsertAccount(
                StoredAccount(
                    id: accountID,
                    email: "test@example.com",
                    serverURL: "https://vault.example.com",
                    protectedUserKey: "2.stub|stub|stub"
                ),
                setActive: true
            )
            let keyring = VaultKeyring()
            let userKey = try SymmetricCryptoKey.random()
            _ = try await keyring.unlock(accountID: accountID, userKey: userKey)
            return TestContext(
                rootDir: rootDir,
                socketPath: rootDir.appendingPathComponent("a.sock").path,
                fileStore: fileStore,
                keyring: keyring,
                userKey: userKey,
                accountID: accountID
            )
        }

        func insertSSHKey(
            id: String,
            name: String,
            fixture: SSHTestKeyFixtures.GeneratedKey,
            deletedDate: Date? = nil,
            archivedDate: Date? = nil
        ) async throws {
            let request = try await keyring.encryptCipher(
                accountID: accountID,
                plaintext: PlaintextCipher(
                    id: id,
                    body: .sshKey(PlaintextSshKey(
                        privateKey: fixture.openSSHPEM,
                        publicKey: fixture.authorizedPublicKeyLine,
                        keyFingerprint: fixture.fingerprint
                    )),
                    name: name
                )
            )
            let response = CipherResponse(
                id: id,
                request: request,
                revision: RevisionTimestamp(date: Date()),
                deletedDate: deletedDate,
                archivedDate: archivedDate
            )
            try await fileStore.upsertCipher(response, accountID: accountID)
        }

        func cleanup() {
            userKey.erase()
            try? FileManager.default.removeItem(at: rootDir)
        }
    }

    @Test("End-to-end Unix socket: identities, Ed25519 sign + verify, approval cache + lock wipe, denied prompt")
    func endToEndSignAndCache() async throws {
        let ctx = try await TestContext.make()
        defer { ctx.cleanup() }

        let key = SSHTestKeyFixtures.generateEd25519(comment: "prod-ed25519")
        try await ctx.insertSSHKey(id: "ssh-1", name: "Prod Key", fixture: key)

        let prompter = MockPrompter(decision: .approved(duration: .untilLock))
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            fileStore: ctx.fileStore,
            keyring: ctx.keyring,
            prompter: prompter,
            approvalPolicy: .untilVaultLocks
        )
        try await server.start()
        defer { Task { await server.stop() } }

        let client = try POSIXAgentClient(socketPath: ctx.socketPath)
        defer { client.close() }

        // 1. REQUEST_IDENTITIES returns our key
        let idResp = try client.send(.requestIdentities)
        guard case .identitiesAnswer(let identities) = idResp else {
            Issue.record("Expected identitiesAnswer")
            return
        }
        #expect(identities.count == 1)
        #expect(identities[0].keyBlob == key.publicKeyBlob)
        #expect(identities[0].comment == "Prod Key")

        // 2. First SIGN_REQUEST prompts once and verifies
        let payload = Data("ssh-userauth-challenge".utf8)
        let sign1 = try client.send(.signRequest(keyBlob: key.publicKeyBlob, data: payload, flags: 0))
        guard case .signResponse(let sig1) = sign1 else {
            Issue.record("Expected signResponse")
            return
        }
        #expect(try SSHSigningKey.verify(signatureBlob: sig1, over: payload, publicKeyBlob: key.publicKeyBlob))
        #expect(prompter.recordedRequests.count == 1)

        // 3. Second SIGN_REQUEST hits approval cache (zero additional prompt!)
        let sign2 = try client.send(.signRequest(keyBlob: key.publicKeyBlob, data: payload, flags: 0))
        guard case .signResponse = sign2 else {
            Issue.record("Expected cached signResponse")
            return
        }
        #expect(prompter.recordedRequests.count == 1)

        // 4. Locking keyring wipes approval cache; denied prompt fails closed
        await ctx.keyring.lockAll()
        try? await Task.sleep(for: .milliseconds(30))
        _ = try await ctx.keyring.unlock(accountID: ctx.accountID, userKey: ctx.userKey)
        prompter.setDecision(.denied)

        let sign3 = try client.send(.signRequest(keyBlob: key.publicKeyBlob, data: payload, flags: 0))
        #expect(sign3 == .failure)
        #expect(prompter.recordedRequests.count == 2)
    }

    @Test("Excludes trashed/archived keys, rejects write ops, advertises while locked, and enforces askEveryTime")
    func lifecycleAndPolicyEnforcement() async throws {
        let ctx = try await TestContext.make()
        defer { ctx.cleanup() }

        let active = SSHTestKeyFixtures.generateEd25519(comment: "active")
        let trashed = SSHTestKeyFixtures.generateEd25519(comment: "trashed")
        let archived = SSHTestKeyFixtures.generateEd25519(comment: "archived")
        try await ctx.insertSSHKey(id: "k-active", name: "Active", fixture: active)
        try await ctx.insertSSHKey(id: "k-trashed", name: "Trashed", fixture: trashed, deletedDate: Date())
        try await ctx.insertSSHKey(id: "k-archived", name: "Archived", fixture: archived, archivedDate: Date())

        final class EphemeralLockedPrompter: SSHApprovalPrompter, @unchecked Sendable {
            private let userKey: SymmetricCryptoKey
            private let recorded = OSAllocatedUnfairLock<[SSHApprovalRequest]>(initialState: [])

            init(userKey: SymmetricCryptoKey) {
                self.userKey = userKey
            }

            var recordedRequests: [SSHApprovalRequest] {
                recorded.withLock { $0 }
            }

            func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
                recorded.withLock { $0.append(request) }
                if request.isVaultLocked,
                   let cloned = try? SymmetricCryptoKey(combined: try userKey.withLiveCombinedBytes { Data($0) }) {
                    return .approvedWithEphemeralKey(cloned)
                }
                return .approved(duration: .untilLock)
            }
        }
        let prompter = EphemeralLockedPrompter(userKey: ctx.userKey)
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            fileStore: ctx.fileStore,
            keyring: ctx.keyring,
            prompter: prompter,
            approvalPolicy: .askEveryTime
        )
        try await server.start()
        defer { Task { await server.stop() } }

        let client = try POSIXAgentClient(socketPath: ctx.socketPath)
        defer { client.close() }

        // Only active key advertised
        if case .identitiesAnswer(let ids) = try client.send(.requestIdentities) {
            #expect(ids.count == 1)
            #expect(ids[0].keyBlob == active.publicKeyBlob)
        } else {
            Issue.record("Expected identitiesAnswer")
        }

        // Unsupported write/add operations rejected with SSH_AGENT_FAILURE
        #expect(try client.send(.unsupported(type: 17)) == .failure)
        #expect(try client.send(.unsupported(type: 18)) == .failure)

        // askEveryTime never caches approvals
        _ = try client.send(.signRequest(keyBlob: active.publicKeyBlob, data: Data("a".utf8), flags: 0))
        _ = try client.send(.signRequest(keyBlob: active.publicKeyBlob, data: Data("b".utf8), flags: 0))
        #expect(prompter.recordedRequests.count == 2)

        // Locked vault advertises cached public identities and unlocks on approved sign
        await ctx.keyring.lockAll()
        if case .identitiesAnswer(let lockedIDs) = try client.send(.requestIdentities) {
            #expect(lockedIDs.count == 1)
            #expect(lockedIDs[0].keyBlob == active.publicKeyBlob)
        } else {
            Issue.record("Expected cached identities while locked")
        }
        let unlockedSign = try client.send(.signRequest(keyBlob: active.publicKeyBlob, data: Data("c".utf8), flags: 0))
        guard case .signResponse(let sig) = unlockedSign else {
            Issue.record("Expected signResponse after biometric unlock")
            return
        }
        #expect(try SSHSigningKey.verify(signatureBlob: sig, over: Data("c".utf8), publicKeyBlob: active.publicKeyBlob))
    }

    @Test("Phase 5: session-bind@openssh.com isolates approvals per destination, enforces approval deadline, and tears down non-blocking sockets instantly")
    func phase5SessionBindDeadlineAndInstantTeardown() async throws {
        let ctx = try await TestContext.make()
        defer { ctx.cleanup() }

        let userKeyFixture = SSHTestKeyFixtures.generateEd25519(comment: "ops-key")
        let hostA = SSHTestKeyFixtures.generateEd25519(comment: "hostA")
        let hostB = SSHTestKeyFixtures.generateEd25519(comment: "hostB")
        try await ctx.insertSSHKey(id: "k-ops", name: "Ops Key", fixture: userKeyFixture)

        let prompter = MockPrompter(decision: .approved(duration: .minutes(15)))
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath, approvalTimeout: .milliseconds(250)),
            fileStore: ctx.fileStore,
            keyring: ctx.keyring,
            prompter: prompter,
            approvalPolicy: .cache15Minutes
        )
        try await server.start()

        func makeSessionBindContents(host: SSHTestKeyFixtures.GeneratedKey, sessionID: Data) throws -> Data {
            let hostSigner = try SSHSigningKey.parse(privateKeyPEM: host.openSSHPEM)
            let sig = try hostSigner.sign(sessionID)
            var w = SSHWireWriter()
            w.writeLengthPrefixed(host.publicKeyBlob)
            w.writeLengthPrefixed(sessionID)
            w.writeLengthPrefixed(sig)
            w.writeByte(0)
            return w.data
        }

        func makeUserAuthPayload(sessionID: Data, user: String) -> Data {
            var w = SSHWireWriter()
            w.writeLengthPrefixed(sessionID)
            w.writeByte(50)
            w.writeString(user)
            w.writeString("ssh-connection")
            w.writeString("publickey")
            w.writeByte(1)
            w.writeString("ssh-ed25519")
            w.writeLengthPrefixed(userKeyFixture.publicKeyBlob)
            return w.data
        }

        // 1. Client A binds to hostA and signs twice -> second sign hits destination-scoped cache (1 prompt total)
        let clientA = try POSIXAgentClient(socketPath: ctx.socketPath)
        defer { clientA.close() }
        let sessA = Data("sess-host-A-0123456789".utf8)
        #expect(try clientA.send(.extensionRequest(name: "session-bind@openssh.com", contents: makeSessionBindContents(host: hostA, sessionID: sessA))) == .success)
        #expect(try clientA.send(.extensionRequest(name: "unknown@example.com", contents: Data())) == .extensionFailure)

        let payloadA = makeUserAuthPayload(sessionID: sessA, user: "root")
        _ = try clientA.send(.signRequest(keyBlob: userKeyFixture.publicKeyBlob, data: payloadA, flags: 0))
        _ = try clientA.send(.signRequest(keyBlob: userKeyFixture.publicKeyBlob, data: payloadA, flags: 0))
        #expect(prompter.recordedRequests.count == 1)
        #expect(prompter.recordedRequests[0].signContext.hostKeyFingerprint == hostA.fingerprint)
        #expect(prompter.recordedRequests[0].localizedPromptReason.contains("root"))

        // 2. Client B binds to hostB -> MUST prompt again (no cross-host approval bleed!)
        let clientB = try POSIXAgentClient(socketPath: ctx.socketPath)
        defer { clientB.close() }
        let sessB = Data("sess-host-B-9876543210".utf8)
        #expect(try clientB.send(.extensionRequest(name: "session-bind@openssh.com", contents: makeSessionBindContents(host: hostB, sessionID: sessB))) == .success)
        let payloadB = makeUserAuthPayload(sessionID: sessB, user: "root")
        _ = try clientB.send(.signRequest(keyBlob: userKeyFixture.publicKeyBlob, data: payloadB, flags: 0))
        #expect(prompter.recordedRequests.count == 2)
        #expect(prompter.recordedRequests[1].signContext.hostKeyFingerprint == hostB.fingerprint)

        // 3. Instant non-blocking teardown while BOTH idle sockets remain open (< 300ms, never waiting 30s!)
        let stopStart = ContinuousClock.now
        await server.stop()
        let stopElapsed = ContinuousClock.now - stopStart
        #expect(stopElapsed < .milliseconds(500))

        // 4. Approval deadline enforcement: slow prompter times out at ~250ms and fails closed
        let slowPrompter = MockPrompter(decision: .approved(duration: .once)) { _ in
            try? await Task.sleep(for: .seconds(5))
        }
        let deadlineServer = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath, approvalTimeout: .milliseconds(150)),
            fileStore: ctx.fileStore,
            keyring: ctx.keyring,
            prompter: slowPrompter,
            approvalPolicy: .askEveryTime
        )
        try await deadlineServer.start()
        defer { Task { await deadlineServer.stop() } }

        let clientC = try POSIXAgentClient(socketPath: ctx.socketPath)
        defer { clientC.close() }
        let signStart = ContinuousClock.now
        let timedOutResp = try clientC.send(.signRequest(keyBlob: userKeyFixture.publicKeyBlob, data: Data("timeout-me".utf8), flags: 0))
        let signElapsed = ContinuousClock.now - signStart
        #expect(timedOutResp == .failure)
        #expect(signElapsed < .seconds(2))
    }

    @Test("Review hardening: rapid concurrent client connects and server stop() never traps on suspended DispatchSource")
    func rapidConcurrentConnectAndStopCancellation() async throws {
        let ctx = try await TestContext.make()
        defer { ctx.cleanup() }

        let key = SSHTestKeyFixtures.generateEd25519(comment: "stress")
        try await ctx.insertSSHKey(id: "k-stress", name: "Stress", fixture: key)

        for _ in 0..<8 {
            let server = SSHAgentServer(
                configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
                fileStore: ctx.fileStore,
                keyring: ctx.keyring,
                prompter: MockPrompter(decision: .approved(duration: .untilLock)),
                approvalPolicy: .cache15Minutes
            )
            try await server.start()

            // Open several idle connections that sit inside non-blocking SourceWaiter reads
            var clients: [POSIXAgentClient] = []
            for _ in 0..<4 {
                if let client = try? POSIXAgentClient(socketPath: ctx.socketPath) {
                    clients.append(client)
                }
            }

            // Immediately stop server while clients are mid-wait
            await server.stop()
            for client in clients {
                client.close()
            }
        }
    }

    @Test("Security regression: locked SSH sign timeout still relocks late-unlocking prompter, and ephemeral key signs without unlocking shared keyring")
    func securityRegressionLockedTimeoutRelockAndEphemeralKeyIsolation() async throws {
        let ctx = try await TestContext.make()
        defer { ctx.cleanup() }

        let key = SSHTestKeyFixtures.generateEd25519(comment: "sec-reg")
        try await ctx.insertSSHKey(id: "k-sec", name: "Sec Key", fixture: key)

        // Seed cached public identities while unlocked, then lock the shared keyring.
        let seedServer = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            fileStore: ctx.fileStore,
            keyring: ctx.keyring,
            prompter: MockPrompter(decision: .denied),
            approvalPolicy: .askEveryTime
        )
        try await seedServer.start()
        let seedClient = try POSIXAgentClient(socketPath: ctx.socketPath)
        _ = try seedClient.send(.requestIdentities)
        seedClient.close()
        await seedServer.stop()
        await ctx.keyring.lockAll()
        #expect(await ctx.keyring.isUnlocked(accountID: ctx.accountID) == false)

        // 1. Locked-vault signing refuses non-ephemeral approvals and NEVER forcibly locks a
        //    shared keyring that the user manually unlocked while the prompt was open (B4 regression).
        let keyring = ctx.keyring
        let userKey = ctx.userKey
        let accountID = ctx.accountID
        let concurrentUnlockPrompter = MockPrompter(decision: .approved(duration: .once)) { _ in
            // Simulate user manually unlocking the host app while the SSH prompt is pending,
            // then timing out past the 120ms deadline.
            _ = try? await keyring.unlock(accountID: accountID, userKey: userKey)
            try? await Task.sleep(for: .milliseconds(220))
        }
        let server1 = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath, approvalTimeout: .milliseconds(120)),
            fileStore: ctx.fileStore,
            keyring: ctx.keyring,
            prompter: concurrentUnlockPrompter,
            approvalPolicy: .askEveryTime
        )
        try await server1.start()
        let client1 = try POSIXAgentClient(socketPath: ctx.socketPath)
        let resp1 = try client1.send(.signRequest(keyBlob: key.publicKeyBlob, data: Data("late-unlock".utf8), flags: 0))
        client1.close()
        await server1.stop()

        #expect(resp1 == .failure)
        // User's manually unlocked GUI session MUST remain unlocked instead of being clobbered.
        #expect(await ctx.keyring.isUnlocked(accountID: ctx.accountID) == true)
        await ctx.keyring.lockAll()

        // 2. `.approvedWithEphemeralKey` signs validly while NEVER unlocking shared keyring, and erases ephemeral key.
        let clonedKey1 = try SymmetricCryptoKey(combined: try ctx.userKey.withLiveCombinedBytes { Data($0) })
        let ephemeralPrompter = MockPrompter(decision: .approvedWithEphemeralKey(clonedKey1))
        let server2 = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            fileStore: ctx.fileStore,
            keyring: ctx.keyring,
            prompter: ephemeralPrompter,
            approvalPolicy: .askEveryTime
        )
        try await server2.start()
        let client2 = try POSIXAgentClient(socketPath: ctx.socketPath)
        let payload = Data("ephemeral-sign-payload".utf8)
        let resp2 = try client2.send(.signRequest(keyBlob: key.publicKeyBlob, data: payload, flags: 0))
        client2.close()
        await server2.stop()

        guard case .signResponse(let sig) = resp2 else {
            Issue.record("Expected valid signResponse using ephemeral UserKey")
            return
        }
        #expect(try SSHSigningKey.verify(signatureBlob: sig, over: payload, publicKeyBlob: key.publicKeyBlob))
        #expect(await ctx.keyring.isUnlocked(accountID: ctx.accountID) == false)
        #expect(throws: CryptoError.keyErased) {
            _ = try clonedKey1.withLiveCombinedBytes { Data($0) }
        }

        // 3. Trailing `.approvedWithEphemeralKey` after timeout is drained and immediately erased.
        let clonedKey2 = try SymmetricCryptoKey(combined: try ctx.userKey.withLiveCombinedBytes { Data($0) })
        let slowEphemeralPrompter = MockPrompter(decision: .approvedWithEphemeralKey(clonedKey2)) { _ in
            usleep(220_000)
        }
        let server3 = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath, approvalTimeout: .milliseconds(120)),
            fileStore: ctx.fileStore,
            keyring: ctx.keyring,
            prompter: slowEphemeralPrompter,
            approvalPolicy: .askEveryTime
        )
        try await server3.start()
        let client3 = try POSIXAgentClient(socketPath: ctx.socketPath)
        let resp3 = try client3.send(.signRequest(keyBlob: key.publicKeyBlob, data: Data("late-ephemeral".utf8), flags: 0))
        client3.close()
        await server3.stop()

        #expect(resp3 == .failure)
        #expect(await ctx.keyring.isUnlocked(accountID: ctx.accountID) == false)
        #expect(throws: CryptoError.keyErased) {
            _ = try clonedKey2.withLiveCombinedBytes { Data($0) }
        }
    }
}
#endif
