import CryptoKit
import Darwin
import Foundation
import os
import Testing
import VaultAutoFillEngine
import VaultPrimitives
@testable import VaultCore

@Suite("SSHAgentServer Integration", .serialized)
struct SSHAgentServerIntegrationTests {

    private final class MockPrompter: SSHApprovalPrompter, @unchecked Sendable {
        private let state = OSAllocatedUnfairLock<(
            decision: SSHApprovalDecision,
            requests: [SSHApprovalRequest],
            onPrompt: (@Sendable (SSHApprovalRequest) async -> Void)?
        )>(initialState: (.denied, [], nil))

        init(
            decision: SSHApprovalDecision,
            onPrompt: (@Sendable (SSHApprovalRequest) async -> Void)? = nil
        ) {
            state.withLock { $0 = (decision, [], onPrompt) }
        }

        func setDecision(_ decision: SSHApprovalDecision) {
            state.withLock { $0.decision = decision }
        }

        var recordedRequests: [SSHApprovalRequest] {
            state.withLock { $0.requests }
        }

        func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
            let (decision, hook) = state.withLock { s -> (SSHApprovalDecision, (@Sendable (SSHApprovalRequest) async -> Void)?) in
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
            guard sock >= 0 else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let bytes = Array(socketPath.utf8)
            withUnsafeMutableBytes(of: &addr.sun_path) { raw in
                for (i, b) in bytes.enumerated() where i < raw.count - 1 {
                    raw[i] = b
                }
                raw[min(bytes.count, raw.count - 1)] = 0
            }
            let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
            let connected = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(sock, $0, addrLen)
                }
            }
            guard connected == 0 else {
                let err = errno
                _ = Darwin.close(sock)
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
            }
            self.fd = sock
        }

        func close() {
            _ = Darwin.close(fd)
        }

        func roundTrip(_ payload: Data) throws -> Data {
            var framed = Data()
            var lenBE = UInt32(payload.count).bigEndian
            withUnsafeBytes(of: &lenBE) { framed.append(contentsOf: $0) }
            framed.append(payload)
            try writeAll(framed)
            let lenBytes = try readExact(4)
            let length = UInt32(bigEndian: lenBytes.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) })
            return try readExact(Int(length))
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
                if n == 0 {
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNRESET))
                }
                offset += n
            }
            return Data(buf)
        }
    }

    private struct TestVaultContext {
        let rootDir: URL
        let socketPath: String
        let fileStore: VaultFileStore
        let keyring: VaultKeyring
        let userKey: SymmetricCryptoKey
        let accountID: String

        static func make() async throws -> TestVaultContext {
            let shortID = String(UUID().uuidString.prefix(8))
            let rootDir = URL(fileURLWithPath: "/tmp", isDirectory: true)
                .appendingPathComponent("ov-ssh-\(shortID)", isDirectory: true)
            try FileManager.default.createDirectory(
                at: rootDir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
            )
            let fileStore = try VaultFileStore(rootDirectory: rootDir)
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
            let userKey = try SymmetricCryptoKey.random()
            let keyring = VaultKeyring()
            try await keyring.unlock(accountID: accountID, userKey: userKey)

            return TestVaultContext(
                rootDir: rootDir,
                socketPath: rootDir.appendingPathComponent("agent.sock").path,
                fileStore: fileStore,
                keyring: keyring,
                userKey: userKey,
                accountID: accountID
            )
        }

        func insertSSHKeyCipher(
            id: String,
            name: String,
            fixture: SSHTestKeyFixtures.GeneratedKey,
            deletedDate: Date? = nil,
            archivedDate: Date? = nil,
            recordPublicIdentity: Bool = true
        ) async throws {
            let plaintext = PlaintextCipher(
                id: id,
                type: .sshKey,
                name: name,
                sshKey: PlaintextSshKey(
                    privateKey: fixture.openSSHPEM,
                    publicKey: fixture.authorizedPublicKeyLine,
                    keyFingerprint: fixture.fingerprint
                ),
                deletedDate: deletedDate,
                archivedDate: archivedDate
            )
            let encrypted = try await keyring.encryptCipher(
                accountID: accountID,
                plaintext: plaintext,
                generatePerItemKey: true
            )
            let now = Date()
            let response = CipherResponse(
                id: id,
                type: .sshKey,
                name: encrypted.encName,
                notes: encrypted.encNotes,
                sshKey: encrypted.payload.sshKey,
                key: encrypted.encCipherKey,
                revisionDate: now,
                creationDate: now,
                deletedDate: deletedDate,
                archivedDate: archivedDate
            )
            _ = try await fileStore.mutateVaultCache(accountID: accountID) { cache in
                cache.ciphers[id] = response
            }
            if recordPublicIdentity, deletedDate == nil, archivedDate == nil {
                _ = try await fileStore.mutateLocalState(accountID: accountID) { state in
                    state.sshPublicIdentities.removeAll { $0.cipherID == id }
                    state.sshPublicIdentities.append(
                        SSHPublicIdentityRecord(
                            cipherID: id,
                            itemName: name,
                            publicKeyBlobBase64: fixture.publicKeyBlob.base64EncodedString(),
                            revisionDate: BitwardenJSON.formatISO8601Date(now)
                        )
                    )
                }
            }
        }

        func cleanup() {
            userKey.erase()
            try? FileManager.default.removeItem(at: rootDir)
        }
    }

    private func makeSignedPeer() -> SSHPeerIdentity {
        SSHPeerIdentity(
            uid: Darwin.geteuid(),
            pid: Darwin.getpid(),
            signingIdentifier: "com.apple.openssh.ssh",
            teamIdentifier: nil,
            executablePath: "/usr/bin/ssh",
            displayName: "ssh",
            isCodeSigned: true
        )
    }

    @Test("End-to-end Unix socket: identities, Ed25519 sign + verify, cache + lock wipe, denied prompt")
    func endToEndIdentitiesSigningAndDenial() async throws {
        let ctx = try await TestVaultContext.make()
        defer { ctx.cleanup() }

        let edFixture = try SSHTestKeyFixtures.generateEd25519(comment: "deploy@prod")
        try await ctx.insertSSHKeyCipher(id: "cipher-ed25519", name: "Production Deploy Key", fixture: edFixture)

        let prompter = MockPrompter(decision: .approved(duration: .untilLock))
        let peer = makeSignedPeer()
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            fileStore: ctx.fileStore,
            keyring: ctx.keyring,
            prompter: prompter,
            accountIDProvider: { ctx.accountID },
            peerResolver: { _ in peer }
        )

        try await server.start()
        defer { Task { await server.stop() } }

        // 1. REQUEST_IDENTITIES returns the active SSH key
        let client = try POSIXAgentClient(socketPath: ctx.socketPath)
        defer { client.close() }

        let idReply = try client.roundTrip(Data([SSHAgentMessageType.requestIdentities]))
        var reader = SSHWireReader(idReply)
        #expect(try reader.readUInt8() == SSHAgentMessageType.identitiesAnswer)
        #expect(try reader.readUInt32() == 1)
        let returnedBlob = try reader.readStringData()
        #expect(returnedBlob == edFixture.publicKeyBlob)
        #expect(try reader.readString() == "Production Deploy Key")

        // 2. SIGN_REQUEST succeeds and verifies cryptographically; second sign hits approval cache
        let challenge = Data("ssh-agent-sign-test-payload".utf8)
        var signReq = SSHWireWriter()
        signReq.writeUInt8(SSHAgentMessageType.signRequest)
        signReq.writeString(edFixture.publicKeyBlob)
        signReq.writeString(challenge)
        signReq.writeUInt32(0)

        let signReply1 = try client.roundTrip(signReq.data)
        var sReader = SSHWireReader(signReply1)
        #expect(try sReader.readUInt8() == SSHAgentMessageType.signResponse)
        let sigBlob = try sReader.readStringData()
        var sigParts = SSHWireReader(sigBlob)
        #expect(try sigParts.readString() == "ssh-ed25519")
        let rawSig = try sigParts.readStringData()

        var blobReader = SSHWireReader(edFixture.publicKeyBlob)
        _ = try blobReader.readString()
        let rawPub = try blobReader.readStringData()
        let pubKey = try Curve25519.Signing.PublicKey(rawRepresentation: rawPub)
        #expect(pubKey.isValidSignature(rawSig, for: challenge))
        #expect(prompter.recordedRequests.count == 1)

        // Second signing request without session-bind must NOT hit approval cache (fail-closed)
        let signReply2 = try client.roundTrip(signReq.data)
        #expect(signReply2.first == SSHAgentMessageType.signResponse)
        #expect(prompter.recordedRequests.count == 2)

        // 3. Locking keyring clears cached approvals; re-unlocking + denying prompt returns SSH_AGENT_FAILURE
        await ctx.keyring.lock(accountID: ctx.accountID)
        try await Task.sleep(for: .milliseconds(50))
        #expect(await server.approvalCache.activeCount() == 0)

        try await ctx.keyring.unlock(accountID: ctx.accountID, userKey: ctx.userKey)
        prompter.setDecision(.denied)
        let deniedReply = try client.roundTrip(signReq.data)
        #expect(deniedReply == Data([SSHAgentMessageType.failure]))
        #expect(prompter.recordedRequests.count == 3)
    }

    @Test("Trashed and archived SSH keys are excluded from identities and rejected on sign")
    func trashedAndArchivedKeysExcluded() async throws {
        let ctx = try await TestVaultContext.make()
        defer { ctx.cleanup() }

        let activeKey = try SSHTestKeyFixtures.generateEd25519(comment: "active")
        let trashedKey = try SSHTestKeyFixtures.generateEd25519(comment: "trashed")
        let archivedKey = try SSHTestKeyFixtures.generateEd25519(comment: "archived")
        let now = Date()

        try await ctx.insertSSHKeyCipher(id: "ssh-active", name: "Active", fixture: activeKey)
        try await ctx.insertSSHKeyCipher(id: "ssh-trashed", name: "Trashed", fixture: trashedKey, deletedDate: now)
        try await ctx.insertSSHKeyCipher(id: "ssh-archived", name: "Archived", fixture: archivedKey, archivedDate: now)

        let prompter = MockPrompter(decision: .approved(duration: .once))
        let peer = makeSignedPeer()
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            fileStore: ctx.fileStore,
            keyring: ctx.keyring,
            prompter: prompter,
            accountIDProvider: { ctx.accountID },
            peerResolver: { _ in peer }
        )

        try await server.start()
        defer { Task { await server.stop() } }

        let client = try POSIXAgentClient(socketPath: ctx.socketPath)
        defer { client.close() }

        let idReply = try client.roundTrip(Data([SSHAgentMessageType.requestIdentities]))
        var reader = SSHWireReader(idReply)
        #expect(try reader.readUInt8() == SSHAgentMessageType.identitiesAnswer)
        #expect(try reader.readUInt32() == 1)
        #expect(try reader.readStringData() == activeKey.publicKeyBlob)

        // Attempt to sign with trashed key must fail without prompting
        var signReq = SSHWireWriter()
        signReq.writeUInt8(SSHAgentMessageType.signRequest)
        signReq.writeString(trashedKey.publicKeyBlob)
        signReq.writeString(Data("test".utf8))
        signReq.writeUInt32(0)

        let failReply = try client.roundTrip(signReq.data)
        #expect(failReply == Data([SSHAgentMessageType.failure]))
        #expect(prompter.recordedRequests.isEmpty)
    }

    @Test("Locked vault advertises cached public identities and unlocks on approved sign request")
    func lockedVaultUnlocksOnApproval() async throws {
        let ctx = try await TestVaultContext.make()
        defer { ctx.cleanup() }

        let edFixture = try SSHTestKeyFixtures.generateEd25519(comment: "locked@host")
        try await ctx.insertSSHKeyCipher(id: "cipher-locked", name: "Locked Key", fixture: edFixture)

        // Lock vault before connecting
        await ctx.keyring.lock(accountID: ctx.accountID)

        let prompter = MockPrompter(
            decision: .approved(duration: .once),
            onPrompt: { req in
                #expect(req.isVaultLocked == true)
                _ = try? await ctx.keyring.unlock(accountID: ctx.accountID, userKey: ctx.userKey)
            }
        )
        let peer = makeSignedPeer()
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            fileStore: ctx.fileStore,
            keyring: ctx.keyring,
            prompter: prompter,
            accountIDProvider: { ctx.accountID },
            peerResolver: { _ in peer }
        )

        try await server.start()
        defer { Task { await server.stop() } }

        let client = try POSIXAgentClient(socketPath: ctx.socketPath)
        defer { client.close() }

        let idReply = try client.roundTrip(Data([SSHAgentMessageType.requestIdentities]))
        var reader = SSHWireReader(idReply)
        #expect(try reader.readUInt8() == SSHAgentMessageType.identitiesAnswer)
        #expect(try reader.readUInt32() == 1)
        #expect(try reader.readStringData() == edFixture.publicKeyBlob)

        var signReq = SSHWireWriter()
        signReq.writeUInt8(SSHAgentMessageType.signRequest)
        signReq.writeString(edFixture.publicKeyBlob)
        signReq.writeString(Data("unlock-then-sign".utf8))
        signReq.writeUInt32(0)

        let signReply = try client.roundTrip(signReq.data)
        #expect(signReply.first == SSHAgentMessageType.signResponse)
        #expect(prompter.recordedRequests.count == 1)
    }

    @Test("Unsupported write/add operations are rejected with SSH_AGENT_FAILURE")
    func readOnlyAgentRejectsWriteOperations() async throws {
        let ctx = try await TestVaultContext.make()
        defer { ctx.cleanup() }

        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            fileStore: ctx.fileStore,
            keyring: ctx.keyring,
            prompter: MockPrompter(decision: .denied),
            accountIDProvider: { ctx.accountID },
            peerResolver: { _ in makeSignedPeer() }
        )
        try await server.start()
        defer { Task { await server.stop() } }

        let client = try POSIXAgentClient(socketPath: ctx.socketPath)
        defer { client.close() }

        for code: UInt8 in [17, 18, 19] {
            let reply = try client.roundTrip(Data([code]))
            #expect(reply == Data([SSHAgentMessageType.failure]))
        }
    }

    @Test("SSHApprovalPolicyPreference.askEveryTime enforces re-prompt and clears cached approvals on downgrade")
    func approvalPolicyEnforcementAndCacheDowngrade() async throws {
        let ctx = try await TestVaultContext.make()
        defer { ctx.cleanup() }

        let edFixture = try SSHTestKeyFixtures.generateEd25519(comment: "policy@host")
        try await ctx.insertSSHKeyCipher(id: "cipher-policy", name: "Policy Key", fixture: edFixture)

        let hostFixture = try SSHTestKeyFixtures.generateEd25519(comment: "server-host")
        let hostKey = try SSHSigningKey.parse(privateKeyPEM: hostFixture.openSSHPEM)
        let sessionID = Data((0..<32).map { UInt8($0) })
        let hostSig = try hostKey.sign(data: sessionID)

        let prompter = MockPrompter(decision: .approved(duration: .untilLock))
        let peer = makeSignedPeer()
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            fileStore: ctx.fileStore,
            keyring: ctx.keyring,
            prompter: prompter,
            approvalPolicy: .untilVaultLocks,
            accountIDProvider: { ctx.accountID },
            peerResolver: { _ in peer }
        )
        try await server.start()
        defer { Task { await server.stop() } }

        let client = try POSIXAgentClient(socketPath: ctx.socketPath)
        defer { client.close() }

        // Bind session so caching is eligible under `.untilVaultLocks`.
        var bindPayload = SSHWireWriter()
        bindPayload.writeUInt8(SSHAgentMessageType.extensionRequest)
        bindPayload.writeString(SSHAgentProtocol.sessionBindExtensionName)
        bindPayload.writeString(hostFixture.publicKeyBlob)
        bindPayload.writeString(sessionID)
        bindPayload.writeString(hostSig)
        bindPayload.writeUInt8(0)
        #expect(try client.roundTrip(bindPayload.data) == Data([SSHAgentMessageType.success]))

        var userAuth = SSHWireWriter()
        userAuth.writeString(sessionID)
        userAuth.writeUInt8(50)
        userAuth.writeString("alice")
        userAuth.writeString("ssh-connection")
        userAuth.writeString("publickey")
        userAuth.writeUInt8(1)
        userAuth.writeString(SSHKeyAlgorithm.ed25519.rawValue)
        userAuth.writeString(edFixture.publicKeyBlob)

        var signReq = SSHWireWriter()
        signReq.writeUInt8(SSHAgentMessageType.signRequest)
        signReq.writeString(edFixture.publicKeyBlob)
        signReq.writeString(userAuth.data)
        signReq.writeUInt32(0)

        // First sign prompts and caches; second sign hits cache.
        #expect(try client.roundTrip(signReq.data).first == SSHAgentMessageType.signResponse)
        #expect(try client.roundTrip(signReq.data).first == SSHAgentMessageType.signResponse)
        #expect(prompter.recordedRequests.count == 1)
        #expect(await server.approvalCache.activeCount() == 1)

        // Downgrading policy to `.askEveryTime` clears cache and forces prompt on every subsequent sign.
        await server.setApprovalPolicy(.askEveryTime)
        #expect(await server.approvalCache.activeCount() == 0)

        #expect(try client.roundTrip(signReq.data).first == SSHAgentMessageType.signResponse)
        #expect(try client.roundTrip(signReq.data).first == SSHAgentMessageType.signResponse)
        #expect(prompter.recordedRequests.count == 3)
        #expect(await server.approvalCache.activeCount() == 0)
    }
}
