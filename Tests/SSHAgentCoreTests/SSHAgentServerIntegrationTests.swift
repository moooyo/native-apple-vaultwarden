import CryptoKit
import Darwin
import Foundation
import Testing
@testable import VaultCore
import VaultPrimitives
import VaultAutoFillEngine

@Suite("SSHAgentServer End-to-End Unix Socket Integration")
struct SSHAgentServerIntegrationTests {
    // MARK: - Mock Approval Prompter

    private actor MockPrompter: SSHApprovalPrompter {
        private var nextDecision: SSHApprovalDecision
        private(set) var receivedRequests: [SSHApprovalRequest] = []

        init(decision: SSHApprovalDecision) {
            self.nextDecision = decision
        }

        func setDecision(_ decision: SSHApprovalDecision) {
            self.nextDecision = decision
        }

        func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
            receivedRequests.append(request)
            return nextDecision
        }
    }

    // MARK: - Blocking POSIX AF_UNIX Test Client

    private struct POSIXAgentClient {
        let fd: Int32

        init(socketPath: String) throws {
            let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else {
                throw SSHAgentError.socketIOFailed(errno)
            }
            var addr = sockaddr_un()
            addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
            addr.sun_family = sa_family_t(AF_UNIX)
            let utf8 = Array(socketPath.utf8)
            withUnsafeMutableBytes(of: &addr.sun_path) { buf in
                buf.initializeMemory(as: UInt8.self, repeating: 0)
                for (i, b) in utf8.enumerated() {
                    buf[i] = b
                }
            }
            let rc = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard rc == 0 else {
                let err = errno
                _ = Darwin.close(fd)
                throw SSHAgentError.socketIOFailed(err)
            }
            self.fd = fd
        }

        func close() {
            _ = Darwin.close(fd)
        }

        func send(_ request: SSHAgentRequest) throws -> SSHAgentResponse {
            let frame = try SSHAgentProtocol.encodeRequest(request)
            try writeAll(frame)
            let header = try readExact(4)
            let length = try SSHAgentProtocol.decodeFrameHeader(header)
            let payload = try readExact(length)
            return try SSHAgentProtocol.decodeResponsePayload(payload)
        }

        func readExpectingEOF() -> Bool {
            var byte: UInt8 = 0
            let n = Darwin.read(fd, &byte, 1)
            return n == 0
        }

        private func writeAll(_ data: Data) throws {
            let bytes = Array(data)
            var written = 0
            while written < bytes.count {
                let n = bytes.withUnsafeBytes { raw in
                    Darwin.write(fd, raw.baseAddress!.advanced(by: written), bytes.count - written)
                }
                if n > 0 {
                    written += n
                } else if errno == EINTR {
                    continue
                } else {
                    throw SSHAgentError.socketIOFailed(errno)
                }
            }
        }

        private func readExact(_ count: Int) throws -> Data {
            var buffer = [UInt8](repeating: 0, count: count)
            var readTotal = 0
            while readTotal < count {
                let n = buffer.withUnsafeMutableBytes { raw in
                    Darwin.read(fd, raw.baseAddress!.advanced(by: readTotal), count - readTotal)
                }
                if n > 0 {
                    readTotal += n
                } else if n == 0 {
                    throw SSHAgentError.truncatedPacket
                } else if errno == EINTR {
                    continue
                } else {
                    throw SSHAgentError.socketIOFailed(errno)
                }
            }
            return Data(buffer)
        }
    }

    // MARK: - Temp Environment Helper

    private struct TestVaultContext {
        let rootDir: URL
        let socketPath: String
        let symlinkPath: String
        let database: VaultDatabase
        let keyring: VaultKeyring
        let userKey: SymmetricCryptoKey
        let accountID: String

        static func make() async throws -> TestVaultContext {
            // Keep Unix socket path short (< 104 bytes on Darwin).
            let shortID = String(UUID().uuidString.prefix(8))
            let rootDir = URL(fileURLWithPath: "/tmp", isDirectory: true)
                .appendingPathComponent("ov-ssh-\(shortID)", isDirectory: true)
            try FileManager.default.createDirectory(
                at: rootDir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
            )

            let dbURL = rootDir.appendingPathComponent("vault.sqlite")
            let dbPassphrase = Data("test-sqlcipher-passphrase-32bytes".utf8)
            let database = try VaultDatabase(databaseURL: dbURL, passphrase: dbPassphrase, mode: .readWrite)

            let accountID = "acct-\(shortID)"
            try await database.upsertAccount(AccountRow(id: accountID, email: "test@example.com"))
            try await database.upsertSession(AccountSessionRow(
                accountID: accountID,
                sessionID: UUID(),
                isActive: true
            ))

            let userKey = try SymmetricCryptoKey.random()
            let keyring = VaultKeyring()
            _ = try await keyring.unlock(accountID: accountID, userKey: userKey)

            return TestVaultContext(
                rootDir: rootDir,
                socketPath: rootDir.appendingPathComponent("agent.sock").path,
                symlinkPath: rootDir.appendingPathComponent("compat.sock").path,
                database: database,
                keyring: keyring,
                userKey: userKey,
                accountID: accountID
            )
        }

        func insertSSHKeyCipher(
            id: String,
            name: String,
            fixture: SSHTestKeyFixtures.GeneratedKey,
            usePKCS8: Bool = false
        ) async throws {
            let plaintext = PlaintextCipher(
                id: id,
                type: .sshKey,
                name: name,
                sshKey: PlaintextSshKey(
                    privateKey: usePKCS8 ? fixture.pkcs8PEM : fixture.openSSHPEM,
                    publicKey: fixture.authorizedPublicKeyLine,
                    keyFingerprint: fixture.fingerprint
                )
            )
            let encrypted = try await keyring.encryptCipher(
                accountID: accountID,
                plaintext: plaintext,
                generatePerItemKey: true
            )
            let nowISO = BitwardenJSON.formatISO8601Date(Date())
            let row = CipherRow(
                id: id,
                accountID: accountID,
                type: CipherType.sshKey.rawValue,
                revisionDate: nowISO,
                creationDate: nowISO,
                encName: encrypted.encName.stringValue,
                encNotes: encrypted.encNotes?.stringValue,
                encBlob: try encrypted.payload.encodedJSON(),
                encCipherKey: encrypted.encCipherKey?.stringValue
            )
            try await database.upsertCiphers([row])
        }

        func cleanup() async {
            userKey.erase()
            try? await database.suspendAndClose()
            try? FileManager.default.removeItem(at: rootDir)
        }
    }

    // MARK: - Tests

    @Test("End-to-end Unix socket: locked vs unlocked identities, Ed25519 sign + verify, cache + lock wipe, denied prompt")
    func endToEndUnixSocketIdentitiesSigningAndDenial() async throws {
        let ctx = try await TestVaultContext.make()
        let edFixture = try SSHTestKeyFixtures.generateEd25519(comment: "deploy@prod")
        let hostFixture = try SSHTestKeyFixtures.generateEd25519(comment: "host-github")
        try await ctx.insertSSHKeyCipher(id: "cipher-ed25519", name: "Production Deploy Key", fixture: edFixture)

        let knownHosts = SSHKnownHosts(lines: [
            "github.com ssh-ed25519 \(hostFixture.publicKeyBlob.base64EncodedString())",
        ])
        let prompter = MockPrompter(decision: .approved(duration: .untilLock))
        let config = SSHAgentConfiguration(
            socketPath: ctx.socketPath,
            compatibilitySymlinkPath: ctx.symlinkPath,
            knownHosts: knownHosts
        )
        let signedPeer = SSHPeerIdentity(
            uid: Darwin.geteuid(),
            pid: Darwin.getpid(),
            signingIdentifier: "com.apple.openssh.ssh",
            teamIdentifier: nil,
            executablePath: "/usr/bin/ssh",
            displayName: "ssh",
            isCodeSigned: true
        )
        let server = SSHAgentServer(
            configuration: config,
            database: ctx.database,
            keyring: ctx.keyring,
            prompter: prompter,
            peerResolver: { _ in signedPeer }
        )

        try await server.start()

        do {
            // Verify socket is 0o600 and compatibility symlink exists.
            var sockStat = stat()
            #expect(Darwin.lstat(ctx.socketPath, &sockStat) == 0)
            #expect((sockStat.st_mode & 0o777) == 0o600)
            var linkStat = stat()
            #expect(Darwin.lstat(ctx.symlinkPath, &linkStat) == 0)
            #expect((linkStat.st_mode & S_IFMT) == S_IFLNK)

            // 1. Unlocked REQUEST_IDENTITIES returns public key WITH item name.
            let client1 = try POSIXAgentClient(socketPath: ctx.symlinkPath)
            defer { client1.close() }

            let unlockedResponse = try client1.send(.requestIdentities)
            #expect(unlockedResponse == .identitiesAnswer([
                SSHAgentIdentity(publicKeyBlob: edFixture.publicKeyBlob, comment: "Production Deploy Key"),
            ]))

            // 2. Locked REQUEST_IDENTITIES returns ONLY public key with EMPTY comment (never leaks item name!).
            await ctx.keyring.lock(accountID: ctx.accountID)
            let lockedResponse = try client1.send(.requestIdentities)
            #expect(lockedResponse == .identitiesAnswer([
                SSHAgentIdentity(publicKeyBlob: edFixture.publicKeyBlob, comment: ""),
            ]))

            // 3. Re-unlock, bind session via session-bind@openssh.com, and sign host-bound userauth payload.
            _ = try await ctx.keyring.unlock(accountID: ctx.accountID, userKey: ctx.userKey)

            let sessionID = Data("real-ssh-exchange-hash-32-bytes!".utf8)
            let hostKey = try SSHSigningKey.parse(privateKeyPEM: hostFixture.openSSHPEM)
            let hostSig = try hostKey.sign(data: sessionID)
            let bindResp = try client1.send(.sessionBind(SSHSessionBindRequest(
                hostKeyBlob: hostFixture.publicKeyBlob,
                sessionID: sessionID,
                signatureBlob: hostSig,
                forwardingFlag: 0
            )))
            #expect(bindResp == .success)

            let userAuth = SSHUserAuthRequest(
                sessionID: sessionID,
                userName: "git",
                serviceName: "ssh-connection",
                methodName: SSHAgentProtocol.hostBoundMethodName,
                hasSignature: true,
                algorithmName: "ssh-ed25519",
                publicKeyBlob: edFixture.publicKeyBlob,
                hostKeyBlob: hostFixture.publicKeyBlob
            )
            let authPayload = userAuth.encode()

            let signResp = try client1.send(.signRequest(SSHSignRequest(
                keyBlob: edFixture.publicKeyBlob,
                data: authPayload,
                flags: 0
            )))

            guard case .signResponse(let sigBlob) = signResp else {
                Issue.record("Expected signResponse, got \(signResp)")
                await server.stop()
                await ctx.cleanup()
                return
            }

            // Verify signature cryptographically!
            #expect(try SSHSigningKey.verifySignature(sigBlob, for: authPayload, publicKeyBlob: edFixture.publicKeyBlob))

            // Verify prompter received full verified peer + host context.
            let requestsAfterFirst = await prompter.receivedRequests
            #expect(requestsAfterFirst.count == 1)
            let firstPrompt = try #require(requestsAfterFirst.first)
            #expect(firstPrompt.accountID == ctx.accountID)
            #expect(firstPrompt.cipherID == "cipher-ed25519")
            #expect(firstPrompt.itemName == "Production Deploy Key")
            #expect(firstPrompt.publicKeyFingerprint == edFixture.fingerprint)
            #expect(firstPrompt.verifiedHostKeyFingerprint == hostFixture.fingerprint)
            #expect(firstPrompt.verifiedHostName == "github.com")
            #expect(firstPrompt.peer.uid == Darwin.geteuid())
            #expect(firstPrompt.peer.pid == Darwin.getpid())
            #expect(firstPrompt.isVaultLocked == false)

            // 4. Second sign request on same peer + host hits SSHApprovalCache (prompter NOT called again).
            let signResp2 = try client1.send(.signRequest(SSHSignRequest(
                keyBlob: edFixture.publicKeyBlob,
                data: authPayload,
                flags: 0
            )))
            guard case .signResponse(let sigBlob2) = signResp2 else {
                Issue.record("Expected cached signResponse, got \(signResp2)")
                await server.stop()
                await ctx.cleanup()
                return
            }
            #expect(try SSHSigningKey.verifySignature(sigBlob2, for: authPayload, publicKeyBlob: edFixture.publicKeyBlob))
            #expect(await prompter.receivedRequests.count == 1)

            // 5. Lock vault -> approvalCache wipes automatically; re-unlock + set prompter to .denied -> SSH_AGENT_FAILURE.
            await ctx.keyring.lock(accountID: ctx.accountID)
            for _ in 0..<50 {
                if await server.approvalCache.activeCount() == 0 { break }
                try? await Task.sleep(for: .milliseconds(10))
            }
            #expect(await server.approvalCache.activeCount() == 0)

            _ = try await ctx.keyring.unlock(accountID: ctx.accountID, userKey: ctx.userKey)
            await prompter.setDecision(.denied)

            let deniedResp = try client1.send(.signRequest(SSHSignRequest(
                keyBlob: edFixture.publicKeyBlob,
                data: authPayload,
                flags: 0
            )))
            #expect(deniedResp == .failure)
            #expect(await prompter.receivedRequests.count == 2)

            await server.stop()
            // Verify socket and compatibility symlink were cleanly removed on stop().
            #expect(Darwin.lstat(ctx.socketPath, &sockStat) != 0)
            #expect(Darwin.lstat(ctx.symlinkPath, &linkStat) != 0)
        } catch {
            await server.stop()
            await ctx.cleanup()
            throw error
        }
        await ctx.cleanup()
    }

    @Test("End-to-end Unix socket rejects forwarded session-bind and closes connection immediately")
    func endToEndRejectsForwardedAgentConnection() async throws {
        let ctx = try await TestVaultContext.make()
        let hostFixture = try SSHTestKeyFixtures.generateEd25519()
        let prompter = MockPrompter(decision: .approved(duration: .once))
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            database: ctx.database,
            keyring: ctx.keyring,
            prompter: prompter
        )

        try await server.start()
        do {
            let client = try POSIXAgentClient(socketPath: ctx.socketPath)
            defer { client.close() }

            let sessionID = Data("forwarded-session-id".utf8)
            let hostKey = try SSHSigningKey.parse(privateKeyPEM: hostFixture.openSSHPEM)
            let hostSig = try hostKey.sign(data: sessionID)

            let response = try client.send(.sessionBind(SSHSessionBindRequest(
                hostKeyBlob: hostFixture.publicKeyBlob,
                sessionID: sessionID,
                signatureBlob: hostSig,
                forwardingFlag: 1
            )))
            #expect(response == .failure)
            // Server must close the connection immediately after rejecting forwarding.
            #expect(client.readExpectingEOF())
        } catch {
            await server.stop()
            await ctx.cleanup()
            throw error
        }

        await server.stop()
        await ctx.cleanup()
    }

    @Test("End-to-end Unix socket handles RSA SHA-2 preference, rejects SHA-1 without prompting, and enforces read-only surface")
    func endToEndRSASigningAndReadOnlySurface() async throws {
        let ctx = try await TestVaultContext.make()
        let rsaFixture = try SSHTestKeyFixtures.generateRSA(bits: 2048, comment: "rsa-key")
        try await ctx.insertSSHKeyCipher(
            id: "cipher-rsa",
            name: "RSA PKCS8 Key",
            fixture: rsaFixture,
            usePKCS8: true
        )

        let prompter = MockPrompter(decision: .approved(duration: .once))
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            database: ctx.database,
            keyring: ctx.keyring,
            prompter: prompter
        )

        try await server.start()
        do {
            let client = try POSIXAgentClient(socketPath: ctx.socketPath)
            defer { client.close() }

            // Mutating ADD_IDENTITY (17) is rejected with FAILURE.
            #expect(try client.send(.unsupported(17)) == .failure)

            // Unknown extension returns EXTENSION_FAILURE.
            #expect(try client.send(.unsupportedExtension("unknown@example.com")) == .extensionFailure)

            // Legacy RSA SHA-1 (flags == 0) returns FAILURE WITHOUT even prompting the user.
            let payload = Data("unbound-sign-payload".utf8)
            let sha1Resp = try client.send(.signRequest(SSHSignRequest(
                keyBlob: rsaFixture.publicKeyBlob,
                data: payload,
                flags: 0
            )))
            #expect(sha1Resp == .failure)
            #expect(await prompter.receivedRequests.isEmpty)

            // flags == 6 prefers rsa-sha2-512 and verifies cleanly.
            let sha2Resp = try client.send(.signRequest(SSHSignRequest(
                keyBlob: rsaFixture.publicKeyBlob,
                data: payload,
                flags: SSHSignatureFlags.rsaSHA2_256 | SSHSignatureFlags.rsaSHA2_512
            )))
            guard case .signResponse(let sigBlob) = sha2Resp else {
                Issue.record("Expected RSA signResponse, got \(sha2Resp)")
                await server.stop()
                await ctx.cleanup()
                return
            }
            var sigReader = SSHWireReader(sigBlob)
            #expect(try sigReader.readString() == "rsa-sha2-512")
            #expect(try SSHSigningKey.verifySignature(sigBlob, for: payload, publicKeyBlob: rsaFixture.publicKeyBlob))
            #expect(await prompter.receivedRequests.count == 1)
        } catch {
            await server.stop()
            await ctx.cleanup()
            throw error
        }

        await server.stop()
        await ctx.cleanup()
    }

    @Test("Server safely replaces a stale ECONNREFUSED Unix socket owned by current UID")
    func staleSocketCleanup() async throws {
        let ctx = try await TestVaultContext.make()

        // Create a stale Unix socket (bind, then close without unlinking).
        let staleFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(staleFD >= 0)
        var addr = sockaddr_un()
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        addr.sun_family = sa_family_t(AF_UNIX)
        let utf8 = Array(ctx.socketPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            buf.initializeMemory(as: UInt8.self, repeating: 0)
            for (i, b) in utf8.enumerated() { buf[i] = b }
        }
        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(staleFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        #expect(bindRC == 0)
        _ = Darwin.close(staleFD)

        let prompter = MockPrompter(decision: .denied)
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            database: ctx.database,
            keyring: ctx.keyring,
            prompter: prompter
        )

        do {
            // Must detect ECONNREFUSED, unlink stale socket, and bind cleanly.
            try await server.start()
            #expect(await server.isRunning)

            // A second server attempting to bind the same LIVE socket must fail with .socketInUse.
            let secondServer = SSHAgentServer(
                configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
                database: ctx.database,
                keyring: ctx.keyring,
                prompter: prompter
            )
            await #expect(throws: SSHAgentError.socketInUse) {
                try await secondServer.start()
            }
        } catch {
            await server.stop()
            await ctx.cleanup()
            throw error
        }

        await server.stop()
        await ctx.cleanup()
    }

    @Test("Concurrent sign requests serialize approval prompts strictly one at a time")
    func concurrentSignRequestsSerializePromptsFIFO() async throws {
        actor SerializationProbePrompter: SSHApprovalPrompter {
            private var inFlight = 0
            private(set) var maxConcurrent = 0
            private(set) var totalCalls = 0

            func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
                inFlight += 1
                totalCalls += 1
                if inFlight > maxConcurrent {
                    maxConcurrent = inFlight
                }
                try? await Task.sleep(for: .milliseconds(40))
                inFlight -= 1
                return .approved(duration: .once)
            }
        }

        let ctx = try await TestVaultContext.make()
        let edFixture = try SSHTestKeyFixtures.generateEd25519()
        try await ctx.insertSSHKeyCipher(id: "cipher-ed-fifo", name: "FIFO Key", fixture: edFixture)

        let prompter = SerializationProbePrompter()
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            database: ctx.database,
            keyring: ctx.keyring,
            prompter: prompter
        )

        try await server.start()

        let socketPath = ctx.socketPath
        let keyBlob = edFixture.publicKeyBlob
        let results: [Bool] = await withTaskGroup(of: Bool.self) { group in
            for i in 0..<3 {
                group.addTask {
                    do {
                        let client = try POSIXAgentClient(socketPath: socketPath)
                        defer { client.close() }
                        let payload = Data("concurrent-msg-\(i)".utf8)
                        let resp = try client.send(.signRequest(SSHSignRequest(
                            keyBlob: keyBlob,
                            data: payload,
                            flags: 0
                        )))
                        if case .signResponse(let sig) = resp {
                            return (try? SSHSigningKey.verifySignature(sig, for: payload, publicKeyBlob: keyBlob)) ?? false
                        }
                        return false
                    } catch {
                        return false
                    }
                }
            }
            var collected: [Bool] = []
            for await ok in group {
                collected.append(ok)
            }
            return collected
        }

        #expect(results == [true, true, true])
        #expect(await prompter.totalCalls == 3)
        #expect(await prompter.maxConcurrent == 1)

        await server.stop()
        await ctx.cleanup()
    }

    @Test("Unsigned peers clamp cached approval durations (.untilLock and .minutes) to .once and reprompt every time")
    func unsignedPeerApprovalDurationClampedToOnce() async throws {
        let ctx = try await TestVaultContext.make()
        let edFixture = try SSHTestKeyFixtures.generateEd25519(comment: "unsigned-peer-test")
        let hostFixture = try SSHTestKeyFixtures.generateEd25519(comment: "host-unsigned-test")
        try await ctx.insertSSHKeyCipher(id: "cipher-unsigned", name: "Unsigned Test Key", fixture: edFixture)

        let knownHosts = SSHKnownHosts(lines: [
            "staging.example.com ssh-ed25519 \(hostFixture.publicKeyBlob.base64EncodedString())",
        ])
        let unsignedPeer = SSHPeerIdentity(
            uid: Darwin.geteuid(),
            pid: Darwin.getpid(),
            signingIdentifier: nil,
            teamIdentifier: nil,
            executablePath: "/tmp/ssh",
            displayName: "ssh",
            isCodeSigned: false
        )

        let prompter = MockPrompter(decision: .approved(duration: .untilLock))
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(
                socketPath: ctx.socketPath,
                knownHosts: knownHosts
            ),
            database: ctx.database,
            keyring: ctx.keyring,
            prompter: prompter,
            peerResolver: { _ in unsignedPeer }
        )

        try await server.start()
        do {
            let client = try POSIXAgentClient(socketPath: ctx.socketPath)
            defer { client.close() }

            // Bind session so hostKeyFingerprint is present (which WOULD enable caching for signed peers).
            let sessionID = Data("unsigned-peer-session-id-32bytes".utf8)
            let hostKey = try SSHSigningKey.parse(privateKeyPEM: hostFixture.openSSHPEM)
            let hostSig = try hostKey.sign(data: sessionID)
            #expect(try client.send(.sessionBind(SSHSessionBindRequest(
                hostKeyBlob: hostFixture.publicKeyBlob,
                sessionID: sessionID,
                signatureBlob: hostSig,
                forwardingFlag: 0
            ))) == .success)

            let authPayload = SSHUserAuthRequest(
                sessionID: sessionID,
                userName: "git",
                serviceName: "ssh-connection",
                methodName: SSHAgentProtocol.hostBoundMethodName,
                hasSignature: true,
                algorithmName: "ssh-ed25519",
                publicKeyBlob: edFixture.publicKeyBlob,
                hostKeyBlob: hostFixture.publicKeyBlob
            ).encode()

            // 1. Even with `.untilLock`, two sign requests from an unsigned peer MUST prompt twice and cache 0 entries.
            for expectedPromptCount in 1...2 {
                let resp = try client.send(.signRequest(SSHSignRequest(
                    keyBlob: edFixture.publicKeyBlob,
                    data: authPayload,
                    flags: 0
                )))
                guard case .signResponse(let sigBlob) = resp else {
                    Issue.record("Expected signResponse, got \(resp)")
                    await server.stop()
                    await ctx.cleanup()
                    return
                }
                #expect(try SSHSigningKey.verifySignature(sigBlob, for: authPayload, publicKeyBlob: edFixture.publicKeyBlob))
                #expect(await prompter.receivedRequests.count == expectedPromptCount)
                #expect(await server.approvalCache.activeCount() == 0)
            }

            // 2. With `.minutes(15)`, an unsigned peer MUST STILL be clamped to `.once` and prompt on every request.
            await prompter.setDecision(.approved(duration: .minutes(15)))
            for expectedPromptCount in 3...4 {
                let resp = try client.send(.signRequest(SSHSignRequest(
                    keyBlob: edFixture.publicKeyBlob,
                    data: authPayload,
                    flags: 0
                )))
                guard case .signResponse(let sigBlob) = resp else {
                    Issue.record("Expected signResponse, got \(resp)")
                    await server.stop()
                    await ctx.cleanup()
                    return
                }
                #expect(try SSHSigningKey.verifySignature(sigBlob, for: authPayload, publicKeyBlob: edFixture.publicKeyBlob))
                #expect(await prompter.receivedRequests.count == expectedPromptCount)
                #expect(await server.approvalCache.activeCount() == 0)
            }
        } catch {
            await server.stop()
            await ctx.cleanup()
            throw error
        }

        await server.stop()
        await ctx.cleanup()
    }

    @Test("Locked-vault .once approval signs and immediately re-locks via ephemeralRelockHandler")
    func lockedVaultOnceApprovalRelocksEphemerally() async throws {
        let ctx = try await TestVaultContext.make()
        let edFixture = try SSHTestKeyFixtures.generateEd25519(comment: "ephemeral-relock-test")
        try await ctx.insertSSHKeyCipher(id: "cipher-ephemeral", name: "Ephemeral Test Key", fixture: edFixture)
        try await ctx.database.replaceSSHPublicIdentities(
            [
                SSHPublicIdentityRow(
                    accountID: ctx.accountID,
                    cipherID: "cipher-ephemeral",
                    name: "Ephemeral Test Key",
                    publicKey: edFixture.authorizedPublicKeyLine
                ),
            ],
            accountID: ctx.accountID
        )

        // Start with the vault locked.
        await ctx.keyring.lock(accountID: ctx.accountID)
        #expect(await ctx.keyring.isUnlocked(accountID: ctx.accountID) == false)

        actor EphemeralUnlockPrompter: SSHApprovalPrompter {
            let keyring: VaultKeyring
            let accountID: String
            let userKey: SymmetricCryptoKey
            private(set) var promptCount = 0

            init(keyring: VaultKeyring, accountID: String, userKey: SymmetricCryptoKey) {
                self.keyring = keyring
                self.accountID = accountID
                self.userKey = userKey
            }

            func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
                promptCount += 1
                #expect(request.isVaultLocked == true)
                _ = try? await keyring.unlock(accountID: accountID, userKey: userKey)
                return .approved(duration: .once)
            }
        }

        let prompter = EphemeralUnlockPrompter(
            keyring: ctx.keyring,
            accountID: ctx.accountID,
            userKey: ctx.userKey
        )
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            database: ctx.database,
            keyring: ctx.keyring,
            prompter: prompter,
            ephemeralRelockHandler: { accountID in
                await ctx.keyring.lock(accountID: accountID)
            }
        )

        try await server.start()
        do {
            let client = try POSIXAgentClient(socketPath: ctx.socketPath)
            defer { client.close() }

            let payload = Data("ephemeral-sign-payload".utf8)
            let resp = try client.send(.signRequest(SSHSignRequest(
                keyBlob: edFixture.publicKeyBlob,
                data: payload,
                flags: 0
            )))
            guard case .signResponse(let sigBlob) = resp else {
                Issue.record("Expected signResponse, got \(resp)")
                await server.stop()
                await ctx.cleanup()
                return
            }
            #expect(try SSHSigningKey.verifySignature(sigBlob, for: payload, publicKeyBlob: edFixture.publicKeyBlob))
            #expect(await prompter.promptCount == 1)
            #expect(await ctx.keyring.isUnlocked(accountID: ctx.accountID) == false)
        } catch {
            await server.stop()
            await ctx.cleanup()
            throw error
        }

        await server.stop()
        await ctx.cleanup()
    }
}
