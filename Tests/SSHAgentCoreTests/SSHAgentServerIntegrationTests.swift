import CryptoKit
import Darwin
import Foundation
#if os(macOS)
import Security
#endif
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

    @Test("stop() immediately cancels queued withSerializedPrompt waiters instead of stalling for approvalTimeout")
    func stopImmediatelyCancelsQueuedPromptWaiters() async throws {
        let ctx = try await TestVaultContext.make()
        let edFixture = try SSHTestKeyFixtures.generateEd25519(comment: "cancel-test@example")
        try await ctx.insertSSHKeyCipher(id: "ssh-cancel", name: "Cancel Key", fixture: edFixture)

        actor BlockingPrompter: SSHApprovalPrompter {
            private let startedCont: AsyncStream<Void>.Continuation
            private var promptCount = 0

            init(startedCont: AsyncStream<Void>.Continuation) {
                self.startedCont = startedCont
            }

            func count() -> Int { promptCount }

            func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
                promptCount += 1
                startedCont.yield()
                // Sleep until cancelled (much longer than test budget).
                try? await Task.sleep(for: .seconds(60))
                return .denied
            }
        }

        let (startedStream, startedCont) = AsyncStream<Void>.makeStream()
        let prompter = BlockingPrompter(startedCont: startedCont)
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(
                socketPath: ctx.socketPath,
                approvalTimeout: .seconds(60)
            ),
            database: ctx.database,
            keyring: ctx.keyring,
            prompter: prompter
        )

        try await server.start()

        let signReq = SSHSignRequest(
            keyBlob: edFixture.publicKeyBlob,
            data: Data("queued-payload".utf8),
            flags: 0
        )

        // Client 1 enters the prompter and holds the prompt slot.
        let client1 = try POSIXAgentClient(socketPath: ctx.socketPath)
        let client1Task = Task.detached {
            _ = try? client1.send(.signRequest(signReq))
        }
        for await _ in startedStream { break }

        // Client 2 queues behind Client 1 in `withSerializedPrompt`.
        let client2 = try POSIXAgentClient(socketPath: ctx.socketPath)
        let client2Task = Task.detached {
            _ = try? client2.send(.signRequest(signReq))
        }
        try await Task.sleep(for: .milliseconds(100))

        // `stop()` must unblock both active and queued prompt waiters quickly (< 3s, not 60s).
        let stopStart = ContinuousClock.now
        await server.stop()
        let elapsed = stopStart.duration(to: .now)

        client1.close()
        client2.close()
        await client1Task.value
        await client2Task.value
        await ctx.cleanup()

        #expect(elapsed < .seconds(3))
        #expect(await prompter.count() == 1)
    }

    @Test("Stale SSH identity cache refreshes when cipher revisionDate changes on rename")
    func staleIdentityCacheRefreshesOnRevisionChange() async throws {
        let ctx = try await TestVaultContext.make()
        let edFixture = try SSHTestKeyFixtures.generateEd25519(comment: "rename@example")
        try await ctx.insertSSHKeyCipher(id: "ssh-rename", name: "Original Key Name", fixture: edFixture)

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

            // 1. Prime cache with original name.
            let resp1 = try client.send(.requestIdentities)
            guard case .identitiesAnswer(let ids1) = resp1 else {
                Issue.record("Expected identitiesAnswer, got \(resp1)")
                await server.stop()
                await ctx.cleanup()
                return
            }
            #expect(ids1.count == 1)
            #expect(ids1[0].comment == "Original Key Name")

            // 2. Rename cipher with a newer revisionDate (same cipherID!).
            let renamedPlaintext = PlaintextCipher(
                id: "ssh-rename",
                type: .sshKey,
                name: "Renamed Prod Key",
                sshKey: PlaintextSshKey(
                    privateKey: edFixture.openSSHPEM,
                    publicKey: edFixture.authorizedPublicKeyLine,
                    keyFingerprint: edFixture.fingerprint
                )
            )
            let encrypted = try await ctx.keyring.encryptCipher(
                accountID: ctx.accountID,
                plaintext: renamedPlaintext,
                generatePerItemKey: true
            )
            let newerISO = BitwardenJSON.formatISO8601Date(Date().addingTimeInterval(60))
            let updatedRow = CipherRow(
                id: "ssh-rename",
                accountID: ctx.accountID,
                type: CipherType.sshKey.rawValue,
                revisionDate: newerISO,
                creationDate: newerISO,
                encName: encrypted.encName.stringValue,
                encNotes: encrypted.encNotes?.stringValue,
                encBlob: try encrypted.payload.encodedJSON(),
                encCipherKey: encrypted.encCipherKey?.stringValue
            )
            try await ctx.database.upsertCiphers([updatedRow])

            // 3. REQUEST_IDENTITIES must detect revisionDate change and return the new name.
            let resp2 = try client.send(.requestIdentities)
            guard case .identitiesAnswer(let ids2) = resp2 else {
                Issue.record("Expected identitiesAnswer, got \(resp2)")
                await server.stop()
                await ctx.cleanup()
                return
            }
            #expect(ids2.count == 1)
            #expect(ids2[0].comment == "Renamed Prod Key")

            // 4. Rename again without calling REQUEST_IDENTITIES first, then SIGN_REQUEST directly:
            //    prompt must receive the fresh name from the refreshed cache.
            let thirdPlaintext = PlaintextCipher(
                id: "ssh-rename",
                type: .sshKey,
                name: "Third Key Name",
                sshKey: PlaintextSshKey(
                    privateKey: edFixture.openSSHPEM,
                    publicKey: edFixture.authorizedPublicKeyLine,
                    keyFingerprint: edFixture.fingerprint
                )
            )
            let encrypted3 = try await ctx.keyring.encryptCipher(
                accountID: ctx.accountID,
                plaintext: thirdPlaintext,
                generatePerItemKey: true
            )
            let newestISO = BitwardenJSON.formatISO8601Date(Date().addingTimeInterval(120))
            try await ctx.database.upsertCiphers([CipherRow(
                id: "ssh-rename",
                accountID: ctx.accountID,
                type: CipherType.sshKey.rawValue,
                revisionDate: newestISO,
                creationDate: newestISO,
                encName: encrypted3.encName.stringValue,
                encNotes: encrypted3.encNotes?.stringValue,
                encBlob: try encrypted3.payload.encodedJSON(),
                encCipherKey: encrypted3.encCipherKey?.stringValue
            )])

            let signResp = try client.send(.signRequest(SSHSignRequest(
                keyBlob: edFixture.publicKeyBlob,
                data: Data("sign-after-rename".utf8),
                flags: 0
            )))
            guard case .signResponse = signResp else {
                Issue.record("Expected signResponse, got \(signResp)")
                await server.stop()
                await ctx.cleanup()
                return
            }
            let prompts = await prompter.receivedRequests
            #expect(prompts.last?.itemName == "Third Key Name")
        } catch {
            await server.stop()
            await ctx.cleanup()
            throw error
        }

        await server.stop()
        await ctx.cleanup()
    }

    @Test("Ineligible trashed or archived SSH key in public cache is rejected BEFORE prompting")
    func ineligibleTrashedOrArchivedKeyRejectedBeforePrompt() async throws {
        let ctx = try await TestVaultContext.make()
        let trashedKey = try SSHTestKeyFixtures.generateEd25519(comment: "trashed@example")
        let archivedKey = try SSHTestKeyFixtures.generateEd25519(comment: "archived@example")
        try await ctx.insertSSHKeyCipher(id: "ssh-trashed", name: "Trashed Key", fixture: trashedKey)
        try await ctx.insertSSHKeyCipher(id: "ssh-archived", name: "Archived Key", fixture: archivedKey)

        // Seed stale rows in ssh_public_identities as if cached before trash/archive.
        try await ctx.database.replaceSSHPublicIdentities([
            SSHPublicIdentityRow(
                accountID: ctx.accountID,
                cipherID: "ssh-trashed",
                name: "Trashed Key",
                publicKey: trashedKey.authorizedPublicKeyLine
            ),
            SSHPublicIdentityRow(
                accountID: ctx.accountID,
                cipherID: "ssh-archived",
                name: "Archived Key",
                publicKey: archivedKey.authorizedPublicKeyLine
            ),
        ], accountID: ctx.accountID)

        // Now mark one trashed and one archived in the cipher table while leaving cache stale.
        let nowISO = BitwardenJSON.formatISO8601Date(Date().addingTimeInterval(30))
        if let trashedRow = try await ctx.database.cipher(id: "ssh-trashed", accountID: ctx.accountID) {
            try await ctx.database.upsertCiphers([CipherRow(
                id: trashedRow.id,
                accountID: trashedRow.accountID,
                type: trashedRow.type,
                revisionDate: nowISO,
                creationDate: trashedRow.creationDate,
                deletedDate: nowISO,
                encName: trashedRow.encName,
                encNotes: trashedRow.encNotes,
                encBlob: trashedRow.encBlob,
                encCipherKey: trashedRow.encCipherKey
            )])
        }
        if let archivedRow = try await ctx.database.cipher(id: "ssh-archived", accountID: ctx.accountID) {
            try await ctx.database.upsertCiphers([CipherRow(
                id: archivedRow.id,
                accountID: archivedRow.accountID,
                type: archivedRow.type,
                revisionDate: nowISO,
                creationDate: archivedRow.creationDate,
                archivedDate: nowISO,
                encName: archivedRow.encName,
                encNotes: archivedRow.encNotes,
                encBlob: archivedRow.encBlob,
                encCipherKey: archivedRow.encCipherKey
            )])
        }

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

            let respTrashed = try client.send(.signRequest(SSHSignRequest(
                keyBlob: trashedKey.publicKeyBlob,
                data: Data("should-not-prompt".utf8),
                flags: 0
            )))
            #expect(respTrashed == .failure)

            let respArchived = try client.send(.signRequest(SSHSignRequest(
                keyBlob: archivedKey.publicKeyBlob,
                data: Data("should-not-prompt-archived".utf8),
                flags: 0
            )))
            #expect(respArchived == .failure)

            // Crucially, the user must NEVER have been prompted for either ineligible key.
            #expect(await prompter.receivedRequests.isEmpty)
        } catch {
            await server.stop()
            await ctx.cleanup()
            throw error
        }

        await server.stop()
        await ctx.cleanup()
    }

    @Test("Peers with disabled library validation are clamped to .once and ineligible for approval caching")
    func libraryValidationDisabledPeersClampedToOnce() async throws {
        #if os(macOS)
        // Verify pure entitlement / status evaluation helper directly.
        #expect(SSHPeerIdentity.evaluateLibraryValidation(
            staticFlags: SSHPeerIdentity.csHardenedRuntime,
            dynamicStatus: SecCodeStatus.valid.rawValue | SSHPeerIdentity.csRequireLibraryValidation,
            entitlements: nil,
            isApplePlatformAnchor: false
        ) == true)

        #expect(SSHPeerIdentity.evaluateLibraryValidation(
            staticFlags: SSHPeerIdentity.csHardenedRuntime,
            dynamicStatus: SecCodeStatus.valid.rawValue,
            entitlements: ["com.apple.security.cs.disable-library-validation": true],
            isApplePlatformAnchor: false
        ) == false)

        #expect(SSHPeerIdentity.evaluateLibraryValidation(
            staticFlags: SSHPeerIdentity.csHardenedRuntime,
            dynamicStatus: SecCodeStatus.valid.rawValue,
            entitlements: ["com.apple.security.cs.allow-dyld-environment-variables": true],
            isApplePlatformAnchor: true
        ) == false)

        #expect(SSHPeerIdentity.evaluateLibraryValidation(
            staticFlags: SSHPeerIdentity.csHardenedRuntime,
            dynamicStatus: SecCodeStatus.valid.rawValue | SecCodeStatus.debugged.rawValue,
            entitlements: nil,
            isApplePlatformAnchor: false
        ) == false)
        #endif

        // End-to-end: a signed peer with `isLibraryValidationEnforced == false` must NOT cache `.untilLock`.
        let ctx = try await TestVaultContext.make()
        let edFixture = try SSHTestKeyFixtures.generateEd25519(comment: "lv@example")
        try await ctx.insertSSHKeyCipher(id: "ssh-lv", name: "LV Key", fixture: edFixture)

        let injectablePeer = SSHPeerIdentity(
            uid: Darwin.geteuid(),
            pid: 9999,
            signingIdentifier: "com.example.injectable",
            teamIdentifier: "TEAM123456",
            executablePath: "/Applications/Injectable.app/Contents/MacOS/Injectable",
            displayName: "Injectable",
            isCodeSigned: true,
            isLibraryValidationEnforced: false
        )
        #expect(injectablePeer.canCacheApproval == false)

        let prompter = MockPrompter(decision: .approved(duration: .untilLock))
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            database: ctx.database,
            keyring: ctx.keyring,
            prompter: prompter,
            peerResolver: { _ in injectablePeer }
        )
        try await server.start()

        do {
            let client = try POSIXAgentClient(socketPath: ctx.socketPath)
            defer { client.close() }

            // Bind session so caching WOULD normally apply if peer were eligible.
            let hostFixture = try SSHTestKeyFixtures.generateEd25519(comment: "host@example")
            let sessionID = Data(repeating: 0x33, count: 32)
            let hostSigningKey = try SSHSigningKey.parse(privateKeyPEM: hostFixture.openSSHPEM)
            let bindSig = try hostSigningKey.sign(data: sessionID)
            let bindResp = try client.send(.sessionBind(SSHSessionBindRequest(
                hostKeyBlob: hostFixture.publicKeyBlob,
                sessionID: sessionID,
                signatureBlob: bindSig,
                forwardingFlag: 0
            )))
            #expect(bindResp == .success)

            let userAuthData = SSHUserAuthRequest(
                sessionID: sessionID,
                userName: "alice",
                serviceName: "ssh-connection",
                methodName: SSHAgentProtocol.hostBoundMethodName,
                hasSignature: true,
                algorithmName: "ssh-ed25519",
                publicKeyBlob: edFixture.publicKeyBlob,
                hostKeyBlob: hostFixture.publicKeyBlob
            ).encode()

            // Sign twice: both requests MUST prompt because the peer is clamped to .once.
            let resp1 = try client.send(.signRequest(SSHSignRequest(
                keyBlob: edFixture.publicKeyBlob,
                data: userAuthData,
                flags: 0
            )))
            let resp2 = try client.send(.signRequest(SSHSignRequest(
                keyBlob: edFixture.publicKeyBlob,
                data: userAuthData,
                flags: 0
            )))
            guard case .signResponse = resp1, case .signResponse = resp2 else {
                Issue.record("Expected both signs to succeed, got \(resp1), \(resp2)")
                await server.stop()
                await ctx.cleanup()
                return
            }
            #expect(await prompter.receivedRequests.count == 2)
            #expect(await server.approvalCache.activeCount() == 0)
        } catch {
            await server.stop()
            await ctx.cleanup()
            throw error
        }

        await server.stop()
        await ctx.cleanup()
    }

    @Test("SSHPeerIdentity.evaluateLibraryValidation rejects get-task-allow, CS_GET_TASK_ALLOW, and cs.debugger")
    func evaluateLibraryValidationRejectsGetTaskAllowAndDebugger() {
        #if os(macOS)
        // Entitlement `com.apple.security.get-task-allow` must be rejected even with hardened runtime + LV.
        #expect(SSHPeerIdentity.evaluateLibraryValidation(
            staticFlags: SSHPeerIdentity.csHardenedRuntime | SSHPeerIdentity.csRequireLibraryValidation,
            dynamicStatus: SecCodeStatus.valid.rawValue | SSHPeerIdentity.csRequireLibraryValidation,
            entitlements: ["com.apple.security.get-task-allow": true],
            isApplePlatformAnchor: false
        ) == false)

        // Entitlement `com.apple.security.cs.debugger` must be rejected even for Apple platform anchors.
        #expect(SSHPeerIdentity.evaluateLibraryValidation(
            staticFlags: SSHPeerIdentity.csHardenedRuntime | SSHPeerIdentity.csRequireLibraryValidation,
            dynamicStatus: SecCodeStatus.valid.rawValue | SecCodeStatus.platform.rawValue,
            entitlements: ["com.apple.security.cs.debugger": true],
            isApplePlatformAnchor: true
        ) == false)

        // Static `CS_GET_TASK_ALLOW` flag must be rejected.
        #expect(SSHPeerIdentity.evaluateLibraryValidation(
            staticFlags: SSHPeerIdentity.csHardenedRuntime | SSHPeerIdentity.csGetTaskAllow,
            dynamicStatus: SecCodeStatus.valid.rawValue | SSHPeerIdentity.csRequireLibraryValidation,
            entitlements: nil,
            isApplePlatformAnchor: false
        ) == false)

        // Dynamic `CS_GET_TASK_ALLOW` status bit must be rejected.
        #expect(SSHPeerIdentity.evaluateLibraryValidation(
            staticFlags: SSHPeerIdentity.csHardenedRuntime,
            dynamicStatus: SecCodeStatus.valid.rawValue
                | SSHPeerIdentity.csRequireLibraryValidation
                | SSHPeerIdentity.csGetTaskAllow,
            entitlements: nil,
            isApplePlatformAnchor: false
        ) == false)
        #endif
    }

    @Test("Locked handleRequestIdentities excludes trashed and archived keys even when cached in ssh_public_identities")
    func lockedRequestIdentitiesExcludesTrashedAndArchivedKeys() async throws {
        let ctx = try await TestVaultContext.make()
        let activeKey = try SSHTestKeyFixtures.generateEd25519(comment: "active@example")
        let trashedKey = try SSHTestKeyFixtures.generateEd25519(comment: "trashed@example")
        let archivedKey = try SSHTestKeyFixtures.generateEd25519(comment: "archived@example")

        try await ctx.insertSSHKeyCipher(id: "ssh-active", name: "Active Key", fixture: activeKey)
        try await ctx.insertSSHKeyCipher(id: "ssh-trashed", name: "Trashed Key", fixture: trashedKey)
        try await ctx.insertSSHKeyCipher(id: "ssh-archived", name: "Archived Key", fixture: archivedKey)

        // Populate ssh_public_identities with all three keys (simulating pre-trash/archive cache).
        try await ctx.database.replaceSSHPublicIdentities([
            SSHPublicIdentityRow(
                accountID: ctx.accountID,
                cipherID: "ssh-active",
                name: "Active Key",
                publicKey: activeKey.authorizedPublicKeyLine
            ),
            SSHPublicIdentityRow(
                accountID: ctx.accountID,
                cipherID: "ssh-trashed",
                name: "Trashed Key",
                publicKey: trashedKey.authorizedPublicKeyLine
            ),
            SSHPublicIdentityRow(
                accountID: ctx.accountID,
                cipherID: "ssh-archived",
                name: "Archived Key",
                publicKey: archivedKey.authorizedPublicKeyLine
            ),
        ], accountID: ctx.accountID)

        // Now mark the two ciphers trashed/archived in SQL without clearing ssh_public_identities.
        let nowISO = BitwardenJSON.formatISO8601Date(Date())
        let trashedRow = try #require(try await ctx.database.cipher(id: "ssh-trashed", accountID: ctx.accountID))
        try await ctx.database.upsertCiphers([CipherRow(
            id: trashedRow.id,
            accountID: trashedRow.accountID,
            type: trashedRow.type,
            revisionDate: nowISO,
            creationDate: trashedRow.creationDate,
            deletedDate: nowISO,
            encName: trashedRow.encName,
            encNotes: trashedRow.encNotes,
            encBlob: trashedRow.encBlob,
            encCipherKey: trashedRow.encCipherKey
        )])

        let archivedRow = try #require(try await ctx.database.cipher(id: "ssh-archived", accountID: ctx.accountID))
        try await ctx.database.upsertCiphers([CipherRow(
            id: archivedRow.id,
            accountID: archivedRow.accountID,
            type: archivedRow.type,
            revisionDate: nowISO,
            creationDate: archivedRow.creationDate,
            archivedDate: nowISO,
            encName: archivedRow.encName,
            encNotes: archivedRow.encNotes,
            encBlob: archivedRow.encBlob,
            encCipherKey: archivedRow.encCipherKey
        )])

        // Lock the vault and query REQUEST_IDENTITIES.
        await ctx.keyring.lock(accountID: ctx.accountID)

        let prompter = MockPrompter(decision: .denied)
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

            let response = try client.send(.requestIdentities)
            guard case .identitiesAnswer(let identities) = response else {
                Issue.record("Expected identitiesAnswer, got \(response)")
                await server.stop()
                await ctx.cleanup()
                return
            }
            #expect(identities.count == 1)
            #expect(identities.first?.publicKeyBlob == activeKey.publicKeyBlob)
            #expect(identities.first?.comment == "")
        } catch {
            await server.stop()
            await ctx.cleanup()
            throw error
        }

        await server.stop()
        await ctx.cleanup()
    }

    @Test("Queued signing request R2 preserves vault unlocked by R1 with .untilLock instead of ephemerally re-locking")
    func queuedSignRequestPreservesUnlockedVaultAfterFirstRequestUnlocksUntilLock() async throws {
        let ctx = try await TestVaultContext.make()
        let key1 = try SSHTestKeyFixtures.generateEd25519(comment: "key1@example")
        let key2 = try SSHTestKeyFixtures.generateEd25519(comment: "key2@example")
        try await ctx.insertSSHKeyCipher(id: "ssh-k1", name: "Key 1", fixture: key1)
        try await ctx.insertSSHKeyCipher(id: "ssh-k2", name: "Key 2", fixture: key2)

        // Seed public identity cache while unlocked, then lock the vault.
        try await ctx.database.replaceSSHPublicIdentities([
            SSHPublicIdentityRow(
                accountID: ctx.accountID,
                cipherID: "ssh-k1",
                name: "Key 1",
                publicKey: key1.authorizedPublicKeyLine
            ),
            SSHPublicIdentityRow(
                accountID: ctx.accountID,
                cipherID: "ssh-k2",
                name: "Key 2",
                publicKey: key2.authorizedPublicKeyLine
            ),
        ], accountID: ctx.accountID)
        await ctx.keyring.lock(accountID: ctx.accountID)

        actor SequencedUnlockPrompter: SSHApprovalPrompter {
            let keyring: VaultKeyring
            let userKey: SymmetricCryptoKey
            let accountID: String
            var calls: [SSHApprovalRequest] = []

            init(keyring: VaultKeyring, userKey: SymmetricCryptoKey, accountID: String) {
                self.keyring = keyring
                self.userKey = userKey
                self.accountID = accountID
            }

            func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
                calls.append(request)
                if calls.count == 1 {
                    // Hold prompt slot briefly so R2 enters `handleSignRequest` while vault is still locked.
                    try? await Task.sleep(for: .milliseconds(80))
                    _ = try? await keyring.unlock(accountID: accountID, userKey: userKey)
                    return .approved(duration: .untilLock)
                }
                // R2 runs after R1 unlocked the vault, and approves `.once`.
                return .approved(duration: .once)
            }
        }

        actor RelockCounter {
            var count = 0
            func record() { count += 1 }
        }

        let prompter = SequencedUnlockPrompter(
            keyring: ctx.keyring,
            userKey: ctx.userKey,
            accountID: ctx.accountID
        )
        let relockCounter = RelockCounter()
        let signedPeer = SSHPeerIdentity(
            uid: Darwin.geteuid(),
            pid: 4242,
            signingIdentifier: "com.apple.ssh",
            teamIdentifier: nil,
            executablePath: "/usr/bin/ssh",
            displayName: "ssh",
            isCodeSigned: true,
            isLibraryValidationEnforced: true
        )
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: ctx.socketPath),
            database: ctx.database,
            keyring: ctx.keyring,
            prompter: prompter,
            peerResolver: { _ in signedPeer },
            ephemeralRelockHandler: { accountID in
                await relockCounter.record()
                await ctx.keyring.lock(accountID: accountID)
            }
        )
        try await server.start()

        do {
            let socketPath = ctx.socketPath
            let req1 = SSHAgentRequest.signRequest(SSHSignRequest(
                keyBlob: key1.publicKeyBlob,
                data: Data("sign-r1".utf8),
                flags: 0
            ))
            let req2 = SSHAgentRequest.signRequest(SSHSignRequest(
                keyBlob: key2.publicKeyBlob,
                data: Data("sign-r2".utf8),
                flags: 0
            ))

            async let r1Task: SSHAgentResponse = Task.detached {
                let c = try POSIXAgentClient(socketPath: socketPath)
                defer { c.close() }
                return try c.send(req1)
            }.value

            // Give R1 a moment to enter prompt slot while vault is still locked before R2 arrives.
            try await Task.sleep(for: .milliseconds(25))

            async let r2Task: SSHAgentResponse = Task.detached {
                let c = try POSIXAgentClient(socketPath: socketPath)
                defer { c.close() }
                return try c.send(req2)
            }.value

            let (resp1, resp2) = try await (r1Task, r2Task)
            guard case .signResponse = resp1, case .signResponse = resp2 else {
                Issue.record("Expected both R1 and R2 to sign successfully, got \(resp1), \(resp2)")
                await server.stop()
                await ctx.cleanup()
                return
            }

            let promptCalls = await prompter.calls
            #expect(promptCalls.count == 2)
            #expect(promptCalls[0].isVaultLocked == true)
            #expect(promptCalls[1].isVaultLocked == false)
            #expect(await relockCounter.count == 0)
            #expect(await ctx.keyring.isUnlocked(accountID: ctx.accountID) == true)
        } catch {
            await server.stop()
            await ctx.cleanup()
            throw error
        }

        await server.stop()
        await ctx.cleanup()
    }
}
