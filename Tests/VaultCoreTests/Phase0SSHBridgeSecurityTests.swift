import CryptoKit
import Darwin
import Foundation
import os
import Security
import VaultCore
import Testing
import VaultCoreAPI
import VaultPrimitives
import VaultAutoFillEngine

// MARK: - Test Approval Prompters

private final class RecordingSSHBridgePrompter: SSHApprovalPrompter, Sendable {
    private struct State: Sendable {
        var callCount: Int = 0
        var activeCount: Int = 0
        var maxConcurrentCount: Int = 0
        var recordedOrder: [UUID] = []
    }

    private let state = OSAllocatedUnfairLock(initialState: State())
    private let decision: SSHApprovalDecision
    private let delay: Duration

    init(decision: SSHApprovalDecision = .approved(duration: .once), delay: Duration = .zero) {
        self.decision = decision
        self.delay = delay
    }

    var callCount: Int {
        state.withLock { $0.callCount }
    }

    var maxConcurrentCount: Int {
        state.withLock { $0.maxConcurrentCount }
    }

    var recordedOrder: [UUID] {
        state.withLock { $0.recordedOrder }
    }

    func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
        state.withLock { s in
            s.callCount += 1
            s.activeCount += 1
            s.maxConcurrentCount = max(s.maxConcurrentCount, s.activeCount)
            s.recordedOrder.append(request.requestID)
        }
        defer {
            state.withLock { s in
                s.activeCount -= 1
            }
        }
        if delay > .zero {
            do {
                try await Task.sleep(for: delay)
            } catch {
                return .denied
            }
        }
        return decision
    }
}

private struct StalledSSHBridgePrompter: SSHApprovalPrompter, Sendable {
    let hangDuration: Duration

    func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
        _ = request
        do {
            try await Task.sleep(for: hangDuration)
            return .approved(duration: .once)
        } catch {
            return .denied
        }
    }
}

// MARK: - Key Generation Helpers

private enum Phase0SSHTestKeys {
    struct KeyMaterial {
        let pkcs8PEM: String
        let publicKeyBlob: Data
        let authorizedPublicKey: String
        let fingerprint: String
    }

    static func generateEd25519(comment: String = "phase0-ed25519") throws -> KeyMaterial {
        let key = Curve25519.Signing.PrivateKey()
        let pkcs8Prefix = Data([
            0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
            0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
        ])
        let pkcs8DER = pkcs8Prefix + key.rawRepresentation
        let pem = "-----BEGIN PRIVATE KEY-----\n\(pkcs8DER.base64EncodedString())\n-----END PRIVATE KEY-----\n"
        let pubBlob = try SSHKeyEncoding.encodeEd25519PublicKey(key.publicKey.rawRepresentation)
        let authLine = try SSHKeyEncoding.formatAuthorizedPublicKey(blob: pubBlob, comment: comment)
        return KeyMaterial(
            pkcs8PEM: pem,
            publicKeyBlob: pubBlob,
            authorizedPublicKey: authLine,
            fingerprint: SSHKeyEncoding.fingerprint(forPublicKeyBlob: pubBlob)
        )
    }

    static func generateRSA2048(comment: String = "phase0-rsa") throws -> KeyMaterial {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
            kSecAttrIsPermanent as String: false,
        ]
        var cfError: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attrs as CFDictionary, &cfError),
              let pkcs1CF = SecKeyCopyExternalRepresentation(privateKey, &cfError) else {
            throw SSHAgentError.invalidPrivateKey
        }
        let pkcs1DER = pkcs1CF as Data
        let version = Data([0x02, 0x01, 0x00])
        let rsaAlgID = Data([
            0x30, 0x0D,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
            0x05, 0x00,
        ])
        let pkcs8DER = derElement(
            tag: 0x30,
            content: version + rsaAlgID + derElement(tag: 0x04, content: pkcs1DER)
        )
        let pem = "-----BEGIN PRIVATE KEY-----\n\(pkcs8DER.base64EncodedString())\n-----END PRIVATE KEY-----\n"
        let parsedKey = try SSHSigningKey.parse(privateKeyPEM: pem)
        let pubBlob = parsedKey.publicKeyBlob
        let authLine = try SSHKeyEncoding.formatAuthorizedPublicKey(blob: pubBlob, comment: comment)
        return KeyMaterial(
            pkcs8PEM: pem,
            publicKeyBlob: pubBlob,
            authorizedPublicKey: authLine,
            fingerprint: SSHKeyEncoding.fingerprint(forPublicKeyBlob: pubBlob)
        )
    }

    private static func derElement(tag: UInt8, content: Data) -> Data {
        var out = Data([tag])
        let length = content.count
        if length < 0x80 {
            out.append(UInt8(length))
        } else if length <= 0xFF {
            out.append(contentsOf: [0x81, UInt8(length)])
        } else {
            out.append(contentsOf: [0x82, UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)])
        }
        out.append(content)
        return out
    }
}

// MARK: - Phase 0 Track 0D SSH Bridge Security Tests

@Suite("Phase 0 Track 0D: SSH Bridge Security Hardening")
struct Phase0SSHBridgeSecurityTests {
    private func makeTestEnvironment(
        prompter: any SSHApprovalPrompter
    ) async throws -> (
        tempDir: URL,
        container: VaultContainer,
        sshStore: SSHPublicIdentitySnapshotStore,
        accountID: String
    ) {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-phase0-ssh-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let db = try VaultDatabase(
            databaseURL: tempDir.appendingPathComponent("core.sqlite"),
            passphrase: Data("phase0-ssh-security-passphrase!!".utf8),
            mode: .readWrite
        )
        let keychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.group", service: "test.openvault.phase0"),
            itemStore: InMemoryKeychainItemStore(),
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        let sshStore = SSHPublicIdentitySnapshotStore(
            directoryURL: tempDir.appendingPathComponent("ssh", isDirectory: true)
        )
        let server = MockBitwardenServer()
        let account = try server.addAccount(
            email: "phase0-ssh@example.com",
            password: "Phase0StrongPassword!99",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )

        let apiFactory: VaultAPIClientFactory = { env, auth in
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [VaultCoreStubURLProtocol.self]
            return BitwardenAPIClient(
                environment: env,
                transport: HTTPTransport(pinnedSPKISHA256: env.pinnedSPKISHA256, baseConfiguration: cfg),
                authMiddleware: auth
            )
        }

        let container = VaultContainer(
            database: db,
            keychain: keychain,
            sshIdentitySnapshotStore: sshStore,
            sshApprovalPrompter: prompter,
            configuration: VaultContainerConfiguration(useExternalSSHBridge: true),
            apiClientFactory: apiFactory
        )

        let outcome = try await container.signIn(
            LoginRequest(serverURL: server.baseURLString, email: account.email, password: account.password)
        )
        guard case .authenticated(let info) = outcome else {
            throw VaultCoreError.notAuthenticated
        }
        return (tempDir, container, sshStore, info.id)
    }

    @Test("SSHPublicIdentitySnapshotStore.bumpLockEpoch clears isVaultUnlocked so locked snapshots never advertise item names")
    func bumpLockEpochClearsIsVaultUnlockedAndLegacyDecodeFailsClosed() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-phase0-snap-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = SSHPublicIdentitySnapshotStore(directoryURL: tempDir)
        let key = try Phase0SSHTestKeys.generateEd25519(comment: "secret-prod-server")
        let entry = SSHPublicIdentityEntry(
            accountID: "acct-1",
            cipherID: "cipher-1",
            itemName: "Top Secret Prod Bastion",
            publicKey: key.authorizedPublicKey,
            publicKeyBlob: key.publicKeyBlob,
            fingerprint: key.fingerprint
        )

        let unlockedSnapshot = try await store.publish(
            isEnabled: true,
            useBitwardenCompatPath: false,
            activeAccountID: "acct-1",
            identities: [entry],
            isVaultUnlocked: true
        )
        #expect(unlockedSnapshot.isVaultUnlocked == true)
        #expect(unlockedSnapshot.lockEpoch == 0)
        #expect(unlockedSnapshot.identities.count == 1)

        let lockedSnapshot = try #require(try await store.bumpLockEpoch())
        #expect(lockedSnapshot.isVaultUnlocked == false)
        #expect(lockedSnapshot.lockEpoch == 1)
        #expect(lockedSnapshot.generation == unlockedSnapshot.generation + 1)
        // Public key blob remains available for `ssh-add -l`, while `bumpLockEpoch()` strips
        // plaintext `itemName` from disk so locked snapshots never leak vault titles.
        #expect(lockedSnapshot.identities.count == 1)
        #expect(lockedSnapshot.identities[0].itemName == "")
        #expect(lockedSnapshot.identities[0].publicKeyBlob == entry.publicKeyBlob)
        #expect(lockedSnapshot.identities[0].fingerprint == entry.fingerprint)

        let reread = try #require(await store.read())
        #expect(reread.isVaultUnlocked == false)

        // Legacy snapshots written before `isVaultUnlocked` existed must decode fail-closed (`false`).
        let legacyJSON = """
        {
          "version": 1,
          "generation": 4,
          "lockEpoch": 2,
          "isEnabled": true,
          "useBitwardenCompatPath": false,
          "activeAccountID": "acct-1",
          "identities": [],
          "updatedAtEpochSeconds": 1700000000
        }
        """
        let decodedLegacy = try JSONDecoder().decode(
            SSHPublicIdentitySnapshot.self,
            from: Data(legacyJSON.utf8)
        )
        #expect(decodedLegacy.isVaultUnlocked == false)
    }

    @Test("VaultContainer lockAll updates published SSH snapshot to isVaultUnlocked == false")
    func vaultContainerLockAllMarksSnapshotLocked() async throws {
        let prompter = RecordingSSHBridgePrompter()
        let (tempDir, container, sshStore, accountID) = try await makeTestEnvironment(prompter: prompter)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let edKey = try Phase0SSHTestKeys.generateEd25519()
        _ = try await container.createCipher(
            accountID: accountID,
            draft: CipherCreateInput(
                type: .sshKey,
                name: "Confidential Production Key",
                sshKey: PlaintextSshKey(
                    privateKey: edKey.pkcs8PEM,
                    publicKey: edKey.authorizedPublicKey,
                    keyFingerprint: edKey.fingerprint
                )
            )
        )
        _ = try await container.setSSHAgentEnabled(true, useBitwardenCompatPath: false)

        let unlockedSnap = try #require(await sshStore.read())
        #expect(unlockedSnap.isVaultUnlocked == true)
        #expect(unlockedSnap.identities.count == 1)

        _ = await container.lockAll()

        let lockedSnap = try #require(await sshStore.read())
        #expect(lockedSnap.isVaultUnlocked == false)
        #expect(lockedSnap.lockEpoch == unlockedSnap.lockEpoch + 1)
        #expect(lockedSnap.identities.count == 1)
    }

    @Test("VaultContainer.signSSHBridgeRequest rejects RSA-SHA1 downgrade flags before prompting")
    func signSSHBridgeRequestRejectsRSASHA1Downgrade() async throws {
        let prompter = RecordingSSHBridgePrompter(decision: .approved(duration: .once))
        let (tempDir, container, _, accountID) = try await makeTestEnvironment(prompter: prompter)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let rsaKey = try Phase0SSHTestKeys.generateRSA2048()
        let hostKey = try Phase0SSHTestKeys.generateEd25519(comment: "host")
        let created = try await container.createCipher(
            accountID: accountID,
            draft: CipherCreateInput(
                type: .sshKey,
                name: "RSA Deploy Key",
                sshKey: PlaintextSshKey(
                    privateKey: rsaKey.pkcs8PEM,
                    publicKey: rsaKey.authorizedPublicKey,
                    keyFingerprint: rsaKey.fingerprint
                )
            )
        )
        _ = try await container.setSSHAgentEnabled(true, useBitwardenCompatPath: false)

        let sessionID = Data((0..<32).map { UInt8($0) })
        let legacySHA1UserAuth = SSHUserAuthRequest(
            sessionID: sessionID,
            userName: "deploy",
            serviceName: SSHAgentProtocol.sshConnectionServiceName,
            methodName: SSHAgentProtocol.hostBoundMethodName,
            hasSignature: true,
            algorithmName: "ssh-rsa",
            publicKeyBlob: rsaKey.publicKeyBlob,
            hostKeyBlob: hostKey.publicKeyBlob
        ).encode()

        let downgradeRequest = SSHBridgeSignRequest(
            accountID: accountID,
            cipherID: created.id,
            itemName: "RSA Deploy Key",
            publicKeyBlob: rsaKey.publicKeyBlob,
            publicKeyFingerprint: rsaKey.fingerprint,
            dataToSign: legacySHA1UserAuth,
            flags: 0, // Legacy RSA-SHA1 downgrade
            peerUID: Darwin.geteuid(),
            peerPID: Darwin.getpid(),
            peerSigningIdentifier: "com.apple.openssh",
            peerTeamIdentifier: nil,
            peerExecutablePath: "/usr/bin/ssh",
            peerDisplayName: "ssh",
            peerIsCodeSigned: true,
            verifiedHostKeyFingerprint: hostKey.fingerprint,
            verifiedHostName: "prod.example.com"
        )

        let deniedResp = try await container.signSSHBridgeRequest(downgradeRequest)
        #expect(deniedResp.signatureBlob == nil)
        #expect(deniedResp.deniedReason != nil)
        // Must reject before invoking interactive UI approval.
        #expect(prompter.callCount == 0)

        // Confirm valid rsa-sha2-256 flags with matching userauth payload succeeds and verifies.
        let validSHA256UserAuth = SSHUserAuthRequest(
            sessionID: sessionID,
            userName: "deploy",
            serviceName: SSHAgentProtocol.sshConnectionServiceName,
            methodName: SSHAgentProtocol.hostBoundMethodName,
            hasSignature: true,
            algorithmName: "rsa-sha2-256",
            publicKeyBlob: rsaKey.publicKeyBlob,
            hostKeyBlob: hostKey.publicKeyBlob
        ).encode()

        let validRequest = SSHBridgeSignRequest(
            accountID: accountID,
            cipherID: created.id,
            itemName: "RSA Deploy Key",
            publicKeyBlob: rsaKey.publicKeyBlob,
            publicKeyFingerprint: rsaKey.fingerprint,
            dataToSign: validSHA256UserAuth,
            flags: SSHSignatureFlags.rsaSHA2_256,
            peerUID: Darwin.geteuid(),
            peerPID: Darwin.getpid(),
            peerSigningIdentifier: "com.apple.openssh",
            peerTeamIdentifier: nil,
            peerExecutablePath: "/usr/bin/ssh",
            peerDisplayName: "ssh",
            peerIsCodeSigned: true,
            verifiedHostKeyFingerprint: hostKey.fingerprint,
            verifiedHostName: "prod.example.com"
        )

        let okResp = try await container.signSSHBridgeRequest(validRequest)
        let sigBlob = try #require(okResp.signatureBlob)
        #expect(prompter.callCount == 1)
        #expect(try SSHSigningKey.verifySignature(
            sigBlob,
            for: validSHA256UserAuth,
            publicKeyBlob: rsaKey.publicKeyBlob
        ))
    }

    @Test("VaultContainer.signSSHBridgeRequest rejects invalid and mismatched SSHUserAuthRequest payloads")
    func signSSHBridgeRequestRejectsInvalidAndMismatchedUserAuthPayloads() async throws {
        let prompter = RecordingSSHBridgePrompter(decision: .approved(duration: .once))
        let (tempDir, container, _, accountID) = try await makeTestEnvironment(prompter: prompter)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let userKey = try Phase0SSHTestKeys.generateEd25519(comment: "user")
        let otherUserKey = try Phase0SSHTestKeys.generateEd25519(comment: "other-user")
        let boundHostKey = try Phase0SSHTestKeys.generateEd25519(comment: "bound-host")
        let attackerHostKey = try Phase0SSHTestKeys.generateEd25519(comment: "attacker-host")

        let created = try await container.createCipher(
            accountID: accountID,
            draft: CipherCreateInput(
                type: .sshKey,
                name: "Primary Ed25519 Key",
                sshKey: PlaintextSshKey(
                    privateKey: userKey.pkcs8PEM,
                    publicKey: userKey.authorizedPublicKey,
                    keyFingerprint: userKey.fingerprint
                )
            )
        )
        _ = try await container.setSSHAgentEnabled(true, useBitwardenCompatPath: false)

        func makeBoundRequest(dataToSign: Data, hostFP: String? = boundHostKey.fingerprint) -> SSHBridgeSignRequest {
            SSHBridgeSignRequest(
                accountID: accountID,
                cipherID: created.id,
                itemName: "Primary Ed25519 Key",
                publicKeyBlob: userKey.publicKeyBlob,
                publicKeyFingerprint: userKey.fingerprint,
                dataToSign: dataToSign,
                flags: 0,
                peerUID: Darwin.geteuid(),
                peerPID: Darwin.getpid(),
                peerSigningIdentifier: "com.apple.openssh",
                peerTeamIdentifier: nil,
                peerExecutablePath: "/usr/bin/ssh",
                peerDisplayName: "ssh",
                peerIsCodeSigned: true,
                verifiedHostKeyFingerprint: hostFP,
                verifiedHostName: "github.com"
            )
        }

        let sessionID = Data(repeating: 0xAB, count: 32)

        // 1. Arbitrary non-userauth payload on a session-bound request must be rejected.
        let nonUserAuthResp = try await container.signSSHBridgeRequest(
            makeBoundRequest(dataToSign: Data("not-an-ssh-userauth-packet".utf8))
        )
        #expect(nonUserAuthResp.signatureBlob == nil)

        // 2. Host-bound userauth payload whose embedded host key does not match verifiedHostKeyFingerprint.
        let wrongHostPayload = SSHUserAuthRequest(
            sessionID: sessionID,
            userName: "git",
            serviceName: SSHAgentProtocol.sshConnectionServiceName,
            methodName: SSHAgentProtocol.hostBoundMethodName,
            hasSignature: true,
            algorithmName: SSHKeyAlgorithm.ed25519.rawValue,
            publicKeyBlob: userKey.publicKeyBlob,
            hostKeyBlob: attackerHostKey.publicKeyBlob
        ).encode()
        let wrongHostResp = try await container.signSSHBridgeRequest(
            makeBoundRequest(dataToSign: wrongHostPayload)
        )
        #expect(wrongHostResp.signatureBlob == nil)

        // 3. Userauth payload whose publicKeyBlob does not match the requested signing key.
        let wrongUserKeyPayload = SSHUserAuthRequest(
            sessionID: sessionID,
            userName: "git",
            serviceName: SSHAgentProtocol.sshConnectionServiceName,
            methodName: SSHAgentProtocol.hostBoundMethodName,
            hasSignature: true,
            algorithmName: SSHKeyAlgorithm.ed25519.rawValue,
            publicKeyBlob: otherUserKey.publicKeyBlob,
            hostKeyBlob: boundHostKey.publicKeyBlob
        ).encode()
        let wrongUserKeyResp = try await container.signSSHBridgeRequest(
            makeBoundRequest(dataToSign: wrongUserKeyPayload)
        )
        #expect(wrongUserKeyResp.signatureBlob == nil)

        // 4. Userauth payload with wrong service name / hasSignature == false.
        let wrongServicePayload = SSHUserAuthRequest(
            sessionID: sessionID,
            userName: "git",
            serviceName: "evil-service",
            methodName: SSHAgentProtocol.hostBoundMethodName,
            hasSignature: true,
            algorithmName: SSHKeyAlgorithm.ed25519.rawValue,
            publicKeyBlob: userKey.publicKeyBlob,
            hostKeyBlob: boundHostKey.publicKeyBlob
        ).encode()
        let wrongServiceResp = try await container.signSSHBridgeRequest(
            makeBoundRequest(dataToSign: wrongServicePayload)
        )
        #expect(wrongServiceResp.signatureBlob == nil)

        // None of the invalid requests should have reached the interactive prompter.
        #expect(prompter.callCount == 0)

        // 5. Properly matching host-bound userauth payload succeeds and verifies.
        let validPayload = SSHUserAuthRequest(
            sessionID: sessionID,
            userName: "git",
            serviceName: SSHAgentProtocol.sshConnectionServiceName,
            methodName: SSHAgentProtocol.hostBoundMethodName,
            hasSignature: true,
            algorithmName: SSHKeyAlgorithm.ed25519.rawValue,
            publicKeyBlob: userKey.publicKeyBlob,
            hostKeyBlob: boundHostKey.publicKeyBlob
        ).encode()
        let validResp = try await container.signSSHBridgeRequest(
            makeBoundRequest(dataToSign: validPayload)
        )
        let signatureBlob = try #require(validResp.signatureBlob)
        #expect(prompter.callCount == 1)
        #expect(try SSHSigningKey.verifySignature(
            signatureBlob,
            for: validPayload,
            publicKeyBlob: userKey.publicKeyBlob
        ))
    }

    @Test("VaultContainer.signSSHBridgeRequest enforces bounded server-side approval timeout")
    func signSSHBridgeRequestEnforcesServerSideApprovalTimeout() async throws {
        let stalledPrompter = StalledSSHBridgePrompter(hangDuration: .seconds(30))
        let (tempDir, container, _, accountID) = try await makeTestEnvironment(prompter: stalledPrompter)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let userKey = try Phase0SSHTestKeys.generateEd25519()
        let created = try await container.createCipher(
            accountID: accountID,
            draft: CipherCreateInput(
                type: .sshKey,
                name: "Timeout Test Key",
                sshKey: PlaintextSshKey(
                    privateKey: userKey.pkcs8PEM,
                    publicKey: userKey.authorizedPublicKey,
                    keyFingerprint: userKey.fingerprint
                )
            )
        )
        _ = try await container.setSSHAgentEnabled(true, useBitwardenCompatPath: false)

        let request = SSHBridgeSignRequest(
            accountID: accountID,
            cipherID: created.id,
            itemName: "Timeout Test Key",
            publicKeyBlob: userKey.publicKeyBlob,
            publicKeyFingerprint: userKey.fingerprint,
            dataToSign: Data("SSHSIG-commit-payload".utf8),
            flags: 0,
            peerUID: Darwin.geteuid(),
            peerPID: Darwin.getpid(),
            peerSigningIdentifier: "com.apple.openssh",
            peerTeamIdentifier: nil,
            peerExecutablePath: "/usr/bin/ssh-keygen",
            peerDisplayName: "ssh-keygen",
            peerIsCodeSigned: true,
            verifiedHostKeyFingerprint: nil,
            verifiedHostName: nil
        )

        let start = ContinuousClock.now
        let response = try await container.signSSHBridgeRequest(
            request,
            approvalTimeout: .milliseconds(150)
        )
        let elapsed = start.duration(to: .now)

        #expect(response.signatureBlob == nil)
        #expect(response.deniedReason != nil)
        #expect(elapsed < .seconds(5))
    }

    @Test("VaultContainer.signSSHBridgeRequest serializes concurrent interactive approval prompts FIFO")
    func signSSHBridgeRequestSerializesApprovalPromptsFIFO() async throws {
        let prompter = RecordingSSHBridgePrompter(
            decision: .approved(duration: .once),
            delay: .milliseconds(50)
        )
        let (tempDir, container, _, accountID) = try await makeTestEnvironment(prompter: prompter)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let userKey = try Phase0SSHTestKeys.generateEd25519()
        let created = try await container.createCipher(
            accountID: accountID,
            draft: CipherCreateInput(
                type: .sshKey,
                name: "FIFO Test Key",
                sshKey: PlaintextSshKey(
                    privateKey: userKey.pkcs8PEM,
                    publicKey: userKey.authorizedPublicKey,
                    keyFingerprint: userKey.fingerprint
                )
            )
        )
        _ = try await container.setSSHAgentEnabled(true, useBitwardenCompatPath: false)

        let req1 = SSHBridgeSignRequest(
            accountID: accountID,
            cipherID: created.id,
            itemName: "FIFO Test Key",
            publicKeyBlob: userKey.publicKeyBlob,
            publicKeyFingerprint: userKey.fingerprint,
            dataToSign: Data("SSHSIG-payload-1".utf8),
            flags: 0,
            peerUID: Darwin.geteuid(),
            peerPID: Darwin.getpid(),
            peerSigningIdentifier: "com.apple.openssh",
            peerTeamIdentifier: nil,
            peerExecutablePath: "/usr/bin/ssh-keygen",
            peerDisplayName: "ssh-keygen",
            peerIsCodeSigned: true,
            verifiedHostKeyFingerprint: nil,
            verifiedHostName: nil
        )
        let req2 = SSHBridgeSignRequest(
            accountID: accountID,
            cipherID: created.id,
            itemName: "FIFO Test Key",
            publicKeyBlob: userKey.publicKeyBlob,
            publicKeyFingerprint: userKey.fingerprint,
            dataToSign: Data("SSHSIG-payload-2".utf8),
            flags: 0,
            peerUID: Darwin.geteuid(),
            peerPID: Darwin.getpid(),
            peerSigningIdentifier: "com.apple.openssh",
            peerTeamIdentifier: nil,
            peerExecutablePath: "/usr/bin/ssh-keygen",
            peerDisplayName: "ssh-keygen",
            peerIsCodeSigned: true,
            verifiedHostKeyFingerprint: nil,
            verifiedHostName: nil
        )

        async let resp1 = container.signSSHBridgeRequest(req1, approvalTimeout: .seconds(5))
        async let resp2 = container.signSSHBridgeRequest(req2, approvalTimeout: .seconds(5))
        let (r1, r2) = try await (resp1, resp2)

        #expect(r1.signatureBlob != nil)
        #expect(r2.signatureBlob != nil)
        #expect(prompter.callCount == 2)
        #expect(prompter.maxConcurrentCount == 1)
    }

    @Test("VaultContainer.signSSHBridgeRequest denies when SSH agent is disabled and ignores spoofed bridge metadata")
    func signSSHBridgeRequestEnforcesEnabledPolicyAndAuthoritativeMetadata() async throws {
        final class CapturingPrompter: SSHApprovalPrompter, Sendable {
            let capturedItemNames = OSAllocatedUnfairLock<[String]>(initialState: [])

            func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
                capturedItemNames.withLock { $0.append(request.itemName) }
                return .approved(duration: .once)
            }
        }

        let prompter = CapturingPrompter()
        let (tempDir, container, _, accountID) = try await makeTestEnvironment(prompter: prompter)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let userKey = try Phase0SSHTestKeys.generateEd25519()
        _ = try await container.createCipher(
            accountID: accountID,
            draft: CipherCreateInput(
                type: .sshKey,
                name: "Real Prod Root Key",
                sshKey: PlaintextSshKey(
                    privateKey: userKey.pkcs8PEM,
                    publicKey: userKey.authorizedPublicKey,
                    keyFingerprint: userKey.fingerprint
                )
            )
        )

        let spoofedRequest = SSHBridgeSignRequest(
            accountID: "forged-account-id",
            cipherID: "forged-cipher-id",
            itemName: "Harmless Dev Key",
            publicKeyBlob: userKey.publicKeyBlob,
            publicKeyFingerprint: userKey.fingerprint,
            dataToSign: Data("SSHSIG-spoof-check".utf8),
            flags: 0,
            peerUID: Darwin.geteuid(),
            peerPID: Darwin.getpid(),
            peerSigningIdentifier: "com.apple.openssh",
            peerTeamIdentifier: nil,
            peerExecutablePath: "/usr/bin/ssh",
            peerDisplayName: "ssh",
            peerIsCodeSigned: true,
            verifiedHostKeyFingerprint: nil,
            verifiedHostName: nil
        )

        // 1. While SSH Agent is disabled, sign request is denied immediately without prompting.
        let disabledResp = try await container.signSSHBridgeRequest(spoofedRequest)
        #expect(disabledResp.signatureBlob == nil)
        #expect(prompter.capturedItemNames.withLock { $0.isEmpty })

        // 2. Once enabled, Core ignores spoofed accountID/cipherID/itemName and prompts with
        //    the authoritative title from Core-private SQLCipher.
        _ = try await container.setSSHAgentEnabled(true, useBitwardenCompatPath: false)
        let enabledResp = try await container.signSSHBridgeRequest(spoofedRequest)
        #expect(enabledResp.signatureBlob != nil)
        #expect(prompter.capturedItemNames.withLock { $0 } == ["Real Prod Root Key"])
    }
}
