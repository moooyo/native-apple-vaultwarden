import Foundation
import Testing
@testable import VaultCore
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives

@Suite("Login with Device End-to-End (Requester + Approver)")
struct LoginWithDeviceEndToEndTests {

    @Test("Two-device Login with Device: matching 5-word fingerprint, RSA-OAEP user key unwrap, and passwordless vault decryption")
    func twoDeviceApproveAndDecryptVaultFlow() async throws {
        let approverHarness = try VaultCoreTestHarness()
        defer { approverHarness.cleanup() }

        let fixture = try approverHarness.server.addAccount(
            email: "device-login@example.com",
            password: "ApproverMasterPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )

        // Device A (Approver): sign in with master password and create a secret vault item.
        guard case .authenticated(let approverAccount) = try await approverHarness.container.signIn(
            LoginRequest(
                serverURL: approverHarness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Approver sign-in failed")
            return
        }
        let createdItem = try await approverHarness.container.createCipher(
            accountID: approverAccount.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Device-Approved Production DB",
                login: PlaintextLogin(
                    username: "db-admin",
                    password: "passwordless-device-login-secret!"
                )
            )
        )

        // Device B (Requester): completely fresh VaultContainer with ZERO knowledge of master password.
        let requesterDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-req-device-\(UUID().uuidString.lowercased())")
        try FileManager.default.createDirectory(at: requesterDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: requesterDir) }

        let requesterDB = try VaultDatabase(
            databaseURL: requesterDir.appendingPathComponent("requester.sqlite"),
            passphrase: Data("requester-db-passphrase-32bytes!".utf8),
            mode: .readWrite
        )
        let requesterKeychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "req.group", service: "req.service"),
            itemStore: InMemoryKeychainItemStore(),
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        let requesterAPI: VaultAPIClientFactory = { env, auth in
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [VaultCoreStubURLProtocol.self]
            return BitwardenAPIClient(
                environment: env,
                transport: HTTPTransport(pinnedSPKISHA256: env.pinnedSPKISHA256, baseConfiguration: cfg),
                authMiddleware: auth
            )
        }
        let requesterContainer = VaultContainer(
            database: requesterDB,
            keychain: requesterKeychain,
            configuration: VaultContainerConfiguration(enableRealtimePush: false),
            apiClientFactory: requesterAPI
        )

        // 1. Device B initiates Login with Device.
        let pendingReq = try await requesterContainer.requestDeviceLogin(
            serverURL: approverHarness.server.baseURLString,
            identityURL: nil,
            apiURL: nil,
            email: fixture.email
        )
        let fingerprintWords = try #require(try parseEFFFingerprintWords(pendingReq.fingerprintPhrase))
        #expect(fingerprintWords.count == 5)

        // 2. Polling before approval returns `.pending`.
        let beforePoll = try await requesterContainer.pollDeviceLogin(requestID: pendingReq.requestID)
        #expect(beforePoll == .pending)

        // 3. Device A lists pending approvals and sees the EXACT same 5-word fingerprint phrase!
        let approvalsOnA = try await approverHarness.container.pendingDeviceApprovals(accountID: approverAccount.id)
        #expect(approvalsOnA.count == 1)
        let matchOnA = try #require(approvalsOnA.first { $0.id == pendingReq.requestID })
        #expect(matchOnA.fingerprintPhrase == pendingReq.fingerprintPhrase)

        // 4a. TOCTOU regression: approving with a mismatched or missing fingerprint phrase MUST fail
        // before wrapping or transmitting the UserKey.
        await #expect(throws: VaultCoreError.self) {
            try await approverHarness.container.respondToDeviceApproval(
                accountID: approverAccount.id,
                requestID: pendingReq.requestID,
                approve: true,
                expectedFingerprintPhrase: "wrong-phrase-never-matches-attacker-key"
            )
        }
        await #expect(throws: VaultCoreError.self) {
            try await approverHarness.container.respondToDeviceApproval(
                accountID: approverAccount.id,
                requestID: pendingReq.requestID,
                approve: true,
                expectedFingerprintPhrase: nil
            )
        }

        // 4b. Device A approves the request with the verified 5-word fingerprint phrase.
        try await approverHarness.container.respondToDeviceApproval(
            accountID: approverAccount.id,
            requestID: pendingReq.requestID,
            approve: true,
            expectedFingerprintPhrase: matchOnA.fingerprintPhrase
        )
        let approvalsAfter = try await approverHarness.container.pendingDeviceApprovals(accountID: approverAccount.id)
        #expect(approvalsAfter.isEmpty)

        // 5. Device B polls, unwraps the user key with its ephemeral RSA private key, and signs in!
        let afterPoll = try await requesterContainer.pollDeviceLogin(requestID: pendingReq.requestID)
        guard case .authenticated(let requesterAccount) = afterPoll else {
            Issue.record("Expected .authenticated after device approval, got \(afterPoll)")
            return
        }
        #expect(requesterAccount.id != approverAccount.id)
        #expect(requesterAccount.email == approverAccount.email)
        #expect(requesterAccount.isUnlocked == true)

        // 6. Device B syncs and decrypts Device A's secret password without ever receiving the master password!
        _ = try await requesterContainer.sync(accountID: requesterAccount.id, forceFullSync: true)
        let revealed = try await requesterContainer.revealSecret(
            accountID: requesterAccount.id,
            cipherID: try await approverHarness.database.resolveCipherID(createdItem.id, accountID: approverAccount.id),
            field: .password,
            repromptPassword: nil
        )
        #expect(revealed == "passwordless-device-login-secret!")

        // 7. Ephemeral private key was erased on completion: re-polling returns `.expired`.
        let rePoll = try await requesterContainer.pollDeviceLogin(requestID: pendingReq.requestID)
        #expect(rePoll == .expired)
    }

    @Test("Login with Device: denial and local cancellation cleanly erase ephemeral session")
    func deviceLoginDenyAndCancelFlows() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "deny-device@example.com",
            password: "DenyMasterPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let approver) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        // Case 1: Deny flow
        let req1 = try await harness.container.requestDeviceLogin(
            serverURL: harness.server.baseURLString,
            identityURL: nil,
            apiURL: nil,
            email: fixture.email
        )
        try await harness.container.respondToDeviceApproval(
            accountID: approver.id,
            requestID: req1.requestID,
            approve: false,
            expectedFingerprintPhrase: nil
        )
        let denied = try await harness.container.pollDeviceLogin(requestID: req1.requestID)
        #expect(denied == .denied)
        let afterDeny = try await harness.container.pollDeviceLogin(requestID: req1.requestID)
        #expect(afterDeny == .expired)

        // Case 2: Cancel flow
        let req2 = try await harness.container.requestDeviceLogin(
            serverURL: harness.server.baseURLString,
            identityURL: nil,
            apiURL: nil,
            email: fixture.email
        )
        await harness.container.cancelDeviceLogin(requestID: req2.requestID)
        let afterCancel = try await harness.container.pollDeviceLogin(requestID: req2.requestID)
        #expect(afterCancel == .expired)
    }

    @Test("EFF fingerprint phrase parser handles hyphenated EFF wordlist entries accurately")
    func effFingerprintParserHandlesHyphenatedWords() throws {
        let phrase = "drop-down-felt-tip-t-shirt-yo-yo-abacus"
        let parsed = try #require(try parseEFFFingerprintWords(phrase))
        #expect(parsed == ["drop-down", "felt-tip", "t-shirt", "yo-yo", "abacus"])
        #expect(try parseEFFFingerprintWords("not-a-real-eff-word-zzz") == nil)
    }
}
