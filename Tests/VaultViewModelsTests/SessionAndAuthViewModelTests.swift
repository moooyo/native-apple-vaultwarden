import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
import VaultUI

@Suite("AppSessionViewModel Tests")
@MainActor
struct AppSessionViewModelTests {
    private func waitUntil(
        timeoutNanoseconds: UInt64 = 2_000_000_000,
        condition: @MainActor () -> Bool
    ) async -> Bool {
        let start = ContinuousClock().now
        while !condition() {
            if start.duration(to: ContinuousClock().now) >= .nanoseconds(Int64(timeoutNanoseconds)) {
                return false
            }
            await Task.yield()
            try? await Task.sleep(for: .milliseconds(5))
        }
        return true
    }

    @Test("Reactive AsyncStream lifecycle rotates contentGeneration on lock, switch, and sign-out")
    func reactiveLifecycleTransitions() async {
        let mock = MockVaultCoreService()
        let vm = AppSessionViewModel(core: mock)

        #expect(vm.phase == .loading)
        await vm.start()
        #expect(vm.phase == .signedOut)
        #expect(await mock.activeSubscriberCount == 1)

        // 1. Sign in via event stream
        let account1 = MockFixtures.account(id: "acct-1", email: "a@example.com", isActive: true, isUnlocked: false)
        await mock.setAccounts([account1], activeID: "acct-1")
        await mock.emit(.signedIn(account1))

        let reachedLocked = await waitUntil { vm.phase == .locked(account1) }
        #expect(reachedLocked)
        #expect(vm.activeAccount?.id == "acct-1")

        // 2. Unlock via event stream
        await mock.setAccountUnlocked("acct-1", isUnlocked: true)
        await mock.emit(.unlocked(accountID: "acct-1"))

        let reachedUnlocked = await waitUntil { vm.phase.isUnlocked }
        #expect(reachedUnlocked)
        let unlockedGen = vm.contentGeneration

        // 3. Vault changed increments revision reactively
        let revBefore = vm.vaultChangeRevision
        await mock.emit(.vaultChanged(accountID: "acct-1"))
        let revChanged = await waitUntil { vm.vaultChangeRevision == revBefore + 1 }
        #expect(revChanged)

        // 4. Lock via event stream rotates contentGeneration
        await mock.setAccountUnlocked("acct-1", isUnlocked: false)
        await mock.emit(.locked(accountID: "acct-1"))

        let relocked = await waitUntil { !vm.phase.isUnlocked && vm.contentGeneration != unlockedGen }
        #expect(relocked)
        let lockedGen = vm.contentGeneration

        // 5. Switch account rotates contentGeneration
        let account2 = MockFixtures.account(id: "acct-2", email: "b@example.com", isActive: false, isUnlocked: true)
        await mock.setAccounts([account1, account2], activeID: "acct-1")
        await vm.switchAccount("acct-2")
        #expect(vm.activeAccount?.id == "acct-2")
        #expect(vm.phase.isUnlocked)
        #expect(vm.contentGeneration != lockedGen)
        let switchedGen = vm.contentGeneration

        // 6. Sign out rotates contentGeneration and transitions cleanly
        await vm.signOut(accountID: "acct-2")
        #expect(vm.contentGeneration != switchedGen)
        #expect(vm.activeAccount?.id == "acct-1")

        // Sign out remaining account -> signedOut
        await vm.signOut()
        #expect(vm.phase == .signedOut)
        #expect(vm.accounts.isEmpty)

        vm.stop()
    }

    @Test("lock() and lockAll() lock accounts and rotate contentGeneration")
    func explicitLockAndLockAll() async {
        let mock = MockVaultCoreService()
        let acct1 = MockFixtures.account(id: "acct-1", isActive: true, isUnlocked: true)
        let acct2 = MockFixtures.account(id: "acct-2", isActive: false, isUnlocked: true)
        await mock.setAccounts([acct1, acct2], activeID: "acct-1")

        let vm = AppSessionViewModel(core: mock)
        await vm.start()
        #expect(vm.phase.isUnlocked)

        let gen1 = vm.contentGeneration
        await vm.lock()
        #expect(!vm.phase.isUnlocked)
        #expect(vm.contentGeneration != gen1)

        await mock.setAccountUnlocked("acct-1", isUnlocked: true)
        await vm.refreshAccounts()
        #expect(vm.phase.isUnlocked)

        let gen2 = vm.contentGeneration
        let accountsBeforeLockAll = await mock.accountsCallCount
        await vm.lockAll()
        #expect(vm.accounts.allSatisfy { !$0.isUnlocked })
        #expect(vm.contentGeneration != gen2)
        // Atomic LockResult eliminates post-lock accounts() RPCs that would respawn macOS XPC.
        #expect(await mock.accountsCallCount == accountsBeforeLockAll)
        vm.stop()
    }

    @Test("Background account lock preserves active account UI, while active account lock rotates generation")
    func backgroundAccountLockDoesNotClobberActiveSession() async throws {
        let mock = MockVaultCoreService()
        let acct1 = MockFixtures.account(id: "acct-1", email: "a@example.com", isActive: true, isUnlocked: true)
        let acct2 = MockFixtures.account(id: "acct-2", email: "b@example.com", isActive: false, isUnlocked: true)
        await mock.setAccounts([acct1, acct2], activeID: "acct-1")

        let vm = AppSessionViewModel(core: mock)
        await vm.start()
        #expect(vm.phase == .unlocked(acct1))

        let genBefore = vm.contentGeneration
        let accountsCallsBefore = await mock.accountsCallCount
        await mock.emit(.locked(accountID: "acct-2"))
        try await Task.sleep(for: .milliseconds(30))

        // Locking non-active account must not wipe active account UI.
        #expect(vm.contentGeneration == genBefore)
        #expect(vm.phase.isUnlocked)
        #expect(vm.accounts.first(where: { $0.id == "acct-2" })?.isUnlocked == false)
        #expect(await mock.accountsCallCount == accountsCallsBefore)

        // Locking active account must rotate generation and transition to locked.
        await mock.emit(.locked(accountID: "acct-1"))
        try await Task.sleep(for: .milliseconds(30))
        #expect(vm.contentGeneration != genBefore)
        #expect(!vm.phase.isUnlocked)
        vm.stop()
    }

    @Test("dispatcher publishes .phaseChanged on .unlocked and .locked events for the active account")
    func dispatcherPublishesPhaseChangedForUnlockAndLockEvents() async throws {
        let mock = MockVaultCoreService()
        let lockedAcct = MockFixtures.account(id: "acct-1", email: "a@example.com", isActive: true, isUnlocked: false)
        let unlockedAcct = MockFixtures.account(id: "acct-1", email: "a@example.com", isActive: true, isUnlocked: true)
        await mock.setAccounts([lockedAcct], activeID: "acct-1")

        let vm = AppSessionViewModel(core: mock)
        var transitions: [(SessionPhase, SessionPhase)] = []
        let sub = vm.dispatcher.subscribe { event in
            if case .phaseChanged(let oldPhase, let newPhase) = event {
                transitions.append((oldPhase, newPhase))
            }
        }
        defer { sub.cancel() }

        await vm.start()
        transitions.removeAll()

        await mock.setAccounts([unlockedAcct], activeID: "acct-1")
        await mock.emit(.unlocked(accountID: "acct-1"))
        try await Task.sleep(for: .milliseconds(40))

        #expect(transitions.count == 1)
        #expect(transitions.first?.0 == .locked(lockedAcct))
        #expect(transitions.first?.1 == .unlocked(unlockedAcct))

        await mock.setAccounts([lockedAcct], activeID: "acct-1")
        await mock.emit(.locked(accountID: "acct-1"))
        try await Task.sleep(for: .milliseconds(40))

        #expect(transitions.count == 2)
        #expect(transitions.last?.0 == .unlocked(unlockedAcct))
        #expect(transitions.last?.1 == .locked(lockedAcct))
        vm.stop()
    }
}

@Suite("LoginViewModel Tests")
@MainActor
struct LoginViewModelTests {
    private func ephemeralDefaults() -> UserDefaults {
        let suite = "openvault.tests.login.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        return defaults
    }

    @Test("Clears password immediately before async suspension on submit")
    func clearsPasswordBeforeSuspension() async {
        let mock = MockVaultCoreService()
        let gate = AsyncGate()

        await mock.setSignInHandler { request in
            await gate.enterAndWaitForRelease()
            return .authenticated(
                MockFixtures.account(
                    id: "acct-1",
                    email: request.email,
                    serverURL: request.serverURL,
                    isUnlocked: true
                )
            )
        }

        let vm = LoginViewModel(core: mock, defaults: ephemeralDefaults())
        vm.serverURL = "https://vault.example.com"
        vm.identityURL = "https://id.example.com"
        vm.apiURL = "https://api.example.com"
        vm.email = "alice@example.com"
        vm.password = "SuperSecretMasterPassword!"

        let submitTask = Task { await vm.submit() }
        await gate.waitUntilStarted()

        // While suspended in core.signIn, password MUST already be cleared.
        #expect(vm.password == "")
        #expect(vm.isSubmitting)

        await gate.release()
        let outcome = await submitTask.value

        #expect(vm.isSubmitting == false)
        #expect(vm.password == "")
        #expect(vm.authenticatedAccount?.email == "alice@example.com")
        #expect(vm.recentServers == ["https://vault.example.com"])

        if case .authenticated(let account) = outcome {
            #expect(account.id == "acct-1")
        } else {
            Issue.record("Expected .authenticated outcome")
        }

        let requests = await mock.signInRequests
        #expect(requests.count == 1)
        #expect(requests[0].identityURL == "https://id.example.com")
        #expect(requests[0].apiURL == "https://api.example.com")
        #expect(requests[0].password == "SuperSecretMasterPassword!")
    }

    @Test("Handles twoFactorRequired, requestEmailCode, and 2FA completion without leaving password exposed")
    func twoFactorFlow() async {
        let mock = MockVaultCoreService()

        await mock.setSignInHandler { request in
            if request.twoFactorToken == nil {
                return .twoFactorRequired(
                    providers: [.email, .authenticator],
                    details: ["Email": "a***@example.com"]
                )
            }
            if request.twoFactorToken == "123456" {
                return .authenticated(
                    MockFixtures.account(
                        id: "acct-2fa",
                        email: request.email,
                        serverURL: request.serverURL,
                        isUnlocked: true
                    )
                )
            }
            throw VaultCoreError.invalidCredentials
        }

        let vm = LoginViewModel(core: mock, defaults: ephemeralDefaults())
        vm.serverURL = "https://vault.example.com"
        vm.email = "alice@example.com"
        vm.password = "MyMasterPass123!"

        let step1 = await vm.submit()
        #expect(vm.password == "")
        if case .twoFactorRequired(let providers, _) = step1 {
            #expect(providers.contains(.authenticator))
            #expect(providers.contains(.email))
        } else {
            Issue.record("Expected .twoFactorRequired outcome")
        }

        #expect(vm.twoFactorChallenge?.emailHint == "a***@example.com")
        // Authenticator is prioritized over email when both exist.
        #expect(vm.twoFactorProvider == .authenticator)

        // Switch to email provider and request email verification code with custom endpoints.
        vm.identityURL = "https://id.custom.example"
        vm.apiURL = "https://api.custom.example"
        vm.twoFactorProvider = .email
        await vm.requestEmailCode()
        #expect(vm.password == "")
        #expect(vm.emailCodeSentMessage != nil)
        let emailRequests = await mock.emailCodeRequests
        #expect(emailRequests.count == 1)
        #expect(emailRequests[0].email == "alice@example.com")
        #expect(emailRequests[0].identityURL == "https://id.custom.example")
        #expect(emailRequests[0].apiURL == "https://api.custom.example")

        // Submit valid 2FA code with rememberTwoFactor enabled.
        vm.twoFactorCode = "123456"
        vm.rememberTwoFactor = true
        let step2 = await vm.submit()
        #expect(vm.password == "")
        #expect(vm.twoFactorChallenge == nil)
        #expect(vm.twoFactorCode == "")
        if case .authenticated(let account) = step2 {
            #expect(account.id == "acct-2fa")
        } else {
            Issue.record("Expected .authenticated after 2FA")
        }

        let requests = await mock.signInRequests
        #expect(requests.count == 2)
        #expect(requests[1].twoFactorProvider == .email)
        #expect(requests[1].twoFactorToken == "123456")
        #expect(requests[1].rememberTwoFactor == true)
    }

    @Test("cancelTwoFactor wipes ephemeral state and prevents 2FA submission")
    func cancelTwoFactorWipesState() async {
        let mock = MockVaultCoreService()
        await mock.setSignInHandler { _ in
            .twoFactorRequired(providers: [.authenticator], details: [:])
        }

        let vm = LoginViewModel(core: mock, defaults: ephemeralDefaults())
        vm.serverURL = "https://vault.example.com"
        vm.email = "alice@example.com"
        vm.password = "Secret123!"

        _ = await vm.submit()
        #expect(vm.twoFactorChallenge != nil)

        vm.cancelTwoFactor()
        #expect(vm.twoFactorChallenge == nil)
        #expect(vm.twoFactorProvider == nil)
        #expect(vm.canSubmit == false)
    }

    @Test("requestPasswordHint validates email, forwards custom endpoints, and reports status")
    func requestPasswordHintFlow() async {
        let mock = MockVaultCoreService()
        let vm = LoginViewModel(core: mock, defaults: ephemeralDefaults())
        vm.serverURL = "https://vault.example.com"
        vm.apiURL = "https://api.example.com"

        // Invalid email fails locally without calling core.
        let invalidResult = await vm.requestPasswordHint(email: "not-an-email")
        #expect(invalidResult == false)
        #expect(vm.errorMessage != nil)
        #expect(vm.passwordHintMessage == nil)
        #expect(await mock.passwordHintRequests.isEmpty)

        // Valid email sends hint request and populates confirmation message + backfills empty email.
        let okResult = await vm.requestPasswordHint(email: "alice@example.com")
        #expect(okResult == true)
        #expect(vm.errorMessage == nil)
        #expect(vm.email == "alice@example.com")
        #expect(vm.passwordHintMessage?.contains("alice@example.com") == true)

        let requests = await mock.passwordHintRequests
        #expect(requests.count == 1)
        #expect(requests[0].serverURL == "https://vault.example.com")
        #expect(requests[0].apiURL == "https://api.example.com")
        #expect(requests[0].email == "alice@example.com")
    }

    @Test("2FA authenticator and email providers require exactly 6 numeric digits")
    func twoFactorSixDigitValidation() async {
        let mock = MockVaultCoreService()
        await mock.setSignInHandler { _ in
            .twoFactorRequired(providers: [.authenticator, .email, .yubikey], details: [:])
        }

        let vm = LoginViewModel(core: mock, defaults: ephemeralDefaults())
        vm.serverURL = "https://vault.example.com"
        vm.email = "alice@example.com"
        vm.password = "Secret123!"
        _ = await vm.submit()

        vm.twoFactorProvider = .authenticator
        vm.twoFactorCode = "12345"
        #expect(vm.canSubmit == false)
        vm.twoFactorCode = "12345a"
        #expect(vm.canSubmit == false)
        vm.twoFactorCode = "123 456"
        #expect(vm.canSubmit == true)
        vm.twoFactorCode = "123456"
        #expect(vm.canSubmit == true)

        vm.twoFactorProvider = .email
        vm.twoFactorCode = "1234567"
        #expect(vm.canSubmit == false)
        vm.twoFactorCode = "654321"
        #expect(vm.canSubmit == true)

        // YubiKey OTP tokens are not restricted to 6 numeric digits.
        vm.twoFactorProvider = .yubikey
        vm.twoFactorCode = "ccccccbcgujhdgvkjhef"
        #expect(vm.canSubmit == true)
    }

    @Test("LoginViewModel completes WebAuthn 2FA challenge and clears raw assertion JSON from twoFactorCode")
    func webAuthnTwoFactorSignInFlow() async throws {
        let mock = MockVaultCoreService()
        let expectedAccount = AccountInfo(
            id: "acct-webauthn",
            email: "alice@example.com",
            serverURL: "https://vault.example.com",
            kdfType: .pbkdf2,
            kdfIterations: 600_000,
            isActive: true,
            isUnlocked: true,
            biometricEnabled: false,
            isKdfBelowRecommendation: false
        )
        let challengeJSON = """
        {"challenge":"\(Base64URL.encode(Data([1,2,3,4,5,6,7,8])))","rpId":"vault.example.com","allowCredentials":[{"id":"\(Base64URL.encode(Data([9,8,7,6])))","transports":["usb"]}],"userVerification":"preferred"}
        """
        await mock.setSignInHandler { req in
            if req.twoFactorProvider == .webAuthn, let token = req.twoFactorToken, !token.isEmpty {
                return .authenticated(expectedAccount)
            }
            return .twoFactorRequired(
                providers: [.webAuthn],
                details: [WebAuthnTwoFactorChallenge.rawPayloadDetailKey: challengeJSON]
            )
        }

        let vm = LoginViewModel(core: mock, defaults: ephemeralDefaults())
        vm.serverURL = "https://vault.example.com"
        vm.email = "alice@example.com"
        vm.password = "SuperSecret!42"

        let first = await vm.submit()
        guard case .twoFactorRequired = first else {
            Issue.record("Expected twoFactorRequired")
            return
        }
        #expect(vm.isWebAuthnTwoFactorActive == true)
        let parsedChallenge = try #require(vm.activeWebAuthnChallenge)
        #expect(parsedChallenge.relyingPartyID == "vault.example.com")
        #expect(parsedChallenge.allowCredentials.count == 1)

        let token = try WebAuthnTwoFactorAssertion(
            credentialID: Data([9, 8, 7, 6]),
            authenticatorData: Data([0xAA]),
            clientDataJSON: Data("{\"type\":\"webauthn.get\"}".utf8),
            signature: Data([0xBB])
        ).encodedBitwardenToken()

        let final = await vm.submitWebAuthnAssertion(token)
        guard case .authenticated(let acct) = final else {
            Issue.record("Expected authenticated outcome after WebAuthn assertion")
            return
        }
        #expect(acct.id == "acct-webauthn")
        #expect(vm.twoFactorCode.isEmpty)
        let recorded = await mock.signInRequests
        #expect(recorded.last?.twoFactorProvider == .webAuthn)
        #expect(recorded.last?.twoFactorToken == token)
    }

    @Test("LoginViewModel and SettingsViewModel drive Login with Device request, poll, and approve/deny")
    func loginAndSettingsDeviceApprovalViewModelFlow() async throws {
        let mock = MockVaultCoreService()
        let acct = MockFixtures.account(id: "acct-dev", email: "alice@example.com", isUnlocked: true)
        let pendingReq = PendingDeviceLoginRequest(
            requestID: "req-vm-1",
            email: "alice@example.com",
            fingerprintPhrase: "amber-birch-cedar-delta-ember"
        )
        await mock.setPendingDeviceLogin(pendingReq, pollOutcomes: [.pending, .authenticated(acct)])

        let loginVM = LoginViewModel(core: mock, defaults: ephemeralDefaults())
        loginVM.serverURL = "https://vault.example.com"
        loginVM.email = "alice@example.com"

        let started = await loginVM.startDeviceLogin()
        #expect(started?.fingerprintPhrase == "amber-birch-cedar-delta-ember")
        #expect(loginVM.pendingDeviceLogin?.requestID == "req-vm-1")

        let poll1 = await loginVM.pollPendingDeviceLogin()
        #expect(poll1 == .pending)

        let poll2 = await loginVM.pollPendingDeviceLogin()
        #expect(poll2 == .authenticated(acct))
        #expect(loginVM.pendingDeviceLogin == nil)
        #expect(loginVM.authenticatedAccount?.id == "acct-dev")

        // Approver side via SettingsViewModel
        await mock.setPendingDeviceApprovals([
            PendingDeviceApproval(
                id: "req-vm-2",
                fingerprintPhrase: "frost-grove-haven-ivory-joker",
                requestDeviceType: "iOS",
                requestIPAddress: "10.0.0.12"
            ),
        ])
        let settingsVM = SettingsViewModel(core: mock, defaults: ephemeralDefaults())
        await settingsVM.loadPendingDeviceApprovals(accountID: "acct-dev")
        #expect(settingsVM.pendingDeviceApprovals.count == 1)

        try await settingsVM.respondToDeviceApproval(
            accountID: "acct-dev",
            requestID: "req-vm-2",
            approve: true,
            expectedFingerprintPhrase: "frost-grove-haven-ivory-joker"
        )
        #expect(settingsVM.pendingDeviceApprovals.isEmpty)
        let recordedResponses = await mock.respondedDeviceApprovals
        #expect(recordedResponses.count == 1 && recordedResponses[0].requestID == "req-vm-2" && recordedResponses[0].approve)

        // Regression: clearTransientSessionState wipes pending approvals & errors on account switch/lock.
        await mock.setPendingDeviceApprovals([
            PendingDeviceApproval(id: "req-stale", fingerprintPhrase: "alpha-bravo-charlie-delta-echo"),
        ])
        await settingsVM.loadPendingDeviceApprovals(accountID: "acct-dev")
        #expect(settingsVM.pendingDeviceApprovals.count == 1)
        settingsVM.clearTransientSessionState()
        #expect(settingsVM.pendingDeviceApprovals.isEmpty)
        #expect(settingsVM.errorMessage == nil)

        // Regression: cancelTwoFactor wipes any active device-login session and notifies core.
        let pending2 = PendingDeviceLoginRequest(
            requestID: "req-vm-cancel-2fa",
            email: "alice@example.com",
            fingerprintPhrase: "kilo-lima-mike-november-oscar"
        )
        await mock.setPendingDeviceLogin(pending2, pollOutcomes: [.twoFactorRequired(providers: [.authenticator], details: [:])])
        _ = await loginVM.startDeviceLogin()
        _ = await loginVM.pollPendingDeviceLogin()
        #expect(loginVM.pendingDeviceLogin?.requestID == "req-vm-cancel-2fa")
        #expect(loginVM.twoFactorChallenge != nil)
        loginVM.cancelTwoFactor()
        #expect(loginVM.pendingDeviceLogin == nil)
        #expect(loginVM.twoFactorChallenge == nil)
    }

    @Test("SettingsViewModel manages in-app 2FA setup, recovery code, disable, and clears secrets on session reset")
    func settingsViewModelTwoFactorManagementAndTeardown() async throws {
        let mock = MockVaultCoreService()
        let vm = SettingsViewModel(core: mock, defaults: ephemeralDefaults())

        await vm.loadTwoFactorProviders(accountID: "acct-2fa")
        #expect(!vm.hasEnabledTwoFactorProvider)

        let setup = try await vm.beginAuthenticatorTwoFactorSetup(
            accountID: "acct-2fa",
            masterPassword: "MasterPassword!2026"
        )
        #expect(setup.secretKey == "JBSWY3DPEHPK3PXP")
        #expect(vm.activeAuthenticatorSetup != nil)

        try await vm.enableAuthenticatorTwoFactor(
            accountID: "acct-2fa",
            masterPassword: "MasterPassword!2026",
            verificationCode: "123456"
        )
        #expect(vm.activeAuthenticatorSetup == nil)
        #expect(vm.hasEnabledTwoFactorProvider)
        // Regression test: inner loadTwoFactorProviders must NOT leave isMutatingTwoFactor stuck true.
        #expect(!vm.isMutatingTwoFactor)

        let code = try await vm.loadTwoFactorRecoveryCode(
            accountID: "acct-2fa",
            masterPassword: "MasterPassword!2026"
        )
        #expect(code == "MOCK-RECOVER-1234")
        #expect(vm.revealedRecoveryCode == "MOCK-RECOVER-1234")
        #expect(!vm.isMutatingTwoFactor)

        // Hiding recovery code clears only revealedRecoveryCode without disturbing an active setup card.
        _ = try await vm.beginAuthenticatorTwoFactorSetup(
            accountID: "acct-2fa",
            masterPassword: "MasterPassword!2026"
        )
        #expect(vm.activeAuthenticatorSetup != nil)
        vm.clearRecoveryCode()
        #expect(vm.revealedRecoveryCode == nil)
        #expect(vm.activeAuthenticatorSetup != nil)

        // Lock / account switch MUST purge both provider state and revealed recovery code.
        vm.clearTransientSessionState()
        #expect(vm.revealedRecoveryCode == nil)
        #expect(vm.activeAuthenticatorSetup == nil)
        #expect(vm.twoFactorProviders.isEmpty)
        #expect(!vm.isMutatingTwoFactor)

        // Disable flow
        await vm.loadTwoFactorProviders(accountID: "acct-2fa")
        #expect(vm.hasEnabledTwoFactorProvider)
        try await vm.disableTwoFactorProvider(
            accountID: "acct-2fa",
            provider: .authenticator,
            masterPassword: "MasterPassword!2026"
        )
        #expect(!vm.hasEnabledTwoFactorProvider)
        #expect(!vm.isMutatingTwoFactor)
    }

    @Test("LoginViewModel uses custom server endpoints configured in SettingsViewModel and reflects clearing")
    func usesCustomEndpointsFromSettings() async {
        let mock = MockVaultCoreService()
        let defaults = ephemeralDefaults()
        let settings = SettingsViewModel(core: mock, defaults: defaults)
        settings.customIdentityURL = "https://id.settings.example"
        settings.customAPIURL = "https://api.settings.example"

        let vm = LoginViewModel(core: mock, defaults: defaults)
        vm.serverURL = "https://vault.example.com"
        vm.email = "alice@example.com"
        vm.password = "Secret123!"

        _ = await vm.submit()
        _ = await vm.requestPasswordHint(email: "alice@example.com")

        let firstSignIn = await mock.signInRequests
        #expect(firstSignIn.count == 1)
        #expect(firstSignIn[0].identityURL == "https://id.settings.example")
        #expect(firstSignIn[0].apiURL == "https://api.settings.example")

        let firstHint = await mock.passwordHintRequests
        #expect(firstHint.count == 1)
        #expect(firstHint[0].identityURL == "https://id.settings.example")
        #expect(firstHint[0].apiURL == "https://api.settings.example")

        // Clearing custom endpoints in Settings immediately stops sending overrides.
        settings.customIdentityURL = "   "
        settings.customAPIURL = ""
        vm.password = "Secret123!"
        _ = await vm.submit()

        let updatedSignIns = await mock.signInRequests
        #expect(updatedSignIns.count == 2)
        #expect(updatedSignIns[1].identityURL == nil)
        #expect(updatedSignIns[1].apiURL == nil)
    }
}

@Suite("UnlockViewModel Tests")
@MainActor
struct UnlockViewModelTests {
    @Test("Password revision fencing prevents stale error from clobbering newer typing")
    func passwordRevisionFencing() async {
        let mock = MockVaultCoreService()
        let gate = AsyncGate()

        await mock.setUnlockPasswordHandler { _, _ in
            await gate.enterAndWaitForRelease()
            // Non-wrong-password error would normally clear password if revision matched.
            throw VaultCoreError.storage("Temporary database error")
        }

        let account = MockFixtures.account(id: "acct-1", isUnlocked: false, biometricEnabled: false)
        let vm = UnlockViewModel(core: mock, account: account)
        vm.password = "first-attempt"
        let initialRevision = vm.passwordRevision

        let unlockTask = Task { await vm.unlockWithPassword() }
        await gate.waitUntilStarted()

        // User edits password while the earlier request is still in flight.
        vm.password = "second-attempt-in-progress"
        #expect(vm.passwordRevision > initialRevision)

        await gate.release()
        let result = await unlockTask.value

        #expect(result == nil)
        // Newer user typing MUST be preserved untouched and no stale error shown.
        #expect(vm.password == "second-attempt-in-progress")
        #expect(vm.errorMessage == nil)
        #expect(vm.isVerifying == false)
    }

    @Test("Clears password on unlock and on non-wrong-password errors; keeps on invalidCredentials")
    func passwordClearingRules() async {
        let mock = MockVaultCoreService()
        let account = MockFixtures.account(id: "acct-1", isUnlocked: false)
        let vm = UnlockViewModel(core: mock, account: account)

        // 1. Wrong password keeps password text for user correction.
        await mock.setUnlockPasswordHandler { _, _ in
            throw VaultCoreError.invalidCredentials
        }
        vm.password = "wrong-pass"
        _ = await vm.unlockWithPassword()
        #expect(vm.password == "wrong-pass")
        #expect(vm.errorMessage != nil)

        // 2. Non-wrong-password error clears password.
        await mock.setUnlockPasswordHandler { _, _ in
            throw VaultCoreError.crypto("Keyring corruption")
        }
        vm.password = "some-pass"
        _ = await vm.unlockWithPassword()
        #expect(vm.password == "")
        #expect(vm.errorMessage != nil)

        // 3. Successful unlock clears password.
        await mock.setUnlockPasswordHandler { accountID, _ in
            MockFixtures.account(id: accountID, isUnlocked: true)
        }
        vm.password = "correct-pass"
        let unlocked = await vm.unlockWithPassword()
        #expect(unlocked?.isUnlocked == true)
        #expect(vm.password == "")
        #expect(vm.errorMessage == nil)
    }

    @Test("Biometric retry limit enforces maxBiometricRetries = 2 before falling back to password input")
    func biometricRetryLimit() async {
        let mock = MockVaultCoreService()
        await mock.setUnlockBiometricsHandler { _, _ in
            throw VaultCoreError.biometricFailed
        }

        let account = MockFixtures.account(id: "acct-1", isUnlocked: false, biometricEnabled: true)
        let vm = UnlockViewModel(core: mock, account: account)

        #expect(vm.maxBiometricRetries == 2)
        #expect(vm.showPasswordInput == false)
        #expect(vm.canRetryBiometrics == true)

        // First failure: still allows retry
        _ = await vm.unlockWithBiometrics(reason: "Unlock vault")
        #expect(vm.biometricRetryCount == 1)
        #expect(vm.showPasswordInput == false)
        #expect(vm.canRetryBiometrics == true)

        // Second failure: reaches maxBiometricRetries -> shows password input
        _ = await vm.unlockWithBiometrics(reason: "Unlock vault")
        #expect(vm.biometricRetryCount == 2)
        #expect(vm.showPasswordInput == true)
        #expect(vm.canRetryBiometrics == false)

        // Switching back to biometrics is ignored while retry limit is exhausted
        vm.switchToBiometricInput()
        #expect(vm.showPasswordInput == true)

        // Third attempt is blocked locally without invoking core again
        let countBefore = await mock.biometricUnlockCallCount
        let result = await vm.unlockWithBiometrics(reason: "Unlock vault")
        #expect(result == nil)
        #expect(await mock.biometricUnlockCallCount == countBefore)

        // Biometry lockout / unavailable disables retry and opens password input without leaking error text
        vm.reset(for: account)
        vm.markBiometricsUnavailable()
        #expect(vm.biometricUnavailable == true)
        #expect(vm.canRetryBiometrics == false)
        #expect(vm.showPasswordInput == true)
        #expect(vm.errorMessage == nil)
    }

    @Test("biometricFallbackToPassword switches silently without error or failure count, and resetBiometricRetries restores retry eligibility")
    func biometricFallbackAndForegroundReset() async {
        let mock = MockVaultCoreService()
        await mock.setUnlockBiometricsHandler { _, _ in
            throw VaultCoreError.biometricFallbackToPassword
        }

        let account = MockFixtures.account(id: "acct-1", isUnlocked: false, biometricEnabled: true)
        let vm = UnlockViewModel(core: mock, account: account)

        _ = await vm.unlockWithBiometrics(reason: "Unlock vault")
        #expect(vm.showPasswordInput == true)
        #expect(vm.biometricRetryCount == 0)
        #expect(vm.biometricFailureCount == 0)
        #expect(vm.errorMessage == nil)

        // Failed attempt increments retry count; foreground reset clears retry count cleanly.
        vm.switchToBiometricInput()
        await mock.setUnlockBiometricsHandler { _, _ in
            throw VaultCoreError.biometricFailed
        }
        _ = await vm.unlockWithBiometrics(reason: "Unlock vault")
        #expect(vm.biometricRetryCount == 1)
        vm.resetBiometricRetries()
        #expect(vm.biometricRetryCount == 0)
        #expect(vm.canRetryBiometrics == true)
    }

    @Test("LoginViewModel forwards & wipes Homelab secrets")
    func loginHomelabPassthrough() async throws {
        let suiteName = "test.phase5.optin.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let mock = MockVaultCoreService()
        let login = LoginViewModel(core: mock, defaults: defaults)
        login.serverURL = "https://vault.homelab.example"
        login.email = "alice@homelab.example"
        login.password = "SecretPassword!1"
        login.customHeadersText = "CF-Access-Client-Id: id-123\nCF-Access-Client-Secret: sec-456"

        let outcome = await login.submit()
        #expect(outcome != nil)
        // Both master password and sensitive customHeadersText must be wiped immediately.
        #expect(login.password.isEmpty)
        #expect(login.customHeadersText.isEmpty)

        let lastRequest = await mock.signInRequests.last
        #expect(lastRequest?.homelabConfig?.customHeaders?["CF-Access-Client-Id"] == "id-123")
        #expect(lastRequest?.homelabConfig?.customHeaders?["CF-Access-Client-Secret"] == "sec-456")
    }
}
