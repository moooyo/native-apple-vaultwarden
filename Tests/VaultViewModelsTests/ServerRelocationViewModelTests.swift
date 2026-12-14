import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

private final class RelocationTestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current: ContinuousClock.Instant

    init(start: ContinuousClock.Instant = ContinuousClock().now) {
        self.current = start
    }

    func now() -> ContinuousClock.Instant {
        lock.lock()
        defer { lock.unlock() }
        return current
    }

    func advance(by duration: Duration) {
        lock.lock()
        defer { lock.unlock() }
        current = current.advanced(by: duration)
    }
}

@MainActor
@Suite("Per-Account Server Relocation ViewModel Tests")
struct ServerRelocationViewModelTests {
    @Test("Fresh relocation LoginViewModel isolates defaults, server URL, headers, and credentials")
    func freshRelocationLoginViewModelIsIsolated() async {
        let mock = MockVaultCoreService()
        let account = MockFixtures.account(
            id: "acct-reloc-1",
            email: "alice@example.com",
            serverURL: "https://old.example.com",
            isUnlocked: true,
            biometricEnabled: true
        )
        await mock.setAccounts([account], activeID: account.id)

        let sessionVM = AppSessionViewModel(core: mock)
        await sessionVM.refreshAccounts()
        #expect(sessionVM.canRelocateServer == true)

        let vm = sessionVM.makeServerRelocationLoginViewModel(for: account)
        #expect(vm.isRelocationMode == true)
        #expect(vm.relocationAccountID == account.id)
        #expect(vm.serverURL.isEmpty)
        #expect(vm.identityURL.isEmpty)
        #expect(vm.apiURL.isEmpty)
        #expect(vm.email == account.email)
        #expect(vm.password.isEmpty)
        #expect(vm.recentServers.isEmpty)
        #expect(vm.hasCustomNetworkConfiguration == false)
        #expect(vm.configuredCustomHeaderNames.isEmpty)
        #expect(vm.hasClientCertificate == false)
        #expect(vm.relocationPreview == nil)
        #expect(vm.hasConfirmedRelocation == false)
        #expect(vm.canPreviewRelocation == false)
        #expect(vm.canSubmit == false)

        // Recent server selection is disabled in relocation mode.
        vm.selectRecentServer("https://recent.example.com")
        #expect(vm.serverURL.isEmpty)

        // Core without ServerRelocationServicing reports canRelocateServer == false and never falls back to signIn.
        let nonRelocationCore = HomelabRecordingCoreProxy(base: mock)
        let unsupportedSession = AppSessionViewModel(core: nonRelocationCore)
        #expect(unsupportedSession.canRelocateServer == false)

        let unsupportedVM = unsupportedSession.makeServerRelocationLoginViewModel(for: account)
        unsupportedVM.serverURL = "https://new.example.com"
        #expect(await unsupportedVM.previewRelocation() == nil)
        #expect(unsupportedVM.errorMessage != nil)
        unsupportedVM.password = "master-secret"
        #expect(await unsupportedVM.submit() == nil)
        #expect(unsupportedVM.password.isEmpty)
        #expect(await mock.signInRequests.isEmpty)
    }

    @Test("Relocation strictly gates preview, blocked work, explicit consent, and blocks device login / hint / premature email code")
    func strictGatesAndBlockedAuxiliaryFlows() async {
        let mock = MockVaultCoreService()
        let account = MockFixtures.account(
            id: "acct-reloc-2",
            email: "bob@example.com",
            serverURL: "https://old.example.com",
            isUnlocked: true
        )
        await mock.setAccounts([account], activeID: account.id)

        let vm = LoginViewModel.forServerRelocation(
            core: mock,
            accountID: account.id,
            email: account.email
        )
        vm.serverURL = "https://moved.example.com"

        // 1. Cannot submit without previewing first; never falls back to core.signIn.
        vm.password = "secret-password"
        #expect(vm.canSubmit == false)
        #expect(await vm.submit() == nil)
        #expect(vm.password.isEmpty)
        #expect(await mock.signInRequests.isEmpty)
        #expect(await mock.confirmServerRelocationCalls.isEmpty)

        // 2. Blocked work prevents confirmServerRelocation even if hasConfirmedRelocation is forced true.
        let blockedPreview = ServerRelocationPreview(
            accountID: account.id,
            sourceURL: "https://old.example.com",
            destinationURL: "https://moved.example.com",
            identityURL: "https://moved.example.com/identity",
            apiURL: "https://moved.example.com/api",
            otherAccountsOnSource: 1,
            queuedChanges: 2,
            blockedChanges: 0,
            stagedEvents: 0,
            unfinishedImports: 0,
            pendingUploads: 1
        )
        await mock.setPreviewServerRelocationHandler { _, _, _, _ in blockedPreview }

        let receivedBlocked = await vm.previewRelocation()
        #expect(receivedBlocked == blockedPreview)
        #expect(receivedBlocked?.canRelocate == false)
        vm.hasConfirmedRelocation = true
        vm.password = "secret-password"
        #expect(vm.canSubmit == false)
        #expect(await vm.submit() == nil)
        #expect(vm.password.isEmpty)
        #expect(await mock.confirmServerRelocationCalls.isEmpty)

        // 3. Clean preview still requires explicit user confirmation (hasConfirmedRelocation == true).
        let cleanPreview = ServerRelocationPreview(
            accountID: account.id,
            sourceURL: "https://old.example.com",
            destinationURL: "https://moved.example.com",
            identityURL: "https://moved.example.com/identity",
            apiURL: "https://moved.example.com/api",
            otherAccountsOnSource: 1,
            queuedChanges: 3,
            blockedChanges: 0,
            stagedEvents: 0,
            unfinishedImports: 0,
            pendingUploads: 0
        )
        await mock.setPreviewServerRelocationHandler { _, _, _, _ in cleanPreview }

        let receivedClean = await vm.previewRelocation()
        #expect(receivedClean == cleanPreview)
        // Replacing the prior preview cancels the previous ticket first.
        #expect(await mock.cancelServerRelocationCalls == [blockedPreview])
        #expect(vm.hasConfirmedRelocation == false)

        vm.password = "secret-password"
        #expect(vm.canSubmit == false)
        #expect(await vm.submit() == nil)
        #expect(vm.password.isEmpty)
        #expect(await mock.confirmServerRelocationCalls.isEmpty)

        // 4. Device login, password hint, and pre-2FA email code are all blocked with zero network calls.
        vm.hasConfirmedRelocation = true
        vm.password = "secret-password"
        #expect(await vm.startDeviceLogin() == nil)
        #expect(vm.password.isEmpty)
        #expect(await vm.pollPendingDeviceLogin() == nil)
        #expect(await vm.requestPasswordHint(email: account.email) == false)
        await vm.requestEmailCode()

        #expect(await mock.deviceLoginRequestCount == 0)
        #expect(await mock.deviceLoginPollCount == 0)
        #expect(await mock.passwordHintRequests.isEmpty)
        #expect(await mock.emailCodeRequests.isEmpty)
        #expect(await mock.signInRequests.isEmpty)
    }

    @Test("Relocation 2FA preserves preview ticket, enforces immutable destination on retries, forwards fresh Homelab config, and refreshes AppSessionViewModel")
    func twoFactorImmutableDestinationAndSessionRefresh() async {
        let mock = MockVaultCoreService()
        let initialAccount = MockFixtures.account(
            id: "acct-reloc-3",
            email: "carol@example.com",
            serverURL: "https://old.example.com",
            isUnlocked: true,
            biometricEnabled: true
        )
        let otherAccount = MockFixtures.account(
            id: "acct-other",
            email: "other@example.com",
            serverURL: "https://old.example.com",
            isUnlocked: false
        )
        await mock.setAccounts([initialAccount, otherAccount], activeID: initialAccount.id)

        let sessionVM = AppSessionViewModel(core: mock)
        await sessionVM.refreshAccounts()
        let vm = sessionVM.makeServerRelocationLoginViewModel(for: initialAccount)

        // Stage fresh destination URL and fresh Homelab overrides before previewing.
        vm.serverURL = "https://moved.example.com/"
        vm.applyHomelabNetworkConfiguration(
            identityURL: "https://id.moved.example.com",
            apiURL: "https://api.moved.example.com",
            patch: HomelabNetworkConfigPatch(
                customHeaders: ["CF-Access-Client-Id": "fresh-id"],
                clientCertificatePKCS12: .some(Data([0x30, 0x82, 0x01, 0x02])),
                clientCertificatePassword: .some("p12-pass")
            )
        )

        let canonicalPreview = ServerRelocationPreview(
            accountID: initialAccount.id,
            sourceURL: "https://old.example.com",
            destinationURL: "https://moved.example.com",
            identityURL: "https://id.moved.example.com",
            apiURL: "https://api.moved.example.com",
            otherAccountsOnSource: 1,
            queuedChanges: 2,
            blockedChanges: 0,
            stagedEvents: 0,
            unfinishedImports: 0,
            pendingUploads: 0
        )
        await mock.setPreviewServerRelocationHandler { _, _, _, _ in canonicalPreview }

        let preview = await vm.previewRelocation()
        #expect(preview == canonicalPreview)

        let previewCalls = await mock.previewServerRelocationCalls
        #expect(previewCalls.count == 1)
        #expect(previewCalls[0].accountID == initialAccount.id)
        #expect(previewCalls[0].serverURL == "https://moved.example.com/")
        #expect(previewCalls[0].identityURL == "https://id.moved.example.com")
        #expect(previewCalls[0].apiURL == "https://api.moved.example.com")

        let relocatedAccount = MockFixtures.account(
            id: initialAccount.id,
            email: initialAccount.email,
            serverURL: "https://moved.example.com",
            isUnlocked: true,
            biometricEnabled: false
        )
        await mock.setConfirmServerRelocationHandler { preview, request in
            if request.twoFactorToken == nil {
                return .twoFactorRequired(
                    providers: [.authenticator, .email],
                    details: ["Email": "c***@example.com"]
                )
            }
            await mock.setAccounts([relocatedAccount, otherAccount], activeID: relocatedAccount.id)
            return .authenticated(relocatedAccount)
        }

        // Confirm and submit password -> 2FA required, preview ticket remains active.
        vm.hasConfirmedRelocation = true
        vm.password = "super-secret"
        #expect(vm.canSubmit == true)
        let firstOutcome = await vm.submit()
        #expect(vm.password.isEmpty)
        if case .twoFactorRequired(let providers, _) = firstOutcome {
            #expect(providers == [.authenticator, .email])
        } else {
            Issue.record("Expected twoFactorRequired outcome")
        }
        #expect(vm.relocationPreview == canonicalPreview)
        #expect(vm.hasConfirmedRelocation == true)
        #expect(vm.twoFactorChallenge != nil)

        // Attempt to tamper with destination URLs and Homelab config mid-2FA.
        vm.serverURL = "https://evil.example.com"
        vm.identityURL = "https://evil.example.com/identity"
        vm.apiURL = "https://evil.example.com/api"
        vm.applyHomelabNetworkConfiguration(
            identityURL: "https://evil-override.example.com/id",
            apiURL: "https://evil-override.example.com/api",
            patch: HomelabNetworkConfigPatch(customHeaders: ["X-Evil": "bad"])
        )
        #expect(vm.configuredCustomHeaderNames == ["CF-Access-Client-Id"])

        // Requesting email 2FA code during active confirmed relocation 2FA must route to immutable preview endpoints.
        vm.twoFactorProvider = .email
        await vm.requestEmailCode()
        let emailCalls = await mock.emailCodeRequests
        #expect(emailCalls.count == 1)
        #expect(emailCalls[0].serverURL == "https://moved.example.com")
        #expect(emailCalls[0].identityURL == "https://id.moved.example.com")
        #expect(emailCalls[0].apiURL == "https://api.moved.example.com")

        // Complete 2FA -> must still submit to immutable preview endpoints with original Homelab config.
        vm.twoFactorCode = "654321"
        #expect(vm.canSubmit == true)
        let finalOutcome = await vm.submit()
        #expect(finalOutcome == .authenticated(relocatedAccount))

        // Verify strict routing: zero core.signIn calls, two confirmServerRelocation calls to canonical endpoints.
        #expect(await mock.signInRequests.isEmpty)
        let confirmCalls = await mock.confirmServerRelocationCalls
        #expect(confirmCalls.count == 2)
        for call in confirmCalls {
            #expect(call.preview == canonicalPreview)
            #expect(call.request.serverURL == "https://moved.example.com")
            #expect(call.request.identityURL == "https://id.moved.example.com")
            #expect(call.request.apiURL == "https://api.moved.example.com")
            #expect(call.request.homelabConfig?.customHeaders == ["CF-Access-Client-Id": "fresh-id"])
        }
        #expect(confirmCalls[1].request.twoFactorProvider == .email)
        #expect(confirmCalls[1].request.twoFactorToken == "654321")

        // Single-use ticket and staged secrets are wiped after commit.
        #expect(vm.relocationPreview == nil)
        #expect(vm.hasConfirmedRelocation == false)
        #expect(vm.twoFactorChallenge == nil)
        #expect(vm.configuredCustomHeaderNames.isEmpty)
        #expect(vm.hasClientCertificate == false)

        // Refresh AppSessionViewModel reflects relocated serverURL and untouched other account.
        await sessionVM.refreshAccounts()
        #expect(sessionVM.activeAccount?.serverURL == "https://moved.example.com")
        #expect(sessionVM.activeAccount?.biometricEnabled == false)
        #expect(sessionVM.accounts.first(where: { $0.id == otherAccount.id })?.serverURL == "https://old.example.com")
    }

    @Test("Preview ticket expires after 5 minutes and any confirm error invalidates ticket requiring re-preview")
    func previewExpiryAndErrorRequireRePreview() async {
        let mock = MockVaultCoreService()
        let clock = RelocationTestClock()
        let account = MockFixtures.account(
            id: "acct-reloc-4",
            email: "dave@example.com",
            serverURL: "https://old.example.com",
            isUnlocked: true
        )
        await mock.setAccounts([account], activeID: account.id)

        let vm = LoginViewModel.forServerRelocation(
            core: mock,
            accountID: account.id,
            email: account.email,
            now: { clock.now() }
        )
        vm.serverURL = "https://moved.example.com"

        // 1. Preview valid at 4m59s, expired at 5m00s.
        let firstPreview = await vm.previewRelocation()
        #expect(firstPreview != nil)
        vm.hasConfirmedRelocation = true
        vm.password = "secret"

        clock.advance(by: .seconds(299))
        #expect(vm.isRelocationPreviewExpired == false)
        #expect(vm.canSubmit == true)

        clock.advance(by: .seconds(1))
        #expect(vm.isRelocationPreviewExpired == true)
        #expect(vm.canSubmit == false)

        #expect(await vm.submit() == nil)
        #expect(vm.password.isEmpty)
        #expect(vm.relocationPreview == nil)
        #expect(vm.hasConfirmedRelocation == false)
        #expect(vm.didInvalidateRelocationPreviewAfterError == true)
        #expect(await mock.confirmServerRelocationCalls.isEmpty)
        #expect(await mock.cancelServerRelocationCalls == [firstPreview!])

        // 2. Confirm failure (e.g., invalid credentials on 2FA) invalidates preview and requires re-preview.
        let secondPreview = await vm.previewRelocation()
        #expect(secondPreview != nil)
        #expect(vm.didInvalidateRelocationPreviewAfterError == false)

        await mock.setConfirmServerRelocationHandler { _, request in
            if request.twoFactorToken == nil {
                return .twoFactorRequired(providers: [.authenticator], details: [:])
            }
            throw VaultCoreError.invalidCredentials
        }

        vm.hasConfirmedRelocation = true
        vm.password = "secret"
        _ = await vm.submit()
        #expect(vm.twoFactorChallenge != nil)
        #expect(vm.relocationPreview == secondPreview)

        vm.twoFactorCode = "000000"
        #expect(await vm.submit() == nil)
        #expect(vm.relocationPreview == nil)
        #expect(vm.hasConfirmedRelocation == false)
        #expect(vm.twoFactorChallenge == nil)
        #expect(vm.didInvalidateRelocationPreviewAfterError == true)
        #expect(vm.errorMessage == VaultCoreError.invalidCredentials.localizedDescription)

        // Cannot retry without a fresh preview.
        vm.password = "secret"
        #expect(vm.canSubmit == false)
        #expect(await vm.submit() == nil)
        #expect(await mock.confirmServerRelocationCalls.count == 2)
    }

    @Test("Scrub on cancel/background/account switch wipes secrets, cancels preview, and fences in-flight preview")
    func scrubAndInFlightPreviewFencing() async {
        let mock = MockVaultCoreService()
        let account = MockFixtures.account(
            id: "acct-reloc-5",
            email: "eve@example.com",
            serverURL: "https://old.example.com",
            isUnlocked: true
        )
        await mock.setAccounts([account], activeID: account.id)

        let vm = LoginViewModel.forServerRelocation(
            core: mock,
            accountID: account.id,
            email: account.email
        )
        vm.serverURL = "https://moved.example.com"
        vm.applyHomelabNetworkConfiguration(
            identityURL: "https://id.moved.example.com",
            apiURL: "https://api.moved.example.com",
            patch: HomelabNetworkConfigPatch(
                customHeaders: ["X-Token": "top-secret"],
                clientCertificatePKCS12: .some(Data([0x30, 0x82, 0x02, 0x03]))
            )
        )

        let preview = await vm.previewRelocation()
        #expect(preview != nil)
        vm.hasConfirmedRelocation = true
        vm.password = "master-secret"

        // Explicit cancelRelocation scrubs everything and cancels ticket.
        await vm.cancelRelocation()
        #expect(vm.relocationPreview == nil)
        #expect(vm.hasConfirmedRelocation == false)
        #expect(vm.serverURL.isEmpty)
        #expect(vm.identityURL.isEmpty)
        #expect(vm.apiURL.isEmpty)
        #expect(vm.password.isEmpty)
        #expect(vm.configuredCustomHeaderNames.isEmpty)
        #expect(vm.hasClientCertificate == false)
        #expect(await mock.cancelServerRelocationCalls == [preview!])

        // In-flight preview fenced when scrubbed before returning -> orphaned ticket is cancelled immediately.
        let gate = AsyncGate()
        let latePreview = ServerRelocationPreview(
            accountID: account.id,
            sourceURL: "https://old.example.com",
            destinationURL: "https://late.example.com",
            identityURL: "https://late.example.com/identity",
            apiURL: "https://late.example.com/api",
            otherAccountsOnSource: 0,
            queuedChanges: 0,
            blockedChanges: 0,
            stagedEvents: 0,
            unfinishedImports: 0,
            pendingUploads: 0
        )
        await mock.setPreviewServerRelocationHandler { _, _, _, _ in
            await gate.enterAndWaitForRelease()
            return latePreview
        }

        vm.serverURL = "https://late.example.com"
        let inFlight = Task { @MainActor in
            await vm.previewRelocation()
        }
        await gate.waitUntilStarted()

        // Simulate backgrounding / account switch while preview is in flight.
        vm.scrubRelocationState()
        #expect(vm.isPreviewingRelocation == false)
        #expect(vm.serverURL.isEmpty)

        await gate.release()
        let result = await inFlight.value
        #expect(result == nil)
        #expect(vm.relocationPreview == nil)
        #expect(await mock.cancelServerRelocationCalls.contains(latePreview))
    }

    @Test("Server relocation UI strings are localized in EN and zh-Hans")
    func localizationCoverage() {
        let en = Locale(identifier: "en")
        let zh = Locale(identifier: "zh-Hans")

        let titleEN = VaultSharedStrings.localized("Relocate Server", locale: en)
        let titleZH = VaultSharedStrings.localized("Relocate Server", locale: zh)
        #expect(titleEN == "Relocate Server")
        #expect(titleZH.contains("迁移"))

        let explainKey = "Links this account to a moved server at its new address. This does not copy or migrate data to a different server."
        let explainEN = VaultSharedStrings.localized(explainKey, locale: en)
        let explainZH = VaultSharedStrings.localized(explainKey, locale: zh)
        #expect(explainEN.contains("moved server"))
        #expect(explainZH.contains("不会向另一台服务器复制"))

        let scopeKey = "Only this account is affected; other accounts remain unaffected. Any queued personal creates will follow this account. This links a moved server and does not copy data to a different server. After relocating, biometric unlock and Independent Biometric AutoFill must be set up again."
        let scopeEN = VaultSharedStrings.localized(scopeKey, locale: en)
        let scopeZH = VaultSharedStrings.localized(scopeKey, locale: zh)
        #expect(scopeEN.contains("Independent Biometric AutoFill"))
        #expect(scopeZH.contains("独立生物识别自动填充"))
    }
}
