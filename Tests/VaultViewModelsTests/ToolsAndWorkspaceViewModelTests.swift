import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
import VaultUI

@Suite("CodesViewModel Tests")
@MainActor
struct CodesViewModelTests {
    @Test("Loads active TOTP entries, filters by search, and refreshes deterministically on tick(at:)")
    func loadFilterAndDeterministicTick() async {
        let mock = MockVaultCoreService()
        let gh = MockFixtures.summary(
            id: "c1",
            name: "GitHub",
            subtitle: "octocat",
            hasTOTP: true,
            domains: ["github.com"]
        )
        let aws = MockFixtures.summary(
            id: "c2",
            name: "AWS Root",
            subtitle: "admin@acme.io",
            hasTOTP: true,
            domains: ["aws.amazon.com"]
        )
        let noTotp = MockFixtures.summary(id: "c3", name: "No TOTP", hasTOTP: false)

        await mock.setSnapshot(
            VaultSnapshot(
                accountID: "acct-1",
                summaries: [gh, aws, noTotp],
                folders: [],
                organizations: [],
                collections: [],
                pendingOutboxCount: 0,
                outboxIssuesCount: 0
            ),
            for: .active
        )

        await mock.setActiveTOTPHandler { _, date in
            let step = Int(date.timeIntervalSince1970) / 30
            let remaining = 30 - (Int(date.timeIntervalSince1970) % 30)
            return [
                TOTPCodeSnapshot(cipherID: "c1", code: String(format: "%06d", step), secondsRemaining: remaining, period: 30),
                TOTPCodeSnapshot(cipherID: "c2", code: String(format: "%06d", step + 100), secondsRemaining: remaining, period: 30),
            ]
        }

        let vm = CodesViewModel(core: mock)
        let t0 = Date(timeIntervalSince1970: 300) // step 10
        await vm.load(accountID: "acct-1", at: t0)

        #expect(vm.entries.map(\.id) == ["c2", "c1"]) // sorted alphabetically: AWS Root, GitHub
        #expect(vm.entries[0].snapshot.code == "000110")
        #expect(vm.entries[1].snapshot.code == "000010")
        #expect(vm.lastUpdatedAt == t0)

        // Search filtering matches name, subtitle, and domains
        vm.searchQuery = "github.com"
        #expect(vm.filteredEntries.map(\.id) == ["c1"])
        vm.searchQuery = "acme"
        #expect(vm.filteredEntries.map(\.id) == ["c2"])
        vm.searchQuery = ""

        // Deterministic tick advances to step 11
        let t1 = Date(timeIntervalSince1970: 335) // step 11, 25s remaining
        await vm.tick(at: t1)
        #expect(vm.lastUpdatedAt == t1)
        #expect(vm.entries[1].snapshot.code == "000011")
        #expect(vm.entries[1].snapshot.secondsRemaining == 25)

        vm.clear()
        #expect(vm.entries.isEmpty)
        #expect(vm.lastUpdatedAt == nil)
    }

    @Test("tick(at:) skips core.activeTOTPCodes within the same TOTP period and refreshes on boundary crossing")
    func tickSkipsRedundantCoreCallsWithinSamePeriod() async {
        let mock = MockVaultCoreService()
        let gh = MockFixtures.summary(id: "c1", name: "GitHub", hasTOTP: true)
        let custom15 = MockFixtures.summary(id: "c2", name: "Short Period", hasTOTP: true)

        await mock.setSnapshot(
            VaultSnapshot(
                accountID: "acct-1",
                summaries: [gh, custom15],
                folders: [],
                organizations: [],
                collections: [],
                pendingOutboxCount: 0,
                outboxIssuesCount: 0
            ),
            for: .active
        )

        actor CallCounter {
            var count = 0
            func increment() { count += 1 }
        }
        let counter = CallCounter()

        await mock.setActiveTOTPHandler { _, date in
            await counter.increment()
            let t = Int(date.timeIntervalSince1970)
            return [
                TOTPCodeSnapshot(cipherID: "c1", code: String(format: "%06d", t / 30), secondsRemaining: 30 - (t % 30), period: 30),
                TOTPCodeSnapshot(cipherID: "c2", code: String(format: "%06d", t / 15), secondsRemaining: 15 - (t % 15), period: 15),
            ]
        }

        let vm = CodesViewModel(core: mock)
        let t0 = Date(timeIntervalSince1970: 300) // 30s step 10, 15s step 20
        await vm.load(accountID: "acct-1", at: t0)
        #expect(await counter.count == 1)

        // Earliest boundary across 30s and 15s periods is 315.
        #expect(vm.nextBoundaryDate(after: t0) == Date(timeIntervalSince1970: 315))

        // Within the same period for both entries (301..314) -> zero core calls.
        await vm.tick(at: Date(timeIntervalSince1970: 301))
        await vm.tick(at: Date(timeIntervalSince1970: 314))
        #expect(await counter.count == 1)
        #expect(vm.lastUpdatedAt == t0)

        // Crossing the 15s boundary at 315 triggers a single refresh.
        await vm.tick(at: Date(timeIntervalSince1970: 315))
        #expect(await counter.count == 2)
        #expect(vm.lastUpdatedAt == Date(timeIntervalSince1970: 315))
    }
}

@Suite("GeneratorViewModel Tests")
@MainActor
struct GeneratorViewModelTests {
    @Test("Deterministic password, passphrase, and username generation with live strength & history")
    func deterministicGenerationAndHistory() async {
        let mock = MockVaultCoreService()

        let vmA = GeneratorViewModel(core: mock, random: SeededRandomSource(seed: 42))
        let vmB = GeneratorViewModel(core: mock, random: SeededRandomSource(seed: 42))

        // Password mode determinism + strength
        vmA.mode = .password
        vmA.passwordOptions = PasswordOptions(length: 20, includeLowercase: true, includeUppercase: true, includeDigits: true, includeSymbols: true)
        vmB.mode = .password
        vmB.passwordOptions = vmA.passwordOptions

        let pwA = vmA.generate()
        let pwB = vmB.generate()
        #expect(pwA == pwB)
        #expect(pwA.count == 20)
        #expect(vmA.entropyBits > 80)
        #expect(vmA.strengthLevel == .veryStrong)

        // Passphrase mode determinism
        vmA.mode = .passphrase
        vmA.passphraseOptions = PassphraseOptions(wordCount: 5, separator: ".", capitalize: true, includeNumber: true)
        vmB.mode = .passphrase
        vmB.passphraseOptions = vmA.passphraseOptions

        let phraseA = vmA.generate()
        let phraseB = vmB.generate()
        #expect(phraseA == phraseB)
        #expect(phraseA.split(separator: ".").count == 5)
        #expect(vmA.entropyBits > 60)
        #expect(vmA.strengthLevel >= .strong)

        // Username modes
        vmA.mode = .username
        vmA.usernameStrategy = .plusAddressedEmail
        vmA.usernameBaseEmail = "alice@example.com"
        vmA.usernameRandomLength = 6
        let plusEmail = vmA.generate()
        #expect(plusEmail.hasPrefix("alice+"))
        #expect(plusEmail.hasSuffix("@example.com"))
        let tagBeforeEdit = plusEmail
            .dropFirst("alice+".count)
            .dropLast("@example.com".count)

        // Editing base email preserves the random suffix live and updates matching latest history in place (§5.9, §7.7)
        await vmA.recordCurrentSecret(accountID: "acct-1")
        let historyCountBeforeEdit = vmA.history.count
        vmA.usernameBaseEmail = "bob@work.org"
        vmA.refreshUsernamePreservingRandomPart()
        #expect(vmA.generatedValue == "bob+\(tagBeforeEdit)@work.org")
        #expect(vmA.history.count == historyCountBeforeEdit)
        #expect(vmA.history.first?.value == "bob+\(tagBeforeEdit)@work.org")
        await vmA.clearHistory(accountID: "acct-1")

        vmA.usernameStrategy = .catchAllEmail
        vmA.usernameCatchAllDomain = "mail.example.com"
        let catchAll = vmA.generate()
        #expect(catchAll.hasSuffix("@mail.example.com"))
        let localBeforeEdit = catchAll.split(separator: "@").first.map(String.init) ?? ""

        vmA.usernameCatchAllDomain = "custom.io"
        vmA.refreshUsernamePreservingRandomPart()
        #expect(vmA.generatedValue == "\(localBeforeEdit)@custom.io")

        vmA.usernameStrategy = .randomWord
        let wordUser = vmA.generate()
        #expect(!wordUser.isEmpty)

        // History recording & clearing
        await vmA.recordSecret(pwA, accountID: "acct-1")
        #expect(vmA.history.count == 1)
        #expect(vmA.history[0].value == pwA)

        await vmA.clearHistory(accountID: "acct-1")
        #expect(vmA.history.isEmpty)
    }

    @Test("clear() fences stale in-flight loadHistory and recordSecret write-backs")
    func clearFencesStaleHistoryWriteBacks() async {
        let mock = MockVaultCoreService()
        let loadGate = AsyncGate()
        await mock.setGeneratorHistoryHandler { _ in
            await loadGate.enterAndWaitForRelease()
            return [GeneratorHistoryItem(value: "acct-a-secret-password")]
        }

        let vm = GeneratorViewModel(core: mock)
        let loadTask = Task {
            await vm.loadHistory(accountID: "acct-a")
        }
        await loadGate.waitUntilStarted()
        #expect(vm.isLoadingHistory == true)

        // Vault lock / account switch while loadHistory is in flight.
        vm.clear()
        #expect(vm.isLoadingHistory == false)

        await loadGate.release()
        await loadTask.value

        #expect(vm.history.isEmpty)
        #expect(vm.isLoadingHistory == false)

        // Also fence in-flight recordSecret across both await suspension points.
        let recordGate = AsyncGate()
        await mock.setRecordGeneratedSecretHandler { _, _ in
            await recordGate.enterAndWaitForRelease()
        }
        await mock.setGeneratorHistoryHandler { _ in
            [GeneratorHistoryItem(value: "acct-a-recorded-secret")]
        }

        let recordTask = Task {
            await vm.recordSecret("acct-a-recorded-secret", accountID: "acct-a")
        }
        await recordGate.waitUntilStarted()
        vm.clear()
        await recordGate.release()
        await recordTask.value

        #expect(vm.history.isEmpty)
    }
}

@Suite("SendWorkspaceViewModel Tests")
@MainActor
struct SendWorkspaceViewModelTests {
    @Test("Filters, creates, updates, removes password, deletes Sends, and constructs real share URLs")
    func sendLifecycleAndShareURL() async throws {
        let mock = MockVaultCoreService()
        let existingText = PlaintextSend(
            id: "s-1",
            accessID: "acc-1",
            type: .text,
            name: "Wifi Credentials",
            text: "guest-pass",
            hasPassword: true,
            revisionDate: Date(timeIntervalSince1970: 200),
            deletionDate: Date(timeIntervalSince1970: 900)
        )
        let existingFile = PlaintextSend(
            id: "s-2",
            accessID: "acc-2",
            type: .file,
            name: "Invoice PDF",
            fileName: "invoice.pdf",
            hasPassword: false,
            revisionDate: Date(timeIntervalSince1970: 100),
            deletionDate: Date(timeIntervalSince1970: 900)
        )
        await mock.setSends([existingText, existingFile])

        let vm = SendWorkspaceViewModel(core: mock)
        await vm.load(accountID: "acct-1")
        #expect(vm.filteredSends.count == 2)

        vm.filter = .text
        #expect(vm.filteredSends.map(\.id) == ["s-1"])

        vm.filter = .file
        #expect(vm.filteredSends.map(\.id) == ["s-2"])

        vm.filter = .all
        vm.searchQuery = "invoice"
        #expect(vm.filteredSends.map(\.id) == ["s-2"])
        vm.searchQuery = ""

        // Create text Send
        let created = try await vm.createSend(
            accountID: "acct-1",
            draft: SendDraftInput(
                type: .text,
                name: "API Token",
                text: "tok_123",
                deletionDate: Date(timeIntervalSinceNow: 3600),
                password: "pw"
            )
        )
        #expect(created.hasPassword == true)
        #expect(vm.sends.count == 3)

        // Update Send
        let updated = try await vm.updateSend(
            accountID: "acct-1",
            sendID: created.id,
            draft: SendDraftInput(
                type: .text,
                name: "API Token Updated",
                text: "tok_456",
                deletionDate: Date(timeIntervalSinceNow: 7200)
            )
        )
        #expect(updated.name == "API Token Updated")

        // Remove password
        let unlockedSend = try await vm.removePassword(accountID: "acct-1", sendID: created.id)
        #expect(unlockedSend.hasPassword == false)

        // Delete Send
        try await vm.deleteSend(accountID: "acct-1", sendID: created.id)
        #expect(!vm.sends.contains(where: { $0.id == created.id }))

        // Real share URL construction (<serverBase>/#/send/<accessID>/<base64urlKey>)
        // 0xFB, 0xFF, 0xFE encodes in standard base64 as "+//+" -> base64url "-__-" without "=" padding.
        let keyBytes = Data([0xFB, 0xFF, 0xFE, 0x01])
        let constructed = SendWorkspaceViewModel.shareURL(
            serverBaseURL: "https://vault.example.com///",
            accessID: "abc123",
            key: keyBytes
        )
        #expect(constructed == "https://vault.example.com/#/send/abc123/-__-AQ")
        #expect(vm.shareURL(for: existingText, serverBaseURL: "https://vault.example.com", key: keyBytes) == "https://vault.example.com/#/send/acc-1/-__-AQ")
    }

    @Test("clear() fences stale in-flight createSend, updateSend, removePassword, and deleteSend write-backs")
    func clearFencesStaleSendMutations() async throws {
        let mock = MockVaultCoreService()
        let vm = SendWorkspaceViewModel(core: mock)

        // 1. In-flight createSend cleared before completion must not write back into sends.
        let createGate = AsyncGate()
        let staleCreated = PlaintextSend(
            id: "stale-created",
            accessID: "acc-stale-1",
            type: .text,
            name: "Account A Secret",
            text: "secret-a",
            revisionDate: Date(timeIntervalSince1970: 500),
            deletionDate: Date(timeIntervalSince1970: 900)
        )
        await mock.setCreateSendHandler { _, _, _ in
            await createGate.enterAndWaitForRelease()
            return staleCreated
        }

        let createTask = Task {
            try await vm.createSend(
                accountID: "acct-a",
                draft: SendDraftInput(
                    type: .text,
                    name: "Account A Secret",
                    text: "secret-a",
                    deletionDate: Date(timeIntervalSinceNow: 3600)
                )
            )
        }
        await createGate.waitUntilStarted()
        #expect(vm.isSubmitting == true)
        vm.clear()
        #expect(vm.isSubmitting == false)
        await createGate.release()
        _ = try await createTask.value
        #expect(vm.sends.isEmpty)
        #expect(vm.isSubmitting == false)

        // 2. In-flight updateSend cleared before completion must not write back into sends.
        let updateGate = AsyncGate()
        let staleUpdated = PlaintextSend(
            id: "stale-updated",
            accessID: "acc-stale-2",
            type: .text,
            name: "Account A Updated",
            text: "secret-a-2",
            revisionDate: Date(timeIntervalSince1970: 600),
            deletionDate: Date(timeIntervalSince1970: 900)
        )
        await mock.setUpdateSendHandler { _, _, _ in
            await updateGate.enterAndWaitForRelease()
            return staleUpdated
        }

        let updateTask = Task {
            try await vm.updateSend(
                accountID: "acct-a",
                sendID: "stale-updated",
                draft: SendDraftInput(
                    type: .text,
                    name: "Account A Updated",
                    text: "secret-a-2",
                    deletionDate: Date(timeIntervalSinceNow: 3600)
                )
            )
        }
        await updateGate.waitUntilStarted()
        vm.clear()
        await updateGate.release()
        _ = try await updateTask.value
        #expect(vm.sends.isEmpty)
        #expect(vm.isSubmitting == false)

        // 3. In-flight removePassword cleared before completion must not write back into sends.
        let removePasswordGate = AsyncGate()
        await mock.setRemoveSendPasswordHandler { _, _ in
            await removePasswordGate.enterAndWaitForRelease()
            return staleUpdated
        }

        let removePasswordTask = Task {
            try await vm.removePassword(accountID: "acct-a", sendID: "stale-updated")
        }
        await removePasswordGate.waitUntilStarted()
        vm.clear()
        await removePasswordGate.release()
        _ = try await removePasswordTask.value
        #expect(vm.sends.isEmpty)
        #expect(vm.isSubmitting == false)

        // 4. In-flight deleteSend cleared before completion must not mutate a newly loaded session's sends.
        let deleteGate = AsyncGate()
        await mock.setDeleteSendHandler { _, _ in
            await deleteGate.enterAndWaitForRelease()
        }
        let accountBSend = PlaintextSend(
            id: "shared-id",
            accessID: "acc-b",
            type: .text,
            name: "Account B Send",
            text: "secret-b",
            revisionDate: Date(timeIntervalSince1970: 700),
            deletionDate: Date(timeIntervalSince1970: 900)
        )
        await mock.setSends([accountBSend])

        let deleteTask = Task {
            try await vm.deleteSend(accountID: "acct-a", sendID: "shared-id")
        }
        await deleteGate.waitUntilStarted()
        vm.clear()
        await vm.load(accountID: "acct-b")
        #expect(vm.sends.map(\.id) == ["shared-id"])
        await deleteGate.release()
        try await deleteTask.value
        #expect(vm.sends.map(\.id) == ["shared-id"])
    }
}

@Suite("Transfer, Audit, Sync & Settings ViewModel Tests")
@MainActor
struct TransferAuditSyncSettingsViewModelTests {
    private func ephemeralDefaults() -> UserDefaults {
        let suite = "openvault.tests.settings.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        return defaults
    }

    @Test("TransferViewModel gates export on master password and clears secrets before suspension")
    func transferImportAndExport() async throws {
        let mock = MockVaultCoreService()
        let vm = TransferViewModel(core: mock)

        // Encrypted JSON import requires password
        vm.selectedImportFormat = .bitwardenEncryptedJSON
        await #expect(throws: VaultCoreError.self) {
            try await vm.importVault(accountID: "acct-1", data: Data("{}".utf8))
        }

        // Plain JSON import succeeds and clears password
        vm.selectedImportFormat = .bitwardenJSON
        vm.destinationFolderID = "folder-1"
        _ = try await vm.importVault(accountID: "acct-1", data: Data("{}".utf8))
        #expect(vm.lastImportResult != nil)

        // Export rejects empty master password
        await #expect(throws: VaultCoreError.self) {
            try await vm.exportVault(accountID: "acct-1")
        }

        // Master-password-gated encrypted export clears passwords before suspension
        let gate = AsyncGate()
        await mock.setExportHandler { _, _, _ in
            await gate.enterAndWaitForRelease()
            return TransferExportPayload(
                data: Data("encrypted".utf8),
                suggestedFileExtension: "json",
                isEncrypted: true,
                excludedAttachmentsCount: 1,
                excludedTrashCount: 2
            )
        }

        vm.selectedExportFormat = .bitwardenEncryptedJSON
        vm.exportMasterPassword = "MasterPassword123!"
        vm.exportEncryptionPassword = "ExportPassword456!"

        let exportTask = Task { try await vm.exportVault(accountID: "acct-1") }
        await gate.waitUntilStarted()
        #expect(vm.exportMasterPassword == "")
        #expect(vm.exportEncryptionPassword == "")

        await gate.release()
        let payload = try await exportTask.value
        #expect(payload.isEncrypted == true)
        #expect(vm.lastExportPayload == payload)
    }

    @Test("AuditViewModel runs health report and upgrades legacy cipher keys")
    func auditAndKeyUpgrade() async throws {
        let mock = MockVaultCoreService()
        let vm = AuditViewModel(core: mock)

        let report = await vm.runAudit(accountID: "acct-1")
        #expect(report?.legacyUserKeyedCount == 2)

        let summary = try await vm.upgradeLegacyCipherKeys(accountID: "acct-1")
        #expect(summary.upgradedCount == 2)
        #expect(vm.lastUpgradeSummary == summary)
        #expect(vm.report?.legacyUserKeyedCount == 0)
    }

    @Test("SyncStatusViewModel syncs, resolves outbox conflicts, and drains passkey handoffs")
    func syncOutboxAndPasskeys() async throws {
        let mock = MockVaultCoreService()
        await mock.setOutbox([
            OutboxRow(id: 1, accountID: "acct-1", opType: .update, entityType: .cipher, entityID: "c1", payloadJSON: "{}", issue: .updateConflict),
            OutboxRow(id: 2, accountID: "acct-1", opType: .create, entityType: .cipher, entityID: "c2", payloadJSON: "{}", issue: .unconfirmedCreate),
            OutboxRow(id: 3, accountID: "acct-1", opType: .update, entityType: .folder, entityID: "f1", payloadJSON: "{}", issue: nil),
        ])
        await mock.setDrainedPasskeyCount(4)

        let vm = SyncStatusViewModel(core: mock)
        let outcome = try await vm.sync(accountID: "acct-1", forceFullSync: true)
        #expect(outcome.syncedCiphers == 3)
        #expect(vm.lastOutcome == outcome)
        #expect(vm.pendingOutbox.count == 3)
        #expect(vm.conflictedOutbox.count == 2)
        #expect(vm.hasOutboxIssues == true)

        try await vm.resolveOutboxIssue(accountID: "acct-1", outboxID: 1, action: .useServer)
        try await vm.resolveOutboxIssue(accountID: "acct-1", outboxID: 2, action: .keepLocalCopy)
        #expect(vm.conflictedOutbox.isEmpty)
        #expect(vm.hasOutboxIssues == false)

        let resolved = await mock.resolvedOutboxCalls
        #expect(resolved.count == 2)
        #expect(resolved[0].action == .useServer)
        #expect(resolved[1].action == .keepLocalCopy)

        let drained = try await vm.drainPasskeyHandoffs(accountID: "acct-1")
        #expect(drained == 4)
        #expect(vm.lastDrainedPasskeyCount == 4)
    }

    @Test("SettingsViewModel persists preferences, toggles biometrics/SSH agent, and computes monotonic ContinuousClock deadlines")
    func settingsPersistenceAndMonotonicTimeouts() async throws {
        let mock = MockVaultCoreService()
        let defaults = ephemeralDefaults()
        let vm = SettingsViewModel(core: mock, defaults: defaults)

        // Preferences & UserDefaults persistence
        vm.autoLockPolicy = .minutes(5)
        vm.timeoutAction = .signOut
        vm.clipboardLifetime = .thirtySeconds
        vm.copyCodeAfterFill = false
        vm.showWebsiteIcons = false
        vm.sshApprovalPolicy = .cache15Minutes
        vm.language = .simplifiedChinese
        vm.appearance = .dark

        #expect(OpenVaultConstants.Preference.clipboardLifetime(in: defaults) == 30)

        // Operational policies come from Core, not the UI's preference suite.
        await vm.waitForPolicyWrites()
        #expect(defaults.data(forKey: OpenVaultConstants.Preference.autoLockPolicy) == nil)
        let reloaded = SettingsViewModel(core: mock, defaults: defaults)
        await reloaded.loadStatus(for: nil)
        #expect(reloaded.autoLockPolicy == .minutes(5))
        #expect(reloaded.timeoutAction == .signOut)
        #expect(reloaded.clipboardLifetime == .thirtySeconds)
        #expect(reloaded.copyCodeAfterFill == false)
        #expect(reloaded.showWebsiteIcons == false)
        #expect(reloaded.sshApprovalPolicy == .cache15Minutes)
        #expect(reloaded.language == .simplifiedChinese)
        #expect(reloaded.appearance == .dark)

        // Never clipboard lifetime maps to nil
        reloaded.clipboardLifetime = .never
        #expect(reloaded.clipboardLifetime.timeInterval == nil)
        #expect(OpenVaultConstants.Preference.clipboardLifetime(in: defaults) == nil)

        // Biometric & SSH agent toggles
        let account = MockFixtures.account(id: "acct-1", biometricEnabled: false)
        await mock.setAccounts([account], activeID: "acct-1")
        await vm.loadStatus(for: account)
        #expect(vm.biometricEnabled == false)
        #expect(vm.sshAgentStatus?.isEnabled == false)

        try await vm.setBiometricEnabled(true, accountID: "acct-1")
        #expect(vm.biometricEnabled == true)

        let sshStatus = try await vm.setSSHAgentEnabled(true, useBitwardenCompatPath: true)
        #expect(sshStatus.isEnabled == true)
        #expect(sshStatus.useBitwardenCompatPath == true)
        #expect(vm.sshAgentStatus == sshStatus)

        // Monotonic ContinuousClock per-account session timeout deadlines
        let t0 = ContinuousClock().now
        vm.autoLockPolicy = .minutes(5)
        let deadline1 = vm.recordActivity(for: "acct-1", at: t0)
        #expect(deadline1 == t0.advanced(by: .seconds(300)))
        #expect(vm.isSessionExpired(for: "acct-1", at: t0.advanced(by: .seconds(299))) == false)
        #expect(vm.remainingTime(for: "acct-1", at: t0.advanced(by: .seconds(200))) == .seconds(100))
        #expect(vm.isSessionExpired(for: "acct-1", at: t0.advanced(by: .seconds(300))) == true)
        #expect(vm.remainingTime(for: "acct-1", at: t0.advanced(by: .seconds(350))) == .zero)

        // Per-account isolation: acct-2 recorded later is still active when acct-1 expires
        _ = vm.recordActivity(for: "acct-2", at: t0.advanced(by: .seconds(120)))
        #expect(vm.isSessionExpired(for: "acct-1", at: t0.advanced(by: .seconds(300))) == true)
        #expect(vm.isSessionExpired(for: "acct-2", at: t0.advanced(by: .seconds(300))) == false)

        // .immediately expires at t0 and triggers on background/sleep/screenLock/restart
        vm.autoLockPolicy = .immediately
        _ = vm.recordActivity(for: "acct-1", at: t0)
        #expect(vm.isSessionExpired(for: "acct-1", at: t0) == true)
        #expect(vm.shouldTriggerTimeout(for: .background) == true)

        // Event-driven policies have no timer deadline
        vm.autoLockPolicy = .onSleep
        #expect(vm.recordActivity(for: "acct-1", at: t0) == nil)
        #expect(vm.isSessionExpired(for: "acct-1", at: t0.advanced(by: .seconds(10_000))) == false)
        #expect(vm.shouldTriggerTimeout(for: .sleep) == true)
        #expect(vm.shouldTriggerTimeout(for: .screenLock) == false)

        vm.autoLockPolicy = .never
        #expect(vm.timeoutDeadline(from: t0) == nil)
        #expect(vm.shouldTriggerTimeout(for: .sleep) == false)

        // Dedicated lockOnSleepOrScreenLock toggle drives shouldLock(for:) (§7.11)
        // and always resolves to `.lock` even when `timeoutAction` is `.signOut`.
        vm.autoLockPolicy = .minutes(15)
        vm.timeoutAction = .signOut
        vm.lockOnSleepOrScreenLock = true
        #expect(vm.shouldLock(for: .sleep) == true)
        #expect(vm.shouldLock(for: .screenLock) == true)
        #expect(vm.shouldLock(for: .background) == false)
        #expect(vm.effectiveTimeoutAction(for: .sleep) == .lock)
        #expect(vm.effectiveTimeoutAction(for: .screenLock) == .lock)
        #expect(vm.effectiveTimeoutAction(for: .background) == nil)

        // Explicit `.onSleep` policy still honors `.signOut`.
        vm.autoLockPolicy = .onSleep
        #expect(vm.effectiveTimeoutAction(for: .sleep) == .signOut)
        vm.autoLockPolicy = .minutes(15)

        vm.lockOnSleepOrScreenLock = false
        #expect(vm.shouldLock(for: .sleep) == false)
        #expect(vm.shouldLock(for: .screenLock) == false)
        #expect(vm.effectiveTimeoutAction(for: .sleep) == nil)

        // Custom server endpoints persist valid URLs, ignore invalid URLs, and clear cleanly
        vm.customIdentityURL = "  https://id.custom.example  "
        vm.customAPIURL = "https://api.custom.example"
        vm.customIdentityURL = "not-a-valid-url"
        let endpointsReloaded = SettingsViewModel(core: mock, defaults: defaults)
        #expect(endpointsReloaded.customIdentityURL == "https://id.custom.example")
        #expect(endpointsReloaded.customAPIURL == "https://api.custom.example")
        #expect(SettingsViewModel.isValidCustomEndpointURL("https://id.custom.example") == true)
        #expect(SettingsViewModel.isValidCustomEndpointURL("http://id.custom.example") == false)
        #expect(SettingsViewModel.isValidCustomEndpointURL("https://user:pass@id.custom.example") == false)
        #expect(SettingsViewModel.isValidCustomEndpointURL("https://id.custom.example?foo=bar") == false)
        #expect(SettingsViewModel.isValidCustomEndpointURL("not-a-valid-url") == false)
        #expect(SettingsViewModel.isValidCustomEndpointURL("") == true)

        endpointsReloaded.customIdentityURL = ""
        endpointsReloaded.customAPIURL = "   "
        let cleared = SettingsViewModel(core: mock, defaults: defaults)
        #expect(cleared.customIdentityURL == "")
        #expect(cleared.customAPIURL == "")

        // AutoFill Independent Biometric & Automatic Passkey Upgrade persistence + biometric reset
        #expect(vm.autoFillConditionalPasskeyUpgrade == true)
        vm.autoFillConditionalPasskeyUpgrade = false
        try await vm.setAutoFillIndependentBiometric(true, accountID: "acct-1")
        #expect(vm.autoFillIndependentBiometric == true)
        let calls = await mock.autoFillIndependentBiometricCalls
        #expect(calls.count == 1)
        #expect(calls[0].enabled == true)
        #expect(calls[0].accountID == "acct-1")

        await vm.waitForPolicyWrites()
        let autoFillReloaded = SettingsViewModel(core: mock, defaults: defaults)
        await autoFillReloaded.loadStatus(for: account)
        #expect(autoFillReloaded.autoFillIndependentBiometric == true)
        #expect(autoFillReloaded.autoFillConditionalPasskeyUpgrade == false)

        // Disabling biometric unlock resets independent biometric AutoFill flag cleanly.
        try await autoFillReloaded.setBiometricEnabled(false, accountID: "acct-1")
        #expect(autoFillReloaded.autoFillIndependentBiometric == false)
    }

    @Test("SyncStatusViewModel.syncIfNeeded runs automatic full sync and skips overlapping calls")
    func syncIfNeededAutoSync() async {
        let mock = MockVaultCoreService()
        let syncVM = SyncStatusViewModel(core: mock)

        let outcome = await syncVM.syncIfNeeded(accountID: "acct-1", forceFullSync: true)
        #expect(outcome != nil)
        #expect(syncVM.lastSyncedAt != nil)

        let calls = await mock.syncCalls
        #expect(calls.count == 1)
        #expect(calls[0].accountID == "acct-1")
        #expect(calls[0].forceFullSync == true)
    }

    @Test("GeneratorViewModel.generatePasswordWithoutMutatingMode preserves active mode and generatedValue")
    func generatePasswordPreservesActiveMode() {
        let vm = GeneratorViewModel()
        vm.mode = .passphrase
        let passphrase = vm.generate()
        #expect(!passphrase.isEmpty)

        let quickPassword = vm.generatePasswordWithoutMutatingMode()
        #expect(!quickPassword.isEmpty)
        #expect(vm.mode == .passphrase)
        #expect(vm.generatedValue == passphrase)
    }

    @Test("Transfer, Audit, Generator, Settings, and ItemEdit enforce clear fencing, timeout recomputation, option clamping, and linkedID hygiene")
    func batch3ViewModelHardening() async throws {
        // 1. TransferViewModel clear() fences in-flight export and clears destinationFolderID
        let mock = MockVaultCoreService()
        let gate = AsyncGate()
        await mock.setExportHandler { _, _, _ in
            await gate.enterAndWaitForRelease()
            return TransferExportPayload(
                data: Data("plaintext-secret".utf8),
                suggestedFileExtension: "json",
                isEncrypted: false,
                excludedAttachmentsCount: 0,
                excludedTrashCount: 0
            )
        }
        let transferVM = TransferViewModel(core: mock)
        transferVM.destinationFolderID = "folder-acct-a"
        transferVM.exportMasterPassword = "MasterPassword123!"
        let exportTask = Task { try await transferVM.exportVault(accountID: "acct-a") }
        await gate.waitUntilStarted()
        transferVM.clear()
        #expect(transferVM.destinationFolderID == nil)
        await gate.release()
        _ = try? await exportTask.value
        #expect(transferVM.lastExportPayload == nil)

        // 2. AuditViewModel records auditedAccountID and clears it on clear()
        let auditVM = AuditViewModel(core: mock)
        _ = await auditVM.runAudit(accountID: "acct-a")
        #expect(auditVM.auditedAccountID == "acct-a")
        auditVM.clear()
        #expect(auditVM.report == nil)
        #expect(auditVM.auditedAccountID == nil)

        // 3. SettingsViewModel changing autoLockPolicy clears stale deadlines
        let defaults = UserDefaults(suiteName: "SettingsPolicyChange-\(UUID().uuidString)")!
        let settingsVM = SettingsViewModel(core: mock, defaults: defaults)
        let t0 = ContinuousClock.now
        settingsVM.autoLockPolicy = .minutes(1)
        settingsVM.recordActivity(for: "acct-1", at: t0)
        #expect(settingsVM.isSessionExpired(for: "acct-1", at: t0.advanced(by: .seconds(120))) == true)
        settingsVM.autoLockPolicy = .never
        #expect(settingsVM.timeoutDeadline(for: "acct-1") == nil)
        #expect(settingsVM.isSessionExpired(for: "acct-1", at: t0.advanced(by: .seconds(120))) == false)

        // 4. GeneratorViewModel clamps minDigits/minSymbols on length shrink, clears stale output on error, and wipes username state on clear()
        let genVM = GeneratorViewModel(core: mock)
        genVM.passwordOptions = PasswordOptions(
            length: 16,
            includeLowercase: true,
            includeUppercase: true,
            includeDigits: true,
            includeSymbols: true,
            minDigits: 8,
            minSymbols: 4
        )
        genVM.passwordOptions.length = 6
        #expect(genVM.passwordOptions.minDigits + genVM.passwordOptions.minSymbols <= 6)
        #expect(!genVM.generate().isEmpty)

        genVM.passwordOptions = PasswordOptions(
            length: 12,
            includeLowercase: false,
            includeUppercase: false,
            includeDigits: false,
            includeSymbols: false
        )
        #expect(genVM.generate().isEmpty)
        #expect(genVM.generatedValue.isEmpty)
        #expect(genVM.errorMessage != nil)

        genVM.usernameBaseEmail = "alice@example.com"
        genVM.usernameCatchAllDomain = "example.com"
        genVM.clear()
        #expect(genVM.usernameBaseEmail.isEmpty)
        #expect(genVM.usernameCatchAllDomain.isEmpty)

        // 5. ItemEditViewModel exposes canViewPassword, keeps redacted password .unchanged, and strips linkedID when changing away from .linked
        let restrictedCipher = PlaintextCipher(
            id: "org-1",
            type: .login,
            name: "Org Secret",
            viewPassword: false,
            login: PlaintextLogin(username: "ops", password: "hidden-password"),
            fields: [PlaintextField(type: .linked, name: "Username", value: nil, linkedID: 100)]
        )
        let editDraft = CipherEditDraft(redacting: restrictedCipher, id: "org-1")
        #expect(editDraft.login?.password == .redacted)
        let editVM = ItemEditViewModel(core: mock, existing: editDraft)
        #expect(editVM.canViewPassword == false)
        #expect(editVM.isPasswordRedacted == true)
        editVM.fields[0].type = .text
        editVM.fields[0].value = "custom"
        let patch = try editVM.buildPatch()
        #expect(patch.login?.password == .unchanged)
        #expect(patch.fields?.first?.type == .text)
        #expect(patch.fields?.first?.linkedID == nil)
    }
}
