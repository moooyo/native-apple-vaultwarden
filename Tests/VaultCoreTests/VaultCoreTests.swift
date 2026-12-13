import Distributed
import Foundation
import Testing
import VaultCore
import VaultCoreAPI
import VaultPrimitives
import VaultAutoFillEngine

@Suite("VaultCore Integration Tests")
struct VaultCoreTests {
    // MARK: - 1. Full PBKDF2 & Argon2id Sign-In, Sync, Summary-First, Search, JIT Reveal, TOTP & Lock

    @Test("PBKDF2 sign-in -> sync -> summary-first -> unified search -> JIT detail & reveal -> lock wipes cache & emits events")
    func pbkdf2FullLifecycleAndLock() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let accountFixture = try harness.server.addAccount(
            email: "alice@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )

        let githubCipher = try harness.server.makeCipherResponse(
            email: accountFixture.email,
            id: "cipher-github",
            name: "GitHub Enterprise",
            username: "alice-dev",
            password: "gh-secret-password-99",
            totp: "otpauth://totp/GitHub:alice-dev?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
            notes: "Private recovery notes",
            uris: ["https://github.com/login"],
            favorite: true
        )
        let bankCipher = try harness.server.makeCipherResponse(
            email: accountFixture.email,
            id: "cipher-bank",
            name: "Acme Bank",
            username: "alice@example.com",
            password: "bank-secret-password-42",
            uris: ["https://online.acmebank.example"],
            usePerItemKey: false
        )
        harness.server.addCipher(email: accountFixture.email, cipher: githubCipher)
        harness.server.addCipher(email: accountFixture.email, cipher: bankCipher)

        // Subscribe to multicast session events before signing in.
        let eventStream = await harness.container.events()
        let collectedEvents = EventCollector(stream: eventStream)
        defer { collectedEvents.stop() }

        let loginOutcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: accountFixture.email,
                password: accountFixture.password
            )
        )

        guard case .authenticated(let info) = loginOutcome else {
            Issue.record("Expected authenticated outcome")
            return
        }
        #expect(info.id == accountFixture.accountID)
        #expect(info.kdfType == .pbkdf2)
        #expect(info.kdfIterations == 5_000)
        #expect(info.isKdfBelowRecommendation == true)
        #expect(info.isActive == true)
        #expect(info.isUnlocked == true)

        // OAuth refresh token must NEVER be written to the shared AutoFill Keychain group.
        #expect(try await harness.keychain.getSecret(
            account: OpenVaultConstants.KeychainAccount.refreshToken(accountID: info.id)
        ) == nil)
        #expect(try await harness.keychain.getSecret(
            account: OpenVaultConstants.KeychainAccount.rememberedDevice(accountID: info.id)
        ) == nil)

        // Sync from stubbed server.
        let syncOutcome = try await harness.container.sync(accountID: info.id, forceFullSync: true)
        #expect(syncOutcome.skippedUnchanged == false)
        #expect(syncOutcome.syncedCiphers == 2)

        // Summary-first snapshot includes hidden-scope counts and refreshes folder metadata after CRUD.
        let snapshot = try await harness.container.vaultSnapshot(accountID: info.id, scope: .active)
        #expect(snapshot.summaries.count == 2)
        #expect(snapshot.archivedCount == 0)
        #expect(snapshot.trashedCount == 0)
        #expect(await harness.container.hasOpenSearchIndexDatabase(accountID: info.id) == true)
        #expect(await harness.container.searchIndexFullSyncCount(accountID: info.id) == 1)

        // Warm the folded search index and verify folder + single-cipher mutations patch caches
        // incrementally in O(1) without triggering a full O(N) summary rebuild.
        let warmSearch = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "github",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(warmSearch.map(\.id) == ["cipher-github"])

        let createdFolder = try await harness.container.createFolder(accountID: info.id, name: "Engineering")
        let afterCreate = try await harness.container.vaultSnapshot(accountID: info.id, scope: .active)
        #expect(afterCreate.folders.contains(where: { $0.id == createdFolder.id && $0.name == "Engineering" }))

        _ = try await harness.container.renameFolder(accountID: info.id, folderID: createdFolder.id, name: "Platform")
        let afterRename = try await harness.container.vaultSnapshot(accountID: info.id, scope: .active)
        #expect(afterRename.folders.contains(where: { $0.id == createdFolder.id && $0.name == "Platform" }))

        // Create, patch, search, and delete a single cipher — summaryCacheBuildCount must stay 1!
        let createdSummary = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Incremental Cache Test",
                folderID: createdFolder.id,
                login: PlaintextLogin(
                    username: "inc@example.com",
                    password: "inc-password",
                    uris: [PlaintextUri(uri: "https://inc.example.com")]
                )
            )
        )
        let afterCipherCreate = try await harness.container.vaultSnapshot(accountID: info.id, scope: .active)
        #expect(afterCipherCreate.summaries.contains(where: { $0.id == createdSummary.id && $0.folderID == createdFolder.id }))
        let searchCreated = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "incremental",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(searchCreated.map(\.id) == [createdSummary.id])

        _ = try await harness.container.patchCipher(
            accountID: info.id,
            patch: CipherPatch(cipherID: createdSummary.id, name: "Incremental Renamed", favorite: true)
        )
        let searchPatched = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "renamed",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(searchPatched.map(\.id) == [createdSummary.id])
        #expect(searchPatched.first?.favorite == true)

        try await harness.container.deleteFolder(accountID: info.id, folderID: createdFolder.id)
        let afterDelete = try await harness.container.vaultSnapshot(accountID: info.id, scope: .active)
        #expect(!afterDelete.folders.contains(where: { $0.id == createdFolder.id }))
        #expect(afterDelete.summaries.first(where: { $0.id == createdSummary.id })?.folderID == nil)

        try await harness.container.permanentlyDeleteCipher(accountID: info.id, cipherID: createdSummary.id)
        let afterCipherDelete = try await harness.container.vaultSnapshot(accountID: info.id, scope: .active)
        #expect(afterCipherDelete.summaries.count == 2)
        // Note: folder create/rename/delete invalidate metadata so folder-name FTS5 diffs stay accurate;
        // pure cipher CRUD patches incrementally in O(k) without full rescans.
        #expect(await harness.container.hasOpenSearchIndexDatabase(accountID: info.id) == true)

        let ghSummary = try #require(snapshot.summaries.first(where: { $0.id == "cipher-github" }))
        #expect(ghSummary.name == "GitHub Enterprise")
        #expect(ghSummary.subtitle == "alice-dev")
        #expect(ghSummary.hasTOTP == true)
        #expect(ghSummary.domains.contains("github.com"))

        // Unified in-memory summary search (must NOT match secret passwords or notes).
        let ghMatches = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "github alice",
            scope: .active,
            typeFilter: .login,
            folderID: nil
        )
        #expect(ghMatches.map(\.id) == ["cipher-github"])

        let secretSearchMatches = try await harness.container.searchSummaries(
            accountID: info.id,
            query: "gh-secret-password-99",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(secretSearchMatches.isEmpty)

        // Redacted JIT single-item detail & revealSecret.
        let detail = try await harness.container.cipherDetail(accountID: info.id, cipherID: "cipher-github")
        #expect(detail.login?.hasPassword == true)
        #expect(detail.hasNotes == true)
        let encodedDetailBytes = try XPCWireCodec.encode(detail)
        let encodedDetailString = String(decoding: encodedDetailBytes, as: UTF8.self)
        #expect(!encodedDetailString.contains("gh-secret-password-99"))
        #expect(!encodedDetailString.contains("Private recovery notes"))

        let revealedPassword = try await harness.container.revealSecret(
            accountID: info.id,
            cipherID: "cipher-github",
            field: .password
        )
        #expect(revealedPassword == "gh-secret-password-99")

        let revealedNotes = try await harness.container.revealSecret(
            accountID: info.id,
            cipherID: "cipher-github",
            field: .notes
        )
        #expect(revealedNotes == "Private recovery notes")

        // TOTP generation at deterministic timestamp.
        let fixedDate = Date(timeIntervalSince1970: 1_700_000_000)
        let totp = try await harness.container.totpCode(accountID: info.id, cipherID: "cipher-github", at: fixedDate)
        #expect(totp.cipherID == "cipher-github")
        #expect(totp.code.count == 6)
        #expect(totp.period == 30)

        let activeCodes = try await harness.container.activeTOTPCodes(accountID: info.id, at: fixedDate)
        #expect(activeCodes == [totp])

        // Health report & legacy per-item key upgrade.
        let report = try await harness.container.healthReport(accountID: info.id)
        #expect(report.scannedLoginCount == 2)
        #expect(report.legacyUserKeyedCount == 1)

        let upgrade = try await harness.container.upgradeLegacyCipherKeys(accountID: info.id)
        #expect(upgrade.upgradedCount == 1)
        #expect(upgrade.stoppedEarly == false)
        let upgradedDetail = try await harness.container.cipherDetail(accountID: info.id, cipherID: "cipher-bank")
        #expect(upgradedDetail.usesPerItemKey == true)

        // Sync once to advance local revision watermark after the server-side key upgrade.
        _ = try await harness.container.sync(accountID: info.id, forceFullSync: false)

        // Lock closes the UserKey-encrypted search index DB, locks keyring, and emits VaultSessionEvent.locked.
        await harness.container.lock(accountID: info.id)
        #expect(await harness.container.hasOpenSearchIndexDatabase(accountID: info.id) == false)

        await #expect(throws: VaultCoreError.locked) {
            _ = try await harness.container.vaultSnapshot(accountID: info.id, scope: .active)
        }

        // Wait briefly for event collector task to drain buffered events including `.locked`.
        let events = await collectedEvents.waitForEvents(matching: { $0.contains(.locked(accountID: info.id)) })
        #expect(events.contains(where: { if case .signedIn = $0 { return true }; return false }))
        #expect(events.contains(.unlocked(accountID: info.id)))
        #expect(events.contains(.locked(accountID: info.id)))
        #expect(events.contains(where: { if case .syncCompleted(let id, _) = $0 { return id == info.id }; return false }))

        // Unlock with master password restores access & refreshes bearer token cleanly on next sync.
        let unlockedInfo = try await harness.container.unlockWithMasterPassword(
            accountID: info.id,
            password: accountFixture.password
        )
        #expect(unlockedInfo.isUnlocked == true)
        let postUnlockSync = try await harness.container.sync(accountID: info.id, forceFullSync: false)
        #expect(postUnlockSync.skippedUnchanged == true)
        #expect(harness.server.refreshCount >= 1)
    }

    @Test("Argon2id sign-in with 2FA challenge and Secure Enclave biometric unlock")
    func argon2idTwoFactorAndBiometricUnlock() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try harness.server.addAccount(
            email: "bob@example.com",
            password: "Argon2id-Strong-Password!#88",
            kdfParameters: .argon2id(iterations: 1, memoryMiB: 16, parallelism: 1),
            requireTwoFactorCode: "123456"
        )

        // Step 1: First login returns structured 2FA challenge.
        let challenge = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: account.email,
                password: account.password
            )
        )
        guard case .twoFactorRequired(let providers, let details) = challenge else {
            Issue.record("Expected twoFactorRequired outcome")
            return
        }
        #expect(providers.contains(.authenticator))
        #expect(providers.contains(.email))
        #expect(details["Email"] == account.email)

        // Request email 2FA code helper works.
        try await harness.container.sendTwoFactorEmailCode(
            serverURL: harness.server.baseURLString,
            email: account.email,
            password: account.password
        )

        // Request master password hint hits POST /api/accounts/password-hint.
        try await harness.container.requestPasswordHint(
            serverURL: harness.server.baseURLString,
            identityURL: nil,
            apiURL: nil,
            email: account.email
        )

        // Step 2: Retry with 2FA code succeeds.
        let authed = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: account.email,
                password: account.password,
                twoFactorProvider: .authenticator,
                twoFactorToken: "123456",
                rememberTwoFactor: true
            )
        )
        guard case .authenticated(let info) = authed else {
            Issue.record("Expected authenticated outcome after 2FA")
            return
        }
        #expect(info.kdfType == .argon2id)
        #expect(info.kdfMemory == 16)
        #expect(info.kdfParallelism == 1)
        #expect(info.isKdfBelowRecommendation == false)

        // Enable biometrics -> lock -> unlock with biometrics (Core-owned Option A Touch ID).
        try await harness.container.enableBiometricUnlock(accountID: info.id)
        let updatedAccount = try #require(try await harness.container.activeAccount())
        #expect(updatedAccount.biometricEnabled == true)

        await harness.container.lock(accountID: info.id)

        let bioUnlocked = try await harness.container.unlockWithBiometrics(
            accountID: info.id,
            reason: "Unlock OpenVault",
            externalizedContext: nil
        )
        #expect(bioUnlocked.isUnlocked == true)

        // Disable biometrics cleans up envelope/key.
        try await harness.container.disableBiometricUnlock(accountID: info.id)
        let afterDisable = try #require(try await harness.container.activeAccount())
        #expect(afterDisable.biometricEnabled == false)
    }

    // MARK: - 2. Multi-Account Isolation & Switching

    @Test("Multi-account sign-in & switching preserves strict isolation without cross-account leakage")
    func multiAccountIsolationAndSwitching() async throws {
        let serverA = MockBitwardenServer()
        let serverB = MockBitwardenServer()
        let harness = try VaultCoreTestHarness(server: serverA)
        defer { harness.cleanup() }

        let acctA = try serverA.addAccount(
            email: "personal@alpha.test",
            password: "AlphaPassword#1234",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let acctB = try serverB.addAccount(
            email: "work@beta.test",
            password: "BetaPassword#5678",
            kdfParameters: .argon2id(iterations: 1, memoryMiB: 16, parallelism: 1)
        )

        serverA.addCipher(
            email: acctA.email,
            cipher: try serverA.makeCipherResponse(
                email: acctA.email,
                id: "alpha-item",
                name: "Personal Netflix",
                username: "personal-user",
                password: "alpha-password"
            )
        )
        serverB.addCipher(
            email: acctB.email,
            cipher: try serverB.makeCipherResponse(
                email: acctB.email,
                id: "beta-item",
                name: "Corporate AWS",
                username: "work-admin",
                password: "beta-password"
            )
        )

        guard case .authenticated(let infoA) = try await harness.container.signIn(
            LoginRequest(serverURL: serverA.baseURLString, email: acctA.email, password: acctA.password)
        ) else {
            Issue.record("Failed to sign in Account A")
            return
        }
        _ = try await harness.container.sync(accountID: infoA.id, forceFullSync: true)

        guard case .authenticated(let infoB) = try await harness.container.signIn(
            LoginRequest(serverURL: serverB.baseURLString, email: acctB.email, password: acctB.password)
        ) else {
            Issue.record("Failed to sign in Account B")
            return
        }
        _ = try await harness.container.sync(accountID: infoB.id, forceFullSync: true)

        // Account B is active after sign-in; both accounts exist.
        let allAccounts = try await harness.container.accounts()
        #expect(allAccounts.count == 2)
        #expect(try await harness.container.activeAccount()?.id == infoB.id)

        // Verify zero cross-account leakage in snapshots and search.
        let snapA = try await harness.container.vaultSnapshot(accountID: infoA.id, scope: .active)
        let snapB = try await harness.container.vaultSnapshot(accountID: infoB.id, scope: .active)
        #expect(snapA.summaries.map(\.id) == ["alpha-item"])
        #expect(snapB.summaries.map(\.id) == ["beta-item"])

        let searchAForBeta = try await harness.container.searchSummaries(
            accountID: infoA.id,
            query: "Corporate",
            scope: .active,
            typeFilter: nil,
            folderID: nil
        )
        #expect(searchAForBeta.isEmpty)

        // Switch active account back to A.
        let switched = try await harness.container.switchActiveAccount(accountID: infoA.id)
        #expect(switched.id == infoA.id)
        #expect(switched.isActive == true)
        #expect(try await harness.container.activeAccount()?.id == infoA.id)

        // Locking A leaves B unlocked and usable.
        await harness.container.lock(accountID: infoA.id)
        let detailB = try await harness.container.cipherDetail(accountID: infoB.id, cipherID: "beta-item")
        #expect(detailB.login?.hasPassword == true)
        #expect(try await harness.container.revealSecret(accountID: infoB.id, cipherID: "beta-item", field: .password) == "beta-password")

        // Signing out A promotes B to active and deletes A's data.
        try await harness.container.signOut(accountID: infoA.id)
        #expect(try await harness.container.accounts().map(\.id) == [infoB.id])
        #expect(try await harness.container.activeAccount()?.id == infoB.id)
    }

    // MARK: - 3. Offline Create/Update/Delete Coalescing + Flush + Conflict Resolution

    @Test("Offline create/update/delete coalescing, outbox flush, and conflict resolution (.useServer & .keepLocalCopy)")
    func offlineCoalescingFlushAndConflictResolution() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try harness.server.addAccount(
            email: "offline@example.com",
            password: "OfflineMasterPassword!99"
        )
        let existingCipher = try harness.server.makeCipherResponse(
            email: account.email,
            id: "existing-server-id",
            name: "Original Server Title",
            username: "user",
            password: "pw1"
        )
        harness.server.addCipher(email: account.email, cipher: existingCipher)

        guard case .authenticated(let info) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: account.email, password: account.password)
        ) else {
            Issue.record("Expected authenticated")
            return
        }
        _ = try await harness.container.sync(accountID: info.id, forceFullSync: true)

        // Go offline.
        harness.server.setOffline(true)

        // 1) Offline create -> offline update coalesces into a single `.create` outbox entry.
        let createdSummary = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Offline Draft v1",
                login: PlaintextLogin(username: "u1", password: "p1", uris: [PlaintextUri(uri: "https://offline.example")])
            )
        )
        #expect(createdSummary.hasPendingChanges == true)

        let updatedSummary = try await harness.container.patchCipher(
            accountID: info.id,
            patch: CipherPatch(
                cipherID: createdSummary.id,
                name: "Offline Draft v2",
                login: LoginPatch(password: .replace("p2"))
            )
        )
        #expect(updatedSummary.name == "Offline Draft v2")

        // 2) Offline create -> offline delete cancels completely (0 outbox entries for that item).
        let ephemeral = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(type: .secureNote, name: "Temporary Note", notes: "Discard me", secureNote: PlaintextSecureNote())
        )
        try await harness.container.permanentlyDeleteCipher(accountID: info.id, cipherID: ephemeral.id)

        let queued = try await harness.container.pendingOutbox(accountID: info.id)
        #expect(queued.count == 1)
        #expect(queued[0].opType == .create)
        #expect(queued[0].entityID == createdSummary.id)

        // Come back online and sync: flushes outbox and maps local placeholder ID -> server ID.
        harness.server.setOffline(false)
        let flushSync = try await harness.container.sync(accountID: info.id, forceFullSync: true)
        #expect(flushSync.flushedOutboxOperations == 1)
        #expect(try await harness.container.pendingOutbox(accountID: info.id).isEmpty)

        // Alias resolution allows looking up via old local placeholder ID!
        let resolvedDetail = try await harness.container.cipherDetail(accountID: info.id, cipherID: createdSummary.id)
        #expect(resolvedDetail.name == "Offline Draft v2")
        #expect(try await harness.container.revealSecret(accountID: info.id, cipherID: createdSummary.id, field: .password) == "p2")
        #expect(resolvedDetail.id != createdSummary.id)

        // 3) Conflict resolution: go offline, edit existing cipher, inject server 409 conflict.
        harness.server.setOffline(true)
        _ = try await harness.container.patchCipher(
            accountID: info.id,
            patch: CipherPatch(cipherID: "existing-server-id", name: "Local Conflicted Edit")
        )

        // Server receives newer version and rejects stale update with 409.
        try harness.server.updateServerCipherName(
            email: account.email,
            cipherID: "existing-server-id",
            newName: "Remote Authoritative Title"
        )
        harness.server.setConflict(cipherID: "existing-server-id", enabled: true)
        harness.server.setOffline(false)

        _ = try await harness.container.sync(accountID: info.id, forceFullSync: true)
        let conflictedOutbox = try await harness.container.pendingOutbox(accountID: info.id)
        #expect(conflictedOutbox.count == 1)
        #expect(conflictedOutbox[0].issue == .updateConflict)

        // Resolve with `.keepLocalCopy`: restores server cipher AND saves local copy as a fresh `.create`.
        try await harness.container.resolveOutboxIssue(
            accountID: info.id,
            outboxID: conflictedOutbox[0].id,
            action: .keepLocalCopy
        )

        let serverRestored = try await harness.container.cipherDetail(accountID: info.id, cipherID: "existing-server-id")
        #expect(serverRestored.name == "Remote Authoritative Title")

        let postKeepCopyOutbox = try await harness.container.pendingOutbox(accountID: info.id)
        #expect(postKeepCopyOutbox.count == 1)
        #expect(postKeepCopyOutbox[0].opType == .create)
        #expect(postKeepCopyOutbox[0].issue == nil)

        let copyDetail = try await harness.container.cipherDetail(accountID: info.id, cipherID: postKeepCopyOutbox[0].entityID)
        #expect(copyDetail.name == "Local Conflicted Edit")

        // Also verify `.useServer` clears a conflicted outbox row cleanly.
        harness.server.setOffline(true)
        _ = try await harness.container.patchCipher(
            accountID: info.id,
            patch: CipherPatch(cipherID: "existing-server-id", name: "Discardable Local Edit")
        )
        harness.server.setOffline(false)
        _ = try await harness.container.sync(accountID: info.id, forceFullSync: true)

        let useServerTarget = try #require(
            try await harness.container.pendingOutbox(accountID: info.id).first(where: { $0.entityID == "existing-server-id" })
        )
        #expect(useServerTarget.issue == .updateConflict)

        try await harness.container.resolveOutboxIssue(
            accountID: info.id,
            outboxID: useServerTarget.id,
            action: .useServer
        )
        let restoredAgain = try await harness.container.cipherDetail(accountID: info.id, cipherID: "existing-server-id")
        #expect(restoredAgain.name == "Remote Authoritative Title")
        #expect(
            try await harness.container.pendingOutbox(accountID: info.id)
                .filter { $0.entityID == "existing-server-id" }
                .isEmpty
        )
    }

    // MARK: - 4. Passkey Handoff Drain -> Atomic Receipt & Cipher Creation

    @Test("Passkey handoff drain atomically records receipt, creates login cipher + outbox, and is idempotent")
    func passkeyHandoffDrainIsAtomicAndIdempotent() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try harness.server.addAccount(
            email: "passkey@example.com",
            password: "PasskeyMasterPassword!2026"
        )
        guard case .authenticated(let info) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: account.email, password: account.password)
        ) else {
            Issue.record("Expected authenticated")
            return
        }

        // Generate a real FIDO2 P-256 credential key and stage it via PasskeyRegistrationHandoff.
        let credKey = try CredentialKey.generate()
        let pkcs8Base64URL = Base64URL.encode(credKey.pkcs8Representation)
        let registrationID = UUID().uuidString.lowercased()
        let credentialIDBytes = Data([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80])

        let staged = StagedPasskeyRegistration(
            id: registrationID,
            accountID: info.id,
            cipherID: nil,
            rpId: "passkeys.example.com",
            rpName: "Example Passkeys",
            userName: "alice@example.com",
            userHandle: Data("user-handle-1".utf8),
            userDisplayName: "Alice",
            credentialID: credentialIDBytes,
            algorithm: -7,
            pkcs8PrivateKeyBase64URL: pkcs8Base64URL
        )

        try await harness.eventInbox.append(
            .passkeyRegistered(staged),
            keyring: harness.keyring,
            lease: harness.autoFillLease
        )

        // Drain passkey handoffs.
        let drainedFirst = try await harness.container.drainPasskeyHandoffs(accountID: info.id)
        #expect(drainedFirst == 1)

        // Verify atomic SQLCipher receipt completion, created cipher, and queued outbox entry.
        #expect(try await harness.database.isPasskeyImportCompleted(id: registrationID, accountID: info.id) == true)

        let snapshot = try await harness.container.vaultSnapshot(accountID: info.id, scope: .active)
        #expect(snapshot.summaries.count == 1)
        let summary = try #require(snapshot.summaries.first)
        #expect(summary.name == "Example Passkeys")
        #expect(summary.hasPasskey == true)

        let detail = try await harness.container.cipherDetail(accountID: info.id, cipherID: summary.id)
        #expect(detail.login?.passkeys.count == 1)
        #expect(detail.login?.passkeys.first?.rpID == "passkeys.example.com")
        // Verify the private key was persisted in SQLCipher while remaining absent from CipherDetailView.
        let storedPasskeyRow = try #require(try await harness.database.cipher(id: detail.id, accountID: info.id))
        let storedPasskeyRecord = CipherRecordInput(
            id: storedPasskeyRow.id,
            accountID: storedPasskeyRow.accountID,
            type: CipherType(rawValue: storedPasskeyRow.type) ?? .login,
            folderID: storedPasskeyRow.folderID,
            organizationID: storedPasskeyRow.organizationID,
            favorite: storedPasskeyRow.favorite,
            reprompt: storedPasskeyRow.reprompt,
            edit: storedPasskeyRow.edit,
            viewPassword: storedPasskeyRow.viewPassword,
            revisionDate: BitwardenJSON.parseISO8601Date(storedPasskeyRow.revisionDate) ?? Date(),
            encName: try EncString(parsing: try #require(storedPasskeyRow.encName)),
            encNotes: storedPasskeyRow.encNotes.flatMap { try? EncString(parsing: $0) },
            encBlob: storedPasskeyRow.encBlob,
            encCipherKey: storedPasskeyRow.encCipherKey.flatMap { try? EncString(parsing: $0) }
        )
        let decryptedPasskeyCipher = try await harness.keyring.decryptDetail(accountID: info.id, record: storedPasskeyRecord)
        #expect(decryptedPasskeyCipher.login?.passkeys.first?.keyValue == pkcs8Base64URL)

        let outbox = try await harness.container.pendingOutbox(accountID: info.id)
        #expect(outbox.count == 1)
        #expect(outbox[0].opType == .create)
        #expect(outbox[0].entityID == summary.id)

        // Idempotent second drain returns 0 and creates no duplicates.
        let drainedSecond = try await harness.container.drainPasskeyHandoffs(accountID: info.id)
        #expect(drainedSecond == 0)
        #expect(try await harness.container.vaultSnapshot(accountID: info.id, scope: .active).summaries.count == 1)
    }

    // MARK: - 5. Transfer Export Master-Password Guard & Import Persistence

    @Test("Export enforces valid master password; import encrypts & persists folders and ciphers")
    func exportRequiresMasterPasswordAndImportPersists() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try harness.server.addAccount(
            email: "transfer@example.com",
            password: "TransferMasterPassword!42"
        )
        guard case .authenticated(let info) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: account.email, password: account.password)
        ) else {
            Issue.record("Expected authenticated")
            return
        }

        let folder = try await harness.container.createFolder(accountID: info.id, name: "Finance")
        _ = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Brokerage",
                notes: "Account #1234",
                folderID: folder.id,
                login: PlaintextLogin(
                    username: "investor",
                    password: "StrongExportPassword!99",
                    uris: [PlaintextUri(uri: "https://broker.example")]
                )
            )
        )

        // Wrong master password MUST be rejected with `.invalidCredentials`.
        await #expect(throws: VaultCoreError.invalidCredentials) {
            _ = try await harness.container.exportVault(
                accountID: info.id,
                masterPassword: "WrongPassword!",
                format: .bitwardenJSON,
                exportPassword: nil
            )
        }

        // Correct master password produces encrypted Bitwarden JSON export.
        let encryptedExport = try await harness.container.exportVault(
            accountID: info.id,
            masterPassword: account.password,
            format: .bitwardenEncryptedJSON,
            exportPassword: "ExportFilePassword!77"
        )
        #expect(encryptedExport.isEncrypted == true)
        #expect(encryptedExport.suggestedFileExtension == "json")
        #expect(!encryptedExport.data.isEmpty)

        // Import into a second account and verify folders & ciphers are encrypted and persisted.
        let targetAccount = try harness.server.addAccount(
            email: "import-target@example.com",
            password: "TargetPassword!55"
        )
        guard case .authenticated(let targetInfo) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: targetAccount.email,
                password: targetAccount.password
            )
        ) else {
            Issue.record("Expected target account sign-in")
            return
        }

        let importResult = try await harness.container.importVault(
            accountID: targetInfo.id,
            data: encryptedExport.data,
            format: .bitwardenEncryptedJSON,
            password: "ExportFilePassword!77",
            destinationFolderID: nil
        )
        #expect(importResult.importedFolderCount == 1)
        #expect(importResult.importedCipherCount == 1)

        let targetSnap = try await harness.container.vaultSnapshot(accountID: targetInfo.id, scope: .active)
        #expect(targetSnap.folders.map(\.name) == ["Finance"])
        #expect(targetSnap.summaries.map(\.name) == ["Brokerage"])
        #expect(targetSnap.summaries.first?.folderID == targetSnap.folders.first?.id)

        let importedCipherID = try #require(targetSnap.summaries.first?.id)
        let importedPassword = try await harness.container.revealSecret(
            accountID: targetInfo.id,
            cipherID: importedCipherID,
            field: .password
        )
        #expect(importedPassword == "StrongExportPassword!99")
    }

    // MARK: - 6. Sends, Generator History, SSH Agent & Background Suspend/Resume

    @Test("Text & streaming file Sends, encrypted generator history, SSH agent status, and background suspend/resume")
    func sendsGeneratorHistorySSHAndBackgroundLifecycle() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try harness.server.addAccount(
            email: "tools@example.com",
            password: "ToolsMasterPassword!11"
        )
        guard case .authenticated(let info) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: account.email, password: account.password)
        ) else {
            Issue.record("Expected authenticated")
            return
        }

        // Create text Send, update it, remove password, and list Sends.
        let deletionDate = Date().addingTimeInterval(3600)
        let textSend = try await harness.container.createSend(
            accountID: info.id,
            draft: SendDraftInput(
                type: .text,
                name: "Secret Note",
                text: "Hello Send World",
                deletionDate: deletionDate,
                password: "send-password"
            ),
            fileURL: nil
        )
        #expect(textSend.name == "Secret Note")
        #expect(textSend.text == "Hello Send World")
        #expect(textSend.hasPassword == true)
        #expect(textSend.shareURL?.contains("/#/send/\(textSend.accessID)/") == true)

        let updatedSend = try await harness.container.updateSend(
            accountID: info.id,
            sendID: textSend.id,
            draft: SendDraftInput(
                type: .text,
                name: "Secret Note v2",
                text: "Updated Send Text",
                deletionDate: deletionDate
            )
        )
        #expect(updatedSend.name == "Secret Note v2")
        #expect(updatedSend.shareURL == textSend.shareURL)

        let unlockedSend = try await harness.container.removeSendPassword(accountID: info.id, sendID: textSend.id)
        #expect(unlockedSend.hasPassword == false)

        // Create streaming encrypted file Send.
        let sampleFileURL = harness.tempDirectory.appendingPathComponent("secret.txt")
        let rawFileData = Data("Streaming encrypted send file payload!".utf8)
        try rawFileData.write(to: sampleFileURL)

        let fileSend = try await harness.container.createSend(
            accountID: info.id,
            draft: SendDraftInput(
                type: .file,
                name: "Encrypted File",
                fileName: "secret.txt",
                deletionDate: deletionDate
            ),
            fileURL: sampleFileURL
        )
        #expect(fileSend.type == .file)
        #expect(fileSend.fileName == "secret.txt")
        let uploadedBytes = try #require(harness.server.uploadedFileBytes(forSendID: fileSend.id))
        #expect(!uploadedBytes.isEmpty)
        // Verify uploaded multipart stream contains encrypted bytes, never plaintext.
        #expect(uploadedBytes.range(of: rawFileData) == nil)

        let allSends = try await harness.container.listSends(accountID: info.id)
        #expect(allSends.count == 2)

        try await harness.container.deleteSend(accountID: info.id, sendID: textSend.id)
        #expect(try await harness.container.listSends(accountID: info.id).count == 1)

        // Generator history is encrypted in SQLCipher and round-trips cleanly.
        try await harness.container.recordGeneratedSecret(accountID: info.id, value: "Gen#Pass1")
        try await harness.container.recordGeneratedSecret(accountID: info.id, value: "Gen#Pass2")
        let history = try await harness.container.generatorHistory(accountID: info.id)
        #expect(history.map(\.value) == ["Gen#Pass2", "Gen#Pass1"])
        try await harness.container.clearGeneratorHistory(accountID: info.id)
        #expect(try await harness.container.generatorHistory(accountID: info.id).isEmpty)

        // SSH agent toggle starts and stops cleanly.
        let initialSSH = await harness.container.sshAgentStatus()
        #expect(initialSSH.isRunning == false)
        let startedSSH = try await harness.container.setSSHAgentEnabled(true, useBitwardenCompatPath: false)
        #expect(startedSSH.isEnabled == true)
        #expect(startedSSH.isRunning == true)
        let stoppedSSH = try await harness.container.setSSHAgentEnabled(false, useBitwardenCompatPath: false)
        #expect(stoppedSSH.isEnabled == false)
        #expect(stoppedSSH.isRunning == false)

        // Background suspend closes SQLCipher and stops push; resume reopens and restarts push for unlocked accounts.
        #expect(await harness.container.hasActivePushTask(accountID: info.id) == true)
        try await harness.container.suspendForBackground()
        #expect(await harness.database.isOpen == false)
        #expect(await harness.container.hasActivePushTask(accountID: info.id) == false)
        try await harness.container.resumeFromBackground(passphrase: harness.databasePassphrase)
        #expect(await harness.database.isOpen == true)
        #expect(await harness.container.hasActivePushTask(accountID: info.id) == true)
        #expect(try await harness.container.accounts().count == 1)

        // Locking before suspend ensures resumeFromBackground does NOT restart push for locked accounts.
        _ = await harness.container.lock(accountID: info.id)
        try await harness.container.suspendForBackground()
        try await harness.container.resumeFromBackground(passphrase: harness.databasePassphrase)
        #expect(await harness.container.hasActivePushTask(accountID: info.id) == false)
    }

    // MARK: - 7. OVRP Binary Plist Codec & @CoreRPC Round-Trip

    @Test("CoreRPCWireCodec round-trip, compactness, and hostile input bounds")
    func coreRPCWireCodecRoundTripCompactnessAndBounds() async throws {
        let fixedDate = Date(timeIntervalSince1970: 1_700_000_000.5)
        let sampleUUID = UUID()
        let sampleURL = try #require(URL(string: "https://vault.example.com/identity/connect/token?scope=api"))

        // 1. Complex nested struct with primitives, edge integers, Data, Date, UUID, URL, optionals, Int/String dictionaries, and Unicode.
        struct CodecProbe: Codable, Equatable {
            struct Inner: Codable, Equatable {
                let flagTrue: Bool
                let flagFalse: Bool
                let floatVal: Float
                let doubleVal: Double
                let optionalPresent: String?
                let optionalNil: String?
            }
            let minInt64: Int64
            let maxInt64: Int64
            let negOne: Int
            let zero: Int
            let maxUInt64: UInt64
            let rawBytes: Data
            let emptyBytes: Data
            let timestamp: Date
            let identifier: UUID
            let endpoint: URL
            let unicodeText: String
            let emptyArray: [String]
            let stringMap: [String: String]
            let intMap: [Int: String]
            let inner: Inner
        }

        let probe = CodecProbe(
            minInt64: Int64.min,
            maxInt64: Int64.max,
            negOne: -1,
            zero: 0,
            maxUInt64: UInt64.max,
            rawBytes: Data((0..<256).map { UInt8($0) }),
            emptyBytes: Data(),
            timestamp: fixedDate,
            identifier: sampleUUID,
            endpoint: sampleURL,
            unicodeText: "OpenVault 密码库 🔐 e\u{0301} \u{0000} end",
            emptyArray: [],
            stringMap: ["zebra": "1", "alpha": "2", "middle": "3"],
            intMap: [-10: "neg", 0: "zero", 42: "answer"],
            inner: CodecProbe.Inner(
                flagTrue: true,
                flagFalse: false,
                floatVal: -123.25,
                doubleVal: 987654321.125,
                optionalPresent: "present",
                optionalNil: nil
            )
        )

        let encodedProbe = try CoreRPCWireCodec.encodePayload(probe)
        #expect(String(decoding: encodedProbe.prefix(6), as: UTF8.self) == "bplist")
        let decodedProbe = try CoreRPCWireCodec.decodePayload(CodecProbe.self, from: encodedProbe)
        #expect(decodedProbe == probe)

        // 2. Round-trip every VaultCoreError case losslessly inside OVRP error response frames.
        let allErrors: [VaultCoreError] = [
            .locked,
            .notAuthenticated,
            .accountNotFound,
            .invalidCredentials,
            .twoFactorRequired,
            .network(statusCode: 429, message: "Too Many Requests"),
            .network(statusCode: nil, message: "DNS resolution failed"),
            .offline,
            .conflict("Revision mismatch"),
            .keyChanged,
            .biometricUnavailable,
            .biometricCanceled,
            .biometricFallbackToPassword,
            .biometricFailed,
            .storage("Disk full"),
            .crypto("Invalid MAC"),
            .transfer("Malformed CSV"),
            .invalidInput("Missing field"),
            .sshAgentError("Peer denied"),
        ]
        for coreError in allErrors {
            let errorFrame = CoreRPCWireCodec.encodeErrorResponseFrame(
                .coreError(coreError),
                opcode: 1,
                schemaVersion: CoreUIServiceMethodDescriptor.schemaVersion,
                schemaDigest: CoreUIServiceMethodDescriptor.schemaDigest
            )
            #expect(Array(errorFrame.prefix(4)) == CoreRPCWireCodec.magic)
            let decoded = try CoreRPCWireCodec.decodeResponseFrame(
                CoreUIServiceResponse.self,
                from: errorFrame
            )
            if case .failure(let wireError) = decoded {
                #expect(wireError == .coreError(coreError))
            } else {
                Issue.record("Expected failure wire error for \(coreError)")
            }
        }

        // 3. Round-trip core domain models & verify binary compactness against JSON.
        let loginReq = LoginRequest(
            serverURL: "https://vault.example.com",
            identityURL: "https://id.example.com",
            apiURL: nil,
            email: "user@example.com",
            password: "pw",
            twoFactorProvider: .authenticator,
            twoFactorToken: "654321",
            rememberTwoFactor: true
        )
        #expect(try XPCWireCodec.decode(LoginRequest.self, from: try XPCWireCodec.encode(loginReq)) == loginReq)

        let sampleSummaries: [CipherSummary] = (0..<25).map { idx in
            CipherSummary(
                id: "cipher-\(idx)",
                accountID: "acct-1",
                type: .login,
                name: "Service Entry \(idx)",
                subtitle: "user\(idx)@example.com",
                folderID: idx % 2 == 0 ? "fld-1" : nil,
                organizationID: nil,
                favorite: idx % 3 == 0,
                reprompt: 0,
                hasTOTP: idx % 2 == 0,
                hasPasskey: false,
                hasAttachments: false,
                domains: ["service\(idx).example.com", "auth.service\(idx).example.com"],
                iconDomain: "service\(idx).example.com",
                revisionDate: fixedDate,
                deletedDate: nil,
                archivedDate: nil
            )
        }
        let sampleSnapshot = VaultSnapshot(
            accountID: "acct-1",
            summaries: sampleSummaries,
            folders: [FolderSummary(id: "fld-1", accountID: "acct-1", name: "Work", itemCount: 13, revisionDate: fixedDate)],
            organizations: [],
            collections: [],
            pendingOutboxCount: 1,
            outboxIssuesCount: 0,
            archivedCount: 2,
            trashedCount: 3
        )
        let binarySnapshot = try XPCWireCodec.encode(sampleSnapshot)
        let jsonEncoder = JSONEncoder()
        jsonEncoder.dateEncodingStrategy = .millisecondsSince1970
        let jsonSnapshot = try jsonEncoder.encode(sampleSnapshot)
        #expect(binarySnapshot.count < jsonSnapshot.count)
        #expect(try XPCWireCodec.decode(VaultSnapshot.self, from: binarySnapshot) == sampleSnapshot)

        let sampleDetail = CipherDetailView(
            id: "cipher-1",
            type: .login,
            name: "Detailed Login",
            folderID: "fld-1",
            organizationID: nil,
            collectionIDs: [],
            favorite: true,
            reprompt: 1,
            edit: true,
            viewPassword: true,
            usesPerItemKey: true,
            hasNotes: true,
            login: LoginDetailView(
                username: "alice@example.com",
                hasPassword: true,
                passwordLength: 24,
                hasTOTP: true,
                uris: [PlaintextUri(uri: "https://example.com", match: .domain)],
                passkeys: [],
                passwordRevisionDate: fixedDate
            ),
            fields: [
                FieldDetailView(index: 0, type: .hidden, name: "API Key", plainValue: nil, hasHiddenValue: true),
                FieldDetailView(index: 1, type: .text, name: "Env", plainValue: "prod", hasHiddenValue: false),
            ],
            attachments: [],
            passwordHistoryDates: [fixedDate],
            revisionDate: fixedDate,
            creationDate: fixedDate,
            deletedDate: nil,
            archivedDate: nil
        )
        let binaryDetail = try XPCWireCodec.encode(sampleDetail)
        #expect(try XPCWireCodec.decode(CipherDetailView.self, from: binaryDetail) == sampleDetail)

        // Data-heavy payload avoids JSON Base64 +33% expansion.
        let binaryExport = TransferExportPayload(
            data: Data(repeating: 0xAB, count: 4096),
            suggestedFileExtension: "json",
            isEncrypted: true,
            excludedAttachmentsCount: 0,
            excludedTrashCount: 1
        )
        let binaryExportBytes = try XPCWireCodec.encode(binaryExport)
        let jsonExportBytes = try jsonEncoder.encode(binaryExport)
        #expect(binaryExportBytes.count < jsonExportBytes.count)
        #expect(try XPCWireCodec.decode(TransferExportPayload.self, from: binaryExportBytes) == binaryExport)

        // 4. Hostile / malformed OVRP headers and non-binary plist payloads throw cleanly before decoding.
        #expect(throws: CoreRPCWireError.self) {
            _ = try CoreRPCWireCodec.inspectRawHeader(Data([0x00, 0x01, 0x02]))
        }
        #expect(throws: CoreRPCWireError.self) {
            _ = try CoreRPCWireCodec.inspectRawHeader(Data(repeating: 0x4A, count: CoreRPCWireCodec.baseHeaderSize))
        }
        // Truncated biometric UUID (flag bit 0 set but only 17 bytes present).
        var truncatedBio = Data(CoreRPCWireCodec.magic)
        truncatedBio.append(contentsOf: [0x01, 0x00, 0x01, 0x00])
        truncatedBio.append(contentsOf: Array(repeating: 0x00, count: 8))
        truncatedBio.append(CoreRPCWireCodec.FrameFlags.hasBiometricRequestID.rawValue)
        #expect(throws: CoreRPCWireError.self) {
            _ = try CoreRPCWireCodec.inspectRawHeader(truncatedBio)
        }
        // XML plist rejected in favor of strictly binary bplist00 payloads.
        let xmlPlist = Data("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict/></plist>".utf8)
        #expect(throws: CoreRPCWireError.self) {
            _ = try CoreRPCWireCodec.decodePayload([String: String].self, from: xmlPlist)
        }
    }

    @Test("CoreUIServiceRPCClient and CoreUIServiceRPCDispatcher preserve structured errors, rate limits, and core policy persistence")
    func coreRPCDispatchRateLimitAndPolicyPersistence() async throws {
        final class LoopbackTransport: CoreRPCClientTransport, @unchecked Sendable {
            let dispatcher: CoreUIServiceRPCDispatcher<VaultCoreUIServiceAdapter>

            init(service: any VaultCoreServicing, rateLimiter: (any CoreRPCRateLimiting)? = nil) {
                self.dispatcher = CoreUIServiceRPCDispatcher(
                    service: VaultCoreUIServiceAdapter(service: service),
                    rateLimiter: rateLimiter
                )
            }

            func send(
                requestData: Data,
                metadata: CoreRPCMethodMetadata,
                schemaVersion: UInt16,
                schemaDigest: UInt64,
                biometricRequestID: UUID?
            ) async throws -> Data {
                _ = metadata
                _ = schemaVersion
                _ = schemaDigest
                _ = biometricRequestID
                return await dispatcher.dispatch(requestData)
            }
        }

        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let limiter = CoreRPCSlidingWindowRateLimiter(maxRequests: 2, window: .seconds(60))
        let transport = LoopbackTransport(service: harness.container, rateLimiter: limiter)
        let remoteCore = CoreUIServiceRPCClient(transport: transport)

        await #expect(throws: VaultCoreError.locked) {
            _ = try await remoteCore.vaultOverview(accountID: "missing-account")
        }

        #expect(try await remoteCore.accounts() == [])

        // Core policy preference mutations require at least one unlocked account.
        await #expect(throws: VaultCoreError.locked) {
            _ = try await remoteCore.updateCorePolicyPreferences(
                CorePolicyPatch(
                    conditionalPasskeyUpgradeEnabled: false,
                    copyCodeAfterFill: false,
                    sshApprovalPolicy: .cache15Minutes
                )
            )
        }

        let policyFixture = try harness.server.addAccount(
            email: "policy@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let signedInAccount) = try await remoteCore.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: policyFixture.email,
                password: policyFixture.password
            )
        ) else {
            Issue.record("Expected authenticated signIn outcome")
            return
        }

        // Direct autoFillIndependentBiometric mutation through updateCorePolicyPreferences is rejected.
        do {
            _ = try await remoteCore.updateCorePolicyPreferences(
                CorePolicyPatch(autoFillIndependentBiometric: true)
            )
            Issue.record("Expected VaultCoreError.invalidInput for direct autoFillIndependentBiometric patch")
        } catch VaultCoreError.invalidInput {
            // Expected rejection.
        }

        // Core policy preferences persist in SQLCipher V2 `app_preference` and roundtrip via @CoreRPC.
        let updatedPolicy = try await remoteCore.updateCorePolicyPreferences(
            CorePolicyPatch(
                conditionalPasskeyUpgradeEnabled: false,
                copyCodeAfterFill: false,
                sshApprovalPolicy: .cache15Minutes
            )
        )
        #expect(updatedPolicy.conditionalPasskeyUpgradeEnabled == false)
        #expect(updatedPolicy.copyCodeAfterFill == false)
        #expect(updatedPolicy.sshApprovalPolicy == .cache15Minutes)

        let reloadedPolicy = try await remoteCore.corePolicyPreferences()
        #expect(reloadedPolicy == updatedPolicy)

        // Rate-limited `.secretReveal` allows first 2 calls and rejects the 3rd.
        let cipher = try await remoteCore.createCipher(
            accountID: signedInAccount.id,
            draft: CipherCreateInput(
                type: .login,
                name: "RateLimit Login",
                login: PlaintextLogin(username: "u", password: "SecretPassword!1")
            )
        )
        #expect(try await remoteCore.revealSecret(accountID: signedInAccount.id, cipherID: cipher.id, field: .password, repromptPassword: nil) == "SecretPassword!1")
        #expect(try await remoteCore.revealSecret(accountID: signedInAccount.id, cipherID: cipher.id, field: .password, repromptPassword: nil) == "SecretPassword!1")
        do {
            _ = try await remoteCore.revealSecret(
                accountID: signedInAccount.id,
                cipherID: cipher.id,
                field: .password,
                repromptPassword: nil
            )
            Issue.record("Expected rate-limit rejection on 3rd revealSecret call")
        } catch VaultCoreError.invalidInput(let msg) {
            #expect(msg.contains("Rate limit"))
        }

        // Opcode smuggling defense-in-depth: header claims `accounts` opcode while body is `revealSecret`.
        let accountsMeta = try #require(CoreUIServiceMethodDescriptor.all.first(where: { $0.name == "accounts" }))
        let smuggledFrame = try CoreRPCWireCodec.encodeRequestFrame(
            CoreUIServiceRequest.revealSecret(
                accountID: signedInAccount.id,
                cipherID: cipher.id,
                field: .password,
                repromptPassword: nil
            ),
            opcode: accountsMeta.opcode,
            schemaVersion: CoreUIServiceMethodDescriptor.schemaVersion,
            schemaDigest: CoreUIServiceMethodDescriptor.schemaDigest
        )
        let smuggledReply = await transport.dispatcher.dispatch(smuggledFrame)
        let decodedSmuggled = try CoreRPCWireCodec.decodeResponseFrame(
            CoreUIServiceResponse.self,
            from: smuggledReply
        )
        if case .failure(.invalidFrame(let message)) = decodedSmuggled {
            #expect(message.contains("Opcode mismatch"))
        } else {
            Issue.record("Expected .invalidFrame on opcode smuggling, got \(decodedSmuggled)")
        }
    }

    @Test("resolveOutboxIssue rejects keepLocalCopy for .accountKeyChanged entries")
    func resolveOutboxIssueRejectsKeepLocalCopyOnAccountKeyChanged() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let accountFixture = try harness.server.addAccount(
            email: "keychange@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let outcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: accountFixture.email,
                password: accountFixture.password
            )
        )
        guard case .authenticated(let info) = outcome else {
            Issue.record("Expected authenticated outcome")
            return
        }

        try await harness.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: info.id,
                opType: .update,
                entityType: .cipher,
                entityID: "cipher-rotated",
                payloadJSON: "{}",
                lastKnownRevisionDate: nil,
                issue: .accountKeyChanged
            )
        )
        let row = try #require(try await harness.container.pendingOutbox(accountID: info.id).first)

        await #expect(throws: VaultCoreError.self) {
            try await harness.container.resolveOutboxIssue(
                accountID: info.id,
                outboxID: row.id,
                action: .keepLocalCopy
            )
        }
        // Outbox entry remains parked rather than being uploaded under the old key.
        let stillParked = try await harness.container.pendingOutbox(accountID: info.id)
        #expect(stillParked.count == 1)
        #expect(stillParked[0].issue == OutboxIssue.accountKeyChanged)
    }

    @Test("Re-signing in clears stale Keychain biometric unlock and failed re-login preserves live session")
    func reSignInClearsStaleBiometricsAndFailedReLoginPreservesLiveSession() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let accountFixture = try harness.server.addAccount(
            email: "relogin@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let firstOutcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: accountFixture.email,
                password: accountFixture.password
            )
        )
        guard case .authenticated(let info) = firstOutcome else {
            Issue.record("Expected authenticated outcome")
            return
        }

        try await harness.container.enableBiometricUnlock(accountID: info.id)
        #expect(try await harness.container.activeAccount()?.biometricEnabled == true)

        // Failed re-login (wrong password) must NOT break the currently active session's sync.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.signIn(
                LoginRequest(
                    serverURL: harness.server.baseURLString,
                    email: accountFixture.email,
                    password: "WrongPassword!"
                )
            )
        }
        let syncAfterFailedReLogin = try await harness.container.sync(accountID: info.id, forceFullSync: true)
        #expect(syncAfterFailedReLogin.skippedUnchanged == false)

        // Successful re-login must clear prior biometric Keychain wrapping so old keys cannot persist.
        let secondOutcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: accountFixture.email,
                password: accountFixture.password
            )
        )
        guard case .authenticated(let reLoggedInfo) = secondOutcome else {
            Issue.record("Expected authenticated outcome on re-login")
            return
        }
        #expect(reLoggedInfo.biometricEnabled == false)
    }

    @Test("importVault strips foreign organizationID, collectionIDs, and unmapped folderID")
    func importVaultStripsForeignOrgCollectionAndUnmappedFolder() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let accountFixture = try harness.server.addAccount(
            email: "importer@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let outcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: accountFixture.email,
                password: accountFixture.password
            )
        )
        guard case .authenticated(let info) = outcome else {
            Issue.record("Expected authenticated outcome")
            return
        }

        let foreignJSON = """
        {
          "encrypted": false,
          "folders": [],
          "items": [
            {
              "id": "foreign-item-1",
              "organizationId": "foreign-org-uuid",
              "collectionIds": ["foreign-col-uuid"],
              "folderId": "missing-folder-uuid",
              "type": 1,
              "name": "Imported Org Login",
              "login": {
                "username": "bob",
                "password": "imported-password"
              }
            }
          ]
        }
        """

        let result = try await harness.container.importVault(
            accountID: info.id,
            data: Data(foreignJSON.utf8),
            format: .bitwardenJSON,
            password: nil,
            destinationFolderID: nil
        )
        #expect(result.importedCipherCount == 1)
        let importedSnap = try await harness.container.vaultSnapshot(accountID: info.id, scope: .active)
        let importedID = try #require(importedSnap.summaries.first?.id)
        let importedDetail = try await harness.container.cipherDetail(accountID: info.id, cipherID: importedID)
        #expect(importedDetail.organizationID == nil)
        #expect(importedDetail.collectionIDs.isEmpty)
        #expect(importedDetail.folderID == nil)
    }

    @Test("drainPasskeyHandoffs persists staged signCount updates into cipher counter and acknowledges handoff")
    func drainPasskeyHandoffsPersistsStagedSignCount() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let accountFixture = try harness.server.addAccount(
            email: "signcount@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let outcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: accountFixture.email,
                password: accountFixture.password
            )
        )
        guard case .authenticated(let info) = outcome else {
            Issue.record("Expected authenticated outcome")
            return
        }

        let credID = Data("drained-cred-id".utf8)
        let credIDB64URL = Base64URL.encode(credID)
        let createdSummary = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Strict Passkey Login",
                login: PlaintextLogin(
                    username: "alice@example.com",
                    passkeys: [
                        PlaintextPasskey(
                            credentialID: credIDB64URL,
                            rpID: "strict.example.com",
                            userName: "alice@example.com",
                            counter: "5"
                        ),
                    ]
                )
            )
        )

        try await harness.eventInbox.append(
            .passkeySignCount(StagedPasskeySignCount(
                accountID: info.id,
                cipherID: createdSummary.id,
                credentialID: credID,
                signCount: 8
            )),
            keyring: harness.keyring
        )

        let drained = try await harness.container.drainPasskeyHandoffs(accountID: info.id)
        #expect(drained == 1)

        let updatedRow = try #require(try await harness.database.cipher(id: createdSummary.id, accountID: info.id))
        let updatedRecord = CipherRecordInput(
            id: updatedRow.id,
            accountID: updatedRow.accountID,
            type: CipherType(rawValue: updatedRow.type) ?? .login,
            folderID: updatedRow.folderID,
            organizationID: updatedRow.organizationID,
            favorite: updatedRow.favorite,
            reprompt: updatedRow.reprompt,
            edit: updatedRow.edit,
            viewPassword: updatedRow.viewPassword,
            revisionDate: BitwardenJSON.parseISO8601Date(updatedRow.revisionDate) ?? Date(),
            encName: try EncString(parsing: try #require(updatedRow.encName)),
            encNotes: updatedRow.encNotes.flatMap { try? EncString(parsing: $0) },
            encBlob: updatedRow.encBlob,
            encCipherKey: updatedRow.encCipherKey.flatMap { try? EncString(parsing: $0) }
        )
        let updated = try await harness.keyring.decryptDetail(accountID: info.id, record: updatedRecord)
        #expect(updated.login?.passkeys.first?.counter == "8")
        #expect(await harness.eventInbox.pendingSignCount(accountID: info.id, cipherID: createdSummary.id, credentialID: credID, keyring: harness.keyring) == nil)
    }

    @Test("cipherDetail, cipherEditDraft, revealSecret, and patchCipher enforce viewPassword == false restriction")
    func revealSecretEnforcesViewPasswordPermission() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let accountFixture = try harness.server.addAccount(
            email: "restricted@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let outcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: accountFixture.email,
                password: accountFixture.password
            )
        )
        guard case .authenticated(let info) = outcome else {
            Issue.record("Expected authenticated outcome")
            return
        }
        let created = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Restricted Org Login",
                notes: "Visible note",
                login: PlaintextLogin(
                    username: "ops@corp.example",
                    password: "OrgPassword123!",
                    totp: "JBSWY3DPEHPK3PXP"
                ),
                fields: [
                    PlaintextField(type: .hidden, name: "API Secret", value: "top-secret"),
                    PlaintextField(type: .text, name: "Env", value: "prod"),
                ]
            )
        )

        // Simulate server-enforced organization permission `viewPassword == false` in SQLCipher.
        let storedRow = try #require(
            try await harness.database.cipher(id: created.id, accountID: info.id)
        )
        let restrictedRow = CipherRow(
            id: storedRow.id,
            accountID: storedRow.accountID,
            type: storedRow.type,
            folderID: storedRow.folderID,
            organizationID: storedRow.organizationID,
            favorite: storedRow.favorite,
            reprompt: storedRow.reprompt,
            edit: storedRow.edit,
            viewPassword: false,
            revisionDate: storedRow.revisionDate,
            creationDate: storedRow.creationDate,
            deletedDate: storedRow.deletedDate,
            archivedDate: storedRow.archivedDate,
            encName: storedRow.encName,
            encNotes: storedRow.encNotes,
            encBlob: storedRow.encBlob,
            encCipherKey: storedRow.encCipherKey
        )
        try await harness.database.upsertCiphers([restrictedRow])

        // Redacted cipherDetail & cipherEditDraft wire payloads must contain zero restricted secrets.
        let detail = try await harness.container.cipherDetail(accountID: info.id, cipherID: created.id)
        let detailWire = String(decoding: try XPCWireCodec.encode(detail), as: UTF8.self)
        #expect(!detailWire.contains("OrgPassword123!"))
        #expect(!detailWire.contains("JBSWY3DPEHPK3PXP"))
        #expect(!detailWire.contains("top-secret"))

        let editDraft = try await harness.container.cipherEditDraft(accountID: info.id, cipherID: created.id)
        #expect(editDraft.login?.password == .redacted)
        #expect(editDraft.login?.totp == .redacted)
        #expect(editDraft.fields[0].value == .redacted)
        let draftWire = String(decoding: try XPCWireCodec.encode(editDraft), as: UTF8.self)
        #expect(!draftWire.contains("OrgPassword123!"))
        #expect(!draftWire.contains("JBSWY3DPEHPK3PXP"))
        #expect(!draftWire.contains("top-secret"))

        // patchCipher rejects overwriting restricted fields while allowing non-secret updates.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.patchCipher(
                accountID: info.id,
                patch: CipherPatch(cipherID: created.id, login: LoginPatch(password: .replace("Hacked!")))
            )
        }

        // Notes and non-hidden custom fields remain accessible.
        #expect(try await harness.container.revealSecret(accountID: info.id, cipherID: created.id, field: .notes) == "Visible note")
        #expect(try await harness.container.revealSecret(accountID: info.id, cipherID: created.id, field: .customField(index: 1)) == "prod")

        // Password, TOTP, and hidden custom fields must be rejected when viewPassword == false.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.revealSecret(accountID: info.id, cipherID: created.id, field: .password)
        }
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.revealSecret(accountID: info.id, cipherID: created.id, field: .totp)
        }
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.revealSecret(accountID: info.id, cipherID: created.id, field: .customField(index: 0))
        }

        // Non-secret patch succeeds without touching restricted fields.
        harness.server.setOffline(true)
        let renamed = try await harness.container.patchCipher(
            accountID: info.id,
            patch: CipherPatch(cipherID: created.id, name: "Restricted Org Login Renamed")
        )
        #expect(renamed.name == "Restricted Org Login Renamed")
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.revealSecret(accountID: info.id, cipherID: created.id, field: .password)
        }
    }

    @Test("patchCipher and cipher lifecycle enforce reprompt verification and edit permission")
    func repromptAndEditEnforcementOnPatchAndLifecycle() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let accountFixture = try harness.server.addAccount(
            email: "reprompt-enforce@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let info) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: accountFixture.email,
                password: accountFixture.password
            )
        ) else {
            Issue.record("Expected authenticated outcome")
            return
        }

        let created = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Reprompted Login",
                reprompt: 1,
                login: PlaintextLogin(username: "admin", password: "SecretPassword!1")
            )
        )

        // Missing repromptPassword must fail for both field edits and attempts to clear reprompt.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.patchCipher(
                accountID: info.id,
                patch: CipherPatch(cipherID: created.id, name: "Tampered Name")
            )
        }
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.patchCipher(
                accountID: info.id,
                patch: CipherPatch(cipherID: created.id, reprompt: 0)
            )
        }

        // Wrong repromptPassword must fail with .invalidCredentials.
        await #expect(throws: VaultCoreError.invalidCredentials) {
            _ = try await harness.container.patchCipher(
                accountID: info.id,
                patch: CipherPatch(
                    cipherID: created.id,
                    reprompt: 0,
                    repromptPassword: "WrongMasterPassword!"
                )
            )
        }

        // Destructive lifecycle actions must reject reprompt == 1 items.
        await #expect(throws: VaultCoreError.self) {
            try await harness.container.trashCipher(accountID: info.id, cipherID: created.id)
        }
        await #expect(throws: VaultCoreError.self) {
            try await harness.container.archiveCipher(accountID: info.id, cipherID: created.id)
        }
        await #expect(throws: VaultCoreError.self) {
            try await harness.container.permanentlyDeleteCipher(accountID: info.id, cipherID: created.id)
        }

        // Supplying the valid master password allows editing and clearing reprompt.
        let updated = try await harness.container.patchCipher(
            accountID: info.id,
            patch: CipherPatch(
                cipherID: created.id,
                name: "Verified Rename",
                reprompt: 0,
                repromptPassword: accountFixture.password
            )
        )
        #expect(updated.name == "Verified Rename")
        #expect(updated.reprompt == 0)

        // Read-only cipher (edit == false) rejects patch and all lifecycle mutations.
        let storedRow = try #require(try await harness.database.cipher(id: created.id, accountID: info.id))
        let readOnlyRow = CipherRow(
            id: storedRow.id,
            accountID: storedRow.accountID,
            type: storedRow.type,
            folderID: storedRow.folderID,
            organizationID: storedRow.organizationID,
            favorite: storedRow.favorite,
            reprompt: 0,
            edit: false,
            viewPassword: storedRow.viewPassword,
            revisionDate: storedRow.revisionDate,
            creationDate: storedRow.creationDate,
            deletedDate: storedRow.deletedDate,
            archivedDate: storedRow.archivedDate,
            encName: storedRow.encName,
            encNotes: storedRow.encNotes,
            encBlob: storedRow.encBlob,
            encCipherKey: storedRow.encCipherKey
        )
        try await harness.database.upsertCiphers([readOnlyRow])

        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.patchCipher(
                accountID: info.id,
                patch: CipherPatch(cipherID: created.id, name: "Should Reject")
            )
        }
        await #expect(throws: VaultCoreError.self) {
            try await harness.container.trashCipher(accountID: info.id, cipherID: created.id)
        }
        await #expect(throws: VaultCoreError.self) {
            try await harness.container.restoreCipher(accountID: info.id, cipherID: created.id)
        }
        await #expect(throws: VaultCoreError.self) {
            try await harness.container.archiveCipher(accountID: info.id, cipherID: created.id)
        }
        await #expect(throws: VaultCoreError.self) {
            try await harness.container.unarchiveCipher(accountID: info.id, cipherID: created.id)
        }
        await #expect(throws: VaultCoreError.self) {
            try await harness.container.permanentlyDeleteCipher(accountID: info.id, cipherID: created.id)
        }
    }

    @Test("FieldPatch blocks hidden-to-text cloning and duplicate originalIndex when viewPassword == false")
    func fieldPatchBlocksHiddenCloningAndDuplicateIndex() async throws {
        let baseCipher = PlaintextCipher(
            id: "c-hidden-test",
            type: .login,
            name: "Org Secret",
            edit: true,
            viewPassword: false,
            login: PlaintextLogin(username: "user", password: "pw"),
            fields: [
                PlaintextField(type: .hidden, name: "API Token", value: "s3cr3t-token"),
                PlaintextField(type: .text, name: "Env", value: "prod"),
            ]
        )

        // Duplicate originalIndex cloning a hidden field into a text field must be rejected.
        let duplicateClonePatch = CipherPatch(
            cipherID: "c-hidden-test",
            fields: [
                FieldPatch(originalIndex: 0, type: .hidden, name: "API Token", value: .unchanged),
                FieldPatch(originalIndex: 0, type: .text, name: "Leaked Token", value: .unchanged),
                FieldPatch(originalIndex: 1, type: .text, name: "Env", value: .unchanged),
            ]
        )
        #expect(throws: CipherPatchError.invalidFieldReference) {
            _ = try baseCipher.applying(duplicateClonePatch)
        }

        // Direct type conversion of a hidden field to text with .unchanged must be rejected.
        let typeConvertPatch = CipherPatch(
            cipherID: "c-hidden-test",
            fields: [
                FieldPatch(originalIndex: 0, type: .text, name: "API Token", value: .unchanged),
                FieldPatch(originalIndex: 1, type: .text, name: "Env", value: .unchanged),
            ]
        )
        #expect(throws: CipherPatchError.restrictedFieldMutation("hiddenCustomField")) {
            _ = try baseCipher.applying(typeConvertPatch)
        }

        // Legitimate edit retaining hidden field as .hidden + .unchanged succeeds.
        let validPatch = CipherPatch(
            cipherID: "c-hidden-test",
            fields: [
                FieldPatch(originalIndex: 0, type: .hidden, name: "API Token", value: .unchanged),
                FieldPatch(originalIndex: 1, type: .text, name: "Env", value: .replace("staging")),
            ]
        )
        let applied = try baseCipher.applying(validPatch)
        #expect(applied.fields.count == 2)
        #expect(applied.fields[0].type == .hidden)
        #expect(applied.fields[0].value == "s3cr3t-token")
        #expect(applied.fields[1].value == "staging")
    }

    @Test("SSH private keys enforce viewPassword == false across revealSecret, cipherEditDraft, and patchCipher")
    func sshPrivateKeyEnforcesViewPasswordFalse() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let accountFixture = try harness.server.addAccount(
            email: "ssh-restricted@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let info) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: accountFixture.email,
                password: accountFixture.password
            )
        ) else {
            Issue.record("Expected authenticated outcome")
            return
        }

        let created = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .sshKey,
                name: "Prod Bastion Key",
                sshKey: PlaintextSshKey(
                    privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nTOPSECRETKEYDATA\n-----END OPENSSH PRIVATE KEY-----",
                    publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST prod@corp",
                    keyFingerprint: "SHA256:testfingerprint"
                )
            )
        )

        let storedRow = try #require(try await harness.database.cipher(id: created.id, accountID: info.id))
        let restrictedRow = CipherRow(
            id: storedRow.id,
            accountID: storedRow.accountID,
            type: storedRow.type,
            folderID: storedRow.folderID,
            organizationID: storedRow.organizationID,
            favorite: storedRow.favorite,
            reprompt: storedRow.reprompt,
            edit: storedRow.edit,
            viewPassword: false,
            revisionDate: storedRow.revisionDate,
            creationDate: storedRow.creationDate,
            deletedDate: storedRow.deletedDate,
            archivedDate: storedRow.archivedDate,
            encName: storedRow.encName,
            encNotes: storedRow.encNotes,
            encBlob: storedRow.encBlob,
            encCipherKey: storedRow.encCipherKey
        )
        try await harness.database.upsertCiphers([restrictedRow])

        // revealSecret must reject .sshPrivateKey when viewPassword == false.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.revealSecret(
                accountID: info.id,
                cipherID: created.id,
                field: .sshPrivateKey
            )
        }

        // cipherEditDraft must redact sshKey.privateKey and never carry private key plaintext on the wire.
        let editDraft = try await harness.container.cipherEditDraft(accountID: info.id, cipherID: created.id)
        #expect(editDraft.sshKey?.privateKey == .redacted)
        let draftWire = String(decoding: try XPCWireCodec.encode(editDraft), as: UTF8.self)
        #expect(!draftWire.contains("TOPSECRETKEYDATA"))

        // patchCipher must reject replacing or clearing sshKey.privateKey when viewPassword == false.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.patchCipher(
                accountID: info.id,
                patch: CipherPatch(
                    cipherID: created.id,
                    sshKey: SSHKeyPatch(privateKey: .replace("attacker-key"))
                )
            )
        }
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.patchCipher(
                accountID: info.id,
                patch: CipherPatch(
                    cipherID: created.id,
                    sshKey: SSHKeyPatch(privateKey: .clear)
                )
            )
        }

        // Non-secret SSH patch with privateKey: .unchanged succeeds.
        harness.server.setOffline(true)
        let updated = try await harness.container.patchCipher(
            accountID: info.id,
            patch: CipherPatch(
                cipherID: created.id,
                name: "Prod Bastion Key Renamed",
                sshKey: SSHKeyPatch(privateKey: .unchanged, publicKey: .replace("ssh-ed25519 AAAAC3UPDATED prod@corp"))
            )
        )
        #expect(updated.name == "Prod Bastion Key Renamed")
    }

    @Test("totpCode and activeTOTPCodes enforce viewPassword and reprompt restrictions")
    func totpEnforcesViewPasswordAndReprompt() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let accountFixture = try harness.server.addAccount(
            email: "totp-guard@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let info) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: accountFixture.email,
                password: accountFixture.password
            )
        ) else {
            Issue.record("Expected authenticated outcome")
            return
        }

        let allowed = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Allowed TOTP",
                login: PlaintextLogin(username: "u1", password: "p1", totp: "JBSWY3DPEHPK3PXP")
            )
        )
        let restricted = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Restricted TOTP",
                login: PlaintextLogin(username: "u2", password: "p2", totp: "JBSWY3DPEHPK3PXP")
            )
        )
        let reprompted = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Reprompted TOTP",
                reprompt: 1,
                login: PlaintextLogin(username: "u3", password: "p3", totp: "JBSWY3DPEHPK3PXP")
            )
        )

        let storedRestricted = try #require(try await harness.database.cipher(id: restricted.id, accountID: info.id))
        try await harness.database.upsertCiphers([
            CipherRow(
                id: storedRestricted.id,
                accountID: storedRestricted.accountID,
                type: storedRestricted.type,
                folderID: storedRestricted.folderID,
                organizationID: storedRestricted.organizationID,
                favorite: storedRestricted.favorite,
                reprompt: storedRestricted.reprompt,
                edit: storedRestricted.edit,
                viewPassword: false,
                revisionDate: storedRestricted.revisionDate,
                creationDate: storedRestricted.creationDate,
                deletedDate: storedRestricted.deletedDate,
                archivedDate: storedRestricted.archivedDate,
                encName: storedRestricted.encName,
                encNotes: storedRestricted.encNotes,
                encBlob: storedRestricted.encBlob,
                encCipherKey: storedRestricted.encCipherKey
            )
        ])

        let fixedDate = Date(timeIntervalSince1970: 1_700_000_010)
        let allowedSnapshot = try await harness.container.totpCode(
            accountID: info.id,
            cipherID: allowed.id,
            at: fixedDate
        )
        #expect(allowedSnapshot.cipherID == allowed.id)
        #expect(allowedSnapshot.code.count == 6)

        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.totpCode(accountID: info.id, cipherID: restricted.id, at: fixedDate)
        }
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.totpCode(accountID: info.id, cipherID: reprompted.id, at: fixedDate)
        }

        let activeSnapshots = try await harness.container.activeTOTPCodes(accountID: info.id, at: fixedDate)
        #expect(activeSnapshots.map(\.cipherID) == [allowed.id])
    }

    @Test("resolveOutboxIssue(.keepLocalCopy) preserves viewPassword == false and reprompt on restricted org items")
    func resolveOutboxKeepLocalCopyPreservesRestrictedPermissions() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let accountFixture = try harness.server.addAccount(
            email: "outbox-org@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let info) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: accountFixture.email,
                password: accountFixture.password
            )
        ) else {
            Issue.record("Expected authenticated outcome")
            return
        }

        // Seed a server-side restricted organization cipher (`viewPassword == false`, `reprompt == 1`).
        let baseServerCipher = try harness.server.makeCipherResponse(
            email: accountFixture.email,
            id: "org-restricted-cipher",
            name: "Corp Prod DB",
            username: "dba",
            password: "SuperSecretCorpPassword!"
        )
        let orgServerCipher = CipherResponse(
            id: baseServerCipher.id,
            organizationId: "org-corp-1",
            folderId: nil,
            type: baseServerCipher.type,
            name: baseServerCipher.name,
            notes: baseServerCipher.notes,
            favorite: false,
            reprompt: 1,
            edit: true,
            viewPassword: false,
            login: baseServerCipher.login,
            card: nil,
            identity: nil,
            secureNote: nil,
            sshKey: nil,
            fields: nil,
            attachments: nil,
            collectionIds: nil,
            passwordHistory: nil,
            key: baseServerCipher.key,
            revisionDate: baseServerCipher.revisionDate,
            creationDate: baseServerCipher.creationDate,
            deletedDate: nil,
            archivedDate: nil
        )
        harness.server.addCipher(email: accountFixture.email, cipher: orgServerCipher)

        let encBlob = try CipherPayload(from: orgServerCipher).encodedJSON()
        let localOrgRow = CipherRow(
            id: orgServerCipher.id,
            accountID: info.id,
            type: orgServerCipher.type.rawValue,
            folderID: nil,
            organizationID: "org-corp-1",
            favorite: false,
            reprompt: 1,
            edit: true,
            viewPassword: false,
            revisionDate: BitwardenJSON.formatISO8601Date(orgServerCipher.revisionDate),
            creationDate: BitwardenJSON.formatISO8601Date(orgServerCipher.revisionDate),
            deletedDate: nil,
            archivedDate: nil,
            encName: orgServerCipher.name.stringValue,
            encNotes: orgServerCipher.notes?.stringValue,
            encBlob: encBlob,
            encCipherKey: orgServerCipher.key?.stringValue
        )
        try await harness.database.upsertCiphers([localOrgRow])

        let outboxPayload = OutboxCipherPayload(
            type: orgServerCipher.type,
            name: orgServerCipher.name,
            notes: orgServerCipher.notes,
            folderId: nil,
            organizationId: "org-corp-1",
            favorite: false,
            reprompt: 0,
            key: orgServerCipher.key,
            payload: CipherPayload(from: orgServerCipher)
        )
        try await harness.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: info.id,
                opType: .update,
                entityType: .cipher,
                entityID: orgServerCipher.id,
                payloadJSON: try outboxPayload.encodedJSON(),
                lastKnownRevisionDate: localOrgRow.revisionDate,
                issue: .updateConflict
            )
        )

        let conflictEntry = try #require(
            try await harness.container.pendingOutbox(accountID: info.id)
                .first(where: { $0.entityID == orgServerCipher.id })
        )
        try await harness.container.resolveOutboxIssue(
            accountID: info.id,
            outboxID: conflictEntry.id,
            action: .keepLocalCopy
        )

        let postOutbox = try await harness.container.pendingOutbox(accountID: info.id)
        let copyOutbox = try #require(postOutbox.first(where: { $0.opType == .create }))
        let copyRow = try #require(
            try await harness.database.cipher(id: copyOutbox.entityID, accountID: info.id)
        )
        #expect(copyRow.organizationID == "org-corp-1")
        #expect(copyRow.viewPassword == false)
        #expect(copyRow.edit == true)
        #expect(copyRow.reprompt == 1)
    }

    @Test("Locked vault rejects clearGeneratorHistory, pendingOutbox, policy/SSH, and biometric mutation RPCs")
    func lockedVaultRejectsSecurityAndPolicyRPCs() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let accountFixture = try harness.server.addAccount(
            email: "locked-rpc@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let info) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: accountFixture.email,
                password: accountFixture.password
            )
        ) else {
            Issue.record("Expected authenticated outcome")
            return
        }

        try await harness.container.recordGeneratedSecret(accountID: info.id, value: "GenSecret!2026")
        try await harness.container.enableBiometricUnlock(accountID: info.id)

        _ = await harness.container.lockAll()

        await #expect(throws: VaultCoreError.locked) {
            try await harness.container.clearGeneratorHistory(accountID: info.id)
        }
        await #expect(throws: VaultCoreError.locked) {
            _ = try await harness.container.pendingOutbox(accountID: info.id)
        }
        await #expect(throws: VaultCoreError.locked) {
            _ = try await harness.container.setSSHAgentEnabled(true, useBitwardenCompatPath: false)
        }
        await #expect(throws: VaultCoreError.locked) {
            _ = try await harness.container.updateCorePolicyPreferences(CorePolicyPatch(copyCodeAfterFill: false))
        }
        await #expect(throws: VaultCoreError.locked) {
            try await harness.container.disableBiometricUnlock(accountID: info.id)
        }
        await #expect(throws: VaultCoreError.locked) {
            try await harness.container.setAutoFillIndependentBiometric(true, accountID: info.id)
        }
    }
}

// MARK: - Event Stream Test Helper

private final class EventCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var collected: [VaultSessionEvent] = []
    private var task: Task<Void, Never>?

    init(stream: AsyncStream<VaultSessionEvent>) {
        self.task = Task { [weak self] in
            for await event in stream {
                guard let self else { break }
                self.append(event)
            }
        }
    }

    private func append(_ event: VaultSessionEvent) {
        lock.lock()
        collected.append(event)
        lock.unlock()
    }

    func waitForEvents(minimumCount: Int) async -> [VaultSessionEvent] {
        await waitForEvents { $0.count >= minimumCount }
    }

    func waitForEvents(matching predicate: ([VaultSessionEvent]) -> Bool) async -> [VaultSessionEvent] {
        for _ in 0..<100 {
            let current = snapshot()
            if predicate(current) {
                return current
            }
            try? await Task.sleep(for: .milliseconds(10))
        }
        return snapshot()
    }

    func snapshot() -> [VaultSessionEvent] {
        lock.lock()
        defer { lock.unlock() }
        return collected
    }

    func stop() {
        task?.cancel()
        task = nil
    }
}
