import Foundation
import os
import Testing
@testable import VaultCore
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives

/// Deterministic SplitMix64 PRNG for 100% seed-reproducible simulation testing.
struct DeterministicRNG: Sendable {
    private var state: UInt64

    init(seed: UInt64) {
        self.state = seed == 0 ? 0x9E37_79B9_7F4A_7C15 : seed
    }

    mutating func nextUInt64() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }

    mutating func nextInt(upperBound: Int) -> Int {
        precondition(upperBound > 0)
        return Int(nextUInt64() % UInt64(upperBound))
    }

    mutating func nextBool(probabilityPercent: Int = 50) -> Bool {
        nextInt(upperBound: 100) < probabilityPercent
    }

    mutating func pick<T>(_ array: [T]) -> T? {
        guard !array.isEmpty else { return nil }
        return array[nextInt(upperBound: array.count)]
    }
}

@Suite("Step 4: Deterministic Simulation Testing (DST)")
struct DeterministicSimulationTests {

    // MARK: - 1. Multi-Seed Vault + Outbox + Dual-Tier Search Index Convergence DST

    @Test("DST: randomized offline/online mutations, concurrent remote edits, conflicts, lock/unlock, and pagination converge across seeds")
    func vaultOutboxAndSearchIndexConvergenceDST() async throws {
        let seeds: [UInt64] = [0x2026_0001, 0x2026_0002, 0x2026_0003, 0x2026_0004]

        for seed in seeds {
            try await runVaultSimulation(seed: seed, steps: 65)
        }
    }

    private func runVaultSimulation(seed: UInt64, steps: Int) async throws {
        var rng = DeterministicRNG(seed: seed)
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "dst-\(seed)@example.com",
            password: "DSTStrongPassword!\(seed)",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let account) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Seed \(seed): sign-in failed")
            return
        }

        // Seed 3 initial items so every operation has targets from step 0.
        var knownCipherIDs: [String] = []
        for i in 0..<3 {
            let summary = try await harness.container.createCipher(
                accountID: account.id,
                draft: CipherCreateInput(
                    type: .login,
                    name: "SeedItem-\(i)",
                    notes: "initial-note-\(i)",
                    favorite: i == 0,
                    login: PlaintextLogin(
                        username: "user\(i)@example.com",
                        password: "pw-\(i)",
                        totp: i == 1 ? "JBSWY3DPEHPK3PXP" : nil,
                        uris: [PlaintextUri(uri: "https://svc\(i).example.com")]
                    )
                )
            )
            knownCipherIDs.append(summary.id)
        }

        var isOffline = false
        var opCounter = 0

        for step in 0..<steps {
            opCounter += 1
            let action = rng.nextInt(upperBound: 100)

            switch action {
            case 0..<12:
                // Toggle network partition.
                isOffline.toggle()
                harness.server.setOffline(isOffline)

            case 12..<28:
                // Create a new cipher (online or offline).
                let kindRoll = rng.nextInt(upperBound: 3)
                let created: CipherSummary
                if kindRoll == 0 {
                    created = try await harness.container.createCipher(
                        accountID: account.id,
                        draft: CipherCreateInput(
                            type: .login,
                            name: "Login-\(seed)-\(opCounter)",
                            notes: "note-\(opCounter)",
                            favorite: rng.nextBool(probabilityPercent: 30),
                            login: PlaintextLogin(
                                username: "u\(opCounter)@test.dev",
                                password: "secret-\(opCounter)",
                                totp: rng.nextBool(probabilityPercent: 35) ? "JBSWY3DPEHPK3PXP" : nil,
                                uris: [PlaintextUri(uri: "https://app\(opCounter).test.dev")]
                            )
                        )
                    )
                } else if kindRoll == 1 {
                    created = try await harness.container.createCipher(
                        accountID: account.id,
                        draft: CipherCreateInput(
                            type: .secureNote,
                            name: "Note-\(seed)-\(opCounter)",
                            notes: "body-\(opCounter)",
                            favorite: rng.nextBool(probabilityPercent: 25),
                            secureNote: PlaintextSecureNote(type: .generic)
                        )
                    )
                } else {
                    created = try await harness.container.createCipher(
                        accountID: account.id,
                        draft: CipherCreateInput(
                            type: .card,
                            name: "Card-\(seed)-\(opCounter)",
                            favorite: rng.nextBool(probabilityPercent: 20),
                            card: PlaintextCard(cardholderName: "Alice", brand: "Visa", number: "411111111111\(1000 + opCounter)")
                        )
                    )
                }
                knownCipherIDs.append(created.id)

            case 28..<48:
                // Patch an active cipher's name/notes/favorite (coalescing offline updates).
                let activeRows = try await harness.database.ciphers(accountID: account.id, scope: .active)
                if let target = rng.pick(activeRows) {
                    let changeName = rng.nextBool(probabilityPercent: 60)
                    let changeNotes = rng.nextBool(probabilityPercent: 50)
                    let changeFav = rng.nextBool(probabilityPercent: 40)
                    do {
                        _ = try await harness.container.patchCipher(
                            accountID: account.id,
                            patch: CipherPatch(
                                cipherID: target.id,
                                name: changeName ? "Renamed-\(opCounter)" : nil,
                                favorite: changeFav ? !target.favorite : nil,
                                notes: changeNotes ? .replace("patched-note-\(opCounter)") : .unchanged
                            )
                        )
                    } catch VaultCoreError.conflict {
                        // Expected when an online patch races a concurrent remote edit on the server.
                        harness.server.setConflict(cipherID: target.id, enabled: false)
                    }
                }

            case 48..<58:
                // Trash or restore a cipher (online-only lifecycle operations; reject unsynced offline creates cleanly).
                let activeRows = try await harness.database.ciphers(accountID: account.id, scope: .active)
                let trashedRows = try await harness.database.ciphers(accountID: account.id, scope: .trashed)
                let pendingCreateIDs = Set(
                    (try await harness.container.pendingOutbox(accountID: account.id))
                        .filter { $0.entityType == .cipher && $0.opType == .create }
                        .map(\.entityID)
                )
                if rng.nextBool(probabilityPercent: 60), let target = rng.pick(activeRows), activeRows.count > 1 {
                    if pendingCreateIDs.contains(target.id) {
                        await #expect(throws: VaultCoreError.self) {
                            try await harness.container.trashCipher(accountID: account.id, cipherID: target.id)
                        }
                    } else if isOffline {
                        await #expect(throws: VaultCoreError.offline) {
                            try await harness.container.trashCipher(accountID: account.id, cipherID: target.id)
                        }
                    } else {
                        try await harness.container.trashCipher(accountID: account.id, cipherID: target.id)
                    }
                } else if let target = rng.pick(trashedRows) {
                    if isOffline {
                        await #expect(throws: VaultCoreError.offline) {
                            try await harness.container.restoreCipher(accountID: account.id, cipherID: target.id)
                        }
                    } else {
                        try await harness.container.restoreCipher(accountID: account.id, cipherID: target.id)
                    }
                }

            case 58..<66:
                // Archive or unarchive a cipher (online-only lifecycle operations; reject unsynced offline creates cleanly).
                let activeRows = try await harness.database.ciphers(accountID: account.id, scope: .active)
                let archivedRows = try await harness.database.ciphers(accountID: account.id, scope: .archived)
                let pendingCreateIDs = Set(
                    (try await harness.container.pendingOutbox(accountID: account.id))
                        .filter { $0.entityType == .cipher && $0.opType == .create }
                        .map(\.entityID)
                )
                if rng.nextBool(probabilityPercent: 55), let target = rng.pick(activeRows), activeRows.count > 1 {
                    if pendingCreateIDs.contains(target.id) {
                        await #expect(throws: VaultCoreError.self) {
                            try await harness.container.archiveCipher(accountID: account.id, cipherID: target.id)
                        }
                    } else if isOffline {
                        await #expect(throws: VaultCoreError.offline) {
                            try await harness.container.archiveCipher(accountID: account.id, cipherID: target.id)
                        }
                    } else {
                        try await harness.container.archiveCipher(accountID: account.id, cipherID: target.id)
                    }
                } else if let target = rng.pick(archivedRows) {
                    if isOffline {
                        await #expect(throws: VaultCoreError.offline) {
                            try await harness.container.unarchiveCipher(accountID: account.id, cipherID: target.id)
                        }
                    } else {
                        try await harness.container.unarchiveCipher(accountID: account.id, cipherID: target.id)
                    }
                }

            case 66..<72:
                // Permanently delete a trashed cipher (or occasionally an active offline-created cipher).
                let trashedRows = try await harness.database.ciphers(accountID: account.id, scope: .trashed)
                if let target = rng.pick(trashedRows) {
                    try await harness.container.permanentlyDeleteCipher(accountID: account.id, cipherID: target.id)
                }

            case 72..<82:
                // Concurrent remote-device edit on the server (either disjoint notes or conflicting name).
                let serverCiphers = harness.server.ciphers(forEmail: fixture.email)
                    .filter { $0.deletedDate == nil && $0.archivedDate == nil }
                if let remoteTarget = rng.pick(serverCiphers) {
                    harness.server.setConflict(cipherID: remoteTarget.id, enabled: true)
                    if rng.nextBool(probabilityPercent: 55) {
                        try harness.server.updateServerCipherNotes(
                            email: fixture.email,
                            cipherID: remoteTarget.id,
                            newNotes: "remote-note-\(opCounter)"
                        )
                    } else {
                        try harness.server.updateServerCipherName(
                            email: fixture.email,
                            cipherID: remoteTarget.id,
                            newName: "RemoteName-\(opCounter)"
                        )
                    }
                }

            case 82..<90:
                // Sync when online, and randomly resolve any parked outbox conflicts.
                if !isOffline {
                    _ = try? await harness.container.sync(
                        accountID: account.id,
                        forceFullSync: rng.nextBool(probabilityPercent: 30)
                    )
                    let pending = try await harness.container.pendingOutbox(accountID: account.id)
                    for item in pending where item.issue != nil {
                        harness.server.setConflict(cipherID: item.entityID, enabled: false)
                        let choice: OutboxResolutionAction = rng.nextBool() ? .useServer : .keepLocalCopy
                        try? await harness.container.resolveOutboxIssue(
                            accountID: account.id,
                            outboxID: item.id,
                            action: choice
                        )
                    }
                }

            case 90..<96:
                // Lock and unlock mid-simulation to test full AccountRuntime + VaultSearchIndexDatabase teardown & rebuild.
                _ = await harness.container.lock(accountID: account.id)
                _ = try await harness.container.unlockWithMasterPassword(
                    accountID: account.id,
                    password: fixture.password
                )

            default:
                // Online attachment upload or delete.
                if !isOffline {
                    let activeRows = try await harness.database.ciphers(accountID: account.id, scope: .active)
                    let pendingIDs = Set(
                        (try await harness.container.pendingOutbox(accountID: account.id))
                            .filter { $0.entityType == .cipher && $0.opType == .create }
                            .map(\.entityID)
                    )
                    if let target = rng.pick(activeRows.filter { !pendingIDs.contains($0.id) }) {
                        let detail = try await harness.container.cipherDetail(accountID: account.id, cipherID: target.id)
                        if let existingAtt = detail.attachments.first, rng.nextBool(probabilityPercent: 50) {
                            _ = try await harness.container.deleteAttachment(
                                accountID: account.id,
                                cipherID: target.id,
                                attachmentID: existingAtt.id,
                                repromptPassword: nil
                            )
                        } else {
                            let fileURL = harness.tempDirectory.appendingPathComponent("dst-att-\(opCounter).bin")
                            try Data("dst-payload-\(seed)-\(opCounter)".utf8).write(to: fileURL)
                            _ = try await harness.container.uploadAttachment(
                                accountID: account.id,
                                cipherID: target.id,
                                fileURL: fileURL,
                                fileName: "att-\(opCounter).bin",
                                repromptPassword: nil
                            )
                        }
                    }
                }
            }

            // Periodically assert strict SQLCipher <-> VaultSearchIndexDatabase <-> Pagination invariants.
            if step % 10 == 9 {
                try await assertLocalStorageAndSearchIndexParity(
                    harness: harness,
                    accountID: account.id,
                    context: "seed=\(seed) step=\(step)"
                )
            }
        }

        // Heal network, resolve all remaining conflicts, and converge via full sync.
        harness.server.setOffline(false)
        for c in harness.server.ciphers(forEmail: fixture.email) {
            harness.server.setConflict(cipherID: c.id, enabled: false)
        }
        for _ in 0..<4 {
            _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
            let pending = try await harness.container.pendingOutbox(accountID: account.id)
            if pending.isEmpty { break }
            for item in pending where item.issue != nil {
                try await harness.container.resolveOutboxIssue(
                    accountID: account.id,
                    outboxID: item.id,
                    action: .useServer
                )
            }
        }

        let remainingOutbox = try await harness.container.pendingOutbox(accountID: account.id)
        #expect(remainingOutbox.isEmpty, "Seed \(seed): outbox failed to drain after network heal")

        try await assertLocalStorageAndSearchIndexParity(
            harness: harness,
            accountID: account.id,
            context: "seed=\(seed) final-convergence"
        )

        // Verify local SQLCipher IDs match authoritative server IDs 1-to-1.
        let serverIDs = Set(harness.server.ciphers(forEmail: fixture.email).map(\.id))
        let localActive = try await harness.database.ciphers(accountID: account.id, scope: .active)
        let localTrashed = try await harness.database.ciphers(accountID: account.id, scope: .trashed)
        let localArchived = try await harness.database.ciphers(accountID: account.id, scope: .archived)
        let localIDs = Set((localActive + localTrashed + localArchived).map(\.id))
        #expect(localIDs == serverIDs, "Seed \(seed): local SQLCipher IDs diverged from server after convergence")
    }

    private func assertLocalStorageAndSearchIndexParity(
        harness: VaultCoreTestHarness,
        accountID: String,
        context: String
    ) async throws {
        let overview = try await harness.container.vaultOverview(accountID: accountID)
        let activeRows = try await harness.database.ciphers(accountID: accountID, scope: .active)
        let trashedRows = try await harness.database.ciphers(accountID: accountID, scope: .trashed)
        let archivedRows = try await harness.database.ciphers(accountID: accountID, scope: .archived)

        #expect(overview.totalActiveCount == activeRows.count, "\(context): activeCount mismatch")
        #expect(overview.trashedCount == trashedRows.count, "\(context): trashedCount mismatch")
        #expect(overview.archivedCount == archivedRows.count, "\(context): archivedCount mismatch")
        #expect(
            overview.pinnedCount == activeRows.filter(\.favorite).count,
            "\(context): pinnedCount mismatch"
        )

        // Drain keyset pagination with tiny page size (limit: 3) across every scope and verify
        // zero duplicates and exact set equality against SQLCipher rows.
        for (scope, expectedRows) in [
            (VaultScope.active, activeRows),
            (VaultScope.trashed, trashedRows),
            (VaultScope.archived, archivedRows),
        ] {
            var collectedIDs: [String] = []
            var cursor: SummaryPageCursor?
            var pageGuard = 0
            repeat {
                pageGuard += 1
                #expect(pageGuard <= 200, "\(context): pagination loop exceeded guard for scope \(scope)")
                let page = try await harness.container.querySummaries(
                    accountID: accountID,
                    request: SummaryQueryRequest(
                        scope: scope,
                        sortOrder: .name,
                        sortPinnedFirst: true,
                        cursor: cursor,
                        limit: 3
                    )
                )
                collectedIDs.append(contentsOf: page.items.map(\.id))
                cursor = page.nextCursor
            } while cursor != nil

            let uniqueIDs = Set(collectedIDs)
            #expect(uniqueIDs.count == collectedIDs.count, "\(context): duplicate items in paginated \(scope)")
            #expect(uniqueIDs == Set(expectedRows.map(\.id)), "\(context): paginated \(scope) IDs mismatch SQLCipher")
        }
    }

    // MARK: - 2. ProjectionCoordinator Fault-Injection & Crash-Recovery DST

    @Test("DST: ProjectionCoordinator preserves single-flight exclusion, cursor monotonicity under faults, and self-heals on recovery")
    func projectionCoordinatorFaultInjectionAndCrashRecoveryDST() async throws {
        let seeds: [UInt64] = [0xA11C_0001, 0xA11C_0002, 0xA11C_0003, 0xA11C_0004]

        for seed in seeds {
            var rng = DeterministicRNG(seed: seed)
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("openvault-proj-dst-\(seed)-\(UUID().uuidString.lowercased())")
            try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }

            let db = try VaultDatabase(
                databaseURL: tempDir.appendingPathComponent("proj.sqlite"),
                passphrase: Data("projection-dst-passphrase-32byte".utf8),
                mode: .readWrite
            )
            let accountID = "acct-proj-\(seed)"
            try await db.upsertAccount(
                AccountRow(
                    id: accountID,
                    email: "proj@example.com",
                    serverURL: "https://vault.example.com",
                    kdfType: 0,
                    kdfIterations: 600_000
                )
            )

            let coordinator = ProjectionCoordinator(database: db)

            struct HandlerState: Sendable {
                var activeByTarget: [ProjectionTarget: Int] = [:]
                var concurrencyViolation: Bool = false
                var failRatePercent: Int = 55
                var rng: DeterministicRNG
            }
            let handlerLock = OSAllocatedUnfairLock(initialState: HandlerState(rng: DeterministicRNG(seed: seed ^ 0x55AA)))

            func makeHandler(for target: ProjectionTarget) -> @Sendable (String) async -> Bool {
                { _ in
                    handlerLock.withLock { s in
                        let next = (s.activeByTarget[target] ?? 0) + 1
                        s.activeByTarget[target] = next
                        if next > 1 {
                            s.concurrencyViolation = true
                        }
                    }
                    // Yield briefly so concurrent callers overlap and test single-flight exclusion.
                    await Task.yield()
                    let shouldSucceed = handlerLock.withLock { s -> Bool in
                        s.activeByTarget[target] = max(0, (s.activeByTarget[target] ?? 1) - 1)
                        return !s.rng.nextBool(probabilityPercent: s.failRatePercent)
                    }
                    return shouldSucceed
                }
            }

            let handlers = ProjectionCoordinator.Handlers(
                publishAutoFillSnapshot: makeHandler(for: .autofillSnapshot),
                publishAutoFillRecents: makeHandler(for: .autofillRecents),
                publishSSHIdentities: makeHandler(for: .sshIdentities),
                publishOSCredentialStore: makeHandler(for: .osCredentialStore)
            )

            // Execute 50 randomized steps mixing mutations, recency bumps, and concurrent reconciles under faults.
            for step in 0..<50 {
                let roll = rng.nextInt(upperBound: 100)
                if roll < 45 {
                    let ts = "2026-12-14T00:00:\(String(format: "%02d", step % 60))Z"
                    let cipherRow = CipherRow(
                        id: "c-\(rng.nextInt(upperBound: 8))",
                        accountID: accountID,
                        type: rng.nextBool(probabilityPercent: 30) ? CipherType.sshKey.rawValue : CipherType.login.rawValue,
                        revisionDate: ts,
                        creationDate: ts,
                        encName: "2.a|b|c"
                    )
                    try await db.upsertCiphers([cipherRow])
                } else if roll < 70 {
                    try await db.recordUse(
                        of: "c-\(rng.nextInt(upperBound: 8))",
                        accountID: accountID,
                        context: "dst",
                        at: Date(timeIntervalSince1970: TimeInterval(1_760_000_000 + step))
                    )
                }

                // Launch 3 concurrent reconcile tasks to stress single-flight coalescing.
                await withTaskGroup(of: Void.self) { group in
                    for _ in 0..<3 {
                        group.addTask {
                            await coordinator.reconcile(accountID: accountID, handlers: handlers)
                        }
                    }
                }

                // Invariant: applied_revision MUST NEVER exceed required_revision.
                let rev = try await db.vaultRevisionState(accountID: accountID)
                let cursors = try await db.projectionCursors(accountID: accountID)
                for target in ProjectionTarget.allCases {
                    let applied = cursors[target] ?? 0
                    let required = rev.requiredRevision(for: target)
                    #expect(
                        applied <= required,
                        "Seed \(seed) step \(step): \(target) applied (\(applied)) > required (\(required))"
                    )
                }
            }

            // Disable faults (simulating clean restart/unlock) and run one crash-recovery reconcile.
            handlerLock.withLock { $0.failRatePercent = 0 }
            await coordinator.reconcile(accountID: accountID, handlers: handlers)

            let finalRev = try await db.vaultRevisionState(accountID: accountID)
            let finalCursors = try await db.projectionCursors(accountID: accountID)
            for target in ProjectionTarget.allCases {
                let applied = finalCursors[target] ?? 0
                let required = finalRev.requiredRevision(for: target)
                #expect(
                    applied == required,
                    "Seed \(seed): \(target) failed to self-heal (applied=\(applied), required=\(required))"
                )
            }
            let violated = handlerLock.withLock { $0.concurrencyViolation }
            #expect(!violated, "Seed \(seed): ProjectionCoordinator violated single-flight exclusion")
        }
    }

    // MARK: - 3. CipherThreeWayMerger Algebraic Property DST (500 Randomized Seeds)

    @Test("DST: CipherThreeWayMerger satisfies identity, idempotence, disjoint commutativity, conflict soundness, and passkey monotonicity across 500 seeds")
    func cipherThreeWayMergerAlgebraicPropertiesDST() {
        for seed: UInt64 in 1...500 {
            var rng = DeterministicRNG(seed: seed ^ 0xDEAD_BEEF_1234_5678)

            let basePasskey = PlaintextPasskey(
                credentialID: "cred-1",
                keyType: "public-key",
                keyAlgorithm: "ECDSA",
                keyCurve: "P-256",
                keyValue: "key-data",
                rpID: "example.com",
                rpName: "Example",
                userHandle: "uh-1",
                userName: "alice",
                userDisplayName: "Alice",
                counter: "10",
                discoverable: "true",
                creationDate: Date(timeIntervalSince1970: 1_700_000_000)
            )
            let base = PlaintextCipher(
                type: .login,
                name: "Base-\(seed)",
                notes: "base-notes-\(seed)",
                folderID: rng.nextBool() ? "folder-a" : nil,
                favorite: rng.nextBool(),
                reprompt: 0,
                edit: true,
                viewPassword: true,
                login: PlaintextLogin(
                    username: "alice@example.com",
                    password: "pw-base-\(seed)",
                    totp: "JBSWY3DPEHPK3PXP",
                    uris: [PlaintextUri(uri: "https://example.com")],
                    passkeys: [basePasskey]
                ),
                fields: [PlaintextField(type: .text, name: "env", value: "prod")],
                passwordHistory: [
                    PlaintextPasswordHistory(password: "old-pw", lastUsedDate: Date(timeIntervalSince1970: 1_700_000_000)),
                ]
            )

            // Property 1: Identity — merge(base, base, remote) == .merged(remote)
            var remoteOnly = base
            remoteOnly.name = "Remote-\(seed)"
            remoteOnly.favorite = !base.favorite
            if case .merged(let m1) = CipherThreeWayMerger.merge(base: base, local: base, remote: remoteOnly) {
                #expect(m1.name == remoteOnly.name && m1.favorite == remoteOnly.favorite, "Seed \(seed): left identity failed")
            } else {
                Issue.record("Seed \(seed): left identity unexpectedly conflicted")
            }

            // Property 2: Convergent edit (idempotence) — merge(base, x, x) == .merged(x)
            if case .merged(let m2) = CipherThreeWayMerger.merge(base: base, local: remoteOnly, remote: remoteOnly) {
                #expect(m2.name == remoteOnly.name && m2.favorite == remoteOnly.favorite, "Seed \(seed): idempotence failed")
            } else {
                Issue.record("Seed \(seed): convergent edit unexpectedly conflicted")
            }

            // Property 3: Commutativity on disjoint edits + monotonic passkey signCount!
            var localDisjoint = base
            localDisjoint.name = "LocalName-\(seed)"
            localDisjoint.login?.uris.append(PlaintextUri(uri: "https://local-\(seed).example.com"))
            let localCounter = 10 + rng.nextInt(upperBound: 50)
            localDisjoint.login?.passkeys[0].counter = String(localCounter)

            var remoteDisjoint = base
            remoteDisjoint.notes = "RemoteNotes-\(seed)"
            remoteDisjoint.favorite = !base.favorite
            remoteDisjoint.login?.uris.append(PlaintextUri(uri: "https://remote-\(seed).example.com"))
            let remoteCounter = 10 + rng.nextInt(upperBound: 50)
            remoteDisjoint.login?.passkeys[0].counter = String(remoteCounter)

            let lr = CipherThreeWayMerger.merge(base: base, local: localDisjoint, remote: remoteDisjoint)
            let rl = CipherThreeWayMerger.merge(base: base, local: remoteDisjoint, remote: localDisjoint)
            guard case .merged(let mergedLR) = lr, case .merged(let mergedRL) = rl else {
                Issue.record("Seed \(seed): disjoint edits unexpectedly conflicted: lr=\(lr) rl=\(rl)")
                continue
            }
            #expect(mergedLR.name == localDisjoint.name, "Seed \(seed): lost local name")
            #expect(mergedLR.notes == remoteDisjoint.notes, "Seed \(seed): lost remote notes")
            #expect(mergedLR.favorite == remoteDisjoint.favorite, "Seed \(seed): lost remote favorite")
            #expect(mergedLR.name == mergedRL.name && mergedLR.notes == mergedRL.notes, "Seed \(seed): non-commutative")
            #expect(
                Set(mergedLR.login?.uris.map(\.uri) ?? []) == Set(mergedRL.login?.uris.map(\.uri) ?? []),
                "Seed \(seed): URI union non-commutative"
            )
            let expectedMaxCounter = String(max(localCounter, remoteCounter))
            #expect(
                mergedLR.login?.passkeys.first?.counter == expectedMaxCounter,
                "Seed \(seed): passkey signCount did not take max(\(localCounter), \(remoteCounter))"
            )

            // Property 4: Conflict soundness — divergent edits to the same scalar MUST conflict.
            var localConflict = base
            var remoteConflict = base
            if rng.nextBool() {
                localConflict.name = "DivA-\(seed)"
                remoteConflict.name = "DivB-\(seed)"
                if case .conflict(let fields) = CipherThreeWayMerger.merge(base: base, local: localConflict, remote: remoteConflict) {
                    #expect(fields.contains("name"), "Seed \(seed): conflict missing 'name'")
                } else {
                    Issue.record("Seed \(seed): divergent name edit was silently merged")
                }
            } else {
                localConflict.login?.password = "pwA-\(seed)"
                remoteConflict.login?.password = "pwB-\(seed)"
                if case .conflict(let fields) = CipherThreeWayMerger.merge(base: base, local: localConflict, remote: remoteConflict) {
                    #expect(fields.contains("login.password"), "Seed \(seed): conflict missing 'login.password'")
                } else {
                    Issue.record("Seed \(seed): divergent password edit was silently merged")
                }
            }
        }
    }
}
