import Dispatch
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

    @Test("DST: DerivedProjectionRefresher preserves single-flight exclusion under faults and self-heals on recovery")
    func derivedProjectionRefresherFaultInjectionAndRecoveryDST() async throws {
        let seeds: [UInt64] = [0xA11C_0001, 0xA11C_0002, 0xA11C_0003, 0xA11C_0004]

        for seed in seeds {
            var rng = DeterministicRNG(seed: seed)
            let accountID = "acct-proj-\(seed)"
            let refresher = DerivedProjectionRefresher(accountID: accountID)

            struct HandlerState: Sendable {
                var activeByTarget: [DerivedProjectionTarget: Int] = [:]
                var concurrencyViolation: Bool = false
                var failRatePercent: Int = 55
                var rng: DeterministicRNG
            }
            let handlerLock = OSAllocatedUnfairLock(initialState: HandlerState(rng: DeterministicRNG(seed: seed ^ 0x55AA)))

            func makeHandler(for target: DerivedProjectionTarget) -> @Sendable (String) async -> Bool {
                { _ in
                    handlerLock.withLock { s in
                        let next = (s.activeByTarget[target] ?? 0) + 1
                        s.activeByTarget[target] = next
                        if next > 1 {
                            s.concurrencyViolation = true
                        }
                    }
                    await Task.yield()
                    let shouldSucceed = handlerLock.withLock { s -> Bool in
                        s.activeByTarget[target] = max(0, (s.activeByTarget[target] ?? 1) - 1)
                        return !s.rng.nextBool(probabilityPercent: s.failRatePercent)
                    }
                    return shouldSucceed
                }
            }

            let handlers = DerivedProjectionRefresher.Handlers(
                publishAutoFillSnapshot: makeHandler(for: .autofillSnapshot),
                publishSSHIdentities: makeHandler(for: .sshIdentities),
                publishOSCredentialStore: makeHandler(for: .osCredentialStore)
            )

            for _ in 0..<50 {
                let targets: Set<DerivedProjectionTarget> = rng.nextBool(probabilityPercent: 60)
                    ? DerivedProjectionTarget.all
                    : [.autofillSnapshot]

                await withTaskGroup(of: Void.self) { group in
                    for _ in 0..<3 {
                        group.addTask {
                            await refresher.refresh(targets: targets, handlers: handlers)
                        }
                    }
                }
            }

            handlerLock.withLock { $0.failRatePercent = 0 }
            await refresher.refresh(targets: [], handlers: handlers)

            let remaining = await refresher.pendingDirtyTargets()
            #expect(remaining.isEmpty, "Seed \(seed): failed to self-heal remaining targets \(remaining)")

            let violated = handlerLock.withLock { $0.concurrencyViolation }
            #expect(!violated, "Seed \(seed): DerivedProjectionRefresher violated single-flight exclusion")
        }
    }

    // MARK: - DST-1: AccountSessionActor Priority Preemption & Cancellable Waiters

    @Test("DST-1: AccountSessionActor enforces .signOut > .lock > .normal priority, preempts active .normal on .lock, and cancels queued waiters without leaking continuations")
    func accountSessionActorPriorityPreemptionAndWaiterCancellationDST() async throws {
        // Part A: Deterministic priority ordering (.signOut > .lock > .normal) with strict FIFO per tier.
        do {
            let actor = AccountSessionActor(accountID: "acct-prio")
            let blockerEntered = AsyncStream<Void>.makeStream()
            let blockerRelease = AsyncStream<Void>.makeStream()
            let order = OSAllocatedUnfairLock<[String]>(initialState: [])

            let blockerTask = Task {
                await actor.runSerializedNonThrowingTransition(priority: .lock) { _ in
                    order.withLock { $0.append("blocker") }
                    blockerEntered.continuation.yield()
                    for await _ in blockerRelease.stream { break }
                }
            }
            for await _ in blockerEntered.stream { break }

            let specs: [(label: String, priority: AccountSessionActor.TransitionPriority)] = [
                ("normal-1", .normal),
                ("lock-1", .lock),
                ("normal-2", .normal),
                ("signOut-1", .signOut),
                ("lock-2", .lock),
                ("signOut-2", .signOut),
                ("normal-3", .normal),
            ]

            var tasks: [Task<Void, Error>] = []
            for (index, spec) in specs.enumerated() {
                let task = Task {
                    try await actor.runSerializedTransition(priority: spec.priority) { _ in
                        order.withLock { $0.append(spec.label) }
                    }
                }
                tasks.append(task)
                // Wait until this waiter is deterministically enqueued so sequence order matches `specs`.
                let expectedQueued = index + 1
                for _ in 0..<200 {
                    if await actor.debugWaiterCounts().queued >= expectedQueued { break }
                    await Task.yield()
                }
            }

            let queuedCounts = await actor.debugWaiterCounts()
            #expect(queuedCounts.queued == specs.count)

            blockerRelease.continuation.yield()
            blockerRelease.continuation.finish()
            await blockerTask.value
            for task in tasks {
                try await task.value
            }

            let observed = order.withLock { $0 }
            #expect(observed == [
                "blocker",
                "signOut-1", "signOut-2",
                "lock-1", "lock-2",
                "normal-1", "normal-2", "normal-3",
            ])
            let finalCounts = await actor.debugWaiterCounts()
            #expect(finalCounts.queued == 0)
            #expect(finalCounts.pending == 0)
            #expect(finalCounts.preCancelled == 0)
        }

        // Part B: Active cancellable .normal transition is immediately preempted when .lock arrives,
        // automatically rolling back .unlocking state and any transient lease.
        do {
            let actor = AccountSessionActor(accountID: "acct-preempt", initialState: .locked)
            let entered = AsyncStream<Void>.makeStream()
            let clock = ContinuousClock()

            let slowUnlock = Task {
                try await actor.runSerializedTransition(priority: .normal) { _ in
                    let unlockEpoch = await actor.setState(.unlocking)
                    let transientLease = AccountSessionLease(
                        accountID: "acct-preempt",
                        sessionID: UUID(),
                        generation: 1
                    )
                    try await actor.installLease(transientLease, epoch: unlockEpoch)
                    entered.continuation.yield()
                    try await Task.sleep(for: .seconds(30))
                    _ = await actor.setState(.unlocked)
                }
            }
            for await _ in entered.stream { break }
            #expect(actor.currentLeaseSync() != nil)

            let start = clock.now
            await actor.runSerializedNonThrowingTransition(priority: .lock) { epoch in
                await actor.revokeLease(epoch: epoch)
                _ = await actor.setState(.locked)
            }
            let elapsed = start.duration(to: clock.now)

            await #expect(throws: CancellationError.self) {
                try await slowUnlock.value
            }
            #expect(elapsed < .seconds(2), "Preemption must cancel active .normal immediately instead of waiting")
            #expect(await actor.currentState() == .locked)
            #expect(actor.currentLeaseSync() == nil)
            let counts = await actor.debugWaiterCounts()
            #expect(counts.queued == 0 && counts.pending == 0 && counts.preCancelled == 0)
        }

        // Part C: Multi-seed randomized cancellation of queued .normal waiters while blocker is held.
        for seed: UInt64 in [0xD571_0001, 0xD571_0002, 0xD571_0003] {
            var rng = DeterministicRNG(seed: seed)
            let actor = AccountSessionActor(accountID: "acct-cancel-\(seed)")
            let entered = AsyncStream<Void>.makeStream()
            let release = AsyncStream<Void>.makeStream()

            let blocker = Task {
                await actor.runSerializedNonThrowingTransition(priority: .lock) { _ in
                    entered.continuation.yield()
                    for await _ in release.stream { break }
                }
            }
            for await _ in entered.stream { break }

            let totalWaiters = 16
            var cancelIndices = Set<Int>()
            var waiterTasks: [Task<Int, Error>] = []
            for idx in 0..<totalWaiters {
                if rng.nextBool(probabilityPercent: 60) {
                    cancelIndices.insert(idx)
                }
                let task = Task<Int, Error> {
                    try await actor.runSerializedTransition(priority: .normal) { _ in
                        idx
                    }
                }
                waiterTasks.append(task)
            }

            // Wait until all waiters are queued behind the blocker.
            for _ in 0..<400 {
                if await actor.debugWaiterCounts().queued == totalWaiters { break }
                await Task.yield()
            }

            // Cancel selected waiters while blocker is STILL held: each must fail immediately.
            for idx in cancelIndices {
                waiterTasks[idx].cancel()
            }
            for idx in cancelIndices {
                await #expect(throws: CancellationError.self) {
                    _ = try await waiterTasks[idx].value
                }
            }

            // Blocker is still holding the slot; release it and verify survivors complete cleanly.
            release.continuation.yield()
            release.continuation.finish()
            await blocker.value

            var completed: [Int] = []
            for idx in 0..<totalWaiters where !cancelIndices.contains(idx) {
                completed.append(try await waiterTasks[idx].value)
            }
            #expect(completed.count == totalWaiters - cancelIndices.count)

            let counts = await actor.debugWaiterCounts()
            #expect(counts.queued == 0, "Seed \(seed): leaked queued waiters")
            #expect(counts.pending == 0, "Seed \(seed): leaked pending waiter IDs")
            #expect(counts.preCancelled == 0, "Seed \(seed): leaked preCancelled waiter IDs")
        }
    }

    // MARK: - DST-2: Randomized signOut(A) vs Concurrent signIn(A) Eviction Race

    @Test("DST-2: Randomized signOut(A) vs concurrent signIn(A) preserves single live AccountSessionActor, zero evicted-actor execution, and consistent final state")
    func signOutVsSignInEvictionRaceDST() async throws {
        // Part A: High-frequency randomized registry simulation across deterministic seeds.
        for seed: UInt64 in [0xD572_0001, 0xD572_0002, 0xD572_0003, 0xD572_0004] {
            var rng = DeterministicRNG(seed: seed)
            let registry = AccountSessionRegistry()
            let accountID = "acct-evict-\(seed)"

            struct Oracle: Sendable {
                var activeTransitions: Int = 0
                var maxConcurrentTransitions: Int = 0
                var evictedExecutions: Int = 0
            }
            let oracle = OSAllocatedUnfairLock(initialState: Oracle())

            for round in 0..<40 {
                let signInFirst = rng.nextBool(probabilityPercent: 50)
                let yieldCountA = rng.nextInt(upperBound: 4)
                let yieldCountB = rng.nextInt(upperBound: 4)

                func runSignIn() async {
                    _ = try? await registry.withEngine(for: accountID, createIfMissing: true) { engine in
                        try await engine.sessionActor.runSerializedTransition(priority: .normal) { _ in
                            let currentRegistered = registry.existingEngine(for: accountID)
                            oracle.withLock { o in
                                o.activeTransitions += 1
                                o.maxConcurrentTransitions = max(o.maxConcurrentTransitions, o.activeTransitions)
                                if currentRegistered !== engine {
                                    o.evictedExecutions += 1
                                }
                            }
                            defer { oracle.withLock { $0.activeTransitions -= 1 } }

                            let epoch = await engine.sessionActor.setState(.unlocking)
                            for _ in 0..<yieldCountA { await Task.yield() }
                            try Task.checkCancellation()
                            let lease = AccountSessionLease(
                                accountID: accountID,
                                sessionID: UUID(),
                                generation: UInt64(round + 1)
                            )
                            try await engine.sessionActor.installLease(lease, epoch: epoch)
                            _ = await engine.sessionActor.setState(.unlocked)
                        }
                    }
                }

                func runSignOut() async {
                    _ = try? await registry.withEngine(for: accountID, createIfMissing: true) { engine in
                        try await engine.sessionActor.runSerializedTransition(priority: .signOut, cancellable: false) { epoch in
                            let currentRegistered = registry.existingEngine(for: accountID)
                            oracle.withLock { o in
                                o.activeTransitions += 1
                                o.maxConcurrentTransitions = max(o.maxConcurrentTransitions, o.activeTransitions)
                                if currentRegistered !== engine {
                                    o.evictedExecutions += 1
                                }
                            }
                            defer { oracle.withLock { $0.activeTransitions -= 1 } }

                            await engine.sessionActor.revokeLease(epoch: epoch)
                            _ = await engine.sessionActor.setState(.locking)
                            for _ in 0..<yieldCountB { await Task.yield() }
                            _ = await engine.sessionActor.setState(.signedOut)
                        }
                    }
                }

                await withTaskGroup(of: Void.self) { group in
                    if signInFirst {
                        group.addTask { await runSignIn() }
                        group.addTask { await runSignOut() }
                    } else {
                        group.addTask { await runSignOut() }
                        group.addTask { await runSignIn() }
                    }
                }

                // Invariant check after each race settles:
                if let liveEngine = registry.existingEngine(for: accountID) {
                    let liveState = await liveEngine.sessionActor.currentState()
                    #expect(liveState == .unlocked, "Seed \(seed) round \(round): retained idle engine must be unlocked, got \(liveState)")
                    #expect(liveEngine.sessionActor.currentLeaseSync() != nil)
                } else {
                    // Evicted cleanly: must have zero lingering entries.
                    #expect(registry.entryGeneration(for: accountID) == nil)
                }
            }

            let stats = oracle.withLock { $0 }
            #expect(stats.maxConcurrentTransitions == 1, "Seed \(seed): concurrent transitions overlapped on \(accountID)")
            #expect(stats.evictedExecutions == 0, "Seed \(seed): transition executed on an evicted AccountSessionActor")
        }

        // Part B: End-to-end VaultContainer signOut(A) vs concurrent signIn(A) consistency.
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "dst2-evict@example.test",
            password: "DST2EvictionPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let request = LoginRequest(
            serverURL: harness.server.baseURLString,
            email: fixture.email,
            password: fixture.password
        )

        var rng = DeterministicRNG(seed: 0xD572_BEEF)
        for round in 0..<8 {
            guard case .authenticated(let info) = try await harness.container.signIn(request) else {
                Issue.record("Round \(round): initial signIn failed")
                return
            }
            let accountID = info.id
            let staggerMs = rng.nextInt(upperBound: 6)

            let signOutTask = Task {
                try? await harness.container.signOut(accountID: accountID)
            }
            if staggerMs > 0 {
                try await Task.sleep(for: .milliseconds(staggerMs))
            }
            let signInTask = Task {
                try? await harness.container.signIn(request)
            }

            await signOutTask.value
            _ = await signInTask.value

            let isUnlocked = await harness.container.isAccountUnlocked(accountID: accountID)
            let dbSession = try await harness.database.session(accountID: accountID)
            let authLease = await harness.container.authMiddleware.currentLease(accountID: accountID)
            let shadowLease = harness.container.currentLeaseSync(for: accountID)

            if isUnlocked {
                let lease = try #require(shadowLease, "Round \(round): unlocked account must have active shadow lease")
                #expect(dbSession?.sessionID == lease.sessionID)
                #expect(authLease?.matches(lease) == true)
                #expect(harness.container.hasAccountRuntime(accountID: accountID) == true)
                #expect(await harness.container.sessionActor(for: accountID).currentState() == .unlocked)
            } else {
                #expect(shadowLease == nil, "Round \(round): signed-out account must have nil shadow lease")
                #expect(authLease == nil, "Round \(round): signed-out account must have nil authMiddleware lease")
                #expect(dbSession == nil, "Round \(round): signed-out account must have nil DB session")
                #expect(harness.container.hasAccountRuntime(accountID: accountID) == false)
                await #expect(throws: VaultCoreError.locked) {
                    _ = try await harness.container.activeLease(for: accountID)
                }
            }
        }
    }

    // MARK: - DST-3: Randomized lockAll() vs Concurrent Brand-New Account signIn(C) Barrier

    @Test("DST-3: Randomized lockAll() vs concurrent brand-new account signIn(C) maintains zero split-brain across sessionActor, keyring, and authMiddleware")
    func lockAllVsConcurrentNewAccountSignInBarrierDST() async throws {
        // Part A: Cancellable barrier wait verification on AccountSessionRegistry.
        do {
            let registry = AccountSessionRegistry()
            let pinned = registry.beginLockAll(additionalAccountIDs: ["acct-a"])
            let waiterTask = Task {
                try await registry.waitUntilLockAllIdle()
            }
            for _ in 0..<200 {
                if registry.debugSnapshot().barrierWaiters == 1 { break }
                await Task.yield()
            }
            waiterTask.cancel()
            await #expect(throws: CancellationError.self) {
                try await waiterTask.value
            }
            #expect(registry.debugSnapshot().barrierWaiters == 0)
            registry.endLockAll(pinned: pinned)
            #expect(registry.debugSnapshot().lockAllDepth == 0)
        }

        // Part B: End-to-end VaultContainer barrier races across deterministic seeds.
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixtureA = try harness.server.addAccount(
            email: "dst3-alice@example.test",
            password: "DST3AlicePassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let fixtureB = try harness.server.addAccount(
            email: "dst3-bob@example.test",
            password: "DST3BobPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let reqA = LoginRequest(serverURL: harness.server.baseURLString, email: fixtureA.email, password: fixtureA.password)
        let reqB = LoginRequest(serverURL: harness.server.baseURLString, email: fixtureB.email, password: fixtureB.password)

        guard case .authenticated(let infoA) = try await harness.container.signIn(reqA),
              case .authenticated(let infoB) = try await harness.container.signIn(reqB) else {
            Issue.record("Expected initial accounts A and B to authenticate")
            return
        }

        var rng = DeterministicRNG(seed: 0xD573_CAFE)
        for round in 0..<8 {
            // Ensure A and B are unlocked before each race.
            if !(await harness.container.isAccountUnlocked(accountID: infoA.id)) {
                _ = try await harness.container.unlockWithMasterPassword(accountID: infoA.id, password: fixtureA.password)
            }
            if !(await harness.container.isAccountUnlocked(accountID: infoB.id)) {
                _ = try await harness.container.unlockWithMasterPassword(accountID: infoB.id, password: fixtureB.password)
            }

            // Brand-new account C never seen before by sessionRegistry or database.
            let fixtureC = try harness.server.addAccount(
                email: "dst3-charlie-\(round)@example.test",
                password: "DST3CharliePassword!\(round)",
                kdfParameters: .pbkdf2(iterations: 5_000)
            )
            let reqC = LoginRequest(serverURL: harness.server.baseURLString, email: fixtureC.email, password: fixtureC.password)

            let lockFirst = rng.nextBool(probabilityPercent: 50)
            let staggerMs = rng.nextInt(upperBound: 10)

            let lockTask: Task<LockResult, Never>
            let signInCTask: Task<LoginOutcome?, Never>

            if lockFirst {
                lockTask = Task { await harness.container.lockAll() }
                if staggerMs > 0 { try await Task.sleep(for: .milliseconds(staggerMs)) }
                signInCTask = Task { try? await harness.container.signIn(reqC) }
            } else {
                signInCTask = Task { try? await harness.container.signIn(reqC) }
                if staggerMs > 0 { try await Task.sleep(for: .milliseconds(staggerMs)) }
                lockTask = Task { await harness.container.lockAll() }
            }

            _ = await lockTask.value
            let outcomeC = await signInCTask.value

            // A and B must ALWAYS be locked with zero split-brain.
            for id in [infoA.id, infoB.id] {
                #expect(await harness.container.isAccountUnlocked(accountID: id) == false)
                #expect(harness.container.currentLeaseSync(for: id) == nil)
                #expect(await harness.container.authMiddleware.currentLease(accountID: id) == nil)
                #expect(await harness.container.sessionActor(for: id).currentState() == .locked)
            }

            // Inspect C (whether it authenticated or was locked/preempted).
            let cID: String?
            if case .authenticated(let infoC) = outcomeC {
                cID = infoC.id
            } else {
                let allSessions = (try? await harness.database.allSessions()) ?? []
                cID = allSessions.first(where: { $0.accountID != infoA.id && $0.accountID != infoB.id })?.accountID
            }

            if let cID {
                let cUnlocked = await harness.container.isAccountUnlocked(accountID: cID)
                let cKeyringGen = await harness.keyring.generation(for: cID)
                let cShadowLease = harness.container.currentLeaseSync(for: cID)
                let cAuthLease = await harness.container.authMiddleware.currentLease(accountID: cID)
                let cState = await harness.container.sessionActor(for: cID).currentState()
                let cSession = try await harness.database.session(accountID: cID)

                if cUnlocked {
                    let lease = try #require(cShadowLease, "Round \(round): unlocked C must have shadow lease")
                    #expect(cState == .unlocked, "Round \(round): split-brain sessionActor state \(cState)")
                    #expect(cKeyringGen == lease.generation, "Round \(round): keyring generation mismatch")
                    #expect(cAuthLease?.matches(lease) == true, "Round \(round): split-brain authMiddleware lease")
                    #expect(cSession?.sessionID == lease.sessionID, "Round \(round): DB session mismatch")
                } else {
                    #expect(cKeyringGen == nil, "Round \(round): locked C must have nil keyring generation")
                    #expect(cShadowLease == nil, "Round \(round): locked C must have nil shadow lease")
                    #expect(cAuthLease == nil, "Round \(round): locked C must have nil authMiddleware lease")
                    if cSession != nil {
                        #expect(cState == .locked, "Round \(round): persisted locked C must be in .locked state")
                    }
                }
                // Clean up C before next round.
                if cSession != nil {
                    try await harness.container.signOut(accountID: cID)
                }
            }

            let regSnap = harness.container.sessionRegistry.debugSnapshot()
            #expect(regSnap.lockAllDepth == 0)
            #expect(regSnap.barrierWaiters == 0)
        }
    }

    // MARK: - DST-4: Lease Non-Resurrection & AccountSessionLease Identity (issuedAt Ignored)

    @Test("DST-4: Concurrent lock() + reads/writes never resurrect a revoked lease, and AccountSessionLease identity ignores issuedAt without wiping InMemoryVaultIndex")
    func leaseNonResurrectionAndIdentityEqualityDST() async throws {
        // Part A: Explicit Equatable & Hashable ignoring observational `issuedAt`.
        let sharedSessionID = UUID()
        let leaseEarly = AccountSessionLease(
            accountID: "acct-identity",
            sessionID: sharedSessionID,
            generation: 7,
            issuedAt: Date(timeIntervalSince1970: 1_000)
        )
        let leaseLate = AccountSessionLease(
            accountID: "acct-identity",
            sessionID: sharedSessionID,
            generation: 7,
            issuedAt: Date(timeIntervalSince1970: 9_999)
        )
        let leaseNextGen = AccountSessionLease(
            accountID: "acct-identity",
            sessionID: sharedSessionID,
            generation: 8,
            issuedAt: Date(timeIntervalSince1970: 1_000)
        )
        #expect(leaseEarly == leaseLate)
        #expect(leaseEarly.matches(leaseLate))
        #expect(leaseEarly.hashValue == leaseLate.hashValue)
        #expect(Set([leaseEarly, leaseLate]).count == 1)
        #expect(leaseEarly != leaseNextGen)
        #expect(Set([leaseEarly, leaseNextGen]).count == 2)

        // Verify AccountEngine preserves InMemoryVaultIndex when checked against an equal lease with a different issuedAt.
        let standaloneEngine = AccountEngine(accountID: "acct-identity")
        let unlockEpoch = await standaloneEngine.sessionActor.setState(.unlocking)
        try await standaloneEngine.sessionActor.installLease(leaseEarly, epoch: unlockEpoch)
        _ = await standaloneEngine.sessionActor.setState(.unlocked)
        #expect(standaloneEngine.sessionActor.matchesActiveLease(leaseLate) == true)

        let emptyMeta = VaultContainer.SnapshotMetadataCache(folders: [], organizations: [], collections: [])
        try await standaloneEngine.installMemoryIndex(
            InMemoryVaultIndex(),
            sourceRevision: 1,
            metadata: emptyMeta,
            lease: leaseLate,
            didFullBuild: true
        )
        #expect(await standaloneEngine.hasLoadedInMemoryIndex() == true)
        #expect(await standaloneEngine.currentFullIndexSyncCount() == 1)

        // Verify stale epoch or locked state rejects installLease.
        await #expect(throws: VaultCoreError.locked) {
            try await standaloneEngine.sessionActor.installLease(leaseNextGen, epoch: unlockEpoch)
        }
        _ = await standaloneEngine.sessionActor.setState(.locked)
        #expect(standaloneEngine.sessionActor.currentLeaseSync() == nil)
        let lockedEpoch = await standaloneEngine.sessionActor.currentEpoch()
        await #expect(throws: VaultCoreError.locked) {
            try await standaloneEngine.sessionActor.installLease(leaseNextGen, epoch: lockedEpoch)
        }
        #expect(standaloneEngine.sessionActor.currentLeaseSync() == nil)

        // Part B: Concurrent lock() vs read/write storm never resurrects a revoked lease.
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "dst4-lease@example.test",
            password: "DST4LeasePassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let info) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: fixture.email, password: fixture.password)
        ) else {
            Issue.record("Expected authenticated sign-in")
            return
        }
        _ = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .login,
                name: "DST-4 Lease Canary",
                login: PlaintextLogin(username: "canary", password: "secret")
            )
        )

        var rng = DeterministicRNG(seed: 0xD574_1EA5)
        for round in 0..<6 {
            if !(await harness.container.isAccountUnlocked(accountID: info.id)) {
                _ = try await harness.container.unlockWithMasterPassword(accountID: info.id, password: fixture.password)
            }
            _ = try await harness.container.vaultOverview(accountID: info.id)
            #expect(await harness.container.hasLoadedInMemoryIndex(accountID: info.id) == true)

            let lockDelayMs = rng.nextInt(upperBound: 4)
            await withTaskGroup(of: Void.self) { group in
                // Concurrent readers and writers attempting activeLease(for:) around lock().
                for op in 0..<12 {
                    group.addTask {
                        switch op % 4 {
                        case 0:
                            _ = try? await harness.container.activeLease(for: info.id)
                        case 1:
                            _ = try? await harness.container.vaultOverview(accountID: info.id)
                        case 2:
                            _ = try? await harness.container.querySummaries(
                                accountID: info.id,
                                request: SummaryQueryRequest(scope: .active, searchQuery: "Canary")
                            )
                        default:
                            _ = try? await harness.container.createCipher(
                                accountID: info.id,
                                draft: CipherCreateInput(
                                    type: .login,
                                    name: "Race \(round)-\(op)",
                                    login: PlaintextLogin(username: "u", password: "p")
                                )
                            )
                        }
                    }
                }
                group.addTask {
                    if lockDelayMs > 0 {
                        try? await Task.sleep(for: .milliseconds(lockDelayMs))
                    }
                    _ = await harness.container.lock(accountID: info.id)
                }
            }

            // Once lock() and concurrent readers/writers settle, lease MUST remain strictly revoked.
            #expect(await harness.container.isAccountUnlocked(accountID: info.id) == false)
            #expect(harness.container.currentLeaseSync(for: info.id) == nil, "Round \(round): lease was resurrected!")
            #expect(await harness.container.authMiddleware.currentLease(accountID: info.id) == nil, "Round \(round): authMiddleware grant resurrected!")
            #expect(await harness.container.hasLoadedInMemoryIndex(accountID: info.id) == false, "Round \(round): in-memory index resurrected!")
            await #expect(throws: VaultCoreError.locked) {
                _ = try await harness.container.activeLease(for: info.id)
            }
        }
    }

    // MARK: - DST-5: Multi-Account WAL Reader Isolation Under Heavy Writer

    @Test("DST-5: Account B completes 50 concurrent WAL reads via SQLiteReadPool while Account A holds a paused BEGIN IMMEDIATE write transaction, and cancelled pool waiters never leak")
    func multiAccountWALReaderIsolationUnderHeavyWriterDST() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("dst5-wal-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let key = Data(repeating: 0x55, count: 32)
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("dst5.sqlite"),
            passphrase: key,
            mode: .readWrite
        )

        let acctA = AccountRow(id: "acct-a", email: "alice@example.test", encPrivateKey: "2.a|a|a")
        let acctB = AccountRow(id: "acct-b", email: "bob@example.test", encPrivateKey: "2.b|b|b")
        try await db.upsertAccounts([acctA, acctB])

        let initialCiphersA = (0..<5).map { idx in
            CipherRow(
                id: "a-init-\(idx)",
                accountID: acctA.id,
                type: CipherType.login.rawValue,
                revisionDate: String(format: "2026-12-15T01:00:%02d.0000001Z", idx),
                creationDate: "2026-12-15T00:00:00Z",
                encName: "2.a\(idx)|iv|mac",
                encBlob: "{\"login\":{}}"
            )
        }
        let initialCiphersB = (0..<12).map { idx in
            CipherRow(
                id: "b-init-\(idx)",
                accountID: acctB.id,
                type: CipherType.login.rawValue,
                revisionDate: String(format: "2026-12-15T02:00:%02d.0000001Z", idx),
                creationDate: "2026-12-15T00:00:00Z",
                encName: "2.b\(idx)|iv|mac",
                encBlob: "{\"login\":{}}"
            )
        }
        try await db.upsertCiphers(initialCiphersA + initialCiphersB)
        try await db.upsertFolders([
            FolderRow(id: "fb-1", accountID: acctB.id, encName: "2.fb1|iv|mac", revisionDate: "2026-12-15T02:10:00Z")
        ])

        let poolInitial = try #require(db.debugReadPoolSnapshot())
        #expect(poolInitial.maxReaders >= 2)
        #expect(poolInitial.idle == poolInitial.maxReaders)
        #expect(poolInitial.checkedOut == 0)

        // Part A: Account A holds a paused BEGIN IMMEDIATE transaction on the dedicated writerQueue
        // while Account B executes 50 concurrent reads via SQLiteReadPool BEFORE Account A releases.
        let writerEntered = AsyncStream<Void>.makeStream()
        let releaseWriter = DispatchSemaphore(value: 0)
        let writerReleasedFlag = OSAllocatedUnfairLock(initialState: false)

        let writerTask = Task {
            try await db.inTransaction { isolatedDB in
                let pendingCipher = CipherRow(
                    id: "a-uncommitted",
                    accountID: acctA.id,
                    type: CipherType.login.rawValue,
                    revisionDate: "2026-12-15T05:00:00.0000007Z",
                    creationDate: "2026-12-15T05:00:00Z",
                    encName: "2.pending|iv|mac",
                    encBlob: "{\"login\":{}}"
                )
                try isolatedDB.upsertCiphersInCurrentTransaction([pendingCipher])
                // Writer's own isolated read inside inTransaction MUST see its uncommitted row.
                let sawOwnWrite = try isolatedDB.cipher(id: "a-uncommitted", accountID: acctA.id) != nil
                precondition(sawOwnWrite, "Writer transaction must observe read-your-own-writes")

                writerEntered.continuation.yield()
                // Blocks ONLY `writerQueue` (non-cooperative DispatchSerialQueue), never Swift's cooperative pool.
                releaseWriter.wait()
            }
        }
        for await _ in writerEntered.stream { break }

        // Execute 50 concurrent reads for Account B (plus snapshot isolation checks on Account A)
        // while Account A is STILL paused inside `BEGIN IMMEDIATE`.
        let completedBeforeWriterRelease = try await withThrowingTaskGroup(of: Bool.self, returning: Int.self) { group in
            for idx in 0..<50 {
                group.addTask {
                    switch idx % 5 {
                    case 0:
                        let rows = try await db.ciphers(accountID: acctB.id, scope: .active)
                        #expect(rows.count == 12)
                        #expect(rows.first?.id == "b-init-11")
                    case 1:
                        let acct = try await db.account(id: acctB.id)
                        #expect(acct?.email == "bob@example.test")
                    case 2:
                        let snapshot = try await db.snapshotBase(accountID: acctB.id, date: Date(timeIntervalSince1970: 1_700_000_000))
                        #expect(snapshot.ciphers.count == 12)
                    case 3:
                        let exportSnap = try await db.loadPersonalExportSnapshot(accountID: acctB.id)
                        #expect(exportSnap.activePersonalCipherRows.count == 12)
                        #expect(exportSnap.folderRows.count == 1)
                    default:
                        // Concurrent WAL read on Account A must see ONLY committed rows (never `a-uncommitted`).
                        let rowsA = try await db.ciphers(accountID: acctA.id, scope: .active)
                        #expect(rowsA.count == 5)
                        #expect(!rowsA.contains(where: { $0.id == "a-uncommitted" }))
                    }
                    return !writerReleasedFlag.withLock { $0 }
                }
            }
            var count = 0
            for try await wasBeforeRelease in group {
                #expect(wasBeforeRelease, "Read must complete BEFORE Account A releases the write barrier")
                count += 1
            }
            return count
        }
        #expect(completedBeforeWriterRelease == 50)

        // Now release Account A's writer barrier and verify the committed row becomes visible.
        writerReleasedFlag.withLock { $0 = true }
        releaseWriter.signal()
        try await writerTask.value

        let postCommitA = try await db.ciphers(accountID: acctA.id, scope: .active)
        #expect(postCommitA.count == 6)
        #expect(postCommitA.first?.id == "a-uncommitted")

        // Part B: Cancellable waiters in SQLiteReadPool when all `maxReaders` slots are occupied.
        let holderRelease = DispatchSemaphore(value: 0)
        let holdersEntered = OSAllocatedUnfairLock(initialState: 0)
        var holderTasks: [Task<Void, Error>] = []
        for _ in 0..<poolInitial.maxReaders {
            holderTasks.append(Task {
                try await db.debugWithReader { _ in
                    holdersEntered.withLock { $0 += 1 }
                    holderRelease.wait()
                }
            })
        }
        for _ in 0..<400 {
            if holdersEntered.withLock({ $0 }) == poolInitial.maxReaders { break }
            try await Task.sleep(for: .milliseconds(2))
        }
        #expect(holdersEntered.withLock { $0 } == poolInitial.maxReaders)

        var rng = DeterministicRNG(seed: 0xD575_CA4C)
        let queuedCount = 12
        var cancelIndices = Set<Int>()
        var queuedTasks: [Task<Int, Error>] = []
        for idx in 0..<queuedCount {
            if rng.nextBool(probabilityPercent: 50) {
                cancelIndices.insert(idx)
            }
            queuedTasks.append(Task {
                let rows = try await db.ciphers(accountID: acctB.id, scope: .active)
                return rows.count + idx
            })
        }
        for _ in 0..<400 {
            if (db.debugReadPoolSnapshot()?.waiters ?? 0) == queuedCount { break }
            try await Task.sleep(for: .milliseconds(2))
        }

        for idx in cancelIndices {
            queuedTasks[idx].cancel()
        }
        for idx in cancelIndices {
            await #expect(throws: CancellationError.self) {
                _ = try await queuedTasks[idx].value
            }
        }

        // Release all held reader slots and verify survivors succeed with zero leaked waiter state.
        for _ in 0..<poolInitial.maxReaders {
            holderRelease.signal()
        }
        for task in holderTasks {
            try await task.value
        }
        for idx in 0..<queuedCount where !cancelIndices.contains(idx) {
            let value = try await queuedTasks[idx].value
            #expect(value == 12 + idx)
        }

        let poolFinal = try #require(db.debugReadPoolSnapshot())
        #expect(poolFinal.idle == poolFinal.maxReaders)
        #expect(poolFinal.checkedOut == 0)
        #expect(poolFinal.waiters == 0)
        #expect(poolFinal.pendingWaiters == 0)
        #expect(poolFinal.cancelledWaiters == 0)
        #expect(poolFinal.isSuspended == false)

        try await db.suspendAndClose()
    }

    // MARK: - DST-6: Background suspendAndClose() Drain & Reopen Under Active Readers & Writers

    @Test("DST-6: suspendAndClose() under active readers and writers cleanly drains, closes 100% of handles, rejects new reads/writes, and reopen() restores full concurrency")
    func backgroundSuspendDrainAndReopenUnderLoadDST() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("dst6-suspend-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let key = Data(repeating: 0x66, count: 32)
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("dst6.sqlite"),
            passphrase: key,
            mode: .readWrite
        )

        try await db.upsertAccounts([
            AccountRow(id: "acct-a", email: "a@example.test"),
            AccountRow(id: "acct-b", email: "b@example.test"),
        ])
        try await db.upsertCiphers([
            CipherRow(
                id: "seed-a",
                accountID: "acct-a",
                type: CipherType.login.rawValue,
                revisionDate: "2026-12-15T01:00:00Z",
                creationDate: "2026-12-15T01:00:00Z",
                encName: "2.a|a|a",
                encBlob: "{\"login\":{}}"
            ),
            CipherRow(
                id: "seed-b",
                accountID: "acct-b",
                type: CipherType.login.rawValue,
                revisionDate: "2026-12-15T01:00:00Z",
                creationDate: "2026-12-15T01:00:00Z",
                encName: "2.b|b|b",
                encBlob: "{\"login\":{}}"
            ),
        ])

        let maxReaders = try #require(db.debugReadPoolSnapshot()?.maxReaders)

        // Part A: Deterministic drain while every reader slot is checked out AND waiters are queued.
        do {
            let readerRelease = DispatchSemaphore(value: 0)
            let activeReaders = OSAllocatedUnfairLock(initialState: 0)
            var activeTasks: [Task<Int, Error>] = []
            for _ in 0..<maxReaders {
                activeTasks.append(Task {
                    try await db.debugWithReader { conn in
                        activeReaders.withLock { $0 += 1 }
                        readerRelease.wait()
                        let stmt = try conn.prepare("SELECT count(*) FROM cipher;")
                        _ = try stmt.step()
                        return stmt.int(at: 0) ?? 0
                    }
                })
            }
            for _ in 0..<400 {
                if activeReaders.withLock({ $0 }) == maxReaders { break }
                try await Task.sleep(for: .milliseconds(2))
            }
            #expect(activeReaders.withLock { $0 } == maxReaders)

            var queuedReaderTasks: [Task<[CipherRow], Error>] = []
            for _ in 0..<6 {
                queuedReaderTasks.append(Task {
                    try await db.ciphers(accountID: "acct-b", scope: .active)
                })
            }
            for _ in 0..<400 {
                if (db.debugReadPoolSnapshot()?.waiters ?? 0) == 6 { break }
                try await Task.sleep(for: .milliseconds(2))
            }
            #expect(db.debugReadPoolSnapshot()?.waiters == 6)

            // Initiate suspendAndClose() while all readers are actively checked out and 6 waiters are queued.
            let suspendTask = Task {
                try await db.suspendAndClose()
            }

            // All 6 queued waiters MUST be rejected with `.suspended` even before active readers release!
            for task in queuedReaderTasks {
                await #expect(throws: VaultStorageError.suspended) {
                    _ = try await task.value
                }
            }

            // A brand-new read and a brand-new write arriving mid-drain MUST also be rejected with `.suspended`.
            await #expect(throws: VaultStorageError.suspended) {
                _ = try await db.account(id: "acct-a")
            }
            await #expect(throws: VaultStorageError.suspended) {
                try await db.upsertCiphers([
                    CipherRow(
                        id: "rejected-mid-drain",
                        accountID: "acct-a",
                        type: CipherType.login.rawValue,
                        revisionDate: "2026-12-15T02:00:00Z",
                        creationDate: "2026-12-15T02:00:00Z"
                    )
                ])
            }

            // Release the checked-out readers so drain completes and closes 100% of handles.
            for _ in 0..<maxReaders {
                readerRelease.signal()
            }
            for task in activeTasks {
                let count = try await task.value
                #expect(count == 2)
            }
            try await suspendTask.value

            #expect(await db.isOpen == false)
            let drainedSnap = try #require(db.debugReadPoolSnapshot())
            #expect(drainedSnap.isSuspended == true)
            #expect(drainedSnap.idle == 0)
            #expect(drainedSnap.checkedOut == 0)
            #expect(drainedSnap.waiters == 0)
            #expect(drainedSnap.pendingWaiters == 0)
            #expect(drainedSnap.cancelledWaiters == 0)

            // Post-suspend reads & writes must all fail closed with `.suspended`.
            await #expect(throws: VaultStorageError.suspended) {
                _ = try await db.ciphers(accountID: "acct-a")
            }
            await #expect(throws: VaultStorageError.suspended) {
                _ = try await db.snapshotBase(accountID: "acct-a", date: Date())
            }
            await #expect(throws: VaultStorageError.suspended) {
                _ = try await db.loadPersonalExportSnapshot(accountID: "acct-a")
            }
            await #expect(throws: VaultStorageError.suspended) {
                try await db.inTransaction { _ in 1 }
            }

            // Reopen restores full read/write concurrency and all `maxReaders` connections.
            try await db.reopen(passphrase: key)
            #expect(await db.isOpen == true)
            let reopenedSnap = try #require(db.debugReadPoolSnapshot())
            #expect(reopenedSnap.isSuspended == false)
            #expect(reopenedSnap.idle == maxReaders)
            #expect(reopenedSnap.checkedOut == 0)
            #expect(try await db.ciphers(accountID: "acct-a").map(\.id) == ["seed-a"])
            #expect(try await db.ciphers(accountID: "acct-b").map(\.id) == ["seed-b"])
        }

        // Part B: Multi-seed randomized concurrent reader & writer storm vs suspendAndClose() + reopen().
        for seed: UInt64 in [0xD576_0001, 0xD576_0002, 0xD576_0003] {
            var rng = DeterministicRNG(seed: seed)
            let suspendDelayMs = rng.nextInt(upperBound: 5)
            let committedIDs = OSAllocatedUnfairLock<Set<String>>(initialState: [])

            try await withThrowingTaskGroup(of: Void.self) { group in
                // 16 concurrent reader tasks hammering both accounts.
                for r in 0..<16 {
                    let targetAcct = (r % 2 == 0) ? "acct-a" : "acct-b"
                    group.addTask {
                        for _ in 0..<8 {
                            do {
                                if r % 3 == 0 {
                                    _ = try await db.snapshotBase(accountID: targetAcct, date: Date())
                                } else {
                                    _ = try await db.ciphers(accountID: targetAcct, scope: .active)
                                }
                            } catch VaultStorageError.suspended {
                                return
                            }
                        }
                    }
                }

                // 6 concurrent writer tasks committing rows to both accounts.
                for w in 0..<6 {
                    let targetAcct = (w % 2 == 0) ? "acct-a" : "acct-b"
                    let cid = "storm-\(seed)-\(w)"
                    group.addTask {
                        do {
                            try await db.upsertCiphers([
                                CipherRow(
                                    id: cid,
                                    accountID: targetAcct,
                                    type: CipherType.login.rawValue,
                                    revisionDate: "2026-12-15T03:00:0\(w)Z",
                                    creationDate: "2026-12-15T03:00:00Z",
                                    encName: "2.storm|iv|mac",
                                    encBlob: "{\"login\":{}}"
                                )
                            ])
                            committedIDs.withLock { _ = $0.insert(cid) }
                        } catch VaultStorageError.suspended {
                            // Expected when suspendAndClose() preempts queued/late writes.
                        }
                    }
                }

                // Trigger suspendAndClose() mid-storm.
                group.addTask {
                    if suspendDelayMs > 0 {
                        try await Task.sleep(for: .milliseconds(suspendDelayMs))
                    }
                    try await db.suspendAndClose()
                }

                try await group.waitForAll()
            }

            // Assert 100% drained & closed after storm.
            #expect(await db.isOpen == false)
            let drained = try #require(db.debugReadPoolSnapshot())
            #expect(drained.isSuspended == true)
            #expect(drained.idle == 0)
            #expect(drained.checkedOut == 0)
            #expect(drained.waiters == 0)

            // Reopen and verify every committed write survived WAL checkpoint & reopen intact.
            try await db.reopen(passphrase: key)
            #expect(await db.isOpen == true)
            let live = try #require(db.debugReadPoolSnapshot())
            #expect(live.isSuspended == false)
            #expect(live.idle == maxReaders)
            #expect(live.checkedOut == 0)

            let persistedA = Set(try await db.ciphers(accountID: "acct-a", scope: .active).map(\.id))
            let persistedB = Set(try await db.ciphers(accountID: "acct-b", scope: .active).map(\.id))
            let allPersisted = persistedA.union(persistedB)
            #expect(allPersisted.contains("seed-a"))
            #expect(allPersisted.contains("seed-b"))
            for cid in committedIDs.withLock({ $0 }) {
                #expect(allPersisted.contains(cid), "Seed \(seed): committed cipher \(cid) lost across suspend/reopen")
            }
        }

        try await db.suspendAndClose()
    }
}
