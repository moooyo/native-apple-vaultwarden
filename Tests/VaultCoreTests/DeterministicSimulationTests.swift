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

        let emptyMeta = SnapshotMetadataCache(folders: [], organizations: [], collections: [])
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

    // MARK: - DST-7: AccountMutationLedger vs In-Flight Pull

    @Test("DST-7: In-flight api.sync() vs concurrent create, edit, hard-delete, folder create, and genuine server delete")
    func accountMutationLedgerConcurrentPullDST() async throws {
        actor PausedSyncAPI: VaultSyncAPI {
            private let onSync: @Sendable (String, AccountSessionLease, Bool) async throws -> SyncResponse
            private let onRev: @Sendable () -> RevisionDateResponse
            init(
                onRev: @escaping @Sendable () -> RevisionDateResponse,
                onSync: @escaping @Sendable (String, AccountSessionLease, Bool) async throws -> SyncResponse
            ) {
                self.onRev = onRev
                self.onSync = onSync
            }
            func revisionDate(accountID: String, lease: AccountSessionLease) async throws -> RevisionDateResponse {
                onRev()
            }
            func sync(accountID: String, lease: AccountSessionLease, excludeDomains: Bool) async throws -> SyncResponse {
                try await onSync(accountID, lease, excludeDomains)
            }
        }

        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("dst7-ledger-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("vault.sqlite"),
            passphrase: Data(repeating: 0x71, count: 32),
            mode: .readWrite
        )
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let wrapKey = try SymmetricCryptoKey.random()
        defer { wrapKey.erase() }
        let protectedUserKey = try SymmetricCrypto.encrypt(try userKey.withLiveCombinedBytes { Data($0) }, using: wrapKey)

        let accountID = "acct-dst7"
        let lease = AccountSessionLease(accountID: accountID, sessionID: UUID(), generation: 1)
        try await keyring.unlock(accountID: accountID, userKey: userKey)
        try await db.upsertAccount(AccountRow(id: accountID, email: "dst7@example.com", encUserKey: protectedUserKey.stringValue))
        try await db.upsertSession(AccountSessionRow(accountID: accountID, sessionID: lease.sessionID))

        let t1 = "2026-12-15T01:01:01.0050001Z"
        let t2 = "2026-12-15T01:01:01.0050002Z"
        let encEditOld = try SymmetricCrypto.encrypt("Old Title", using: userKey)
        let encEditNew = try SymmetricCrypto.encrypt("New Title", using: userKey)
        let encHardDel = try SymmetricCrypto.encrypt("To Delete", using: userKey)
        let encServerDel = try SymmetricCrypto.encrypt("Server Deleted", using: userKey)
        let encNewItem = try SymmetricCrypto.encrypt("Concurrent Created", using: userKey)
        let encNewFolder = try SymmetricCrypto.encrypt("Concurrent Folder", using: userKey)
        let encOldFolder = try SymmetricCrypto.encrypt("Server Deleted Folder", using: userKey)

        @Sendable func makeCipherResponse(id: String, name: EncString, rev: String) throws -> CipherResponse {
            let json = try JSONSerialization.data(withJSONObject: [
                "Id": id,
                "Type": CipherType.login.rawValue,
                "Name": name.stringValue,
                "RevisionDate": rev,
            ])
            return try BitwardenJSON.decoder().decode(CipherResponse.self, from: json)
        }

        // Seed initial state: c-edit (t1), c-hard-del (t1), c-server-del (t1), f-server-del (t1).
        try await db.upsertFolders([
            FolderRow(id: "f-server-del", accountID: accountID, encName: encOldFolder.stringValue, revisionDate: t1)
        ])
        try await db.upsertCiphers([
            CipherRow(id: "c-edit", accountID: accountID, type: 1, revisionDate: t1, creationDate: t1, encName: encEditOld.stringValue),
            CipherRow(id: "c-hard-del", accountID: accountID, type: 1, revisionDate: t1, creationDate: t1, encName: encHardDel.stringValue),
            CipherRow(id: "c-server-del", accountID: accountID, type: 1, revisionDate: t1, creationDate: t1, encName: encServerDel.stringValue),
        ])

        let pullEntered = AsyncStream<Void>.makeStream()
        let allowPullReturn = AsyncStream<Void>.makeStream()
        let profile = ProfileResponse(id: accountID, email: "dst7@example.com", key: protectedUserKey)

        let api = PausedSyncAPI(
            onRev: { RevisionDateResponse(milliseconds: 1_767_225_600_000) },
            onSync: { _, _, _ in
                pullEntered.continuation.yield()
                for await _ in allowPullReturn.stream { break }
                // Stale pull snapshot:
                // - contains c-edit at t1 (stale vs concurrent local edit at t2)
                // - contains c-hard-del at t1 (must NOT resurrect hard-deleted item)
                // - omits c-new and f-new (concurrent local creates -> must NOT be omission-deleted)
                // - omits c-server-del and f-server-del (untouched -> MUST be genuinely deleted!)
                return SyncResponse(
                    profile: profile,
                    ciphers: [
                        try makeCipherResponse(id: "c-edit", name: encEditOld, rev: t1),
                        try makeCipherResponse(id: "c-hard-del", name: encHardDel, rev: t1),
                    ],
                    folders: []
                )
            }
        )

        let localCommitGate = VaultMutationCoordinator()
        let ledger = AccountMutationLedger()
        let syncEngine = SyncEngine(
            api: api,
            database: db,
            keyring: keyring,
            mutationCoordinator: localCommitGate,
            mutationLedger: ledger,
            publishIdentitiesOnPull: false,
            boundSubject: accountID,
            accountID: accountID
        )

        let pullTask = Task {
            try await syncEngine.syncIfNeeded(accountID: accountID, lease: lease, forceFullSync: true)
        }
        for await _ in pullEntered.stream { break }

        // While api.sync() is paused in flight, commit concurrent create, edit, hard-delete, and folder create.
        try await localCommitGate.run {
            let appliedCiphers = try await db.inTransaction { db in
                let applied = try db.upsertCiphersInCurrentTransaction([
                    CipherRow(id: "c-edit", accountID: accountID, type: 1, revisionDate: t2, creationDate: t1, encName: encEditNew.stringValue),
                    CipherRow(id: "c-new", accountID: accountID, type: 1, revisionDate: t2, creationDate: t2, encName: encNewItem.stringValue),
                ])
                try db.deleteCipher(id: "c-hard-del", accountID: accountID)
                _ = try db.upsertFoldersInCurrentTransaction([
                    FolderRow(id: "f-new", accountID: accountID, encName: encNewFolder.stringValue, revisionDate: t2)
                ])
                return applied
            }
            for row in appliedCiphers {
                ledger.recordCipherUpsert(id: row.id, revisionOrderKey: RevisionTimestamp.orderingKey(row.revisionDate))
            }
            ledger.recordCipherDelete(id: "c-hard-del")
            ledger.recordFolderUpsert(id: "f-new", revisionOrderKey: RevisionTimestamp.orderingKey(t2))
        }

        allowPullReturn.continuation.yield()
        allowPullReturn.continuation.finish()
        let outcome = try await pullTask.value

        // Verify ledger pruned cleanly after endPull.
        let ledgerCounts = ledger.debugCounts()
        #expect(ledgerCounts.activePulls == 0)
        #expect(ledgerCounts.retainedEntries == 0)

        // 1. Concurrent created item & folder MUST NOT be omission-deleted.
        #expect(try await db.cipher(id: "c-new", accountID: accountID) != nil)
        #expect(try await db.folder(id: "f-new", accountID: accountID) != nil)

        // 2. Concurrent hard-deleted item MUST NOT be resurrected.
        #expect(try await db.cipher(id: "c-hard-del", accountID: accountID) == nil)

        // 3. Concurrent newer edit MUST be preserved.
        let edited = try #require(try await db.cipher(id: "c-edit", accountID: accountID))
        #expect(edited.revisionDate == t2)
        #expect(edited.encName == encEditNew.stringValue)

        // 4. Genuine server deletes of untouched items MUST still execute!
        #expect(try await db.cipher(id: "c-server-del", accountID: accountID) == nil)
        #expect(try await db.folder(id: "f-server-del", accountID: accountID) == nil)
        #expect(outcome.deletedCiphers == 1)

        // 5. sync_state.lastRevisionDate MUST remain nil so the follow-up sync converges cleanly.
        let syncState = try await db.syncState(accountID: accountID)
        #expect(syncState?.lastRevisionDate == nil)
        #expect(outcome.revisionDate == nil)

        try await db.suspendAndClose()
    }

    // MARK: - DST-8: Out-of-Order SQL revision_order_key Fence

    @Test("DST-8: Out-of-order concurrent cipher and folder updates reject stale revisions (including 7-digit sub-millisecond) and guard attachments")
    func sqlRevisionOrderKeyFenceDST() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("dst8-revfence-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("vault.sqlite"),
            passphrase: Data(repeating: 0x82, count: 32),
            mode: .readWrite
        )
        let accountID = "acct-dst8"
        try await db.upsertAccount(AccountRow(id: accountID, email: "dst8@example.com"))

        let t1 = "2026-12-15T01:01:01.0050001Z"
        let t2 = "2026-12-15T01:01:01.0050002Z"
        let t2PlusOffset = "2026-12-15T02:01:01.0050002+01:00" // Equal instant to t2

        // Commit newer t2 first with attachment att-new.
        let newerRow = CipherRow(
            id: "c-1",
            accountID: accountID,
            type: CipherType.login.rawValue,
            revisionDate: t2,
            creationDate: t1,
            encName: "2.newer|iv|mac"
        )
        let newerFolder = FolderRow(
            id: "f-1",
            accountID: accountID,
            encName: "2.folder-new|iv|mac",
            revisionDate: t2
        )
        let initialResult = try await db.applySyncBatch(SyncBatch(
            accountID: accountID,
            upsertFolders: [newerFolder],
            upsertCiphers: [newerRow],
            attachmentsByCipherID: [
                "c-1": [AttachmentRow(id: "att-new", accountID: accountID, cipherID: "c-1", fileSize: 128)]
            ]
        ))
        #expect(initialResult.appliedCiphers.count == 1)
        #expect(initialResult.appliedFolders.count == 1)

        // Attempt stale t1 < t2 write with stale attachment att-old — MUST be rejected by SQL WHERE guard!
        let staleRow = CipherRow(
            id: "c-1",
            accountID: accountID,
            type: CipherType.login.rawValue,
            revisionDate: t1,
            creationDate: t1,
            encName: "2.stale|iv|mac"
        )
        let staleFolder = FolderRow(
            id: "f-1",
            accountID: accountID,
            encName: "2.folder-stale|iv|mac",
            revisionDate: t1
        )
        let staleResult = try await db.applySyncBatch(SyncBatch(
            accountID: accountID,
            upsertFolders: [staleFolder],
            upsertCiphers: [staleRow],
            attachmentsByCipherID: [
                "c-1": [AttachmentRow(id: "att-old", accountID: accountID, cipherID: "c-1", fileSize: 64)]
            ]
        ))
        #expect(staleResult.appliedCiphers.isEmpty)
        #expect(staleResult.appliedFolders.isEmpty)

        let storedCipher = try #require(try await db.cipher(id: "c-1", accountID: accountID))
        #expect(storedCipher.revisionDate == t2)
        #expect(storedCipher.encName == "2.newer|iv|mac")
        let storedAttachments = try await db.attachments(accountID: accountID, cipherID: "c-1")
        #expect(storedAttachments.map(\.id) == ["att-new"])
        let storedFolder = try #require(try await db.folder(id: "f-1", accountID: accountID))
        #expect(storedFolder.encName == "2.folder-new|iv|mac")

        // Equal instant (t2PlusOffset == t2) soft-delete (deletedDate changed at same revision_order_key) MUST succeed (`>=`).
        let trashedAtSameRev = CipherRow(
            id: "c-1",
            accountID: accountID,
            type: CipherType.login.rawValue,
            revisionDate: t2PlusOffset,
            creationDate: t1,
            deletedDate: "2026-12-15T01:02:00Z",
            encName: "2.newer|iv|mac"
        )
        let trashApplied = try await db.inTransaction { db in
            try db.upsertCiphersInCurrentTransaction([trashedAtSameRev])
        }
        #expect(trashApplied.count == 1)
        #expect(try await db.cipher(id: "c-1", accountID: accountID)?.deletedDate == "2026-12-15T01:02:00Z")

        // Randomized out-of-order storm: highest revision_order_key must always win.
        var rng = DeterministicRNG(seed: 0xD578_0001)
        var timestamps = (1...25).map { String(format: "2026-12-15T02:00:00.%07dZ", $0) }
        for i in stride(from: timestamps.count - 1, through: 1, by: -1) {
            let j = rng.nextInt(upperBound: i + 1)
            timestamps.swapAt(i, j)
        }
        let targetID = "c-storm"
        for ts in timestamps {
            try await db.upsertCiphers([
                CipherRow(
                    id: targetID,
                    accountID: accountID,
                    type: CipherType.login.rawValue,
                    revisionDate: ts,
                    creationDate: "2026-12-15T01:00:00Z",
                    encName: "2.\(ts)|iv|mac"
                )
            ])
        }
        let winner = try #require(try await db.cipher(id: targetID, accountID: accountID))
        #expect(winner.revisionDate == "2026-12-15T02:00:00.0000025Z")

        try await db.suspendAndClose()
    }

    // MARK: - DST-9: AccountSyncSupervisor Pre-Registration Cancellation & Lock cancelAll Teardown

    @Test("DST-9: AccountSyncSupervisor handles pre-registration cancellation and cancelAll teardown with zero hung continuations")
    func accountSyncSupervisorCancellationAndTeardownDST() async throws {
        let supervisor = AccountSyncSupervisor()
        let gate = VaultMutationCoordinator()
        let lease = AccountSessionLease(accountID: "acct-dst9", sessionID: UUID(), generation: 1)

        // Part A: Immediate & rapid cancellation storm (exercises pre-registration cancellation hole).
        let seeds: [UInt64] = [0xD579_0001, 0xD579_0002, 0xD579_0003]
        for seed in seeds {
            var rng = DeterministicRNG(seed: seed)
            let started = AsyncStream<Void>.makeStream()
            let release = AsyncStream<Void>.makeStream()
            let blockerTask = Task {
                try await supervisor.request(lease: lease, force: false, gate: gate) { _ in
                    started.continuation.yield()
                    for await _ in release.stream { break }
                    try Task.checkCancellation()
                    return SyncOutcome(skippedUnchanged: false)
                }
            }
            for await _ in started.stream { break }

            var cancelledTasks: [Task<SyncOutcome, Error>] = []
            for _ in 0..<24 {
                let immediateCancel = rng.nextBool(probabilityPercent: 50)
                let task = Task {
                    try await supervisor.request(lease: lease, force: true, gate: gate) { _ in
                        SyncOutcome(skippedUnchanged: false)
                    }
                }
                if immediateCancel {
                    task.cancel()
                } else {
                    await Task.yield()
                    task.cancel()
                }
                cancelledTasks.append(task)
            }

            for task in cancelledTasks {
                let result = await task.result
                switch result {
                case .failure(is CancellationError):
                    break
                case .failure(let error):
                    Issue.record("Seed \(seed): unexpected error for cancelled caller: \(error)")
                case .success:
                    // Permissible only if caller somehow completed before cancellation, though blocker was held.
                    Issue.record("Seed \(seed): cancelled queued caller should not succeed while blocker is held")
                }
            }

            release.continuation.yield()
            release.continuation.finish()
            _ = try await blockerTask.value

            let stateAfter = await supervisor.debugState()
            #expect(stateAfter.activeBatches == 0, "Seed \(seed): leaked active batch")
            #expect(stateAfter.queuedCallers == 0, "Seed \(seed): leaked queued caller")
            #expect(stateAfter.pendingRegistration == 0, "Seed \(seed): leaked pending registration")
            #expect(stateAfter.preCancelled == 0, "Seed \(seed): leaked preCancelled entry")
        }

        // Part B: cancelAll(throwing: .locked) aborts active batch + all queued waiters immediately.
        let batchEntered = AsyncStream<Void>.makeStream()
        let batchCancelled = OSAllocatedUnfairLock(initialState: false)
        let activeCaller = Task {
            try await supervisor.request(lease: lease, force: false, gate: gate) { _ in
                batchEntered.continuation.yield()
                do {
                    try await Task.sleep(for: .seconds(30))
                } catch {
                    batchCancelled.withLock { $0 = true }
                    throw error
                }
                return SyncOutcome(skippedUnchanged: false)
            }
        }
        for await _ in batchEntered.stream { break }

        var queuedCallers: [Task<SyncOutcome, Error>] = []
        for _ in 0..<8 {
            queuedCallers.append(Task {
                try await supervisor.request(lease: lease, force: true, gate: gate) { _ in
                    SyncOutcome(skippedUnchanged: false)
                }
            })
        }
        // Let queued callers attach to the pending next-pass batch.
        for _ in 0..<8 { await Task.yield() }

        await supervisor.cancelAll(throwing: VaultCoreError.locked)

        for caller in [activeCaller] + queuedCallers {
            let result = await caller.result
            guard case .failure(let error) = result,
                  let coreError = error as? VaultCoreError,
                  case .locked = coreError else {
                Issue.record("Expected VaultCoreError.locked from cancelAll, got \(result)")
                continue
            }
        }

        // Wait briefly for cancelled inner batch task to observe cancellation.
        for _ in 0..<20 where !batchCancelled.withLock({ $0 }) {
            try await Task.sleep(for: .milliseconds(5))
        }
        #expect(batchCancelled.withLock { $0 } == true)

        let finalState = await supervisor.debugState()
        #expect(finalState.activeBatches == 0)
        #expect(finalState.queuedCallers == 0)
        #expect(finalState.pendingRegistration == 0)
        #expect(finalState.preCancelled == 0)
    }

    // MARK: - DST-10: Incremental InMemoryVaultIndex Differential Oracle

    @Test("DST-10: Incremental InMemoryVaultIndexStore matches fresh full rebuild bit-for-bit across randomized mutations and preserves fullIndexSyncCount == 1")
    func incrementalInMemoryVaultIndexDifferentialOracleDST() async throws {
        // Part A: Differential oracle on InMemoryVaultIndexStore across randomized creates, edits,
        // scope transitions, folder/favorite/TOTP flips, and deletes (both small incremental deltas
        // and bulk threshold deltas).
        let seeds: [UInt64] = [0xD57A_0001, 0xD57A_0002, 0xD57A_0003]
        let scopes: [VaultScope] = [.active, .active, .active, .archived, .trashed]
        let types: [CipherType] = [.login, .card, .identity, .secureNote, .sshKey]
        let folders: [String?] = [nil, "f-work", "f-home", "f-fin"]
        let baseDate = Date(timeIntervalSince1970: 1_760_000_000)

        for seed in seeds {
            var rng = DeterministicRNG(seed: seed)
            let incremental = InMemoryVaultIndexStore(cursorNamespace: "ns-\(seed)")
            var oracleMap: [String: CipherSearchIndexEntry] = [:]

            func makeEntry(id: String) -> CipherSearchIndexEntry {
                let scope = rng.pick(scopes) ?? .active
                let type = rng.pick(types) ?? .login
                let folder = rng.pick(folders) ?? nil
                let fav = rng.nextBool(probabilityPercent: 30)
                let totp = type == .login && rng.nextBool(probabilityPercent: 40)
                let revOffset = Double(rng.nextInt(upperBound: 10_000))
                let names = ["Alpha", "Beta", "Café", "delta", "Echo", "银行", "Zeta", "Gamma"]
                let title = "\(rng.pick(names) ?? "Item")-\(rng.nextInt(upperBound: 50))"
                return CipherSearchIndexEntry(
                    cipherID: id,
                    accountID: "acct-dst10",
                    contentHash: Data([UInt8(rng.nextInt(upperBound: 256))]),
                    scope: scope,
                    cipherType: type,
                    folderID: folder,
                    favorite: fav,
                    hasTOTP: totp,
                    revisionDate: baseDate.addingTimeInterval(revOffset),
                    name: title,
                    subtitle: "user-\(id)@example.com"
                )
            }

            // Seed 40 items (triggers bulk path).
            var initialBatch: [CipherSearchIndexEntry] = []
            for i in 0..<40 {
                let e = makeEntry(id: String(format: "c-%03d", i))
                initialBatch.append(e)
                oracleMap[e.cipherID] = e
            }
            incremental.applyDelta(upserted: initialBatch)

            var nextID = 40
            for step in 0..<60 {
                let op = rng.nextInt(upperBound: 100)
                if op < 35 {
                    // Single create (incremental binary-search path).
                    let e = makeEntry(id: String(format: "c-%03d", nextID))
                    nextID += 1
                    oracleMap[e.cipherID] = e
                    incremental.applyDelta(upserted: [e])
                } else if op < 75, let existingID = rng.pick(Array(oracleMap.keys).sorted()) {
                    // Single edit flipping scope/favorite/folder/revisionDate/name.
                    let e = makeEntry(id: existingID)
                    oracleMap[existingID] = e
                    incremental.applyDelta(upserted: [e])
                } else if op < 95, let delID = rng.pick(Array(oracleMap.keys).sorted()) {
                    // Single delete.
                    oracleMap.removeValue(forKey: delID)
                    incremental.applyDelta(upserted: [], deletedIDs: [delID])
                } else {
                    // Mixed small batch delete + upsert (applyDelta applies deletions then upserts).
                    var deletes: [String] = []
                    if let delID = rng.pick(Array(oracleMap.keys).sorted()) {
                        oracleMap.removeValue(forKey: delID)
                        deletes.append(delID)
                    }
                    var upserts: [CipherSearchIndexEntry] = []
                    for _ in 0..<3 {
                        let e = makeEntry(id: String(format: "c-%03d", nextID))
                        nextID += 1
                        oracleMap[e.cipherID] = e
                        upserts.append(e)
                    }
                    incremental.applyDelta(upserted: upserts, deletedIDs: deletes)
                }

                // Periodically compare bit-for-bit against a brand-new fresh rebuild oracle.
                if step % 10 == 9 {
                    let fresh = InMemoryVaultIndexStore(cursorNamespace: "ns-\(seed)")
                    fresh.applyDelta(upserted: Array(oracleMap.values))

                    #expect(
                        incremental.overviewStats(previewLimit: 15) == fresh.overviewStats(previewLimit: 15),
                        "Seed \(seed) step \(step): overviewStats diverged from fresh rebuild"
                    )

                    let queries: [SummaryQueryRequest] = [
                        SummaryQueryRequest(scope: .active, sortOrder: .name, sortPinnedFirst: true, limit: 7),
                        SummaryQueryRequest(scope: .active, sortOrder: .modifiedDate, sortPinnedFirst: false, limit: 7),
                        SummaryQueryRequest(scope: .all, sortOrder: .name, sortPinnedFirst: true, limit: 11),
                        SummaryQueryRequest(scope: .active, typeFilter: .login, sortOrder: .type, sortPinnedFirst: false, limit: 5),
                        SummaryQueryRequest(scope: .active, folderID: "f-work", sortOrder: .name, sortPinnedFirst: true, limit: 4),
                    ]
                    for baseReq in queries {
                        func drainAll(_ store: InMemoryVaultIndexStore) throws -> [CipherSummary] {
                            var collected: [CipherSummary] = []
                            var cursor: SummaryPageCursor?
                            var pages = 0
                            repeat {
                                let req = SummaryQueryRequest(
                                    scope: baseReq.scope,
                                    typeFilter: baseReq.typeFilter,
                                    folderID: baseReq.folderID,
                                    unfiledOnly: baseReq.unfiledOnly,
                                    favoritesOnly: baseReq.favoritesOnly,
                                    codesOnly: baseReq.codesOnly,
                                    organizationID: baseReq.organizationID,
                                    collectionID: baseReq.collectionID,
                                    searchQuery: baseReq.searchQuery,
                                    sortOrder: baseReq.sortOrder,
                                    sortPinnedFirst: baseReq.sortPinnedFirst,
                                    cursor: cursor,
                                    limit: baseReq.limit
                                )
                                let page = try store.querySummaries(accountID: "acct-dst10", request: req)
                                #expect(page.didRestartPagination == false)
                                collected.append(contentsOf: page.items)
                                cursor = page.nextCursor
                                pages += 1
                                #expect(pages <= 50, "Pagination loop guard triggered")
                            } while cursor != nil
                            return collected
                        }
                        let incAll = try drainAll(incremental)
                        let freshAll = try drainAll(fresh)
                        #expect(
                            incAll == freshAll,
                            "Seed \(seed) step \(step): paginated querySummaries diverged for sort=\(baseReq.sortOrder) pinned=\(baseReq.sortPinnedFirst)"
                        )
                    }
                }
            }
        }

        // Part B: End-to-end VaultHub single-item mutations keep fullIndexSyncCount == 1!
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }
        let fixture = try harness.server.addAccount(
            email: "dst10@example.com",
            password: "DST10Password!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let account) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: fixture.email, password: fixture.password)
        ) else {
            Issue.record("Expected authenticated sign-in for DST-10")
            return
        }

        // Initial warm load (fullIndexSyncCount becomes 1).
        let overview0 = try await harness.container.vaultOverview(accountID: account.id)
        #expect(overview0.totalActiveCount == 0)
        #expect(await harness.container.searchIndexFullSyncCount(accountID: account.id) == 1)

        // Create, patch, trash, restore, and permanently delete — index updates incrementally in place!
        let created = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Incremental Alpha",
                favorite: true,
                login: PlaintextLogin(username: "alpha@example.com", password: "P@ss1", uris: [PlaintextUri(uri: "https://alpha.example.com")])
            )
        )
        let overview1 = try await harness.container.vaultOverview(accountID: account.id)
        #expect(overview1.totalActiveCount == 1)
        #expect(overview1.pinnedCount == 1)
        #expect(await harness.container.searchIndexFullSyncCount(accountID: account.id) == 1)

        _ = try await harness.container.patchCipher(
            accountID: account.id,
            patch: CipherPatch(cipherID: created.id, name: "Incremental Beta", favorite: false)
        )
        let overview2 = try await harness.container.vaultOverview(accountID: account.id)
        #expect(overview2.totalActiveCount == 1)
        #expect(overview2.pinnedCount == 0)
        #expect(overview2.recentActiveSummaries.first?.name == "Incremental Beta")
        #expect(await harness.container.searchIndexFullSyncCount(accountID: account.id) == 1)

        try await harness.container.trashCipher(accountID: account.id, cipherID: created.id)
        let overview3 = try await harness.container.vaultOverview(accountID: account.id)
        #expect(overview3.totalActiveCount == 0)
        #expect(overview3.trashedCount == 1)
        #expect(await harness.container.searchIndexFullSyncCount(accountID: account.id) == 1)

        try await harness.container.permanentlyDeleteCipher(accountID: account.id, cipherID: created.id)
        let overview4 = try await harness.container.vaultOverview(accountID: account.id)
        #expect(overview4.totalActiveCount == 0)
        #expect(overview4.trashedCount == 0)
        #expect(await harness.container.searchIndexFullSyncCount(accountID: account.id) == 1)
    }

    // MARK: - DST-11: MultiAccountIdentityCoordinator Fault Injection

    @Test("DST-11: MultiAccountIdentityCoordinator prevents SQLite/OS split-brain, reconciles after OS failure, preserves sibling accounts, rejects stale epochs, and clears persisted rows on removeAll")
    func multiAccountIdentityCoordinatorFaultInjectionDST() async throws {
        actor FaultyOSPublisher: CredentialIdentityPublishing {
            var shouldFail = false
            var replaceAllHistory: [[PublishedCredentialIdentity]] = []
            var incrementalHistory: [(add: [PublishedCredentialIdentity], remove: [PublishedCredentialIdentity])] = []
            var removeAllCount = 0
            var liveStore: Set<PublishedCredentialIdentity> = []
            var onBeforeOSWrite: (@Sendable () async -> Void)?

            func setFail(_ value: Bool) { shouldFail = value }
            func setBeforeWriteHook(_ hook: (@Sendable () async -> Void)?) { onBeforeOSWrite = hook }

            func replaceAll(_ identities: [PublishedCredentialIdentity]) async {
                _ = await replaceAllReturningSuccess(identities)
            }
            func applyIncremental(add: [PublishedCredentialIdentity], remove: [PublishedCredentialIdentity]) async {
                _ = await applyIncrementalReturningSuccess(add: add, remove: remove)
            }
            func removeAll() async {
                _ = await removeAllReturningSuccess()
            }
            func replaceAllReturningSuccess(_ identities: [PublishedCredentialIdentity]) async -> Bool {
                await onBeforeOSWrite?()
                replaceAllHistory.append(identities)
                guard !shouldFail else { return false }
                liveStore = Set(identities)
                return true
            }
            func applyIncrementalReturningSuccess(
                add: [PublishedCredentialIdentity],
                remove: [PublishedCredentialIdentity]
            ) async -> Bool {
                await onBeforeOSWrite?()
                incrementalHistory.append((add, remove))
                guard !shouldFail else { return false }
                liveStore.subtract(remove)
                liveStore.formUnion(add)
                return true
            }
            func removeAllReturningSuccess() async -> Bool {
                removeAllCount += 1
                guard !shouldFail else { return false }
                liveStore.removeAll()
                return true
            }
        }

        struct FakeDBError: Error {}
        let dbState = OSAllocatedUnfairLock<(shouldThrow: Bool, persisted: [String: Set<PublishedCredentialIdentity>])>(
            initialState: (false, [:])
        )
        let publisher = FaultyOSPublisher()

        let idA1 = PublishedCredentialIdentity(recordIdentifier: "a-1", kind: .password, serviceIdentifier: "a1.example", user: "alice")
        let idA2 = PublishedCredentialIdentity(recordIdentifier: "a-2", kind: .password, serviceIdentifier: "a2.example", user: "alice")
        let idB1 = PublishedCredentialIdentity(recordIdentifier: "b-1", kind: .password, serviceIdentifier: "b1.example", user: "bob")

        // Seed sibling account B in persisted DB before cold launch.
        dbState.withLock { $0.persisted["acct-B"] = [idB1] }

        let coordinator = MultiAccountIdentityCoordinator(
            underlying: publisher,
            coldLaunchSeedProvider: {
                dbState.withLock { $0.persisted }
            },
            onAccountIdentitiesCommitted: { acctID, items, lease in
                guard let lease, lease.accountID == acctID else { throw VaultCoreError.locked }
                try dbState.withLock { s in
                    if s.shouldThrow { throw FakeDBError() }
                    s.persisted[acctID] = items
                }
            },
            onAccountIdentitiesCleared: { acctID in
                try dbState.withLock { s in
                    if s.shouldThrow { throw FakeDBError() }
                    s.persisted.removeValue(forKey: acctID)
                }
            },
            onAllIdentitiesCleared: {
                dbState.withLock { $0.persisted.removeAll() }
            }
        )

        let leaseA = AccountSessionLease(accountID: "acct-A", sessionID: UUID(), generation: 1)

        // 1. Missing/mismatched lease OR SQLite throw MUST abort BEFORE touching OS store or in-memory map!
        #expect(await coordinator.replaceAccount("acct-A", with: [idA1], lease: nil) == false)
        #expect(await publisher.replaceAllHistory.isEmpty)
        #expect(await coordinator.publishedIdentities(for: "acct-A").isEmpty)

        dbState.withLock { $0.shouldThrow = true }
        #expect(await coordinator.replaceAccount("acct-A", with: [idA1], lease: leaseA) == false)
        #expect(await publisher.replaceAllHistory.isEmpty, "OS store must NEVER be mutated when SQLite commit throws")
        #expect(await coordinator.publishedIdentities(for: "acct-A").isEmpty)

        // 2. Normal commit succeeds and preserves sibling account B from cold-launch DB hydration!
        dbState.withLock { $0.shouldThrow = false }
        #expect(await coordinator.replaceAccount("acct-A", with: [idA1], lease: leaseA) == true)
        #expect(await publisher.liveStore == [idA1, idB1])
        #expect(await coordinator.isStoreInitializedForTesting == true)

        // 3. OS store incremental failure MUST reset `hasInitializedStore = false` and leave tracked state at [idA1];
        //    next retry reconciles via full `replaceAll` preserving sibling B!
        await publisher.setFail(true)
        #expect(await coordinator.replaceAccount("acct-A", with: [idA1, idA2], lease: leaseA) == false)
        #expect(await coordinator.isStoreInitializedForTesting == false)
        #expect(await coordinator.publishedIdentities(for: "acct-A") == [idA1])

        await publisher.setFail(false)
        let replaceBeforeRetry = await publisher.replaceAllHistory.count
        #expect(await coordinator.replaceAccount("acct-A", with: [idA1, idA2], lease: leaseA) == true)
        #expect(await publisher.replaceAllHistory.count == replaceBeforeRetry + 1, "Retry after OS failure must reconcile with replaceAll")
        #expect(await publisher.liveStore == [idA1, idA2, idB1])

        // 4. Stale epoch rejected even if epoch advances while awaiting OS store!
        let staleEpoch = await coordinator.beginPublishEpoch(for: "acct-A")
        await publisher.setBeforeWriteHook {
            _ = await coordinator.beginPublishEpoch(for: "acct-A")
        }
        let staleResult = await coordinator.publishAccount(
            "acct-A",
            identities: [idA1],
            expectedEpoch: staleEpoch,
            lease: leaseA,
            isStillAllowed: { true }
        )
        await publisher.setBeforeWriteHook(nil)
        #expect(staleResult == false)
        #expect(await coordinator.isStoreInitializedForTesting == false)

        // 5. removeAll() MUST clear persisted SQLite rows AND OS store!
        await coordinator.removeAll()
        #expect(dbState.withLock { $0.persisted.isEmpty })
        #expect(await publisher.liveStore.isEmpty)
        #expect(await coordinator.publishedIdentities(for: "acct-A").isEmpty)
        #expect(await coordinator.publishedIdentities(for: "acct-B").isEmpty)
    }

    // MARK: - DST-12: Zero-Secret Identity Projection Audit & Refresher Reset

    @Test("DST-12: Zero-secret decryptIdentityProjections never exposes sentinel secrets, targets are type-selective, and DerivedProjectionRefresher.reset() cancels in-flight passes")
    func zeroSecretIdentityProjectionAuditAndRefresherResetDST() async throws {
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let accountID = "acct-dst12"
        try await keyring.unlock(accountID: accountID, userKey: userKey)

        let sentinelPassword = "SENTINEL_PASSWORD_9f8a7b6c!"
        let sentinelTOTP = "JBSWY3DPEHPK3PXP"
        let sentinelNotes = "SENTINEL_SECRET_NOTES_xyz123"
        let sentinelHiddenField = "SENTINEL_HIDDEN_FIELD_abc789"
        let sentinelHistoryPass = "SENTINEL_OLD_HISTORY_PASS_000"

        let passkeyKey = try CredentialKey.generate(algorithm: .es256)
        let pkcs8Base64URL = Base64URL.encode(passkeyKey.pkcs8Representation)
        let credID = Base64URL.encode(Data([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]))
        let userHandle = Data("user-handle-dst12".utf8).base64EncodedString()

        let plaintext = PlaintextCipher(
            id: "cipher-secret-audit",
            type: .login,
            name: "Audit Login",
            notes: sentinelNotes,
            favorite: true,
            login: PlaintextLogin(
                username: "audit@example.com",
                password: sentinelPassword,
                totp: sentinelTOTP,
                uris: [PlaintextUri(uri: "https://audit.example.com/login", match: .domain)],
                passkeys: [
                    PlaintextPasskey(
                        credentialID: credID,
                        keyType: "public-key",
                        keyAlgorithm: "ECDSA",
                        keyCurve: "P-256",
                        keyValue: pkcs8Base64URL,
                        rpID: "audit.example.com",
                        rpName: "Audit Example",
                        userHandle: userHandle,
                        userName: "audit@example.com",
                        userDisplayName: "Audit User",
                        counter: "1",
                        discoverable: "true"
                    )
                ]
            ),
            fields: [PlaintextField(type: .hidden, name: "SecretPIN", value: sentinelHiddenField)],
            passwordHistory: [PlaintextPasswordHistory(password: sentinelHistoryPass, lastUsedDate: Date())]
        )

        let encrypted = try await keyring.encryptCipher(accountID: accountID, plaintext: plaintext, generatePerItemKey: true)
        let record = CipherRecordInput(
            id: "cipher-secret-audit",
            accountID: accountID,
            type: .login,
            favorite: true,
            revisionDate: Date(),
            encName: encrypted.encName,
            encNotes: encrypted.encNotes,
            encBlob: try encrypted.payload.encodedJSON(),
            encCipherKey: encrypted.encCipherKey
        )

        let projections = try await keyring.decryptIdentityProjections(accountID: accountID, records: [record])
        #expect(projections.count == 1)
        let projection = try #require(projections.first)
        #expect(projection.hasPassword == true)
        #expect(projection.hasValidTOTP == true)
        #expect(projection.passkeys.count == 1)
        #expect(projection.passkeys.first?.hasValidPrivateKey == true)

        let published = SyncEngine.makeCredentialIdentities(accountID: accountID, from: projection)
        #expect(published.count == 3) // password + oneTimeCode + passkey

        // Audit every serialized representation of both LoginIdentityProjection and PublishedCredentialIdentity
        // to prove ZERO sentinel secrets ever appear!
        let projectionDump = String(reflecting: projection)
        let publishedJSON = String(decoding: try JSONEncoder().encode(Array(published)), as: UTF8.self)
        let combinedDump = projectionDump + "\n" + publishedJSON

        for sentinel in [sentinelPassword, sentinelTOTP, sentinelNotes, sentinelHiddenField, sentinelHistoryPass, pkcs8Base64URL] {
            #expect(!combinedDump.contains(sentinel), "Zero-secret audit failed: leaked sentinel '\(sentinel.prefix(16))...'")
        }

        // Verify target-selective classification by CipherType.
        #expect(DerivedProjectionTarget.targets(for: [.secureNote], sshAgentEnabled: true) == [.autofillSnapshot])
        #expect(DerivedProjectionTarget.targets(for: [.card, .identity], sshAgentEnabled: true) == [.autofillSnapshot])
        #expect(DerivedProjectionTarget.targets(for: [.login], sshAgentEnabled: true) == [.autofillSnapshot, .osCredentialStore])
        #expect(DerivedProjectionTarget.targets(for: [.sshKey], sshAgentEnabled: false).isEmpty)
        #expect(DerivedProjectionTarget.targets(for: [.sshKey], sshAgentEnabled: true) == [.sshIdentities])

        // Verify DerivedProjectionRefresher.reset() cancels an in-flight activePassTask and resumes all waiters immediately.
        let refresher = DerivedProjectionRefresher(accountID: accountID)
        let passEntered = AsyncStream<Void>.makeStream()
        let passCancelled = OSAllocatedUnfairLock(initialState: false)
        let blockingHandlers = DerivedProjectionRefresher.Handlers(
            publishAutoFillSnapshot: { _ in
                passEntered.continuation.yield()
                do {
                    try await Task.sleep(for: .seconds(30))
                } catch {
                    passCancelled.withLock { $0 = true }
                }
                return false
            },
            publishSSHIdentities: { _ in true },
            publishOSCredentialStore: { _ in true }
        )

        let caller1 = Task { await refresher.refresh(targets: [.autofillSnapshot], handlers: blockingHandlers) }
        for await _ in passEntered.stream { break }
        let caller2 = Task { await refresher.refresh(targets: [.osCredentialStore], handlers: blockingHandlers) }
        for _ in 0..<4 { await Task.yield() }

        await refresher.reset()
        await caller1.value
        await caller2.value

        for _ in 0..<20 where !passCancelled.withLock({ $0 }) {
            try await Task.sleep(for: .milliseconds(5))
        }
        #expect(passCancelled.withLock { $0 } == true)
        #expect(await refresher.pendingDirtyTargets().isEmpty)
    }

    // MARK: - DST-13 (C2): Post-Sign-Out SyncEngine.pull Cannot Resurrect Account or Ciphers

    @Test("DST-13: Post-sign-out SyncEngine.pull cannot resurrect signed-out account or ciphers even if api.sync() returns after signOut")
    func postSignOutSyncPullCannotResurrectVaultDST() async throws {
        actor PausedPullAPI: VaultSyncAPI {
            private let onSync: @Sendable (String, AccountSessionLease, Bool) async throws -> SyncResponse
            init(onSync: @escaping @Sendable (String, AccountSessionLease, Bool) async throws -> SyncResponse) {
                self.onSync = onSync
            }
            func revisionDate(accountID: String, lease: AccountSessionLease) async throws -> RevisionDateResponse {
                RevisionDateResponse(milliseconds: 1_767_225_600_000)
            }
            func sync(accountID: String, lease: AccountSessionLease, excludeDomains: Bool) async throws -> SyncResponse {
                try await onSync(accountID, lease, excludeDomains)
            }
        }

        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "dst13-signout@example.test",
            password: "DST13SignOutPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let info) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: fixture.email, password: fixture.password)
        ) else {
            Issue.record("Expected authenticated sign-in for DST-13")
            return
        }

        let accountID = info.id
        let lease = try await harness.container.activeLease(for: accountID)
        let runtime = harness.container.accountEngine(for: accountID)
        let remoteSubject = try await harness.database.remoteUserID(for: accountID)
        let storedAccount = try #require(try await harness.database.account(id: accountID))
        let storedEncKey = try EncString(parsing: try #require(storedAccount.encUserKey))
        let encName = try await harness.keyring.encryptString("Zombie Cipher", accountID: accountID)

        let pullEntered = AsyncStream<Void>.makeStream()
        let releasePull = AsyncStream<Void>.makeStream()

        let pausedAPI = PausedPullAPI { _, _, _ in
            pullEntered.continuation.yield()
            for await _ in releasePull.stream { break }
            let json = try JSONSerialization.data(withJSONObject: [
                "Id": "zombie-cipher-1",
                "Type": CipherType.login.rawValue,
                "Name": encName.stringValue,
                "RevisionDate": "2026-12-16T00:00:00Z",
            ])
            let cipher = try BitwardenJSON.decoder().decode(CipherResponse.self, from: json)
            return SyncResponse(
                profile: ProfileResponse(id: remoteSubject, email: fixture.email, key: storedEncKey),
                ciphers: [cipher],
                folders: []
            )
        }

        // Construct a SyncEngine sharing the exact production localCommitGate, mutationLedger, and sessionValidator.
        let syncEngine = SyncEngine(
            api: pausedAPI,
            database: harness.database,
            keyring: harness.keyring,
            mutationCoordinator: runtime.localCommitGate,
            mutationLedger: runtime.mutationLedger,
            publishIdentitiesOnPull: false,
            boundSubject: remoteSubject,
            accountID: accountID,
            hostGate: runtime.syncGate,
            supervisor: runtime.syncSupervisor,
            sessionValidator: { [container = harness.container] candidate in
                await container.isLeaseActive(candidate)
            }
        )

        let pullTask = Task {
            try await syncEngine.pull(accountID: accountID, lease: lease, forceFullSync: true)
        }
        for await _ in pullEntered.stream { break }

        // Sign out while api.sync() is paused in flight.
        try await harness.container.signOut(accountID: accountID)

        // Now allow the stale api.sync() response to arrive and attempt commit.
        releasePull.continuation.yield()
        releasePull.continuation.finish()

        do {
            _ = try await pullTask.value
            Issue.record("Expected stale post-sign-out pull to fail closed")
        } catch let error as VaultCoreError {
            #expect(error == .locked)
        } catch is CancellationError {
            // Also acceptable fail-closed outcome.
        }

        // Verify ZERO resurrection in SQLCipher!
        #expect(try await harness.database.account(id: accountID) == nil)
        #expect(try await harness.database.session(accountID: accountID) == nil)
        #expect(try await harness.database.allCiphers(accountID: accountID).isEmpty)

        // Part B: Verify AccountMutationLedger.delta(since:) returns nil after reset().
        let ledger = AccountMutationLedger()
        let token = ledger.beginPull()
        #expect(ledger.delta(since: token) != nil)
        ledger.reset()
        #expect(ledger.delta(since: token) == nil)
    }

    // MARK: - DST-14 (C3 & H14): clearAccount OS Failure & Cold-Launch removeTemporaryIdentities

    @Test("DST-14: clearAccount(A) under OS store failure drops A from memory so publish(B) never resurrects A, and cold-launch removeTemporaryIdentities preserves sibling accounts")
    func multiAccountClearFailureAndColdLaunchTempRemovalDST() async throws {
        // Part A (C3): clearAccount(A) when OS store returns false removes A from identitiesByAccount.
        actor ToggleableOSPublisher: CredentialIdentityPublishing {
            var shouldFail = false
            var replaceAllCalls: [[PublishedCredentialIdentity]] = []
            var liveStore: Set<PublishedCredentialIdentity> = []

            func setFail(_ value: Bool) { shouldFail = value }

            func replaceAll(_ identities: [PublishedCredentialIdentity]) async {
                _ = await replaceAllReturningSuccess(identities)
            }
            func applyIncremental(add: [PublishedCredentialIdentity], remove: [PublishedCredentialIdentity]) async {
                _ = await applyIncrementalReturningSuccess(add: add, remove: remove)
            }
            func removeAll() async {
                _ = await removeAllReturningSuccess()
            }
            func replaceAllReturningSuccess(_ identities: [PublishedCredentialIdentity]) async -> Bool {
                replaceAllCalls.append(identities)
                guard !shouldFail else { return false }
                liveStore = Set(identities)
                return true
            }
            func applyIncrementalReturningSuccess(
                add: [PublishedCredentialIdentity],
                remove: [PublishedCredentialIdentity]
            ) async -> Bool {
                guard !shouldFail else { return false }
                liveStore.subtract(remove)
                liveStore.formUnion(add)
                return true
            }
            func removeAllReturningSuccess() async -> Bool {
                guard !shouldFail else { return false }
                liveStore.removeAll()
                return true
            }
        }

        let idA = PublishedCredentialIdentity(recordIdentifier: "rec-a", kind: .password, serviceIdentifier: "a.example", user: "alice")
        let idB1 = PublishedCredentialIdentity(recordIdentifier: "rec-b1", kind: .password, serviceIdentifier: "b1.example", user: "bob")
        let idB2 = PublishedCredentialIdentity(recordIdentifier: "rec-b2", kind: .password, serviceIdentifier: "b2.example", user: "bob")
        let tempID = PublishedCredentialIdentity(recordIdentifier: "rec-temp", kind: .passkey, serviceIdentifier: "temp.example", user: "temp", rpID: "temp.example", credentialID: Data([1, 2, 3]), userHandle: Data([4, 5, 6]))

        let osPub = ToggleableOSPublisher()
        let persisted = OSAllocatedUnfairLock<[String: Set<PublishedCredentialIdentity>]>(initialState: [:])
        let coordinator = MultiAccountIdentityCoordinator(
            underlying: osPub,
            coldLaunchSeedProvider: { persisted.withLock { $0 } },
            onAccountIdentitiesCommitted: { acct, set, _ in persisted.withLock { $0[acct] = set } },
            onAccountIdentitiesCleared: { acct in persisted.withLock { _ = $0.removeValue(forKey: acct) } },
            onAllIdentitiesCleared: { persisted.withLock { $0.removeAll() } }
        )

        #expect(await coordinator.replaceAccount("acct-A", with: [idA]) == true)
        #expect(await coordinator.replaceAccount("acct-B", with: [idB1]) == true)
        #expect(await osPub.liveStore == [idA, idB1])

        // Simulate OS AutoFill disabled / failing during sign-out of Account A.
        await osPub.setFail(true)
        let clearedOK = await coordinator.clearAccountReturningSuccess("acct-A")
        #expect(clearedOK == false)
        // A MUST already be evicted from tracked in-memory state and hasInitializedStore reset!
        #expect(await coordinator.publishedIdentities(for: "acct-A").isEmpty)
        #expect(await coordinator.isStoreInitializedForTesting == false)

        // When OS store recovers and Account B publishes, reconcile via replaceAll containing ONLY B (NEVER A!).
        await osPub.setFail(false)
        let replaceBefore = await osPub.replaceAllCalls.count
        #expect(await coordinator.replaceAccount("acct-B", with: [idB1, idB2]) == true)
        #expect(await osPub.replaceAllCalls.count == replaceBefore + 1)
        #expect(await osPub.liveStore == [idB1, idB2])
        #expect(!(await osPub.liveStore.contains(idA)), "Signed-out Account A must NEVER be resurrected")

        // Part B (H14): Cold-launch removeTemporaryIdentities with supportsIncrementalUpdates == false
        // must reconcile via replaceAll preserving sibling accounts instead of wiping OS store to [].
        actor NonIncrementalStoreClient: ASCredentialStoreClient {
            var replacePayloads: [[PublishedCredentialIdentity]] = []
            var liveStore: Set<PublishedCredentialIdentity> = []

            func state() async -> ASCredentialStoreState {
                ASCredentialStoreState(isEnabled: true, supportsIncrementalUpdates: false)
            }
            func replaceCredentialIdentities(_ identities: [PublishedCredentialIdentity]) async throws -> Int {
                replacePayloads.append(identities)
                liveStore = Set(identities)
                return identities.count
            }
            func saveCredentialIdentities(_ identities: [PublishedCredentialIdentity]) async throws -> Int {
                liveStore.formUnion(identities)
                return identities.count
            }
            func removeCredentialIdentities(_ identities: [PublishedCredentialIdentity]) async throws -> Int {
                liveStore.subtract(identities)
                return identities.count
            }
            func removeAllCredentialIdentities() async throws {
                liveStore.removeAll()
            }
        }

        let storeClient = NonIncrementalStoreClient()
        let realPublisher = ASCredentialIdentityPublisher(storeClient: storeClient)
        let coldCoordinator = MultiAccountIdentityCoordinator(
            underlying: realPublisher,
            coldLaunchSeedProvider: { ["acct-B": [idB1]] }
        )

        #expect(await coldCoordinator.isStoreInitializedForTesting == false)
        await coldCoordinator.removeTemporaryIdentities([tempID])
        #expect(await coldCoordinator.isStoreInitializedForTesting == true)
        #expect(await storeClient.liveStore == [idB1], "Cold-launch removeTemporaryIdentities must preserve sibling account B")
        #expect(await storeClient.replacePayloads.last == [idB1])
    }

    // MARK: - DST-15 (H13): DerivedProjectionRefresher Preserves Concurrent markDirty & scheduleDebounced

    @Test("DST-15: DerivedProjectionRefresher never drops markDirty or scheduleDebounced arriving during an in-flight pass")
    func derivedProjectionRefresherConcurrentDirtyAndDebouncedRerunDST() async throws {
        // Part A: markDirty arriving mid-pass triggers a trailing rerun.
        do {
            let refresher = DerivedProjectionRefresher(accountID: "acct-h13-dirty")
            let pass1Entered = AsyncStream<Void>.makeStream()
            let pass1Release = AsyncStream<Void>.makeStream()
            let runCount = OSAllocatedUnfairLock<Int>(initialState: 0)

            let handlers = DerivedProjectionRefresher.Handlers(
                publishAutoFillSnapshot: { _ in
                    let callNumber = runCount.withLock { c -> Int in
                        c += 1
                        return c
                    }
                    if callNumber == 1 {
                        pass1Entered.continuation.yield()
                        for await _ in pass1Release.stream { break }
                    }
                    return true
                },
                publishSSHIdentities: { _ in true },
                publishOSCredentialStore: { _ in true }
            )

            let task = Task {
                await refresher.refresh(targets: [.autofillSnapshot], handlers: handlers)
            }
            for await _ in pass1Entered.stream { break }

            // Mark the exact in-flight target dirty again before pass 1 finishes.
            await refresher.markDirty([.autofillSnapshot])
            pass1Release.continuation.yield()
            pass1Release.continuation.finish()

            await task.value
            #expect(runCount.withLock { $0 } == 2, "markDirty during in-flight pass must trigger trailing rerun")
            #expect(await refresher.pendingDirtyTargets().isEmpty)
        }

        // Part B: scheduleDebounced arriving mid-pass is never silently dropped when pass 1 completes.
        do {
            let refresher = DerivedProjectionRefresher(accountID: "acct-h13-debounce")
            let pass1Entered = AsyncStream<Void>.makeStream()
            let pass1Release = AsyncStream<Void>.makeStream()
            let runCount = OSAllocatedUnfairLock<Int>(initialState: 0)

            let handlers = DerivedProjectionRefresher.Handlers(
                publishAutoFillSnapshot: { _ in
                    let callNumber = runCount.withLock { c -> Int in
                        c += 1
                        return c
                    }
                    if callNumber == 1 {
                        pass1Entered.continuation.yield()
                        for await _ in pass1Release.stream { break }
                    }
                    return true
                },
                publishSSHIdentities: { _ in true },
                publishOSCredentialStore: { _ in true }
            )

            let task = Task {
                await refresher.refresh(targets: [.autofillSnapshot], handlers: handlers)
            }
            for await _ in pass1Entered.stream { break }

            await refresher.scheduleDebounced(
                delay: .milliseconds(25),
                targets: [.autofillSnapshot],
                handlers: handlers
            )
            pass1Release.continuation.yield()
            pass1Release.continuation.finish()

            await task.value
            try await Task.sleep(for: .milliseconds(60))
            #expect(runCount.withLock { $0 } >= 2, "scheduleDebounced during in-flight pass must never be dropped")
            #expect(await refresher.pendingDirtyTargets().isEmpty)
        }
    }

    // MARK: - DST-16 (H10 & H12): recordUse Doesn't Suppress Server Deletes, deleteFolder Clears Stale folderID, Untracked Writes Detected

    @Test("DST-16: SyncEngine.pull handles concurrent recordUse without false-positive delete suppression, detaches stale folderID on concurrent deleteFolder, and detects combined ledgered+untracked writes")
    func syncPullRecordUseDeleteFolderAndUntrackedDetectionDST() async throws {
        actor PausedSyncAPI: VaultSyncAPI {
            private let onSync: @Sendable (String, AccountSessionLease, Bool) async throws -> SyncResponse
            init(onSync: @escaping @Sendable (String, AccountSessionLease, Bool) async throws -> SyncResponse) {
                self.onSync = onSync
            }
            func revisionDate(accountID: String, lease: AccountSessionLease) async throws -> RevisionDateResponse {
                RevisionDateResponse(milliseconds: 1_767_225_600_000)
            }
            func sync(accountID: String, lease: AccountSessionLease, excludeDomains: Bool) async throws -> SyncResponse {
                try await onSync(accountID, lease, excludeDomains)
            }
        }

        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("dst16-pull-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("vault.sqlite"),
            passphrase: Data(repeating: 0x76, count: 32),
            mode: .readWrite
        )
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let wrapKey = try SymmetricCryptoKey.random()
        defer { wrapKey.erase() }
        let protectedUserKey = try SymmetricCrypto.encrypt(try userKey.withLiveCombinedBytes { Data($0) }, using: wrapKey)

        let accountID = "acct-dst16"
        let lease = AccountSessionLease(accountID: accountID, sessionID: UUID(), generation: 1)
        try await keyring.unlock(accountID: accountID, userKey: userKey)
        try await db.upsertAccount(AccountRow(id: accountID, email: "dst16@example.com", encUserKey: protectedUserKey.stringValue))
        try await db.upsertSession(AccountSessionRow(accountID: accountID, sessionID: lease.sessionID))

        let t1 = "2026-12-16T01:00:00.0000001Z"
        let t2 = "2026-12-16T01:00:00.0000002Z"
        let encKeep = try SymmetricCrypto.encrypt("Keep Item", using: userKey)
        let encServerDel = try SymmetricCrypto.encrypt("Server Deleted", using: userKey)
        let encFolder = try SymmetricCrypto.encrypt("Folder To Delete", using: userKey)
        let profile = ProfileResponse(id: accountID, email: "dst16@example.com", key: protectedUserKey)

        @Sendable func makeCipherResponse(id: String, name: EncString, rev: String, folderID: String? = nil) throws -> CipherResponse {
            var dict: [String: Any] = [
                "Id": id,
                "Type": CipherType.login.rawValue,
                "Name": name.stringValue,
                "RevisionDate": rev,
            ]
            if let folderID { dict["FolderId"] = folderID }
            let json = try JSONSerialization.data(withJSONObject: dict)
            return try BitwardenJSON.decoder().decode(CipherResponse.self, from: json)
        }

        // Part A: Concurrent recordUse + concurrent deleteFolder during pull.
        try await db.upsertFolders([
            FolderRow(id: "f-del", accountID: accountID, encName: encFolder.stringValue, revisionDate: t1)
        ])
        try await db.upsertCiphers([
            CipherRow(id: "c-keep", accountID: accountID, type: 1, folderID: "f-del", revisionDate: t1, creationDate: t1, encName: encKeep.stringValue),
            CipherRow(id: "c-server-del", accountID: accountID, type: 1, revisionDate: t1, creationDate: t1, encName: encServerDel.stringValue),
        ])

        let enteredA = AsyncStream<Void>.makeStream()
        let releaseA = AsyncStream<Void>.makeStream()
        let apiA = PausedSyncAPI { _, _, _ in
            enteredA.continuation.yield()
            for await _ in releaseA.stream { break }
            return SyncResponse(
                profile: profile,
                ciphers: [try makeCipherResponse(id: "c-keep", name: encKeep, rev: t2, folderID: "f-del")],
                folders: [FolderResponse(id: "f-del", name: encFolder, revisionDate: BitwardenJSON.parseISO8601Date(t1)!)]
            )
        }

        let gateA = VaultMutationCoordinator()
        let ledgerA = AccountMutationLedger()
        let engineA = SyncEngine(
            api: apiA,
            database: db,
            keyring: keyring,
            mutationCoordinator: gateA,
            mutationLedger: ledgerA,
            publishIdentitiesOnPull: false,
            boundSubject: accountID,
            accountID: accountID
        )

        let taskA = Task {
            try await engineA.syncIfNeeded(accountID: accountID, lease: lease, forceFullSync: true)
        }
        for await _ in enteredA.stream { break }

        // 1. Concurrent recordUse (bumps currentRevision with affectsSearch: false).
        try await db.recordUse(of: "c-keep", accountID: accountID, context: "autofill")

        // 2. Concurrent deleteFolder (detaches c-keep and records folderDelete in ledger).
        try await gateA.run {
            let didBump = try await db.inTransaction { db -> Bool in
                let prev = db.searchRequiredRevision(accountID: accountID)
                try db.deleteFolderInCurrentTransaction(id: "f-del", accountID: accountID, requireExisting: false)
                return db.searchRequiredRevision(accountID: accountID) != prev
            }
            ledgerA.recordFolderDelete(id: "f-del", countsAsCommit: didBump)
        }

        releaseA.continuation.yield()
        releaseA.continuation.finish()
        let outcomeA = try await taskA.value

        // Genuine server deletion of c-server-del MUST execute (recordUse must NOT cause false positive)!
        #expect(outcomeA.deletedCiphers == 1)
        #expect(try await db.cipher(id: "c-server-del", accountID: accountID) == nil)
        // f-del must NOT be resurrected, AND c-keep must NOT be re-attached to deleted f-del!
        #expect(try await db.folder(id: "f-del", accountID: accountID) == nil)
        let keptAfterA = try #require(try await db.cipher(id: "c-keep", accountID: accountID))
        #expect(keptAfterA.folderID == nil, "Stale pull row must have folderID cleared for concurrently deleted folder")

        // Part B: Combined ledgered mutation + untracked direct DB write MUST detect hadUntrackedDBMutation
        // and suppress omission deletes (fixing the old false negative).
        try await db.upsertCiphers([
            CipherRow(id: "c-untracked-target", accountID: accountID, type: 1, revisionDate: t1, creationDate: t1, encName: encServerDel.stringValue)
        ])
        let enteredB = AsyncStream<Void>.makeStream()
        let releaseB = AsyncStream<Void>.makeStream()
        let apiB = PausedSyncAPI { _, _, _ in
            enteredB.continuation.yield()
            for await _ in releaseB.stream { break }
            return SyncResponse(
                profile: profile,
                ciphers: [try makeCipherResponse(id: "c-keep", name: encKeep, rev: t2)],
                folders: []
            )
        }
        let engineB = SyncEngine(
            api: apiB,
            database: db,
            keyring: keyring,
            mutationCoordinator: gateA,
            mutationLedger: ledgerA,
            publishIdentitiesOnPull: false,
            boundSubject: accountID,
            accountID: accountID
        )
        let taskB = Task {
            try await engineB.syncIfNeeded(accountID: accountID, lease: lease, forceFullSync: true)
        }
        for await _ in enteredB.stream { break }

        // One ledgered write...
        try await gateA.run {
            let applied = try await db.inTransaction { db in
                try db.upsertCiphersInCurrentTransaction([
                    CipherRow(id: "c-ledgered", accountID: accountID, type: 1, revisionDate: t2, creationDate: t2, encName: encKeep.stringValue)
                ])
            }
            for row in applied {
                ledgerA.recordCipherUpsert(id: row.id, revisionOrderKey: RevisionTimestamp.orderingKey(row.revisionDate))
            }
        }
        // ...PLUS one untracked direct DB write bypassing the ledger!
        try await db.upsertCiphers([
            CipherRow(id: "c-untracked-new", accountID: accountID, type: 1, revisionDate: t2, creationDate: t2, encName: encKeep.stringValue)
        ])

        releaseB.continuation.yield()
        releaseB.continuation.finish()
        let outcomeB = try await taskB.value

        #expect(outcomeB.deletedCiphers == 0, "Combined ledgered + untracked DB writes must suppress omission deletes")
        #expect(try await db.cipher(id: "c-untracked-new", accountID: accountID) != nil)
        #expect(try await db.cipher(id: "c-untracked-target", accountID: accountID) != nil)

        try await db.suspendAndClose()
    }

    // MARK: - DST-17 (C4 & M1): Zero Unpinned Registry Leaks & SQLiteReadPool Open-Transaction Recovery

    @Test("DST-17: Read-only container helpers never leak unpinned AccountEngine entries, and SQLiteReadPool rolls back dangling reader transactions")
    func unpinnedRegistryLeakPreventionAndReadPoolRecoveryDST() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let unknownID = "acct-never-signed-in"
        #expect(harness.container.hasAccountRuntime(accountID: unknownID) == false)
        _ = await harness.container.autoFillAccessMode(for: unknownID)
        await harness.container.invalidateMetadataCache(accountID: unknownID)
        await harness.container.invalidateSummaryCache(accountID: unknownID)
        _ = await harness.container.masterPasswordUnlockGeneration(for: unknownID)
        _ = await harness.container.projectionRefresher(for: unknownID).pendingDirtyTargets()
        #expect(harness.container.hasAccountRuntime(accountID: unknownID) == false, "Read-only helpers must never lazily leak unpinned AccountEngine entries")
        #expect(harness.container.sessionRegistry.debugSnapshot().entryCount == 0)

        // Verify SQLiteReadPool recovers a reader connection left inside an uncommitted BEGIN transaction.
        try await harness.database.debugWithReader { conn in
            try conn.exec("BEGIN DEFERRED TRANSACTION;")
            // Intentionally return without COMMIT/ROLLBACK to exercise release(_:) rollback recovery.
        }
        // Subsequent consistent reads on every reader slot must succeed cleanly without "cannot start a transaction within a transaction".
        for _ in 0..<8 {
            _ = try await harness.database.allAccounts()
            _ = try await harness.database.exportSourceRows(accountID: unknownID)
        }
    }
}
