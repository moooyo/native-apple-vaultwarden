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
}
