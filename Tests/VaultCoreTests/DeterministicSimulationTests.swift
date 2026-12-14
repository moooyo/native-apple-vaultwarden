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

                await withTaskGroup(of: Void.self) { group in
                    for _ in 0..<3 {
                        group.addTask {
                            await coordinator.reconcile(accountID: accountID, handlers: handlers)
                        }
                    }
                }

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
}
