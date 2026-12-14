import Foundation
import VaultPrimitives

/// Unified, revision-driven, per-account single-flight coordinator for all external derived
/// projections (`.ovsnap`, `recents.ovrec`, SSH `identities.bin`, and `ASCredentialIdentityStore`).
///
/// Architectural guarantees:
/// 1. Every SQLCipher write transaction atomically advances per-target required revisions in
///    `vault_revision`.
/// 2. Each projection target records its durably published revision in `projection_cursor` ONLY
///    after its publish handler confirms success.
/// 3. Concurrent reconcile requests for the same account coalesce into a single-flight execution
///    plus at most one trailing rerun, preventing overlapping multi-page writes or generation races.
/// 4. On unlock or cold-start recovery, calling `reconcile(accountID:)` automatically heals any
///    projections left behind by a prior crash or background exit (`required > applied`).
public actor ProjectionCoordinator {
    /// Per-target publish callbacks returning `true` only when the projection was durably written.
    public struct Handlers: Sendable {
        public let publishAutoFillSnapshot: @Sendable (String) async -> Bool
        public let publishAutoFillRecents: @Sendable (String) async -> Bool
        public let publishSSHIdentities: @Sendable (String) async -> Bool
        let publishDelta: (@Sendable (String, ProjectionTarget, [String]) async -> Bool)?
        public let publishOSCredentialStore: @Sendable (String) async -> Bool

        public init(
            publishAutoFillSnapshot: @escaping @Sendable (String) async -> Bool,
            publishAutoFillRecents: @escaping @Sendable (String) async -> Bool,
            publishSSHIdentities: @escaping @Sendable (String) async -> Bool,
            publishOSCredentialStore: @escaping @Sendable (String) async -> Bool,
            publishDelta: (@Sendable (String, ProjectionTarget, [String]) async -> Bool)? = nil
        ) {
            self.publishAutoFillSnapshot = publishAutoFillSnapshot
            self.publishAutoFillRecents = publishAutoFillRecents
            self.publishSSHIdentities = publishSSHIdentities
            self.publishOSCredentialStore = publishOSCredentialStore
            self.publishDelta = publishDelta
        }

        func run(target: ProjectionTarget, accountID: String) async -> Bool {
            switch target {
            case .autofillSnapshot:
                return await publishAutoFillSnapshot(accountID)
            case .autofillRecents:
                return await publishAutoFillRecents(accountID)
            case .sshIdentities:
                return await publishSSHIdentities(accountID)
            case .osCredentialStore:
                return await publishOSCredentialStore(accountID)
            }
        }
    }

    private struct AccountSlot {
        var inFlight: Bool = false
        var needsRerun: Bool = false
        var pendingTargets: Set<ProjectionTarget> = []
        var pendingLease: AccountSessionLease?
        var pendingHandlers: Handlers?
        var pendingForceTargets: Set<ProjectionTarget> = []
        var waiters: [CheckedContinuation<Void, Never>] = []
    }

    private let database: VaultDatabase
    private let now: @Sendable () -> Date
    private var slots: [String: AccountSlot] = [:]

    public init(
        database: VaultDatabase,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.database = database
        self.now = now
    }

    /// Reconciles all out-of-date projection targets (`requiredRevision > appliedRevision`),
    /// plus any `forceTargets`, for `accountID` under per-account single-flight coalescing.
    ///
    /// - Parameters:
    ///   - accountID: Account whose derived projections should be caught up.
    ///   - targets: Optional allowlist of targets to consider (defaults to all targets).
    ///   - forceTargets: Targets to publish even when `appliedRevision == requiredRevision`
    ///     (for example on active-account switch or SSH settings toggle).
    ///   - handlers: Concrete per-target publish callbacks.
    public func reconcile(
        accountID: String,
        targets: Set<ProjectionTarget>? = nil,
        forceTargets: Set<ProjectionTarget> = [],
        handlers: Handlers,
        lease: AccountSessionLease? = nil
    ) async {
        guard !accountID.isEmpty else { return }

        var slot = slots[accountID] ?? AccountSlot()
        if slot.inFlight {
            slot.needsRerun = true
            if let lease {
                slot.pendingLease = lease
                slot.pendingHandlers = handlers
            } else if slot.pendingLease == nil {
                slot.pendingHandlers = handlers
            }
            slot.pendingTargets.formUnion(targets ?? Set(ProjectionTarget.allCases))
            slot.pendingForceTargets.formUnion(forceTargets)
            slots[accountID] = slot
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                var current = slots[accountID] ?? AccountSlot()
                current.waiters.append(continuation)
                slots[accountID] = current
            }
            return
        }

        slot.inFlight = true
        slot.needsRerun = false
        slot.pendingForceTargets.removeAll(keepingCapacity: false)
        slots[accountID] = slot

        var nextTargets = targets.map { $0.union(forceTargets) }
        var nextForceTargets = forceTargets
        var nextLease = lease
        var nextHandlers = handlers
        while true {
            await performSinglePass(
                accountID: accountID,
                allowedTargets: nextTargets,
                forceTargets: nextForceTargets,
                handlers: nextHandlers, lease: nextLease
            )

            var current = slots[accountID] ?? AccountSlot()
            if current.needsRerun {
                current.needsRerun = false
                if let pendingLease = current.pendingLease {
                    nextLease = pendingLease
                    nextHandlers = current.pendingHandlers ?? nextHandlers
                } else if let pendingHandlers = current.pendingHandlers {
                    nextHandlers = pendingHandlers
                }
                current.pendingLease = nil
                current.pendingHandlers = nil
                nextTargets = current.pendingTargets.union(current.pendingForceTargets)
                current.pendingTargets = []
                nextForceTargets = current.pendingForceTargets
                current.pendingForceTargets.removeAll(keepingCapacity: false)
                slots[accountID] = current
                continue
            }

            let waiters = current.waiters
            slots.removeValue(forKey: accountID)
            for waiter in waiters {
                waiter.resume()
            }
            return
        }
    }

    private func performSinglePass(
        accountID: String,
        allowedTargets: Set<ProjectionTarget>?,
        forceTargets: Set<ProjectionTarget>,
        handlers: Handlers,
        lease: AccountSessionLease? = nil
    ) async {
        guard let revisionState = try? await database.vaultRevisionState(accountID: accountID),
              let cursors = try? await database.projectionCursors(accountID: accountID) else {
            return
        }

        // Deterministic order: full snapshot before hot recents (since full snapshot unlinks
        // superseded `recents.ovrec`), then SSH identities and OS credential store.
        let orderedTargets: [ProjectionTarget] = [
            .autofillSnapshot,
            .autofillRecents,
            .sshIdentities,
            .osCredentialStore,
        ]

        var snapshotPublishedInThisPass = false

        for target in orderedTargets {
            if let lease, (try? await database.accepts(lease)) != true { return }
            if let allowedTargets, !allowedTargets.contains(target) {
                continue
            }

            let required = revisionState.requiredRevision(for: target)
            let applied = cursors[target] ?? 0
            let isForced = forceTargets.contains(target)
            guard isForced || required > applied else {
                continue
            }

            // If full `.ovsnap` already published in this pass and recents wasn't separately forced
            // after snapshot revision, mark recents cursor caught up without redundant file write.
            if target == .autofillRecents,
               snapshotPublishedInThisPass,
               !isForced,
               required <= revisionState.autofillSnapshotRevision {
                if required > applied {
                    try? await database.advanceProjectionCursor(
                        accountID: accountID,
                        target: .autofillRecents,
                        appliedRevision: required,
                        at: now(), lease: lease
                    )
                }
                continue
            }

            var usedDelta = false
            // Never trust an incremental delta before a target has a certified base revision.
            if !isForced, applied > 0, let publish = handlers.publishDelta,
               target == .autofillSnapshot || target == .osCredentialStore,
               let ids = try? await database.projectionDelta(accountID: accountID, target: target, through: required) {
                usedDelta = await publish(accountID, target, ids)
            }
            let succeeded = usedDelta ? true : await handlers.run(target: target, accountID: accountID)
            if succeeded {
                if target == .autofillSnapshot, !usedDelta {
                    snapshotPublishedInThisPass = true
                }
                if required > applied {
                    try? await database.advanceProjectionCursor(
                        accountID: accountID,
                        target: target,
                        appliedRevision: required,
                        at: now(), lease: lease
                    )
                }
            }
        }
    }
}
