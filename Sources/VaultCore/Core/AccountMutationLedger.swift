import Foundation
import os

/// Per-account bounded mutation ledger tracking local cipher and folder commits made while one or
/// more `SyncEngine.pull` operations are in flight.
///
/// Owned by `AccountEngine` (`AccountRuntime`) and mutated strictly under the account's
/// `mutationCoordinator` (`localCommitGate`) so `SyncEngine.pull` can:
/// - avoid resurrecting items that were hard-deleted locally during an in-flight `GET /api/sync`,
/// - preserve concurrent local edits/creates against stale pull snapshots and omission deletes,
/// - still apply genuine server omission deletes for untouched items, and
/// - clear `sync_state.lastRevisionDate` when concurrent mutations occurred so the next sync converges.
///
/// When no pull is active (`activePulls.isEmpty`), recording a mutation retains zero log entries.
public final class AccountMutationLedger: Sendable {
    public struct PullToken: Sendable, Hashable {
        public let id: UUID
        let startSequence: UInt64
    }

    public struct DeltaSincePull: Sendable, Equatable {
        /// Cipher IDs upserted locally since `beginPull()`, mapped to their highest committed `revision_order_key`.
        public let upsertedCiphers: [String: String]
        /// Cipher IDs hard-deleted locally since `beginPull()` (and not subsequently re-upserted).
        public let deletedCipherIDs: Set<String>
        /// Folder IDs upserted locally since `beginPull()`, mapped to their highest committed `revision_order_key`.
        public let upsertedFolders: [String: String]
        /// Folder IDs deleted locally since `beginPull()` (and not subsequently re-upserted).
        public let deletedFolderIDs: Set<String>
        /// Number of ledgered DB transactions that bumped `searchRequiredRevision` since `beginPull()`.
        public let commitCount: Int

        public init(
            upsertedCiphers: [String: String] = [:],
            deletedCipherIDs: Set<String> = [],
            upsertedFolders: [String: String] = [:],
            deletedFolderIDs: Set<String> = [],
            commitCount: Int = 0
        ) {
            self.upsertedCiphers = upsertedCiphers
            self.deletedCipherIDs = deletedCipherIDs
            self.upsertedFolders = upsertedFolders
            self.deletedFolderIDs = deletedFolderIDs
            self.commitCount = commitCount
        }

        /// Cipher IDs touched locally during the pull that must be excluded from server omission deletes.
        public var protectedCipherIDs: Set<String> {
            Set(upsertedCiphers.keys).union(deletedCipherIDs)
        }

        /// Folder IDs touched locally during the pull that must be excluded from server omission deletes.
        public var protectedFolderIDs: Set<String> {
            Set(upsertedFolders.keys).union(deletedFolderIDs)
        }

        /// True when any local cipher or folder mutation was recorded since `beginPull()`.
        public var hadConcurrentMutations: Bool {
            !upsertedCiphers.isEmpty
                || !deletedCipherIDs.isEmpty
                || !upsertedFolders.isEmpty
                || !deletedFolderIDs.isEmpty
        }
    }

    private enum EntryKind {
        case cipherUpsert(id: String, revisionOrderKey: String)
        case cipherDelete(id: String)
        case folderUpsert(id: String, revisionOrderKey: String)
        case folderDelete(id: String)
    }

    private struct LogEntry {
        let sequence: UInt64
        let kind: EntryKind
        let countsAsCommit: Bool
    }

    private struct State {
        var nextSequence: UInt64 = 1
        var activePulls: [UUID: UInt64] = [:]
        var entries: [LogEntry] = []
    }

    private let state = OSAllocatedUnfairLock<State>(initialState: State())

    public init() {}

    /// Opens a pull window starting at the current mutation sequence.
    /// Every returned `PullToken` MUST be balanced by `endPull(_:)`.
    public func beginPull() -> PullToken {
        state.withLock { s in
            let id = UUID()
            let seq = s.nextSequence
            s.activePulls[id] = seq
            return PullToken(id: id, startSequence: seq)
        }
    }

    /// Records a committed local cipher upsert. Call strictly while holding `localCommitGate`.
    public func recordCipherUpsert(id: String, revisionOrderKey: String, countsAsCommit: Bool = true) {
        record(.cipherUpsert(id: id, revisionOrderKey: revisionOrderKey), countsAsCommit: countsAsCommit)
    }

    /// Records a batch of cipher upserts committed in a single database transaction (counted as 1 commit).
    public func recordCipherUpserts(_ items: [(id: String, revisionOrderKey: String)]) {
        guard !items.isEmpty else { return }
        state.withLock { s in
            for (index, item) in items.enumerated() {
                let seq = s.nextSequence
                s.nextSequence &+= 1
                guard !s.activePulls.isEmpty else { continue }
                s.entries.append(
                    LogEntry(
                        sequence: seq,
                        kind: .cipherUpsert(id: item.id, revisionOrderKey: item.revisionOrderKey),
                        countsAsCommit: index == 0
                    )
                )
            }
        }
    }

    /// Records a committed local cipher hard-delete. Call strictly while holding `localCommitGate`.
    public func recordCipherDelete(id: String, countsAsCommit: Bool = true) {
        record(.cipherDelete(id: id), countsAsCommit: countsAsCommit)
    }

    /// Records a committed local folder upsert. Call strictly while holding `localCommitGate`.
    public func recordFolderUpsert(id: String, revisionOrderKey: String, countsAsCommit: Bool = true) {
        record(.folderUpsert(id: id, revisionOrderKey: revisionOrderKey), countsAsCommit: countsAsCommit)
    }

    /// Records a committed local folder delete. Call strictly while holding `localCommitGate`.
    public func recordFolderDelete(id: String, countsAsCommit: Bool = true) {
        record(.folderDelete(id: id), countsAsCommit: countsAsCommit)
    }

    /// Computes the folded delta of all local mutations recorded since `token` began,
    /// returning `nil` if `token` was invalidated (e.g. by `reset()` on sign-out teardown).
    public func delta(since token: PullToken) -> DeltaSincePull? {
        state.withLock { s in
            guard s.activePulls[token.id] != nil else {
                return nil
            }
            var upsertedCiphers: [String: String] = [:]
            var deletedCipherIDs = Set<String>()
            var upsertedFolders: [String: String] = [:]
            var deletedFolderIDs = Set<String>()
            var commitCount = 0

            for entry in s.entries where entry.sequence >= token.startSequence {
                if entry.countsAsCommit {
                    commitCount += 1
                }
                switch entry.kind {
                case .cipherUpsert(let id, let key):
                    deletedCipherIDs.remove(id)
                    if let existing = upsertedCiphers[id] {
                        if key > existing {
                            upsertedCiphers[id] = key
                        }
                    } else {
                        upsertedCiphers[id] = key
                    }
                case .cipherDelete(let id):
                    upsertedCiphers.removeValue(forKey: id)
                    deletedCipherIDs.insert(id)
                case .folderUpsert(let id, let key):
                    deletedFolderIDs.remove(id)
                    if let existing = upsertedFolders[id] {
                        if key > existing {
                            upsertedFolders[id] = key
                        }
                    } else {
                        upsertedFolders[id] = key
                    }
                case .folderDelete(let id):
                    upsertedFolders.removeValue(forKey: id)
                    deletedFolderIDs.insert(id)
                }
            }

            return DeltaSincePull(
                upsertedCiphers: upsertedCiphers,
                deletedCipherIDs: deletedCipherIDs,
                upsertedFolders: upsertedFolders,
                deletedFolderIDs: deletedFolderIDs,
                commitCount: commitCount
            )
        }
    }

    /// Closes `token`'s pull window and prunes any log entries no longer needed by active pulls.
    public func endPull(_ token: PullToken) {
        state.withLock { s in
            s.activePulls.removeValue(forKey: token.id)
            if let earliest = s.activePulls.values.min() {
                s.entries.removeAll { $0.sequence < earliest }
            } else {
                s.entries.removeAll(keepingCapacity: false)
            }
        }
    }

    /// Clears all active pull windows and retained entries (used on sign-out teardown).
    public func reset() {
        state.withLock { s in
            s.activePulls.removeAll(keepingCapacity: false)
            s.entries.removeAll(keepingCapacity: false)
        }
    }

    /// Inspection helper for tests verifying bounded retention.
    package func debugCounts() -> (activePulls: Int, retainedEntries: Int) {
        state.withLock { ($0.activePulls.count, $0.entries.count) }
    }

    private func record(_ kind: EntryKind, countsAsCommit: Bool) {
        state.withLock { s in
            let seq = s.nextSequence
            s.nextSequence &+= 1
            guard !s.activePulls.isEmpty else { return }
            s.entries.append(LogEntry(sequence: seq, kind: kind, countsAsCommit: countsAsCommit))
        }
    }
}
