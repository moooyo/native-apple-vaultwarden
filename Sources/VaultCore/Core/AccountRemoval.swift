import Foundation
import VaultCoreAPI
import VaultPrimitives

extension VaultContainer: AccountRemovalServicing {
    public func assessRemoval(accountID: String) async throws -> RemovalAssessment {
        let lease = try await activeLease(for: accountID)
        let version = try await database.vaultRevisionState(accountID: accountID).revision
        let staged = try await pendingAutoFillHandoffStatus(accountID: accountID)
        let assessment = RemovalAssessment(
            accountID: accountID,
            queued: try await database.pendingChangeSummaries(accountID: accountID).count,
            staged: staged.pendingEventCount + staged.quarantinedEventCount,
            unfinishedImports: try transferCheckpointStore()?.checkedIncomplete(accountID: accountID).count ?? 0,
            pendingUploads: try await database.uploadCount(accountID: accountID)
        )
        removalAssessments[accountID] = (assessment, lease, version)
        return assessment
    }

    /// Only a fully settled account may be removed. A stale confirmation never
    /// grants permission to discard a new local change or an extension event.
    public func removeFromDevice(_ assessment: RemovalAssessment) async throws {
        let id = assessment.accountID
        guard let ticket = removalAssessments.removeValue(forKey: id), ticket.assessment == assessment,
              !assessment.hasPendingWork, let engine = existingAccountEngine(for: id) else {
            throw VaultCoreError.conflict("Review pending changes before removing this account.")
        }
        let actor = engine.sessionActor
        try await actor.runSerializedTransition(priority: .lock) { [self] _ in
            guard await !engine.importGate.isBusy else {
                throw VaultCoreError.conflict("Finish the current import before removing this account.")
            }
            try await engine.importGate.run { [self] in
                try await self.removeSettledAccount(ticket.lease, revision: ticket.revision, engine: engine)
            }
        }
        forgetSessionOwner(id)
    }

    private func removeSettledAccount(_ lease: AccountSessionLease, revision: UInt64, engine: AccountEngine) async throws {
        let id = lease.accountID
        guard await engine.currentSessionLease()?.matches(lease) == true,
              try await database.vaultRevisionState(accountID: id).revision == revision,
              try await database.pendingChangeSummaries(accountID: id).isEmpty,
              try await database.uploadCount(accountID: id) == 0,
              try transferCheckpointStore()?.checkedIncomplete(accountID: id).isEmpty != false else {
            throw VaultCoreError.conflict("Account state changed. Review it again.")
        }
        try await performSignOut(accountID: id, sessionActor: engine.sessionActor)
        // Closing the session prevents new host commits. Retire only an empty
        // inbox: if a save raced confirmation, retain the signed-out vault.
        try await eventInbox?.retireEmptyInbox(accountID: id)
        try await database.inTransaction { db in
            guard try db.session(accountID: id) == nil,
                  try db.vaultRevisionState(accountID: id).revision == revision + 1,
                  try db.uploadCount(accountID: id) == 0,
                  try db.outbox(accountID: id).isEmpty else {
                throw VaultCoreError.conflict("New local work was retained. Sign in again to review it.")
            }
            let cleanup = try db.prepareWrite("INSERT INTO removal_cleanup(local_id) VALUES (?);")
            try cleanup.bind(id, at: 1)
            try cleanup.stepDone()
            try db.deleteAccount(id: id)
            let prefs = try db.prepareWrite("DELETE FROM app_preference WHERE key IN (?, ?);")
            try prefs.bind(Self.autoFillAccessModePreferenceKey(for: id), at: 1)
            try prefs.bind(Self.homelabConfigPreferenceKey(for: id), at: 2)
            try prefs.stepDone()
        }
        await database.clearCommittedRevision(accountID: id)
        await resumeRemovalCleanup()
    }

    func resumeRemovalCleanup() async {
        guard let ids = try? await database.pendingRemovals() else { return }
        for id in ids {
            await writeOnlyBox.deleteKeyPair(accountID: id)
            await snapshotStore?.deleteSnapshot(accountID: id)
            removeAllImportCheckpoints(accountID: id)
            guard (try? await writeOnlyBox.retainedPrivateKeyIDs(accountID: id).isEmpty) == true,
                  await identityCoordinator.clearAccountReturningSuccess(id) else { continue }
            try? await database.completeRemoval(id)
        }
    }
}

extension VaultDatabase {
    func pendingRemovals() throws -> [String] {
        let stmt = try prepare("SELECT local_id FROM removal_cleanup;")
        var ids: [String] = []
        while try stmt.step() == .row {
            if let id = stmt.text(at: 0) { ids.append(id) }
        }
        return ids
    }

    func completeRemoval(_ id: String) throws {
        let stmt = try prepareWrite("DELETE FROM removal_cleanup WHERE local_id = ?;")
        try stmt.bind(id, at: 1)
        try stmt.stepDone()
    }
}
