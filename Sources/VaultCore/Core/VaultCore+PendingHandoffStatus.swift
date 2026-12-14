import Foundation
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer: ProjectionHealthServicing {
    public nonisolated func projectionHealth(accountID: String) async throws -> ProjectionHealth {
        let lease = try await activeLease(for: accountID)
        let pending = try await database.pendingProjectionTargets(accountID: accountID)
        let state = try await database.syncState(accountID: accountID)
        try await database.requireSyncPermit(.session(lease))
        return ProjectionHealth(snapshotPending: pending[.autofillSnapshot] != nil || pending[.autofillRecents] != nil,
                                suggestionsPending: pending[.osCredentialStore] != nil,
                                requiresFullRefresh: state != nil && state?.lastRevisionDate == nil)
    }

    /// Returns non-sensitive counts of staged and quarantined AutoFill inbox files for `accountID`.
    ///
    /// Safe to invoke while `accountID` is locked or while SQLCipher is suspended for background,
    /// because it inspects only encrypted `.ovevt` and `.quarantine` filenames in `eventInbox`
    /// without accessing SQLCipher or decrypting envelopes.
    public nonisolated func pendingAutoFillHandoffStatus(
        accountID: String
    ) async throws -> PendingAutoFillHandoffStatus {
        guard !accountID.isEmpty, let inbox = eventInbox else {
            return PendingAutoFillHandoffStatus()
        }
        do {
            let counts = try await inbox.pendingFileCounts(accountID: accountID)
            return PendingAutoFillHandoffStatus(
                pendingEventCount: counts.pendingEventCount,
                quarantinedEventCount: counts.quarantinedEventCount
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }
}
