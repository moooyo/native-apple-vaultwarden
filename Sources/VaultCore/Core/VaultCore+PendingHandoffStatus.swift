import Foundation
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
    /// Returns `true` when durable sync state indicates a previous pull was incomplete
    /// (`lastRevisionDate == nil`) and a full refresh is required.
    public nonisolated func requiresFullRefresh(accountID: String) async throws -> Bool {
        let lease = try await activeLease(for: accountID)
        let state = try await database.syncState(accountID: accountID)
        try await database.requireSyncPermit(.session(lease))
        return state != nil && state?.lastRevisionDate == nil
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
