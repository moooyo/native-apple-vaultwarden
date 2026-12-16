import CryptoKit
import Foundation
import VaultAutoFillEngine
import VaultPrimitives
import VaultStorage

extension VaultSession {
    private static let outboxHKDFInfo = "OpenVault.Outbox.v1"
    private static let maxOutboxAttempts = 5

    // MARK: - AutoFill Pending Outbox Inspection & Single-Flight Drain

    public func pendingOutboxCount() async -> Int {
        guard let accountID = await currentActiveAccountID() else { return 0 }
        return (try? await fileStore.pendingOutboxMutations(accountID: accountID, entityType: .cipher).count) ?? 0
    }

    /// Drains AutoFill-queued cipher mutations FIFO with strict single-flight coalescing
    /// so concurrent callers never fire duplicate `POST /api/ciphers` creates.
    @discardableResult
    public func drainOutbox() async throws -> Int {
        try await drainOutboxWithMappings().drained
    }

    func drainOutboxWithMappings() async throws -> (drained: Int, remappedIDs: [String: String]) {
        if let active = inFlightOutboxDrain {
            return try await active.value
        }
        let task = Task<(drained: Int, remappedIDs: [String: String]), Error> {
            try await self.performDrainOutboxWithMappings()
        }
        inFlightOutboxDrain = task
        defer {
            if inFlightOutboxDrain == task {
                inFlightOutboxDrain = nil
            }
        }
        return try await task.value
    }

    private func performDrainOutboxWithMappings() async throws -> (drained: Int, remappedIDs: [String: String]) {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let pending = try await fileStore.pendingOutboxMutations(accountID: account.id, entityType: .cipher)
        guard !pending.isEmpty else { return (0, [:]) }

        let client = try await apiClient(for: account)
        var drained = 0
        var remappedIDs: [String: String] = [:]
        var latestRevisions: [String: RevisionTimestamp] = [:]
        derivedProjectionRefreshDepth += 1
        defer { derivedProjectionRefreshDepth = max(0, derivedProjectionRefreshDepth - 1) }

        outboxLoop: for mutation in pending {
            try requireGeneration(expectedGen, accountID: account.id)
            guard mutation.entityType == .cipher else { continue }

            // Dead-letter poison-pill mutations after max attempts so one bad item never blocks the queue.
            if mutation.attempts >= Self.maxOutboxAttempts {
                continue
            }

            var request: CipherRequest
            do {
                request = try await openOutboxRequest(CipherRequest.self, sealed: mutation.encPayload, accountID: account.id)
            } catch {
                try? await fileStore.recordOutboxAttempt(mutationID: mutation.mutationID, error: error.localizedDescription)
                continue
            }

            switch mutation.operation {
            case .create:
                do {
                    let created = try await client.createCipher(request, accountID: account.id, generation: expectedGen)
                    try requireGeneration(expectedGen, accountID: account.id)
                    try await fileStore.completeOutboxMutation(
                        mutationID: mutation.mutationID,
                        committedCipher: created,
                        replacedTemporaryCipherID: mutation.entityID,
                        accountID: account.id
                    )
                    try requireGeneration(expectedGen, accountID: account.id)
                    remappedIDs[mutation.entityID] = created.id
                    latestRevisions[created.id] = created.revision
                    removeIncrementalCipher(id: mutation.entityID)
                    _ = try await applyIncrementalCipher(created, accountID: account.id, expectedGeneration: expectedGen)
                    drained += 1
                } catch let netError as NetworkingError where netError == .offline || netError == .cancelled {
                    try? await fileStore.recordOutboxAttempt(mutationID: mutation.mutationID, error: netError.localizedDescription)
                    break outboxLoop
                } catch {
                    try? await fileStore.recordOutboxAttempt(mutationID: mutation.mutationID, error: error.localizedDescription)
                    continue
                }

            case .update:
                let resolvedEntityID = remappedIDs[mutation.entityID] ?? mutation.entityID
                if let chainedRev = latestRevisions[resolvedEntityID] {
                    request.lastKnownRevision = chainedRev
                }
                do {
                    let updated = try await client.updateCipher(
                        id: resolvedEntityID,
                        request: request,
                        accountID: account.id,
                        generation: expectedGen
                    )
                    try requireGeneration(expectedGen, accountID: account.id)
                    try await fileStore.completeOutboxMutation(
                        mutationID: mutation.mutationID,
                        committedCipher: updated,
                        accountID: account.id
                    )
                    try requireGeneration(expectedGen, accountID: account.id)
                    latestRevisions[resolvedEntityID] = updated.revision
                    _ = try await applyIncrementalCipher(updated, accountID: account.id, expectedGeneration: expectedGen)
                    drained += 1
                } catch {
                    let mapped = VaultCoreError.map(error)
                    try? await fileStore.recordOutboxAttempt(mutationID: mutation.mutationID, error: mapped.localizedDescription)
                    if case .offline = mapped { break outboxLoop }
                    if case .cancelled = mapped { break outboxLoop }
                }

            case .softDelete, .permanentDelete, .restore:
                continue
            }
        }

        if drained > 0 {
            try requireGeneration(expectedGen, accountID: account.id)
            emit(.vaultChanged(accountID: account.id))
            await refreshDerivedProjections(accountID: account.id, expectedGeneration: expectedGen)
        }
        return (drained, remappedIDs)
    }

    // MARK: - Outbox AES-256-GCM Unsealing

    private func openOutboxRequest<T: Decodable>(_ type: T.Type, sealed: Data, accountID: String) async throws -> T {
        let keyBuf = try await keyring.derivePurposeKey(accountID: accountID, info: Self.outboxHKDFInfo)
        defer { keyBuf.erase() }
        let symKey = try keyBuf.withLiveBytes { SymmetricKey(data: $0) }
        let aad = Data("OpenVault.Outbox.v1:\(accountID)".utf8)
        let box = try AES.GCM.SealedBox(combined: sealed)
        let plaintext = try AES.GCM.open(box, using: symKey, authenticating: aad)
        return try BitwardenJSON.decoder().decode(type, from: plaintext)
    }
}
