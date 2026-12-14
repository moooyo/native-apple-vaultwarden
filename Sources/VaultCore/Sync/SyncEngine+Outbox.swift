import Foundation
import VaultPrimitives

/// Summary of a serial outbox delivery round, preserving partial progress and interruption
/// state so callers such as `syncIfNeeded` do not lose committed pull or delivery counts.
struct OutboxDeliveryReport: Sendable {
    let flushedCount: Int
    let interrupted: Bool
    let deferredCount: Int
    let blockedCount: Int
    let earliestRetryAt: Date?
    let firstError: (any Error)?
    var deferredForCoverage = 0

    static let empty = OutboxDeliveryReport(
        flushedCount: 0,
        interrupted: false,
        deferredCount: 0,
        blockedCount: 0,
        earliestRetryAt: nil,
        firstError: nil
    )
}

extension SyncEngine {
    // MARK: - Lock-Free Outbox Flush

    /// Flushes all eligible (`issue == nil`, due) outbox operations for `accountID` in serial
    /// deterministic order.
    ///
    /// Network calls execute strictly outside `VaultMutationCoordinator`; local state transitions
    /// (such as claim-before-POST and atomic finalization) use brief guarded CAS commits.
    @discardableResult
    public func flushOutbox(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> Int {
        try validateLease(lease, for: accountID)
        let coordinator = syncCoordinator(for: accountID)
        return try await coordinator.run {
            try await self.flushOutboxInternal(
                accountID: accountID,
                lease: lease,
                publishIdentities: true
            )
        }
    }

    /// Runs a serial delivery round and returns the structured report without discarding
    /// partial delivery counts on recoverable network or per-command failures.
    func deliverOutbox(
        accountID: String,
        lease: AccountSessionLease,
        publishIdentities: Bool = true
    ) async throws -> OutboxDeliveryReport {
        try validateLease(lease, for: accountID)
        let coordinator = syncCoordinator(for: accountID)
        return try await coordinator.run {
            try await self.deliverOutboxInternal(
                accountID: accountID,
                lease: lease,
                publishIdentities: publishIdentities
            )
        }
    }

    func flushOutboxInternal(
        accountID: String,
        lease: AccountSessionLease,
        publishIdentities: Bool,
        captured: [OutboxRow]? = nil
    ) async throws -> Int {
        let report = try await deliverOutboxInternal(
            accountID: accountID,
            lease: lease,
            publishIdentities: publishIdentities,
            captured: captured
        )
        if let error = report.firstError {
            throw error
        }
        return report.flushedCount
    }

    func dispatchOutboxRound(
        accountID: String,
        lease: AccountSessionLease,
        publishIdentities: Bool,
        captured: [OutboxRow]? = nil,
        evidence: DeliveryEvidence
    ) async throws -> OutboxDeliveryReport {
        try validateLease(lease, for: accountID)
        let permit = writerPermit(lease)

        var rows: [OutboxRow]
        if let captured { rows = captured } else { rows = try await database.outbox(accountID: accountID) }
        guard !rows.isEmpty else { return .empty }

        var firstError: (any Error)?

        if captured == nil, evidence.canReconcileSends,
           rows.contains(where: { $0.entityType == .send && $0.opType == .create && $0.issue == .unconfirmedCreate }) {
            do {
                let reconciled = try await reconcileUnconfirmedSendCreates(
                    accountID: accountID,
                    lease: lease,
                    permit: permit
                )
                if reconciled > 0 {
                    rows = try await database.outbox(accountID: accountID)
                    guard !rows.isEmpty else { return .empty }
                }
            } catch {
                switch Self.classifyDeliveryError(error) {
                case .abortImmediately:
                    throw error
                case .stopRound:
                    return OutboxDeliveryReport(
                        flushedCount: 0,
                        interrupted: true,
                        deferredCount: 0,
                        blockedCount: 0,
                        earliestRetryAt: nil,
                        firstError: error
                    )
                case .isolateEntity:
                    firstError = error
                }
            }
        }

        // Topological ordering:
        // 0: `.folder` `.create` (so cipher creates referencing offline folders have real server folder IDs)
        // 1: `.cipher` `.create` / `.send` `.create` (so trailing lifecycle/collection/send commands resolve real IDs)
        // 2: all remaining mutations/commands in FIFO `row.id` order.
        let orderedRows = rows.sorted { lhs, rhs in
            let lhsPriority = Self.outboxFlushPriority(lhs)
            let rhsPriority = Self.outboxFlushPriority(rhs)
            if lhsPriority != rhsPriority {
                return lhsPriority < rhsPriority
            }
            return lhs.id < rhs.id
        }

        var deferredForCoverage = 0
        var flushedCount = 0
        var deferredCount = 0
        var blockedCount = 0
        var earliestRetryAt: Date?
        var changedCipherIDs = Set<String>()

        struct Entity: Hashable {
            let kind: OutboxEntityType
            let id: String
            init(_ row: OutboxRow) { kind = row.entityType; id = row.entityID }
        }

        var acknowledged = Set<Entity>()
        var blockedEntities = Set<Entity>()

        func recordRetryDeadline(_ deadline: Date?) {
            guard let deadline else { return }
            if let current = earliestRetryAt {
                earliestRetryAt = min(current, deadline)
            } else {
                earliestRetryAt = deadline
            }
        }

        func markEntityBlocked(_ row: OutboxRow) {
            blockedEntities.insert(Entity(row))
        }

        for rawRow in orderedRows {
            try Task.checkCancellation()
            if rawRow.issue != nil {
                blockedCount += 1
                markEntityBlocked(rawRow)
                continue
            }
            if blockedEntities.contains(Entity(rawRow)) {
                continue
            }

            let row: OutboxRow
            if acknowledged.contains(Entity(rawRow)), rawRow.opType != .create {
                // A create receipt also rebases trailing updates. Load their new
                // revision and payload, not the pre-POST copy from orderedRows.
                guard let successor = try await database.outboxRowsForEntity(
                    accountID: accountID, entityType: rawRow.entityType, entityID: rawRow.entityID
                ).first(where: { $0.id == rawRow.id && $0.issue == nil }) else { continue }
                row = successor
            } else {
                row = rawRow
            }

            // Atomically verify writer permit, snapshot, FIFO predecessors, folder
            // prerequisites, absence of competing attempt, and R10 retry deadline.
            let claimResult = try await database.claimAttempt(
                row,
                permit: permit, evidence: evidence,
                now: nowProvider()
            )
            let attempt: CommandAttempt
            switch claimResult {
            case .claimed(let claimed):
                attempt = claimed
            case .skipped(let reason):
                switch reason {
                case .insufficientCoverage:
                    deferredForCoverage += 1
                    markEntityBlocked(row)
                case .retryNotDue(let deadline):
                    deferredCount += 1
                    recordRetryDeadline(deadline)
                    markEntityBlocked(row)
                case .blocked:
                    blockedCount += 1
                    markEntityBlocked(row)
                case .alreadyInFlight, .uncertain:
                    markEntityBlocked(row)
                case .predecessorPending, .missingParentFolder, .notFoundOrChanged:
                    break
                }
                continue
            }

            var dispatched = false
            do {
                try Task.checkCancellation()
                dispatched = true
                let outcome = try await dispatchClaim(attempt, row: row, lease: lease)
                switch outcome {
                case .retained:
                    markEntityBlocked(row)
                    let deadline = try await database.deferAttempt(
                        attempt, now: nowProvider(), ambiguous: false,
                        jitterFraction: DeliveryBackoffPolicy.currentJitterFraction()
                    )
                    recordRetryDeadline(deadline)
                case .confirmed, .refreshRequired:
                    flushedCount += 1
                    if row.entityType == .cipher { changedCipherIDs.insert(row.entityID) }
                    if outcome == .refreshRequired { markEntityBlocked(row) }
                    else { acknowledged.insert(Entity(row)) }
                }
            } catch {
                switch Self.classifyDeliveryError(error) {
                case .abortImmediately:
                    // If authority was retired this CAS fails and its successor
                    // runtime recovers the attempt instead.
                    _ = try? await database.deferAttempt(
                        attempt, now: nowProvider(), ambiguous: dispatched,
                        jitterFraction: DeliveryBackoffPolicy.currentJitterFraction()
                    )
                    throw error

                case .stopRound(let ambiguous, let minimumDelay):
                    let deadline = try await database.deferAttempt(
                        attempt,
                        now: nowProvider(),
                        ambiguous: ambiguous,
                        minimumDelay: minimumDelay,
                        jitterFraction: DeliveryBackoffPolicy.currentJitterFraction()
                    )
                    if firstError == nil { firstError = error }
                    deferredCount += 1
                    markEntityBlocked(row)
                    recordRetryDeadline(deadline)
                    break

                case .isolateEntity(let ambiguous, let minimumDelay):
                    let deadline = try await database.deferAttempt(
                        attempt,
                        now: nowProvider(),
                        ambiguous: ambiguous,
                        minimumDelay: minimumDelay,
                        jitterFraction: DeliveryBackoffPolicy.currentJitterFraction()
                    )
                    if firstError == nil { firstError = error }
                    markEntityBlocked(row)
                    recordRetryDeadline(deadline)
                    continue
                }
                break
            }
        }

        if publishIdentities, !changedCipherIDs.isEmpty {
            await publishIncrementalDiff(
                accountID: accountID,
                changedCipherIDs: Array(changedCipherIDs)
            )
        }

        return OutboxDeliveryReport(
            flushedCount: flushedCount,
            interrupted: firstError != nil,
            deferredCount: deferredCount,
            blockedCount: blockedCount,
            earliestRetryAt: earliestRetryAt,
            firstError: firstError, deferredForCoverage: deferredForCoverage
        )
    }

    enum DeliveryFailureAction: Equatable {
        case abortImmediately
        case stopRound(ambiguous: Bool, minimumDelay: TimeInterval?)
        case isolateEntity(ambiguous: Bool, minimumDelay: TimeInterval?)
    }

    static func classifyDeliveryError(_ error: any Error) -> DeliveryFailureAction {
        if error is CancellationError {
            return .abortImmediately
        }
        if error is VaultStorageError {
            return .abortImmediately
        }
        if let coreError = error as? VaultCoreError {
            switch coreError {
            case .locked, .notAuthenticated:
                return .abortImmediately
            default:
                break
            }
        }
        if let syncError = error as? SyncError {
            switch syncError {
            case .leaseAccountMismatch, .profileAccountMismatch:
                return .abortImmediately
            default:
                break
            }
        }
        if let netError = error as? NetworkingError {
            switch netError {
            case .cancelled:
                return .abortImmediately
            case .unauthorized, .accessTokenUnavailable:
                return .stopRound(ambiguous: false, minimumDelay: nil)
            case .offline, .pinningFailed, .redirectBlocked, .invalidServerURL, .insecureScheme:
                return .stopRound(ambiguous: false, minimumDelay: nil)
            case .transport(let code, _):
                if HTTPTransport.isDefinitePreConnectURLErrorCode(code) {
                    return .stopRound(ambiguous: false, minimumDelay: nil)
                }
                return .isolateEntity(ambiguous: true, minimumDelay: nil)
            case .httpStatus(let code, _, let retryAfter):
                if code == 429 {
                    return .stopRound(ambiguous: false, minimumDelay: retryAfter)
                }
                if code == 401 {
                    return .stopRound(ambiguous: false, minimumDelay: nil)
                }
                return .isolateEntity(ambiguous: true, minimumDelay: retryAfter)
            case .invalidPathComponent, .encodingFailed:
                return .isolateEntity(ambiguous: false, minimumDelay: nil)
            case .cipherCreateUnconfirmed, .decodingFailed, .twoFactorRequired, .paginationUnsupported:
                return .isolateEntity(ambiguous: true, minimumDelay: nil)
            }
        }
        return .isolateEntity(ambiguous: true, minimumDelay: nil)
    }

    private func commitDelivery<T: Sendable>(
        _ attempt: CommandAttempt, _ body: @escaping @Sendable (isolated VaultDatabase) throws -> T
    ) async throws -> T {
        try await mutationCoordinator.run { [database] in
            try await database.commitAttempt(attempt, body)
        }
    }

    private enum ClaimOutcome { case confirmed, refreshRequired, retained }

    /// Reject a claimed success that failed to consume the matching head. A
    /// rollback leaves it available for the ordinary uncertain-effect path.
    private func commitReceipt(_ attempt: CommandAttempt,
                               _ body: @escaping @Sendable (isolated VaultDatabase) throws -> Void) async throws {
        try await commitDelivery(attempt) { db in
            try body(db)
            guard try !db.hasAttempt(commandID: attempt.commandID) else {
                throw VaultStorageError.constraintViolation("Receipt did not settle its command")
            }
        }
    }

    private func dispatchClaim(_ attempt: CommandAttempt, row: OutboxRow,
                               lease: AccountSessionLease) async throws -> ClaimOutcome {
        let id = row.accountID
        switch (row.entityType, row.opType) {
        case (.cipher, .create):
            return try await flushCipherCreate(attempt: attempt, row: row, accountID: id, lease: lease)
        case (.cipher, .update):
            return try await flushCipherUpdate(attempt: attempt, row: row, accountID: id, lease: lease)
        case (.cipher, .delete):
            return try await flushCipherDelete(attempt: attempt, row: row, accountID: id, lease: lease)
        case (.cipher, .trash), (.cipher, .restore), (.cipher, .archive), (.cipher, .unarchive):
            return try await flushCipherLifecycleCommand(attempt: attempt, row: row, accountID: id, lease: lease)
        case (.cipher, .updateCollections):
            return try await flushCipherUpdateCollections(attempt: attempt, row: row, accountID: id, lease: lease)
        case (.folder, .create):
            return try await flushFolderCreate(attempt: attempt, row: row, accountID: id, lease: lease)
        case (.folder, .update):
            return try await flushFolderUpdate(attempt: attempt, row: row, accountID: id, lease: lease)
        case (.folder, .delete):
            return try await flushFolderDelete(attempt: attempt, row: row, accountID: id, lease: lease)
        case (.send, .create):
            return try await flushSendCreate(attempt: attempt, row: row, accountID: id, lease: lease)
        case (.send, .update), (.send, .removePassword), (.send, .delete):
            return try await flushSendCommand(attempt: attempt, row: row, accountID: id, lease: lease)
        default:
            _ = try await commitDelivery(attempt) { try $0.setOutboxIssue(expected: row, issue: .validationRejected) }
            return .retained
        }
    }

    private func flushCipherCreate(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> ClaimOutcome {
        let authoritativeFolderID = attempt.folderID

        let decodedPayload: OutboxCipherPayload
        do {
            decodedPayload = try OutboxCipherPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await commitDelivery(attempt) { db in
                try db.setOutboxIssue(
                    expected: row,
                    expectedFolderID: authoritativeFolderID,
                    issue: .validationRejected
                )
            }
            return .retained
        }

        var effectivePayload = decodedPayload
        effectivePayload.folderId = try await database.resolveFolderID(authoritativeFolderID, accountID: accountID)

        let request = effectivePayload.toCipherRequest(
            encryptedFor: try await protocolSubject(for: accountID)
        )
        let collectionIDs = effectivePayload.payload.collectionIds ?? []

        // Claim-before-POST: mark `.unconfirmedCreate` atomically before any network I/O.
        let claimed = try await commitDelivery(attempt) { db in
            try db.setOutboxIssue(
                expected: row,
                expectedFolderID: authoritativeFolderID,
                issue: .unconfirmedCreate
            )
        }
        guard claimed else {
            return .retained
        }

        let claimedRow = OutboxRow(
            id: row.id,
            accountID: row.accountID,
            opType: row.opType,
            entityType: row.entityType,
            entityID: row.entityID,
            payloadJSON: row.payloadJSON,
            lastKnownRevisionDate: row.lastKnownRevisionDate,
            basePayloadJSON: row.basePayloadJSON,
            issue: .unconfirmedCreate,
            createdAt: row.createdAt
        )

        // Perform network POST outside VaultMutationCoordinator.
        let response: CipherResponse
        do {
            if !collectionIDs.isEmpty {
                let body = CipherCreateWithCollectionsRequest(
                    cipher: request,
                    collectionIds: collectionIDs
                )
                response = try await api.createCipherWithCollections(
                    body,
                    accountID: accountID,
                    lease: lease
                )
            } else {
                response = try await api.createCipher(
                    request,
                    accountID: accountID,
                    lease: lease
                )
            }
        } catch let error as NetworkingError {
            if Self.isPreConnectError(error) || Self.isRateLimitError(error) {
                // Request never reached the server handler: safely revert `.unconfirmedCreate` -> `nil`.
                _ = try await commitDelivery(attempt) { db in
                    try db.setOutboxIssue(
                        expected: claimedRow,
                        expectedFolderID: authoritativeFolderID,
                        issue: nil
                    )
                }
                throw error
            }
            if case .httpStatus(let code, _, _) = error,
               code == 400 || code == 403 || code == 404 || code == 422 {
                // Server explicitly rejected creation; no remote cipher was created.
                _ = try await commitDelivery(attempt) { db in
                    try db.setOutboxIssue(
                        expected: claimedRow,
                        expectedFolderID: authoritativeFolderID,
                        issue: .validationRejected
                    )
                }
                return .retained
            }
            // `.cipherCreateUnconfirmed`, 5xx, transport drop, or decoding error:
            // leave `.unconfirmedCreate` parked for reconciliation on the next clean sync.
            throw error
        }

        let serverPayload = CipherPayload(from: response)
        var translated = response
        translated.folderId = try await database.incomingFolderID(response.folderId, accountID: accountID)
        let serverRow = try Self.makeCipherRow(from: translated, payload: serverPayload, accountID: accountID)
        let blindIndexes = await computeBlindIndexesIfUnlocked(
            accountID: accountID,
            payload: serverPayload,
            encCipherKey: response.key,
            organizationID: response.organizationId
        )

        try await commitReceipt(attempt) { db in
            try db.finalizeOutboxWrite(
                id: row.id,
                accountID: accountID,
                localEntityID: row.entityID,
                serverCipher: serverRow,
                blindIndexes: blindIndexes,
                expectedPayloadJSON: row.payloadJSON
            )
        }

        return .confirmed
    }

    private func flushCipherUpdate(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> ClaimOutcome {
        let authoritativeFolderID = attempt.folderID

        let revision = row.lastKnownRevisionDate.flatMap(RevisionTimestamp.init(rawValue:))
        let decodedPayload: OutboxCipherPayload
        do {
            // A malformed precondition must never become an unconditional update.
            if row.lastKnownRevisionDate != nil && revision == nil { throw VaultCoreError.invalidInput("Invalid revision.") }
            decodedPayload = try OutboxCipherPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await commitDelivery(attempt) { db in
                try db.setOutboxIssue(
                    expected: row,
                    expectedFolderID: authoritativeFolderID,
                    issue: .validationRejected
                )
            }
            return .retained
        }

        var effectivePayload = decodedPayload
        effectivePayload.folderId = try await database.resolveFolderID(authoritativeFolderID, accountID: accountID)

        let request = effectivePayload.toCipherRequest(
            lastKnownRevision: revision,
            encryptedFor: try await protocolSubject(for: accountID)
        )
        let resolvedID = try await database.dispatchID(for: ItemKind.self, row: row, attempt: attempt)

        let response: CipherResponse
        do {
            response = try await api.updateCipher(
                id: resolvedID,
                request: request,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            if case .httpStatus(let code, let message, _) = error {
                switch code {
                case 404, 409:
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(
                            expected: row,
                            expectedFolderID: authoritativeFolderID,
                            issue: .updateConflict
                        )
                    }
                    return .retained
                case 400:
                    let issue = Self.classifyUpdateHTTP400(message: message)
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(
                            expected: row,
                            expectedFolderID: authoritativeFolderID,
                            issue: issue
                        )
                    }
                    return .retained
                case 403, 422:
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(
                            expected: row,
                            expectedFolderID: authoritativeFolderID,
                            issue: .validationRejected
                        )
                    }
                    return .retained
                default:
                    throw error
                }
            }
            throw error
        }

        let serverPayload = CipherPayload(from: response)
        var translated = response
        translated.folderId = try await database.incomingFolderID(response.folderId, accountID: accountID)
        let serverRow = try Self.makeCipherRow(from: translated, payload: serverPayload, accountID: accountID)
        let blindIndexes = await computeBlindIndexesIfUnlocked(
            accountID: accountID,
            payload: serverPayload,
            encCipherKey: response.key,
            organizationID: response.organizationId
        )

        try await commitReceipt(attempt) { db in
            try db.finalizeOutboxWrite(
                id: row.id,
                accountID: accountID,
                localEntityID: row.entityID,
                serverCipher: serverRow,
                blindIndexes: blindIndexes,
                expectedPayloadJSON: row.payloadJSON
            )
        }

        return .confirmed
    }

    private func flushCipherDelete(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> ClaimOutcome {
        let resolvedID = try await database.dispatchID(for: ItemKind.self, row: row, attempt: attempt)

        do {
            try await api.deleteCipher(id: resolvedID, accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error {
                switch code {
                case 404:
                    // Idempotent delete: server item already gone.
                    break
                case 403, 409:
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: .deleteConflict)
                    }
                    return .retained
                default:
                    throw error
                }
            } else {
                throw error
            }
        }

        try await commitReceipt(attempt) { db in
            do {
                try db.deleteCipher(id: row.entityID, accountID: accountID)
            } catch VaultStorageError.notFound {
                // Already removed locally.
            }
            do {
                try db.clearOutbox(id: row.id, accountID: accountID)
            } catch VaultStorageError.notFound {}
        }

        return .confirmed
    }

    private func flushFolderCreate(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> ClaimOutcome {
        let payload: OutboxFolderPayload
        do {
            payload = try OutboxFolderPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await commitDelivery(attempt) { db in
                try db.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return .retained
        }

        guard try await commitDelivery(attempt, { try $0.setOutboxIssue(expected: row, issue: .unconfirmedCreate) }) else { return .retained }
        let claimed = OutboxRow(
            id: row.id, accountID: row.accountID, opType: row.opType, entityType: row.entityType,
            entityID: row.entityID, payloadJSON: row.payloadJSON, lastKnownRevisionDate: row.lastKnownRevisionDate,
            basePayloadJSON: row.basePayloadJSON, issue: .unconfirmedCreate, createdAt: row.createdAt
        )
        let response: FolderResponse
        do {
            response = try await api.createFolder(payload.toFolderRequest(), accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            if Self.isPreConnectError(error) || Self.isRateLimitError(error) {
                _ = try await commitDelivery(attempt) { try $0.setOutboxIssue(expected: claimed, issue: nil) }
            } else if case .httpStatus(let code, _, _) = error, [400, 403, 422].contains(code) {
                _ = try await commitDelivery(attempt) { try $0.setOutboxIssue(expected: claimed, issue: .validationRejected) }
                return .retained
            }
            throw error
        }

        let folderRow = FolderRow(
            id: response.id,
            accountID: accountID,
            encName: response.name.stringValue,
            revisionDate: response.revision.rawValue
        )

        try await commitReceipt(attempt) { db in
            try db.finalizeFolderOutboxWrite(
                expected: row,
                serverFolder: folderRow
            )
        }
        return .confirmed
    }

    private func flushFolderUpdate(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> ClaimOutcome {
        let payload: OutboxFolderPayload
        do {
            payload = try OutboxFolderPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await commitDelivery(attempt) { db in
                try db.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return .retained
        }

        let response: FolderResponse
        do {
            response = try await api.updateFolder(
                id: try await database.dispatchID(for: FolderKind.self, row: row, attempt: attempt),
                request: payload.toFolderRequest(),
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            if case .httpStatus(let code, let message, _) = error {
                switch code {
                case 404, 409:
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: .updateConflict)
                    }
                    return .retained
                case 400:
                    let issue = Self.classifyUpdateHTTP400(message: message)
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: issue)
                    }
                    return .retained
                case 403, 422:
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: .validationRejected)
                    }
                    return .retained
                default:
                    throw error
                }
            }
            throw error
        }

        let folderRow = FolderRow(
            id: response.id,
            accountID: accountID,
            encName: response.name.stringValue,
            revisionDate: response.revision.rawValue
        )

        try await commitReceipt(attempt) { db in
            try db.finalizeFolderOutboxWrite(
                expected: row,
                serverFolder: folderRow
            )
        }
        return .confirmed
    }

    private func flushFolderDelete(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> ClaimOutcome {
        do {
            try await api.deleteFolder(id: try await database.dispatchID(for: FolderKind.self, row: row, attempt: attempt), accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error {
                switch code {
                case 404:
                    break
                case 403, 409:
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: .deleteConflict)
                    }
                    return .retained
                default:
                    throw error
                }
            } else {
                throw error
            }
        }

        try await commitReceipt(attempt) { db in
            do {
                try db.deleteFolder(id: row.entityID, accountID: accountID)
            } catch VaultStorageError.notFound {}
            do {
                try db.clearOutbox(id: row.id, accountID: accountID)
            } catch VaultStorageError.notFound {}
        }
        return .confirmed
    }

    // MARK: - Unified Command Outbox Flush Handlers (Lifecycle, Collections & Sends)

    private static func isRateLimitError(_ error: NetworkingError) -> Bool {
        if case .httpStatus(429, _, _) = error {
            return true
        }
        return false
    }

    private static func outboxFlushPriority(_ row: OutboxRow) -> Int {
        if row.entityType == .folder && row.opType == .create {
            return 0
        }
        if (row.entityType == .cipher || row.entityType == .send) && row.opType == .create {
            return 1
        }
        return 2
    }

    private func flushCipherLifecycleCommand(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> ClaimOutcome {
        let targetID = try await database.dispatchID(for: ItemKind.self, row: row, attempt: attempt)

        do {
            let reply: CipherResponse?
            switch row.opType {
            case .trash:
                try await api.softDeleteCipher(id: targetID, accountID: accountID, lease: lease)
                reply = nil
            case .restore:
                reply = try await api.restoreCipher(id: targetID, accountID: accountID, lease: lease)
            case .archive:
                reply = try await api.archiveCipher(id: targetID, accountID: accountID, lease: lease)
            case .unarchive:
                reply = try await api.unarchiveCipher(id: targetID, accountID: accountID, lease: lease)
            default:
                return .retained
            }
            guard reply == nil || reply?.id == targetID else {
                throw VaultStorageError.constraintViolation("Unexpected lifecycle response identity")
            }
            let revision = reply.map { $0.revision.rawValue }
            try await commitReceipt(attempt) { db in
                try db.settleCipherTransition(row, revision: revision)
            }
            return .refreshRequired
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error {
                switch code {
                case 404, 409:
                    let issue: OutboxIssue = row.opType == .trash ? .deleteConflict : .updateConflict
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: issue)
                    }
                    return .retained
                case 400, 403, 422:
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: .validationRejected)
                    }
                    return .retained
                default:
                    throw error
                }
            }
            throw error
        }
    }

    private func flushCipherUpdateCollections(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> ClaimOutcome {
        let payload: OutboxCollectionsPayload
        do {
            payload = try OutboxCollectionsPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await commitDelivery(attempt) { db in
                try db.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return .retained
        }

        let targetID = try await database.dispatchID(for: ItemKind.self, row: row, attempt: attempt)
        do {
            try await api.updateCipherCollections(
                id: targetID,
                collectionIDs: payload.collectionIDs,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error {
                switch code {
                case 404, 409:
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: .updateConflict)
                    }
                    return .retained
                case 400, 403, 422:
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: .validationRejected)
                    }
                    return .retained
                default:
                    throw error
                }
            }
            throw error
        }

        try await commitReceipt(attempt) { db in
            if let current = try db.cipher(id: row.entityID, accountID: accountID), let blob = current.encBlob {
                var content = try CipherPayload.decode(from: blob)
                content.collectionIds = payload.collectionIDs
                try db.upsertCiphers([VaultContainer.copyingCipherRow(current, encBlob: try content.encodedJSON(),
                                                                    revisionDate: current.revisionDate)])
            }
            try db.settleCipherTransition(row, revision: nil)
        }
        return .refreshRequired
    }

    /// Reconciles parked `.send` `.unconfirmedCreate` outbox rows against a clean, complete
    /// remote Send listing before flushing queued Send commands, preventing blind duplicate POSTs.
    @discardableResult
    private func reconcileUnconfirmedSendCreates(
        accountID: String,
        lease: AccountSessionLease,
        permit: SyncWritePermit
    ) async throws -> Int {
        let remoteSends: [SendResponse]
        if let client = api as? BitwardenAPIClient {
            remoteSends = try await client.sends(accountID: accountID, lease: lease)
        } else {
            let syncResponse = try await api.sync(
                accountID: accountID,
                lease: lease,
                excludeDomains: true
            )
            // Never reconcile uncertain creates from a missing, null, or degraded Send listing.
            guard syncResponse.hasCompleteSends, syncResponse.profile.id == (try await protocolSubject(for: accountID)) else {
                return 0
            }
            remoteSends = syncResponse.sends
        }

        let receipts = try await mutationCoordinator.run { [database] in
            try await database.withSyncPermit(permit) { db in
                try db.reconcileUnconfirmedSendCreates(
                    remoteSends: remoteSends,
                    accountID: accountID
                )
            }
        }
        return receipts.count
    }

    private func flushSendCreate(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> ClaimOutcome {
        let payload: OutboxSendPayload
        do {
            payload = try OutboxSendPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await commitDelivery(attempt) { db in
                try db.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return .retained
        }

        // Claim-before-POST: persist `.unconfirmedCreate` atomically before any network I/O
        // so crashes, timeouts, or post-connect drops never trigger blind duplicate creations.
        let claimed = try await commitDelivery(attempt) { db in
            try db.setOutboxIssue(expected: row, issue: .unconfirmedCreate)
        }
        guard claimed else {
            return .retained
        }

        let claimedRow = OutboxRow(
            id: row.id,
            accountID: row.accountID,
            opType: row.opType,
            entityType: row.entityType,
            entityID: row.entityID,
            payloadJSON: row.payloadJSON,
            lastKnownRevisionDate: row.lastKnownRevisionDate,
            basePayloadJSON: row.basePayloadJSON,
            issue: .unconfirmedCreate,
            createdAt: row.createdAt
        )

        let response: SendResponse
        do {
            response = try await api.createTextSend(
                payload.request,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            if Self.isPreConnectError(error) || Self.isRateLimitError(error) {
                // Request definitely never reached the handler: safely revert `.unconfirmedCreate` -> `nil`.
                _ = try await commitDelivery(attempt) { db in
                    try db.setOutboxIssue(expected: claimedRow, issue: nil)
                }
                throw error
            }
            if case .httpStatus(let code, _, _) = error,
               [400, 403, 404, 422].contains(code) {
                // Server explicitly rejected creation; no remote Send was created.
                _ = try await commitDelivery(attempt) { db in
                    try db.setOutboxIssue(expected: claimedRow, issue: .validationRejected)
                }
                return .retained
            }
            // Post-connect transport drop, timeout, 5xx, decoding failure, or cancellation:
            // leave `.unconfirmedCreate` parked for reconciliation against a clean Send listing.
            throw error
        }

        try await commitReceipt(attempt) { db in
            _ = try db.finalizeSendOutboxCreate(
                expected: claimedRow,
                serverSend: response
            )
        }
        return .confirmed
    }

    private func flushSendCommand(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> ClaimOutcome {
        let wireID = try await database.dispatchID(for: SendKind.self, row: row, attempt: attempt)
        do {
            switch row.opType {
            case .update:
                let payload: OutboxSendPayload
                do {
                    payload = try OutboxSendPayload.decode(from: row.payloadJSON)
                } catch {
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: .validationRejected)
                    }
                    return .retained
                }
                let updated = try await api.updateSend(
                    id: wireID,
                    request: payload.request,
                    accountID: accountID,
                    lease: lease
                )
                try await commitReceipt(attempt) { db in
                    _ = try db.finalizeSendOutboxMutation(
                        expected: row,
                        serverSend: updated
                    )
                }
                return .confirmed

            case .removePassword:
                let updated = try await api.removeSendPassword(
                    id: wireID,
                    accountID: accountID,
                    lease: lease
                )
                try await commitReceipt(attempt) { db in
                    _ = try db.finalizeSendOutboxMutation(
                        expected: row,
                        serverSend: updated
                    )
                }
                return .confirmed

            case .delete:
                do {
                    try await api.deleteSend(id: wireID, accountID: accountID, lease: lease)
                } catch let error as NetworkingError {
                    if case .httpStatus(404, _, _) = error {
                        // Already deleted remotely — idempotent confirmation.
                    } else {
                        throw error
                    }
                }
                try await commitReceipt(attempt) { db in
                    _ = try db.finalizeSendOutboxDelete(expected: row)
                }
                return .confirmed

            default:
                return .retained
            }
        } catch let error as NetworkingError {
            if case .httpStatus(let code, let message, _) = error {
                if row.opType == .delete {
                    switch code {
                    case 403, 409:
                        _ = try await commitDelivery(attempt) { db in
                            try db.setOutboxIssue(expected: row, issue: .deleteConflict)
                        }
                        return .retained
                    case 400, 422:
                        _ = try await commitDelivery(attempt) { db in
                            try db.setOutboxIssue(expected: row, issue: .validationRejected)
                        }
                        return .retained
                    default:
                        throw error
                    }
                } else {
                    switch code {
                    case 404, 409:
                        _ = try await commitDelivery(attempt) { db in
                            try db.setOutboxIssue(expected: row, issue: .updateConflict)
                        }
                        return .retained
                    case 400:
                        let issue = Self.classifyUpdateHTTP400(message: message)
                        _ = try await commitDelivery(attempt) { db in
                            try db.setOutboxIssue(expected: row, issue: issue)
                        }
                        return .retained
                    case 403, 422:
                        _ = try await commitDelivery(attempt) { db in
                            try db.setOutboxIssue(expected: row, issue: .validationRejected)
                        }
                        return .retained
                    default:
                        throw error
                    }
                }
            }
            throw error
        }
    }
}
