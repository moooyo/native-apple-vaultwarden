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
        captured: [OutboxRow]? = nil
    ) async throws -> OutboxDeliveryReport {
        try validateLease(lease, for: accountID)
        let permit = writerPermit(lease)

        var rows: [OutboxRow]
        if let captured { rows = captured } else { rows = try await database.outbox(accountID: accountID) }
        guard !rows.isEmpty else { return .empty }

        var firstError: (any Error)?

        if captured == nil,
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
        // Track both previously blocked and newly failed/deferred offline folder creates so
        // dependent cipher writes are skipped without creating or incrementing attempt records.
        var blockedFolderCreateIDs = Set<String>(
            orderedRows
                .filter { $0.entityType == .folder && $0.opType == .create && $0.issue != nil }
                .map(\.entityID)
        )
        var blockedEntities = Set<Entity>(
            orderedRows
                .filter { $0.issue != nil }
                .map(Entity.init)
        )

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
            if row.entityType == .folder && row.opType == .create {
                blockedFolderCreateIDs.insert(row.entityID)
            }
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
                permit: permit,
                now: nowProvider()
            )
            let attempt: CommandAttempt
            switch claimResult {
            case .claimed(let claimed):
                attempt = claimed
            case .skipped(let reason):
                switch reason {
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

            var didComplete = false
            var dispatched = false
            do {
                try Task.checkCancellation()
                dispatched = true
                switch (row.entityType, row.opType) {
                case (.cipher, .create):
                    if let affectedIDs = try await flushCipherCreate(
                        attempt: attempt, row: row,
                        accountID: accountID,
                        lease: lease,
                        blockedFolderCreateIDs: blockedFolderCreateIDs
                    ) {
                        didComplete = true
                        flushedCount += 1
                        changedCipherIDs.formUnion(affectedIDs)
                        acknowledged.insert(Entity(row))
                    } else {
                        markEntityBlocked(row)
                    }

                case (.cipher, .update):
                    if let affectedID = try await flushCipherUpdate(
                        attempt: attempt, row: row,
                        accountID: accountID,
                        lease: lease,
                        blockedFolderCreateIDs: blockedFolderCreateIDs
                    ) {
                        didComplete = true
                        flushedCount += 1
                        changedCipherIDs.insert(affectedID)
                        acknowledged.insert(Entity(row))
                    } else {
                        markEntityBlocked(row)
                    }

                case (.cipher, .delete):
                    if let affectedIDs = try await flushCipherDelete(
                        attempt: attempt, row: row,
                        accountID: accountID,
                        lease: lease
                    ) {
                        didComplete = true
                        flushedCount += 1
                        changedCipherIDs.formUnion(affectedIDs)
                    } else {
                        markEntityBlocked(row)
                    }

                case (.cipher, .trash), (.cipher, .restore), (.cipher, .archive), (.cipher, .unarchive):
                    if let affectedID = try await flushCipherLifecycleCommand(
                        attempt: attempt, row: row,
                        accountID: accountID,
                        lease: lease
                    ) {
                        didComplete = true
                        flushedCount += 1
                        changedCipherIDs.insert(affectedID)
                    } else {
                        markEntityBlocked(row)
                    }

                case (.cipher, .updateCollections):
                    if let affectedID = try await flushCipherUpdateCollections(
                        attempt: attempt, row: row,
                        accountID: accountID,
                        lease: lease
                    ) {
                        didComplete = true
                        flushedCount += 1
                        changedCipherIDs.insert(affectedID)
                    } else {
                        markEntityBlocked(row)
                    }

                case (.folder, .create):
                    if try await flushFolderCreate(attempt: attempt, row: row, accountID: accountID, lease: lease) {
                        didComplete = true
                        flushedCount += 1
                        acknowledged.insert(Entity(row))
                    } else {
                        markEntityBlocked(row)
                    }

                case (.folder, .update):
                    if try await flushFolderUpdate(attempt: attempt, row: row, accountID: accountID, lease: lease) {
                        didComplete = true
                        flushedCount += 1
                        acknowledged.insert(Entity(row))
                    } else {
                        markEntityBlocked(row)
                    }

                case (.folder, .delete):
                    if try await flushFolderDelete(attempt: attempt, row: row, accountID: accountID, lease: lease) {
                        didComplete = true
                        flushedCount += 1
                    } else {
                        markEntityBlocked(row)
                    }

                case (.send, .create):
                    if try await flushSendCreate(
                        attempt: attempt, row: row,
                        accountID: accountID,
                        lease: lease
                    ) != nil {
                        didComplete = true
                        flushedCount += 1
                        acknowledged.insert(Entity(row))
                    } else {
                        markEntityBlocked(row)
                    }

                case (.send, .update), (.send, .removePassword), (.send, .delete):
                    if try await flushSendCommand(
                        attempt: attempt, row: row,
                        accountID: accountID,
                        lease: lease
                    ) {
                        didComplete = true
                        flushedCount += 1
                        acknowledged.insert(Entity(row))
                    } else {
                        markEntityBlocked(row)
                    }

                default:
                    // Unsupported (entityType, opType) combination: park cleanly as validationRejected.
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: .validationRejected)
                    }
                    markEntityBlocked(row)
                }
            } catch {
                switch Self.classifyDeliveryError(error) {
                case .abortImmediately:
                    if error is CancellationError
                        || (error as? NetworkingError) == .cancelled
                        || error is VaultStorageError {
                        // Release the claimed in-flight attempt if the DB and initiating
                        // permit are still valid; pre-dispatch cancellations remain safe to
                        // retry while post-dispatch aborts are classified as uncertain.
                        _ = try? await database.deferAttempt(
                            attempt,
                            now: nowProvider(),
                            ambiguous: dispatched,
                            jitterFraction: DeliveryBackoffPolicy.currentJitterFraction()
                        )
                    }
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

            if !didComplete {
                let deadline = try await database.deferAttempt(
                    attempt,
                    now: nowProvider(),
                    ambiguous: false,
                    jitterFraction: DeliveryBackoffPolicy.currentJitterFraction()
                )
                recordRetryDeadline(deadline)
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
            firstError: firstError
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

    private func flushCipherCreate(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease,
        blockedFolderCreateIDs: Set<String>
    ) async throws -> [String]? {
        let authoritativeFolderID = attempt.folderID

        if let folderID = authoritativeFolderID, blockedFolderCreateIDs.contains(folderID) {
            return nil
        }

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
            return nil
        }

        var effectivePayload = decodedPayload
        effectivePayload.folderId = try await database.resolveFolderID(authoritativeFolderID, accountID: accountID)

        let request = effectivePayload.toCipherRequest(
            lastKnownRevisionDate: nil,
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
            return nil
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
                return nil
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

        try await commitDelivery(attempt) { db in
            try db.finalizeOutboxWrite(
                id: row.id,
                accountID: accountID,
                localEntityID: row.entityID,
                serverCipher: serverRow,
                blindIndexes: blindIndexes,
                expectedPayloadJSON: row.payloadJSON
            )
        }

        return [row.entityID]
    }

    private func flushCipherUpdate(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease,
        blockedFolderCreateIDs: Set<String>
    ) async throws -> String? {
        let authoritativeFolderID = attempt.folderID

        if let folderID = authoritativeFolderID, blockedFolderCreateIDs.contains(folderID) {
            return nil
        }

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
            return nil
        }

        var effectivePayload = decodedPayload
        effectivePayload.folderId = try await database.resolveFolderID(authoritativeFolderID, accountID: accountID)

        let lastKnownRevisionDate = row.lastKnownRevisionDate.flatMap(BitwardenJSON.parseISO8601Date)
        let request = effectivePayload.toCipherRequest(
            lastKnownRevisionDate: lastKnownRevisionDate,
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
                    return nil
                case 400:
                    let issue = Self.classifyUpdateHTTP400(message: message)
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(
                            expected: row,
                            expectedFolderID: authoritativeFolderID,
                            issue: issue
                        )
                    }
                    return nil
                case 403, 422:
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(
                            expected: row,
                            expectedFolderID: authoritativeFolderID,
                            issue: .validationRejected
                        )
                    }
                    return nil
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

        try await commitDelivery(attempt) { db in
            try db.finalizeOutboxWrite(
                id: row.id,
                accountID: accountID,
                localEntityID: row.entityID,
                serverCipher: serverRow,
                blindIndexes: blindIndexes,
                expectedPayloadJSON: row.payloadJSON
            )
        }

        return row.entityID
    }

    private func flushCipherDelete(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> [String]? {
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
                    return nil
                default:
                    throw error
                }
            } else {
                throw error
            }
        }

        try await commitDelivery(attempt) { db in
            do {
                try db.deleteCipher(id: row.entityID, accountID: accountID)
            } catch VaultStorageError.notFound {
                // Already removed locally.
            }
            do {
                try db.clearOutbox(id: row.id, accountID: accountID)
            } catch VaultStorageError.notFound {}
        }

        return [row.entityID]
    }

    private func flushFolderCreate(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> Bool {
        let payload: OutboxFolderPayload
        do {
            payload = try OutboxFolderPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await commitDelivery(attempt) { db in
                try db.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return false
        }

        guard try await commitDelivery(attempt, { try $0.setOutboxIssue(expected: row, issue: .unconfirmedCreate) }) else { return false }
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
                return false
            }
            throw error
        }

        let folderRow = FolderRow(
            id: response.id,
            accountID: accountID,
            encName: response.name.stringValue,
            revisionDate: BitwardenJSON.formatISO8601Date(response.revisionDate)
        )

        try await commitDelivery(attempt) { db in
            try db.finalizeFolderOutboxWrite(
                expected: row,
                serverFolder: folderRow
            )
        }
        return true
    }

    private func flushFolderUpdate(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> Bool {
        let payload: OutboxFolderPayload
        do {
            payload = try OutboxFolderPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await commitDelivery(attempt) { db in
                try db.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return false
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
                    return false
                case 400:
                    let issue = Self.classifyUpdateHTTP400(message: message)
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: issue)
                    }
                    return false
                case 403, 422:
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: .validationRejected)
                    }
                    return false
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
            revisionDate: BitwardenJSON.formatISO8601Date(response.revisionDate)
        )

        try await commitDelivery(attempt) { db in
            try db.finalizeFolderOutboxWrite(
                expected: row,
                serverFolder: folderRow
            )
        }
        return true
    }

    private func flushFolderDelete(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> Bool {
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
                    return false
                default:
                    throw error
                }
            } else {
                throw error
            }
        }

        try await commitDelivery(attempt) { db in
            do {
                try db.deleteFolder(id: row.entityID, accountID: accountID)
            } catch VaultStorageError.notFound {}
            do {
                try db.clearOutbox(id: row.id, accountID: accountID)
            } catch VaultStorageError.notFound {}
        }
        return true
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
    ) async throws -> String? {
        let targetID = try await database.dispatchID(for: ItemKind.self, row: row, attempt: attempt)

        do {
            switch row.opType {
            case .trash:
                try await api.softDeleteCipher(id: targetID, accountID: accountID, lease: lease)
            case .restore:
                _ = try await api.restoreCipher(id: targetID, accountID: accountID, lease: lease)
            case .archive:
                _ = try await api.archiveCipher(id: targetID, accountID: accountID, lease: lease)
            case .unarchive:
                _ = try await api.unarchiveCipher(id: targetID, accountID: accountID, lease: lease)
            default:
                return nil
            }
            // The desired state was committed first. Never replace a later edit with
            // the whole server response to an earlier visibility-only command.
            let cleared = try await commitDelivery(attempt) { db in
                guard try db.setOutboxIssue(expected: row, issue: nil) else { return false }
                try db.clearOutbox(id: row.id, accountID: accountID)
                return true
            }
            return cleared ? row.entityID : nil
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error {
                switch code {
                case 404, 409:
                    let issue: OutboxIssue = row.opType == .trash ? .deleteConflict : .updateConflict
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: issue)
                    }
                    return nil
                case 400, 403, 422:
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: .validationRejected)
                    }
                    return nil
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
    ) async throws -> String? {
        let payload: OutboxCollectionsPayload
        do {
            payload = try OutboxCollectionsPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await commitDelivery(attempt) { db in
                try db.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return nil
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
                    return nil
                case 400, 403, 422:
                    _ = try await commitDelivery(attempt) { db in
                        try db.setOutboxIssue(expected: row, issue: .validationRejected)
                    }
                    return nil
                default:
                    throw error
                }
            }
            throw error
        }

        let cleared = try await commitDelivery(attempt) { db in
            guard try db.setOutboxIssue(expected: row, issue: nil) else { return false }
            try db.clearOutbox(id: row.id, accountID: accountID)
            return true
        }
        return cleared ? row.entityID : nil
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
    ) async throws -> String? {
        let payload: OutboxSendPayload
        do {
            payload = try OutboxSendPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await commitDelivery(attempt) { db in
                try db.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return nil
        }

        // Claim-before-POST: persist `.unconfirmedCreate` atomically before any network I/O
        // so crashes, timeouts, or post-connect drops never trigger blind duplicate creations.
        let claimed = try await commitDelivery(attempt) { db in
            try db.setOutboxIssue(expected: row, issue: .unconfirmedCreate)
        }
        guard claimed else {
            return nil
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
                return nil
            }
            // Post-connect transport drop, timeout, 5xx, decoding failure, or cancellation:
            // leave `.unconfirmedCreate` parked for reconciliation against a clean Send listing.
            throw error
        }

        let receipt = try await commitDelivery(attempt) { db in
            try db.finalizeSendOutboxCreate(
                expected: claimedRow,
                serverSend: response
            )
        }
        return receipt?.sendID
    }

    private func flushSendCommand(
        attempt: CommandAttempt, row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> Bool {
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
                    return false
                }
                let updated = try await api.updateSend(
                    id: wireID,
                    request: payload.request,
                    accountID: accountID,
                    lease: lease
                )
                let receipt = try await commitDelivery(attempt) { db in
                    try db.finalizeSendOutboxMutation(
                        expected: row,
                        serverSend: updated
                    )
                }
                return receipt != nil

            case .removePassword:
                let updated = try await api.removeSendPassword(
                    id: wireID,
                    accountID: accountID,
                    lease: lease
                )
                let receipt = try await commitDelivery(attempt) { db in
                    try db.finalizeSendOutboxMutation(
                        expected: row,
                        serverSend: updated
                    )
                }
                return receipt != nil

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
                let receipt = try await commitDelivery(attempt) { db in
                    try db.finalizeSendOutboxDelete(expected: row)
                }
                return receipt != nil

            default:
                return false
            }
        } catch let error as NetworkingError {
            if case .httpStatus(let code, let message, _) = error {
                if row.opType == .delete {
                    switch code {
                    case 403, 409:
                        _ = try await commitDelivery(attempt) { db in
                            try db.setOutboxIssue(expected: row, issue: .deleteConflict)
                        }
                        return false
                    case 400, 422:
                        _ = try await commitDelivery(attempt) { db in
                            try db.setOutboxIssue(expected: row, issue: .validationRejected)
                        }
                        return false
                    default:
                        throw error
                    }
                } else {
                    switch code {
                    case 404, 409:
                        _ = try await commitDelivery(attempt) { db in
                            try db.setOutboxIssue(expected: row, issue: .updateConflict)
                        }
                        return false
                    case 400:
                        let issue = Self.classifyUpdateHTTP400(message: message)
                        _ = try await commitDelivery(attempt) { db in
                            try db.setOutboxIssue(expected: row, issue: issue)
                        }
                        return false
                    case 403, 422:
                        _ = try await commitDelivery(attempt) { db in
                            try db.setOutboxIssue(expected: row, issue: .validationRejected)
                        }
                        return false
                    default:
                        throw error
                    }
                }
            }
            throw error
        }
    }
}
