import Foundation
import VaultPrimitives
import VaultAutoFillEngine

extension VaultContainer {
    // MARK: - Redacted JIT Single-Item Inspection & TOTP

    public nonisolated func cipherDetail(
        accountID: String,
        cipherID: String
    ) async throws -> CipherDetailView {
        try await accountEngine(for: accountID).run { _ in
            try await self.requireUnlocked(accountID: accountID)

            let row = try await self.loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
            let detail = try await self.decryptSingleRow(accountID: accountID, row: row)
            return CipherDetailView(redacting: detail)
        }
    }

    public func cipherEditDraft(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherEditDraft {
        try await requireUnlocked(accountID: accountID)

        let row = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        let detail = try await decryptSingleRow(accountID: accountID, row: row)
        guard detail.edit else {
            throw VaultCoreError.invalidInput("This item cannot be edited with your organization permissions.")
        }
        try await requireRepromptVerificationIfNeeded(
            accountID: accountID,
            reprompt: detail.reprompt,
            repromptPassword: repromptPassword
        )
        var draft = CipherEditDraft(redacting: detail)
        draft.baseVersion = SearchIndexDocumentBuilder.contentHash(for: row, folderName: nil)
        return draft
    }

    public func revealSecret(
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        repromptPassword: String?
    ) async throws -> String {
        try await requireUnlocked(accountID: accountID)

        let row = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        let detail = try await decryptSingleRow(accountID: accountID, row: row)
        try await requireRepromptVerificationIfNeeded(
            accountID: accountID,
            reprompt: detail.reprompt,
            repromptPassword: repromptPassword
        )
        if !detail.viewPassword {
            switch field {
            case .password, .totp, .cardCode, .passwordHistory, .sshPrivateKey:
                throw VaultCoreError.invalidInput("Password viewing is restricted by organization permissions.")
            case .customField(let index):
                if detail.fields.indices.contains(index), detail.fields[index].type == .hidden {
                    throw VaultCoreError.invalidInput("Hidden field viewing is restricted by organization permissions.")
                }
            case .notes, .cardNumber, .identitySSN, .identityPassportNumber, .identityLicenseNumber:
                break
            }
        }
        let value: String? = switch field {
        case .password:
            detail.login?.password
        case .totp:
            detail.login?.totp
        case .notes:
            detail.notes
        case .cardNumber:
            detail.card?.number
        case .cardCode:
            detail.card?.code
        case .identitySSN:
            detail.identity?.ssn
        case .identityPassportNumber:
            detail.identity?.passportNumber
        case .identityLicenseNumber:
            detail.identity?.licenseNumber
        case .sshPrivateKey:
            detail.sshKey?.privateKey
        case .customField(let index):
            detail.fields.indices.contains(index) ? detail.fields[index].value : nil
        case .passwordHistory(let index):
            detail.passwordHistory.indices.contains(index) ? detail.passwordHistory[index].password : nil
        }

        guard let value, !value.isEmpty else {
            throw VaultCoreError.invalidInput("Requested secret field is empty or unavailable.")
        }
        return value
    }

    public func totpCode(
        accountID: String,
        cipherID: String,
        at date: Date
    ) async throws -> TOTPCodeSnapshot {
        try await requireUnlocked(accountID: accountID)

        let row = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard row.viewPassword else {
            throw VaultCoreError.invalidInput("Password viewing is restricted by organization permissions.")
        }
        guard row.reprompt == 0 else {
            throw VaultCoreError.invalidInput("Master password verification is required for this item.")
        }
        let input = try Self.makeCipherRecordInput(from: row)
        let rawTOTP: String?
        do {
            rawTOTP = try await keyring.decryptLoginTOTP(accountID: accountID, record: input)
        } catch {
            throw VaultCoreError.map(error)
        }
        guard let rawTOTP,
              !rawTOTP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VaultCoreError.invalidInput("Cipher does not have a TOTP secret configured.")
        }

        let config: TOTPConfiguration
        do {
            config = try TOTP.parse(rawTOTP)
        } catch {
            throw VaultCoreError.map(error)
        }

        let code = TOTP.code(for: config, at: date)
        let remaining = TOTP.secondsRemaining(for: config, at: date)
        return TOTPCodeSnapshot(
            cipherID: row.id,
            code: code,
            secondsRemaining: remaining,
            period: config.period
        )
    }

    public func activeTOTPCodes(
        accountID: String,
        at date: Date
    ) async throws -> [TOTPCodeSnapshot] {
        try await requireUnlocked(accountID: accountID)

        var totpIDs = Set<String>()
        var cursor: SummaryPageCursor?
        repeat {
            let page = try await querySummaries(
                accountID: accountID,
                request: SummaryQueryRequest(
                    scope: .active,
                    codesOnly: true,
                    sortOrder: .name,
                    cursor: cursor,
                    limit: SummaryQueryRequest.maximumPageSize
                )
            )
            for summary in page.items where summary.isActive && summary.hasTOTP {
                totpIDs.insert(summary.id)
            }
            cursor = page.nextCursor
        } while cursor != nil
        guard !totpIDs.isEmpty else { return [] }

        let activeRows: [CipherRow]
        do {
            activeRows = try await database.ciphers(accountID: accountID, scope: .active)
        } catch {
            throw VaultCoreError.map(error)
        }

        var snapshots: [TOTPCodeSnapshot] = []
        snapshots.reserveCapacity(totpIDs.count)

        for row in activeRows {
            let id = row.id
            guard totpIDs.contains(id) else { continue }
            guard row.viewPassword, row.reprompt == 0 else {
                continue
            }
            guard let input = try? Self.makeCipherRecordInput(from: row),
                  let rawTOTP = try? await keyring.decryptLoginTOTP(accountID: accountID, record: input),
                  !rawTOTP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  let config = try? TOTP.parse(rawTOTP) else {
                continue
            }
            let code = TOTP.code(for: config, at: date)
            let remaining = TOTP.secondsRemaining(for: config, at: date)
            snapshots.append(
                TOTPCodeSnapshot(
                    cipherID: id,
                    code: code,
                    secondsRemaining: remaining,
                    period: config.period
                )
            )
        }
        return snapshots
    }

    // MARK: - Local-first cipher mutations

    public func createCipher(
        accountID: String,
        draft: CipherCreateInput
    ) async throws -> CipherSummary {
        try await createPlaintextCipher(accountID: accountID, draft: draft.toPlaintextCipher())
    }

    public func patchCipher(
        accountID: String,
        patch: CipherPatch
    ) async throws -> CipherSummary {
        try await requireUnlocked(accountID: accountID)

        guard !patch.cipherID.isEmpty else {
            throw VaultCoreError.invalidInput("Cipher ID is required for update.")
        }
        let existingRow = try await loadResolvedCipherRow(accountID: accountID, cipherID: patch.cipherID)
        if let expected = patch.expectedVersion,
           expected != SearchIndexDocumentBuilder.contentHash(for: existingRow, folderName: nil) {
            throw VaultCoreError.conflict("This item changed while the editor was open. Reload it before saving.")
        }
        var existingDetail = try await decryptSingleRow(accountID: accountID, row: existingRow)
        existingDetail.id = existingRow.id

        guard existingDetail.edit else {
            throw VaultCoreError.invalidInput("This item cannot be edited with your organization permissions.")
        }
        try await requireRepromptVerificationIfNeeded(
            accountID: accountID,
            reprompt: existingDetail.reprompt,
            repromptPassword: patch.repromptPassword
        )

        let updatedDetail: PlaintextCipher
        do {
            updatedDetail = try existingDetail.applying(patch)
        } catch {
            throw VaultCoreError.map(error)
        }
        return try await updatePlaintextCipher(accountID: accountID, cipher: updatedDetail, source: existingRow)
    }

    package func createPlaintextCipher(
        accountID: String,
        draft rawDraft: PlaintextCipher,
        receipts: [String] = [],
        expectedLease: AccountSessionLease? = nil
    ) async throws -> CipherSummary {
        try await requireUnlocked(accountID: accountID)

        let lease = try await activeLease(for: accountID)
        if let expectedLease, !lease.matches(expectedLease) { throw VaultCoreError.notAuthenticated }
        // Normalize organizationID and collectionIDs and enforce cross-organization consistency.
        var draft = rawDraft
        let normalizedOrgID: String? = {
            guard let raw = rawDraft.organizationID?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !raw.isEmpty else {
                return nil
            }
            return raw
        }()
        let normalizedCollections = Array(
            Set(rawDraft.collectionIDs.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty })
        ).sorted()

        if let orgID = normalizedOrgID {
            guard !normalizedCollections.isEmpty else {
                throw VaultCoreError.invalidInput("Select at least one collection for an organization item.")
            }
            let syncedCollections = try await database.collections(accountID: accountID)
            if !syncedCollections.isEmpty {
                let validForOrg = Set(syncedCollections.filter { $0.organizationID == orgID }.map(\.id))
                guard normalizedCollections.allSatisfy({ validForOrg.contains($0) }) else {
                    throw VaultCoreError.invalidInput("One or more selected collections do not belong to the chosen organization.")
                }
            }
        } else if !normalizedCollections.isEmpty {
            throw VaultCoreError.invalidInput("Personal items cannot be assigned to organization collections.")
        }

        draft.organizationID = normalizedOrgID
        draft.collectionIDs = normalizedCollections

        let encrypted: EncryptedCipherResult
        let blindEntries: [BlindIndexEntry]
        do {
            encrypted = try await keyring.encryptCipher(
                accountID: accountID,
                plaintext: draft,
                generatePerItemKey: true
            )
            let rawBlind = try await keyring.computeCipherBlindIndexes(
                accountID: accountID,
                payload: encrypted.payload,
                encCipherKey: encrypted.encCipherKey,
                organizationID: draft.organizationID
            )
            blindEntries = rawBlind.map { BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash) }
        } catch {
            throw VaultCoreError.map(error)
        }

        return try await enqueueCipherCreate(
            accountID: accountID, lease: lease,
            draft: draft,
            encrypted: encrypted,
            blindEntries: blindEntries,
            receipts: receipts,
            issue: nil
        )
    }

    package func updatePlaintextCipher(
        accountID: String,
        cipher: PlaintextCipher,
        source: CipherRow? = nil,
        receipts: [String] = [],
        expectedLease: AccountSessionLease? = nil
    ) async throws -> CipherSummary {
        try await requireUnlocked(accountID: accountID)

        let lease = try await activeLease(for: accountID)
        if let expectedLease, !lease.matches(expectedLease) { throw VaultCoreError.notAuthenticated }
        guard let rawID = cipher.id, !rawID.isEmpty else {
            throw VaultCoreError.invalidInput("Cipher ID is required for update.")
        }

        let existing = try await loadResolvedCipherRow(accountID: accountID, cipherID: rawID)
        if let source, source != existing { throw VaultCoreError.conflict("Item changed while editing.") }
        let existingEncCipherKey = existing.encCipherKey.flatMap { try? EncString(parsing: $0) }
        let existingAttachments = existing.encBlob.flatMap { try? CipherPayload.decode(from: $0).attachments }

        let encrypted: EncryptedCipherResult
        let blindEntries: [BlindIndexEntry]
        do {
            encrypted = try await keyring.encryptCipher(
                accountID: accountID,
                plaintext: cipher,
                generatePerItemKey: true,
                existingEncCipherKey: existingEncCipherKey,
                existingAttachments: existingAttachments
            )
            let rawBlind = try await keyring.computeCipherBlindIndexes(
                accountID: accountID,
                payload: encrypted.payload,
                encCipherKey: encrypted.encCipherKey,
                organizationID: cipher.organizationID
            )
            blindEntries = rawBlind.map { BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash) }
        } catch {
            throw VaultCoreError.map(error)
        }

        return try await enqueueCipherUpdate(
            accountID: accountID,
            existing: existing,
            lease: lease,
            cipher: cipher,
            encrypted: encrypted,
            blindEntries: blindEntries,
            receipts: receipts
        )
    }

    /// Creates a clean personal duplicate of `cipherID`, preserving type, fields, notes, folder,
    /// and credentials while stripping passkeys, password history, attachments, and organization ownership.
    public func cloneCipher(
        accountID: String,
        cipherID: String,
        repromptPassword: String? = nil
    ) async throws -> CipherSummary {
        try await requireUnlocked(accountID: accountID)
        let initial = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard initial.deletedDate == nil else {
            throw VaultCoreError.invalidInput("Restore this item from Trash before cloning it.")
        }
        guard initial.viewPassword else {
            throw VaultCoreError.invalidInput("This item cannot be cloned due to organization permissions.")
        }
        try await requireRepromptVerificationIfNeeded(
            accountID: accountID,
            reprompt: initial.reprompt,
            repromptPassword: repromptPassword
        )

        // Reload and re-validate permissions after slow KDF await to close TOCTOU window.
        try await requireUnlocked(accountID: accountID)
        let existing = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard existing.deletedDate == nil else {
            throw VaultCoreError.invalidInput("Restore this item from Trash before cloning it.")
        }
        guard existing.viewPassword else {
            throw VaultCoreError.invalidInput("This item cannot be cloned due to organization permissions.")
        }

        let source = try await decryptSingleRow(accountID: accountID, row: existing)
        let clonedLogin: PlaintextLogin? = source.login.map { login in
            PlaintextLogin(
                username: login.username,
                password: login.password,
                totp: login.totp,
                uris: login.uris,
                passkeys: []
            )
        }
        let clonedDraft = PlaintextCipher(
            id: nil,
            type: source.type,
            name: "\(source.name) - Clone",
            notes: source.notes,
            folderID: source.folderID,
            organizationID: nil,
            collectionIDs: [],
            favorite: false,
            reprompt: source.reprompt,
            login: clonedLogin,
            card: source.card,
            identity: source.identity,
            secureNote: source.secureNote,
            sshKey: source.sshKey,
            fields: source.fields,
            passwordHistory: []
        )
        return try await createPlaintextCipher(accountID: accountID, draft: clonedDraft)
    }

    /// Removes a single passkey (`credentialID`) from a login cipher, persisting the update
    /// through the standard online/outbox pipeline and refreshing AutoFill passkey identities.
    public func deletePasskey(
        accountID: String,
        cipherID: String,
        credentialID: String,
        repromptPassword: String? = nil
    ) async throws -> CipherDetailView {
        try await requireUnlocked(accountID: accountID)
        let trimmedCredID = credentialID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedCredID.isEmpty else {
            throw VaultCoreError.invalidInput("Passkey credential ID is required.")
        }

        let initial = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard initial.edit else {
            throw VaultCoreError.invalidInput("This item cannot be edited.")
        }
        guard initial.viewPassword else {
            throw VaultCoreError.invalidInput("Passkeys cannot be modified due to organization permissions.")
        }
        guard initial.deletedDate == nil else {
            throw VaultCoreError.invalidInput("Restore this item from Trash before editing passkeys.")
        }
        guard initial.type == CipherType.login.rawValue else {
            throw VaultCoreError.invalidInput("Passkeys only apply to login items.")
        }
        try await requireRepromptVerificationIfNeeded(
            accountID: accountID,
            reprompt: initial.reprompt,
            repromptPassword: repromptPassword
        )

        // Re-load latest CipherRow after slow KDF await so optimistic concurrency (`lastKnownRevisionDate`)
        // and permissions cannot be defeated by a concurrent sync/push update.
        try await requireUnlocked(accountID: accountID)
        let existing = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard existing.edit else {
            throw VaultCoreError.invalidInput("This item cannot be edited.")
        }
        guard existing.viewPassword else {
            throw VaultCoreError.invalidInput("Passkeys cannot be modified due to organization permissions.")
        }
        guard existing.deletedDate == nil else {
            throw VaultCoreError.invalidInput("Restore this item from Trash before editing passkeys.")
        }
        guard existing.type == CipherType.login.rawValue else {
            throw VaultCoreError.invalidInput("Passkeys only apply to login items.")
        }

        var updated = try await decryptSingleRow(accountID: accountID, row: existing)
        guard var login = updated.login else {
            throw VaultCoreError.invalidInput("Passkey not found on this item.")
        }
        let targetCanonical = VaultKeyring.canonicalCredentialID(trimmedCredID)
        let beforeCount = login.passkeys.count
        login.passkeys.removeAll { candidate in
            let rawCandidate = (candidate.credentialID ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if rawCandidate == trimmedCredID {
                return true
            }
            if let targetCanonical,
               let candidateCanonical = VaultKeyring.canonicalCredentialID(rawCandidate),
               candidateCanonical == targetCanonical {
                return true
            }
            return false
        }
        guard login.passkeys.count < beforeCount else {
            throw VaultCoreError.invalidInput("Passkey not found on this item.")
        }
        updated.login = login

        // On a cold-started Core process before the first full sync, seed the pre-mutation
        // identity set so `postVaultMutationRefresh` emits an exact incremental `remove` for the
        // deleted passkey in `ASCredentialIdentityStore`.
        if let engine = try? await syncEngine(for: accountID) {
            await engine.seedPublishedIdentitiesIfAbsent(accountID: accountID, preMutationRow: existing)
        }

        _ = try await updatePlaintextCipher(accountID: accountID, cipher: updated)
        return try await cipherDetail(accountID: accountID, cipherID: existing.id)
    }

    /// Updates collection assignments for an organization-owned cipher
    /// (`PUT /api/ciphers/{id}/collections`) and commits the updated local row and summary index.
    public func updateCipherCollections(
        accountID: String,
        cipherID: String,
        collectionIDs: [String],
        repromptPassword: String? = nil
    ) async throws -> CipherSummary {
        let lease = try await activeLease(for: accountID)
        let permit = SyncWritePermit.host(lease, try await database.syncRoute(accountID: accountID))
        let normalizedIDs = Array(
            Set(collectionIDs.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty })
        ).sorted()
        guard !normalizedIDs.isEmpty else {
            throw VaultCoreError.invalidInput("Select at least one collection for an organization item.")
        }

        let existing = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard existing.edit else {
            throw VaultCoreError.invalidInput("This item cannot be edited with your organization permissions.")
        }
        guard existing.deletedDate == nil else {
            throw VaultCoreError.invalidInput("Restore this item from Trash before changing its collections.")
        }
        guard let orgID = existing.organizationID, !orgID.isEmpty else {
            throw VaultCoreError.invalidInput("Collections can only be updated on organization items.")
        }

        // Enforce master-password reprompt before reassigning collections on protected items.
        try await requireRepromptVerificationIfNeeded(
            accountID: accountID,
            reprompt: existing.reprompt,
            repromptPassword: repromptPassword
        )
        try await requireUnlocked(accountID: accountID)

        // Block collection updates when any offline mutation (.create/.update/.delete) is still pending
        // so server revisionDate advances cannot trigger spurious 409/400 conflicts on outbox flush.
        if try await database.hasPendingOutbox(
            accountID: accountID,
            entityType: .cipher,
            entityID: existing.id
        ) {
            throw VaultCoreError.invalidInput(
                "Sync pending offline edits for this item before changing its collections."
            )
        }

        // Sharing changes use the same durable claim and uncertainty rules as
        // other mutations. Never expose requested access before confirmation.
        let draft = OutboxDraft(accountID: accountID, opType: .updateCollections, entityType: .cipher,
                                entityID: existing.id, payloadJSON: try OutboxCollectionsPayload(collectionIDs: normalizedIDs).encodedJSON(),
                                lastKnownRevisionDate: existing.revisionDate)
        let commandID = try await mutationCoordinator(for: accountID).run { [database] in
            try await database.withSyncPermit(permit) { db in
                let collections = try db.collections(accountID: accountID)
                let valid = Set(collections.filter { $0.organizationID == orgID }.map(\.id))
                guard normalizedIDs.allSatisfy(valid.contains),
                      try db.cipher(id: existing.id, accountID: accountID) == existing,
                      try !db.hasPendingOutbox(accountID: accountID, entityType: .cipher, entityID: existing.id) else {
                    throw VaultCoreError.conflict("Sync this item and its collections before changing access.")
                }
                return try db.enqueueOutbox(draft)
            }
        }
        do {
            _ = try await sync(lease: lease, forceFullSync: true)
        } catch {
            await scheduleDelivery(lease: lease)
            throw error
        }
        let updatedRow = try await database.withSyncPermit(permit) { db in
            guard try !db.outboxRowsForEntity(accountID: accountID, entityType: .cipher, entityID: existing.id)
                .contains(where: { $0.id == commandID }),
                  let current = try db.cipher(id: existing.id, accountID: accountID),
                  let blob = current.encBlob,
                  try CipherPayload.decode(from: blob).collectionIds?.sorted() == normalizedIDs else {
                throw VaultCoreError.conflict("Collection change not confirmed. Review pending changes before retrying.")
            }
            return current
        }

        return try await finishCipherMutation(
            accountID: accountID,
            cipherRow: updatedRow,
            hasPendingChanges: false,
            pendingIssue: nil,
            changedCipherIDs: [updatedRow.id]
        )
    }

    public func trashCipher(accountID: String, cipherID: String) async throws {
        try await changeVisibility(.trash, accountID: accountID, cipherID: cipherID)
    }

    public func restoreCipher(accountID: String, cipherID: String) async throws {
        try await changeVisibility(.restore, accountID: accountID, cipherID: cipherID)
    }

    public func archiveCipher(accountID: String, cipherID: String) async throws {
        try await changeVisibility(.archive, accountID: accountID, cipherID: cipherID)
    }

    public func unarchiveCipher(accountID: String, cipherID: String) async throws {
        try await changeVisibility(.unarchive, accountID: accountID, cipherID: cipherID)
    }

    private func changeVisibility(_ operation: OutboxOpType, accountID: String, cipherID: String) async throws {
        let lease = try await activeLease(for: accountID)
        let existing = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard existing.edit else {
            throw VaultCoreError.invalidInput("This item cannot be edited with your organization permissions.")
        }
        if operation == .trash || operation == .archive {
            guard existing.reprompt == 0 else {
                throw VaultCoreError.invalidInput("Master password verification is required for this item.")
            }
        }
        // A repeated decision is not a transition. Otherwise an unsent pair
        // could cancel back to a state different from the confirmed base.
        switch operation {
        case .trash where existing.deletedDate != nil, .restore where existing.deletedDate == nil,
             .archive where existing.archivedDate != nil, .unarchive where existing.archivedDate == nil:
            return
        default: break
        }
        let updated: CipherRow
        let timestamp = BitwardenJSON.formatISO8601Date(now())
        switch operation {
        case .trash: updated = Self.copyingCipherRow(existing, deletedDate: .some(timestamp))
        case .restore: updated = Self.copyingCipherRow(existing, deletedDate: .some(nil))
        case .archive: updated = Self.copyingCipherRow(existing, archivedDate: .some(timestamp))
        case .unarchive: updated = Self.copyingCipherRow(existing, archivedDate: .some(nil))
        default: throw VaultCoreError.invalidInput("Expected a visibility operation.")
        }
        let draft = OutboxDraft(
            accountID: accountID, opType: operation, entityType: .cipher, entityID: existing.id,
            payloadJSON: "{}", lastKnownRevisionDate: existing.revisionDate
        )
        try await mutationCoordinator(for: accountID).run { [database] in
            try await database.inTransaction { db in
                guard try db.accepts(lease),
                      try db.cipher(id: existing.id, accountID: accountID) == existing else {
                    throw VaultCoreError.conflict("Item changed before the operation could be saved.")
                }
                try db.enqueueAndCoalesceOutbox(draft, localCipher: updated)
            }
        }
        await startDelivery(lease: lease, kind: .cipher, entityID: existing.id)
        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [existing.id])
    }

    public func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        _ = try await permanentlyDeleteCipherInternal(
            lease: try await activeLease(for: accountID),
            cipherID: cipherID,
            refreshAfterMutation: true
        )
    }

    private func permanentlyDeleteCipherInternal(
        lease: AccountSessionLease,
        cipherID: String,
        refreshAfterMutation: Bool,
        expectedTrashRow: CipherRow? = nil
    ) async throws -> String {
        let accountID = lease.accountID
        try await database.requireSyncPermit(.session(lease))

        let existingRow: CipherRow?
        do {
            existingRow = try await database.cipher(id: cipherID, accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }

        if let existingRow {
            guard existingRow.edit else {
                throw VaultCoreError.invalidInput("This item cannot be edited with your organization permissions.")
            }
            guard existingRow.reprompt == 0 else {
                throw VaultCoreError.invalidInput("Master password verification is required for this item.")
            }
        }

        if let expectedTrashRow, expectedTrashRow != existingRow {
            throw VaultCoreError.conflict("Trash changed before deletion. Refresh and retry.")
        }
        let outboxOp = OutboxDraft(
            accountID: accountID,
            opType: .delete,
            entityType: .cipher,
            entityID: cipherID,
            payloadJSON: "{}",
            lastKnownRevisionDate: existingRow?.revisionDate,
            issue: nil
        )
        do {
            try await mutationCoordinator(for: accountID).run { [database] in
                try await database.inTransaction { db in
                    guard try db.accepts(lease),
                          try db.cipher(id: cipherID, accountID: accountID) == existingRow else {
                        throw VaultCoreError.conflict("Item changed before deletion.")
                    }
                    try db.enqueueAndCoalesceOutbox(outboxOp)
                }
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        await startDelivery(lease: lease, kind: .cipher, entityID: cipherID)
        if refreshAfterMutation {
            await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [cipherID])
        }
        return cipherID
    }

    public func emptyTrash(accountID: String) async throws -> Int {
        let lease = try await activeLease(for: accountID)

        let trashedRows: [CipherRow]
        do {
            trashedRows = try await database.ciphers(accountID: accountID, scope: .trashed)
        } catch {
            throw VaultCoreError.map(error)
        }

        var deletedIDs: [String] = []
        deletedIDs.reserveCapacity(trashedRows.count)
        do {
            for row in trashedRows {
                let resolvedID = try await permanentlyDeleteCipherInternal(
                    lease: lease,
                    cipherID: row.id,
                    refreshAfterMutation: false,
                    expectedTrashRow: row
                )
                deletedIDs.append(resolvedID)
            }
        } catch {
            if !deletedIDs.isEmpty {
                await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: deletedIDs)
            }
            throw error
        }

        if !deletedIDs.isEmpty {
            await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: deletedIDs)
        }
        return deletedIDs.count
    }

    public func recordUse(
        accountID: String,
        cipherID: String,
        context: String
    ) async throws {
        do {
            let lease = try await activeLease(for: accountID)
            let date = now()
            try await database.withSyncPermit(.session(lease)) { db in
                try db.recordUse(of: cipherID, accountID: accountID, context: context, at: date)
            }
        } catch {
            throw VaultCoreError.map(error)
        }
        await reconcileProjections(accountID: accountID, targets: [.autofillRecents])
    }

    // MARK: - Internal Helpers

    func requireRepromptVerificationIfNeeded(
        accountID: String,
        reprompt: Int,
        repromptPassword: String?
    ) async throws {
        guard reprompt != 0 else { return }
        guard let repromptPassword, !repromptPassword.isEmpty else {
            throw VaultCoreError.invalidInput("Master password verification is required for this item.")
        }
        try await verifyMasterPassword(accountID: accountID, password: repromptPassword)
    }

    nonisolated func loadResolvedCipherRow(accountID: String, cipherID: String) async throws -> CipherRow {
        do {
            guard let row = try await database.resolvedCipher(cipherID, accountID: accountID) else {
                throw VaultCoreError.invalidInput("Cipher not found.")
            }
            return row
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    nonisolated func decryptSingleRow(accountID: String, row: CipherRow) async throws -> PlaintextCipher {
        let input = try Self.makeCipherRecordInput(from: row)
        do {
            return try await keyring.decryptDetail(accountID: accountID, record: input)
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    private struct PreparedCipherWrite: Sendable {
        let row: CipherRow
        let operation: OutboxDraft
        let entries: [BlindIndexEntry]
    }

    private nonisolated func prepareCreate(
        accountID: String, draft: PlaintextCipher, encrypted: EncryptedCipherResult,
        blindEntries: [BlindIndexEntry], issue: OutboxIssue?
    ) throws -> PreparedCipherWrite {
        let localID = UUID().uuidString.lowercased()
        let nowISO = BitwardenJSON.formatISO8601Date(now())
        let encBlob = try Self.encodeCipherPayload(encrypted.payload)

        let localRow = CipherRow(
            id: localID,
            accountID: accountID,
            type: draft.type.rawValue,
            folderID: draft.folderID,
            organizationID: draft.organizationID,
            favorite: draft.favorite,
            reprompt: draft.reprompt,
            edit: draft.edit,
            viewPassword: draft.viewPassword,
            revisionDate: nowISO,
            creationDate: nowISO,
            deletedDate: nil,
            archivedDate: nil,
            encName: encrypted.encName.stringValue,
            encNotes: encrypted.encNotes?.stringValue,
            encBlob: encBlob,
            encCipherKey: encrypted.encCipherKey?.stringValue
        )

        let outboxPayload = OutboxCipherPayload(
            type: draft.type,
            name: encrypted.encName,
            notes: encrypted.encNotes,
            folderId: draft.folderID,
            organizationId: draft.organizationID,
            favorite: draft.favorite,
            reprompt: draft.reprompt,
            key: encrypted.encCipherKey,
            payload: encrypted.payload
        )
        let payloadJSON = try Self.encodeOutboxCipherPayload(outboxPayload)
        let outboxDraft = OutboxDraft(
            accountID: accountID,
            opType: .create,
            entityType: .cipher,
            entityID: localID,
            payloadJSON: payloadJSON,
            lastKnownRevisionDate: nil,
            issue: issue
        )

        return PreparedCipherWrite(row: localRow, operation: outboxDraft, entries: blindEntries)
    }

    private nonisolated func commitCipherWrites(
        _ writes: [PreparedCipherWrite], lease: AccountSessionLease, receipts: [String] = [],
        rowReceiptIDs: [String] = [], expected: CipherRow? = nil
    ) async throws {
        let accountID = lease.accountID
        guard let runtime = existingAccountEngine(for: accountID) else { throw VaultCoreError.locked }
        try await runtime.mutationCoordinator.run { [database] in
            guard await runtime.currentSessionLease()?.matches(lease) == true else { throw VaultCoreError.locked }
            try await database.inTransaction { db in
                guard try db.accepts(lease) else {
                    throw VaultCoreError.notAuthenticated
                }
                if let expected, try db.cipher(id: expected.id, accountID: accountID) != expected {
                    throw VaultCoreError.conflict("The item changed while saving. Reload and retry.")
                }
                if let expected, try db.outboxRowsForEntity(
                    accountID: accountID, entityType: .cipher, entityID: expected.id
                ).contains(where: { $0.issue != nil && !($0.opType == .create && $0.issue == .unconfirmedCreate) }) {
                    throw VaultCoreError.conflict("Resolve the pending change before editing.")
                }
                for id in receipts {
                    guard try !db.isPasskeyImportCompleted(id: id, accountID: accountID) else {
                        throw VaultCoreError.conflict("This save has already been imported.")
                    }
                    try db.completePasskeyImport(id: id, accountID: accountID)
                }
                for (offset, write) in writes.enumerated() {
                    try Task.checkCancellation()
                    if !rowReceiptIDs.isEmpty {
                        let receipt = "transfer-row:" + rowReceiptIDs[offset]
                        if try db.isPasskeyImportCompleted(id: receipt, accountID: accountID) { continue }
                        try db.completePasskeyImport(id: receipt, accountID: accountID)
                    }
                    try db.enqueueAndCoalesceOutbox(write.operation, folderID: write.row.folderID, localCipher: write.row)
                    try db.replaceBlindIndexesInCurrentTransaction(
                        accountID: accountID, cipherID: write.row.id, entries: write.entries
                    )
                }
            }
        }
    }

    nonisolated func commitImportedCiphers(
        accountID: String, drafts: [PlaintextCipher], rowReceiptIDs: [String] = [],
        expectedLease: AccountSessionLease? = nil
    ) async throws {
        guard drafts.count <= TransferImportLimits.maxBatchSize else {
            throw VaultCoreError.invalidInput("Import batch is too large.")
        }
        guard rowReceiptIDs.isEmpty || (rowReceiptIDs.count == drafts.count &&
            !rowReceiptIDs.contains("") && Set(rowReceiptIDs).count == drafts.count) else {
            throw VaultCoreError.invalidInput("Import row identities are missing or ambiguous.")
        }
        guard !drafts.isEmpty else { return }
        let lease = try await activeLease(for: accountID)
        if let expectedLease, !lease.matches(expectedLease) { throw VaultCoreError.notAuthenticated }
        var writes: [PreparedCipherWrite] = []
        for draft in drafts {
            try Task.checkCancellation()
            guard draft.organizationID == nil, draft.collectionIDs.isEmpty else {
                throw VaultCoreError.invalidInput("Import requires a personal item.")
            }
            let encrypted = try await keyring.encryptCipher(
                accountID: accountID, plaintext: draft, generatePerItemKey: true
            )
            let blind = try await keyring.computeCipherBlindIndexes(
                accountID: accountID, payload: encrypted.payload,
                encCipherKey: encrypted.encCipherKey, organizationID: nil
            )
            writes.append(try prepareCreate(
                accountID: accountID, draft: draft, encrypted: encrypted,
                blindEntries: blind.map { BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash) }, issue: nil
            ))
        }
        try await commitCipherWrites(writes, lease: lease, rowReceiptIDs: rowReceiptIDs)
        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: writes.map(\.row.id))
        await scheduleDelivery(lease: lease)
    }

    private func enqueueCipherCreate(
        accountID: String, lease: AccountSessionLease,
        draft: PlaintextCipher,
        encrypted: EncryptedCipherResult,
        blindEntries: [BlindIndexEntry],
        receipts: [String],
        issue: OutboxIssue?
    ) async throws -> CipherSummary {
        let write = try prepareCreate(
            accountID: accountID, draft: draft, encrypted: encrypted, blindEntries: blindEntries, issue: issue
        )
        return try await persistAndDeliver(write, lease: lease, receipts: receipts)
    }

    private func persistAndDeliver(
        _ write: PreparedCipherWrite, lease: AccountSessionLease, receipts: [String] = [], expected: CipherRow? = nil
    ) async throws -> CipherSummary {
        let accountID = lease.accountID
        // Construct a safe local result before accepting input. A later failure to
        // read an acknowledgement must never invite the caller to submit twice.
        let local = try await mutationSummary(accountID: accountID, cipherRow: write.row,
                                              hasPendingChanges: true, pendingIssue: write.operation.issue)
        try await commitCipherWrites([write], lease: lease, receipts: receipts, expected: expected)
        await startDelivery(lease: lease, kind: .cipher, entityID: write.row.id)
        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [write.row.id])
        guard let (row, pending) = try? await database.committedCipherState(id: write.row.id, accountID: accountID),
              let current = try? await mutationSummary(accountID: accountID, cipherRow: row,
                                                        hasPendingChanges: pending != nil, pendingIssue: pending?.issue)
        else { return local }
        return current
    }

    private func enqueueCipherUpdate(
        accountID: String,
        existing: CipherRow,
        lease: AccountSessionLease,
        cipher: PlaintextCipher,
        encrypted: EncryptedCipherResult,
        blindEntries: [BlindIndexEntry],
        receipts: [String]
    ) async throws -> CipherSummary {
        let nowISO = BitwardenJSON.formatISO8601Date(now())
        let encBlob = try Self.encodeCipherPayload(encrypted.payload)

        let localRow = CipherRow(
            id: existing.id,
            accountID: accountID,
            type: cipher.type.rawValue,
            folderID: cipher.folderID,
            organizationID: cipher.organizationID,
            favorite: cipher.favorite,
            reprompt: cipher.reprompt,
            edit: cipher.edit,
            viewPassword: cipher.viewPassword,
            revisionDate: nowISO,
            creationDate: existing.creationDate,
            deletedDate: existing.deletedDate,
            archivedDate: existing.archivedDate,
            encName: encrypted.encName.stringValue,
            encNotes: encrypted.encNotes?.stringValue,
            encBlob: encBlob,
            encCipherKey: encrypted.encCipherKey?.stringValue
        )

        let outboxPayload = OutboxCipherPayload(
            type: cipher.type,
            name: encrypted.encName,
            notes: encrypted.encNotes,
            folderId: cipher.folderID,
            organizationId: cipher.organizationID,
            favorite: cipher.favorite,
            reprompt: cipher.reprompt,
            key: encrypted.encCipherKey,
            payload: encrypted.payload
        )
        let payloadJSON = try Self.encodeOutboxCipherPayload(outboxPayload)
        let basePayloadJSON = Self.encodeBaseOutboxPayload(from: existing)
        let outboxDraft = OutboxDraft(
            accountID: accountID,
            opType: .update,
            entityType: .cipher,
            entityID: existing.id,
            payloadJSON: payloadJSON,
            lastKnownRevisionDate: existing.revisionDate,
            basePayloadJSON: basePayloadJSON,
            issue: nil
        )

        let write = PreparedCipherWrite(row: localRow, operation: outboxDraft, entries: blindEntries)
        return try await persistAndDeliver(write, lease: lease, receipts: receipts, expected: existing)
    }

    private func finishCipherMutation(
        accountID: String,
        cipherRow: CipherRow,
        hasPendingChanges: Bool,
        pendingIssue: OutboxIssue?,
        changedCipherIDs: [String]
    ) async throws -> CipherSummary {
        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: changedCipherIDs)

        return try await mutationSummary(accountID: accountID, cipherRow: cipherRow,
                                         hasPendingChanges: hasPendingChanges, pendingIssue: pendingIssue)
    }

    private func mutationSummary(accountID: String, cipherRow: CipherRow, hasPendingChanges: Bool,
                                 pendingIssue: OutboxIssue?) async throws -> CipherSummary {
        let input = try Self.makeCipherRecordInput(
            from: cipherRow,
            hasPendingChanges: hasPendingChanges,
            pendingIssue: pendingIssue
        )
        let decrypted: [CipherSummary]
        do {
            decrypted = try await keyring.decryptSummaries(
                accountID: accountID,
                records: [input],
                onMissingKey: .placeholder()
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        guard let summary = decrypted.first else {
            throw VaultCoreError.crypto("Unable to build summary for mutated cipher.")
        }
        return summary
    }

    nonisolated func postVaultMutationRefresh(
        accountID: String,
        changedCipherIDs: [String]
    ) async {
        guard let runtime = existingAccountEngine(for: accountID),
              await runtime.currentSessionLease() != nil else { return }
        await runtime.runNonThrowing { _ in
            await self.patchSummaryCache(accountID: accountID, changedCipherIDs: changedCipherIDs)
            await self.reconcileProjections(accountID: accountID)
            self.emit(.vaultChanged(accountID: accountID))
        }
    }

    /// Reconciles all out-of-date external projections for `accountID` through that account's
    /// dedicated single-flight, revision-driven `ProjectionCoordinator` on `AccountEngine`.
    nonisolated func reconcileProjections(
        accountID: String,
        targets: Set<ProjectionTarget>? = nil,
        forceTargets: Set<ProjectionTarget> = [],
        expectedLease: AccountSessionLease? = nil
    ) async {
        guard let runtime = existingAccountEngine(for: accountID),
              let lease = await runtime.currentSessionLease(),
              expectedLease?.matches(lease) != false else { return }
        let handlers = ProjectionCoordinator.Handlers(
            publishAutoFillSnapshot: { [weak self] acctID in
                guard let self, (try? await self.database.accepts(lease)) == true else { return false }
                return await self.performAutoFillSnapshotPublish(accountID: acctID)
            },
            publishAutoFillRecents: { [weak self] acctID in
                guard let self, (try? await self.database.accepts(lease)) == true else { return false }
                return await self.performAutoFillRecentsPublish(accountID: acctID)
            },
            publishSSHIdentities: { [weak self] acctID in
                guard let self, (try? await self.database.accepts(lease)) == true else { return false }
                return await self.performSSHIdentitiesProjectionPublish(accountID: acctID)
            },
            publishOSCredentialStore: { [weak self] acctID in
                guard let self, (try? await self.database.accepts(lease)) == true else { return false }
                return await IdentityPublicationContext.$lease.withValue(lease) {
                    await self.performOSCredentialStoreProjectionPublish(accountID: acctID)
                }
            },
            publishDelta: { [weak self] acctID, target, ids in
                guard let self, (try? await self.database.accepts(lease)) == true else { return false }
                if target == .autofillSnapshot {
                    return await self.performAutoFillSnapshotDeltaPublish(accountID: acctID, changedCipherIDs: ids)
                }
                guard let engine = try? await self.syncEngine(for: acctID) else { return false }
                return await IdentityPublicationContext.$lease.withValue(lease) {
                    await engine.publishIncrementalDiff(accountID: acctID, changedCipherIDs: ids)
                }
            }
        )
        await runtime.projectionCoordinator.reconcile(
            accountID: accountID,
            targets: targets,
            forceTargets: forceTargets,
            handlers: handlers,
            lease: lease
        )
    }

    private nonisolated func performAutoFillRecentsPublish(accountID: String) async -> Bool {
        guard let snapshotStore else { return true }
        guard await keyring.isUnlocked(accountID: accountID),
              let snapshotKey = try? await keyring.deriveAutoFillSnapshotKey(accountID: accountID) else {
            return false
        }
        defer { snapshotKey.erase() }

        guard let recentIDs = try? await database.recentItemIDs(accountID: accountID, limit: 100) else { return false }
        do {
            try await snapshotStore.publishRecents(
                accountID: accountID,
                recentCipherIDs: recentIDs,
                snapshotKey: snapshotKey
            )
            return true
        } catch SecurityBridgeError.notFound {
            // No `.ovsnap` exists yet — publish a full snapshot instead so recents is captured.
            return await performAutoFillSnapshotPublish(accountID: accountID)
        } catch {
            return false
        }
    }

    private func performSSHIdentitiesProjectionPublish(accountID: String) async -> Bool {
        guard sshAgentEnabled else { return true }
        guard await keyring.isUnlocked(accountID: accountID) else { return false }
        return await refreshSSHPublicIdentitiesBestEffort(accountID: accountID)
    }

    private nonisolated func performOSCredentialStoreProjectionPublish(accountID: String) async -> Bool {
        guard await keyring.isUnlocked(accountID: accountID) else { return false }
        guard let engine = try? await syncEngine(for: accountID) else { return false }
        return await engine.publishAllIdentities(accountID: accountID)
    }

    /// O(|changed|) incremental `.ovdel v3` delta append for single-item or small batch mutations.
    /// Returns `true` when the delta was durably appended and `false` when a full compacted base
    /// rewrite is required (no base exists yet or compaction threshold crossed).
    private nonisolated func performAutoFillSnapshotDeltaPublish(
        accountID: String,
        changedCipherIDs: [String]
    ) async -> Bool {
        guard let snapshotStore else { return true }
        guard !changedCipherIDs.isEmpty else { return true }
        guard await keyring.isUnlocked(accountID: accountID),
              let snapshotKey = try? await keyring.deriveAutoFillSnapshotKey(accountID: accountID) else {
            return false
        }
        defer { snapshotKey.erase() }

        guard let deltaInput = try? await database.snapshotDelta(
            accountID: accountID, changedIDs: changedCipherIDs, date: now()
        ) else { return false }
        do {
            let result = try await snapshotStore.publishDelta(deltaInput, snapshotKey: snapshotKey)
            if case .appended = result {
                return true
            }
            return false
        } catch {
            return false
        }
    }

    private nonisolated func performAutoFillSnapshotPublish(accountID: String) async -> Bool {
        guard let snapshotStore else { return true }
        guard await keyring.isUnlocked(accountID: accountID) else {
            return false
        }
        guard let snapshotKey = try? await keyring.deriveAutoFillSnapshotKey(accountID: accountID) else {
            return false
        }
        defer { snapshotKey.erase() }

        guard let input = try? await database.snapshotBase(accountID: accountID, date: now()) else { return false }
        do {
            _ = try await snapshotStore.publish(input, snapshotKey: snapshotKey)
            return true
        } catch {
            return false
        }
    }
}
