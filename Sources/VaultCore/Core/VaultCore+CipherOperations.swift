import Foundation
import VaultPrimitives
import VaultAutoFillEngine

extension VaultContainer {
    // MARK: - Redacted JIT Single-Item Inspection & TOTP

    public func cipherDetail(
        accountID: String,
        cipherID: String
    ) async throws -> CipherDetailView {
        try await withPinnedEngineIfPresent(for: accountID) { engine in
            try await engine.run { _ in
                try await self.requireUnlocked(accountID: accountID)

                let row = try await self.loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
                let detail = try await self.decryptSingleRow(accountID: accountID, row: row)
                return CipherDetailView(redacting: detail)
            }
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
        do {
            encrypted = try await keyring.encryptCipher(
                accountID: accountID,
                plaintext: draft,
                generatePerItemKey: true
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        let client = try await apiClient(for: accountID)
        let encryptedFor: String? = draft.organizationID == nil
            ? try? await database.remoteUserID(for: accountID)
            : nil
        let request = CipherRequest(
            type: draft.type,
            name: encrypted.encName,
            notes: encrypted.encNotes,
            folderId: draft.folderID,
            organizationId: draft.organizationID,
            favorite: draft.favorite,
            reprompt: draft.reprompt,
            key: encrypted.encCipherKey,
            payload: encrypted.payload,
            encryptedFor: encryptedFor
        )

        let created: CipherResponse
        do {
            if draft.organizationID != nil {
                created = try await client.createCipherWithCollections(
                    CipherCreateWithCollectionsRequest(cipher: request, collectionIds: draft.collectionIDs),
                    accountID: accountID,
                    lease: lease
                )
            } else {
                created = try await client.createCipher(
                    request,
                    accountID: accountID,
                    lease: lease
                )
            }
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        let serverRow = try Self.makeCipherRow(from: created, accountID: accountID)
        let delta = try await commitServerCipherWrite(
            serverRow,
            lease: lease,
            receipts: receipts
        )
        return try await finishCipherMutation(
            accountID: accountID,
            cipherRow: serverRow,
            changedCipherIDs: [serverRow.id],
            delta: delta,
            lease: lease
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
        do {
            encrypted = try await keyring.encryptCipher(
                accountID: accountID,
                plaintext: cipher,
                generatePerItemKey: true,
                existingEncCipherKey: existingEncCipherKey,
                existingAttachments: existingAttachments
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        let client = try await apiClient(for: accountID)
        let encryptedFor: String? = cipher.organizationID == nil
            ? try? await database.remoteUserID(for: accountID)
            : nil
        let request = CipherRequest(
            type: cipher.type,
            name: encrypted.encName,
            notes: encrypted.encNotes,
            folderId: cipher.folderID,
            organizationId: cipher.organizationID,
            favorite: cipher.favorite,
            reprompt: cipher.reprompt,
            key: encrypted.encCipherKey,
            payload: encrypted.payload,
            lastKnownRevision: RevisionTimestamp(rawValue: existing.revisionDate),
            encryptedFor: encryptedFor
        )

        let updated: CipherResponse
        do {
            updated = try await client.updateCipher(
                id: existing.id,
                request: request,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        let serverRow = try Self.makeCipherRow(from: updated, accountID: accountID)
        let delta = try await commitServerCipherWrite(
            serverRow,
            lease: lease,
            receipts: receipts
        )
        return try await finishCipherMutation(
            accountID: accountID,
            cipherRow: serverRow,
            changedCipherIDs: [serverRow.id],
            delta: delta,
            lease: lease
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

        try await requireRepromptVerificationIfNeeded(
            accountID: accountID,
            reprompt: existing.reprompt,
            repromptPassword: repromptPassword
        )
        try await requireUnlocked(accountID: accountID)

        let collections = try await database.collections(accountID: accountID)
        let valid = Set(collections.filter { $0.organizationID == orgID }.map(\.id))
        guard normalizedIDs.allSatisfy(valid.contains) else {
            throw VaultCoreError.invalidInput("One or more selected collections do not belong to this organization.")
        }

        let client = try await apiClient(for: accountID)
        do {
            try await client.updateCipherCollections(
                id: existing.id,
                collectionIDs: normalizedIDs,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        let authoritativeRow: CipherRow?
        if let fetched = try? await client.fetchCipher(id: existing.id, accountID: accountID, lease: lease) {
            authoritativeRow = try Self.makeCipherRow(from: fetched, accountID: accountID)
        } else {
            authoritativeRow = nil
        }

        let (committedRow, delta): (CipherRow, CommittedCipherDelta) = try await withPinnedEngineIfPresent(for: accountID) { runtime in
            try await runtime.mutationCoordinator.run { [database, authoritativeRow, normalizedIDs] () async throws -> (CipherRow, CommittedCipherDelta) in
                try await self.requireActiveLease(lease)
                let result = try await database.inTransaction { db -> (UInt64, [CipherRow], UInt64, CipherRow) in
                    let prevRev = db.searchRequiredRevision(accountID: accountID)
                    if let authoritativeRow {
                        let applied = try db.upsertCiphersInCurrentTransaction([authoritativeRow])
                        let nextRev = db.searchRequiredRevision(accountID: accountID)
                        let effective: CipherRow
                        if let first = applied.first {
                            effective = first
                        } else if let current = try db.cipher(id: existing.id, accountID: accountID) {
                            effective = current
                        } else {
                            effective = authoritativeRow
                        }
                        return (prevRev, applied, nextRev, effective)
                    } else {
                        guard let latest = try db.cipher(id: existing.id, accountID: accountID) else {
                            throw VaultCoreError.invalidInput("Cipher not found.")
                        }
                        var payload = try latest.encBlob.map(CipherPayload.decode(from:)) ?? CipherPayload()
                        payload.collectionIds = normalizedIDs
                        let patched = try Self.copyingCipherRow(
                            latest,
                            encBlob: Self.encodeCipherPayload(payload),
                            revisionDate: latest.revisionDate
                        )
                        let applied = try db.upsertCiphersInCurrentTransaction([patched])
                        let nextRev = db.searchRequiredRevision(accountID: accountID)
                        return (prevRev, applied, nextRev, applied.first ?? patched)
                    }
                }
                for row in result.1 {
                    runtime.mutationLedger.recordCipherUpsert(
                        id: row.id,
                        revisionOrderKey: RevisionTimestamp.orderingKey(row.revisionDate)
                    )
                }
                let delta = CommittedCipherDelta(
                    previousSearchRevision: result.0,
                    committedSearchRevision: result.2,
                    upsertedRows: result.1,
                    deletedCipherIDs: []
                )
                return (result.3, delta)
            }
        }

        return try await finishCipherMutation(
            accountID: accountID,
            cipherRow: committedRow,
            changedCipherIDs: [committedRow.id],
            delta: delta,
            lease: lease
        )
    }

    private enum CipherVisibilityOp {
        case trash
        case restore
        case archive
        case unarchive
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

    private func changeVisibility(_ operation: CipherVisibilityOp, accountID: String, cipherID: String) async throws {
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
        switch operation {
        case .trash where existing.deletedDate != nil, .restore where existing.deletedDate == nil,
             .archive where existing.archivedDate != nil, .unarchive where existing.archivedDate == nil:
            return
        default: break
        }

        let client = try await apiClient(for: accountID)
        let authoritativeRow: CipherRow?
        let fallbackDeletedDate: String?
        do {
            switch operation {
            case .trash:
                try await client.softDeleteCipher(id: existing.id, accountID: accountID, lease: lease)
                if let fetched = try? await client.fetchCipher(id: existing.id, accountID: accountID, lease: lease),
                   fetched.deletedDate != nil {
                    authoritativeRow = try Self.makeCipherRow(from: fetched, accountID: accountID)
                    fallbackDeletedDate = nil
                } else {
                    authoritativeRow = nil
                    fallbackDeletedDate = BitwardenJSON.formatISO8601Date(now())
                }
            case .restore:
                let remote = try await client.restoreCipher(id: existing.id, accountID: accountID, lease: lease)
                authoritativeRow = try Self.makeCipherRow(from: remote, accountID: accountID)
                fallbackDeletedDate = nil
            case .archive:
                let remote = try await client.archiveCipher(id: existing.id, accountID: accountID, lease: lease)
                authoritativeRow = try Self.makeCipherRow(from: remote, accountID: accountID)
                fallbackDeletedDate = nil
            case .unarchive:
                let remote = try await client.unarchiveCipher(id: existing.id, accountID: accountID, lease: lease)
                authoritativeRow = try Self.makeCipherRow(from: remote, accountID: accountID)
                fallbackDeletedDate = nil
            }
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        let delta: CommittedCipherDelta = try await withPinnedEngineIfPresent(for: accountID) { runtime in
            try await runtime.mutationCoordinator.run { [database, authoritativeRow, fallbackDeletedDate] () async throws -> CommittedCipherDelta in
                try await self.requireActiveLease(lease)
                let result = try await database.inTransaction { db -> (UInt64, [CipherRow], UInt64) in
                    let prevRev = db.searchRequiredRevision(accountID: accountID)
                    if let updated = authoritativeRow {
                        let applied = try db.upsertCiphersInCurrentTransaction([updated])
                        let nextRev = db.searchRequiredRevision(accountID: accountID)
                        return (prevRev, applied, nextRev)
                    } else {
                        guard let latest = try db.cipher(id: existing.id, accountID: accountID) else {
                            return (prevRev, [], prevRev)
                        }
                        try db.setCipherVisibilityInCurrentTransaction(
                            id: latest.id,
                            accountID: accountID,
                            deletedDate: fallbackDeletedDate,
                            archivedDate: latest.archivedDate
                        )
                        let refreshed = Self.copyingCipherRow(latest, deletedDate: .some(fallbackDeletedDate))
                        let nextRev = db.searchRequiredRevision(accountID: accountID)
                        return (prevRev, [refreshed], nextRev)
                    }
                }
                for row in result.1 {
                    runtime.mutationLedger.recordCipherUpsert(
                        id: row.id,
                        revisionOrderKey: RevisionTimestamp.orderingKey(row.revisionDate)
                    )
                }
                return CommittedCipherDelta(
                    previousSearchRevision: result.0,
                    committedSearchRevision: result.2,
                    upsertedRows: result.1,
                    deletedCipherIDs: []
                )
            }
        }
        let mutatedTypeRaw = delta.upsertedRows.first?.type ?? authoritativeRow?.type ?? existing.type
        let mutatedTypes = CipherType(rawValue: mutatedTypeRaw).map { [$0] }
        await postVaultMutationRefresh(
            accountID: accountID,
            changedCipherIDs: [existing.id],
            mutatedCipherTypes: mutatedTypes,
            delta: delta,
            lease: lease
        )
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
        try await requireActiveLease(lease)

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

        let client = try await apiClient(for: accountID)
        do {
            try await client.deleteCipher(id: cipherID, accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            if case .httpStatus(404, _, _) = error {
                // Already deleted on server.
            } else {
                throw VaultCoreError.mapNetworkingError(error)
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        let delta: CommittedCipherDelta
        do {
            delta = try await withPinnedEngineIfPresent(for: accountID) { runtime in
                try await runtime.mutationCoordinator.run { [database] () async throws -> CommittedCipherDelta in
                    try await self.requireActiveLease(lease)
                    let (prevRev, nextRev, didDeleteRow) = try await database.inTransaction { db -> (UInt64, UInt64, Bool) in
                        let prev = db.searchRequiredRevision(accountID: accountID)
                        let deleted: Bool
                        do {
                            try db.deleteCipher(id: cipherID, accountID: accountID)
                            deleted = true
                        } catch VaultStorageError.notFound {
                            deleted = false
                        }
                        let next = db.searchRequiredRevision(accountID: accountID)
                        return (prev, next, deleted)
                    }
                    runtime.mutationLedger.recordCipherDelete(id: cipherID, countsAsCommit: didDeleteRow)
                    return CommittedCipherDelta(
                        previousSearchRevision: prevRev,
                        committedSearchRevision: nextRev,
                        upsertedRows: [],
                        deletedCipherIDs: [cipherID]
                    )
                }
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        let deletedTypes = existingRow.flatMap { CipherType(rawValue: $0.type) }.map { [$0] }
        if refreshAfterMutation {
            await postVaultMutationRefresh(
                accountID: accountID,
                changedCipherIDs: [cipherID],
                mutatedCipherTypes: deletedTypes,
                delta: delta,
                lease: lease
            )
        } else {
            await patchSummaryCache(
                accountID: accountID,
                changedCipherIDs: [cipherID],
                delta: delta,
                lease: lease
            )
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
        var deletedTypes: [CipherType] = []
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
                if let type = CipherType(rawValue: row.type) {
                    deletedTypes.append(type)
                }
            }
        } catch {
            if !deletedIDs.isEmpty {
                await postVaultMutationRefresh(
                    accountID: accountID,
                    changedCipherIDs: deletedIDs,
                    mutatedCipherTypes: deletedTypes.isEmpty ? nil : deletedTypes,
                    skipIndexPatch: true,
                    lease: lease
                )
            }
            throw error
        }

        if !deletedIDs.isEmpty {
            await postVaultMutationRefresh(
                accountID: accountID,
                changedCipherIDs: deletedIDs,
                mutatedCipherTypes: deletedTypes.isEmpty ? nil : deletedTypes,
                skipIndexPatch: true,
                lease: lease
            )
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
            try await requireActiveLease(lease)
            let date = now()
            try await database.inTransaction { db in
                try db.recordUse(of: cipherID, accountID: accountID, context: context, at: date)
            }
        } catch {
            throw VaultCoreError.map(error)
        }
        await refreshDerivedProjections(accountID: accountID, targets: [.autofillSnapshot])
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

    func loadResolvedCipherRow(accountID: String, cipherID: String) async throws -> CipherRow {
        do {
            guard let row = try await database.cipher(id: cipherID, accountID: accountID) else {
                throw VaultCoreError.invalidInput("Cipher not found.")
            }
            return row
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    func decryptSingleRow(accountID: String, row: CipherRow) async throws -> PlaintextCipher {
        let input = try Self.makeCipherRecordInput(from: row)
        do {
            return try await keyring.decryptDetail(accountID: accountID, record: input)
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    private func commitServerCipherWrite(
        _ row: CipherRow,
        lease: AccountSessionLease,
        receipts: [String] = []
    ) async throws -> CommittedCipherDelta {
        let accountID = lease.accountID
        return try await withPinnedEngineIfPresent(for: accountID) { runtime in
            try await runtime.mutationCoordinator.run { [database] () async throws -> CommittedCipherDelta in
                guard runtime.sessionActor.matchesActiveLease(lease) else { throw VaultCoreError.locked }
                let result = try await database.inTransaction { db -> (UInt64, [CipherRow], UInt64) in
                    let prevRev = db.searchRequiredRevision(accountID: accountID)
                    for id in receipts {
                        try db.completePasskeyImport(id: id, accountID: accountID)
                    }
                    let applied = try db.upsertCiphersInCurrentTransaction([row])
                    let nextRev = db.searchRequiredRevision(accountID: accountID)
                    return (prevRev, applied, nextRev)
                }
                for appliedRow in result.1 {
                    runtime.mutationLedger.recordCipherUpsert(
                        id: appliedRow.id,
                        revisionOrderKey: RevisionTimestamp.orderingKey(appliedRow.revisionDate)
                    )
                }
                return CommittedCipherDelta(
                    previousSearchRevision: result.0,
                    committedSearchRevision: result.2,
                    upsertedRows: result.1,
                    deletedCipherIDs: []
                )
            }
        }
    }

    @discardableResult
    func commitImportedCiphers(
        accountID: String,
        drafts: [PlaintextCipher],
        expectedLease: AccountSessionLease? = nil,
        refreshAfterCommit: Bool = true
    ) async throws -> [String] {
        guard !drafts.isEmpty else { return [] }
        let lease = try await activeLease(for: accountID)
        if let expectedLease, !lease.matches(expectedLease) { throw VaultCoreError.locked }
        let client = try await apiClient(for: accountID)
        let encryptedFor = try? await database.remoteUserID(for: accountID)

        var confirmed: [CipherRow] = []
        confirmed.reserveCapacity(drafts.count)

        for draft in drafts {
            try Task.checkCancellation()
            guard draft.organizationID == nil, draft.collectionIDs.isEmpty else {
                throw VaultCoreError.invalidInput("Import requires a personal item.")
            }

            let encrypted = try await keyring.encryptCipher(
                accountID: accountID, plaintext: draft, generatePerItemKey: true
            )
            let request = CipherRequest(
                type: draft.type,
                name: encrypted.encName,
                notes: encrypted.encNotes,
                folderId: draft.folderID,
                organizationId: nil,
                favorite: draft.favorite,
                reprompt: draft.reprompt,
                key: encrypted.encCipherKey,
                payload: encrypted.payload,
                encryptedFor: encryptedFor
            )
            let created: CipherResponse
            do {
                created = try await client.createCipher(request, accountID: accountID, lease: lease)
            } catch let error as NetworkingError {
                throw VaultCoreError.mapNetworkingError(error)
            } catch {
                throw VaultCoreError.map(error)
            }
            confirmed.append(try Self.makeCipherRow(from: created, accountID: accountID))
        }

        guard !confirmed.isEmpty else { return [] }
        let immutableConfirmed = confirmed
        let delta: CommittedCipherDelta = try await withPinnedEngineIfPresent(for: accountID) { runtime in
            try await runtime.mutationCoordinator.run { [database, immutableConfirmed] () async throws -> CommittedCipherDelta in
                guard runtime.sessionActor.matchesActiveLease(lease) else { throw VaultCoreError.locked }
                let result = try await database.inTransaction { db -> (UInt64, [CipherRow], UInt64) in
                    let prevRev = db.searchRequiredRevision(accountID: accountID)
                    let applied = try db.upsertCiphersInCurrentTransaction(immutableConfirmed)
                    let nextRev = db.searchRequiredRevision(accountID: accountID)
                    return (prevRev, applied, nextRev)
                }
                runtime.mutationLedger.recordCipherUpserts(
                    result.1.map { (id: $0.id, revisionOrderKey: RevisionTimestamp.orderingKey($0.revisionDate)) }
                )
                return CommittedCipherDelta(
                    previousSearchRevision: result.0,
                    committedSearchRevision: result.2,
                    upsertedRows: result.1,
                    deletedCipherIDs: []
                )
            }
        }
        let ids = confirmed.map(\.id)
        let types = confirmed.compactMap { CipherType(rawValue: $0.type) }
        if refreshAfterCommit {
            await postVaultMutationRefresh(
                accountID: accountID,
                changedCipherIDs: ids,
                mutatedCipherTypes: types.isEmpty ? nil : types,
                delta: delta,
                lease: lease
            )
        } else {
            await patchSummaryCache(
                accountID: accountID,
                changedCipherIDs: ids,
                delta: delta,
                lease: lease
            )
        }
        return ids
    }

    private func finishCipherMutation(
        accountID: String,
        cipherRow: CipherRow,
        changedCipherIDs: [String],
        delta: CommittedCipherDelta? = nil,
        lease: AccountSessionLease? = nil
    ) async throws -> CipherSummary {
        let mutatedTypes = CipherType(rawValue: cipherRow.type).map { [$0] }
        await postVaultMutationRefresh(
            accountID: accountID,
            changedCipherIDs: changedCipherIDs,
            mutatedCipherTypes: mutatedTypes,
            delta: delta,
            lease: lease
        )
        return try await mutationSummary(accountID: accountID, cipherRow: cipherRow)
    }

    private func mutationSummary(accountID: String, cipherRow: CipherRow) async throws -> CipherSummary {
        let input = try Self.makeCipherRecordInput(from: cipherRow)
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

    func postVaultMutationRefresh(
        accountID: String,
        changedCipherIDs: [String]
    ) async {
        await postVaultMutationRefresh(
            accountID: accountID,
            changedCipherIDs: changedCipherIDs,
            mutatedCipherTypes: nil,
            delta: nil,
            skipIndexPatch: false,
            lease: nil
        )
    }

    func postVaultMutationRefresh(
        accountID: String,
        changedCipherIDs: [String],
        mutatedCipherTypes: [CipherType]?,
        delta: CommittedCipherDelta? = nil,
        skipIndexPatch: Bool = false,
        lease: AccountSessionLease? = nil
    ) async {
        _ = await sessionRegistry.withEngineIfPresentNonThrowing(for: accountID) { runtime in
            guard let activeLease = lease ?? runtime.currentSessionLease(),
                  runtime.sessionActor.matchesActiveLease(activeLease) else { return }
            await runtime.runNonThrowing { _ in
                if !skipIndexPatch {
                    await self.patchSummaryCache(
                        accountID: accountID,
                        changedCipherIDs: changedCipherIDs,
                        delta: delta,
                        lease: activeLease
                    )
                }
                let targets: Set<DerivedProjectionTarget>
                if let mutatedCipherTypes {
                    let sshEnabled = await self.sshAgentController.isEnabled
                    targets = DerivedProjectionTarget.targets(
                        for: mutatedCipherTypes,
                        sshAgentEnabled: sshEnabled
                    )
                } else {
                    targets = DerivedProjectionTarget.all
                }
                if !targets.isEmpty {
                    if self.configuration.projectionDebounceDelay > .zero {
                        await self.scheduleDebouncedDerivedProjections(
                            accountID: accountID,
                            delay: self.configuration.projectionDebounceDelay,
                            targets: targets,
                            expectedLease: activeLease
                        )
                    } else {
                        await self.refreshDerivedProjections(
                            accountID: accountID,
                            targets: targets,
                            expectedLease: activeLease
                        )
                    }
                }
                self.emit(.vaultChanged(accountID: accountID))
            }
        }
    }

    private func makeProjectionHandlers(
        lease: AccountSessionLease
    ) -> DerivedProjectionRefresher.Handlers {
        DerivedProjectionRefresher.Handlers(
            publishAutoFillSnapshot: { [weak self] acctID in
                guard let self, await self.isLeaseActive(lease) else { return false }
                return await self.performAutoFillSnapshotPublish(accountID: acctID)
            },
            publishSSHIdentities: { [weak self] acctID in
                guard let self, await self.isLeaseActive(lease) else { return false }
                return await self.performSSHIdentitiesProjectionPublish(accountID: acctID)
            },
            publishOSCredentialStore: { [weak self] acctID in
                guard let self, await self.isLeaseActive(lease) else { return false }
                return await self.performOSCredentialStoreProjectionPublish(accountID: acctID, lease: lease)
            }
        )
    }

    /// Schedules a non-blocking debounced derived projection refresh for `accountID`.
    func scheduleDebouncedDerivedProjections(
        accountID: String,
        delay: Duration,
        targets: Set<DerivedProjectionTarget>,
        expectedLease: AccountSessionLease? = nil
    ) async {
        _ = await sessionRegistry.withEngineIfPresentNonThrowing(for: accountID) { runtime in
            guard let lease = runtime.currentSessionLease(),
                  expectedLease?.matches(lease) != false else { return }
            let handlers = self.makeProjectionHandlers(lease: lease)
            await runtime.projectionRefresher.scheduleDebounced(delay: delay, targets: targets, handlers: handlers)
        }
    }

    /// Runs a single-flight coalesced refresh for derived projections of `accountID`
    /// (`snapshot.ovsnap`, `ASCredentialIdentityStore`, and macOS SSH public identities).
    func refreshDerivedProjections(
        accountID: String,
        targets: Set<DerivedProjectionTarget>,
        expectedLease: AccountSessionLease? = nil
    ) async {
        _ = await sessionRegistry.withEngineIfPresentNonThrowing(for: accountID) { runtime in
            guard let lease = runtime.currentSessionLease(),
                  expectedLease?.matches(lease) != false else { return }
            let handlers = self.makeProjectionHandlers(lease: lease)
            await runtime.projectionRefresher.refresh(targets: targets, handlers: handlers)
        }
    }

    private func performSSHIdentitiesProjectionPublish(accountID: String) async -> Bool {
        guard await sshAgentController.isEnabled else { return true }
        guard await keyring.isUnlocked(accountID: accountID) else { return false }
        return await refreshSSHPublicIdentitiesBestEffort(accountID: accountID)
    }

    private func performOSCredentialStoreProjectionPublish(
        accountID: String,
        lease: AccountSessionLease
    ) async -> Bool {
        guard await keyring.isUnlocked(accountID: accountID) else { return false }
        guard let engine = try? await syncEngine(for: accountID) else { return false }
        return await engine.publishAllIdentities(accountID: accountID, lease: lease)
    }

    private func performAutoFillSnapshotPublish(accountID: String) async -> Bool {
        guard let snapshotStore else { return true }
        guard await keyring.isUnlocked(accountID: accountID) else {
            return false
        }

        guard let input = try? await database.snapshotBase(accountID: accountID, date: now()) else { return false }
        do {
            _ = try await snapshotStore.publish(input, keyring: keyring)
            return true
        } catch {
            return false
        }
    }
}
