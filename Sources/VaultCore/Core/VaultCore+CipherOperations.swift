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
            return CipherDetailView(redacting: detail, id: row.id)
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
        return CipherEditDraft(redacting: detail, id: row.id)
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

        for row in activeRows where totpIDs.contains(row.id) {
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
                    cipherID: row.id,
                    code: code,
                    secondsRemaining: remaining,
                    period: config.period
                )
            )
        }
        return snapshots
    }

    // MARK: - Cipher Mutations (Online + Offline Outbox Coalescing)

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
        return try await updatePlaintextCipher(accountID: accountID, cipher: updatedDetail)
    }

    package func createPlaintextCipher(
        accountID: String,
        draft rawDraft: PlaintextCipher
    ) async throws -> CipherSummary {
        try await requireUnlocked(accountID: accountID)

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
            let syncedCollections = (try? await database.collections(accountID: accountID)) ?? []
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
            lastKnownRevisionDate: nil,
            encryptedFor: accountID
        )

        let hasUnmappedFolder = await hasPendingFolderCreate(accountID: accountID, folderID: draft.folderID)

        // Attempt online creation outside VaultMutationCoordinator unless referencing an offline-only folder ID.
        if !hasUnmappedFolder,
           let lease = try? await activeLease(for: accountID),
           let client = try? await apiClient(for: accountID) {
            do {
                let response: CipherResponse
                if !draft.collectionIDs.isEmpty {
                    response = try await client.createCipherWithCollections(
                        CipherCreateWithCollectionsRequest(
                            cipher: request,
                            collectionIds: draft.collectionIDs
                        ),
                        accountID: accountID,
                        lease: lease
                    )
                } else {
                    response = try await client.createCipher(
                        request,
                        accountID: accountID,
                        lease: lease
                    )
                }

                let serverRow = try Self.makeCipherRow(from: response, accountID: accountID)
                try await mutationCoordinator(for: accountID).run { [database] in
                    try await database.upsertCiphers([serverRow])
                    try await database.replaceBlindIndexes(
                        accountID: accountID,
                        cipherID: serverRow.id,
                        entries: blindEntries
                    )
                }

                return try await finishCipherMutation(
                    accountID: accountID,
                    cipherRow: serverRow,
                    hasPendingChanges: false,
                    pendingIssue: nil,
                    changedCipherIDs: [serverRow.id]
                )
            } catch let error as NetworkingError {
                if error == .cipherCreateUnconfirmed {
                    return try await enqueueOfflineCipherCreate(
                        accountID: accountID,
                        draft: draft,
                        encrypted: encrypted,
                        blindEntries: blindEntries,
                        issue: .unconfirmedCreate
                    )
                }
                if Self.shouldQueueOffline(error) {
                    return try await enqueueOfflineCipherCreate(
                        accountID: accountID,
                        draft: draft,
                        encrypted: encrypted,
                        blindEntries: blindEntries,
                        issue: nil
                    )
                }
                throw VaultCoreError.mapNetworkingError(error)
            } catch let error as VaultCoreError {
                throw error
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        return try await enqueueOfflineCipherCreate(
            accountID: accountID,
            draft: draft,
            encrypted: encrypted,
            blindEntries: blindEntries,
            issue: nil
        )
    }

    package func updatePlaintextCipher(
        accountID: String,
        cipher: PlaintextCipher
    ) async throws -> CipherSummary {
        try await requireUnlocked(accountID: accountID)

        guard let rawID = cipher.id, !rawID.isEmpty else {
            throw VaultCoreError.invalidInput("Cipher ID is required for update.")
        }

        let existing = try await loadResolvedCipherRow(accountID: accountID, cipherID: rawID)
        let resolvedID = existing.id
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

        let hasPending = (try? await database.hasPendingOutbox(
            accountID: accountID,
            entityType: .cipher,
            entityID: resolvedID
        )) ?? false
        let hasUnmappedFolder = await hasPendingFolderCreate(accountID: accountID, folderID: cipher.folderID)

        if !hasPending,
           !hasUnmappedFolder,
           let lease = try? await activeLease(for: accountID),
           let client = try? await apiClient(for: accountID) {
            let lastKnownRevision = BitwardenJSON.parseISO8601Date(existing.revisionDate)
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
                lastKnownRevisionDate: lastKnownRevision,
                encryptedFor: accountID
            )

            do {
                let response = try await client.updateCipher(
                    id: resolvedID,
                    request: request,
                    accountID: accountID,
                    lease: lease
                )
                let serverRow = try Self.makeCipherRow(from: response, accountID: accountID)
                try await mutationCoordinator(for: accountID).run { [database] in
                    try await database.upsertCiphers([serverRow])
                    try await database.replaceBlindIndexes(
                        accountID: accountID,
                        cipherID: serverRow.id,
                        entries: blindEntries
                    )
                }

                return try await finishCipherMutation(
                    accountID: accountID,
                    cipherRow: serverRow,
                    hasPendingChanges: false,
                    pendingIssue: nil,
                    changedCipherIDs: [serverRow.id]
                )
            } catch let error as NetworkingError {
                if Self.shouldQueueOffline(error) {
                    return try await enqueueOfflineCipherUpdate(
                        accountID: accountID,
                        existing: existing,
                        cipher: cipher,
                        encrypted: encrypted,
                        blindEntries: blindEntries
                    )
                }
                throw VaultCoreError.mapNetworkingError(error)
            } catch let error as VaultCoreError {
                throw error
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        return try await enqueueOfflineCipherUpdate(
            accountID: accountID,
            existing: existing,
            cipher: cipher,
            encrypted: encrypted,
            blindEntries: blindEntries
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
        try await requireUnlocked(accountID: accountID)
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
        if (try? await database.hasPendingOutbox(
            accountID: accountID,
            entityType: .cipher,
            entityID: existing.id
        )) == true {
            throw VaultCoreError.invalidInput(
                "Sync pending offline edits for this item before changing its collections."
            )
        }

        // Validate every target collection belongs to the cipher's owning organization.
        let syncedCollections = (try? await database.collections(accountID: accountID)) ?? []
        if !syncedCollections.isEmpty {
            let validForOrg = Set(syncedCollections.filter { $0.organizationID == orgID }.map(\.id))
            guard normalizedIDs.allSatisfy({ validForOrg.contains($0) }) else {
                throw VaultCoreError.invalidInput("One or more selected collections do not belong to this organization.")
            }
        }

        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        var queuedOffline = false
        do {
            try await client.updateCipherCollections(
                id: existing.id,
                collectionIDs: normalizedIDs,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError where Self.shouldQueueOffline(error) {
            queuedOffline = true
        } catch {
            throw VaultCoreError.map(error)
        }

        let updatedRow = try await mutationCoordinator(for: accountID).run { [database, now, queuedOffline] () async throws -> CipherRow in
            guard let latest = try await database.cipher(id: existing.id, accountID: accountID) else {
                throw VaultCoreError.invalidInput("This item was removed before collection changes could be saved.")
            }
            var payload: CipherPayload
            if let rawBlob = latest.encBlob, !rawBlob.isEmpty {
                payload = try CipherPayload.decode(from: rawBlob)
            } else {
                payload = CipherPayload()
            }
            payload.collectionIds = normalizedIDs
            let updatedBlob = try Self.encodeCipherPayload(payload)
            let row = Self.copyingCipherRow(
                latest,
                encBlob: updatedBlob,
                revisionDate: BitwardenJSON.formatISO8601Date(now())
            )
            if queuedOffline {
                let draft = OutboxDraft(
                    accountID: accountID,
                    opType: .updateCollections,
                    entityType: .cipher,
                    entityID: latest.id,
                    payloadJSON: try OutboxCollectionsPayload(collectionIDs: normalizedIDs).encodedJSON(),
                    lastKnownRevisionDate: latest.revisionDate
                )
                try await database.enqueueAndCoalesceOutbox(draft, localCipher: row)
            } else {
                try await database.upsertCiphers([row])
            }
            return row
        }

        return try await finishCipherMutation(
            accountID: accountID,
            cipherRow: updatedRow,
            hasPendingChanges: queuedOffline,
            pendingIssue: nil,
            changedCipherIDs: [updatedRow.id]
        )
    }

    public func trashCipher(accountID: String, cipherID: String) async throws {
        try await requireUnlocked(accountID: accountID)
        let existing = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard existing.edit else {
            throw VaultCoreError.invalidInput("This item cannot be edited with your organization permissions.")
        }
        guard existing.reprompt == 0 else {
            throw VaultCoreError.invalidInput("Master password verification is required for this item.")
        }
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        var queuedOffline = false
        let hasPendingCreate = ((try? await database.outbox(accountID: accountID)) ?? []).contains {
            $0.entityType == .cipher && $0.entityID == existing.id && $0.opType == .create
        }
        if hasPendingCreate {
            queuedOffline = true
        } else {
            do {
                try await client.softDeleteCipher(id: existing.id, accountID: accountID, lease: lease)
            } catch let error as NetworkingError where Self.shouldQueueOffline(error) {
                queuedOffline = true
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        let deletedISO = BitwardenJSON.formatISO8601Date(now())
        do {
            try await mutationCoordinator(for: accountID).run { [database, queuedOffline] in
                if queuedOffline {
                    let updated = Self.copyingCipherRow(existing, deletedDate: .some(deletedISO))
                    let draft = OutboxDraft(
                        accountID: accountID,
                        opType: .trash,
                        entityType: .cipher,
                        entityID: existing.id,
                        payloadJSON: "{}",
                        lastKnownRevisionDate: existing.revisionDate
                    )
                    try await database.enqueueAndCoalesceOutbox(draft, localCipher: updated)
                } else {
                    try await database.setCipherVisibility(
                        id: existing.id,
                        accountID: accountID,
                        deletedDate: deletedISO,
                        archivedDate: existing.archivedDate
                    )
                }
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [existing.id])
    }

    public func restoreCipher(accountID: String, cipherID: String) async throws {
        try await requireUnlocked(accountID: accountID)
        let existing = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard existing.edit else {
            throw VaultCoreError.invalidInput("This item cannot be edited with your organization permissions.")
        }
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        var serverRow: CipherRow?
        let hasPendingCreate = ((try? await database.outbox(accountID: accountID)) ?? []).contains {
            $0.entityType == .cipher && $0.entityID == existing.id && $0.opType == .create
        }
        if !hasPendingCreate {
            do {
                let response = try await client.restoreCipher(id: existing.id, accountID: accountID, lease: lease)
                serverRow = try Self.makeCipherRow(from: response, accountID: accountID)
            } catch let error as NetworkingError where Self.shouldQueueOffline(error) {
                serverRow = nil
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        let changedID: String
        do {
            if let serverRow {
                try await mutationCoordinator(for: accountID).run { [database] in
                    try await database.upsertCiphers([serverRow])
                }
                changedID = serverRow.id
            } else {
                let restored = Self.copyingCipherRow(existing, deletedDate: .some(nil))
                let draft = OutboxDraft(
                    accountID: accountID,
                    opType: .restore,
                    entityType: .cipher,
                    entityID: existing.id,
                    payloadJSON: "{}",
                    lastKnownRevisionDate: existing.revisionDate
                )
                try await mutationCoordinator(for: accountID).run { [database] in
                    try await database.enqueueAndCoalesceOutbox(draft, localCipher: restored)
                }
                changedID = existing.id
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [changedID])
    }

    public func archiveCipher(accountID: String, cipherID: String) async throws {
        try await requireUnlocked(accountID: accountID)
        let existing = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard existing.edit else {
            throw VaultCoreError.invalidInput("This item cannot be edited with your organization permissions.")
        }
        guard existing.reprompt == 0 else {
            throw VaultCoreError.invalidInput("Master password verification is required for this item.")
        }
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        var serverRow: CipherRow?
        let hasPendingCreate = ((try? await database.outbox(accountID: accountID)) ?? []).contains {
            $0.entityType == .cipher && $0.entityID == existing.id && $0.opType == .create
        }
        if !hasPendingCreate {
            do {
                let response = try await client.archiveCipher(id: existing.id, accountID: accountID, lease: lease)
                serverRow = try Self.makeCipherRow(from: response, accountID: accountID)
            } catch let error as NetworkingError where Self.shouldQueueOffline(error) {
                serverRow = nil
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        let archivedISO = BitwardenJSON.formatISO8601Date(now())
        let changedID: String
        do {
            if let serverRow {
                try await mutationCoordinator(for: accountID).run { [database] in
                    try await database.upsertCiphers([serverRow])
                }
                changedID = serverRow.id
            } else {
                let archived = Self.copyingCipherRow(existing, archivedDate: .some(archivedISO))
                let draft = OutboxDraft(
                    accountID: accountID,
                    opType: .archive,
                    entityType: .cipher,
                    entityID: existing.id,
                    payloadJSON: "{}",
                    lastKnownRevisionDate: existing.revisionDate
                )
                try await mutationCoordinator(for: accountID).run { [database] in
                    try await database.enqueueAndCoalesceOutbox(draft, localCipher: archived)
                }
                changedID = existing.id
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [changedID])
    }

    public func unarchiveCipher(accountID: String, cipherID: String) async throws {
        try await requireUnlocked(accountID: accountID)
        let existing = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard existing.edit else {
            throw VaultCoreError.invalidInput("This item cannot be edited with your organization permissions.")
        }
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        var serverRow: CipherRow?
        let hasPendingCreate = ((try? await database.outbox(accountID: accountID)) ?? []).contains {
            $0.entityType == .cipher && $0.entityID == existing.id && $0.opType == .create
        }
        if !hasPendingCreate {
            do {
                let response = try await client.unarchiveCipher(id: existing.id, accountID: accountID, lease: lease)
                serverRow = try Self.makeCipherRow(from: response, accountID: accountID)
            } catch let error as NetworkingError where Self.shouldQueueOffline(error) {
                serverRow = nil
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        let changedID: String
        do {
            if let serverRow {
                try await mutationCoordinator(for: accountID).run { [database] in
                    try await database.upsertCiphers([serverRow])
                }
                changedID = serverRow.id
            } else {
                let unarchived = Self.copyingCipherRow(existing, archivedDate: .some(nil))
                let draft = OutboxDraft(
                    accountID: accountID,
                    opType: .unarchive,
                    entityType: .cipher,
                    entityID: existing.id,
                    payloadJSON: "{}",
                    lastKnownRevisionDate: existing.revisionDate
                )
                try await mutationCoordinator(for: accountID).run { [database] in
                    try await database.enqueueAndCoalesceOutbox(draft, localCipher: unarchived)
                }
                changedID = existing.id
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [changedID])
    }

    public func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        _ = try await permanentlyDeleteCipherInternal(
            accountID: accountID,
            cipherID: cipherID,
            refreshAfterMutation: true
        )
    }

    private func permanentlyDeleteCipherInternal(
        accountID: String,
        cipherID: String,
        refreshAfterMutation: Bool
    ) async throws -> String {
        try await requireUnlocked(accountID: accountID)

        let resolvedID: String
        let existingRow: CipherRow?
        do {
            resolvedID = try await database.resolveCipherID(cipherID, accountID: accountID)
            existingRow = try await database.cipher(id: resolvedID, accountID: accountID)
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

        let hasPending = (try? await database.hasPendingOutbox(
            accountID: accountID,
            entityType: .cipher,
            entityID: resolvedID
        )) ?? false

        if !hasPending,
           let lease = try? await activeLease(for: accountID),
           let client = try? await apiClient(for: accountID) {
            do {
                try await client.deleteCipher(id: resolvedID, accountID: accountID, lease: lease)
                try await mutationCoordinator(for: accountID).run { [database] in
                    do {
                        try await database.deleteCipher(id: resolvedID, accountID: accountID)
                    } catch VaultStorageError.notFound {
                        // Already deleted locally.
                    }
                }
                if refreshAfterMutation {
                    await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [resolvedID])
                }
                return resolvedID
            } catch let error as NetworkingError {
                if case .httpStatus(404, _, _) = error {
                    try? await mutationCoordinator(for: accountID).run { [database] in
                        try? await database.deleteCipher(id: resolvedID, accountID: accountID)
                    }
                    if refreshAfterMutation {
                        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [resolvedID])
                    }
                    return resolvedID
                }
                if !Self.shouldQueueOffline(error) {
                    throw VaultCoreError.mapNetworkingError(error)
                }
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        // Offline or pending outbox path: coalesce delete atomically (create+delete cancels cleanly).
        let outboxOp = OutboxDraft(
            accountID: accountID,
            opType: .delete,
            entityType: .cipher,
            entityID: resolvedID,
            payloadJSON: "{}",
            lastKnownRevisionDate: nil,
            issue: nil
        )
        do {
            try await mutationCoordinator(for: accountID).run { [database] in
                try await database.enqueueAndCoalesceOutbox(outboxOp, folderID: nil, localCipher: nil)
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        if refreshAfterMutation {
            await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [resolvedID])
        }
        return resolvedID
    }

    public func emptyTrash(accountID: String) async throws -> Int {
        try await requireUnlocked(accountID: accountID)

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
                    accountID: accountID,
                    cipherID: row.id,
                    refreshAfterMutation: false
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
            try await database.recordUse(
                of: cipherID,
                accountID: accountID,
                context: context,
                at: now()
            )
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

    func requireNoPendingCreateOutbox(
        accountID: String,
        cipherID: String,
        action: String
    ) async throws {
        let pendingOps = (try? await database.outbox(accountID: accountID)) ?? []
        if pendingOps.contains(where: {
            $0.entityType == .cipher && $0.entityID == cipherID && $0.opType == .create
        }) {
            throw VaultCoreError.invalidInput("Sync this item before \(action).")
        }
    }

    nonisolated func loadResolvedCipherRow(accountID: String, cipherID: String) async throws -> CipherRow {
        do {
            let resolvedID = try await database.resolveCipherID(cipherID, accountID: accountID)
            guard let row = try await database.cipher(id: resolvedID, accountID: accountID) else {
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

    private func enqueueOfflineCipherCreate(
        accountID: String,
        draft: PlaintextCipher,
        encrypted: EncryptedCipherResult,
        blindEntries: [BlindIndexEntry],
        issue: OutboxIssue?
    ) async throws -> CipherSummary {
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

        do {
            try await mutationCoordinator(for: accountID).run { [database] in
                try await database.enqueueAndCoalesceOutbox(
                    outboxDraft,
                    folderID: draft.folderID,
                    localCipher: localRow
                )
                try await database.replaceBlindIndexes(
                    accountID: accountID,
                    cipherID: localID,
                    entries: blindEntries
                )
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        return try await finishCipherMutation(
            accountID: accountID,
            cipherRow: localRow,
            hasPendingChanges: true,
            pendingIssue: issue,
            changedCipherIDs: [localID]
        )
    }

    private func enqueueOfflineCipherUpdate(
        accountID: String,
        existing: CipherRow,
        cipher: PlaintextCipher,
        encrypted: EncryptedCipherResult,
        blindEntries: [BlindIndexEntry]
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

        do {
            try await mutationCoordinator(for: accountID).run { [database] in
                try await database.enqueueAndCoalesceOutbox(
                    outboxDraft,
                    folderID: cipher.folderID,
                    localCipher: localRow
                )
                try await database.replaceBlindIndexes(
                    accountID: accountID,
                    cipherID: existing.id,
                    entries: blindEntries
                )
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        return try await finishCipherMutation(
            accountID: accountID,
            cipherRow: localRow,
            hasPendingChanges: true,
            pendingIssue: nil,
            changedCipherIDs: [existing.id]
        )
    }

    private func finishCipherMutation(
        accountID: String,
        cipherRow: CipherRow,
        hasPendingChanges: Bool,
        pendingIssue: OutboxIssue?,
        changedCipherIDs: [String]
    ) async throws -> CipherSummary {
        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: changedCipherIDs)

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
        await accountEngine(for: accountID).runNonThrowing { _ in
            await self.patchSummaryCache(accountID: accountID, changedCipherIDs: changedCipherIDs)
            var skipOSStoreInReconcile = false
            if let engine = try? await self.syncEngine(for: accountID) {
                let published = await engine.publishIncrementalDiff(
                    accountID: accountID,
                    changedCipherIDs: changedCipherIDs
                )
                // Only advance the `.osCredentialStore` cursor when the OS store accepted the write;
                // on failure leave the cursor behind so `ProjectionCoordinator` self-heals on retry.
                if published,
                   let rev = try? await self.database.vaultRevisionState(accountID: accountID).osCredentialStoreRevision,
                   rev > 0 {
                    try? await self.database.advanceProjectionCursor(
                        accountID: accountID,
                        target: .osCredentialStore,
                        appliedRevision: rev,
                        at: self.now()
                    )
                    skipOSStoreInReconcile = true
                }
            }
            var skipSnapshotInReconcile = false
            let uniqueChangedIDs = Array(Set(changedCipherIDs))
            if !uniqueChangedIDs.isEmpty, uniqueChangedIDs.count <= 64 {
                let deltaAppended = await self.performAutoFillSnapshotDeltaPublish(
                    accountID: accountID,
                    changedCipherIDs: uniqueChangedIDs
                )
                if deltaAppended,
                   let rev = try? await self.database.vaultRevisionState(accountID: accountID).autofillSnapshotRevision,
                   rev > 0 {
                    try? await self.database.advanceProjectionCursor(
                        accountID: accountID,
                        target: .autofillSnapshot,
                        appliedRevision: rev,
                        at: self.now()
                    )
                    skipSnapshotInReconcile = true
                }
            }

            var targets: Set<ProjectionTarget> = Set(ProjectionTarget.allCases)
            if skipOSStoreInReconcile {
                targets.remove(.osCredentialStore)
            }
            if skipSnapshotInReconcile {
                targets.remove(.autofillSnapshot)
            }
            if !targets.isEmpty {
                await self.reconcileProjections(accountID: accountID, targets: targets)
            }
            self.emit(.vaultChanged(accountID: accountID))
        }
    }

    /// Reconciles all out-of-date external projections for `accountID` through that account's
    /// dedicated single-flight, revision-driven `ProjectionCoordinator` on `AccountEngine`.
    nonisolated func reconcileProjections(
        accountID: String,
        targets: Set<ProjectionTarget>? = nil,
        forceTargets: Set<ProjectionTarget> = []
    ) async {
        let handlers = ProjectionCoordinator.Handlers(
            publishAutoFillSnapshot: { [weak self] acctID in
                guard let self else { return false }
                return await self.performAutoFillSnapshotPublish(accountID: acctID)
            },
            publishAutoFillRecents: { [weak self] acctID in
                guard let self else { return false }
                return await self.performAutoFillRecentsPublish(accountID: acctID)
            },
            publishSSHIdentities: { [weak self] acctID in
                guard let self else { return false }
                return await self.performSSHIdentitiesProjectionPublish(accountID: acctID)
            },
            publishOSCredentialStore: { [weak self] acctID in
                guard let self else { return false }
                return await self.performOSCredentialStoreProjectionPublish(accountID: acctID)
            }
        )
        await projectionCoordinator(for: accountID).reconcile(
            accountID: accountID,
            targets: targets,
            forceTargets: forceTargets,
            handlers: handlers
        )
    }

    private nonisolated func performAutoFillRecentsPublish(accountID: String) async -> Bool {
        guard let snapshotStore else { return true }
        guard await keyring.isUnlocked(accountID: accountID),
              let snapshotKey = try? await keyring.deriveAutoFillSnapshotKey(accountID: accountID) else {
            return false
        }
        defer { snapshotKey.erase() }

        let recentIDs = (try? await database.recentItemIDs(accountID: accountID, limit: 100)) ?? []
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
        await refreshSSHPublicIdentitiesBestEffort(accountID: accountID)
        return true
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

        var upserts: [AutoFillSnapshotCipher] = []
        var tombstones: [String] = []
        var blindsByCipherID: [String: [AutoFillSnapshotBlindEntry]] = [:]

        for rawID in changedCipherIDs {
            let resolvedID = (try? await database.resolveCipherID(rawID, accountID: accountID)) ?? rawID
            guard let row = try? await database.cipher(id: resolvedID, accountID: accountID) else {
                tombstones.append(resolvedID)
                if rawID != resolvedID {
                    tombstones.append(rawID)
                }
                continue
            }
            if row.deletedDate != nil || row.archivedDate != nil || row.type == CipherType.sshKey.rawValue {
                tombstones.append(row.id)
                continue
            }
            upserts.append(AutoFillSnapshotCipher(
                id: row.id,
                accountID: row.accountID,
                type: row.type,
                organizationID: row.organizationID,
                reprompt: row.reprompt,
                edit: row.edit,
                viewPassword: row.viewPassword,
                revisionDate: row.revisionDate,
                encName: row.encName,
                encNotes: row.encNotes,
                encBlob: row.encBlob,
                encCipherKey: row.encCipherKey
            ))
            let rows = (try? await database.blindIndexes(accountID: accountID, cipherID: row.id)) ?? []
            blindsByCipherID[row.id] = rows.map {
                AutoFillSnapshotBlindEntry(cipherID: $0.cipherID, scope: $0.scope, tokenHash: $0.tokenHash)
            }
        }

        let aliases = (try? await database.allCipherIDAliases(accountID: accountID)) ?? [:]
        let deltaInput = AutoFillSnapshotDeltaInput(
            accountID: accountID,
            upserts: upserts,
            tombstones: tombstones,
            blindEntriesByCipherID: blindsByCipherID,
            idAliasesUpdate: aliases,
            publishedAt: now()
        )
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

        guard let accountRow = try? await database.account(id: accountID),
              let orgRows = try? await database.organizations(accountID: accountID),
              let activeRows = try? await database.ciphers(accountID: accountID, scope: .active),
              let blindRows = try? await database.allActiveBlindIndexes(accountID: accountID) else {
            return false
        }

        let recentIDs = (try? await database.recentItemIDs(accountID: accountID, limit: 100)) ?? []
        let aliases = (try? await database.allCipherIDAliases(accountID: accountID)) ?? [:]
        let equivalentDomains = (try? await database.equivalentDomains(accountID: accountID)) ?? []

        let orgs = orgRows.compactMap { row -> AutoFillSnapshotOrganization? in
            guard row.enabled, let encKey = row.encOrgKey, !encKey.isEmpty else { return nil }
            return AutoFillSnapshotOrganization(id: row.id, encOrgKey: encKey)
        }

        let snapshotCiphers: [AutoFillSnapshotCipher] = activeRows.compactMap { row in
            guard row.type != CipherType.sshKey.rawValue else { return nil }
            return AutoFillSnapshotCipher(
                id: row.id,
                accountID: row.accountID,
                type: row.type,
                organizationID: row.organizationID,
                reprompt: row.reprompt,
                edit: row.edit,
                viewPassword: row.viewPassword,
                revisionDate: row.revisionDate,
                encName: row.encName,
                encNotes: row.encNotes,
                encBlob: row.encBlob,
                encCipherKey: row.encCipherKey
            )
        }

        let snapshotBlinds = blindRows.map {
            AutoFillSnapshotBlindEntry(cipherID: $0.cipherID, scope: $0.scope, tokenHash: $0.tokenHash)
        }

        let input = AutoFillSnapshotBuildInput(
            accountID: accountID,
            encPrivateKey: accountRow.encPrivateKey,
            organizations: orgs,
            equivalentDomains: equivalentDomains,
            recentCipherIDs: recentIDs,
            idAliases: aliases,
            ciphers: snapshotCiphers,
            blindEntries: snapshotBlinds,
            publishedAt: now()
        )
        do {
            _ = try await snapshotStore.publish(input, snapshotKey: snapshotKey)
            return true
        } catch {
            return false
        }
    }
}
