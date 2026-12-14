import Foundation
import VaultPrimitives
import VaultAutoFillEngine

extension VaultContainer {
    // MARK: - Sync, Outbox & Passkey Handoff

    public nonisolated func sync(
        accountID: String,
        forceFullSync: Bool
    ) async throws -> SyncOutcome {
        try await accountEngine(for: accountID).run { _ in
            let lease = try await self.activeLease(for: accountID)
            let engine = try await self.syncEngine(for: accountID)

            let outcome: SyncOutcome
            do {
                outcome = try await engine.syncIfNeeded(
                    accountID: accountID,
                    lease: lease,
                    forceFullSync: forceFullSync
                )
            } catch {
                throw VaultCoreError.map(error)
            }

            if outcome.accountKeyChanged {
                await self.invalidateSummaryCache(accountID: accountID)
                await self.keychain.disableBiometricUnlock(accountID: accountID)
                _ = await self.lock(accountID: accountID)
                self.emit(.syncCompleted(accountID: accountID, outcome: outcome))
                throw VaultCoreError.keyChanged
            }

            if !outcome.skippedUnchanged {
                await self.invalidateSummaryCache(accountID: accountID)
                // SyncEngine already published OS credential identities; reconcile remaining projections
                // (`.ovsnap`, `recents.ovrec`, SSH `identities.bin`) driven by `vault_revision`.
                if let rev = try? await self.database.vaultRevisionState(accountID: accountID).osCredentialStoreRevision,
                   rev > 0 {
                    try? await self.database.advanceProjectionCursor(
                        accountID: accountID,
                        target: .osCredentialStore,
                        appliedRevision: rev,
                        at: self.now()
                    )
                }
                await self.reconcileProjections(
                    accountID: accountID,
                    targets: [.autofillSnapshot, .autofillRecents, .sshIdentities]
                )
                self.emit(.vaultChanged(accountID: accountID))
            }
            self.emit(.syncCompleted(accountID: accountID, outcome: outcome))
            return outcome
        }
    }

    public func pendingOutbox(accountID: String) async throws -> [OutboxRow] {
        try await requireUnlocked(accountID: accountID)
        do {
            return try await database.outbox(accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func resolveOutboxIssue(
        accountID: String,
        outboxID: Int64,
        action: OutboxResolutionAction
    ) async throws {
        try await requireUnlocked(accountID: accountID)

        let rows = try await pendingOutbox(accountID: accountID)
        guard let target = rows.first(where: { $0.id == outboxID }) else {
            throw VaultCoreError.invalidInput("Outbox entry \(outboxID) was not found.")
        }

        if target.issue == .accountKeyChanged && action == .keepLocalCopy {
            throw VaultCoreError.invalidInput(
                "Offline changes encrypted with a previous account key cannot be uploaded. Choose Use Server to discard them."
            )
        }

        switch target.entityType {
        case .folder:
            do {
                try await mutationCoordinator(for: accountID).run { [database] in
                    switch action {
                    case .useServer:
                        try await database.clearOutbox(id: target.id, accountID: accountID)
                        if target.opType == .create {
                            do {
                                try await database.deleteFolder(id: target.entityID, accountID: accountID)
                            } catch VaultStorageError.notFound {}
                        } else if let existingSync = try await database.syncState(accountID: accountID) {
                            // Clear cached revision watermark so the next sync fetches authoritative server folder state.
                            try await database.setSyncState(
                                SyncStateRow(
                                    accountID: accountID,
                                    lastRevisionDate: nil,
                                    lastSecurityStamp: existingSync.lastSecurityStamp,
                                    lastFullSyncAt: existingSync.lastFullSyncAt
                                )
                            )
                        }
                    case .keepLocalCopy:
                        _ = try await database.setOutboxIssue(expected: target, issue: nil)
                    }
                }
            } catch {
                throw VaultCoreError.map(error)
            }
            await invalidateSummaryCache(accountID: accountID)
            emit(.vaultChanged(accountID: accountID))

        case .send:
            do {
                try await mutationCoordinator(for: accountID).run { [database] in
                    switch action {
                    case .useServer:
                        try await database.clearOutbox(id: target.id, accountID: accountID)
                        if target.opType == .create {
                            try? await database.evictSend(id: target.entityID, accountID: accountID)
                        } else if let existingSync = try await database.syncState(accountID: accountID) {
                            try await database.setSyncState(
                                SyncStateRow(
                                    accountID: accountID,
                                    lastRevisionDate: nil,
                                    lastSecurityStamp: existingSync.lastSecurityStamp,
                                    lastFullSyncAt: existingSync.lastFullSyncAt
                                )
                            )
                        }
                    case .keepLocalCopy:
                        _ = try await database.setOutboxIssue(expected: target, issue: nil)
                    }
                }
            } catch {
                throw VaultCoreError.map(error)
            }
            emit(.vaultChanged(accountID: accountID))

        case .cipher:
            let resolvedID = try await database.resolveCipherID(target.entityID, accountID: accountID)
            let serverCipherResponse = try await fetchServerCipherForResolution(
                accountID: accountID,
                cipherID: resolvedID,
                opType: target.opType
            )

            let serverRow: CipherRow?
            let serverBlindIndexes: [BlindIndexEntry]?
            if let serverCipherResponse {
                let row = try Self.makeCipherRow(from: serverCipherResponse, accountID: accountID)
                serverRow = row
                let payload = CipherPayload(from: serverCipherResponse)
                if let entries = try? await keyring.computeCipherBlindIndexes(
                    accountID: accountID,
                    payload: payload,
                    encCipherKey: serverCipherResponse.key,
                    organizationID: serverCipherResponse.organizationId
                ) {
                    serverBlindIndexes = entries.map {
                        BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash)
                    }
                } else {
                    serverBlindIndexes = nil
                }
            } else {
                serverRow = nil
                serverBlindIndexes = nil
            }

            var copyRow: CipherRow?
            var copyOperation: OutboxDraft?
            var copyBlindIndexes: [BlindIndexEntry]?
            var changedIDs = [target.entityID]

            if action == .keepLocalCopy {
                var outboxPayload: OutboxCipherPayload
                do {
                    outboxPayload = try OutboxCipherPayload.decode(from: target.payloadJSON)
                } catch {
                    throw VaultCoreError.invalidInput("Outbox payload cannot be decoded for local copy.")
                }

                // Respect `outbox.folder_id` (which `deleteFolder` clears to NULL) so deleted folders are not resurrected.
                let authoritativeFolderID = try? await database.outboxFolderID(id: target.id, accountID: accountID)
                outboxPayload.folderId = authoritativeFolderID

                // Inherit organization permissions and reprompt conservatively from both local and server rows
                // so `.keepLocalCopy` can never elevate `viewPassword` or `edit` or clear `reprompt`.
                let existingRow = try? await database.cipher(id: resolvedID, accountID: accountID)
                let effectiveOrganizationID = outboxPayload.organizationId
                    ?? existingRow?.organizationID
                    ?? serverRow?.organizationID
                let isOrganizationCipher = !(effectiveOrganizationID?.isEmpty ?? true)
                let inheritedEdit = (existingRow?.edit ?? true) && (serverRow?.edit ?? true)
                let inheritedViewPassword: Bool
                if isOrganizationCipher {
                    inheritedViewPassword = (existingRow?.viewPassword ?? false) && (serverRow?.viewPassword ?? false)
                } else {
                    inheritedViewPassword = (existingRow?.viewPassword ?? true) && (serverRow?.viewPassword ?? true)
                }
                let inheritedReprompt = max(
                    outboxPayload.reprompt,
                    max(existingRow?.reprompt ?? 0, serverRow?.reprompt ?? 0)
                )
                outboxPayload.organizationId = effectiveOrganizationID
                outboxPayload.reprompt = inheritedReprompt
                let sanitizedPayloadJSON = try Self.encodeOutboxCipherPayload(outboxPayload)

                let freshID = UUID().uuidString.lowercased()
                let nowISO = BitwardenJSON.formatISO8601Date(now())
                let encBlob = try Self.encodeCipherPayload(outboxPayload.payload)
                let newRow = CipherRow(
                    id: freshID,
                    accountID: accountID,
                    type: outboxPayload.type.rawValue,
                    folderID: authoritativeFolderID,
                    organizationID: effectiveOrganizationID,
                    favorite: outboxPayload.favorite,
                    reprompt: inheritedReprompt,
                    edit: inheritedEdit,
                    viewPassword: inheritedViewPassword,
                    revisionDate: nowISO,
                    creationDate: nowISO,
                    deletedDate: nil,
                    archivedDate: nil,
                    encName: outboxPayload.name.stringValue,
                    encNotes: outboxPayload.notes?.stringValue,
                    encBlob: encBlob,
                    encCipherKey: outboxPayload.key?.stringValue
                )
                let newOp = OutboxDraft(
                    accountID: accountID,
                    opType: .create,
                    entityType: .cipher,
                    entityID: freshID,
                    payloadJSON: sanitizedPayloadJSON,
                    lastKnownRevisionDate: nil,
                    issue: nil
                )
                copyRow = newRow
                copyOperation = newOp
                changedIDs.append(freshID)

                if let entries = try? await keyring.computeCipherBlindIndexes(
                    accountID: accountID,
                    payload: outboxPayload.payload,
                    encCipherKey: outboxPayload.key,
                    organizationID: outboxPayload.organizationId
                ) {
                    copyBlindIndexes = entries.map {
                        BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash)
                    }
                }
            }

            do {
                try await mutationCoordinator(for: accountID).run { [database, copyRow, copyOperation, serverRow, serverBlindIndexes, copyBlindIndexes] in
                    try await database.resolveCipherOutbox(
                        expected: target,
                        serverCipher: serverRow,
                        copy: copyRow,
                        copyOperation: copyOperation,
                        copyFolderID: copyRow?.folderID
                    )
                    if let serverRow, let serverBlindIndexes {
                        try await database.replaceBlindIndexes(
                            accountID: accountID,
                            cipherID: serverRow.id,
                            entries: serverBlindIndexes
                        )
                    }
                    if let copyRow, let copyBlindIndexes {
                        try await database.replaceBlindIndexes(
                            accountID: accountID,
                            cipherID: copyRow.id,
                            entries: copyBlindIndexes
                        )
                    }
                }
            } catch {
                throw VaultCoreError.map(error)
            }

            await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: changedIDs)
        }
    }

    public func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        let gateKey = PerAccountDrainGate.Key(
            containerID: ObjectIdentifier(self),
            accountID: accountID
        )
        await PerAccountDrainGate.shared.acquire(key: gateKey)
        do {
            let drained = try await drainPasskeyHandoffsSerialized(accountID: accountID)
            await PerAccountDrainGate.shared.release(key: gateKey)
            return drained
        } catch {
            await PerAccountDrainGate.shared.release(key: gateKey)
            throw error
        }
    }

    private func drainPasskeyHandoffsSerialized(accountID: String) async throws -> Int {
        try await requireUnlocked(accountID: accountID)

        guard let inbox = eventInbox else { return 0 }

        let snapshot: AutoFillInboxSnapshot
        do {
            snapshot = try await inbox.pendingSnapshot(
                accountID: accountID,
                keyring: keyring
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        var drainedCount = 0
        var changedCipherIDs: [String] = []
        var temporaryPasskeyIdentitiesToRemove: [PublishedCredentialIdentity] = []

        for registration in snapshot.passkeyRegistrations {
            let alreadyCompleted: Bool
            do {
                alreadyCompleted = try await database.isPasskeyImportCompleted(
                    id: registration.id,
                    accountID: accountID
                )
            } catch {
                throw VaultCoreError.map(error)
            }

            if alreadyCompleted {
                try? await inbox.acknowledge(id: registration.id, accountID: accountID)
                continue
            }

            let keyAlgorithm: String
            let keyCurve: String?
            switch registration.algorithm {
            case -7:
                keyAlgorithm = "ECDSA"
                keyCurve = "P-256"
            case -8:
                keyAlgorithm = "EdDSA"
                keyCurve = "Ed25519"
            case -257:
                keyAlgorithm = "RSASSA-PKCS1-v1_5"
                keyCurve = nil
            default:
                keyAlgorithm = String(registration.algorithm)
                keyCurve = nil
            }

            let passkey = PlaintextPasskey(
                credentialID: registration.credentialIDBase64URL,
                keyType: "public-key",
                keyAlgorithm: keyAlgorithm,
                keyCurve: keyCurve,
                keyValue: registration.pkcs8PrivateKeyBase64URL,
                rpID: registration.rpId,
                rpName: registration.rpName,
                userHandle: registration.userHandle.base64EncodedString(),
                userName: registration.userName,
                userDisplayName: registration.userDisplayName,
                counter: "0",
                discoverable: "true",
                creationDate: registration.creationDate
            )

                let existingRow: CipherRow?
                if let targetCipherID = registration.cipherID, !targetCipherID.isEmpty {
                    let resolved = (try? await database.resolveCipherID(targetCipherID, accountID: accountID)) ?? targetCipherID
                    existingRow = try? await database.cipher(id: resolved, accountID: accountID)
                } else {
                    existingRow = nil
                }

                let targetPlaintext: PlaintextCipher
                let entityID: String
                let opType: OutboxOpType
                let lastKnownRevision: String?
                let creationDateISO: String
                let nowISO = BitwardenJSON.formatISO8601Date(now())

                if let existingRow,
                   existingRow.deletedDate == nil,
                   existingRow.archivedDate == nil,
                   existingRow.type == CipherType.login.rawValue,
                   existingRow.edit,
                   existingRow.reprompt == 0,
                   var existingDetail = try? await decryptSingleRow(accountID: accountID, row: existingRow),
                   Self.loginMatchesDomainOrRPID(existingDetail.login, targetHostOrRPID: registration.rpId) {
                    var login = existingDetail.login ?? PlaintextLogin(username: registration.userName)
                    if !login.passkeys.contains(where: { $0.credentialID == passkey.credentialID }) {
                        login.passkeys.append(passkey)
                    }
                    existingDetail.login = login
                    targetPlaintext = existingDetail
                    entityID = existingRow.id
                    opType = .update
                    lastKnownRevision = existingRow.revisionDate
                    creationDateISO = existingRow.creationDate
                } else {
                    entityID = UUID().uuidString.lowercased()
                    let loginURI = PlaintextUri(uri: "https://\(registration.rpId)", match: .domain)
                    targetPlaintext = PlaintextCipher(
                        id: entityID,
                        type: .login,
                        name: registration.rpName?.isEmpty == false ? registration.rpName! : registration.rpId,
                        login: PlaintextLogin(
                            username: registration.userName,
                            uris: [loginURI],
                            passkeys: [passkey]
                        )
                    )
                    opType = .create
                    lastKnownRevision = nil
                    creationDateISO = nowISO
                }

                let existingEncCipherKey = opType == .update
                    ? existingRow?.encCipherKey.flatMap { try? EncString(parsing: $0) }
                    : nil
                let existingAttachments = opType == .update
                    ? existingRow?.encBlob.flatMap { try? CipherPayload.decode(from: $0).attachments }
                    : nil

                let encrypted: EncryptedCipherResult
                let blindEntries: [BlindIndexEntry]
                do {
                    encrypted = try await keyring.encryptCipher(
                        accountID: accountID,
                        plaintext: targetPlaintext,
                        generatePerItemKey: true,
                        existingEncCipherKey: existingEncCipherKey,
                        existingAttachments: existingAttachments
                    )
                    let rawBlind = try await keyring.computeCipherBlindIndexes(
                        accountID: accountID,
                        payload: encrypted.payload,
                        encCipherKey: encrypted.encCipherKey,
                        organizationID: targetPlaintext.organizationID
                    )
                    blindEntries = rawBlind.map { BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash) }
                } catch {
                    throw VaultCoreError.map(error)
                }

                let encBlob = try Self.encodeCipherPayload(encrypted.payload)
                let localRow = CipherRow(
                    id: entityID,
                    accountID: accountID,
                    type: targetPlaintext.type.rawValue,
                    folderID: targetPlaintext.folderID,
                    organizationID: targetPlaintext.organizationID,
                    favorite: targetPlaintext.favorite,
                    reprompt: targetPlaintext.reprompt,
                    edit: targetPlaintext.edit,
                    viewPassword: targetPlaintext.viewPassword,
                    revisionDate: nowISO,
                    creationDate: creationDateISO,
                    deletedDate: nil,
                    archivedDate: nil,
                    encName: encrypted.encName.stringValue,
                    encNotes: encrypted.encNotes?.stringValue,
                    encBlob: encBlob,
                    encCipherKey: encrypted.encCipherKey?.stringValue
                )

                let outboxPayload = OutboxCipherPayload(
                    type: targetPlaintext.type,
                    name: encrypted.encName,
                    notes: encrypted.encNotes,
                    folderId: targetPlaintext.folderID,
                    organizationId: targetPlaintext.organizationID,
                    favorite: targetPlaintext.favorite,
                    reprompt: targetPlaintext.reprompt,
                    key: encrypted.encCipherKey,
                    payload: encrypted.payload
                )
                let payloadJSON = try Self.encodeOutboxCipherPayload(outboxPayload)
                let basePayloadJSON = opType == .update
                    ? existingRow.flatMap(Self.encodeBaseOutboxPayload(from:))
                    : nil
                let outboxDraft = OutboxDraft(
                    accountID: accountID,
                    opType: opType,
                    entityType: .cipher,
                    entityID: entityID,
                    payloadJSON: payloadJSON,
                    lastKnownRevisionDate: lastKnownRevision,
                    basePayloadJSON: basePayloadJSON,
                    issue: nil
                )

                let committed: Bool
                do {
                    committed = try await mutationCoordinator(for: accountID).run { [database] in
                        let didCommit = try await database.enqueueOutboxForPasskeyImport(
                            receiptID: registration.id,
                            accountID: accountID,
                            operation: outboxDraft,
                            localCipher: localRow,
                            folderID: localRow.folderID
                        )
                        if didCommit {
                            try await database.replaceBlindIndexes(
                                accountID: accountID,
                                cipherID: localRow.id,
                                entries: blindEntries
                            )
                        }
                        return didCommit
                    }
                } catch {
                    throw VaultCoreError.map(error)
                }

                do {
                    try await inbox.acknowledge(id: registration.id, accountID: accountID)
                } catch {
                    // Receipt is durably committed; a subsequent drain pass will acknowledge cleanup.
                }

                if committed {
                    drainedCount += 1
                    changedCipherIDs.append(entityID)
                    let tempCipherID = registration.cipherID ?? registration.id
                    if tempCipherID != entityID {
                        let tempRecordID = CredentialRecordIdentifier.encode(
                            accountID: accountID,
                            cipherID: tempCipherID,
                            kind: .passkey,
                            serviceIdentifier: registration.rpId,
                            user: registration.userName
                        )
                        temporaryPasskeyIdentitiesToRemove.append(
                            PublishedCredentialIdentity(
                                recordIdentifier: tempRecordID,
                                kind: .passkey,
                                serviceIdentifier: registration.rpId,
                                user: registration.userName,
                                credentialID: registration.credentialID,
                                userHandle: registration.userHandle,
                                rank: 10
                            )
                        )
                    }
                }
            }

        if !changedCipherIDs.isEmpty {
            await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: changedCipherIDs)
        }
        if !temporaryPasskeyIdentitiesToRemove.isEmpty {
            await identityPublisher.applyIncremental(add: [], remove: temporaryPasskeyIdentitiesToRemove)
        }

        // Also drain any monotonic WebAuthn `signCount` updates staged by the read-only AutoFill extension.
        for update in snapshot.passkeySignCountUpdates {
            let key = AutoFillInboxSnapshot.signCountKey(
                cipherID: update.cipherID,
                credentialID: update.credentialID
            )
            let eventIDs = snapshot.signCountEventIDsByKey[key] ?? [update.id]

            let existingRow: CipherRow?
            do {
                let resolvedID = try await database.resolveCipherID(update.cipherID, accountID: accountID)
                existingRow = try await database.cipher(id: resolvedID, accountID: accountID)
            } catch {
                // Transient DB/lock/suspended error: preserve event in inbox for next drain.
                continue
            }

            guard let existingRow else {
                // Target cipher genuinely does not exist (deleted) — safe to acknowledge.
                await inbox.acknowledge(ids: eventIDs, accountID: accountID)
                continue
            }

            var detail: PlaintextCipher
            do {
                detail = try await decryptSingleRow(accountID: accountID, row: existingRow)
            } catch {
                // Preserve signCount event across transient keyring/lock failures.
                continue
            }
            guard var login = detail.login else {
                await inbox.acknowledge(ids: eventIDs, accountID: accountID)
                continue
            }

            let targetBase64URL = update.credentialIDBase64URL
            guard let passkeyIndex = login.passkeys.firstIndex(where: { passkey in
                Self.passkeyCredentialIDMatches(passkey.credentialID, target: update.credentialID, targetBase64URL: targetBase64URL)
            }) else {
                await inbox.acknowledge(ids: eventIDs, accountID: accountID)
                continue
            }

            let existingCounter = login.passkeys[passkeyIndex].counter
                .flatMap { UInt32($0.trimmingCharacters(in: .whitespacesAndNewlines)) } ?? 0

            if existingCounter < update.signCount {
                login.passkeys[passkeyIndex].counter = String(update.signCount)
                detail.login = login
                do {
                    _ = try await updatePlaintextCipher(accountID: accountID, cipher: detail)
                    drainedCount += 1
                } catch {
                    continue
                }
            }

            await inbox.acknowledge(ids: eventIDs, accountID: accountID)
        }

        // Drain relying-party credential update reports (`SupportsCredentialUpdate`).
        drainedCount += await drainCredentialUpdateReports(
            updates: snapshot.credentialUpdates,
            inbox: inbox,
            accountID: accountID
        )

        // Drain password saves staged by iOS AutoFill (`SupportsSavePasswordCredentials`).
        drainedCount += await drainPasswordSaveHandoffs(
            confirmed: snapshot.confirmedPasswordSaves,
            drafts: snapshot.draftPasswordSaves,
            inbox: inbox,
            accountID: accountID
        )

        return drainedCount
    }

    private enum PasswordSaveImportOutcome {
        case imported
        case alreadyImported
        case transientFailure
    }

    private enum CredentialUpdateApplyOutcome {
        case applied
        case notFoundOrNoOp
        case transientFailure
    }

    private func drainPasswordSaveHandoffs(
        confirmed: [StagedPasswordSave],
        drafts: [StagedPasswordSave],
        inbox: AutoFillEventInbox,
        accountID: String
    ) async -> Int {
        // Import all user-confirmed saves immediately, plus unconfirmed generated-password drafts
        // older than 5 minutes so SPA/interrupted submissions never lose a generated password.
        let draftPromotionCutoff = now().addingTimeInterval(-300)
        let eligibleDrafts = drafts.filter { $0.updatedAt <= draftPromotionCutoff }
        let entriesToImport = confirmed + eligibleDrafts

        var importedCount = 0
        var temporaryIdentitiesToRemove: [PublishedCredentialIdentity] = []
        for entry in entriesToImport {
            let entryReceiptID = "pw-save:\(entry.id)"
            let sessionReceiptID = "pw-session:\(entry.sessionID):\(entry.state.rawValue)"

            let alreadyRecorded: Bool
            do {
                let entryDone = try await database.isPasskeyImportCompleted(
                    id: entryReceiptID,
                    accountID: accountID
                )
                let sessionDone: Bool
                if !entryDone && entry.state == .confirmed {
                    sessionDone = try await database.isPasskeyImportCompleted(
                        id: sessionReceiptID,
                        accountID: accountID
                    )
                } else {
                    sessionDone = false
                }
                alreadyRecorded = entryDone || sessionDone
            } catch {
                // Transient DB/suspended error: preserve event in inbox.
                continue
            }

            if alreadyRecorded {
                try? await inbox.acknowledge(id: entry.id, accountID: accountID)
                continue
            }

            let outcome = await importStagedPasswordSave(entry, accountID: accountID)
            switch outcome {
            case .imported:
                importedCount += 1
                try? await database.completePasskeyImport(id: entryReceiptID, accountID: accountID)
                if entry.state == .confirmed {
                    try? await database.completePasskeyImport(id: sessionReceiptID, accountID: accountID)
                }
                if entry.state == .confirmed && entry.targetCipherID == nil {
                    let normalizedHost = BlindIndex.normalizeDomain(entry.serviceIdentifier)?.host
                        ?? entry.serviceIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
                    let effectiveTitle = entry.title.trimmingCharacters(in: .whitespacesAndNewlines)
                    let trimmedUser = entry.username.trimmingCharacters(in: .whitespacesAndNewlines)
                    let effectiveUser = trimmedUser.isEmpty
                        ? (effectiveTitle.isEmpty ? normalizedHost : effectiveTitle)
                        : trimmedUser
                    let tempRecordID = CredentialRecordIdentifier.encode(
                        accountID: accountID,
                        cipherID: entry.id,
                        kind: .password,
                        serviceIdentifier: normalizedHost,
                        user: effectiveUser
                    )
                    temporaryIdentitiesToRemove.append(
                        PublishedCredentialIdentity(
                            recordIdentifier: tempRecordID,
                            kind: .password,
                            serviceIdentifier: normalizedHost,
                            user: effectiveUser,
                            rank: 10
                        )
                    )
                }
                try? await inbox.acknowledge(id: entry.id, accountID: accountID)

            case .alreadyImported:
                try? await database.completePasskeyImport(id: entryReceiptID, accountID: accountID)
                if entry.state == .confirmed {
                    try? await database.completePasskeyImport(id: sessionReceiptID, accountID: accountID)
                }
                try? await inbox.acknowledge(id: entry.id, accountID: accountID)

            case .transientFailure:
                // Preserve staged password save in inbox for retry once DB/keyring recovers.
                break
            }
        }
        if !temporaryIdentitiesToRemove.isEmpty {
            await identityPublisher.applyIncremental(add: [], remove: temporaryIdentitiesToRemove)
        }
        return importedCount
    }

    private func importStagedPasswordSave(
        _ entry: StagedPasswordSave,
        accountID: String
    ) async -> PasswordSaveImportOutcome {
        let trimmedService = entry.serviceIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedHost = BlindIndex.normalizeDomain(trimmedService)?.host ?? trimmedService
        let trimmedUser = entry.username.trimmingCharacters(in: .whitespacesAndNewlines)

        // 1. Explicit targetCipherID update (preserves history of previous password).
        if let targetID = entry.targetCipherID, !targetID.isEmpty {
            let existingRow: CipherRow?
            do {
                let resolved = try await database.resolveCipherID(targetID, accountID: accountID)
                existingRow = try await database.cipher(id: resolved, accountID: accountID)
            } catch {
                return .transientFailure
            }

            if let existingRow,
               existingRow.deletedDate == nil,
               existingRow.archivedDate == nil,
               existingRow.edit,
               existingRow.reprompt == 0 {
                var detail: PlaintextCipher
                do {
                    detail = try await decryptSingleRow(accountID: accountID, row: existingRow)
                } catch {
                    return .transientFailure
                }
                if detail.type == .login,
                   Self.loginMatchesDomainOrRPID(detail.login, targetHostOrRPID: normalizedHost) {
                    var login = detail.login ?? PlaintextLogin()
                    if let oldPassword = login.password, !oldPassword.isEmpty, oldPassword != entry.password {
                        var history = detail.passwordHistory
                        history.insert(
                            PlaintextPasswordHistory(password: oldPassword, lastUsedDate: entry.updatedAt),
                            at: 0
                        )
                        detail.passwordHistory = Array(history.prefix(5))
                    }
                    if !trimmedUser.isEmpty {
                        login.username = trimmedUser
                    }
                    login.password = entry.password
                    login.passwordRevisionDate = entry.updatedAt
                    detail.login = login
                    if !entry.title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                       detail.name.isEmpty {
                        detail.name = entry.title
                    }
                    do {
                        _ = try await updatePlaintextCipher(accountID: accountID, cipher: detail)
                        return .imported
                    } catch {
                        return .transientFailure
                    }
                }
            }
        }

        // 2. Crash-replay guard for new login creation: avoid double-creating an identical active
        // login for the same host, username, and password if a prior drain crashed before ack.
        do {
            if try await hasIdenticalActiveLogin(
                accountID: accountID,
                normalizedHost: normalizedHost,
                username: trimmedUser,
                password: entry.password
            ) {
                return .alreadyImported
            }
        } catch {
            return .transientFailure
        }

        // 3. Create a new login cipher (attaching normalized HTTPS URI).
        let uriString = trimmedService.contains("://") ? trimmedService : "https://\(normalizedHost)"
        let title = entry.title.trimmingCharacters(in: .whitespacesAndNewlines)
        let draft = PlaintextCipher(
            type: .login,
            name: title.isEmpty ? normalizedHost : title,
            login: PlaintextLogin(
                username: trimmedUser.isEmpty ? nil : trimmedUser,
                password: entry.password,
                uris: [PlaintextUri(uri: uriString, match: .domain)],
                passwordRevisionDate: entry.updatedAt
            )
        )
        do {
            _ = try await createPlaintextCipher(accountID: accountID, draft: draft)
            return .imported
        } catch {
            return .transientFailure
        }
    }

    private func hasIdenticalActiveLogin(
        accountID: String,
        normalizedHost: String,
        username: String,
        password: String
    ) async throws -> Bool {
        guard !normalizedHost.isEmpty else { return false }
        let tokens = try await keyring.blindTokens(
            accountID: accountID,
            scope: .domain,
            values: [normalizedHost]
        )
        guard !tokens.isEmpty else { return false }
        let rows = try await database.ciphersMatchingBlindTokens(
            accountID: accountID,
            scope: .domain,
            tokenHashes: tokens,
            scopeFilter: .active
        )
        for row in rows where row.type == CipherType.login.rawValue {
            let detail = try await decryptSingleRow(accountID: accountID, row: row)
            guard let login = detail.login else { continue }
            let existingUser = (login.username ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if existingUser == username && login.password == password {
                return true
            }
        }
        return false
    }

    private func drainCredentialUpdateReports(
        updates: [StagedCredentialUpdate],
        inbox: AutoFillEventInbox,
        accountID: String
    ) async -> Int {
        var appliedCount = 0
        for staged in updates {
            switch await applyCredentialUpdateEvent(staged.event, accountID: accountID) {
            case .applied:
                appliedCount += 1
                try? await inbox.acknowledge(id: staged.id, accountID: accountID)
            case .notFoundOrNoOp:
                try? await inbox.acknowledge(id: staged.id, accountID: accountID)
            case .transientFailure:
                // Never acknowledge when applying failed due to transient DB/lock/suspended errors.
                break
            }
        }
        return appliedCount
    }

    private func applyCredentialUpdateEvent(
        _ event: AutoFillCredentialUpdateEvent,
        accountID: String
    ) async -> CredentialUpdateApplyOutcome {
        switch event {
        case .passkeyUserNameUpdated(let rpID, let userHandle, let newName, _):
            let trimmedNewName = newName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedNewName.isEmpty,
                  let normalizedRPID = BlindIndex.normalizeRPID(rpID) else {
                return .notFoundOrNoOp
            }
            let rows: [CipherRow]
            do {
                rows = try await activeLoginRowsMatchingRPID(accountID: accountID, normalizedRPID: normalizedRPID)
            } catch {
                return .transientFailure
            }
            var mutated = false
            var hadTransientFailure = false
            for row in rows where row.edit && row.reprompt == 0 {
                var detail: PlaintextCipher
                do {
                    detail = try await decryptSingleRow(accountID: accountID, row: row)
                } catch {
                    hadTransientFailure = true
                    continue
                }
                guard var login = detail.login else { continue }
                var rowChanged = false
                for index in login.passkeys.indices {
                    guard let rawRP = login.passkeys[index].rpID,
                          BlindIndex.normalizeRPID(rawRP) == normalizedRPID,
                          Self.binaryFieldMatches(login.passkeys[index].userHandle, target: userHandle) else {
                        continue
                    }
                    let oldName = login.passkeys[index].userName
                    if oldName != trimmedNewName {
                        login.passkeys[index].userName = trimmedNewName
                        if login.passkeys[index].userDisplayName?.isEmpty != false
                            || login.passkeys[index].userDisplayName == oldName {
                            login.passkeys[index].userDisplayName = trimmedNewName
                        }
                        rowChanged = true
                    }
                }
                if rowChanged {
                    detail.login = login
                    do {
                        _ = try await updatePlaintextCipher(accountID: accountID, cipher: detail)
                        mutated = true
                    } catch {
                        hadTransientFailure = true
                    }
                }
            }
            if hadTransientFailure { return .transientFailure }
            return mutated ? .applied : .notFoundOrNoOp

        case .unknownPasskey(let rpID, let credentialID, let reportedAt):
            guard let normalizedRPID = BlindIndex.normalizeRPID(rpID),
                  !credentialID.isEmpty else {
                return .notFoundOrNoOp
            }
            let targetBase64URL = Base64URL.encode(credentialID)
            let rows: [CipherRow]
            do {
                rows = try await activeLoginRowsMatchingRPID(accountID: accountID, normalizedRPID: normalizedRPID)
            } catch {
                return .transientFailure
            }
            var mutated = false
            var hadTransientFailure = false
            for row in rows where row.edit && row.reprompt == 0 {
                var detail: PlaintextCipher
                do {
                    detail = try await decryptSingleRow(accountID: accountID, row: row)
                } catch {
                    hadTransientFailure = true
                    continue
                }
                guard var login = detail.login else { continue }
                var rowChanged = false
                for index in login.passkeys.indices {
                    guard let rawRP = login.passkeys[index].rpID,
                          BlindIndex.normalizeRPID(rawRP) == normalizedRPID,
                          Self.passkeyCredentialIDMatches(
                            login.passkeys[index].credentialID,
                            target: credentialID,
                            targetBase64URL: targetBase64URL
                          ) else {
                        continue
                    }
                    if let created = login.passkeys[index].creationDate, created > reportedAt {
                        // Never hide a passkey registered strictly after the RP report timestamp.
                        continue
                    }
                    let currentlyHidden = login.passkeys[index].discoverable?
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                        .lowercased() == "false"
                    if !currentlyHidden {
                        login.passkeys[index].discoverable = "false"
                        rowChanged = true
                    }
                }
                if rowChanged {
                    detail.login = login
                    do {
                        _ = try await updatePlaintextCipher(accountID: accountID, cipher: detail)
                        mutated = true
                    } catch {
                        hadTransientFailure = true
                    }
                }
            }
            if hadTransientFailure { return .transientFailure }
            return mutated ? .applied : .notFoundOrNoOp

        case .allAcceptedPasskeys(let rpID, let userHandle, let acceptedCredentialIDs, let reportedAt):
            guard let normalizedRPID = BlindIndex.normalizeRPID(rpID),
                  !userHandle.isEmpty else {
                return .notFoundOrNoOp
            }
            let acceptedSet = Set(acceptedCredentialIDs.filter { !$0.isEmpty })
            let rows: [CipherRow]
            do {
                rows = try await activeLoginRowsMatchingRPID(accountID: accountID, normalizedRPID: normalizedRPID)
            } catch {
                return .transientFailure
            }
            var mutated = false
            var hadTransientFailure = false
            for row in rows where row.edit && row.reprompt == 0 {
                var detail: PlaintextCipher
                do {
                    detail = try await decryptSingleRow(accountID: accountID, row: row)
                } catch {
                    hadTransientFailure = true
                    continue
                }
                guard var login = detail.login else { continue }
                var rowChanged = false
                for index in login.passkeys.indices {
                    guard let rawRP = login.passkeys[index].rpID,
                          BlindIndex.normalizeRPID(rawRP) == normalizedRPID,
                          Self.binaryFieldMatches(login.passkeys[index].userHandle, target: userHandle),
                          let credBytes = Self.decodeCredentialIDBytes(login.passkeys[index].credentialID) else {
                        continue
                    }
                    if acceptedSet.contains(credBytes) {
                        continue
                    }
                    if let created = login.passkeys[index].creationDate, created > reportedAt {
                        continue
                    }
                    let currentlyHidden = login.passkeys[index].discoverable?
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                        .lowercased() == "false"
                    if !currentlyHidden {
                        login.passkeys[index].discoverable = "false"
                        rowChanged = true
                    }
                }
                if rowChanged {
                    detail.login = login
                    do {
                        _ = try await updatePlaintextCipher(accountID: accountID, cipher: detail)
                        mutated = true
                    } catch {
                        hadTransientFailure = true
                    }
                }
            }
            if hadTransientFailure { return .transientFailure }
            return mutated ? .applied : .notFoundOrNoOp

        case .unusedPassword:
            // Strictly non-destructive: never auto-delete a user's saved password based on an RP report.
            return .notFoundOrNoOp
        }
    }

    private static func loginMatchesDomainOrRPID(
        _ login: PlaintextLogin?,
        targetHostOrRPID: String
    ) -> Bool {
        guard let login else { return false }
        let normalizedTarget = BlindIndex.normalizeDomain(targetHostOrRPID)
        let normalizedTargetRPID = BlindIndex.normalizeRPID(targetHostOrRPID)
        for uri in login.uris {
            if uri.match == .never { continue }
            guard let candidate = BlindIndex.normalizeDomain(uri.uri) else { continue }
            if let normalizedTarget,
               candidate.host == normalizedTarget.host
                || candidate.registrableDomain == normalizedTarget.registrableDomain {
                return true
            }
            if let normalizedTargetRPID,
               candidate.host == normalizedTargetRPID
                || candidate.host.hasSuffix(".\(normalizedTargetRPID)") {
                return true
            }
        }
        if let normalizedTargetRPID {
            for passkey in login.passkeys {
                if let rp = passkey.rpID,
                   BlindIndex.normalizeRPID(rp) == normalizedTargetRPID {
                    return true
                }
            }
        }
        return false
    }

    private func activeLoginRowsMatchingRPID(
        accountID: String,
        normalizedRPID: String
    ) async throws -> [CipherRow] {
        let tokens = try await keyring.blindTokens(
            accountID: accountID,
            scope: .rpID,
            values: [normalizedRPID]
        )
        guard !tokens.isEmpty else {
            return []
        }
        let rows = try await database.ciphersMatchingBlindTokens(
            accountID: accountID,
            scope: .rpID,
            tokenHashes: tokens,
            scopeFilter: .active
        )
        return rows.filter { $0.type == CipherType.login.rawValue }
    }

    private static func passkeyCredentialIDMatches(
        _ rawField: String?,
        target: Data,
        targetBase64URL: String
    ) -> Bool {
        guard let raw = rawField?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return false
        }
        if raw == targetBase64URL { return true }
        if let decoded = decodeCredentialIDBytes(raw) {
            return decoded == target
        }
        return false
    }

    private static func decodeCredentialIDBytes(_ rawField: String?) -> Data? {
        guard let raw = rawField?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        if raw.count == 36, raw.contains("-"), let uuid = UUID(uuidString: raw) {
            return withUnsafeBytes(of: uuid.uuid) { Data($0) }
        }
        return Base64URL.decode(raw) ?? Data(base64Encoded: raw)
    }

    private static func binaryFieldMatches(_ rawField: String?, target: Data) -> Bool {
        guard let raw = rawField?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return false
        }
        if let decoded = Base64URL.decode(raw) ?? Data(base64Encoded: raw) {
            return decoded == target
        }
        return false
    }

    // MARK: - Legacy Cipher Key Upgrade

    public func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary {
        try await requireUnlocked(accountID: accountID)

        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        let activeRows: [CipherRow]
        let pendingIDs: Set<String>
        do {
            activeRows = try await database.ciphers(accountID: accountID, scope: .active)
            pendingIDs = try await database.pendingEntityIDs(accountID: accountID, entityType: .cipher)
        } catch {
            throw VaultCoreError.map(error)
        }

        let legacyRows = activeRows.filter { row in
            (row.organizationID == nil || row.organizationID?.isEmpty == true)
                && (row.encCipherKey == nil || row.encCipherKey?.isEmpty == true)
        }

        var upgradedCount = 0
        var skippedCount = 0
        var stoppedEarly = false
        var upgradedIDs: [String] = []

        for row in legacyRows {
            if pendingIDs.contains(row.id) {
                skippedCount += 1
                continue
            }

            // Do not rotate a legacy user-keyed cipher that owns attachments, because server
            // attachments remain encrypted under the user key and `CipherRequest` cannot re-encrypt them.
            if let blob = row.encBlob,
               let payload = try? CipherPayload.decode(from: blob),
               let attachments = payload.attachments,
               !attachments.isEmpty {
                skippedCount += 1
                continue
            }

            guard let detail = try? await decryptSingleRow(accountID: accountID, row: row) else {
                skippedCount += 1
                continue
            }

            let encrypted: EncryptedCipherResult
            let blindEntries: [BlindIndexEntry]
            do {
                encrypted = try await keyring.encryptCipher(
                    accountID: accountID,
                    plaintext: detail,
                    generatePerItemKey: true
                )
                let rawBlind = try await keyring.computeCipherBlindIndexes(
                    accountID: accountID,
                    payload: encrypted.payload,
                    encCipherKey: encrypted.encCipherKey,
                    organizationID: nil
                )
                blindEntries = rawBlind.map { BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash) }
            } catch {
                skippedCount += 1
                continue
            }

            let request = CipherRequest(
                type: detail.type,
                name: encrypted.encName,
                notes: encrypted.encNotes,
                folderId: detail.folderID,
                organizationId: nil,
                favorite: detail.favorite,
                reprompt: detail.reprompt,
                key: encrypted.encCipherKey,
                payload: encrypted.payload,
                lastKnownRevisionDate: BitwardenJSON.parseISO8601Date(row.revisionDate),
                encryptedFor: accountID
            )

            do {
                let response = try await client.updateCipher(
                    id: row.id,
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
                upgradedCount += 1
                upgradedIDs.append(serverRow.id)
            } catch let error as NetworkingError {
                switch error {
                case .offline, .transport, .cancelled, .unauthorized, .accessTokenUnavailable:
                    stoppedEarly = true
                case .httpStatus(let code, _, _) where code == 429 || code >= 500:
                    stoppedEarly = true
                default:
                    skippedCount += 1
                }
                if stoppedEarly {
                    break
                }
            } catch {
                skippedCount += 1
            }
        }

        if !upgradedIDs.isEmpty {
            await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: upgradedIDs)
        }

        return CipherKeyUpgradeSummary(
            upgradedCount: upgradedCount,
            skippedCount: skippedCount,
            stoppedEarly: stoppedEarly
        )
    }

    // MARK: - Internal Helpers

    private func fetchServerCipherForResolution(
        accountID: String,
        cipherID: String,
        opType: OutboxOpType
    ) async throws -> CipherResponse? {
        if opType == .create {
            // A failed or unconfirmed local create may not exist on the server.
            if let lease = try? await activeLease(for: accountID),
               let client = try? await apiClient(for: accountID),
               let syncResponse = try? await client.sync(
                   accountID: accountID,
                   lease: lease,
                   excludeDomains: true
               ) {
                return syncResponse.ciphers.first(where: { $0.id == cipherID })
            }
            return nil
        }

        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)
        do {
            let syncResponse = try await client.sync(
                accountID: accountID,
                lease: lease,
                excludeDomains: true
            )
            return syncResponse.ciphers.first(where: { $0.id == cipherID })
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    // MARK: - Static Conversion & Encoding Helpers

    static func shouldQueueOffline(_ error: NetworkingError) -> Bool {
        switch error {
        case .offline, .transport:
            return true
        default:
            return false
        }
    }

    static func makeCipherRecordInput(
        from row: CipherRow,
        hasPendingChanges: Bool = false,
        pendingIssue: OutboxIssue? = nil
    ) throws -> CipherRecordInput {
        guard let cipherType = CipherType(rawValue: row.type) else {
            throw VaultCoreError.storage("Unknown cipher type \(row.type).")
        }
        guard let rawEncName = row.encName,
              let encName = try? EncString(parsing: rawEncName) else {
            throw VaultCoreError.crypto("Malformed encrypted cipher name.")
        }
        let encNotes = row.encNotes.flatMap { try? EncString(parsing: $0) }
        let encCipherKey = row.encCipherKey.flatMap { try? EncString(parsing: $0) }

        return CipherRecordInput(
            id: row.id,
            accountID: row.accountID,
            type: cipherType,
            folderID: row.folderID,
            organizationID: row.organizationID,
            favorite: row.favorite,
            reprompt: row.reprompt,
            edit: row.edit,
            viewPassword: row.viewPassword,
            revisionDate: BitwardenJSON.parseISO8601Date(row.revisionDate) ?? Date(timeIntervalSince1970: 0),
            creationDate: BitwardenJSON.parseISO8601Date(row.creationDate),
            deletedDate: row.deletedDate.flatMap(BitwardenJSON.parseISO8601Date),
            archivedDate: row.archivedDate.flatMap(BitwardenJSON.parseISO8601Date),
            encName: encName,
            encNotes: encNotes,
            encBlob: row.encBlob,
            encCipherKey: encCipherKey,
            hasPendingChanges: hasPendingChanges,
            pendingIssue: pendingIssue
        )
    }

    static func makeCipherRow(
        from response: CipherResponse,
        accountID: String
    ) throws -> CipherRow {
        let payload = CipherPayload(from: response)
        let encBlob = try encodeCipherPayload(payload)
        return CipherRow(
            id: response.id,
            accountID: accountID,
            type: response.type.rawValue,
            folderID: response.folderId,
            organizationID: response.organizationId,
            favorite: response.favorite,
            reprompt: response.reprompt,
            edit: response.edit ?? true,
            viewPassword: response.viewPassword ?? true,
            revisionDate: BitwardenJSON.formatISO8601Date(response.revisionDate),
            creationDate: BitwardenJSON.formatISO8601Date(response.creationDate ?? response.revisionDate),
            deletedDate: response.deletedDate.map(BitwardenJSON.formatISO8601Date),
            archivedDate: response.archivedDate.map(BitwardenJSON.formatISO8601Date),
            encName: response.name.stringValue,
            encNotes: response.notes?.stringValue,
            encBlob: encBlob,
            encCipherKey: response.key?.stringValue
        )
    }

    static func encodeCipherPayload(_ payload: CipherPayload) throws -> String {
        do {
            return try payload.encodedJSON()
        } catch {
            throw VaultCoreError.invalidInput("Failed to encode cipher payload.")
        }
    }

    static func encodeOutboxCipherPayload(_ payload: OutboxCipherPayload) throws -> String {
        do {
            return try payload.encodedJSON()
        } catch {
            throw VaultCoreError.invalidInput("Failed to encode outbox cipher payload.")
        }
    }

    /// Captures an encrypted `OutboxCipherPayload` JSON snapshot of `row` to store in
    /// `outbox.base_payload_json` as the common ancestor for field-level 3-way sync merge.
    static func encodeBaseOutboxPayload(from row: CipherRow) -> String? {
        guard let cipherType = CipherType(rawValue: row.type),
              let rawEncName = row.encName,
              let encName = try? EncString(parsing: rawEncName) else {
            return nil
        }
        let encNotes = row.encNotes.flatMap { try? EncString(parsing: $0) }
        let encKey = row.encCipherKey.flatMap { try? EncString(parsing: $0) }
        let payload: CipherPayload
        if let blob = row.encBlob, !blob.isEmpty {
            guard let decoded = try? CipherPayload.decode(from: blob) else {
                return nil
            }
            payload = decoded
        } else {
            payload = CipherPayload()
        }

        let base = OutboxCipherPayload(
            type: cipherType,
            name: encName,
            notes: encNotes,
            folderId: row.folderID,
            organizationId: row.organizationID,
            favorite: row.favorite,
            reprompt: row.reprompt,
            key: encKey,
            payload: payload
        )
        return try? base.encodedJSON()
    }

    static func encodeOutboxFolderPayload(_ payload: OutboxFolderPayload) throws -> String {
        do {
            return try payload.encodedJSON()
        } catch {
            throw VaultCoreError.invalidInput("Failed to encode outbox folder payload.")
        }
    }
}

/// Per-container, per-account FIFO single-flight gate serializing overlapping
/// `drainPasskeyHandoffs` invocations so concurrent drains never import duplicate
/// staged password saves or race on inbox acknowledgements.
private actor PerAccountDrainGate {
    struct Key: Hashable, Sendable {
        let containerID: ObjectIdentifier
        let accountID: String
    }

    private struct Slot {
        var active: Bool = false
        var waiters: [CheckedContinuation<Void, Never>] = []
    }

    static let shared = PerAccountDrainGate()
    private var slots: [Key: Slot] = [:]

    func acquire(key: Key) async {
        if slots[key]?.active == true {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                slots[key]?.waiters.append(continuation)
            }
            return
        }
        slots[key] = Slot(active: true, waiters: [])
    }

    func release(key: Key) {
        guard var slot = slots[key] else { return }
        if !slot.waiters.isEmpty {
            let next = slot.waiters.removeFirst()
            slots[key] = slot
            next.resume()
        } else {
            slots.removeValue(forKey: key)
        }
    }
}
