import Foundation
import VaultAutoFillEngine
import VaultPrimitives

extension VaultSession {
    // MARK: - Sync

    @discardableResult
    public func sync(forceFullSync: Bool = false) async throws -> SyncOutcome {
        let (account, expectedGen) = try await requireUnlockedAccount()
        // Drain all AutoFill outbox mutations & staged events BEFORE full sync overwrites local rows,
        // preserving offline-* -> server ID mappings for any coalesced passkey signCount events.
        _ = try? await drainAutoFillInbox()
        try requireGeneration(expectedGen, accountID: account.id)
        let client = try await apiClient(for: account)

        let outcome: SyncOutcome
        do {
            outcome = try await syncService.syncIfNeeded(
                account: account,
                generation: expectedGen,
                apiClient: client,
                forceFullSync: forceFullSync
            )
            lastSyncErrorMessage = nil
        } catch {
            let mapped = VaultCoreError.map(error)
            lastSyncErrorMessage = mapped.localizedDescription
            throw mapped
        }

        try requireGeneration(expectedGen, accountID: account.id)

        if outcome.accountKeyChanged {
            await lockAll()
            throw VaultCoreError.keyChanged
        }

        if !outcome.skippedUnchanged {
            try await rebuildInMemoryIndex(accountID: account.id, expectedGeneration: expectedGen)
            emit(.vaultChanged(accountID: account.id))
            await refreshDerivedProjections(accountID: account.id, expectedGeneration: expectedGen)
        }

        emit(.syncCompleted(accountID: account.id, outcome: outcome))

        // Best-effort drain any staged AutoFill extension events after sync.
        _ = try? await drainAutoFillInbox()
        return outcome
    }

    // MARK: - Sync & Pending Handoff Status

    public func pendingHandoffStatus() async -> PendingAutoFillHandoffStatus {
        guard let accountID = await currentActiveAccountID(),
              let snapshot = try? await eventStore.inspectPendingSnapshot(accountID: accountID) else {
            return PendingAutoFillHandoffStatus()
        }
        return PendingAutoFillHandoffStatus(
            passkeyRegistrations: snapshot.passkeyRegistrations.count,
            passkeySignCountUpdates: snapshot.passkeySignCounts.count,
            passwordSaves: snapshot.confirmedPasswordSaves.count,
            passwordUpdates: snapshot.credentialUpdates.count
        )
    }

    public func syncStatus() async -> SyncStatusReport {
        guard let accountID = await currentActiveAccountID() else {
            return SyncStatusReport(accountID: "")
        }
        let syncMeta = (try? await fileStore.loadSyncMetadata(accountID: accountID)) ?? (syncState: VaultSyncState(), equivalentDomains: [])
        let totalCiphers = (try? await fileStore.cipherCount(accountID: accountID)) ?? 0
        let totalFolders = (try? await fileStore.folderCount(accountID: accountID)) ?? 0
        let localState = (try? await fileStore.loadLocalState(accountID: accountID)) ?? AccountLocalState()
        let pending = await pendingHandoffStatus()
        return SyncStatusReport(
            accountID: accountID,
            lastSyncDate: syncMeta.syncState.lastSyncDate,
            lastRevisionDate: syncMeta.syncState.lastRevisionDate,
            totalCiphers: totalCiphers,
            totalFolders: totalFolders,
            autoFillIndexPublishedAt: localState.autoFillIndexPublishedAt,
            pendingHandoffs: pending,
            lastError: lastSyncErrorMessage
        )
    }

    // MARK: - AutoFill Event Outbox Drain

    /// Drains all staged AutoFill extension events (passkey registrations, monotonic signCount
    /// updates, password saves, and credential updates) plus any AutoFill-enqueued cipher outbox
    /// mutations for the active unlocked account.
    @discardableResult
    public func drainAutoFillInbox() async throws -> Int {
        if let active = inFlightInboxDrain {
            return try await active.value
        }
        let task = Task<Int, Error> {
            let (cipherDrained, remappedIDs) = (try? await self.drainOutboxWithMappings()) ?? (0, [:])
            let eventDrained = try await self.performDrainAutoFillInbox(remappedCipherIDs: remappedIDs)
            return cipherDrained + eventDrained
        }
        inFlightInboxDrain = task
        defer {
            if inFlightInboxDrain == task {
                inFlightInboxDrain = nil
            }
        }
        return try await task.value
    }

    private func performDrainAutoFillInbox(remappedCipherIDs: [String: String] = [:]) async throws -> Int {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let inbox = eventStore

        let snapshot: AutoFillInboxSnapshot
        do {
            snapshot = try await inbox.drainSnapshot(accountID: account.id)
        } catch {
            throw VaultCoreError.map(error)
        }

        var importedReceipts = Set(
            ((try? await fileStore.loadLocalState(accountID: account.id)) ?? AccountLocalState())
                .passkeyImportReceipts.keys
        )
        var stagedPasskeyCipherIDs: [String: String] = remappedCipherIDs
        var drainedCount = 0
        derivedProjectionRefreshDepth += 1
        defer { derivedProjectionRefreshDepth = max(0, derivedProjectionRefreshDepth - 1) }

        // 1. Passkey registrations
        for registration in snapshot.passkeyRegistrations {
            try requireGeneration(expectedGen, accountID: account.id)
            if importedReceipts.contains(registration.id) {
                try? await inbox.acknowledge(id: registration.id, accountID: account.id)
                continue
            }

            let (keyAlgorithm, keyCurve) = Self.coseAlgorithmDescriptor(registration.algorithm)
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

            let savedCipherID: String
            do {
                if let targetID = registration.cipherID, !targetID.isEmpty,
                   var existing = try? await cipherDetail(id: targetID),
                   existing.type == .login,
                   existing.deletedDate == nil,
                   existing.archivedDate == nil,
                   existing.reprompt == 0 {
                    var login = existing.login ?? PlaintextLogin(username: registration.userName)
                    if !login.passkeys.contains(where: { $0.credentialID == passkey.credentialID }) {
                        login.passkeys.append(passkey)
                    }
                    existing.login = login
                    savedCipherID = try await updateCipher(existing).id
                } else {
                    let draft = PlaintextCipher(
                        body: .login(PlaintextLogin(
                            username: registration.userName,
                            uris: [PlaintextUri(uri: "https://\(registration.rpId)", match: .domain)],
                            passkeys: [passkey]
                        )),
                        name: (registration.rpName?.isEmpty == false) ? registration.rpName! : registration.rpId
                    )
                    savedCipherID = try await createCipher(draft).id
                }
            } catch {
                // Keep event queued for next drain on offline/transient error.
                continue
            }

            stagedPasskeyCipherIDs[registration.id] = savedCipherID
            importedReceipts.insert(registration.id)
            _ = try? await fileStore.mutateLocalState(accountID: account.id) { state in
                state.passkeyImportReceipts[registration.id] = Date()
            }
            try? await inbox.acknowledge(id: registration.id, accountID: account.id)
            drainedCount += 1
        }

        // 2. Monotonic passkey signCount updates (coalesced to the maximum signCount per credential)
        var processedSignCountKeys = Set<String>()
        for update in snapshot.passkeySignCountUpdates {
            try requireGeneration(expectedGen, accountID: account.id)
            let key = AutoFillInboxSnapshot.signCountKey(
                cipherID: update.cipherID,
                credentialID: update.credentialID
            )
            guard processedSignCountKeys.insert(key).inserted else { continue }

            let eventIDs = snapshot.signCountEventIDsByKey[key] ?? [update.id]
            let targetSignCount = snapshot.passkeySignCounts[key] ?? update.signCount
            let targetCipherID = stagedPasskeyCipherIDs[update.cipherID] ?? update.cipherID

            var detail: PlaintextCipher
            do {
                detail = try await cipherDetail(id: targetCipherID)
            } catch VaultCoreError.itemNotFound {
                await inbox.acknowledge(ids: eventIDs, accountID: account.id)
                continue
            } catch VaultCoreError.locked {
                throw VaultCoreError.locked
            } catch {
                // Keep queued on repromptRequired or transient errors.
                continue
            }

            guard var login = detail.login else {
                await inbox.acknowledge(ids: eventIDs, accountID: account.id)
                continue
            }

            let targetCanonical = Base64URL.encode(update.credentialID)
            var modified = false
            for idx in login.passkeys.indices {
                guard let pkID = login.passkeys[idx].credentialID else { continue }
                if pkID == targetCanonical || VaultKeyring.canonicalCredentialID(pkID) == targetCanonical {
                    let currentCount = UInt32(login.passkeys[idx].counter ?? "0") ?? 0
                    if targetSignCount > currentCount {
                        login.passkeys[idx].counter = String(targetSignCount)
                        modified = true
                    }
                    break
                }
            }

            if modified {
                detail.login = login
                do {
                    _ = try await updateCipher(detail)
                } catch {
                    continue
                }
            }
            await inbox.acknowledge(ids: eventIDs, accountID: account.id)
            drainedCount += 1
        }

        // Clean up superseded draft password saves.
        if !snapshot.supersededDraftEventIDs.isEmpty {
            await inbox.acknowledge(ids: snapshot.supersededDraftEventIDs, accountID: account.id)
        }

        // 3. Confirmed password saves / updates from AutoFill extension (`ASSavePasswordRequest`)
        for save in snapshot.confirmedPasswordSaves {
            try requireGeneration(expectedGen, accountID: account.id)
            let receiptKey = "pw-save:\(save.id)"
            if importedReceipts.contains(receiptKey) {
                try? await inbox.acknowledge(id: save.id, accountID: account.id)
                continue
            }

            do {
                if let targetID = save.targetCipherID, !targetID.isEmpty,
                   var existing = try? await cipherDetail(id: targetID),
                   existing.type == .login,
                   existing.reprompt == 0 {
                    var login = existing.login ?? PlaintextLogin()
                    if !save.username.isEmpty {
                        login.username = save.username
                    }
                    login.password = save.password
                    existing.login = login
                    _ = try await updateCipher(existing)
                } else {
                    let uri = save.serviceIdentifier.contains("://")
                        ? save.serviceIdentifier
                        : "https://\(save.serviceIdentifier)"
                    let draft = PlaintextCipher(
                        body: .login(PlaintextLogin(
                            username: save.username,
                            password: save.password,
                            uris: [PlaintextUri(uri: uri, match: .domain)]
                        )),
                        name: save.title.isEmpty ? save.serviceIdentifier : save.title
                    )
                    _ = try await createCipher(draft)
                }
            } catch {
                continue
            }
            importedReceipts.insert(receiptKey)
            _ = try? await fileStore.mutateLocalState(accountID: account.id) { state in
                state.passkeyImportReceipts[receiptKey] = Date()
            }
            try? await inbox.acknowledge(id: save.id, accountID: account.id)
            drainedCount += 1
        }

        // 4. Relying-party credential updates (`ASCredentialUpdater`)
        func mutateActivePasskeys(_ transform: (inout [PlaintextPasskey]) -> Bool) async -> Bool {
            var hadFailure = false
            for summary in cachedSummaries where summary.isActive && summary.type == .login && summary.hasPasskey {
                guard var detail = try? await cipherDetail(id: summary.id),
                      detail.reprompt == 0,
                      var login = detail.login,
                      transform(&login.passkeys) else {
                    continue
                }
                detail.login = login
                do {
                    _ = try await updateCipher(detail)
                } catch {
                    hadFailure = true
                }
            }
            return !hadFailure
        }

        for update in snapshot.credentialUpdates {
            try requireGeneration(expectedGen, accountID: account.id)
            let succeeded: Bool
            switch update.event {
            case .passkeyUserNameUpdated(let rpID, let userHandle, let newName, _):
                let expectedB64 = userHandle.base64EncodedString()
                let expectedB64URL = Base64URL.encode(userHandle)
                succeeded = await mutateActivePasskeys { passkeys in
                    var changed = false
                    for idx in passkeys.indices where passkeys[idx].rpID?.lowercased() == rpID.lowercased() {
                        if let h = passkeys[idx].userHandle, h == expectedB64 || h == expectedB64URL {
                            passkeys[idx].userName = newName
                            changed = true
                        }
                    }
                    return changed
                }
            case .unknownPasskey(let rpID, let credentialID, _):
                let canonical = Base64URL.encode(credentialID)
                succeeded = await mutateActivePasskeys { passkeys in
                    let before = passkeys.count
                    passkeys.removeAll {
                        $0.rpID?.lowercased() == rpID.lowercased()
                            && $0.credentialID.flatMap(VaultKeyring.canonicalCredentialID) == canonical
                    }
                    return passkeys.count < before
                }
            case .allAcceptedPasskeys(let rpID, let userHandle, let acceptedIDs, _):
                let acceptedSet = Set(acceptedIDs.map(Base64URL.encode))
                let expectedB64 = userHandle.base64EncodedString()
                let expectedB64URL = Base64URL.encode(userHandle)
                succeeded = await mutateActivePasskeys { passkeys in
                    let before = passkeys.count
                    passkeys.removeAll { pk in
                        guard pk.rpID?.lowercased() == rpID.lowercased(),
                              let h = pk.userHandle, h == expectedB64 || h == expectedB64URL,
                              let cid = pk.credentialID.flatMap(VaultKeyring.canonicalCredentialID) else {
                            return false
                        }
                        return !acceptedSet.contains(cid)
                    }
                    return passkeys.count < before
                }
            case .unusedPassword:
                succeeded = true
            }
            if succeeded {
                try? await inbox.acknowledge(id: update.id, accountID: account.id)
                drainedCount += 1
            }
        }

        if drainedCount > 0 {
            await refreshDerivedProjections(accountID: account.id, expectedGeneration: expectedGen)
        }
        return drainedCount
    }

    // MARK: - Derived Projections (SQLite Sealed Display Index + OS AutoFill Identities + SSH Public Keys)

    /// Incremental O(1) derived projection refresh after a single cipher mutation:
    /// updates only the changed cipher's `display_index` row, refreshes SSH identities only when
    /// an SSH key changed, and publishes OS AutoFill identities from in-memory projections.
    func refreshSingleCipherDerivedProjection(
        _ cipher: CipherResponse,
        accountID: String,
        expectedGeneration: UInt64
    ) async {
        guard generation == expectedGeneration, unlockedAccountID == accountID else { return }

        #if os(macOS)
        if cipher.type == .sshKey {
            await sshController.refreshPublicIdentities(accountID: accountID)
        }
        #endif

        let publishedAt = Date()
        if (try? await AutoFillDisplayIndex.publishSingle(
            accountID: accountID,
            cipher: cipher,
            store: fileStore,
            keyring: keyring
        )) != nil {
            _ = try? await fileStore.mutateLocalState(accountID: accountID) { state in
                state.autoFillIndexPublishedAt = publishedAt
            }
        }

        guard generation == expectedGeneration, unlockedAccountID == accountID else { return }
        let identities = SystemCredentialIdentityPublisher.buildIdentities(
            accountID: accountID,
            projections: cachedIdentityProjections,
            recentUse: cachedRecentUse
        )
        await identityPublisher.replaceAll(identities)
    }

    func refreshDerivedProjections(accountID: String, expectedGeneration: UInt64) async {
        guard generation == expectedGeneration, unlockedAccountID == accountID else { return }

        let localState = (try? await fileStore.loadLocalState(accountID: accountID)) ?? AccountLocalState()
        let cache = (try? await fileStore.loadVaultCache(accountID: accountID)) ?? VaultCache()

        // 1. Refresh SSH public key cache while unlocked (macOS only).
        #if os(macOS)
        await sshController.refreshPublicIdentities(accountID: accountID)
        #endif

        let activeCiphers = cache.ciphers.values.filter {
            $0.organizationId == nil && $0.deletedDate == nil && $0.archivedDate == nil
        }

        // 2. Publish per-row AES-256-GCM sealed `display_index` + HMAC lookup tokens into SQLite.
        let publishedAt = Date()
        if (try? await AutoFillDisplayIndex.publishAll(
            accountID: accountID,
            ciphers: Array(activeCiphers),
            precomputedDisplays: cachedAutoFillDisplays,
            store: fileStore,
            keyring: keyring
        )) != nil {
            _ = try? await fileStore.mutateLocalState(accountID: accountID) { state in
                state.autoFillIndexPublishedAt = publishedAt
            }
        }

        guard generation == expectedGeneration, unlockedAccountID == accountID else { return }

        // 3. Full replacement of OS AutoFill credential identities using single-pass cached projections.
        let identities = SystemCredentialIdentityPublisher.buildIdentities(
            accountID: accountID,
            projections: cachedIdentityProjections,
            recentUse: localState.recentUse
        )
        await identityPublisher.replaceAll(identities)
    }

    private static func coseAlgorithmDescriptor(_ algorithm: Int) -> (String, String?) {
        switch algorithm {
        case -7: return ("ECDSA", "P-256")
        case -8: return ("EdDSA", "Ed25519")
        case -257: return ("RSASSA-PKCS1-v1_5", nil)
        default: return (String(algorithm), nil)
        }
    }
}
