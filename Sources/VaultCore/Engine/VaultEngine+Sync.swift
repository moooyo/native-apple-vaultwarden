import Foundation
import VaultBase

extension VaultEngine {
    // MARK: - Serialized Revision-Date Sync

    /// Synchronizes the personal vault against Vaultwarden under the serial write/sync barrier.
    ///
    /// Fetches `/api/accounts/revision-date` **before** `/api/sync` so any remote mutation occurring
    /// while `/api/sync` is in flight is detected on the next check rather than skipped indefinitely.
    @discardableResult
    public func sync(forceFullSync: Bool = false) async throws -> SyncOutcome {
        // First drain any pending Safari headless events so they aren't overwritten by stale server state.
        _ = try? await drainHeadlessEvents()

        return try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            isSyncing = true
            lastSyncError = nil
            defer { isSyncing = false }

            do {
                let client = try await apiClient(for: account)
                let revResp = try await client.revisionDate(epoch: expectedEpoch)
                let preSyncRevision: String? = revResp.wireTimestamp?.rawValue
                    ?? revResp.rawMilliseconds.map(String.init)
                    ?? revResp.revisionDate.map(BitwardenJSON.formatISO8601Date)
                try requireEpoch(expectedEpoch)

                if !forceFullSync,
                   let preSyncRevision,
                   let localRevision = account.lastRevisionDate,
                   preSyncRevision == localRevision {
                    let now = Date()
                    if let updated = try? await database.mutateAccount({ $0.lastSyncDate = now }) {
                        unlockedAccount = updated
                    }
                    let outcome = SyncOutcome(
                        skippedUnchanged: true,
                        cipherCount: cachedItemsByID.count,
                        folderCount: cachedFolders.count,
                        syncedAt: now,
                        revisionDate: localRevision
                    )
                    emit(.syncCompleted(outcome))
                    return outcome
                }

                let response = try await client.sync(epoch: expectedEpoch, excludeDomains: false)
                try requireEpoch(expectedEpoch)

                guard response.hasCompleteCiphers else {
                    throw VaultCoreError.conflict("Server returned an incomplete sync inventory; local vault preserved.")
                }

                let personalCiphers = response.ciphers.filter { $0.organizationId == nil }
                let personalFolders = response.folders

                // Build unified VaultItemIndex and sealed rows in a single pass.
                let items = try VaultCrypto.buildItemIndices(from: personalCiphers, using: userKey)
                let sealKey = try ItemIndexCodec.deriveSealKey(from: userKey)
                let sealedRows = try items.map { try ItemIndexCodec.seal($0, using: sealKey) }
                try requireEpoch(expectedEpoch)

                let equivalentDomains = Self.extractEquivalentDomains(from: response.domains)
                let now = Date()
                let syncState = VaultSyncState(lastSyncDate: now, lastRevisionDate: preSyncRevision)

                try await database.saveVaultSync(
                    ciphers: personalCiphers,
                    folders: personalFolders,
                    indexRows: sealedRows,
                    equivalentDomains: equivalentDomains,
                    syncState: syncState
                )
                try requireEpoch(expectedEpoch)

                // Update in-memory caches in O(N) single pass.
                var map: [String: VaultItemIndex] = Dictionary(minimumCapacity: items.count)
                var folderCounts: [String: Int] = [:]
                for item in items {
                    map[item.id] = item
                    if item.isActive, let fid = item.folderID {
                        folderCounts[fid, default: 0] += 1
                    }
                }
                cachedItemsByID = map
                cachedFolders = personalFolders
                    .map { VaultCrypto.decryptFolder($0, itemCount: folderCounts[$0.id] ?? 0, using: userKey) }
                    .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
                projectionRevision &+= 1

                if var acct = unlockedAccount {
                    acct.lastSyncDate = now
                    acct.lastRevisionDate = preSyncRevision
                    if let name = response.profile.name { acct.name = name }
                    if let stamp = response.profile.securityStamp { acct.securityStamp = stamp }
                    try? await database.saveAccount(acct)
                    unlockedAccount = acct
                }

                let outcome = SyncOutcome(
                    skippedUnchanged: false,
                    cipherCount: items.count,
                    folderCount: cachedFolders.count,
                    syncedAt: now,
                    revisionDate: preSyncRevision
                )
                emit(.vaultChanged)
                emit(.syncCompleted(outcome))

                await publishCredentialIdentities(userID: account.id)
                await sshAgentManager.refreshPublicIdentities()
                return outcome
            } catch {
                let mapped = VaultCoreError.map(error)
                if mapped != .cancelled {
                    lastSyncError = mapped.localizedDescription
                }
                throw mapped
            }
        }
    }

    // MARK: - Minimal Headless Safari Event Queue Drain

    /// Drains any pending Safari headless events (`SupportsConditionalPasskeyRegistration` and
    /// `SupportsCredentialUpdate`), applying them directly to Vaultwarden and pruning corrupt rows.
    @discardableResult
    public func drainHeadlessEvents() async throws -> Int {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            let opened = try await headlessQueue.openPending(using: userKey)
            if !opened.corruptEventIDs.isEmpty {
                try? await headlessQueue.acknowledge(ids: opened.corruptEventIDs)
            }
            guard !opened.events.isEmpty else { return 0 }

            let client = try await apiClient(for: account)
            var processedIDs: [String] = []

            for (eventID, event) in opened.events {
                try requireEpoch(expectedEpoch)
                do {
                    switch event {
                    case .conditionalPasskeyUpgrade(let upgrade):
                        try await applyConditionalPasskeyUpgrade(
                            upgrade,
                            client: client,
                            userKey: userKey,
                            expectedEpoch: expectedEpoch
                        )
                        processedIDs.append(eventID)

                    case .credentialUpdate(let report):
                        try await applyCredentialUpdateReport(
                            report,
                            client: client,
                            userKey: userKey,
                            expectedEpoch: expectedEpoch
                        )
                        processedIDs.append(eventID)
                    }
                } catch let err as VaultCoreError where err == .offline || err == .cancelled || err == .reauthenticationRequired {
                    // Transient connectivity/auth errors keep remaining events queued for next unlock.
                    break
                } catch VaultCoreError.itemNotFound {
                    // Target cipher was deleted; acknowledge so it doesn't stall forever.
                    processedIDs.append(eventID)
                } catch {
                    // Other server rejection — stop draining this pass without losing events.
                    break
                }
            }

            if !processedIDs.isEmpty {
                try await headlessQueue.acknowledge(ids: processedIDs)
                await publishCredentialIdentities(userID: account.id)
            }
            return processedIDs.count
        }
    }

    private func applyConditionalPasskeyUpgrade(
        _ upgrade: HeadlessPasskeyUpgrade,
        client: BitwardenAPIClient,
        userKey: SymmetricCryptoKey,
        expectedEpoch: UInt64
    ) async throws {
        guard let existing = try await database.cipher(id: upgrade.cipherID) else {
            throw VaultCoreError.itemNotFound
        }
        var detail = try VaultCrypto.decryptCipher(existing, using: userKey)
        guard case .login(var login) = detail.body else { throw VaultCoreError.itemNotFound }

        let canonicalNew = CredentialIDCodec.canonicalize(upgrade.credentialIDBase64URL) ?? upgrade.credentialIDBase64URL
        if login.passkeys.contains(where: { ($0.credentialID.flatMap(CredentialIDCodec.canonicalize) ?? $0.credentialID) == canonicalNew }) {
            return // Already present (idempotent).
        }

        let pk = PlaintextPasskey(
            credentialID: upgrade.credentialIDBase64URL,
            keyType: "public-key",
            keyAlgorithm: "ECDSA",
            keyCurve: "P-256",
            keyValue: upgrade.pkcs8PrivateKeyBase64,
            rpID: upgrade.rpID,
            rpName: upgrade.rpName,
            userHandle: upgrade.userHandleBase64,
            userName: upgrade.userName,
            userDisplayName: upgrade.userDisplayName,
            counter: "0",
            discoverable: upgrade.isDiscoverable ? "true" : "false",
            creationDate: upgrade.creationDate
        )
        login.passkeys.append(pk)
        detail.body = .login(login)

        let req = try VaultCrypto.encryptCipher(
            detail,
            existingCipherKey: existing.key,
            lastKnownRevision: existing.revision,
            using: userKey
        )
        let updated: CipherResponse
        do {
            updated = try await client.updateCipher(id: existing.id, request: req, epoch: expectedEpoch)
        } catch {
            throw VaultCoreError.map(error)
        }
        try await commitCipherAtomically(updated, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: false)
    }

    private func applyCredentialUpdateReport(
        _ report: HeadlessCredentialUpdate,
        client: BitwardenAPIClient,
        userKey: SymmetricCryptoKey,
        expectedEpoch: UInt64
    ) async throws {
        let matchingItems: [VaultItemIndex]
        switch report {
        case .unknownCredential(let rpID, let credID):
            let normRP = DomainNormalizer.normalizeRPID(rpID) ?? rpID.lowercased()
            let canonical = CredentialIDCodec.canonicalize(credID) ?? credID
            matchingItems = cachedItemsByID.values.filter { item in
                item.isActive && item.passkeys.contains {
                    $0.rpID == normRP && (CredentialIDCodec.canonicalize($0.rawCredentialID) ?? $0.rawCredentialID) == canonical
                }
            }
            for item in matchingItems {
                guard let existing = try await database.cipher(id: item.id) else { continue }
                var detail = try VaultCrypto.decryptCipher(existing, using: userKey)
                guard case .login(var login) = detail.body else { continue }
                login.passkeys.removeAll { pk in
                    guard let cid = pk.credentialID else { return false }
                    return (CredentialIDCodec.canonicalize(cid) ?? cid) == canonical
                }
                detail.body = .login(login)
                let req = try VaultCrypto.encryptCipher(detail, existingCipherKey: existing.key, lastKnownRevision: existing.revision, using: userKey)
                let updated = try await client.updateCipher(id: existing.id, request: req, epoch: expectedEpoch)
                try await commitCipherAtomically(updated, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: false)
            }

        case .allAcceptedCredentials(let rpID, let userHandle, let acceptedIDs):
            let normRP = DomainNormalizer.normalizeRPID(rpID) ?? rpID.lowercased()
            let acceptedSet = Set(acceptedIDs.map { CredentialIDCodec.canonicalize($0) ?? $0 })
            matchingItems = cachedItemsByID.values.filter { item in
                item.isActive && item.passkeys.contains { $0.rpID == normRP && $0.userHandle == userHandle }
            }
            for item in matchingItems {
                guard let existing = try await database.cipher(id: item.id) else { continue }
                var detail = try VaultCrypto.decryptCipher(existing, using: userKey)
                guard case .login(var login) = detail.body else { continue }
                let before = login.passkeys.count
                login.passkeys.removeAll { pk in
                    guard let pkRP = pk.rpID.flatMap(DomainNormalizer.normalizeRPID), pkRP == normRP,
                          pk.userHandle == userHandle,
                          let cid = pk.credentialID else { return false }
                    return !acceptedSet.contains(CredentialIDCodec.canonicalize(cid) ?? cid)
                }
                guard login.passkeys.count < before else { continue }
                detail.body = .login(login)
                let req = try VaultCrypto.encryptCipher(detail, existingCipherKey: existing.key, lastKnownRevision: existing.revision, using: userKey)
                let updated = try await client.updateCipher(id: existing.id, request: req, epoch: expectedEpoch)
                try await commitCipherAtomically(updated, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: false)
            }

        case .userDetailsUpdated(let rpID, let userHandle, let userName, let displayName):
            let normRP = DomainNormalizer.normalizeRPID(rpID) ?? rpID.lowercased()
            matchingItems = cachedItemsByID.values.filter { item in
                item.isActive && item.passkeys.contains { $0.rpID == normRP && $0.userHandle == userHandle }
            }
            for item in matchingItems {
                guard let existing = try await database.cipher(id: item.id) else { continue }
                var detail = try VaultCrypto.decryptCipher(existing, using: userKey)
                guard case .login(var login) = detail.body else { continue }
                var changed = false
                for idx in login.passkeys.indices {
                    if login.passkeys[idx].rpID.flatMap(DomainNormalizer.normalizeRPID) == normRP,
                       login.passkeys[idx].userHandle == userHandle {
                        login.passkeys[idx].userName = userName
                        login.passkeys[idx].userDisplayName = displayName
                        changed = true
                    }
                }
                guard changed else { continue }
                detail.body = .login(login)
                let req = try VaultCrypto.encryptCipher(detail, existingCipherKey: existing.key, lastKnownRevision: existing.revision, using: userKey)
                let updated = try await client.updateCipher(id: existing.id, request: req, epoch: expectedEpoch)
                try await commitCipherAtomically(updated, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: false)
            }
        }
    }

    // MARK: - OS Credential Identity Publishing

    func publishCredentialIdentities(userID: String) async {
        let localState = (try? await database.loadLocalState()) ?? AccountLocalState()
        let identities = SystemCredentialIdentityPublisher.buildIdentities(
            userID: userID,
            items: Array(cachedItemsByID.values),
            recentUse: localState.recentUse
        )
        await identityPublisher.replaceAll(identities)
    }

    private static func extractEquivalentDomains(from domains: DomainsResponse?) -> [[String]] {
        guard let domains else { return [] }
        var groups: [[String]] = []
        for g in domains.equivalentDomains ?? [] where g.count > 1 {
            groups.append(g)
        }
        for g in domains.globalEquivalentDomains ?? [] where !g.excluded && g.domains.count > 1 {
            groups.append(g.domains)
        }
        return groups
    }
}
