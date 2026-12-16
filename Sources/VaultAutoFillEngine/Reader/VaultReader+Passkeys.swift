import Foundation
import VaultPrimitives
import VaultStorage

extension VaultReader {
    // MARK: - WebAuthn Passkey Assertion & Registration

    /// Signs a WebAuthn assertion for `(rpID, credentialID, recordIdentifier)` via O(1) SQLite
    /// `display_index` + single-row `ciphers` fetch, with seamless fallback to un-drained
    /// background conditional passkey registrations.
    public func assertPasskey(
        recordIdentifier: String?,
        rpID: String,
        credentialID: Data?,
        clientDataHash: Data,
        userVerified: Bool = true
    ) async throws -> FilledPasskeyAssertion {
        let (accountID, keys) = try await requireActiveSession()

        guard let normalizedRPID = DomainNormalizer.normalizeRPID(rpID),
              clientDataHash.count == 32 else {
            throw VaultReaderError.invalidCredentialMaterial
        }

        let expectedCipherID: String?
        if let recordIdentifier {
            guard let decoded = CredentialRecordIdentifier.decode(recordIdentifier, expectedAccountID: accountID) else {
                throw VaultReaderError.invalidRecordIdentifier
            }
            expectedCipherID = decoded
        } else {
            expectedCipherID = nil
        }

        // 1. O(1) lookup in SQLite `display_index`.
        let displayCandidates: [AutoFillDisplayRecord]
        do {
            if let expectedCipherID,
               let direct = try await openDisplayRecord(cipherID: expectedCipherID, accountID: accountID, keys: keys) {
                displayCandidates = [direct]
            } else if let credentialID, !credentialID.isEmpty {
                let hash = AutoFillDisplayIndex.tokenHash(kind: .credentialID, value: credentialID, keys: keys)
                displayCandidates = try await lookupDisplayRecords(accountID: accountID, tokenKind: .credentialID, tokenHash: hash, keys: keys)
            } else {
                let hash = AutoFillDisplayIndex.tokenHash(kind: .rpID, string: normalizedRPID, keys: keys)
                displayCandidates = try await lookupDisplayRecords(accountID: accountID, tokenKind: .rpID, tokenHash: hash, keys: keys)
            }
        } catch {
            throw Self.mapStorageError(error)
        }

        for display in displayCandidates where display.type == CipherType.login.rawValue {
            if let expectedCipherID, display.id != expectedCipherID { continue }
            let hasMatchingDisplayPK = display.passkeys.contains { pk in
                guard pk.rpID == normalizedRPID else { return false }
                if let credentialID, !credentialID.isEmpty { return pk.credentialID == credentialID }
                return true
            }
            guard hasMatchingDisplayPK else { continue }
            if display.reprompt != 0 { throw VaultReaderError.repromptRequired }

            let cipher: CipherResponse
            let detail: PlaintextCipher
            do {
                (cipher, detail) = try await loadActiveLoginDetail(cipherID: display.id, accountID: accountID)
            } catch VaultReaderError.locked {
                throw VaultReaderError.locked
            } catch VaultReaderError.repromptRequired {
                throw VaultReaderError.repromptRequired
            } catch {
                continue
            }
            guard let login = detail.login else { continue }

            for (pkIdx, passkey) in login.passkeys.enumerated() {
                guard let rawRP = passkey.rpID,
                      DomainNormalizer.normalizeRPID(rawRP) == normalizedRPID,
                      let rawCredID = passkey.credentialID,
                      let passkeyCredID = VaultKeyring.decodeCredentialIDBytes(rawCredID),
                      !passkeyCredID.isEmpty else {
                    continue
                }
                if let credentialID, !credentialID.isEmpty, passkeyCredID != credentialID { continue }

                guard let rawUserHandle = passkey.userHandle,
                      let userHandle = Self.decodeBinaryField(rawUserHandle),
                      let rawKeyValue = passkey.keyValue,
                      var keyDER = Self.decodeBinaryField(rawKeyValue) else {
                    throw VaultReaderError.invalidCredentialMaterial
                }
                defer { keyDER.withUnsafeMutableBytes(SecureBytes.erase) }

                let dbSignCount = Self.parseSignCount(passkey.counter)
                let scKey = AutoFillInboxSnapshot.signCountKey(cipherID: cipher.id, credentialID: passkeyCredID)
                let stagedSignCount: UInt32
                if dbSignCount > 0 {
                    let inboxSnapshot = try await cachedPendingInboxSnapshot(accountID: accountID)
                    stagedSignCount = inboxSnapshot.passkeySignCounts[scKey] ?? 0
                } else {
                    stagedSignCount = (try? await cachedPendingInboxSnapshot(accountID: accountID))?.passkeySignCounts[scKey] ?? 0
                }

                let assertion = try Self.signPasskeyAssertion(
                    rpID: normalizedRPID,
                    credentialID: passkeyCredID,
                    userHandle: userHandle,
                    pkcs8PrivateKeyDER: keyDER,
                    storedSignCount: max(dbSignCount, stagedSignCount),
                    clientDataHash: clientDataHash,
                    userVerified: userVerified
                )
                if assertion.nextSignCount > 0 {
                    try await persistSignCountUpdate(
                        accountID: accountID,
                        cipher: cipher,
                        detail: detail,
                        passkeyIndex: pkIdx,
                        credentialID: passkeyCredID,
                        nextSignCount: assertion.nextSignCount
                    )
                }
                return assertion
            }
        }

        // 2. Fallback to un-drained non-UI conditional passkey registrations in SQLite outbox.
        let pending = try await cachedPendingInboxSnapshot(accountID: accountID)
        for staged in pending.passkeyRegistrations.reversed() {
            guard DomainNormalizer.normalizeRPID(staged.rpId) == normalizedRPID else { continue }
            if let credentialID, !credentialID.isEmpty, staged.credentialID != credentialID { continue }
            if let expectedCipherID, staged.cipherID != expectedCipherID && staged.id != expectedCipherID {
                continue
            }

            guard var keyDER = staged.pkcs8PrivateKeyDER else {
                throw VaultReaderError.invalidCredentialMaterial
            }
            defer { keyDER.withUnsafeMutableBytes(SecureBytes.erase) }

            let scCipherID = staged.cipherID ?? staged.id
            let scKey = AutoFillInboxSnapshot.signCountKey(cipherID: scCipherID, credentialID: staged.credentialID)
            let stagedSignCount = pending.passkeySignCounts[scKey] ?? 0

            let assertion = try Self.signPasskeyAssertion(
                rpID: normalizedRPID,
                credentialID: staged.credentialID,
                userHandle: staged.userHandle,
                pkcs8PrivateKeyDER: keyDER,
                storedSignCount: stagedSignCount,
                clientDataHash: clientDataHash,
                userVerified: userVerified
            )
            if assertion.nextSignCount > 0 {
                try await stageSignCountEvent(
                    accountID: accountID,
                    cipherID: scCipherID,
                    credentialID: staged.credentialID,
                    nextSignCount: assertion.nextSignCount
                )
            }
            return assertion
        }

        throw expectedCipherID != nil ? VaultReaderError.invalidRecordIdentifier : VaultReaderError.notFound
    }

    /// Registers a new synced WebAuthn passkey, enforcing `excludeCredentials` across SQLite
    /// `display_index` and pending outbox events, atomically committing the encrypted cipher +
    /// sealed `display_index` + `outbox_mutations` BEFORE returning `attestationObject`, and
    /// attempting a best-effort direct Vaultwarden upload when online.
    public func registerPasskey(
        rpID: String,
        rpName: String,
        userName: String,
        userHandle: Data,
        userDisplayName: String,
        clientDataHash: Data,
        supportedAlgorithms: [COSEAlgorithm] = [.es256],
        excludedCredentialIDs: [Data] = []
    ) async throws -> RegisteredPasskeyOutput {
        let (accountID, keys) = try await requireActiveSession()

        guard let normalizedRPID = DomainNormalizer.normalizeRPID(rpID),
              clientDataHash.count == 32,
              !userName.isEmpty,
              !userHandle.isEmpty else {
            throw VaultReaderError.invalidCredentialMaterial
        }

        guard let selectedAlgorithm = Self.negotiateAlgorithm(from: supportedAlgorithms) else {
            throw VaultReaderError.unsupportedAlgorithm
        }

        let excludedSet = Set(excludedCredentialIDs.filter { !$0.isEmpty })
        if !excludedSet.isEmpty {
            try await enforceExcludeCredentials(
                excludedSet,
                normalizedRPID: normalizedRPID,
                accountID: accountID,
                keys: keys
            )
        }

        let credentialID: Data
        do {
            credentialID = try SecureRandom.bytes(32)
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }

        let regResult: RegistrationResult
        do {
            regResult = try Fido2Authenticator.register(
                RegistrationRequest(
                    rpId: normalizedRPID,
                    clientDataHash: clientDataHash,
                    credentialId: credentialID,
                    algorithm: selectedAlgorithm,
                    userVerified: true,
                    backupEligible: true,
                    backupState: true,
                    signCount: 0
                )
            )
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }

        var pkcs8DER = regResult.credentialKey.pkcs8Representation
        defer { pkcs8DER.withUnsafeMutableBytes(SecureBytes.erase) }

        let now = Date()
        let (keyAlgorithm, keyCurve) = Self.coseAlgorithmDescriptor(selectedAlgorithm.rawValue)
        let passkey = PlaintextPasskey(
            credentialID: Base64URL.encode(regResult.credentialId),
            keyType: "public-key",
            keyAlgorithm: keyAlgorithm,
            keyCurve: keyCurve,
            keyValue: Base64URL.encode(pkcs8DER),
            rpID: normalizedRPID,
            rpName: rpName.isEmpty ? nil : rpName,
            userHandle: userHandle.base64EncodedString(),
            userName: userName,
            userDisplayName: userDisplayName.isEmpty ? nil : userDisplayName,
            counter: "0",
            discoverable: "true",
            creationDate: now
        )

        let draft = PlaintextCipher(
            type: .login,
            name: rpName.isEmpty ? normalizedRPID : rpName,
            login: PlaintextLogin(
                username: userName,
                uris: [PlaintextUri(uri: "https://\(normalizedRPID)", match: .domain)],
                passkeys: [passkey]
            )
        )

        let stagedUUID = UUID()
        let stagedID = stagedUUID.uuidString.lowercased()
        let tempCipherID = "offline-\(stagedID)"

        let encrypted: EncryptedCipherResult
        do {
            encrypted = try await keyring.encryptCipher(accountID: accountID, plaintext: draft)
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }

        let request = CipherRequest(
            type: .login,
            name: encrypted.encName,
            notes: encrypted.encNotes,
            folderId: nil,
            favorite: false,
            reprompt: 0,
            key: encrypted.encCipherKey,
            payload: encrypted.payload
        )

        let optimisticCipher = Self.makeOptimisticCipherResponse(
            id: tempCipherID,
            request: request,
            revisionDate: now,
            creationDate: now
        )
        let displayEntry = try await AutoFillDisplayIndex.buildEntry(
            accountID: accountID,
            cipher: optimisticCipher,
            plaintext: draft,
            keyring: keyring
        )
        let sealedRequest = try await sealOutboxCipherRequest(request, accountID: accountID)
        let mutation = OutboxMutation(
            mutationID: stagedID,
            accountID: accountID,
            entityType: .cipher,
            entityID: tempCipherID,
            operation: .create,
            openedRevision: nil,
            encPayload: sealedRequest,
            createdAt: now
        )

        // Commit durably to SQLite BEFORE returning attestationObject.
        do {
            try await store.applyOptimisticCipherMutation(
                accountID: accountID,
                upsertedCipher: optimisticCipher,
                displayIndexEntry: displayEntry,
                mutation: mutation
            )
        } catch {
            throw Self.mapStorageError(error)
        }

        // Hybrid write path: attempt immediate direct Vaultwarden upload (short timeout);
        // on failure/offline, the optimistic cipher + SQLite Outbox row remain durable.
        var finalCipherID = tempCipherID
        if let directUploader,
           let uploaded = await directUploader.createCipher(request, accountID: accountID) {
            if let uploadedEntry = try? await AutoFillDisplayIndex.buildEntry(
                accountID: accountID,
                cipher: uploaded,
                plaintext: draft,
                keyring: keyring
            ),
               (try? await store.completeOutboxMutation(
                mutationID: stagedID,
                committedCipher: uploaded,
                replacedTemporaryCipherID: tempCipherID,
                displayIndexEntry: uploadedEntry,
                accountID: accountID
               )) != nil {
                finalCipherID = uploaded.id
            }
        }

        AutoFillOutboxEventStore.postOutboxNotification()

        let recordIdentifier = CredentialRecordIdentifier.encode(
            accountID: accountID,
            cipherID: finalCipherID,
            kind: .passkey,
            serviceIdentifier: normalizedRPID,
            user: userName
        )
        return RegisteredPasskeyOutput(
            credentialID: regResult.credentialId,
            attestationObject: regResult.attestationObject,
            stagedEntryID: stagedUUID,
            recordIdentifier: recordIdentifier
        )
    }

    /// Evaluates whether a login cipher filled via biometrics is eligible for a background
    /// conditional passkey upgrade (`SupportsConditionalPasskeyRegistration`).
    public func conditionalPasskeyUpgradeContext(
        cipherID: String,
        domain: String,
        username: String
    ) async throws -> ConditionalPasskeyUpgradeContext? {
        let (accountID, keys) = try await requireActiveSession()
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cipherID.isEmpty,
              !trimmedUser.isEmpty,
              let normalizedDomain = DomainNormalizer.normalizeDomain(domain),
              let normalizedRPID = DomainNormalizer.normalizeRPID(normalizedDomain.host) else {
            return nil
        }

        guard let targetDisplay = try? await openDisplayRecord(cipherID: cipherID, accountID: accountID, keys: keys),
              targetDisplay.type == CipherType.login.rawValue,
              targetDisplay.reprompt == 0 else {
            return nil
        }

        var queriedRPIDs = [normalizedRPID]
        if normalizedDomain.registrableDomain != normalizedRPID,
           normalizedRPID.hasSuffix("." + normalizedDomain.registrableDomain) {
            var current = normalizedRPID
            while let dotIndex = current.firstIndex(of: ".") {
                let parent = String(current[current.index(after: dotIndex)...])
                if let parentRPID = DomainNormalizer.normalizeRPID(parent) {
                    queriedRPIDs.append(parentRPID)
                }
                if parent == normalizedDomain.registrableDomain { break }
                current = parent
            }
        }
        let queriedRPIDSet = Set(queriedRPIDs)

        guard Self.bestMatchingURI(
            in: Self.decryptedURIs(from: targetDisplay),
            queryRaw: domain,
            queryNormalized: normalizedDomain
        ) != nil else {
            return nil
        }

        if targetDisplay.passkeys.contains(where: { $0.isDiscoverable && queriedRPIDSet.contains($0.rpID) }) {
            return nil
        }

        var existingCredIDs = Set<Data>()
        for rp in queriedRPIDs {
            let rpHash = AutoFillDisplayIndex.tokenHash(kind: .rpID, string: rp, keys: keys)
            if let matches = try? await lookupDisplayRecords(accountID: accountID, tokenKind: .rpID, tokenHash: rpHash, keys: keys) {
                for display in matches {
                    for pk in display.passkeys where queriedRPIDSet.contains(pk.rpID) {
                        existingCredIDs.insert(pk.credentialID)
                    }
                }
            }
        }

        guard let inboxSnapshot = try? await cachedPendingInboxSnapshot(accountID: accountID) else {
            return nil
        }
        for staged in inboxSnapshot.passkeyRegistrations {
            guard let stagedRP = DomainNormalizer.normalizeRPID(staged.rpId),
                  queriedRPIDSet.contains(stagedRP) else {
                continue
            }
            if staged.cipherID == cipherID
                || staged.userName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == trimmedUser.lowercased() {
                return nil
            }
            existingCredIDs.insert(staged.credentialID)
        }

        return ConditionalPasskeyUpgradeContext(
            accountID: accountID,
            cipherID: cipherID,
            domain: normalizedDomain.host,
            username: trimmedUser,
            existingCredentialIDs: Array(existingCredIDs)
        )
    }

    // MARK: - Private Passkey Helpers

    private func persistSignCountUpdate(
        accountID: String,
        cipher: CipherResponse,
        detail: PlaintextCipher,
        passkeyIndex: Int,
        credentialID: Data,
        nextSignCount: UInt32
    ) async throws {
        // Temporary offline-created ciphers have not been assigned a real server ID yet:
        // record a lightweight coalesced signCount event so host drain applies it cleanly.
        if cipher.id.hasPrefix("offline-") {
            try await stageSignCountEvent(
                accountID: accountID,
                cipherID: cipher.id,
                credentialID: credentialID,
                nextSignCount: nextSignCount
            )
            return
        }

        var updatedDetail = detail
        guard var login = updatedDetail.login, passkeyIndex < login.passkeys.count else {
            try await stageSignCountEvent(accountID: accountID, cipherID: cipher.id, credentialID: credentialID, nextSignCount: nextSignCount)
            return
        }
        login.passkeys[passkeyIndex].counter = String(nextSignCount)
        updatedDetail.login = login

        guard let encrypted = try? await keyring.encryptCipher(
            accountID: accountID,
            plaintext: updatedDetail,
            generatePerItemKey: cipher.key != nil,
            existingEncCipherKey: cipher.key,
            existingAttachments: cipher.attachments
        ) else {
            try await stageSignCountEvent(accountID: accountID, cipherID: cipher.id, credentialID: credentialID, nextSignCount: nextSignCount)
            return
        }

        let request = CipherRequest(
            type: cipher.type,
            name: encrypted.encName,
            notes: encrypted.encNotes,
            folderId: cipher.folderId,
            favorite: cipher.favorite,
            reprompt: cipher.reprompt,
            key: encrypted.encCipherKey,
            payload: encrypted.payload,
            lastKnownRevision: cipher.revision
        )

        let now = Date()
        let optimistic = Self.makeOptimisticCipherResponse(
            id: cipher.id,
            request: request,
            revisionDate: cipher.revisionDate,
            creationDate: cipher.creationDate,
            attachments: cipher.attachments
        )
        let mutationID = UUID().uuidString.lowercased()
        let sealed = try await sealOutboxCipherRequest(request, accountID: accountID)
        let mutation = OutboxMutation(
            mutationID: mutationID,
            accountID: accountID,
            entityType: .cipher,
            entityID: cipher.id,
            operation: .update,
            openedRevision: cipher.revision.rawValue,
            encPayload: sealed,
            createdAt: now
        )

        do {
            try await store.applyOptimisticCipherMutation(
                accountID: accountID,
                upsertedCipher: optimistic,
                mutation: mutation
            )
        } catch {
            throw Self.mapStorageError(error)
        }

        if let directUploader,
           let uploaded = await directUploader.updateCipher(id: cipher.id, request: request, accountID: accountID) {
            try? await store.completeOutboxMutation(
                mutationID: mutationID,
                committedCipher: uploaded,
                accountID: accountID
            )
        }
        AutoFillOutboxEventStore.postOutboxNotification()
    }

    private func stageSignCountEvent(
        accountID: String,
        cipherID: String,
        credentialID: Data,
        nextSignCount: UInt32
    ) async throws {
        let entry = StagedPasskeySignCount(
            accountID: accountID,
            cipherID: cipherID,
            credentialID: credentialID,
            signCount: nextSignCount,
            updatedAt: Date()
        )
        do {
            try await eventStore.append(.passkeySignCount(entry))
            invalidateInboxCache()
        } catch {
            throw VaultReaderError.storageError(LogRedaction.redact(String(describing: error)))
        }
    }

    private func enforceExcludeCredentials(
        _ excludedSet: Set<Data>,
        normalizedRPID: String,
        accountID: String,
        keys: AutoFillDisplayIndex.DerivedKeys
    ) async throws {
        for credID in excludedSet {
            let hash = AutoFillDisplayIndex.tokenHash(kind: .credentialID, value: credID, keys: keys)
            let matches = try await lookupDisplayRecords(accountID: accountID, tokenKind: .credentialID, tokenHash: hash, keys: keys)
            for display in matches {
                if display.passkeys.contains(where: { $0.rpID == normalizedRPID && excludedSet.contains($0.credentialID) }) {
                    throw VaultReaderError.excludedCredentialExists
                }
            }
        }

        let pending = try await cachedPendingInboxSnapshot(accountID: accountID)
        for staged in pending.passkeyRegistrations {
            guard DomainNormalizer.normalizeRPID(staged.rpId) == normalizedRPID else { continue }
            if excludedSet.contains(staged.credentialID) {
                throw VaultReaderError.excludedCredentialExists
            }
        }
    }

    private static func coseAlgorithmDescriptor(_ algorithm: Int) -> (String, String?) {
        switch algorithm {
        case -7: return ("ECDSA", "P-256")
        case -8: return ("EdDSA", "Ed25519")
        default: return (String(algorithm), nil)
        }
    }
}
