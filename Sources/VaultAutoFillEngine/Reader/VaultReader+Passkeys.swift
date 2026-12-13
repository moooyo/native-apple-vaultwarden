import Foundation
import VaultPrimitives

extension VaultReader {
    // MARK: - WebAuthn Passkey Assertion & Registration

    /// Signs a WebAuthn assertion for `(rpID, credentialID, recordIdentifier)`, checking
    /// blind-indexed SQLCipher rows first and seamlessly falling back to un-drained
    /// `PasskeyRegistrationHandoff` entries.
    public func assertPasskey(
        recordIdentifier: String?,
        rpID: String,
        credentialID: Data?,
        clientDataHash: Data,
        userVerified: Bool = true
    ) async throws -> FilledPasskeyAssertion {
        let session = try await requireActiveSession()
        let accountID = session.accountID

        guard let normalizedRPID = BlindIndex.normalizeRPID(rpID),
              clientDataHash.count == 32 else {
            throw VaultReaderError.invalidCredentialMaterial
        }

        if let recordIdentifier, !Self.hasValidRecordIdentifierEnvelope(recordIdentifier) {
            throw VaultReaderError.invalidRecordIdentifier
        }

        var sawCandidateRejectedByRecordID = false

        // 1. Lookup via blind-indexed SQLCipher rows (.credentialID first when provided, else .rpID).
        let dbRows = try await fetchPasskeyCandidateRows(
            accountID: accountID,
            normalizedRPID: normalizedRPID,
            credentialID: credentialID
        )

        for row in dbRows where row.type == CipherType.login.rawValue {
            if row.reprompt != 0 {
                if let metadata = await extractLoginDisplayMetadata(row: row, accountID: accountID) {
                    var repromptMatched = false
                    for pk in metadata.passkeys where pk.rpID == normalizedRPID {
                        if let expectedCredID = credentialID, pk.credentialID != expectedCredID {
                            continue
                        }
                        if let recordIdentifier {
                            let candidateUsers = Self.candidatePasskeyUsers(
                                passkeyUserName: pk.userName,
                                passkeyDisplayName: pk.userDisplayName,
                                loginUsername: metadata.username,
                                title: metadata.title
                            )
                            let matchesRecord = Self.verifyPasskeyRecordIdentifier(
                                recordIdentifier,
                                accountID: accountID,
                                expectedCipherID: row.id,
                                normalizedRPID: normalizedRPID,
                                candidateUsers: candidateUsers
                            )
                            if !matchesRecord {
                                sawCandidateRejectedByRecordID = true
                                continue
                            }
                        }
                        repromptMatched = true
                        break
                    }
                    if repromptMatched {
                        throw VaultReaderError.repromptRequired
                    }
                }
                continue
            }

            guard let recordInput = Self.makeCipherRecordInput(from: row) else { continue }
            let detail: PlaintextCipher
            do {
                detail = try await keyring.decryptDetail(accountID: accountID, record: recordInput)
            } catch VaultKeyringError.locked {
                throw VaultReaderError.locked
            } catch {
                continue
            }
            guard let login = detail.login else { continue }

            for passkey in login.passkeys {
                guard let rawPasskeyRPID = passkey.rpID,
                      let passkeyRPID = BlindIndex.normalizeRPID(rawPasskeyRPID),
                      passkeyRPID == normalizedRPID else {
                    continue
                }
                guard let rawCredID = passkey.credentialID,
                      let passkeyCredID = Self.decodeCredentialIDBytes(rawCredID),
                      !passkeyCredID.isEmpty else {
                    continue
                }
                if let expectedCredID = credentialID, passkeyCredID != expectedCredID {
                    continue
                }

                if let recordIdentifier {
                    let candidateUsers = Self.candidatePasskeyUsers(
                        passkeyUserName: passkey.userName,
                        passkeyDisplayName: passkey.userDisplayName,
                        loginUsername: login.username,
                        title: detail.name
                    )
                    let matchesRecord = Self.verifyPasskeyRecordIdentifier(
                        recordIdentifier,
                        accountID: accountID,
                        expectedCipherID: row.id,
                        normalizedRPID: normalizedRPID,
                        candidateUsers: candidateUsers
                    )
                    if !matchesRecord {
                        sawCandidateRejectedByRecordID = true
                        continue
                    }
                }

                guard let rawUserHandle = passkey.userHandle,
                      let userHandle = Self.decodeBinaryField(rawUserHandle),
                      let rawKeyValue = passkey.keyValue,
                      var keyDER = Self.decodeBinaryField(rawKeyValue) else {
                    throw VaultReaderError.invalidCredentialMaterial
                }
                defer { keyDER.withUnsafeMutableBytes(SecureBytes.erase) }

                let dbSignCount = Self.parseSignCount(passkey.counter)
                let stagedSignCount = await eventInbox.pendingSignCount(
                    accountID: accountID,
                    cipherID: row.id,
                    credentialID: passkeyCredID,
                    keyring: keyring
                ) ?? 0
                let effectiveSignCount = max(dbSignCount, stagedSignCount)
                let assertion = try Self.signPasskeyAssertion(
                    rpID: normalizedRPID,
                    credentialID: passkeyCredID,
                    userHandle: userHandle,
                    pkcs8PrivateKeyDER: keyDER,
                    storedSignCount: effectiveSignCount,
                    clientDataHash: clientDataHash,
                    userVerified: userVerified
                )
                if assertion.nextSignCount > 0 {
                    let signCountEvent = StagedPasskeySignCount(
                        accountID: accountID,
                        cipherID: row.id,
                        credentialID: passkeyCredID,
                        signCount: assertion.nextSignCount
                    )
                    try? await eventInbox.append(
                        .passkeySignCount(signCountEvent),
                        keyring: keyring
                    )
                }
                return assertion
            }
        }

        // 2. Fallback to un-drained staged passkey registrations.
        let pendingSnapshot: AutoFillInboxSnapshot
        do {
            pendingSnapshot = try await eventInbox.pendingSnapshot(
                accountID: accountID,
                keyring: keyring
            )
        } catch VaultKeyringError.locked {
            throw VaultReaderError.locked
        } catch {
            throw VaultReaderError.storageError(LogRedaction.redact(String(describing: error)))
        }

        for staged in pendingSnapshot.passkeyRegistrations.reversed() {
            guard let stagedRPID = BlindIndex.normalizeRPID(staged.rpId),
                  stagedRPID == normalizedRPID else {
                continue
            }
            if let expectedCredID = credentialID, staged.credentialID != expectedCredID {
                continue
            }

            if let recordIdentifier {
                let candidateCipherIDs = [staged.cipherID, staged.id].compactMap { $0 }
                let candidateUsers = Self.candidatePasskeyUsers(
                    passkeyUserName: staged.userName,
                    passkeyDisplayName: staged.userDisplayName,
                    loginUsername: nil,
                    title: staged.rpName ?? stagedRPID
                )
                let matchesRecord = candidateCipherIDs.contains { candidateID in
                    Self.verifyPasskeyRecordIdentifier(
                        recordIdentifier,
                        accountID: accountID,
                        expectedCipherID: candidateID,
                        normalizedRPID: normalizedRPID,
                        candidateUsers: candidateUsers
                    )
                }
                if !matchesRecord {
                    sawCandidateRejectedByRecordID = true
                    continue
                }
            }

            guard var keyDER = staged.pkcs8PrivateKeyDER else {
                throw VaultReaderError.invalidCredentialMaterial
            }
            defer { keyDER.withUnsafeMutableBytes(SecureBytes.erase) }

            let backingCipherID = staged.cipherID ?? staged.id
            var stagedSignCount: UInt32 = 0
            for candidateCipherID in [staged.cipherID, staged.id].compactMap({ $0 }) {
                let key = AutoFillInboxSnapshot.signCountKey(
                    cipherID: candidateCipherID,
                    credentialID: staged.credentialID
                )
                if let count = pendingSnapshot.passkeySignCounts[key] {
                    stagedSignCount = max(stagedSignCount, count)
                }
            }
            let effectiveSignCount = max(UInt32(0), stagedSignCount)
            let assertion = try Self.signPasskeyAssertion(
                rpID: normalizedRPID,
                credentialID: staged.credentialID,
                userHandle: staged.userHandle,
                pkcs8PrivateKeyDER: keyDER,
                storedSignCount: effectiveSignCount,
                clientDataHash: clientDataHash,
                userVerified: userVerified
            )
            if assertion.nextSignCount > 0 {
                let signCountEvent = StagedPasskeySignCount(
                    accountID: accountID,
                    cipherID: backingCipherID,
                    credentialID: staged.credentialID,
                    signCount: assertion.nextSignCount
                )
                try? await eventInbox.append(
                    .passkeySignCount(signCountEvent),
                    keyring: keyring
                )
            }
            return assertion
        }

        if sawCandidateRejectedByRecordID || recordIdentifier != nil {
            throw VaultReaderError.invalidRecordIdentifier
        }
        throw VaultReaderError.notFound
    }

    /// Registers a new synced WebAuthn passkey, enforcing a complete `excludeCredentials` check
    /// across ALL active vault items (via O(1) `.credentialID` blind index) AND pending handoff
    /// entries, and durably staging the encrypted credential BEFORE returning `attestationObject`.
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
        let session = try await requireActiveSession()
        let accountID = session.accountID

        guard let normalizedRPID = BlindIndex.normalizeRPID(rpID),
              clientDataHash.count == 32,
              !userName.isEmpty,
              !userHandle.isEmpty else {
            throw VaultReaderError.invalidCredentialMaterial
        }

        guard let selectedAlgorithm = Self.negotiateAlgorithm(from: supportedAlgorithms) else {
            throw VaultReaderError.unsupportedAlgorithm
        }

        // Complete excludeCredentials check across the entire SQLCipher DB and pending handoff queue.
        let excludedSet = Set(excludedCredentialIDs.filter { !$0.isEmpty })
        if !excludedSet.isEmpty {
            try await enforceExcludeCredentials(
                excludedSet,
                normalizedRPID: normalizedRPID,
                accountID: accountID
            )
        }

        let credentialID: Data
        do {
            credentialID = try SecureRandom.bytes(32)
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }

        let regRequest = RegistrationRequest(
            rpId: normalizedRPID,
            clientDataHash: clientDataHash,
            credentialId: credentialID,
            algorithm: selectedAlgorithm,
            userVerified: true,
            backupEligible: true,
            backupState: true,
            signCount: 0
        )

        let regResult: RegistrationResult
        do {
            regResult = try Fido2Authenticator.register(regRequest)
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }

        var pkcs8DER = regResult.credentialKey.pkcs8Representation
        defer { pkcs8DER.withUnsafeMutableBytes(SecureBytes.erase) }
        let pkcs8Base64URL = Base64URL.encode(pkcs8DER)

        let stagedUUID = UUID()
        let stagedID = stagedUUID.uuidString.lowercased()
        let staged = StagedPasskeyRegistration(
            id: stagedID,
            accountID: accountID,
            cipherID: nil,
            rpId: normalizedRPID,
            rpName: rpName.isEmpty ? nil : rpName,
            userName: userName,
            userHandle: userHandle,
            userDisplayName: userDisplayName.isEmpty ? nil : userDisplayName,
            credentialID: regResult.credentialId,
            algorithm: selectedAlgorithm.rawValue,
            pkcs8PrivateKeyBase64URL: pkcs8Base64URL,
            creationDate: Date()
        )

        // Stage durably BEFORE returning attestationObject to the Relying Party.
        do {
            try await eventInbox.append(
                .passkeyRegistered(staged),
                keyring: keyring,
                lease: lease,
                expectedSessionID: session.sessionID
            )
        } catch SecurityBridgeError.authenticationFailed {
            await lock()
            throw VaultReaderError.leaseRevoked
        } catch VaultKeyringError.locked {
            await lock()
            throw VaultReaderError.locked
        } catch {
            throw VaultReaderError.storageError(LogRedaction.redact(String(describing: error)))
        }

        return RegisteredPasskeyOutput(
            credentialID: regResult.credentialId,
            attestationObject: regResult.attestationObject,
            stagedEntryID: stagedUUID
        )
    }

    /// Evaluates whether a login cipher that was just filled via biometrics is eligible for a
    /// background conditional passkey upgrade (`SupportsConditionalPasskeyRegistration`).
    ///
    /// Returns `nil` when the login already has a passkey for this relying party (in SQLCipher
    /// or pending handoff) or lacks a valid domain/username. Otherwise returns the non-secret
    /// context (including all existing `credentialID`s for the RP hierarchy so background
    /// registration can enforce complete `excludeCredentials` without opening SQLCipher).
    public func conditionalPasskeyUpgradeContext(
        cipherID: String,
        domain: String,
        username: String
    ) async throws -> ConditionalPasskeyUpgradeContext? {
        let session = try await requireActiveSession()
        let accountID = session.accountID
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cipherID.isEmpty,
              !trimmedUser.isEmpty,
              let normalizedDomain = BlindIndex.normalizeDomain(domain),
              let normalizedRPID = BlindIndex.normalizeRPID(normalizedDomain.host) else {
            return nil
        }

        let snapshot = try requireSnapshot()
        let resolvedCipherID = snapshot.resolveCipherID(cipherID)
        guard let targetRow = try? snapshot.cipher(id: resolvedCipherID),
              targetRow.type == CipherType.login.rawValue,
              targetRow.edit,
              targetRow.reprompt == 0 else {
            return nil
        }

        // Build all valid RP IDs in the hierarchy from `host` up to `registrableDomain`.
        var queriedRPIDs = [normalizedRPID]
        if normalizedDomain.registrableDomain != normalizedRPID,
           normalizedRPID.hasSuffix("." + normalizedDomain.registrableDomain) {
            var current = normalizedRPID
            while let dotIndex = current.firstIndex(of: ".") {
                let parent = String(current[current.index(after: dotIndex)...])
                if let parentRPID = BlindIndex.normalizeRPID(parent) {
                    queriedRPIDs.append(parentRPID)
                }
                if parent == normalizedDomain.registrableDomain {
                    break
                }
                current = parent
            }
        }
        let queriedRPIDSet = Set(queriedRPIDs)

        // Require that the filled login actually owns a matching URI for `domain` (preventing
        // cross-domain manual-search fills from attaching a passkey to an unrelated login) and
        // does not already carry a passkey for this RP hierarchy.
        guard let targetMeta = await extractLoginDisplayMetadata(row: targetRow, accountID: accountID),
              Self.bestMatchingURI(
                in: targetMeta.uris,
                queryRaw: domain,
                queryNormalized: normalizedDomain
              ) != nil else {
            return nil
        }
        let alreadyHasPasskey = targetMeta.passkeys.contains { pk in
            pk.isDiscoverable && queriedRPIDSet.contains(pk.rpID)
        }
        if alreadyHasPasskey {
            return nil
        }

        // Gather all existing credential IDs across active vault items and pending handoffs
        // for this RP hierarchy so the background callback enforces complete excludeCredentials.
        var existingCredIDs = Set<Data>()

        let rpTokens = try await computeBlindTokens(
            accountID: accountID,
            scope: .rpID,
            values: queriedRPIDs
        )
        let matchingRows = (try? snapshot.ciphersMatchingBlindTokens(
            scope: .rpID,
            tokenHashes: rpTokens
        )) ?? []

        for row in matchingRows where row.type == CipherType.login.rawValue {
            guard let metadata = await extractLoginDisplayMetadata(row: row, accountID: accountID) else {
                continue
            }
            for pk in metadata.passkeys where queriedRPIDSet.contains(pk.rpID) {
                existingCredIDs.insert(pk.credentialID)
            }
        }

        let pending = (try? await loadPendingPasskeys(accountID: accountID)) ?? []
        for staged in pending {
            guard let stagedRPID = BlindIndex.normalizeRPID(staged.rpId),
                  queriedRPIDSet.contains(stagedRPID) else {
                continue
            }
            if staged.cipherID == resolvedCipherID
                || staged.userName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == trimmedUser.lowercased() {
                // Already has a staged passkey awaiting drain for this account/user.
                return nil
            }
            existingCredIDs.insert(staged.credentialID)
        }

        return ConditionalPasskeyUpgradeContext(
            accountID: accountID,
            sessionID: session.sessionID,
            cipherID: resolvedCipherID,
            domain: normalizedDomain.host,
            username: trimmedUser,
            existingCredentialIDs: Array(existingCredIDs)
        )
    }

    // MARK: - Passkey Lookup & ExcludeCredentials Helpers

    private func fetchPasskeyCandidateRows(
        accountID: String,
        normalizedRPID: String,
        credentialID: Data?
    ) async throws -> [AutoFillSnapshotCipher] {
        let snapshot = try requireSnapshot()
        var rows: [AutoFillSnapshotCipher] = []
        var seenIDs = Set<String>()

        if let credentialID, !credentialID.isEmpty {
            let credTokens = try await computeBlindTokens(
                accountID: accountID,
                scope: .credentialID,
                values: Self.credentialIDBlindIndexRepresentations(credentialID)
            )
            let credMatches: [AutoFillSnapshotCipher]
            do {
                credMatches = try snapshot.ciphersMatchingBlindTokens(
                    scope: .credentialID,
                    tokenHashes: credTokens
                )
            } catch {
                throw Self.mapStorageError(error)
            }
            for row in credMatches where seenIDs.insert(row.id).inserted {
                rows.append(row)
            }
        }

        // Also check .rpID blind index when credentialID is omitted (discoverable flow)
        // or if the credential was indexed by RP ID.
        if rows.isEmpty || credentialID == nil {
            let rpTokens = try await computeBlindTokens(
                accountID: accountID,
                scope: .rpID,
                values: [normalizedRPID]
            )
            let rpMatches: [AutoFillSnapshotCipher]
            do {
                rpMatches = try snapshot.ciphersMatchingBlindTokens(
                    scope: .rpID,
                    tokenHashes: rpTokens
                )
            } catch {
                throw Self.mapStorageError(error)
            }
            for row in rpMatches where seenIDs.insert(row.id).inserted {
                rows.append(row)
            }
        }

        return rows
    }

    private func enforceExcludeCredentials(
        _ excludedSet: Set<Data>,
        normalizedRPID: String,
        accountID: String
    ) async throws {
        let snapshot = try requireSnapshot()
        // 1. Complete O(log N) .credentialID blind-index check across ALL active vault items.
        var candidateValues: [String] = []
        candidateValues.reserveCapacity(excludedSet.count * 2)
        for credID in excludedSet {
            candidateValues.append(contentsOf: Self.credentialIDBlindIndexRepresentations(credID))
        }

        let tokens = try await computeBlindTokens(
            accountID: accountID,
            scope: .credentialID,
            values: candidateValues
        )

        let matchedRows: [AutoFillSnapshotCipher]
        do {
            matchedRows = try snapshot.ciphersMatchingBlindTokens(
                scope: .credentialID,
                tokenHashes: tokens
            )
        } catch {
            throw Self.mapStorageError(error)
        }

        for row in matchedRows where row.type == CipherType.login.rawValue {
            guard let metadata = await extractLoginDisplayMetadata(row: row, accountID: accountID) else {
                continue
            }
            for passkey in metadata.passkeys {
                if passkey.rpID == normalizedRPID && excludedSet.contains(passkey.credentialID) {
                    throw VaultReaderError.excludedCredentialExists
                }
            }
        }

        // 2. Check all un-drained pending passkeys in PasskeyRegistrationHandoff.
        let pending = try await loadPendingPasskeys(accountID: accountID)
        for staged in pending {
            guard let stagedRPID = BlindIndex.normalizeRPID(staged.rpId),
                  stagedRPID == normalizedRPID else {
                continue
            }
            if excludedSet.contains(staged.credentialID) {
                throw VaultReaderError.excludedCredentialExists
            }
        }
    }

    func loadPendingPasskeys(accountID: String) async throws -> [StagedPasskeyRegistration] {
        do {
            let snapshot = try await eventInbox.pendingSnapshot(
                accountID: accountID,
                keyring: keyring
            )
            return snapshot.passkeyRegistrations
        } catch VaultKeyringError.locked {
            throw VaultReaderError.locked
        } catch {
            throw VaultReaderError.storageError(LogRedaction.redact(String(describing: error)))
        }
    }

    func makePendingPasskeyCandidate(
        staged: StagedPasskeyRegistration,
        normalizedRPID: String,
        accountID: String,
        recentRanks: [String: Int],
        isExactDomainMatch: Bool = true
    ) -> CredentialCandidate {
        let backingID = staged.cipherID ?? staged.id
        let recordID = CredentialRecordIdentifier.encode(
            accountID: accountID,
            cipherID: backingID,
            kind: .passkey,
            serviceIdentifier: normalizedRPID,
            user: staged.userName
        )
        let title = staged.rpName.flatMap { $0.isEmpty ? nil : $0 } ?? normalizedRPID
        return CredentialCandidate(
            id: recordID,
            cipherID: backingID,
            accountID: accountID,
            kind: .passkey,
            title: title,
            username: staged.userName,
            domain: normalizedRPID,
            rpID: normalizedRPID,
            credentialID: staged.credentialID,
            hasTOTP: false,
            isPendingHandoff: true,
            recentlyUsed: recentRanks[backingID] != nil,
            isExactDomainMatch: isExactDomainMatch
        )
    }

    func computeBlindTokens(
        accountID: String,
        scope: BlindIndexScope,
        values: [String]
    ) async throws -> [Data] {
        do {
            return try await keyring.blindTokens(
                accountID: accountID,
                scope: scope,
                values: values
            )
        } catch VaultKeyringError.locked {
            throw VaultReaderError.locked
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }
    }

    func recentCipherRanks(accountID: String) async -> [String: Int] {
        _ = accountID
        guard let snapshot = try? requireSnapshot() else {
            return [:]
        }
        let ids = snapshot.metadata.recentCipherIDs.prefix(Self.recentLookupLimit)
        var ranks: [String: Int] = [:]
        ranks.reserveCapacity(ids.count)
        for (index, id) in ids.enumerated() {
            ranks[snapshot.resolveCipherID(id)] = index
        }
        return ranks
    }
}
