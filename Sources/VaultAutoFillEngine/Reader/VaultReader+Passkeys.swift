import Foundation
import VaultPrimitives

extension VaultReader {
    // MARK: - WebAuthn Passkey Assertion & Registration

    /// Signs a WebAuthn assertion for `(rpID, credentialID, recordIdentifier)` using O(log N)
    /// `.ovsnap` v5 blind-index lookups (`idx_cred_id` 0x0014 / `idx_rp_id` 0x0013), decrypting
    /// strictly the single matched cipher blob (`0x0030`), and seamlessly falling back to
    /// un-drained `AutoFillEventInbox` registrations.
    ///
    /// Fails closed on pending `signCount` reads (when `dbSignCount > 0`) and on staging
    /// `nextSignCount > 0` so a monotonic WebAuthn counter can never silently regress.
    public func assertPasskey(
        recordIdentifier: String?,
        rpID: String,
        credentialID: Data?,
        clientDataHash: Data,
        userVerified: Bool = true
    ) async throws -> FilledPasskeyAssertion {
        let session = try await requireActiveSession()
        let accountID = session.accountID
        let snapshot = try requireSnapshot()

        guard let normalizedRPID = BlindIndex.normalizeRPID(rpID),
              clientDataHash.count == 32 else {
            throw VaultReaderError.invalidCredentialMaterial
        }

        if let recordIdentifier, !Self.hasValidRecordIdentifierEnvelope(recordIdentifier) {
            throw VaultReaderError.invalidRecordIdentifier
        }

        var sawCandidateRejectedByRecordID = false

        // 1. O(log N) blind-index lookup (.credentialID first when provided, else .rpID).
        let candidateLocators: [OVSnapRecordLocator]
        do {
            let rawLocators: [OVSnapRecordLocator]
            if let credentialID, !credentialID.isEmpty {
                rawLocators = try snapshot.lookupBlindIndex(.credentialID, key: credentialID)
            } else {
                rawLocators = try snapshot.lookupBlindIndex(.rpID, key: normalizedRPID)
            }
            candidateLocators = Self.deduplicateAndOrderByMetaPage(rawLocators)
        } catch {
            throw Self.mapStorageError(error)
        }

        for locator in candidateLocators {
            let display: OVSnapDisplayRecord
            do {
                display = try snapshot.displayRecord(at: locator)
            } catch {
                throw Self.mapStorageError(error)
            }
            guard display.type == CipherType.login.rawValue else { continue }

            // Pre-filter against zero-secret display metadata before touching `0x0030` blob.
            let displayHasMatch = display.passkeys.contains { pk in
                guard pk.rpID == normalizedRPID else { return false }
                if let expectedCredID = credentialID, !expectedCredID.isEmpty {
                    return pk.credentialID == expectedCredID
                }
                return true
            }
            guard displayHasMatch else { continue }

            if display.reprompt != 0 {
                var repromptMatched = false
                for pk in display.passkeys where pk.rpID == normalizedRPID {
                    if let expectedCredID = credentialID, !expectedCredID.isEmpty, pk.credentialID != expectedCredID {
                        continue
                    }
                    if let recordIdentifier {
                        let candidateUsers = Self.candidatePasskeyUsers(
                            passkeyUserName: pk.userName,
                            passkeyDisplayName: pk.userDisplayName,
                            loginUsername: display.username,
                            title: display.title
                        )
                        let matchesRecord = Self.verifyPasskeyRecordIdentifier(
                            recordIdentifier,
                            accountID: accountID,
                            expectedCipherID: display.id,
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
                continue
            }

            let row: AutoFillSnapshotCipher
            do {
                row = try snapshot.blobRecord(at: locator)
            } catch {
                throw Self.mapStorageError(error)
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
                if let expectedCredID = credentialID, !expectedCredID.isEmpty, passkeyCredID != expectedCredID {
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
                let signCountKey = AutoFillInboxSnapshot.signCountKey(
                    cipherID: row.id,
                    credentialID: passkeyCredID
                )
                // Fail closed when `dbSignCount > 0` so an unreadable inbox can never cause counter reuse.
                let stagedSignCount: UInt32
                if dbSignCount > 0 {
                    let inboxSnapshot = try await cachedPendingInboxSnapshot(accountID: accountID)
                    guard inboxSnapshot.unreadableCount == 0 else {
                        throw VaultReaderError.storageError("Pending AutoFill inbox contains unreadable entries.")
                    }
                    stagedSignCount = inboxSnapshot.passkeySignCounts[signCountKey] ?? 0
                } else {
                    stagedSignCount = (try? await cachedPendingInboxSnapshot(accountID: accountID))?
                        .passkeySignCounts[signCountKey] ?? 0
                }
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
                    try await stageSignCountOrFailClosed(
                        accountID: accountID,
                        cipherID: row.id,
                        credentialID: passkeyCredID,
                        nextSignCount: assertion.nextSignCount,
                        sessionID: session.sessionID
                    )
                }
                return assertion
            }
        }

        // 2. Fallback to un-drained staged passkey registrations.
        let pendingSnapshot = try await cachedPendingInboxSnapshot(accountID: accountID)

        for staged in pendingSnapshot.passkeyRegistrations.reversed() {
            guard let stagedRPID = BlindIndex.normalizeRPID(staged.rpId),
                  stagedRPID == normalizedRPID else {
                continue
            }
            if let expectedCredID = credentialID, !expectedCredID.isEmpty, staged.credentialID != expectedCredID {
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

            guard pendingSnapshot.unreadableCount == 0 else {
                throw VaultReaderError.storageError("Pending AutoFill inbox contains unreadable entries.")
            }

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
                try await stageSignCountOrFailClosed(
                    accountID: accountID,
                    cipherID: backingCipherID,
                    credentialID: staged.credentialID,
                    nextSignCount: assertion.nextSignCount,
                    sessionID: session.sessionID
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
    /// across ALL active vault items (via O(log N) `.credentialID` blind index) AND pending handoff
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

        // Stage durably via host-provisioned write-only public key BEFORE returning attestationObject.
        do {
            try await eventInbox.append(
                .passkeyRegistered(staged),
                lease: lease,
                expectedSessionID: session.sessionID
            )
            invalidateInboxCache()
        } catch SecurityBridgeError.authenticationFailed {
            await lock()
            throw VaultReaderError.leaseRevoked
        } catch VaultKeyringError.locked {
            await lock()
            throw VaultReaderError.locked
        } catch {
            throw VaultReaderError.storageError(LogRedaction.redact(String(describing: error)))
        }

        let recordIdentifier = CredentialRecordIdentifier.encode(
            accountID: accountID,
            cipherID: stagedID,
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

    /// Evaluates whether a login cipher that was just filled via biometrics is eligible for a
    /// background conditional passkey upgrade (`SupportsConditionalPasskeyRegistration`),
    /// using O(log N) `.ovsnap` v5 blind-index lookups (`idx_cipher_id` & `idx_rp_id`).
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
        let targetDisplay: OVSnapDisplayRecord?
        do {
            targetDisplay = try snapshot.displayRecord(cipherID: cipherID)
        } catch {
            return nil
        }
        guard let targetDisplay,
              targetDisplay.type == CipherType.login.rawValue,
              targetDisplay.edit,
              targetDisplay.reprompt == 0 else {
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

        // Require that the filled login owns a matching URI for `domain` and does not already
        // carry a discoverable passkey for this RP hierarchy.
        guard Self.bestMatchingURI(
            in: Self.decryptedURIs(from: targetDisplay),
            queryRaw: domain,
            queryNormalized: normalizedDomain
        ) != nil else {
            return nil
        }
        let alreadyHasPasskey = targetDisplay.passkeys.contains { pk in
            pk.isDiscoverable && queriedRPIDSet.contains(pk.rpID)
        }
        if alreadyHasPasskey {
            return nil
        }

        // Gather all existing credential IDs across active vault items (via O(log N) `idx_rp_id`)
        // and pending handoffs for this RP hierarchy. Fail closed (return nil) on any storage error
        // or unreadable inbox entry so incomplete exclusion sets never authorize an upgrade ticket.
        var existingCredIDs = Set<Data>()
        do {
            var rpLocators: [OVSnapRecordLocator] = []
            for rp in queriedRPIDs {
                let hits = try snapshot.lookupBlindIndex(.rpID, key: rp)
                rpLocators.append(contentsOf: hits)
            }
            for locator in Self.deduplicateAndOrderByMetaPage(rpLocators) {
                let display = try snapshot.displayRecord(at: locator)
                for pk in display.passkeys where queriedRPIDSet.contains(pk.rpID) {
                    existingCredIDs.insert(pk.credentialID)
                }
            }

            let inboxSnapshot = try await cachedPendingInboxSnapshot(accountID: accountID)
            guard inboxSnapshot.unreadableCount == 0 else {
                return nil
            }
            for staged in inboxSnapshot.passkeyRegistrations {
                guard let stagedRPID = BlindIndex.normalizeRPID(staged.rpId),
                      queriedRPIDSet.contains(stagedRPID) else {
                    continue
                }
                if staged.cipherID == cipherID
                    || staged.userName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == trimmedUser.lowercased() {
                    return nil
                }
                existingCredIDs.insert(staged.credentialID)
            }
        } catch {
            return nil
        }

        return ConditionalPasskeyUpgradeContext(
            accountID: accountID,
            sessionID: session.sessionID,
            cipherID: cipherID,
            domain: normalizedDomain.host,
            username: trimmedUser,
            existingCredentialIDs: Array(existingCredIDs)
        )
    }

    // MARK: - Fail-Closed SignCount & ExcludeCredentials Helpers

    private func stageSignCountOrFailClosed(
        accountID: String,
        cipherID: String,
        credentialID: Data,
        nextSignCount: UInt32,
        sessionID: UUID
    ) async throws {
        let signCountEvent = StagedPasskeySignCount(
            accountID: accountID,
            cipherID: cipherID,
            credentialID: credentialID,
            signCount: nextSignCount
        )
        do {
            try await eventInbox.append(
                .passkeySignCount(signCountEvent),
                lease: lease,
                expectedSessionID: sessionID
            )
            invalidateInboxCache()
        } catch SecurityBridgeError.authenticationFailed {
            await lock()
            throw VaultReaderError.leaseRevoked
        } catch {
            throw VaultReaderError.storageError(LogRedaction.redact(String(describing: error)))
        }
    }

    private func enforceExcludeCredentials(
        _ excludedSet: Set<Data>,
        normalizedRPID: String,
        accountID: String
    ) async throws {
        let snapshot = try requireSnapshot()

        // 1. O(K log N) check via `idx_cred_id` (0x0014) -> `0x0020` display record (zero blob I/O).
        var candidateLocators: [OVSnapRecordLocator] = []
        do {
            for credID in excludedSet {
                let hits = try snapshot.lookupBlindIndex(.credentialID, key: credID)
                candidateLocators.append(contentsOf: hits)
            }
        } catch {
            throw Self.mapStorageError(error)
        }

        for locator in Self.deduplicateAndOrderByMetaPage(candidateLocators) {
            let display: OVSnapDisplayRecord
            do {
                display = try snapshot.displayRecord(at: locator)
            } catch {
                throw Self.mapStorageError(error)
            }
            for passkey in display.passkeys {
                if passkey.rpID == normalizedRPID && excludedSet.contains(passkey.credentialID) {
                    throw VaultReaderError.excludedCredentialExists
                }
            }
        }

        // 2. Check all un-drained pending passkeys in AutoFillEventInbox.
        let inboxSnapshot = try await cachedPendingInboxSnapshot(accountID: accountID)
        guard inboxSnapshot.unreadableCount == 0 else {
            throw VaultReaderError.storageError("Pending AutoFill inbox contains unreadable entries.")
        }
        for staged in inboxSnapshot.passkeyRegistrations {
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
        let snapshot = try await cachedPendingInboxSnapshot(accountID: accountID)
        return snapshot.passkeyRegistrations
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

    func recentCipherRanks(accountID: String) async -> [String: Int] {
        _ = accountID
        guard let snapshot = try? requireSnapshot() else {
            return [:]
        }
        let ids = snapshot.metadata.recentCipherIDs.prefix(Self.recentLookupLimit)
        var ranks: [String: Int] = [:]
        ranks.reserveCapacity(ids.count)
        for (index, id) in ids.enumerated() {
            ranks[id] = index
        }
        return ranks
    }
}
