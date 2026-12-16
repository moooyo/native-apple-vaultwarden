import Foundation
import VaultPrimitives

extension VaultReader {
    // MARK: - WebAuthn Passkey Assertion & Registration

    /// Signs a WebAuthn assertion for `(rpID, credentialID, recordIdentifier)` via the open
    /// `OVS2` snapshot and seamless fallback to un-drained `AutoFillEventInbox` registrations.
    public func assertPasskey(
        recordIdentifier: String?,
        rpID: String,
        credentialID: Data?,
        clientDataHash: Data,
        userVerified: Bool = true
    ) async throws -> FilledPasskeyAssertion {
        let (accountID, snapshot) = try await requireActiveSession()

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

        // 1. Lookup in OVS2 snapshot (by credentialID when present, else by rpID).
        let displayCandidates: [AutoFillDisplayRecord]
        if let expectedCipherID, let direct = await snapshot.record(forCipherID: expectedCipherID) {
            displayCandidates = [direct]
        } else if let credentialID, !credentialID.isEmpty {
            displayCandidates = await snapshot.records(forCredentialID: credentialID)
        } else {
            displayCandidates = await snapshot.records(forRPID: normalizedRPID)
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

            let row: AutoFillSnapshotCipher
            do {
                row = try await snapshot.loadCipher(for: display)
            } catch {
                throw Self.mapStorageError(error)
            }

            guard let recordInput = row.toRecordInput(accountID: accountID) else { continue }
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
                guard let rawRP = passkey.rpID,
                      DomainNormalizer.normalizeRPID(rawRP) == normalizedRPID,
                      let rawCredID = passkey.credentialID,
                      let passkeyCredID = AutoFillSnapshotStore.decodeCredentialIDBytes(rawCredID),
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
                let scKey = AutoFillInboxSnapshot.signCountKey(cipherID: row.id, credentialID: passkeyCredID)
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
                    try await stageSignCount(
                        accountID: accountID,
                        cipherID: row.id,
                        credentialID: passkeyCredID,
                        nextSignCount: assertion.nextSignCount
                    )
                }
                return assertion
            }
        }

        // 2. Fallback to un-drained staged passkey registrations in Keychain inbox.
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
                try await stageSignCount(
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

    /// Registers a new synced WebAuthn passkey, enforcing `excludeCredentials` across both
    /// the `OVS2` snapshot and pending inbox registrations, and durably staging the private
    /// key in the encrypted App Group inbox BEFORE returning `attestationObject`.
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
        let (accountID, snapshot) = try await requireActiveSession()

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
                snapshot: snapshot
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
            pkcs8PrivateKeyBase64URL: Base64URL.encode(pkcs8DER),
            creationDate: Date()
        )

        do {
            try await eventInbox.append(.passkeyRegistered(staged))
            invalidateInboxCache()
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

    /// Evaluates whether a login cipher filled via biometrics is eligible for a background
    /// conditional passkey upgrade (`SupportsConditionalPasskeyRegistration`).
    public func conditionalPasskeyUpgradeContext(
        cipherID: String,
        domain: String,
        username: String
    ) async throws -> ConditionalPasskeyUpgradeContext? {
        let (accountID, snapshot) = try await requireActiveSession()
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cipherID.isEmpty,
              !trimmedUser.isEmpty,
              let normalizedDomain = DomainNormalizer.normalizeDomain(domain),
              let normalizedRPID = DomainNormalizer.normalizeRPID(normalizedDomain.host) else {
            return nil
        }

        guard let targetDisplay = await snapshot.record(forCipherID: cipherID),
              targetDisplay.type == CipherType.login.rawValue,
              targetDisplay.reprompt == 0 else {
            return nil
        }

        // Collect RP hierarchy from host up to registrableDomain.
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
            for display in await snapshot.records(forRPID: rp) {
                for pk in display.passkeys where queriedRPIDSet.contains(pk.rpID) {
                    existingCredIDs.insert(pk.credentialID)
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

    private func stageSignCount(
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
            try await eventInbox.append(.passkeySignCount(entry))
            invalidateInboxCache()
        } catch {
            throw VaultReaderError.storageError(LogRedaction.redact(String(describing: error)))
        }
    }

    private func enforceExcludeCredentials(
        _ excludedSet: Set<Data>,
        normalizedRPID: String,
        accountID: String,
        snapshot: AutoFillSnapshotReader
    ) async throws {
        for credID in excludedSet {
            for display in await snapshot.records(forCredentialID: credID) {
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
}
