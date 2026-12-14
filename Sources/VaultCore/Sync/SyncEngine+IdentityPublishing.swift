import Foundation
import VaultPrimitives
import VaultAutoFillEngine

extension SyncEngine {
    // MARK: - Incremental AutoFill Identity Publishing

    /// Recomputes and publishes AutoFill credential identities for ONLY `changedCipherIDs`
    /// without decrypting unrelated vault items.
    ///
    /// Uses monotonic generation counters (`accountIdentityEpochs`, `cipherIdentityGenerations`,
    /// `identityWriteGenerations`) for ABA fencing so stale async reads never overwrite newer writes.
    @discardableResult
    public func publishIncrementalDiff(
        accountID: String,
        changedCipherIDs: [String]
    ) async -> Bool {
        let uniqueIDs = Array(Set(changedCipherIDs))
        guard !uniqueIDs.isEmpty else { return true }
        guard await keyring.isUnlocked(accountID: accountID) else { return false }

        if managedProjections && !initializedIdentityAccounts.contains(accountID) {
            return await publishAllIdentities(accountID: accountID)
        }
        let capturedEpoch = accountIdentityEpochs[accountID] ?? 0
        _ = bumpIdentityWriteGeneration(for: accountID)

        var capturedCipherGens: [String: UInt64] = [:]
        var accountCipherGens = cipherIdentityGenerations[accountID] ?? [:]
        for cipherID in uniqueIDs {
            let next = (accountCipherGens[cipherID] ?? 0) &+ 1
            accountCipherGens[cipherID] = next
            capturedCipherGens[cipherID] = next
        }
        cipherIdentityGenerations[accountID] = accountCipherGens

        // Read and decrypt ONLY the changed ciphers outside the publisher serialization lock.
        var computedByCipher: [String: Set<PublishedCredentialIdentity>] = [:]
        computedByCipher.reserveCapacity(uniqueIDs.count)

        for cipherID in uniqueIDs {
            let candidate: CipherRow?
            do { candidate = try await database.cipher(id: cipherID, accountID: accountID) }
            catch { return false }
            guard let row = candidate else {
                computedByCipher[cipherID] = []
                continue
            }
            computedByCipher[cipherID] = await extractCredentialIdentities(
                accountID: accountID,
                row: row
            )
        }

        return (try? await identityPublishCoordinator.run { [self, computedByCipher, capturedEpoch, capturedCipherGens] in
            await self.commitIncrementalIdentities(
                accountID: accountID,
                capturedEpoch: capturedEpoch,
                capturedCipherGens: capturedCipherGens,
                computedByCipher: computedByCipher
            )
        }) ?? false
    }

    /// Seeds `publishedIdentitiesByCipher[accountID][row.id]` from the pre-mutation `row` when
    /// running on a cold-started Core process before the first full sync, so the subsequent
    /// `publishIncrementalDiff` computes exact `remove` entries (e.g. for a deleted passkey)
    /// without issuing a destructive `replaceAll`.
    ///
    /// Fenced by `accountIdentityEpochs[accountID]`, post-await unlock re-check, and serialized
    /// through `identityPublishCoordinator` so concurrent lock/sign-out can never be resurrected.
    public func seedPublishedIdentitiesIfAbsent(accountID: String, preMutationRow row: CipherRow) async {
        guard await keyring.isUnlocked(accountID: accountID) else { return }
        guard publishedIdentitiesByCipher[accountID]?[row.id] == nil else { return }
        let capturedEpoch = accountIdentityEpochs[accountID] ?? 0
        let existingIdentities = await extractCredentialIdentities(accountID: accountID, row: row)
        guard !existingIdentities.isEmpty else { return }

        try? await identityPublishCoordinator.run { [self, capturedEpoch, existingIdentities] in
            await self.commitSeededIdentitiesIfAbsent(
                accountID: accountID,
                cipherID: row.id,
                capturedEpoch: capturedEpoch,
                identities: existingIdentities
            )
        }
    }

    private func commitSeededIdentitiesIfAbsent(
        accountID: String,
        cipherID: String,
        capturedEpoch: UInt64,
        identities: Set<PublishedCredentialIdentity>
    ) async {
        guard (accountIdentityEpochs[accountID] ?? 0) == capturedEpoch,
              await keyring.isUnlocked(accountID: accountID) else {
            return
        }
        var map = publishedIdentitiesByCipher[accountID] ?? [:]
        if map[cipherID] == nil {
            map[cipherID] = identities
            publishedIdentitiesByCipher[accountID] = map
        }
    }

    /// Recomputes AutoFill credential identities for all active login ciphers of `accountID`,
    /// calling `replaceAll` on first initialization and `applyIncremental` on subsequent syncs.
    @discardableResult
    public func publishAllIdentities(accountID: String) async -> Bool {
        guard await keyring.isUnlocked(accountID: accountID) else { return false }

        let capturedEpoch = bumpAccountIdentityEpoch(for: accountID)
        _ = bumpIdentityWriteGeneration(for: accountID)
        cipherIdentityGenerations[accountID] = [:]

        guard let activeCiphers = try? await database.ciphers(accountID: accountID, scope: .active) else { return false }
        var newByCipher: [String: Set<PublishedCredentialIdentity>] = [:]

        for row in activeCiphers where row.type == CipherType.login.rawValue {
            let identities = await extractCredentialIdentities(accountID: accountID, row: row)
            if !identities.isEmpty {
                newByCipher[row.id] = identities
            }
        }

        return (try? await identityPublishCoordinator.run { [self, newByCipher, capturedEpoch] in
            await self.commitFullIdentities(
                accountID: accountID,
                capturedEpoch: capturedEpoch,
                newByCipher: newByCipher
            )
        }) ?? false
    }

    /// Removes all published AutoFill credential identities for `accountID` (e.g., on lock or logout)
    /// and advances the ABA fencing epoch so in-flight publishes for `accountID` are discarded.
    public func clearPublishedIdentities(accountID: String) async {
        let capturedEpoch = bumpAccountIdentityEpoch(for: accountID)
        _ = bumpIdentityWriteGeneration(for: accountID)
        cipherIdentityGenerations.removeValue(forKey: accountID)

        try? await identityPublishCoordinator.run { [self, capturedEpoch] in
            await self.commitClearIdentities(
                accountID: accountID,
                capturedEpoch: capturedEpoch
            )
        }
    }

    /// Removes all published AutoFill credential identities across every account.
    public func removeAllPublishedIdentities() async {
        for accountID in Set(publishedIdentitiesByCipher.keys).union(accountIdentityEpochs.keys) {
            _ = bumpAccountIdentityEpoch(for: accountID)
            _ = bumpIdentityWriteGeneration(for: accountID)
        }
        cipherIdentityGenerations.removeAll()

        try? await identityPublishCoordinator.run { [self] in
            await self.commitRemoveAllIdentities()
        }
    }

    private func commitIncrementalIdentities(
        accountID: String,
        capturedEpoch: UInt64,
        capturedCipherGens: [String: UInt64],
        computedByCipher: [String: Set<PublishedCredentialIdentity>]
    ) async -> Bool {
        guard await keyring.isUnlocked(accountID: accountID),
              (accountIdentityEpochs[accountID] ?? 0) == capturedEpoch else {
            return false
        }

        var currentMap = publishedIdentitiesByCipher[accountID] ?? [:]
        var addedSet = Set<PublishedCredentialIdentity>()
        var removedSet = Set<PublishedCredentialIdentity>()

        for (cipherID, capturedGen) in capturedCipherGens {
            guard cipherIdentityGenerations[accountID]?[cipherID] == capturedGen else {
                continue
            }
            let oldForCipher = currentMap[cipherID] ?? []
            let newForCipher = computedByCipher[cipherID] ?? []

            removedSet.formUnion(oldForCipher.subtracting(newForCipher))
            addedSet.formUnion(newForCipher.subtracting(oldForCipher))

            if newForCipher.isEmpty {
                currentMap.removeValue(forKey: cipherID)
            } else {
                currentMap[cipherID] = newForCipher
            }
        }

        let finalAdded = addedSet.subtracting(removedSet)
        let finalRemoved = removedSet.subtracting(addedSet)

        if finalAdded.isEmpty && finalRemoved.isEmpty {
            publishedIdentitiesByCipher[accountID] = currentMap
            return true
        }

        let succeeded = await identityPublisher.applyIncrementalReturningSuccess(
            add: Self.sortedIdentities(finalAdded),
            remove: Self.sortedIdentities(finalRemoved)
        )
        guard succeeded else { return false }
        publishedIdentitiesByCipher[accountID] = currentMap
        return true
    }

    private func commitFullIdentities(
        accountID: String,
        capturedEpoch: UInt64,
        newByCipher: [String: Set<PublishedCredentialIdentity>]
    ) async -> Bool {
        guard await keyring.isUnlocked(accountID: accountID),
              (accountIdentityEpochs[accountID] ?? 0) == capturedEpoch else {
            return false
        }

        let isFirstInit = !initializedIdentityAccounts.contains(accountID)
        let hadOtherAccounts = publishedIdentitiesByCipher.keys.contains { $0 != accountID }
        let oldByCipher = publishedIdentitiesByCipher[accountID] ?? [:]

        let newSet = Set(newByCipher.values.flatMap { $0 })

        if isFirstInit && !hadOtherAccounts {
            let succeeded = await identityPublisher.replaceAllReturningSuccess(
                Self.sortedIdentities(newSet)
            )
            guard succeeded else { return false }
            publishedIdentitiesByCipher[accountID] = newByCipher
            initializedIdentityAccounts.insert(accountID)
            return true
        }

        let oldSet = Set(oldByCipher.values.flatMap { $0 })
        let added = newSet.subtracting(oldSet)
        let removed = oldSet.subtracting(newSet)

        if added.isEmpty && removed.isEmpty {
            publishedIdentitiesByCipher[accountID] = newByCipher
            initializedIdentityAccounts.insert(accountID)
            return true
        }

        let succeeded = await identityPublisher.applyIncrementalReturningSuccess(
            add: Self.sortedIdentities(added),
            remove: Self.sortedIdentities(removed)
        )
        guard succeeded else { return false }
        publishedIdentitiesByCipher[accountID] = newByCipher
        initializedIdentityAccounts.insert(accountID)
        return true
    }

    private func commitClearIdentities(
        accountID: String,
        capturedEpoch: UInt64
    ) async {
        guard (accountIdentityEpochs[accountID] ?? 0) == capturedEpoch else {
            return
        }

        let previous = publishedIdentitiesByCipher.removeValue(forKey: accountID) ?? [:]
        initializedIdentityAccounts.remove(accountID)

        if publishedIdentitiesByCipher.isEmpty {
            await identityPublisher.removeAll()
        } else {
            let removed = Set(previous.values.flatMap { $0 })
            if !removed.isEmpty {
                await identityPublisher.applyIncremental(
                    add: [],
                    remove: Self.sortedIdentities(removed)
                )
            }
        }
    }

    private func commitRemoveAllIdentities() async {
        publishedIdentitiesByCipher.removeAll()
        initializedIdentityAccounts.removeAll()
        await identityPublisher.removeAll()
    }

    private func bumpIdentityWriteGeneration(for accountID: String) -> UInt64 {
        let next = (identityWriteGenerations[accountID] ?? 0) &+ 1
        identityWriteGenerations[accountID] = next
        return next
    }

    private func bumpAccountIdentityEpoch(for accountID: String) -> UInt64 {
        let next = (accountIdentityEpochs[accountID] ?? 0) &+ 1
        accountIdentityEpochs[accountID] = next
        return next
    }

    // MARK: - Credential Identity Extraction

    private func extractCredentialIdentities(
        accountID: String,
        row: CipherRow
    ) async -> Set<PublishedCredentialIdentity> {
        // Strictly exclude trashed, archived, or non-login items from AutoFill suggestions.
        guard row.deletedDate == nil,
              row.archivedDate == nil,
              let cipherType = CipherType(rawValue: row.type),
              cipherType == .login,
              let rawEncName = row.encName,
              let encName = try? EncString(parsing: rawEncName) else {
            return []
        }

        let encNotes: EncString?
        if let rawNotes = row.encNotes {
            guard let parsed = try? EncString(parsing: rawNotes) else { return [] }
            encNotes = parsed
        } else {
            encNotes = nil
        }

        let encCipherKey: EncString?
        if let rawKey = row.encCipherKey {
            guard let parsed = try? EncString(parsing: rawKey) else { return [] }
            encCipherKey = parsed
        } else {
            encCipherKey = nil
        }

        let record = CipherRecordInput(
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
            deletedDate: nil,
            archivedDate: nil,
            encName: encName,
            encNotes: encNotes,
            encBlob: row.encBlob,
            encCipherKey: encCipherKey
        )

        // Excludes organization ciphers whose org key is not unlocked or ciphers that fail decryption.
        guard let detail = try? await keyring.decryptDetail(accountID: accountID, record: record),
              let login = detail.login else {
            return []
        }

        let rank = row.favorite ? 10 : 0
        let fallbackUser: String = {
            if let username = login.username?.trimmingCharacters(in: .whitespacesAndNewlines),
               !username.isEmpty {
                return username
            }
            return detail.name
        }()

        var identities = Set<PublishedCredentialIdentity>()

        // Collect unique service identifiers eligible for AutoFill (excluding `.never` match URIs).
        // Preserve full normalized URLs (`://`, yielding `.URL` in `ASCredentialIdentityStore`)
        // for `.exact`, `.startsWith`, and `.host` entries specifying an explicit non-default port.
        var serviceIdentifiers: [String] = []
        var seenIdentifiers = Set<String>()
        for uriEntry in login.uris {
            guard let serviceID = Self.publishedServiceIdentifier(for: uriEntry) else { continue }
            if seenIdentifiers.insert(serviceID).inserted {
                serviceIdentifiers.append(serviceID)
            }
        }

        let hasPassword = !(login.password?.isEmpty ?? true)
        if hasPassword {
            for serviceID in serviceIdentifiers {
                let recordID = CredentialRecordIdentifier.encode(
                    accountID: accountID,
                    cipherID: row.id,
                    kind: .password,
                    serviceIdentifier: serviceID,
                    user: fallbackUser
                )
                identities.insert(
                    PublishedCredentialIdentity(
                        recordIdentifier: recordID,
                        kind: .password,
                        serviceIdentifier: serviceID,
                        user: fallbackUser,
                        rank: rank
                    )
                )
            }
        }

        // Publish one-time code identities when the TOTP configuration parses cleanly.
        if let rawTOTP = login.totp,
           !rawTOTP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           (try? TOTP.parse(rawTOTP)) != nil {
            for serviceID in serviceIdentifiers {
                let recordID = CredentialRecordIdentifier.encode(
                    accountID: accountID,
                    cipherID: row.id,
                    kind: .oneTimeCode,
                    serviceIdentifier: serviceID,
                    user: fallbackUser
                )
                identities.insert(
                    PublishedCredentialIdentity(
                        recordIdentifier: recordID,
                        kind: .oneTimeCode,
                        serviceIdentifier: serviceID,
                        user: fallbackUser,
                        rank: rank
                    )
                )
            }
        }

        // Publish discoverable FIDO2 passkey identities with valid private keys.
        for passkey in login.passkeys {
            if passkey.discoverable?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "false" {
                continue
            }
            guard let rawRPID = passkey.rpID,
                  let normalizedRPID = BlindIndex.normalizeRPID(rawRPID),
                  let rawCredID = passkey.credentialID,
                  let credentialIDData = Self.decodeCredentialIDBytes(rawCredID),
                  !credentialIDData.isEmpty,
                  let rawUserHandle = passkey.userHandle,
                  let userHandleData = Self.decodeBinaryField(rawUserHandle),
                  let rawKeyValue = passkey.keyValue,
                  let keyDER = Self.decodeBinaryField(rawKeyValue),
                  (try? CredentialKey(pkcs8Representation: keyDER)) != nil else {
                continue
            }

            let passkeyUser: String = {
                for candidate in [passkey.userName, passkey.userDisplayName, login.username] {
                    if let trimmed = candidate?.trimmingCharacters(in: .whitespacesAndNewlines),
                       !trimmed.isEmpty {
                        return trimmed
                    }
                }
                return detail.name
            }()

            let recordID = CredentialRecordIdentifier.encode(
                accountID: accountID,
                cipherID: row.id,
                kind: .passkey,
                serviceIdentifier: normalizedRPID,
                user: passkeyUser
            )

            identities.insert(
                PublishedCredentialIdentity(
                    recordIdentifier: recordID,
                    kind: .passkey,
                    serviceIdentifier: normalizedRPID,
                    user: passkeyUser,
                    rpID: normalizedRPID,
                    credentialID: credentialIDData,
                    userHandle: userHandleData,
                    rank: rank
                )
            )
        }

        return identities
    }

    static func publishedServiceIdentifier(for uriEntry: PlaintextUri) -> String? {
        let matchType = uriEntry.match ?? .domain
        switch matchType {
        case .never:
            return nil
        case .exact, .startsWith:
            return normalizedFullURLString(from: uriEntry.uri)
        case .host:
            guard let normalized = BlindIndex.normalizeDomain(uriEntry.uri) else { return nil }
            // Whenever a `.host` URI specifies an explicit scheme (`http://` / `https://`) or
            // non-default port, publish a normalized origin URL so `ASCredentialIdentityStore`
            // registers it as `.URL` and strictly enforces scheme, exact host, and port.
            if let originURL = normalizedOriginURLForHostMatch(from: uriEntry.uri) {
                return originURL
            }
            return normalized.host
        case .domain:
            return BlindIndex.normalizeDomain(uriEntry.uri)?.host
        case .regex:
            // Do not blindly publish regex rules containing explicit scheme/path anchors as
            // `.domain` QuickType suggestions; manual AutoFill discovery evaluates the regex.
            let raw = uriEntry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
            if raw.contains("://") || raw.contains("\\/") {
                return nil
            }
            return BlindIndex.normalizeDomain(raw)?.host
        }
    }

    private static func normalizedOriginURLForHostMatch(from rawURI: String) -> String? {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let hasScheme = trimmed.contains("://")
        let candidate = hasScheme ? trimmed : "https://\(trimmed)"
        guard let components = URLComponents(string: candidate),
              var host = components.host,
              !host.isEmpty else {
            return nil
        }
        let scheme = (components.scheme ?? "https").lowercased()
        guard scheme == "http" || scheme == "https" else { return nil }

        let explicitNonDefaultPort: Int?
        if let port = components.port {
            if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
                explicitNonDefaultPort = nil
            } else {
                explicitNonDefaultPort = port
            }
        } else {
            explicitNonDefaultPort = nil
        }

        guard hasScheme || explicitNonDefaultPort != nil else {
            return nil
        }

        host = host.lowercased()
        while host.hasSuffix(".") {
            host.removeLast()
        }
        guard !host.isEmpty else { return nil }
        var origin = URLComponents()
        origin.scheme = scheme
        origin.host = host
        origin.port = explicitNonDefaultPort
        return origin.string
    }

    private static func normalizedFullURLString(from rawURI: String) -> String? {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, BlindIndex.normalizeDomain(trimmed) != nil else { return nil }
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard var components = URLComponents(string: candidate),
              var host = components.host,
              !host.isEmpty else {
            return nil
        }
        let scheme = (components.scheme ?? "https").lowercased()
        components.scheme = scheme
        host = host.lowercased()
        while host.hasSuffix(".") {
            host.removeLast()
        }
        guard !host.isEmpty else { return nil }
        components.host = host
        if let port = components.port {
            if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
                components.port = nil
            }
        }
        return components.string
    }
}
