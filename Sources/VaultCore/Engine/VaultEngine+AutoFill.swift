import Foundation
import VaultBase

/// Direct-network AutoFill operations on the unified `VaultEngine` (used by `OpenVaultAutoFill.appex`).
extension VaultEngine {
    // MARK: - Memory Pressure

    public func handleMemoryWarning() async {
        cachedAutoFillLoginItems = nil
        didLoadAutoFillLocalState = false
        rawEquivalentDomainGroups = []
        didBuildEquivalentMatcher = false
        equivalentMatcher = EquivalentDomainMatcher()
        recentUseCache = [:]
        didLoadRecentUse = false
        PublicSuffixList.evictCache()
        PassphraseGenerator.evictCache()
        await database.closeConnection()
    }

    // MARK: - Discovery & Search

    public func candidates(forDomains rawDomains: [String], kind: CredentialKind) async throws -> [CredentialCandidate] {
        let items = try await loadAutoFillLoginItems()
        await ensureAutoFillLocalStateLoaded()
        let normalizedQueries: [(raw: String, norm: NormalizedDomain)] = rawDomains.compactMap { raw in
            guard let norm = DomainNormalizer.normalizeURI(raw) else { return nil }
            return (raw, norm)
        }
        guard !normalizedQueries.isEmpty else { return [] }

        let eqMatcher = kind == .passkey ? EquivalentDomainMatcher() : await resolvedEquivalentMatcher()
        let rpQueries = kind == .passkey ? Set(rawDomains.compactMap(DomainNormalizer.normalizeRPID)) : []
        var results: [CredentialCandidate] = []
        for item in items where item.isActive && item.reprompt == 0 {
            switch kind {
            case .password, .oneTimeCode:
                if kind == .password && !item.hasPassword { continue }
                if kind == .oneTimeCode && !item.hasValidTOTP { continue }
                var best: URIMatchResult?
                for q in normalizedQueries {
                    if let m = AutoFillURIMatcher.bestMatch(
                        in: item.uris,
                        queryRaw: q.raw,
                        queryNormalized: q.norm,
                        equivalentDomains: eqMatcher
                    ) {
                        if m.isExactHost { best = m; break }
                        if best == nil { best = m }
                    }
                }
                guard let match = best else { continue }
                results.append(makeAutoFillCandidate(item, kind: kind, matchedHost: match.host, isExact: match.isExactHost))

            case .passkey:
                for pk in item.passkeys where pk.hasValidPrivateKey && rpQueries.contains(pk.rpID) {
                    results.append(makeAutoFillPasskeyCandidate(item, passkey: pk, isExact: true))
                }
            }
        }
        return sortAutoFillCandidates(results)
    }

    public func searchCandidates(
        query: String,
        kind: CredentialKind,
        rpID: String? = nil,
        limit: Int = 25
    ) async throws -> [CredentialCandidate] {
        let items = try await loadAutoFillLoginItems()
        await ensureAutoFillLocalStateLoaded()
        let tokens = query.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)
        let normalizedRP = rpID.flatMap(DomainNormalizer.normalizeRPID)

        var results: [CredentialCandidate] = []
        for item in items where item.isActive && item.reprompt == 0 {
            if !tokens.isEmpty && !tokens.allSatisfy({ tok in item.searchTerms.contains { $0.contains(tok) } }) {
                continue
            }
            switch kind {
            case .password:
                guard item.hasPassword else { continue }
                results.append(makeAutoFillCandidate(item, kind: .password, matchedHost: item.domains.first, isExact: false))
            case .oneTimeCode:
                guard item.hasValidTOTP else { continue }
                results.append(makeAutoFillCandidate(item, kind: .oneTimeCode, matchedHost: item.domains.first, isExact: false))
            case .passkey:
                for pk in item.passkeys where pk.hasValidPrivateKey {
                    if let normalizedRP, pk.rpID != normalizedRP { continue }
                    results.append(makeAutoFillPasskeyCandidate(item, passkey: pk, isExact: normalizedRP != nil))
                }
            }
        }
        return Array(sortAutoFillCandidates(results).prefix(max(1, limit)))
    }

    // MARK: - Single-Row Decryption & Fill

    public func fillPassword(
        cipherID: String,
        expectedDomains: [String] = [],
        includeTOTP: Bool = false
    ) async throws -> FilledPasswordCredential {
        let (_, key, expectedEpoch) = try requireAutoFillUnlocked()
        guard let raw = try await database.cipher(id: cipherID),
              raw.type == .login, raw.deletedDate == nil, raw.archivedDate == nil else {
            throw AutoFillError.itemNotFound
        }
        try requireAutoFillEpoch(expectedEpoch)
        guard raw.reprompt == 0 else { throw AutoFillError.repromptRequired }

        let detail = try VaultCrypto.decryptCipher(raw, using: key)
        guard case .login(let login) = detail.body,
              let password = login.password, !password.isEmpty else {
            throw AutoFillError.invalidCredentialMaterial
        }

        if !expectedDomains.isEmpty {
            let indexedURIs = login.uris.compactMap(IndexedURI.from)
            let normalizedExpected: [(raw: String, norm: NormalizedDomain)] = expectedDomains.compactMap { raw in
                guard let norm = DomainNormalizer.normalizeURI(raw) else { return nil }
                return (raw, norm)
            }
            let emptyEq = EquivalentDomainMatcher()
            var matched = normalizedExpected.contains { pair in
                AutoFillURIMatcher.bestMatch(
                    in: indexedURIs,
                    queryRaw: pair.raw,
                    queryNormalized: pair.norm,
                    equivalentDomains: emptyEq
                ) != nil
            }
            if !matched {
                let eqMatcher = await resolvedEquivalentMatcher()
                matched = normalizedExpected.contains { pair in
                    AutoFillURIMatcher.bestMatch(
                        in: indexedURIs,
                        queryRaw: pair.raw,
                        queryNormalized: pair.norm,
                        equivalentDomains: eqMatcher
                    ) != nil
                }
            }
            guard matched else { throw AutoFillError.domainMismatch }
        }

        var totpCode: String?
        if includeTOTP, let totpRaw = login.totp, var cfg = try? TOTP.parse(totpRaw) {
            defer { cfg.eraseSecret() }
            totpCode = TOTP.code(for: cfg)
        }
        await recordItemUse(cipherID: cipherID)
        return FilledPasswordCredential(
            cipherID: cipherID,
            username: login.username ?? "",
            password: password,
            totpCode: totpCode
        )
    }

    public func fillTOTP(cipherID: String, at date: Date = Date()) async throws -> FilledTOTPCredential {
        let (_, key, expectedEpoch) = try requireAutoFillUnlocked()
        guard let raw = try await database.cipher(id: cipherID),
              raw.type == .login, raw.deletedDate == nil, raw.archivedDate == nil else {
            throw AutoFillError.itemNotFound
        }
        try requireAutoFillEpoch(expectedEpoch)
        guard raw.reprompt == 0 else { throw AutoFillError.repromptRequired }
        guard let secret = try VaultCrypto.decryptLoginTOTP(raw, using: key),
              var cfg = try? TOTP.parse(secret) else {
            throw AutoFillError.invalidCredentialMaterial
        }
        defer { cfg.eraseSecret() }
        await recordItemUse(cipherID: cipherID)
        return FilledTOTPCredential(
            cipherID: cipherID,
            code: TOTP.code(for: cfg, at: date),
            remainingSeconds: TOTP.secondsRemaining(for: cfg, at: date)
        )
    }

    public func assertPasskey(
        cipherID: String,
        credentialID: Data,
        rpID: String,
        clientDataHash: Data
    ) async throws -> FilledPasskeyAssertion {
        let (account, key, expectedEpoch) = try requireAutoFillUnlocked()
        guard let normalizedRP = DomainNormalizer.normalizeRPID(rpID) else { throw AutoFillError.domainMismatch }
        guard let raw = try await database.cipher(id: cipherID),
              raw.type == .login, raw.deletedDate == nil, raw.archivedDate == nil else {
            throw AutoFillError.itemNotFound
        }
        try requireAutoFillEpoch(expectedEpoch)
        guard raw.reprompt == 0 else { throw AutoFillError.repromptRequired }

        var detail = try VaultCrypto.decryptCipher(raw, using: key)
        guard case .login(var login) = detail.body,
              let pkIndex = login.passkeys.firstIndex(where: { pk in
                  guard let rawID = pk.credentialID, let decoded = CredentialIDCodec.decode(rawID),
                        let pkRP = pk.rpID.flatMap(DomainNormalizer.normalizeRPID) else { return false }
                  return decoded == credentialID && pkRP == normalizedRP
              }) else {
            throw AutoFillError.itemNotFound
        }

        let pk = login.passkeys[pkIndex]
        guard let keyVal = pk.keyValue,
              var der = Base64URL.decode(keyVal) ?? Data(base64Encoded: keyVal) else {
            throw AutoFillError.invalidCredentialMaterial
        }
        defer { der.withUnsafeMutableBytes(SecureBytes.erase) }
        guard let credKey = try? CredentialKey(pkcs8Representation: der) else {
            throw AutoFillError.invalidCredentialMaterial
        }

        let storedCount = UInt32(pk.counter ?? "0") ?? 0
        let userHandle: Data = pk.userHandle.flatMap { Data(base64Encoded: $0) ?? Base64URL.decode($0) } ?? Data()

        let result: AssertionResult
        do {
            result = try Fido2Authenticator.assert(AssertionRequest(
                rpId: normalizedRP,
                clientDataHash: clientDataHash,
                credentialKey: credKey,
                storedSignCount: storedCount,
                userVerified: true,
                backupEligible: true,
                backupState: true
            ))
        } catch {
            throw AutoFillError.invalidCredentialMaterial
        }

        await recordItemUse(cipherID: cipherID)

        if result.signCount > storedCount {
            login.passkeys[pkIndex].counter = String(result.signCount)
            detail.body = .login(login)
            if let req = try? VaultCrypto.encryptCipher(
                detail,
                existingCipherKey: raw.key,
                lastKnownRevision: raw.revision,
                using: key
            ) {
                // Cap signCount sync so an unreachable homelab never stalls Safari sign-in.
                let updated: CipherResponse? = await withTaskGroup(of: CipherResponse?.self) { group in
                    group.addTask { try? await self.autoFillUpdateCipherOnline(account: account, id: cipherID, request: req) }
                    group.addTask {
                        try? await Task.sleep(for: .milliseconds(1500))
                        return nil
                    }
                    let first = await group.next() ?? nil
                    group.cancelAll()
                    return first
                }
                if let updated {
                    _ = try? await database.upsertCipher(updated)
                    cachedAutoFillLoginItems = nil
                }
            }
        }

        return FilledPasskeyAssertion(
            cipherID: cipherID,
            credentialID: credentialID,
            userHandle: userHandle,
            authenticatorData: result.authenticatorData,
            signature: result.signature,
            nextSignCount: result.signCount
        )
    }

    // MARK: - Direct Online Writes

    @discardableResult
    public func savePassword(
        domain: String,
        username: String,
        password: String,
        title: String? = nil,
        existingCipherID: String? = nil
    ) async throws -> String {
        let (account, key, expectedEpoch) = try requireAutoFillUnlocked()
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !password.isEmpty else { throw AutoFillError.invalidCredentialMaterial }

        let norm = DomainNormalizer.normalizeURI(domain)
        let uriString = domain.contains("://") ? domain : "https://\(norm?.host ?? domain)"

        if let existingID = existingCipherID,
           let existingRaw = try await database.cipher(id: existingID) {
            try requireAutoFillEpoch(expectedEpoch)
            guard existingRaw.deletedDate == nil, existingRaw.archivedDate == nil else {
                throw AutoFillError.itemNotFound
            }
            guard existingRaw.reprompt == 0 else { throw AutoFillError.repromptRequired }
            var detail = try VaultCrypto.decryptCipher(existingRaw, using: key)
            guard case .login(var login) = detail.body else { throw AutoFillError.itemNotFound }

            Self.rotatePasswordHistoryIfNeeded(
                in: &detail,
                oldPassword: login.password,
                oldRevisionDate: login.passwordRevisionDate ?? existingRaw.revisionDate,
                newPassword: password
            )
            if case .login(let rotated) = detail.body { login = rotated }
            if !trimmedUser.isEmpty { login.username = trimmedUser }
            login.password = password
            if let norm, !login.uris.contains(where: { DomainNormalizer.normalizeURI($0.uri)?.host == norm.host }) {
                login.uris.append(PlaintextUri(uri: uriString))
            }
            detail.body = .login(login)

            let req = try VaultCrypto.encryptCipher(detail, existingCipherKey: existingRaw.key, lastKnownRevision: existingRaw.revision, using: key)
            let updated = try await autoFillUpdateCipherOnline(account: account, id: existingID, request: req)
            try requireAutoFillEpoch(expectedEpoch)
            _ = try await database.upsertCipher(updated)
            cachedAutoFillLoginItems = nil
            return updated.id
        }

        let trimmedTitle = title?.trimmingCharacters(in: .whitespacesAndNewlines)
        let itemTitle = (trimmedTitle?.isEmpty == false) ? trimmedTitle! : (norm?.host ?? domain)
        let draft = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: trimmedUser.isEmpty ? nil : trimmedUser,
                password: password,
                uris: [PlaintextUri(uri: uriString)],
                passwordRevisionDate: Date()
            )),
            name: itemTitle,
            usesPerItemKey: true
        )
        let created = try await autoFillCreateCipherOnline(account: account, request: try VaultCrypto.encryptCipher(draft, using: key))
        try requireAutoFillEpoch(expectedEpoch)
        _ = try await database.upsertCipher(created)
        cachedAutoFillLoginItems = nil
        return created.id
    }

    public func registerPasskey(
        rpID: String,
        rpName: String?,
        userHandle: Data,
        userName: String,
        userDisplayName: String?,
        clientDataHash: Data,
        supportedAlgorithms: [COSEAlgorithm] = [.es256, .edDSA],
        excludedCredentialIDs: [Data] = [],
        targetCipherID: String? = nil
    ) async throws -> RegisteredPasskeyResult {
        let (account, key, expectedEpoch) = try requireAutoFillUnlocked()
        guard let normalizedRP = DomainNormalizer.normalizeRPID(rpID) else { throw AutoFillError.domainMismatch }
        guard let algorithm = supportedAlgorithms.first(where: { COSEAlgorithm.supportedSigningAlgorithms.contains($0) }) else {
            throw AutoFillError.unsupportedAlgorithm
        }

        if !excludedCredentialIDs.isEmpty {
            let excludedSet = Set(excludedCredentialIDs)
            if try await hasMatchingPasskeyCredential(rpID: normalizedRP, credentialIDs: excludedSet) {
                throw AutoFillError.excludedCredentialMatch
            }
        }

        let regResult = try Fido2Authenticator.register(RegistrationRequest(
            rpId: normalizedRP,
            clientDataHash: clientDataHash,
            credentialId: try SecureRandom.bytes(16),
            algorithm: algorithm,
            userVerified: true,
            backupEligible: true,
            backupState: true
        ))

        var pkcs8 = regResult.credentialKey.pkcs8Representation
        let encodedKeyValue = pkcs8.base64EncodedString()
        pkcs8.withUnsafeMutableBytes(SecureBytes.erase)

        let trimmedRPName = rpName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let newPasskey = PlaintextPasskey(
            credentialID: Base64URL.encode(regResult.credentialId),
            keyType: "public-key",
            keyAlgorithm: algorithm == .edDSA ? "EdDSA" : "ECDSA",
            keyCurve: algorithm == .edDSA ? "Ed25519" : "P-256",
            keyValue: encodedKeyValue,
            rpID: normalizedRP,
            rpName: trimmedRPName?.isEmpty == false ? trimmedRPName : nil,
            userHandle: userHandle.base64EncodedString(),
            userName: userName,
            userDisplayName: userDisplayName ?? userName,
            counter: "0",
            discoverable: "true",
            creationDate: Date()
        )

        let savedCipherID: String
        if let targetID = targetCipherID,
           let existingRaw = try await database.cipher(id: targetID) {
            try requireAutoFillEpoch(expectedEpoch)
            guard existingRaw.deletedDate == nil, existingRaw.archivedDate == nil else {
                throw AutoFillError.itemNotFound
            }
            guard existingRaw.reprompt == 0 else { throw AutoFillError.repromptRequired }
            var detail = try VaultCrypto.decryptCipher(existingRaw, using: key)
            guard case .login(var login) = detail.body else { throw AutoFillError.itemNotFound }
            login.passkeys.append(newPasskey)
            detail.body = .login(login)
            let req = try VaultCrypto.encryptCipher(detail, existingCipherKey: existingRaw.key, lastKnownRevision: existingRaw.revision, using: key)
            let updated = try await autoFillUpdateCipherOnline(account: account, id: targetID, request: req)
            try requireAutoFillEpoch(expectedEpoch)
            _ = try await database.upsertCipher(updated)
            cachedAutoFillLoginItems = nil
            savedCipherID = updated.id
        } else {
            let draft = PlaintextCipher(
                body: .login(PlaintextLogin(
                    username: userName.isEmpty ? nil : userName,
                    uris: [PlaintextUri(uri: "https://\(normalizedRP)")],
                    passkeys: [newPasskey]
                )),
                name: (trimmedRPName?.isEmpty == false ? trimmedRPName! : normalizedRP),
                usesPerItemKey: true
            )
            let created = try await autoFillCreateCipherOnline(account: account, request: try VaultCrypto.encryptCipher(draft, using: key))
            try requireAutoFillEpoch(expectedEpoch)
            _ = try await database.upsertCipher(created)
            cachedAutoFillLoginItems = nil
            savedCipherID = created.id
        }

        return RegisteredPasskeyResult(
            cipherID: savedCipherID,
            credentialID: regResult.credentialId,
            attestationObject: regResult.attestationObject
        )
    }

    // MARK: - Internal AutoFill Helpers

    private func requireAutoFillUnlocked() throws -> (account: StoredAccount, key: SymmetricCryptoKey, epoch: UInt64) {
        guard let account = unlockedAccount, let key = unlockedUserKey, !key.isErased else {
            throw AutoFillError.locked
        }
        return (account, key, epoch)
    }

    private func requireAutoFillEpoch(_ expected: UInt64) throws {
        guard epoch == expected, unlockedUserKey != nil else { throw AutoFillError.locked }
    }

    private func ensureAutoFillLocalStateLoaded() async {
        guard !didLoadAutoFillLocalState else { return }
        let local = (try? await database.loadLocalState()) ?? AccountLocalState()
        rawEquivalentDomainGroups = local.equivalentDomains
        if !didLoadRecentUse {
            recentUseCache = local.recentUse
            didLoadRecentUse = true
        }
        didLoadAutoFillLocalState = true
    }

    private func resolvedEquivalentMatcher() async -> EquivalentDomainMatcher {
        if didBuildEquivalentMatcher { return equivalentMatcher }
        await ensureAutoFillLocalStateLoaded()
        equivalentMatcher = EquivalentDomainMatcher(groups: rawEquivalentDomainGroups)
        didBuildEquivalentMatcher = true
        return equivalentMatcher
    }

    private func hasMatchingPasskeyCredential(rpID: String, credentialIDs: Set<Data>) async throws -> Bool {
        if configuration.mode == .app, !cachedItemsByID.isEmpty {
            return cachedItemsByID.values.contains { item in
                item.isActive && item.type == .login && item.reprompt == 0 && item.passkeys.contains { pk in
                    pk.hasValidPrivateKey && pk.rpID == rpID && credentialIDs.contains(pk.credentialID)
                }
            }
        }
        if let cachedAutoFillLoginItems {
            return cachedAutoFillLoginItems.contains { item in
                item.isActive && item.reprompt == 0 && item.passkeys.contains { pk in
                    pk.hasValidPrivateKey && pk.rpID == rpID && credentialIDs.contains(pk.credentialID)
                }
            }
        }
        let (_, key, expectedEpoch) = try requireAutoFillUnlocked()
        let keyCopy = key.isolatedCopy()
        defer { keyCopy.erase() }
        let matches: [Bool] = try await database.mapCiphers(ofType: .login) { cipher in
            guard cipher.organizationId == nil,
                  cipher.deletedDate == nil,
                  cipher.archivedDate == nil,
                  cipher.reprompt == 0,
                  let fido2 = cipher.login?.fido2Credentials,
                  !fido2.isEmpty else {
                return nil
            }
            guard let item = try VaultCrypto.buildItemIndex(from: cipher, using: keyCopy) else {
                return nil
            }
            return item.passkeys.contains { pk in
                pk.hasValidPrivateKey && pk.rpID == rpID && credentialIDs.contains(pk.credentialID)
            } ? true : nil
        }
        try requireAutoFillEpoch(expectedEpoch)
        return !matches.isEmpty
    }

    private func loadAutoFillLoginItems() async throws -> [VaultItemIndex] {
        if configuration.mode == .app, !cachedItemsByID.isEmpty {
            return cachedItemsByID.values.filter { $0.type == .login }
        }
        if let cachedAutoFillLoginItems { return cachedAutoFillLoginItems }
        let (_, key, expectedEpoch) = try requireAutoFillUnlocked()
        let keyCopy = key.isolatedCopy()
        defer { keyCopy.erase() }
        let built: [VaultItemIndex] = try await database.mapCiphers(ofType: .login) { cipher in
            guard cipher.organizationId == nil,
                  cipher.deletedDate == nil,
                  cipher.archivedDate == nil,
                  cipher.reprompt == 0 else {
                return nil
            }
            return try VaultCrypto.buildItemIndex(from: cipher, using: keyCopy)
        }
        try requireAutoFillEpoch(expectedEpoch)
        cachedAutoFillLoginItems = built
        return built
    }

    private func makeAutoFillCandidate(
        _ item: VaultItemIndex,
        kind: CredentialKind,
        matchedHost: String?,
        isExact: Bool
    ) -> CredentialCandidate {
        CredentialCandidate(
            cipherID: item.id, title: item.name, subtitle: item.subtitle, username: item.username,
            matchedHost: matchedHost, kind: kind, hasPassword: item.hasPassword, hasTOTP: item.hasValidTOTP,
            reprompt: item.reprompt, isExactMatch: isExact, favorite: item.favorite,
            lastUsedDate: recentUseCache[item.id]
        )
    }

    private func makeAutoFillPasskeyCandidate(
        _ item: VaultItemIndex,
        passkey pk: IndexedPasskey,
        isExact: Bool
    ) -> CredentialCandidate {
        CredentialCandidate(
            cipherID: item.id, title: item.name, subtitle: pk.userName ?? pk.userDisplayName ?? item.subtitle,
            username: pk.userName ?? item.username, matchedHost: pk.rpID, kind: .passkey,
            hasPassword: item.hasPassword, hasTOTP: item.hasValidTOTP,
            passkeyCredentialID: pk.credentialID, passkeyRPID: pk.rpID,
            reprompt: item.reprompt, isExactMatch: isExact, favorite: item.favorite,
            lastUsedDate: recentUseCache[item.id]
        )
    }

    private func sortAutoFillCandidates(_ items: [CredentialCandidate]) -> [CredentialCandidate] {
        items.sorted { lhs, rhs in
            if lhs.isExactMatch != rhs.isExactMatch { return lhs.isExactMatch }
            if lhs.favorite != rhs.favorite { return lhs.favorite }
            let lt = recentUseCache[lhs.cipherID] ?? .distantPast
            let rt = recentUseCache[rhs.cipherID] ?? .distantPast
            if lt != rt { return lt > rt }
            return lhs.title.localizedCaseInsensitiveCompare(rhs.title) == .orderedAscending
        }
    }

    private func autoFillCreateCipherOnline(account: StoredAccount, request: CipherRequest) async throws -> CipherResponse {
        do { return try await (try await apiClient(for: account)).createCipher(request) }
        catch { throw mapAutoFillNetworkError(error) }
    }

    private func autoFillUpdateCipherOnline(account: StoredAccount, id: String, request: CipherRequest) async throws -> CipherResponse {
        do { return try await (try await apiClient(for: account)).updateCipher(id: id, request: request) }
        catch { throw mapAutoFillNetworkError(error) }
    }

    private func mapAutoFillNetworkError(_ error: Error) -> AutoFillError {
        if let af = error as? AutoFillError { return af }
        let mapped = VaultCoreError.map(error, maximumAttachmentBytes: configuration.maximumAttachmentBytes)
        switch mapped {
        case .offline: return .offline
        case .cancelled: return .cancelled
        case .reauthenticationRequired: return .network("Open OpenVault to sign in again.")
        default: return .network(mapped.localizedDescription)
        }
    }
}
