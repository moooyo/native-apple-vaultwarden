import Foundation
import VaultBase

/// Direct-network AutoFill operations on the unified `VaultEngine` (used by `OpenVaultAutoFill.appex`).
extension VaultEngine {
    // MARK: - Host Session Reuse

    /// Attempts to unlock an `.autoFill` engine by reusing the host app's active unlocked session
    /// (in-memory App Group Unix socket IPC on macOS; bounded Keychain session on iOS/iPadOS).
    /// Returns `true` if unlocked without user interaction, or `false` when the caller should fall
    /// back to Secure Enclave biometric / Master Password unlock.
    @discardableResult
    public func unlockFromHostSession() async -> Bool {
        guard configuration.mode == .autoFill else { return false }
        if isUnlocked { return true }

        let startEpoch = epoch
        guard let account = try? await database.loadAccount() else { return false }
        let currentPolicy = await policy()
        guard epoch == startEpoch else { return false }

        guard let userKey = await autoFillSessionBridge.fetchUnlockedUserKey(
            for: account,
            policy: currentPolicy
        ) else {
            return false
        }

        guard epoch == startEpoch,
              let currentAccount = try? await database.loadAccount(),
              currentAccount.id == account.id,
              currentAccount.serverURL == account.serverURL,
              currentAccount.protectedUserKey == account.protectedUserKey else {
            userKey.erase()
            return false
        }

        do {
            try await installUnlockedState(account: currentAccount, userKey: userKey, initialGrant: nil)
            return true
        } catch {
            return false
        }
    }

    /// Asks the running macOS host app (when unlocked) to take ownership of an AutoFill-copied
    /// secret on `NSPasteboard.general` and clear it after `lifetimeSeconds` or on vault lock.
    @discardableResult
    public func scheduleAutoFillClipboardClear(changeCount: Int, afterSeconds lifetimeSeconds: Int) async -> Bool {
        guard configuration.mode == .autoFill, lifetimeSeconds > 0 else { return false }
        return await autoFillSessionBridge.scheduleClipboardClear(
            changeCount: changeCount,
            lifetimeSeconds: lifetimeSeconds
        )
    }

    /// Reports the domain/URL just filled by AutoFill to the running macOS host app (in memory only)
    /// so the menu bar can prioritize matching logins and verification codes immediately afterward.
    @discardableResult
    public func reportAutoFillRecentDomain(_ rawDomain: String) async -> Bool {
        guard configuration.mode == .autoFill else { return false }
        let trimmed = rawDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        return await autoFillSessionBridge.reportRecentDomain(trimmed)
    }

    // MARK: - Memory Pressure

    public func handleMemoryWarning() async {
        cachedAutoFillLoginItems = nil
        cachedAutoFillPasskeyItems = nil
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

    public func candidates(
        forDomains rawDomains: [String],
        kind: CredentialKind,
        includeReprompt: Bool = false
    ) async throws -> [CredentialCandidate] {
        let (_, _, expectedEpoch) = try requireAutoFillUnlocked()
        let items = try await loadAutoFillLoginItems(for: kind)
        try requireAutoFillEpoch(expectedEpoch)
        try await ensureAutoFillLocalStateLoaded(expectedEpoch: expectedEpoch)

        if kind == .passkey {
            let rpQueries = Set(rawDomains.compactMap(DomainNormalizer.normalizeRPID))
            guard !rpQueries.isEmpty else { return [] }
            var results: [CredentialCandidate] = []
            for item in items where item.isActive && (includeReprompt || item.reprompt == 0) {
                for pk in item.passkeys where pk.hasValidPrivateKey && rpQueries.contains(pk.rpID) {
                    results.append(makeAutoFillPasskeyCandidate(item, passkey: pk, isExact: true))
                }
            }
            return sortAutoFillCandidates(results)
        }

        let normalizedQueries: [(raw: String, norm: NormalizedDomain)] = rawDomains.compactMap { raw in
            guard let norm = DomainNormalizer.normalizeURI(raw) else { return nil }
            return (raw, norm)
        }
        guard !normalizedQueries.isEmpty else { return [] }

        let eqMatcher = try await resolvedEquivalentMatcher(expectedEpoch: expectedEpoch)
        try requireAutoFillEpoch(expectedEpoch)

        var results: [CredentialCandidate] = []
        for item in items where item.isActive && (includeReprompt || item.reprompt == 0) {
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
        }
        return sortAutoFillCandidates(results)
    }

    public func searchCandidates(
        query: String,
        kind: CredentialKind,
        rpID: String? = nil,
        limit: Int = 25,
        includeReprompt: Bool = false
    ) async throws -> [CredentialCandidate] {
        let (_, _, expectedEpoch) = try requireAutoFillUnlocked()
        let items = try await loadAutoFillLoginItems(for: kind)
        try requireAutoFillEpoch(expectedEpoch)
        try await ensureAutoFillLocalStateLoaded(expectedEpoch: expectedEpoch)
        try requireAutoFillEpoch(expectedEpoch)

        let tokens = query.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)
        let normalizedRP = rpID.flatMap(DomainNormalizer.normalizeRPID)

        var results: [CredentialCandidate] = []
        for item in items where item.isActive && (includeReprompt || item.reprompt == 0) {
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

    public func autoFillFolders() async throws -> [FolderSummary] {
        let (_, key, expectedEpoch) = try requireAutoFillUnlocked()
        let rawFolders = try await database.allFolders()
        try requireAutoFillEpoch(expectedEpoch)
        return rawFolders
            .map { VaultCrypto.decryptFolder($0, itemCount: 0, using: key) }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// Lightweight streaming lookup for attaching a newly registered passkey to an existing login item.
    /// Avoids loading `PublicSuffixList` or caching all login items in memory, and matches both
    /// URI-bearing logins and passkey-only logins by exact host/RPID + username.
    public func findExistingLoginForPasskeyRegistration(
        rpID: String,
        userName: String
    ) async throws -> (cipherID: String, title: String)? {
        let (_, key, expectedEpoch) = try requireAutoFillUnlocked()
        guard let normalizedRP = DomainNormalizer.normalizeRPID(rpID) else { return nil }
        let targetUser = userName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !targetUser.isEmpty else { return nil }

        let keyCopy = key.isolatedCopy()
        defer { keyCopy.erase() }

        let matches: [(cipherID: String, title: String)] = try await database.mapActiveAutoFillLogins { cipher in
            guard cipher.organizationId == nil,
                  cipher.deletedDate == nil,
                  cipher.archivedDate == nil,
                  cipher.reprompt == 0,
                  let login = cipher.login else {
                return nil
            }
            let resolved: (key: SymmetricCryptoKey, ownsKey: Bool)
            do {
                resolved = try VaultCrypto.resolveCipherKey(encCipherKey: cipher.key, userKey: keyCopy)
            } catch CryptoError.keyErased {
                throw CryptoError.keyErased
            } catch {
                return nil
            }
            let itemKey = resolved.key
            defer { if resolved.ownsKey { itemKey.erase() } }

            // Check username on login or any existing passkey on this login item.
            let loginUser = (try? VaultCrypto.decryptOptional(login.username, using: itemKey))?
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            var matchedUser = (loginUser == targetUser)
            var matchedRP = false

            for pk in login.fido2Credentials ?? [] {
                let pkRP = (try? VaultCrypto.decryptOptional(pk.rpID, using: itemKey))
                    .flatMap(DomainNormalizer.normalizeRPID)
                if pkRP == normalizedRP {
                    matchedRP = true
                    if !matchedUser {
                        let pkUser = (try? VaultCrypto.decryptOptional(pk.userName, using: itemKey))?
                            .trimmingCharacters(in: .whitespacesAndNewlines)
                            .lowercased()
                        if pkUser == targetUser {
                            matchedUser = true
                        }
                    }
                }
            }

            if !matchedUser { return nil }

            if !matchedRP {
                for u in login.uris ?? [] {
                    guard u.match != .never,
                          u.match != .regex,
                          let rawURI = try? VaultCrypto.decryptOptional(u.uri, using: itemKey),
                          (try? VaultCrypto.isValidURIChecksum(
                              u,
                              decryptedURI: rawURI,
                              usesPerItemKey: resolved.ownsKey,
                              using: itemKey
                          )) == true,
                          let host = DomainNormalizer.extractHost(rawURI, includeAppSchemes: false) else {
                        continue
                    }
                    if host == normalizedRP {
                        matchedRP = true
                        break
                    }
                }
            }
            guard matchedRP else { return nil }

            let title = (try? SymmetricCrypto.decryptString(cipher.name, using: itemKey))?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            return (cipher.id, (title?.isEmpty == false) ? title! : normalizedRP)
        }
        try requireAutoFillEpoch(expectedEpoch)
        return matches.first
    }

    private func verifyAutoFillRepromptIfNeeded(
        reprompt: Int,
        password: String?,
        expectedEpoch: UInt64
    ) async throws {
        guard reprompt != 0 else { return }
        guard let password, !password.isEmpty else { throw AutoFillError.repromptRequired }
        guard try await verifyMasterPassword(password) else { throw VaultCoreError.invalidCredentials }
        try requireAutoFillEpoch(expectedEpoch)
    }

    // MARK: - Single-Row Decryption & Fill

    public func fillPassword(
        cipherID: String,
        expectedDomains: [String] = [],
        includeTOTP: Bool = false,
        repromptPassword: String? = nil
    ) async throws -> FilledPasswordCredential {
        let (_, key, expectedEpoch) = try requireAutoFillUnlocked()
        guard let raw = try await database.cipher(id: cipherID),
              raw.type == .login, raw.deletedDate == nil, raw.archivedDate == nil else {
            throw AutoFillError.itemNotFound
        }
        try requireAutoFillEpoch(expectedEpoch)
        try await verifyAutoFillRepromptIfNeeded(reprompt: raw.reprompt, password: repromptPassword, expectedEpoch: expectedEpoch)

        // Decrypt ONLY login fields (username, password, totp, uris) so passkey private keys never materialize.
        let login = try VaultCrypto.decryptLoginForPasswordFill(raw, using: key)
        guard let password = login.password, !password.isEmpty else {
            throw AutoFillError.invalidCredentialMaterial
        }

        if !expectedDomains.isEmpty {
            try await verifyExpectedDomains(expectedDomains, against: login.uris, expectedEpoch: expectedEpoch)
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

    public func fillTOTP(
        cipherID: String,
        expectedDomains: [String] = [],
        at date: Date = Date(),
        repromptPassword: String? = nil
    ) async throws -> FilledTOTPCredential {
        let (_, key, expectedEpoch) = try requireAutoFillUnlocked()
        guard let raw = try await database.cipher(id: cipherID),
              raw.type == .login, raw.deletedDate == nil, raw.archivedDate == nil else {
            throw AutoFillError.itemNotFound
        }
        try requireAutoFillEpoch(expectedEpoch)
        try await verifyAutoFillRepromptIfNeeded(reprompt: raw.reprompt, password: repromptPassword, expectedEpoch: expectedEpoch)

        let secret: String?
        if !expectedDomains.isEmpty {
            let login = try VaultCrypto.decryptLoginForPasswordFill(raw, using: key)
            try await verifyExpectedDomains(expectedDomains, against: login.uris, expectedEpoch: expectedEpoch)
            secret = login.totp?.trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            secret = try VaultCrypto.decryptLoginTOTP(raw, using: key)
        }

        guard let secret, !secret.isEmpty,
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
        clientDataHash: Data,
        repromptPassword: String? = nil
    ) async throws -> FilledPasskeyAssertion {
        let (account, key, expectedEpoch) = try requireAutoFillUnlocked()
        guard let normalizedRP = DomainNormalizer.normalizeRPID(rpID) else { throw AutoFillError.domainMismatch }
        guard let raw = try await database.cipher(id: cipherID),
              raw.type == .login, raw.deletedDate == nil, raw.archivedDate == nil else {
            throw AutoFillError.itemNotFound
        }
        try requireAutoFillEpoch(expectedEpoch)
        try await verifyAutoFillRepromptIfNeeded(reprompt: raw.reprompt, password: repromptPassword, expectedEpoch: expectedEpoch)

        // Decrypt ONLY the matching passkey's PKCS#8 private key into an erasable `SecretBox`
        // (never materializing a Swift `String` copy of the private key).
        guard let decryptedPK = try VaultCrypto.decryptPasskeyPrivateKey(
            raw,
            credentialID: credentialID,
            rpID: normalizedRP,
            using: key
        ) else {
            throw AutoFillError.itemNotFound
        }
        defer { decryptedPK.privateKeyDER.erase() }

        let credKey: CredentialKey
        do {
            credKey = try decryptedPK.privateKeyDER.withLiveBytes { bytes in
                var derCopy = Data(bytes)
                defer { derCopy.withUnsafeMutableBytes(SecureBytes.erase) }
                return try CredentialKey(pkcs8Representation: derCopy)
            }
        } catch {
            throw AutoFillError.invalidCredentialMaterial
        }

        let storedCount = decryptedPK.counter
        let userHandle = decryptedPK.userHandle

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
            if let counterUpdate = try? VaultCrypto.encryptPasskeyCounterUpdate(
                raw,
                passkeyIndex: decryptedPK.passkeyIndex,
                nextSignCount: result.signCount,
                using: key
            ) {
                let req = counterUpdate.request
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
                // Guard epoch before writing to SQLite, and persist the incremented signCount locally
                // even when the online PUT times out so strict RPs never observe counter rollback.
                if (try? requireAutoFillEpoch(expectedEpoch)) != nil {
                    _ = try? await database.upsertCipher(updated ?? counterUpdate.updatedCipher)
                    cachedAutoFillLoginItems = nil
                    cachedAutoFillPasskeyItems = nil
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
        folderID: String? = nil,
        existingCipherID: String? = nil,
        repromptPassword: String? = nil
    ) async throws -> String {
        let (account, key, expectedEpoch) = try requireAutoFillUnlocked()
        let trimmedDomain = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedDomain.isEmpty else { throw AutoFillError.domainMismatch }
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !password.isEmpty else { throw AutoFillError.invalidCredentialMaterial }

        let norm = DomainNormalizer.normalizeURI(trimmedDomain)
        let explicitScheme = AutoFillURIMatcher.explicitScheme(of: trimmedDomain)
        let uriString = explicitScheme != nil ? trimmedDomain : "https://\(norm?.host ?? trimmedDomain)"

        if let existingID = existingCipherID,
           let existingRaw = try await database.cipher(id: existingID) {
            try requireAutoFillEpoch(expectedEpoch)
            guard existingRaw.deletedDate == nil, existingRaw.archivedDate == nil else {
                throw AutoFillError.itemNotFound
            }
            try await verifyAutoFillRepromptIfNeeded(reprompt: existingRaw.reprompt, password: repromptPassword, expectedEpoch: expectedEpoch)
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
            let alreadyHasURI = login.uris.contains { existingURI in
                if existingURI.uri.caseInsensitiveCompare(uriString) == .orderedSame { return true }
                guard let norm, explicitScheme == nil else { return false }
                let existingScheme = AutoFillURIMatcher.explicitScheme(of: existingURI.uri)
                guard !AutoFillURIMatcher.isMobileAppScheme(existingScheme) else { return false }
                return DomainNormalizer.normalizeURI(existingURI.uri)?.host == norm.host
            }
            if !alreadyHasURI {
                login.uris.append(PlaintextUri(uri: uriString))
            }
            detail.body = .login(login)

            let req = try VaultCrypto.encryptCipher(detail, existingCipherKey: existingRaw.key, lastKnownRevision: existingRaw.revision, using: key)
            let updated = try await autoFillUpdateCipherOnline(account: account, id: existingID, request: req)
            try requireAutoFillEpoch(expectedEpoch)
            _ = try await database.upsertCipher(updated)
            cachedAutoFillLoginItems = nil
            cachedAutoFillPasskeyItems = nil
            return updated.id
        }

        let trimmedTitle = title?.trimmingCharacters(in: .whitespacesAndNewlines)
        let itemTitle = (trimmedTitle?.isEmpty == false) ? trimmedTitle! : (norm?.host ?? trimmedDomain)
        let draft = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: trimmedUser.isEmpty ? nil : trimmedUser,
                password: password,
                uris: [PlaintextUri(uri: uriString)],
                passwordRevisionDate: Date()
            )),
            name: itemTitle,
            folderID: folderID,
            usesPerItemKey: true
        )
        let created = try await autoFillCreateCipherOnline(account: account, request: try VaultCrypto.encryptCipher(draft, using: key))
        try requireAutoFillEpoch(expectedEpoch)
        _ = try await database.upsertCipher(created)
        cachedAutoFillLoginItems = nil
        cachedAutoFillPasskeyItems = nil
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
            if try await hasMatchingPasskeyCredential(rpID: normalizedRP, credentialIDs: excludedSet, expectedEpoch: expectedEpoch) {
                throw AutoFillError.excludedCredentialMatch
            }
            try requireAutoFillEpoch(expectedEpoch)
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
        // Bitwarden FIDO2 spec encodes PKCS#8 `keyValue` as canonical unpadded Base64URL.
        let encodedKeyValue = Base64URL.encode(pkcs8)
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
            cachedAutoFillPasskeyItems = nil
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
            cachedAutoFillPasskeyItems = nil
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
        do {
            let (account, userKey, currentEpoch) = try requireUnlocked()
            return (account, userKey, currentEpoch)
        } catch {
            throw AutoFillError.locked
        }
    }

    private func requireAutoFillEpoch(_ expected: UInt64) throws {
        do {
            try requireEpoch(expected)
        } catch {
            throw AutoFillError.locked
        }
    }

    private func verifyExpectedDomains(
        _ expectedDomains: [String],
        against uris: [PlaintextUri],
        expectedEpoch: UInt64
    ) async throws {
        let indexedURIs = uris.compactMap(IndexedURI.from)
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
            let eqMatcher = try await resolvedEquivalentMatcher(expectedEpoch: expectedEpoch)
            try requireAutoFillEpoch(expectedEpoch)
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

    private func ensureAutoFillLocalStateLoaded(expectedEpoch: UInt64) async throws {
        guard !didLoadAutoFillLocalState else { return }
        let local = (try? await database.loadLocalState()) ?? AccountLocalState()
        try requireAutoFillEpoch(expectedEpoch)
        rawEquivalentDomainGroups = local.equivalentDomains
        if !didLoadRecentUse {
            recentUseCache = local.recentUse
            didLoadRecentUse = true
        }
        didLoadAutoFillLocalState = true
    }

    private func resolvedEquivalentMatcher(expectedEpoch: UInt64) async throws -> EquivalentDomainMatcher {
        if didBuildEquivalentMatcher { return equivalentMatcher }
        try await ensureAutoFillLocalStateLoaded(expectedEpoch: expectedEpoch)
        try requireAutoFillEpoch(expectedEpoch)
        equivalentMatcher = EquivalentDomainMatcher(groups: rawEquivalentDomainGroups)
        didBuildEquivalentMatcher = true
        return equivalentMatcher
    }

    /// Checks whether any active login (INCLUDING `reprompt != 0` logins) already holds one of
    /// `credentialIDs` for `rpID`, preventing duplicate passkey creation per WebAuthn `excludeCredentials`.
    private func hasMatchingPasskeyCredential(
        rpID: String,
        credentialIDs: Set<Data>,
        expectedEpoch: UInt64
    ) async throws -> Bool {
        if configuration.mode == .app, !cachedItemsByID.isEmpty {
            return cachedItemsByID.values.contains { item in
                item.isActive && item.type == .login && item.passkeys.contains { pk in
                    pk.hasValidPrivateKey && pk.rpID == rpID && credentialIDs.contains(pk.credentialID)
                }
            }
        }
        let (_, key, _) = try requireAutoFillUnlocked()
        try requireAutoFillEpoch(expectedEpoch)
        let keyCopy = key.isolatedCopy()
        defer { keyCopy.erase() }
        // Stream active logins that have passkeys, including reprompt != 0 items.
        let matches: [Bool] = try await database.mapActiveAutoFillLogins(requirePasskeys: true, includeReprompt: true) { cipher in
            guard cipher.organizationId == nil,
                  cipher.deletedDate == nil,
                  cipher.archivedDate == nil,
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

    private func loadAutoFillLoginItems(for kind: CredentialKind) async throws -> [VaultItemIndex] {
        if configuration.mode == .app, !cachedItemsByID.isEmpty {
            if kind == .passkey {
                return cachedItemsByID.values.filter { $0.type == .login && !$0.passkeys.isEmpty }
            }
            return cachedItemsByID.values.filter { $0.type == .login }
        }
        if kind == .passkey {
            if let cachedAutoFillPasskeyItems { return cachedAutoFillPasskeyItems }
            if let cachedAutoFillLoginItems {
                let filtered = cachedAutoFillLoginItems.filter { !$0.passkeys.isEmpty }
                cachedAutoFillPasskeyItems = filtered
                return filtered
            }
            let (_, key, expectedEpoch) = try requireAutoFillUnlocked()
            let keyCopy = key.isolatedCopy()
            defer { keyCopy.erase() }
            let built: [VaultItemIndex] = try await database.mapActiveAutoFillLogins(requirePasskeys: true, includeReprompt: true) { cipher in
                guard cipher.organizationId == nil,
                      cipher.deletedDate == nil,
                      cipher.archivedDate == nil else {
                    return nil
                }
                return try VaultCrypto.buildItemIndex(from: cipher, using: keyCopy)
            }
            try requireAutoFillEpoch(expectedEpoch)
            cachedAutoFillPasskeyItems = built
            return built
        }
        if let cachedAutoFillLoginItems { return cachedAutoFillLoginItems }
        let (_, key, expectedEpoch) = try requireAutoFillUnlocked()
        let keyCopy = key.isolatedCopy()
        defer { keyCopy.erase() }
        let built: [VaultItemIndex] = try await database.mapActiveAutoFillLogins(includeReprompt: true) { cipher in
            guard cipher.organizationId == nil,
                  cipher.deletedDate == nil,
                  cipher.archivedDate == nil else {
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
        case .locked: return .locked
        case .offline: return .offline
        case .cancelled: return .cancelled
        case .reauthenticationRequired: return .network("Open OpenVault to sign in again.")
        default: return .network(mapped.localizedDescription)
        }
    }
}
