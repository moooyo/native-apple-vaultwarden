import Foundation
import VaultBase

/// Direct-network AutoFill engine for `OpenVaultAutoFill.appex`.
/// Queries `ciphers(ofType: .login)` directly (no `item_index` table) and commits writes online.
public actor AutoFillEngine {
    public nonisolated let database: VaultDatabase
    public nonisolated let keychain: KeychainStore
    private let device: DeviceMetadata
    private let allowLoopbackHTTPPort: Int?
    private let urlSessionConfiguration: URLSessionConfiguration?

    private var userKey: SymmetricCryptoKey?
    private var activeAccount: StoredAccount?
    private var cachedLoginItems: [VaultItemIndex]?
    private var equivalentMatcher = EquivalentDomainMatcher()
    private var recentUse: [String: Date] = [:]
    private var apiClient: BitwardenAPIClient?

    public init(
        database: VaultDatabase,
        keychain: KeychainStore,
        device: DeviceMetadata = DeviceMetadata(
            type: DeviceMetadata.DeviceType.iOS,
            identifier: UUID().uuidString.lowercased(),
            name: "OpenVault AutoFill"
        ),
        allowLoopbackHTTPPort: Int? = nil,
        urlSessionConfiguration: URLSessionConfiguration? = nil
    ) {
        self.database = database
        self.keychain = keychain
        self.device = device
        self.allowLoopbackHTTPPort = allowLoopbackHTTPPort
        self.urlSessionConfiguration = urlSessionConfiguration
    }

    isolated deinit {
        userKey?.erase()
        apiClient?.invalidateAndCancel()
    }

    // MARK: - Unlock, Lock & Memory Pressure

    public var isUnlocked: Bool { userKey != nil && activeAccount != nil }

    public func policy() async -> CorePolicySnapshot {
        (try? await database.loadPolicy()) ?? CorePolicySnapshot()
    }

    public func unlockWithBiometrics(reason: String = "Fill credentials with OpenVault") async throws {
        guard let account = try await database.loadAccount() else { throw AutoFillError.noAccount }
        let key: SymmetricCryptoKey
        do {
            key = try await keychain.unlockWithBiometrics(reason: reason)
        } catch SecurityBridgeError.userCancelled {
            throw AutoFillError.cancelled
        } catch {
            throw AutoFillError.locked
        }
        await installUnlocked(account: account, key: key)
    }

    public func lock() async {
        apiClient?.invalidateAndCancel()
        apiClient = nil
        userKey?.erase()
        userKey = nil
        activeAccount = nil
        cachedLoginItems = nil
        recentUse = [:]
        equivalentMatcher = EquivalentDomainMatcher()
        await database.closeConnection()
    }

    public func handleMemoryWarning() async {
        cachedLoginItems = nil
        PublicSuffixList.evictCache()
        PassphraseGenerator.evictCache()
        await database.closeConnection()
    }

    private func installUnlocked(account: StoredAccount, key: SymmetricCryptoKey) async {
        userKey?.erase()
        userKey = key
        activeAccount = account
        cachedLoginItems = nil
        apiClient?.invalidateAndCancel()
        apiClient = nil

        let local = (try? await database.loadLocalState()) ?? AccountLocalState()
        equivalentMatcher = EquivalentDomainMatcher(groups: local.equivalentDomains)
        recentUse = local.recentUse
    }

    // MARK: - Discovery & Search

    public func candidates(forDomains rawDomains: [String], kind: CredentialKind) async throws -> [CredentialCandidate] {
        let items = try await loadLoginItems()
        let normalizedQueries: [(raw: String, norm: NormalizedDomain)] = rawDomains.compactMap { raw in
            guard let norm = DomainNormalizer.normalizeURI(raw) else { return nil }
            return (raw, norm)
        }
        guard !normalizedQueries.isEmpty else { return [] }

        let rpQueries = kind == .passkey ? Set(rawDomains.compactMap(DomainNormalizer.normalizeRPID)) : []
        var results: [CredentialCandidate] = []
        for item in items where item.isActive {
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
                        equivalentDomains: equivalentMatcher
                    ) {
                        if m.isExactHost { best = m; break }
                        if best == nil { best = m }
                    }
                }
                guard let match = best else { continue }
                results.append(makeCandidate(item, kind: kind, matchedHost: match.host, isExact: match.isExactHost))

            case .passkey:
                for pk in item.passkeys where pk.hasValidPrivateKey && rpQueries.contains(pk.rpID) {
                    results.append(makePasskeyCandidate(item, passkey: pk, isExact: true))
                }
            }
        }
        return sortCandidates(results)
    }

    public func searchCandidates(
        query: String,
        kind: CredentialKind,
        rpID: String? = nil,
        limit: Int = 25
    ) async throws -> [CredentialCandidate] {
        let items = try await loadLoginItems()
        let tokens = query.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)
        let normalizedRP = rpID.flatMap(DomainNormalizer.normalizeRPID)

        var results: [CredentialCandidate] = []
        for item in items where item.isActive {
            if !tokens.isEmpty && !matchesSearch(item, tokens: tokens) { continue }
            switch kind {
            case .password:
                guard item.hasPassword else { continue }
                results.append(makeCandidate(item, kind: .password, matchedHost: item.domains.first, isExact: false))
            case .oneTimeCode:
                guard item.hasValidTOTP else { continue }
                results.append(makeCandidate(item, kind: .oneTimeCode, matchedHost: item.domains.first, isExact: false))
            case .passkey:
                for pk in item.passkeys where pk.hasValidPrivateKey {
                    if let normalizedRP, pk.rpID != normalizedRP { continue }
                    results.append(makePasskeyCandidate(item, passkey: pk, isExact: normalizedRP != nil))
                }
            }
        }
        return Array(sortCandidates(results).prefix(max(1, limit)))
    }

    // MARK: - Single-Row Decryption & Fill

    public func fillPassword(
        cipherID: String,
        expectedDomains: [String] = [],
        includeTOTP: Bool = false
    ) async throws -> FilledPasswordCredential {
        let (_, key) = try requireUnlocked()
        guard let raw = try await database.cipher(id: cipherID),
              raw.type == .login, raw.deletedDate == nil, raw.archivedDate == nil else {
            throw AutoFillError.itemNotFound
        }
        guard raw.reprompt == 0 else { throw AutoFillError.repromptRequired }

        let detail = try VaultCrypto.decryptCipher(raw, using: key)
        guard case .login(let login) = detail.body,
              let password = login.password, !password.isEmpty else {
            throw AutoFillError.invalidCredentialMaterial
        }

        if !expectedDomains.isEmpty {
            let indexedURIs = login.uris.compactMap(IndexedURI.from)
            let matched = expectedDomains.contains { rawDomain in
                guard let norm = DomainNormalizer.normalizeURI(rawDomain) else { return false }
                return AutoFillURIMatcher.bestMatch(
                    in: indexedURIs,
                    queryRaw: rawDomain,
                    queryNormalized: norm,
                    equivalentDomains: equivalentMatcher
                ) != nil
            }
            guard matched else { throw AutoFillError.domainMismatch }
        }

        var totpCode: String?
        if includeTOTP, let totpRaw = login.totp, let cfg = try? TOTP.parse(totpRaw) {
            totpCode = TOTP.code(for: cfg)
        }
        await recordRecentUse(cipherID: cipherID)
        return FilledPasswordCredential(
            cipherID: cipherID,
            username: login.username ?? "",
            password: password,
            totpCode: totpCode
        )
    }

    public func fillTOTP(cipherID: String, at date: Date = Date()) async throws -> FilledTOTPCredential {
        let (_, key) = try requireUnlocked()
        guard let raw = try await database.cipher(id: cipherID),
              raw.type == .login, raw.deletedDate == nil, raw.archivedDate == nil else {
            throw AutoFillError.itemNotFound
        }
        guard raw.reprompt == 0 else { throw AutoFillError.repromptRequired }
        guard let secret = try VaultCrypto.decryptLoginTOTP(raw, using: key),
              let cfg = try? TOTP.parse(secret) else {
            throw AutoFillError.invalidCredentialMaterial
        }
        await recordRecentUse(cipherID: cipherID)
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
        let (_, key) = try requireUnlocked()
        guard let normalizedRP = DomainNormalizer.normalizeRPID(rpID) else { throw AutoFillError.domainMismatch }
        guard let raw = try await database.cipher(id: cipherID),
              raw.type == .login, raw.deletedDate == nil, raw.archivedDate == nil else {
            throw AutoFillError.itemNotFound
        }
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
              let der = Base64URL.decode(keyVal) ?? Data(base64Encoded: keyVal),
              let credKey = try? CredentialKey(pkcs8Representation: der) else {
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

        await recordRecentUse(cipherID: cipherID)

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
                    group.addTask { try? await self.performUpdateCipherOnline(id: cipherID, request: req) }
                    group.addTask {
                        try? await Task.sleep(for: .milliseconds(1500))
                        return nil
                    }
                    let first = await group.next() ?? nil
                    group.cancelAll()
                    return first
                }
                if let updated {
                    try? await database.upsertCipher(updated)
                    cachedLoginItems = nil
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
        let (_, key) = try requireUnlocked()
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !password.isEmpty else { throw AutoFillError.invalidCredentialMaterial }

        let norm = DomainNormalizer.normalizeURI(domain)
        let uriString = domain.contains("://") ? domain : "https://\(norm?.host ?? domain)"

        if let existingID = existingCipherID,
           let existingRaw = try await database.cipher(id: existingID) {
            var detail = try VaultCrypto.decryptCipher(existingRaw, using: key)
            guard case .login(var login) = detail.body else { throw AutoFillError.itemNotFound }

            if let oldPassword = login.password, !oldPassword.isEmpty, oldPassword != password {
                detail.passwordHistory.insert(
                    PlaintextPasswordHistory(password: oldPassword, lastUsedDate: login.passwordRevisionDate ?? existingRaw.revisionDate),
                    at: 0
                )
                if detail.passwordHistory.count > 5 { detail.passwordHistory = Array(detail.passwordHistory.prefix(5)) }
                login.passwordRevisionDate = Date()
            }
            if !trimmedUser.isEmpty { login.username = trimmedUser }
            login.password = password
            if let norm, !login.uris.contains(where: { DomainNormalizer.normalizeURI($0.uri)?.host == norm.host }) {
                login.uris.append(PlaintextUri(uri: uriString))
            }
            detail.body = .login(login)

            let req = try VaultCrypto.encryptCipher(detail, existingCipherKey: existingRaw.key, lastKnownRevision: existingRaw.revision, using: key)
            let updated = try await performUpdateCipherOnline(id: existingID, request: req)
            try await database.upsertCipher(updated)
            cachedLoginItems = nil
            return updated.id
        }

        let itemTitle = title?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false ? title! : (norm?.host ?? domain)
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
        let created = try await performCreateCipherOnline(request: try VaultCrypto.encryptCipher(draft, using: key))
        try await database.upsertCipher(created)
        cachedLoginItems = nil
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
        let (_, key) = try requireUnlocked()
        guard let normalizedRP = DomainNormalizer.normalizeRPID(rpID) else { throw AutoFillError.domainMismatch }
        guard let algorithm = supportedAlgorithms.first(where: { COSEAlgorithm.supportedSigningAlgorithms.contains($0) }) else {
            throw AutoFillError.unsupportedAlgorithm
        }

        if !excludedCredentialIDs.isEmpty {
            let existing = try await candidates(forDomains: [normalizedRP], kind: .passkey)
            let excludedSet = Set(excludedCredentialIDs)
            if existing.contains(where: { $0.passkeyCredentialID.map(excludedSet.contains) == true }) {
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

        let newPasskey = PlaintextPasskey(
            credentialID: Base64URL.encode(regResult.credentialId),
            keyType: "public-key",
            keyAlgorithm: algorithm == .edDSA ? "EdDSA" : "ECDSA",
            keyCurve: algorithm == .edDSA ? "Ed25519" : "P-256",
            keyValue: regResult.credentialKey.pkcs8Representation.base64EncodedString(),
            rpID: normalizedRP,
            rpName: rpName,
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
            var detail = try VaultCrypto.decryptCipher(existingRaw, using: key)
            guard case .login(var login) = detail.body else { throw AutoFillError.itemNotFound }
            login.passkeys.append(newPasskey)
            detail.body = .login(login)
            let req = try VaultCrypto.encryptCipher(detail, existingCipherKey: existingRaw.key, lastKnownRevision: existingRaw.revision, using: key)
            let updated = try await performUpdateCipherOnline(id: targetID, request: req)
            try await database.upsertCipher(updated)
            cachedLoginItems = nil
            savedCipherID = updated.id
        } else {
            let draft = PlaintextCipher(
                body: .login(PlaintextLogin(
                    username: userName.isEmpty ? nil : userName,
                    uris: [PlaintextUri(uri: "https://\(normalizedRP)")],
                    passkeys: [newPasskey]
                )),
                name: (rpName?.isEmpty == false ? rpName! : normalizedRP),
                usesPerItemKey: true
            )
            let created = try await performCreateCipherOnline(request: try VaultCrypto.encryptCipher(draft, using: key))
            try await database.upsertCipher(created)
            cachedLoginItems = nil
            savedCipherID = created.id
        }

        return RegisteredPasskeyResult(
            cipherID: savedCipherID,
            credentialID: regResult.credentialId,
            attestationObject: regResult.attestationObject
        )
    }

    // MARK: - Internal Helpers

    private func requireUnlocked() throws -> (account: StoredAccount, key: SymmetricCryptoKey) {
        guard let account = activeAccount, let key = userKey, !key.isErased else { throw AutoFillError.locked }
        return (account, key)
    }

    private func loadLoginItems() async throws -> [VaultItemIndex] {
        if let cachedLoginItems { return cachedLoginItems }
        let (_, key) = try requireUnlocked()
        let logins = try await database.ciphers(ofType: .login)
        let built = try VaultCrypto.buildItemIndices(from: logins, using: key)
        cachedLoginItems = built
        return built
    }

    private func makeCandidate(_ item: VaultItemIndex, kind: CredentialKind, matchedHost: String?, isExact: Bool) -> CredentialCandidate {
        CredentialCandidate(
            cipherID: item.id, title: item.name, subtitle: item.subtitle, username: item.username,
            matchedHost: matchedHost, kind: kind, hasPassword: item.hasPassword, hasTOTP: item.hasValidTOTP,
            reprompt: item.reprompt, isExactMatch: isExact, favorite: item.favorite
        )
    }

    private func makePasskeyCandidate(_ item: VaultItemIndex, passkey pk: IndexedPasskey, isExact: Bool) -> CredentialCandidate {
        CredentialCandidate(
            cipherID: item.id, title: item.name, subtitle: pk.userName ?? pk.userDisplayName ?? item.subtitle,
            username: pk.userName ?? item.username, matchedHost: pk.rpID, kind: .passkey,
            hasPassword: item.hasPassword, hasTOTP: item.hasValidTOTP,
            passkeyCredentialID: pk.credentialID, passkeyRPID: pk.rpID,
            reprompt: item.reprompt, isExactMatch: isExact, favorite: item.favorite
        )
    }

    private func matchesSearch(_ item: VaultItemIndex, tokens: [String]) -> Bool {
        tokens.allSatisfy { token in item.searchTerms.contains { $0.contains(token) } }
    }

    private func sortCandidates(_ items: [CredentialCandidate]) -> [CredentialCandidate] {
        items.sorted { lhs, rhs in
            if lhs.isExactMatch != rhs.isExactMatch { return lhs.isExactMatch }
            if lhs.favorite != rhs.favorite { return lhs.favorite }
            let lt = recentUse[lhs.cipherID] ?? .distantPast
            let rt = recentUse[rhs.cipherID] ?? .distantPast
            if lt != rt { return lt > rt }
            return lhs.title.localizedCaseInsensitiveCompare(rhs.title) == .orderedAscending
        }
    }

    private func recordRecentUse(cipherID: String) async {
        let now = Date()
        recentUse[cipherID] = now
        _ = try? await database.mutateLocalState { $0.recentUse[cipherID] = now }
    }

    private func ensureAPIClient() async throws -> BitwardenAPIClient {
        if let apiClient { return apiClient }
        let (account, _) = try requireUnlocked()
        let client = try await BitwardenAPIClient.makeAuthenticated(
            account: account,
            database: database,
            keychain: keychain,
            device: device,
            allowLoopbackHTTPPort: allowLoopbackHTTPPort,
            urlSessionConfiguration: urlSessionConfiguration
        )
        self.apiClient = client
        return client
    }

    private func performCreateCipherOnline(request: CipherRequest) async throws -> CipherResponse {
        do { return try await (try await ensureAPIClient()).createCipher(request) }
        catch { throw mapNetworkError(error) }
    }

    private func performUpdateCipherOnline(id: String, request: CipherRequest) async throws -> CipherResponse {
        do { return try await (try await ensureAPIClient()).updateCipher(id: id, request: request) }
        catch { throw mapNetworkError(error) }
    }

    private func mapNetworkError(_ error: Error) -> AutoFillError {
        if let af = error as? AutoFillError { return af }
        switch VaultCoreError.map(error) {
        case .offline: return .offline
        case .cancelled: return .cancelled
        case .reauthenticationRequired: return .network("Open OpenVault to sign in again.")
        default: return .network(VaultCoreError.map(error).localizedDescription)
        }
    }
}
