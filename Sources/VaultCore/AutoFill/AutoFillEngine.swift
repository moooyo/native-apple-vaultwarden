import CryptoKit
import Foundation
import VaultBase

/// Direct-network AutoFill engine for `OpenVaultAutoFill.appex`.
///
/// - **Reads**: O(1) modality-filtered `item_index` scan + single-row E2EE decryption (`VaultCrypto`).
/// - **Interactive writes** (save/update password, register passkey, post-assertion `signCount` bump):
///   calls Vaultwarden REST API directly and updates GRDB `ciphers` + `item_index` atomically —
///   zero `offline-*` fake rows and zero outbox dead-lettering.
/// - **Headless Safari callbacks** (`SupportsConditionalPasskeyRegistration` & `SupportsCredentialUpdate`):
///   stages into the minimal write-only X25519 `HeadlessEventQueue` to be drained on next unlock.
public actor AutoFillEngine {
    public nonisolated let database: VaultDatabase
    public nonisolated let keychain: KeychainStore
    public nonisolated let tokenStore: any SessionTokenStoring
    public nonisolated let headlessQueue: HeadlessEventQueue
    public nonisolated let conditionalTickets: ConditionalPasskeyTicketStore
    private let device: DeviceMetadata
    private let allowLoopbackHTTPPort: Int?
    private let urlSessionConfiguration: URLSessionConfiguration?

    private var userKey: SymmetricCryptoKey?
    private var sealKey: SymmetricKey?
    private var activeAccount: StoredAccount?
    private var equivalentMatcher = EquivalentDomainMatcher()
    private var recentUse: [String: Date] = [:]
    private var apiClient: BitwardenAPIClient?
    private let authMiddleware = AuthMiddleware()
    private var epoch: UInt64 = 0

    public init(
        database: VaultDatabase,
        keychain: KeychainStore,
        tokenStore: (any SessionTokenStoring)? = nil,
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
        self.tokenStore = tokenStore ?? KeychainSessionTokenStore(keychain: keychain)
        self.headlessQueue = HeadlessEventQueue(keychain: keychain, database: database)
        self.conditionalTickets = ConditionalPasskeyTicketStore(keychain: keychain)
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

    public func storedAccount() async -> StoredAccount? {
        try? await database.loadAccount()
    }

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
        try await installUnlocked(account: account, key: key)
    }

    public func unlockWithPassword(_ password: String) async throws {
        guard !password.isEmpty else { throw AutoFillError.locked }
        guard let account = try await database.loadAccount() else { throw AutoFillError.noAccount }
        let (key, _): (SymmetricCryptoKey, String)
        do {
            (key, _) = try await VaultCrypto.unwrapUserKey(
                password: password,
                kdfSalt: account.effectiveKdfSalt,
                kdfConfig: account.kdfConfig,
                protectedUserKey: account.protectedUserKey,
                maximumMemoryKiB: KDF.extensionSafeMaximumMemoryKiB
            )
        } catch is CancellationError {
            throw AutoFillError.cancelled
        } catch {
            throw AutoFillError.locked
        }
        try await installUnlocked(account: account, key: key)
    }

    public func verifyMasterPassword(_ password: String) async throws -> Bool {
        guard let account = activeAccount, let key = userKey else { throw AutoFillError.locked }
        return try await VaultCrypto.verifyMasterPassword(
            password: password,
            kdfSalt: account.effectiveKdfSalt,
            kdfConfig: account.kdfConfig,
            protectedUserKey: account.protectedUserKey,
            expectedUserKey: key,
            maximumMemoryKiB: KDF.extensionSafeMaximumMemoryKiB
        )
    }

    public func lock() async {
        epoch &+= 1
        await authMiddleware.revoke()
        apiClient?.invalidateAndCancel()
        apiClient = nil
        userKey?.erase()
        userKey = nil
        sealKey = nil
        activeAccount = nil
        recentUse = [:]
        equivalentMatcher = EquivalentDomainMatcher()
        await database.closeConnection()
    }

    /// Reclaims RAM under iOS AutoFill extension memory warnings.
    public func handleMemoryWarning() async {
        PublicSuffixList.evictCache()
        PassphraseGenerator.evictCache()
        await database.closeConnection()
    }

    private func installUnlocked(account: StoredAccount, key: SymmetricCryptoKey) async throws {
        epoch &+= 1
        let targetEpoch = epoch
        userKey?.erase()
        userKey = key
        sealKey = try ItemIndexCodec.deriveSealKey(from: key)
        activeAccount = account
        apiClient?.invalidateAndCancel()
        apiClient = nil
        await authMiddleware.registerSession(epoch: targetEpoch)

        let local = (try? await database.loadLocalState()) ?? AccountLocalState()
        equivalentMatcher = EquivalentDomainMatcher(groups: local.equivalentDomains)
        recentUse = local.recentUse
    }

    // MARK: - Discovery & Search (Fixes iosapp:// & Passkey RP Pre-Slice Filtering!)

    public func candidates(forDomains rawDomains: [String], kind: CredentialKind) async throws -> [CredentialCandidate] {
        let items = try await openIndexedItems(kindMask: kindMask(for: kind))
        let normalizedQueries: [(raw: String, norm: NormalizedDomain)] = rawDomains.compactMap { raw in
            guard let norm = DomainNormalizer.normalizeURI(raw) else { return nil }
            return (raw, norm)
        }
        guard !normalizedQueries.isEmpty else { return [] }

        var results: [CredentialCandidate] = []
        for item in items where item.isActive && item.type == .login {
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
                results.append(
                    CredentialCandidate(
                        cipherID: item.id,
                        title: item.name,
                        subtitle: item.subtitle,
                        username: item.username,
                        matchedHost: match.host,
                        kind: kind,
                        hasPassword: item.hasPassword,
                        hasTOTP: item.hasValidTOTP,
                        reprompt: item.reprompt,
                        isExactMatch: match.isExactHost,
                        favorite: item.favorite
                    )
                )

            case .passkey:
                let rpQueries = Set(rawDomains.compactMap(DomainNormalizer.normalizeRPID))
                for pk in item.passkeys where pk.hasValidPrivateKey && rpQueries.contains(pk.rpID) {
                    results.append(
                        CredentialCandidate(
                            cipherID: item.id,
                            title: item.name,
                            subtitle: pk.userName ?? pk.userDisplayName ?? item.subtitle,
                            username: pk.userName ?? item.username,
                            matchedHost: pk.rpID,
                            kind: .passkey,
                            hasPassword: item.hasPassword,
                            hasTOTP: item.hasValidTOTP,
                            passkeyCredentialID: pk.credentialID,
                            passkeyRPID: pk.rpID,
                            reprompt: item.reprompt,
                            isExactMatch: true,
                            favorite: item.favorite
                        )
                    )
                }
            }
        }
        return sortCandidates(results)
    }

    /// Searches credentials across the vault. When `rpID` is supplied for `.passkey`,
    /// filters to `rpID` BEFORE applying `limit` so matching passkeys are never truncated away!
    public func searchCandidates(
        query: String,
        kind: CredentialKind,
        rpID: String? = nil,
        limit: Int = 25
    ) async throws -> [CredentialCandidate] {
        let items = try await openIndexedItems(kindMask: kindMask(for: kind))
        let tokens = query.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)
        let normalizedRP = rpID.flatMap(DomainNormalizer.normalizeRPID)

        var results: [CredentialCandidate] = []
        for item in items where item.isActive && item.type == .login {
            if !tokens.isEmpty && !matchesSearch(item, tokens: tokens) { continue }
            switch kind {
            case .password:
                guard item.hasPassword else { continue }
                results.append(
                    CredentialCandidate(
                        cipherID: item.id,
                        title: item.name,
                        subtitle: item.subtitle,
                        username: item.username,
                        matchedHost: item.domains.first,
                        kind: .password,
                        hasPassword: true,
                        hasTOTP: item.hasValidTOTP,
                        reprompt: item.reprompt,
                        favorite: item.favorite
                    )
                )
            case .oneTimeCode:
                guard item.hasValidTOTP else { continue }
                results.append(
                    CredentialCandidate(
                        cipherID: item.id,
                        title: item.name,
                        subtitle: item.subtitle,
                        username: item.username,
                        matchedHost: item.domains.first,
                        kind: .oneTimeCode,
                        hasPassword: item.hasPassword,
                        hasTOTP: true,
                        reprompt: item.reprompt,
                        favorite: item.favorite
                    )
                )
            case .passkey:
                for pk in item.passkeys where pk.hasValidPrivateKey {
                    if let normalizedRP, pk.rpID != normalizedRP { continue }
                    results.append(
                        CredentialCandidate(
                            cipherID: item.id,
                            title: item.name,
                            subtitle: pk.userName ?? pk.userDisplayName ?? item.subtitle,
                            username: pk.userName ?? item.username,
                            matchedHost: pk.rpID,
                            kind: .passkey,
                            hasPassword: item.hasPassword,
                            hasTOTP: item.hasValidTOTP,
                            passkeyCredentialID: pk.credentialID,
                            passkeyRPID: pk.rpID,
                            reprompt: item.reprompt,
                            favorite: item.favorite
                        )
                    )
                }
            }
        }
        return Array(sortCandidates(results).prefix(max(1, limit)))
    }

    // MARK: - Direct Fill (Password, TOTP, Passkey Assertion)

    public func fillPassword(
        cipherID: String,
        expectedDomains: [String] = [],
        includeTOTP: Bool = true,
        repromptPassword: String? = nil
    ) async throws -> FilledPasswordCredential {
        let (_, key) = try requireUnlocked()
        guard let raw = try await database.cipher(id: cipherID) else { throw AutoFillError.itemNotFound }
        try await enforceReprompt(raw.reprompt, password: repromptPassword)

        let detail = try VaultCrypto.decryptCipher(raw, using: key)
        guard case .login(let login) = detail.body,
              let password = login.password, !password.isEmpty else {
            throw AutoFillError.invalidCredentialMaterial
        }

        if !expectedDomains.isEmpty {
            let uris = login.uris.compactMap(IndexedURI.from)
            let matched = expectedDomains.contains { rawDomain in
                guard let norm = DomainNormalizer.normalizeURI(rawDomain) else { return false }
                return AutoFillURIMatcher.bestMatch(
                    in: uris,
                    queryRaw: rawDomain,
                    queryNormalized: norm,
                    equivalentDomains: equivalentMatcher
                ) != nil
            }
            guard matched else { throw AutoFillError.domainMismatch }
        }

        let totpCode: String? = includeTOTP ? login.totp.flatMap { try? TOTP.code(for: $0) } : nil
        await recordRecentUse(cipherID: cipherID)
        return FilledPasswordCredential(
            cipherID: cipherID,
            username: login.username ?? "",
            password: password,
            totpCode: totpCode
        )
    }

    public func fillTOTP(
        cipherID: String,
        repromptPassword: String? = nil,
        at date: Date = Date()
    ) async throws -> FilledTOTPCredential {
        let (_, key) = try requireUnlocked()
        guard let raw = try await database.cipher(id: cipherID) else { throw AutoFillError.itemNotFound }
        try await enforceReprompt(raw.reprompt, password: repromptPassword)

        guard let secret = try VaultCrypto.decryptLoginTOTP(raw, using: key),
              let cfg = try? TOTP.parse(secret) else {
            throw AutoFillError.invalidCredentialMaterial
        }
        let code = TOTP.code(for: cfg, at: date)
        let rem = TOTP.secondsRemaining(for: cfg, at: date)
        await recordRecentUse(cipherID: cipherID)
        return FilledTOTPCredential(cipherID: cipherID, code: code, remainingSeconds: rem)
    }

    /// Signs a WebAuthn passkey assertion and performs a best-effort direct online `signCount` update.
    public func assertPasskey(
        cipherID: String,
        credentialID: Data,
        rpID: String,
        clientDataHash: Data,
        repromptPassword: String? = nil
    ) async throws -> FilledPasskeyAssertion {
        let (_, key) = try requireUnlocked()
        guard let normalizedRP = DomainNormalizer.normalizeRPID(rpID) else { throw AutoFillError.domainMismatch }
        guard let raw = try await database.cipher(id: cipherID) else { throw AutoFillError.itemNotFound }
        try await enforceReprompt(raw.reprompt, password: repromptPassword)

        var detail = try VaultCrypto.decryptCipher(raw, using: key)
        guard case .login(var login) = detail.body else { throw AutoFillError.invalidCredentialMaterial }

        guard let pkIndex = login.passkeys.firstIndex(where: { pk in
            guard let cid = pk.credentialID, let decoded = CredentialIDCodec.decode(cid) else { return false }
            let pkRP = pk.rpID.flatMap(DomainNormalizer.normalizeRPID)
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
            result = try Fido2Authenticator.assert(
                AssertionRequest(
                    rpId: normalizedRP,
                    clientDataHash: clientDataHash,
                    credentialKey: credKey,
                    storedSignCount: storedCount,
                    userVerified: true,
                    backupEligible: true,
                    backupState: true
                )
            )
        } catch {
            throw AutoFillError.invalidCredentialMaterial
        }

        await recordRecentUse(cipherID: cipherID)

        // Best-effort direct online monotonic signCount update (non-fatal if offline).
        if result.signCount > storedCount {
            login.passkeys[pkIndex].counter = String(result.signCount)
            detail.body = .login(login)
            if let req = try? VaultCrypto.encryptCipher(
                detail,
                existingCipherKey: raw.key,
                lastKnownRevision: raw.revision,
                using: key
            ),
               let updated = try? await performUpdateCipherOnline(id: cipherID, request: req) {
                try? await commitLocalCipher(updated, using: key)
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

    // MARK: - Direct Online Writes (Save/Update Password & Register Passkey)

    /// Saves a new login or updates an existing login directly against Vaultwarden,
    /// preserving `passwordHistory` and `passwordRevisionDate` on updates.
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
                var history = detail.passwordHistory
                history.insert(
                    PlaintextPasswordHistory(password: oldPassword, lastUsedDate: login.passwordRevisionDate ?? existingRaw.revisionDate),
                    at: 0
                )
                if history.count > 5 { history = Array(history.prefix(5)) }
                detail.passwordHistory = history
                login.passwordRevisionDate = Date()
            }
            if !trimmedUser.isEmpty { login.username = trimmedUser }
            login.password = password
            if let norm, !login.uris.contains(where: { DomainNormalizer.normalizeURI($0.uri)?.host == norm.host }) {
                login.uris.append(PlaintextUri(uri: uriString))
            }
            detail.body = .login(login)

            let req = try VaultCrypto.encryptCipher(
                detail,
                existingCipherKey: existingRaw.key,
                lastKnownRevision: existingRaw.revision,
                using: key
            )
            let updated = try await performUpdateCipherOnline(id: existingID, request: req)
            try await commitLocalCipher(updated, using: key)
            return updated.id
        }

        let itemTitle = title?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
            ? title!
            : (norm?.host ?? domain)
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
        let req = try VaultCrypto.encryptCipher(draft, using: key)
        let created = try await performCreateCipherOnline(request: req)
        try await commitLocalCipher(created, using: key)
        return created.id
    }

    /// Registers a new WebAuthn passkey and commits it directly to Vaultwarden (attaching to
    /// an existing matching login if provided, or creating a new login cipher).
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
        guard let normalizedRP = DomainNormalizer.normalizeRPID(rpID) else {
            throw AutoFillError.domainMismatch
        }
        guard let algorithm = supportedAlgorithms.first(where: { COSEAlgorithm.supportedSigningAlgorithms.contains($0) }) else {
            throw AutoFillError.unsupportedAlgorithm
        }

        // Reject if an excluded credential already exists for this RP.
        if !excludedCredentialIDs.isEmpty {
            let existing = try await candidates(forDomains: [normalizedRP], kind: .passkey)
            let excludedSet = Set(excludedCredentialIDs)
            if existing.contains(where: { $0.passkeyCredentialID.map(excludedSet.contains) == true }) {
                throw AutoFillError.excludedCredentialMatch
            }
        }

        let credID = try SecureRandom.bytes(16)
        let regResult = try Fido2Authenticator.register(
            RegistrationRequest(
                rpId: normalizedRP,
                clientDataHash: clientDataHash,
                credentialId: credID,
                algorithm: algorithm,
                userVerified: true,
                backupEligible: true,
                backupState: true
            )
        )

        let credIDString = Base64URL.encode(regResult.credentialId)
        let pkcs8Base64 = regResult.credentialKey.pkcs8Representation.base64EncodedString()
        let keyAlgorithm = algorithm == .edDSA ? "EdDSA" : "ECDSA"
        let keyCurve = algorithm == .edDSA ? "Ed25519" : "P-256"

        let newPasskey = PlaintextPasskey(
            credentialID: credIDString,
            keyType: "public-key",
            keyAlgorithm: keyAlgorithm,
            keyCurve: keyCurve,
            keyValue: pkcs8Base64,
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
            let req = try VaultCrypto.encryptCipher(
                detail,
                existingCipherKey: existingRaw.key,
                lastKnownRevision: existingRaw.revision,
                using: key
            )
            let updated = try await performUpdateCipherOnline(id: targetID, request: req)
            try await commitLocalCipher(updated, using: key)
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
            let req = try VaultCrypto.encryptCipher(draft, using: key)
            let created = try await performCreateCipherOnline(request: req)
            try await commitLocalCipher(created, using: key)
            savedCipherID = created.id
        }

        return RegisteredPasskeyResult(
            cipherID: savedCipherID,
            credentialID: regResult.credentialId,
            attestationObject: regResult.attestationObject
        )
    }

    // MARK: - Minimal Headless Safari Callbacks (No UI / No Biometrics Required)

    /// Issues a 180s conditional passkey upgrade ticket right after a biometric password fill
    /// (supports equivalent domains cleanly).
    public func issueConditionalPasskeyTicketIfEligible(
        cipherID: String,
        domain: String,
        username: String
    ) async {
        let currentPolicy = await policy()
        guard currentPolicy.conditionalPasskeyUpgradeEnabled else { return }
        guard let item = try? await openIndexedItem(cipherID: cipherID),
              item.isActive,
              item.reprompt == 0,
              let norm = DomainNormalizer.normalizeDomain(domain),
              AutoFillURIMatcher.bestMatch(
                in: item.uris,
                queryRaw: domain,
                queryNormalized: norm,
                equivalentDomains: equivalentMatcher
              ) != nil else {
            return
        }
        let existingCredIDs = item.passkeys.map(\.credentialID)
        _ = try? await conditionalTickets.issue(
            cipherID: cipherID,
            domain: domain,
            username: username,
            existingCredentialIDs: existingCredIDs
        )
    }

    /// Handles Safari's headless `SupportsConditionalPasskeyRegistration` callback while locked
    /// by validating the single-use ticket and enqueueing into the write-only X25519 `HeadlessEventQueue`.
    public func registerConditionalPasskeyHeadless(
        rpID: String,
        rpName: String?,
        userHandle: Data,
        userName: String,
        userDisplayName: String?,
        clientDataHash: Data,
        excludedCredentialIDs: [Data] = []
    ) async throws -> RegisteredPasskeyResult {
        let currentPolicy = await policy()
        guard currentPolicy.conditionalPasskeyUpgradeEnabled else { throw AutoFillError.locked }
        guard let normalizedRP = DomainNormalizer.normalizeRPID(rpID) else { throw AutoFillError.domainMismatch }

        let consumption = await conditionalTickets.claimMatching(
            rpID: normalizedRP,
            userName: userName,
            excludedCredentialIDs: excludedCredentialIDs
        )
        let ticket: ConditionalPasskeyUpgradeTicket
        switch consumption {
        case .matched(let matched): ticket = matched
        case .matchedExcludedCredential: throw AutoFillError.excludedCredentialMatch
        case .rejected: throw AutoFillError.locked
        }

        do {
            let credID = try SecureRandom.bytes(16)
            let regResult = try Fido2Authenticator.register(
                RegistrationRequest(
                    rpId: normalizedRP,
                    clientDataHash: clientDataHash,
                    credentialId: credID,
                    algorithm: .es256,
                    userVerified: false,
                    backupEligible: true,
                    backupState: true
                )
            )
            let upgrade = HeadlessPasskeyUpgrade(
                cipherID: ticket.cipherID,
                rpID: normalizedRP,
                rpName: rpName,
                credentialIDBase64URL: Base64URL.encode(regResult.credentialId),
                userHandleBase64: userHandle.base64EncodedString(),
                userName: userName,
                userDisplayName: userDisplayName ?? userName,
                pkcs8PrivateKeyBase64: regResult.credentialKey.pkcs8Representation.base64EncodedString(),
                isDiscoverable: true,
                creationDate: Date()
            )
            try await headlessQueue.enqueue(.conditionalPasskeyUpgrade(upgrade))
            return RegisteredPasskeyResult(
                cipherID: ticket.cipherID,
                credentialID: regResult.credentialId,
                attestationObject: regResult.attestationObject
            )
        } catch {
            await conditionalTickets.restore(ticket)
            throw error
        }
    }

    /// Handles Safari's headless `ASCredentialUpdater` relying-party reports without requiring unlock.
    public func enqueueCredentialUpdateReport(_ report: HeadlessCredentialUpdate) async throws {
        try await headlessQueue.enqueue(.credentialUpdate(report))
    }

    // MARK: - Text-to-Insert (Localized Field Labels)

    public func textInsertItems(query: String = "", limit: Int = 40) async throws -> [TextInsertableItemSummary] {
        let items = try await openIndexedItems(kindMask: VaultItemKindFlags.textInsert)
        let tokens = query.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)

        return items
            .filter { $0.isActive && $0.reprompt == 0 && (tokens.isEmpty || matchesSearch($0, tokens: tokens)) }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
            .prefix(max(1, limit))
            .map {
                TextInsertableItemSummary(
                    id: $0.id,
                    type: $0.type,
                    title: $0.name,
                    subtitle: $0.subtitle,
                    matchedHost: $0.domains.first
                )
            }
    }

    public func textInsertFields(cipherID: String, at date: Date = Date()) async throws -> [TextInsertableField] {
        let (_, key) = try requireUnlocked()
        guard let raw = try await database.cipher(id: cipherID) else { throw AutoFillError.itemNotFound }
        guard raw.reprompt == 0 else { throw AutoFillError.repromptRequired }
        let detail = try VaultCrypto.decryptCipher(raw, using: key)
        return Self.extractTextInsertFields(from: detail, at: date)
    }

    static func extractTextInsertFields(from detail: PlaintextCipher, at date: Date) -> [TextInsertableField] {
        var fields: [TextInsertableField] = []
        func add(_ id: String, _ label: String, _ value: String?, display: String? = nil, sensitive: Bool = false) {
            guard let raw = value, !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
            fields.append(TextInsertableField(id: id, label: label, value: raw, displayValue: display, isSensitive: sensitive))
        }

        switch detail.body {
        case .login(let login):
            add("login.username", String(localized: "Username"), login.username)
            add("login.password", String(localized: "Password"), login.password, sensitive: true)
            if let totp = login.totp, let code = try? TOTP.code(for: totp, at: date) {
                add("login.totp", String(localized: "Verification Code"), code, display: code)
            }
            for (idx, u) in login.uris.enumerated() {
                let lbl = idx == 0 ? String(localized: "Website") : String(localized: "Website \(idx + 1)")
                add("login.uri.\(idx)", lbl, u.uri)
            }

        case .card(let card):
            add("card.holder", String(localized: "Cardholder Name"), card.cardholderName)
            if let num = card.number?.trimmingCharacters(in: .whitespacesAndNewlines), !num.isEmpty {
                let digits = num.filter(\.isNumber)
                let masked = digits.count >= 4 ? "•••• \(digits.suffix(4))" : "••••••••"
                add("card.number", String(localized: "Card Number"), num, display: masked, sensitive: true)
            }
            let m = card.expMonth?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let y = card.expYear?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if !m.isEmpty && !y.isEmpty {
                let pm = m.count == 1 ? "0\(m)" : m
                let sy = y.count == 4 ? String(y.suffix(2)) : y
                add("card.exp", String(localized: "Expiration"), "\(pm)/\(sy)")
            }
            add("card.code", String(localized: "Security Code"), card.code, sensitive: true)

        case .identity(let id):
            let fullName = [id.firstName, id.middleName, id.lastName]
                .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .joined(separator: " ")
            add("id.fullName", String(localized: "Full Name"), fullName)
            add("id.email", String(localized: "Email"), id.email)
            add("id.phone", String(localized: "Phone"), id.phone)
            add("id.username", String(localized: "Username"), id.username)
            add("id.company", String(localized: "Company"), id.company)
            let addr = [id.address1, id.address2, id.address3, id.city, id.state, id.postalCode, id.country]
                .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            if addr.count > 1 {
                add("id.fullAddress", String(localized: "Full Address"), addr.joined(separator: ", "))
            }
            add("id.address1", String(localized: "Address 1"), id.address1)
            add("id.city", String(localized: "City"), id.city)
            add("id.state", String(localized: "State / Province"), id.state)
            add("id.postalCode", String(localized: "Postal Code"), id.postalCode)
            add("id.country", String(localized: "Country"), id.country)
            add("id.ssn", String(localized: "Social Security Number"), id.ssn, sensitive: true)
            add("id.passport", String(localized: "Passport Number"), id.passportNumber, sensitive: true)
            add("id.license", String(localized: "License Number"), id.licenseNumber, sensitive: true)

        case .secureNote:
            break

        case .sshKey:
            return []
        }

        if let notes = detail.notes, !notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let preview = notes.count > 40 ? String(notes.prefix(40)) + "…" : notes
            add(
                "notes",
                String(localized: "Notes"),
                notes,
                display: detail.type == .secureNote ? "••••••••" : preview,
                sensitive: detail.type == .secureNote
            )
        }

        for (idx, f) in detail.fields.enumerated() {
            guard let val = f.value, !val.isEmpty else { continue }
            let trimmedName = f.name?.trimmingCharacters(in: .whitespacesAndNewlines)
            let lbl = (trimmedName?.isEmpty == false) ? trimmedName! : String(localized: "Custom Field \(idx + 1)")
            add("field.\(idx)", lbl, val, sensitive: f.type == .hidden)
        }
        return fields
    }

    // MARK: - Internal Helpers

    private func requireUnlocked() throws -> (StoredAccount, SymmetricCryptoKey) {
        guard let acct = activeAccount, let key = userKey, !key.isErased else {
            throw AutoFillError.locked
        }
        return (acct, key)
    }

    private func enforceReprompt(_ reprompt: Int, password: String?) async throws {
        guard reprompt != 0 else { return }
        guard let password, !password.isEmpty else { throw AutoFillError.repromptRequired }
        let ok = try await verifyMasterPassword(password)
        guard ok else { throw AutoFillError.repromptRequired }
    }

    private func openIndexedItems(kindMask: Int) async throws -> [VaultItemIndex] {
        guard let sealKey else { throw AutoFillError.locked }
        let rows = try await database.itemIndexRows(matchingKindMask: kindMask)
        return rows.compactMap { ItemIndexCodec.open($0, using: sealKey) }
    }

    private func openIndexedItem(cipherID: String) async throws -> VaultItemIndex? {
        guard let sealKey else { throw AutoFillError.locked }
        guard let row = try await database.itemIndexRow(cipherID: cipherID) else { return nil }
        return ItemIndexCodec.open(row, using: sealKey)
    }

    private func kindMask(for kind: CredentialKind) -> Int {
        switch kind {
        case .password: return VaultItemKindFlags.password
        case .oneTimeCode: return VaultItemKindFlags.totp
        case .passkey: return VaultItemKindFlags.passkey
        }
    }

    private func matchesSearch(_ item: VaultItemIndex, tokens: [String]) -> Bool {
        tokens.allSatisfy { token in
            item.searchTerms.contains { $0.contains(token) }
        }
    }

    private func sortCandidates(_ items: [CredentialCandidate]) -> [CredentialCandidate] {
        items.sorted { a, b in
            if a.isExactMatch != b.isExactMatch { return a.isExactMatch }
            if a.favorite != b.favorite { return a.favorite }
            let ra = recentUse[a.cipherID] ?? .distantPast
            let rb = recentUse[b.cipherID] ?? .distantPast
            if ra != rb { return ra > rb }
            return a.title.localizedCaseInsensitiveCompare(b.title) == .orderedAscending
        }
    }

    private func recordRecentUse(cipherID: String) async {
        let now = Date()
        recentUse[cipherID] = now
        _ = try? await database.mutateLocalState { $0.recentUse[cipherID] = now }
    }

    private func commitLocalCipher(_ cipher: CipherResponse, using key: SymmetricCryptoKey) async throws {
        guard let sealKey else { throw AutoFillError.locked }
        let index = try VaultCrypto.buildItemIndex(from: cipher, using: key)
        let row = try index.map { try ItemIndexCodec.seal($0, using: sealKey) }
        try await database.upsertCipher(cipher, indexRow: row)
    }

    private func getAPIClient() async throws -> BitwardenAPIClient {
        if let existing = apiClient { return existing }
        guard let account = activeAccount, let baseURL = URL(string: account.serverURL) else {
            throw AutoFillError.noAccount
        }
        let secrets = try? await tokenStore.homelabSecrets()
        let env = try ServerEnvironment(
            baseURL: baseURL,
            identityURL: account.identityURL.flatMap(URL.init(string:)),
            apiURL: account.apiURL.flatMap(URL.init(string:)),
            allowLoopbackHTTPPort: allowLoopbackHTTPPort,
            customHeaders: secrets?.customHeaders ?? [:]
        )
        let client = BitwardenAPIClient(
            environment: env,
            transport: HTTPTransport(environment: env, baseConfiguration: urlSessionConfiguration),
            authMiddleware: authMiddleware,
            refreshHandler: { [weak self] reqEpoch in
                guard let self else { throw NetworkingError.accessTokenUnavailable }
                return try await self.refreshTokenForAutoFill(expectedEpoch: reqEpoch)
            }
        )
        apiClient = client
        return client
    }

    private func refreshTokenForAutoFill(expectedEpoch: UInt64) async throws -> AccessGrant {
        guard epoch == expectedEpoch, let account = activeAccount else {
            throw NetworkingError.accessTokenUnavailable
        }
        guard let storedRefresh = try await tokenStore.refreshToken(sessionID: account.sessionID) else {
            throw NetworkingError.unauthorized(message: "Session expired.")
        }
        let client = try await getAPIClient()
        let response = try await client.refreshToken(storedRefresh, device: device)
        guard epoch == expectedEpoch else { throw NetworkingError.accessTokenUnavailable }
        if let newRefresh = response.refreshToken, !newRefresh.isEmpty, newRefresh != storedRefresh {
            _ = try? await tokenStore.rotateRefreshToken(newRefresh, sessionID: account.sessionID, expectedToken: storedRefresh)
        }
        return AccessGrant(token: response.accessToken, expiresIn: TimeInterval(response.expiresIn))
    }

    private func performCreateCipherOnline(request: CipherRequest) async throws -> CipherResponse {
        let client = try await getAPIClient()
        do {
            return try await client.createCipher(request, epoch: epoch)
        } catch NetworkingError.offline {
            throw AutoFillError.offline
        } catch NetworkingError.cancelled {
            throw AutoFillError.cancelled
        } catch {
            throw AutoFillError.network(VaultCoreError.map(error).localizedDescription)
        }
    }

    private func performUpdateCipherOnline(id: String, request: CipherRequest) async throws -> CipherResponse {
        let client = try await getAPIClient()
        do {
            return try await client.updateCipher(id: id, request: request, epoch: epoch)
        } catch NetworkingError.offline {
            throw AutoFillError.offline
        } catch NetworkingError.cancelled {
            throw AutoFillError.cancelled
        } catch {
            throw AutoFillError.network(VaultCoreError.map(error).localizedDescription)
        }
    }
}
