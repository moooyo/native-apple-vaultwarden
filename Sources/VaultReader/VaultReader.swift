import Foundation
import VaultCrypto
import VaultFido2
import VaultGenerators
import VaultKeyring
import VaultProtocol
import VaultSecurityBridge
import VaultStorage

/// Least-privilege, read-only AutoFill facade designed for the strict iOS/macOS
/// AutoFill credential provider extension memory budget (<120 MB).
///
/// Architectural guarantees:
/// - Opens and queries `VaultDatabase` strictly read-only (never takes SQLite write locks).
/// - Validates `LockFreeAutoFillLease` on unlock (before and after biometrics) and before every
///   credential operation without any background timer or App Group `flock`.
/// - Performs O(1) blind-indexed discovery across arbitrarily large vaults (zero 200-item cap).
/// - Decrypts only display metadata during listing and search; passwords, TOTP seeds, and FIDO2
///   private keys are decrypted strictly just-in-time for a single chosen credential.
/// - Merges un-drained `PasskeyRegistrationHandoff` entries into discovery, search, direct
///   assertion, and complete `excludeCredentials` checks.
public actor VaultReader {
    private static let searchBatchSize = 200
    private static let maximumSearchLimit = 500
    private static let recentLookupLimit = 100

    private let database: VaultDatabase
    private let keyring: VaultKeyring
    private let keychain: KeychainBridge
    private let lease: LockFreeAutoFillLease
    private let passkeyHandoff: PasskeyRegistrationHandoff
    private let passwordSaveHandoff: PasswordSaveHandoff?

    private var unlockedLease: AutoFillLeaseRecord?

    /// Creates a `VaultReader` over an existing (ideally `.readOnly`) `VaultDatabase`.
    public init(
        database: VaultDatabase,
        keyring: VaultKeyring = VaultKeyring(),
        keychain: KeychainBridge,
        lease: LockFreeAutoFillLease,
        passkeyHandoff: PasskeyRegistrationHandoff,
        passwordSaveHandoff: PasswordSaveHandoff? = nil
    ) {
        self.database = database
        self.keyring = keyring
        self.keychain = keychain
        self.lease = lease
        self.passkeyHandoff = passkeyHandoff
        self.passwordSaveHandoff = passwordSaveHandoff
    }

    /// Opens the SQLCipher database at `databaseURL` strictly in `.readOnly` mode and
    /// initializes a `VaultReader` around it.
    public init(
        databaseURL: URL,
        passphrase: Data,
        keyring: VaultKeyring = VaultKeyring(),
        keychain: KeychainBridge,
        lease: LockFreeAutoFillLease,
        passkeyHandoff: PasskeyRegistrationHandoff,
        passwordSaveHandoff: PasswordSaveHandoff? = nil
    ) throws {
        let db: VaultDatabase
        do {
            db = try VaultDatabase(databaseURL: databaseURL, passphrase: passphrase, mode: .readOnly)
        } catch {
            throw Self.mapStorageError(error)
        }
        self.init(
            database: db,
            keyring: keyring,
            keychain: keychain,
            lease: lease,
            passkeyHandoff: passkeyHandoff,
            passwordSaveHandoff: passwordSaveHandoff
        )
    }

    /// Account identifier of the currently unlocked session, if any.
    public var activeAccountID: String? {
        unlockedLease?.accountID
    }

    /// Returns `true` when an account session is unlocked in both `VaultReader` and `VaultKeyring`.
    public var isUnlocked: Bool {
        get async {
            guard let activeLease = unlockedLease else { return false }
            return await keyring.isUnlocked(accountID: activeLease.accountID)
        }
    }

    // MARK: - Unlock & Lock-Free Lease Validation

    /// Validates the active cross-process AutoFill lease, unwraps the account's `UserKey` via
    /// biometrics, re-validates the lease to close cross-process account-switch/lock races,
    /// unlocks `VaultKeyring`, and installs any enabled organization keys from the read-only DB.
    ///
    /// - Parameter reason: Localized biometric prompt reason shown to the user.
    /// - Returns: The unlocked account identifier.
    @discardableResult
    public func unlockWithBiometrics(reason: String) async throws -> String {
        let initialLease = try await validateLeaseOrFail(expectedAccountID: nil, expectedSessionID: nil)

        let userKey: SymmetricCryptoKey
        do {
            userKey = try await keychain.unlockWithBiometrics(
                reason: reason,
                accountID: initialLease.accountID
            )
        } catch let bridgeError as SecurityBridgeError {
            throw Self.mapBiometricError(bridgeError)
        } catch {
            throw VaultReaderError.biometricUnavailable
        }
        defer { userKey.erase() }

        // Re-validate lease after the interactive biometric prompt to fence against
        // cross-process lock, sign-out, expiry, or account switch during user interaction.
        let confirmedLease = try await validateLeaseOrFail(
            expectedAccountID: initialLease.accountID,
            expectedSessionID: initialLease.sessionID
        )

        let accountRow: AccountRow?
        let organizationRows: [OrganizationRow]
        do {
            accountRow = try await database.account(id: confirmedLease.accountID)
            organizationRows = try await database.organizations(accountID: confirmedLease.accountID)
        } catch {
            throw Self.mapStorageError(error)
        }

        await keyring.lockAll()
        unlockedLease = nil

        do {
            _ = try await keyring.unlock(
                accountID: confirmedLease.accountID,
                userKey: userKey
            )
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }

        await installOrganizationKeysBestEffort(
            accountID: confirmedLease.accountID,
            accountRow: accountRow,
            organizationRows: organizationRows
        )

        unlockedLease = confirmedLease
        return confirmedLease.accountID
    }

    /// Immediately wipes all in-memory key material in `VaultKeyring` and clears active session state.
    public func lock() async {
        unlockedLease = nil
        await keyring.lockAll()
    }

    // MARK: - O(1) Blind-Indexed Discovery & Manual Picker Search

    /// Discovers AutoFill credential candidates across an ordered list of service identifiers
    /// (lower index = more specific, e.g. `["m.example.com", "example.com"]`), deduplicating
    /// hits while preserving specificity priority. When `domains` is empty, returns recent
    /// credentials matching `kind` per Apple's `ASCredentialProviderViewController` contract.
    public func candidates(
        forDomains domains: [String],
        kind: CredentialCandidateKind? = nil
    ) async throws -> [CredentialCandidate] {
        let cleaned = domains
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        if cleaned.isEmpty {
            let recent = try await searchCandidates(query: "", limit: 50)
            guard let kind else { return recent }
            return recent.filter { $0.kind == kind }
        }

        if cleaned.count == 1 {
            return try await candidates(forDomain: cleaned[0], kind: kind)
        }

        var merged: [CredentialCandidate] = []
        var seenKeys = Set<String>()
        for domain in cleaned {
            let list = try await candidates(forDomain: domain, kind: kind)
            for candidate in list {
                let dedupKey: String
                if candidate.kind == .passkey, let credID = candidate.credentialID {
                    dedupKey = "passkey:\(Base64URL.encode(credID))"
                } else {
                    dedupKey = "\(candidate.kind.rawValue):\(candidate.cipherID)"
                }
                if seenKeys.insert(dedupKey).inserted {
                    merged.append(candidate)
                }
            }
        }
        return merged
    }

    /// Discovers AutoFill credential candidates for `domain` using O(1) blind-indexed SQLCipher
    /// lookups (no 200-item cap) and merges un-drained passkeys from `PasskeyRegistrationHandoff`.
    ///
    /// Only display metadata is decrypted; passwords, TOTP seeds, and FIDO2 private keys are
    /// never decrypted during listing.
    public func candidates(
        forDomain domain: String,
        kind: CredentialCandidateKind? = nil
    ) async throws -> [CredentialCandidate] {
        let session = try await requireActiveSession()
        let accountID = session.accountID

        let recentRanks = await recentCipherRanks(accountID: accountID)
        let wantPassword = (kind == nil || kind == .password)
        let wantOTP = (kind == nil || kind == .oneTimeCode)
        let wantPasskey = (kind == nil || kind == .passkey)

        var ranked: [RankedCandidate] = []

        // 1. O(1) blind-indexed password and one-time code discovery (including `.regex` URI rules).
        if (wantPassword || wantOTP), let normalized = BlindIndex.normalizeDomain(domain) {
            let domainTokens = try await computeBlindTokens(
                accountID: accountID,
                scope: .domain,
                values: [normalized.host]
            )
            let etldTokens = try await computeBlindTokens(
                accountID: accountID,
                scope: .etldPlusOne,
                values: [normalized.registrableDomain]
            )
            let regexTokens = try await computeBlindTokens(
                accountID: accountID,
                scope: .regexURI,
                values: [BlindIndex.regexSentinelValue]
            )

            let exactRows: [CipherRow]
            let registrableRows: [CipherRow]
            let regexRows: [CipherRow]
            do {
                exactRows = try await database.ciphersMatchingBlindTokens(
                    accountID: accountID,
                    scope: .domain,
                    tokenHashes: domainTokens,
                    scopeFilter: .active
                )
                registrableRows = try await database.ciphersMatchingBlindTokens(
                    accountID: accountID,
                    scope: .etldPlusOne,
                    tokenHashes: etldTokens,
                    scopeFilter: .active
                )
                regexRows = try await database.ciphersMatchingBlindTokens(
                    accountID: accountID,
                    scope: .regexURI,
                    tokenHashes: regexTokens,
                    scopeFilter: .active
                )
            } catch {
                throw Self.mapStorageError(error)
            }

            var seenRowIDs = Set<String>()
            var matchedRows: [CipherRow] = []
            matchedRows.reserveCapacity(exactRows.count + registrableRows.count + min(regexRows.count, 200))
            for row in exactRows where row.type == CipherType.login.rawValue {
                if seenRowIDs.insert(row.id).inserted {
                    matchedRows.append(row)
                }
            }
            for row in registrableRows where row.type == CipherType.login.rawValue {
                if seenRowIDs.insert(row.id).inserted {
                    matchedRows.append(row)
                }
            }
            for row in regexRows.prefix(200) where row.type == CipherType.login.rawValue {
                if seenRowIDs.insert(row.id).inserted {
                    matchedRows.append(row)
                }
            }

            var emittedPasswordCipherIDs = Set<String>()

            for row in matchedRows {
                guard let metadata = await extractLoginDisplayMetadata(row: row, accountID: accountID) else {
                    continue
                }
                guard let uriMatch = Self.bestMatchingURI(
                    in: metadata.uris,
                    queryRaw: domain,
                    queryNormalized: normalized
                ) else {
                    continue
                }

                let recentRank = recentRanks[row.id]
                let isRecent = recentRank != nil
                let fallbackUser = Self.effectiveUser(username: metadata.username, title: metadata.title)

                if wantPassword && metadata.hasPassword {
                    emittedPasswordCipherIDs.insert(row.id)
                    let recordID = CredentialRecordIdentifier.encode(
                        accountID: accountID,
                        cipherID: row.id,
                        kind: .password,
                        serviceIdentifier: uriMatch.host,
                        user: fallbackUser
                    )
                    ranked.append(
                        RankedCandidate(
                            candidate: CredentialCandidate(
                                id: recordID,
                                cipherID: row.id,
                                accountID: accountID,
                                kind: .password,
                                title: metadata.title,
                                username: metadata.username,
                                domain: uriMatch.host,
                                rpID: nil,
                                credentialID: nil,
                                hasTOTP: metadata.hasTOTP,
                                isPendingHandoff: false,
                                recentlyUsed: isRecent,
                                isExactDomainMatch: uriMatch.isExactHost
                            ),
                            isExactMatch: uriMatch.isExactHost,
                            recentRank: recentRank
                        )
                    )
                }

                if wantOTP && metadata.hasTOTP {
                    let recordID = CredentialRecordIdentifier.encode(
                        accountID: accountID,
                        cipherID: row.id,
                        kind: .oneTimeCode,
                        serviceIdentifier: uriMatch.host,
                        user: fallbackUser
                    )
                    ranked.append(
                        RankedCandidate(
                            candidate: CredentialCandidate(
                                id: recordID,
                                cipherID: row.id,
                                accountID: accountID,
                                kind: .oneTimeCode,
                                title: metadata.title,
                                username: metadata.username,
                                domain: uriMatch.host,
                                rpID: nil,
                                credentialID: nil,
                                hasTOTP: true,
                                isPendingHandoff: false,
                                recentlyUsed: isRecent,
                                isExactDomainMatch: uriMatch.isExactHost
                            ),
                            isExactMatch: uriMatch.isExactHost,
                            recentRank: recentRank
                        )
                    )
                }
            }

            // Merge un-drained confirmed password saves so newly saved logins appear immediately
            // in AutoFill before the host app drains them into SQLCipher.
            if wantPassword {
                let pendingPasswords = await loadConfirmedPasswordSaves(accountID: accountID)
                var seenPendingKeys = Set<String>()
                for staged in pendingPasswords.reversed() {
                    guard let stagedNorm = BlindIndex.normalizeDomain(staged.serviceIdentifier),
                          stagedNorm.host == normalized.host
                            || stagedNorm.registrableDomain == normalized.registrableDomain else {
                        continue
                    }
                    let backingID = staged.targetCipherID ?? staged.id
                    if staged.targetCipherID != nil && emittedPasswordCipherIDs.contains(backingID) {
                        // Already represented by an emitted DB password row; fillPassword serves the newer staged password.
                        continue
                    }
                    let dedupKey = "\(backingID)|\(staged.username)"
                    guard seenPendingKeys.insert(dedupKey).inserted else { continue }
                    let effectiveUser = Self.effectiveUser(username: staged.username, title: staged.title)
                    let recordID = CredentialRecordIdentifier.encode(
                        accountID: accountID,
                        cipherID: backingID,
                        kind: .password,
                        serviceIdentifier: stagedNorm.host,
                        user: effectiveUser
                    )
                    let isExact = stagedNorm.host == normalized.host
                    ranked.append(
                        RankedCandidate(
                            candidate: CredentialCandidate(
                                id: recordID,
                                cipherID: backingID,
                                accountID: accountID,
                                kind: .password,
                                title: staged.title.isEmpty ? stagedNorm.host : staged.title,
                                username: staged.username.isEmpty ? nil : staged.username,
                                domain: stagedNorm.host,
                                rpID: nil,
                                credentialID: nil,
                                hasTOTP: false,
                                isPendingHandoff: true,
                                recentlyUsed: true,
                                isExactDomainMatch: isExact
                            ),
                            isExactMatch: isExact,
                            recentRank: 0
                        )
                    )
                }
            }
        }

        // 2. O(1) blind-indexed passkey discovery + un-drained handoff merge.
        // Walk all intermediate parent domains up to the registrable domain (eTLD+1)
        // so 4+ label origins like `login.corp.example.com` match `corp.example.com`.
        if wantPasskey, let normalizedRPID = BlindIndex.normalizeRPID(domain) {
            var queriedRPIDs = [normalizedRPID]
            if let normalizedDomain = BlindIndex.normalizeDomain(normalizedRPID),
               normalizedDomain.registrableDomain != normalizedRPID,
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

            let rpTokens = try await computeBlindTokens(
                accountID: accountID,
                scope: .rpID,
                values: queriedRPIDs
            )

            let passkeyRows: [CipherRow]
            do {
                passkeyRows = try await database.ciphersMatchingBlindTokens(
                    accountID: accountID,
                    scope: .rpID,
                    tokenHashes: rpTokens,
                    scopeFilter: .active
                )
            } catch {
                throw Self.mapStorageError(error)
            }

            var seenCredentialIDs = Set<Data>()

            for row in passkeyRows where row.type == CipherType.login.rawValue {
                guard let metadata = await extractLoginDisplayMetadata(row: row, accountID: accountID) else {
                    continue
                }
                let recentRank = recentRanks[row.id]
                let isRecent = recentRank != nil

                for passkey in metadata.passkeys {
                    guard passkey.isDiscoverable,
                          queriedRPIDSet.contains(passkey.rpID) else {
                        continue
                    }
                    guard seenCredentialIDs.insert(passkey.credentialID).inserted else {
                        continue
                    }
                    let passkeyUser = Self.effectivePasskeyUser(
                        passkeyUserName: passkey.userName,
                        passkeyDisplayName: passkey.userDisplayName,
                        loginUsername: metadata.username,
                        title: metadata.title
                    )
                    let recordID = CredentialRecordIdentifier.encode(
                        accountID: accountID,
                        cipherID: row.id,
                        kind: .passkey,
                        serviceIdentifier: passkey.rpID,
                        user: passkeyUser
                    )
                    let displayTitle = passkey.rpName.flatMap { $0.isEmpty ? nil : $0 } ?? metadata.title
                    ranked.append(
                        RankedCandidate(
                            candidate: CredentialCandidate(
                                id: recordID,
                                cipherID: row.id,
                                accountID: accountID,
                                kind: .passkey,
                                title: displayTitle,
                                username: passkeyUser,
                                domain: passkey.rpID,
                                rpID: passkey.rpID,
                                credentialID: passkey.credentialID,
                                hasTOTP: metadata.hasTOTP,
                                isPendingHandoff: false,
                                recentlyUsed: isRecent,
                                isExactDomainMatch: passkey.rpID == normalizedRPID
                            ),
                            isExactMatch: passkey.rpID == normalizedRPID,
                            recentRank: recentRank
                        )
                    )
                }
            }

            // Merge un-drained passkeys staged by the AutoFill extension so newly registered
            // passkeys appear immediately in the manual picker before main-app drain.
            let pendingRegistrations = try await loadPendingPasskeys(accountID: accountID)
            for staged in pendingRegistrations {
                guard let stagedRPID = BlindIndex.normalizeRPID(staged.rpId),
                      queriedRPIDSet.contains(stagedRPID) else {
                    continue
                }
                guard seenCredentialIDs.insert(staged.credentialID).inserted else {
                    continue
                }
                let candidate = makePendingPasskeyCandidate(
                    staged: staged,
                    normalizedRPID: stagedRPID,
                    accountID: accountID,
                    recentRanks: recentRanks,
                    isExactDomainMatch: stagedRPID == normalizedRPID
                )
                ranked.append(
                    RankedCandidate(
                        candidate: candidate,
                        isExactMatch: stagedRPID == normalizedRPID,
                        recentRank: candidate.recentlyUsed ? recentRanks[candidate.cipherID] : nil
                    )
                )
            }
        }

        return Self.sortRankedCandidates(ranked)
    }

    /// Bounded display-metadata search for the AutoFill manual credential picker.
    ///
    /// Never decrypts passwords, TOTP seeds, or FIDO2 private keys, and merges un-drained
    /// `PasskeyRegistrationHandoff` entries so newly registered passkeys are immediately pickable.
    public func searchCandidates(
        query: String,
        limit: Int = 50
    ) async throws -> [CredentialCandidate] {
        let session = try await requireActiveSession()
        let accountID = session.accountID
        let boundedLimit = min(max(limit, 0), Self.maximumSearchLimit)
        guard boundedLimit > 0 else { return [] }

        let recentRanks = await recentCipherRanks(accountID: accountID)
        let trimmedQuery = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let loweredQuery = trimmedQuery.lowercased()

        var ranked: [RankedCandidate] = []
        var seenDBPasskeyCredIDs = Set<Data>()

        if trimmedQuery.isEmpty {
            let recentRows: [CipherRow]
            do {
                recentRows = try await database.recentLoginCiphers(
                    accountID: accountID,
                    limit: boundedLimit
                )
            } catch {
                throw Self.mapStorageError(error)
            }

            for row in recentRows {
                guard let metadata = await extractLoginDisplayMetadata(row: row, accountID: accountID) else {
                    continue
                }
                appendSearchCandidates(
                    from: metadata,
                    row: row,
                    accountID: accountID,
                    recentRanks: recentRanks,
                    isExactMatch: false,
                    seenPasskeyCredIDs: &seenDBPasskeyCredIDs,
                    into: &ranked
                )
            }

            let pending = try await loadPendingPasskeys(accountID: accountID)
            for staged in pending {
                guard let stagedRPID = BlindIndex.normalizeRPID(staged.rpId),
                      seenDBPasskeyCredIDs.insert(staged.credentialID).inserted else {
                    continue
                }
                let candidate = makePendingPasskeyCandidate(
                    staged: staged,
                    normalizedRPID: stagedRPID,
                    accountID: accountID,
                    recentRanks: recentRanks
                )
                ranked.append(
                    RankedCandidate(
                        candidate: candidate,
                        isExactMatch: false,
                        recentRank: recentRanks[candidate.cipherID]
                    )
                )
            }

            await appendConfirmedPasswordSaveSearchCandidates(
                accountID: accountID,
                loweredQuery: nil,
                into: &ranked
            )

            return Array(Self.sortRankedCandidates(ranked).prefix(boundedLimit))
        }

        // Prioritize O(1) blind-indexed matches when the query looks like a domain or RP ID.
        var evaluatedRowIDs = Set<String>()
        var prioritizedRows: [CipherRow] = []

        if let normalized = BlindIndex.normalizeDomain(trimmedQuery) {
            let domainTokens = try await computeBlindTokens(
                accountID: accountID,
                scope: .domain,
                values: [normalized.host]
            )
            let etldTokens = try await computeBlindTokens(
                accountID: accountID,
                scope: .etldPlusOne,
                values: [normalized.registrableDomain]
            )
            let rpTokens: [Data]
            if let rpID = BlindIndex.normalizeRPID(trimmedQuery) {
                rpTokens = try await computeBlindTokens(
                    accountID: accountID,
                    scope: .rpID,
                    values: [rpID]
                )
            } else {
                rpTokens = []
            }

            do {
                let domainHits = try await database.ciphersMatchingBlindTokens(
                    accountID: accountID,
                    scope: .domain,
                    tokenHashes: domainTokens,
                    scopeFilter: .active
                )
                let etldHits = try await database.ciphersMatchingBlindTokens(
                    accountID: accountID,
                    scope: .etldPlusOne,
                    tokenHashes: etldTokens,
                    scopeFilter: .active
                )
                let rpHits = rpTokens.isEmpty ? [] : try await database.ciphersMatchingBlindTokens(
                    accountID: accountID,
                    scope: .rpID,
                    tokenHashes: rpTokens,
                    scopeFilter: .active
                )
                for row in domainHits + etldHits + rpHits where row.type == CipherType.login.rawValue {
                    if evaluatedRowIDs.insert(row.id).inserted {
                        prioritizedRows.append(row)
                    }
                }
            } catch {
                throw Self.mapStorageError(error)
            }
        }

        for row in prioritizedRows {
            guard let metadata = await extractLoginDisplayMetadata(row: row, accountID: accountID) else {
                continue
            }
            if Self.metadataMatchesSearch(metadata, loweredQuery: loweredQuery) {
                appendSearchCandidates(
                    from: metadata,
                    row: row,
                    accountID: accountID,
                    recentRanks: recentRanks,
                    isExactMatch: true,
                    seenPasskeyCredIDs: &seenDBPasskeyCredIDs,
                    into: &ranked
                )
            }
        }

        // Scan remaining active login ciphers in bounded chunks so title/username searches
        // work across large vaults without exceeding extension memory bounds.
        let allActiveRows: [CipherRow]
        do {
            allActiveRows = try await database.ciphers(accountID: accountID, scope: .active)
        } catch {
            throw Self.mapStorageError(error)
        }

        let remainingLogins = allActiveRows.filter {
            $0.type == CipherType.login.rawValue && !evaluatedRowIDs.contains($0.id)
        }

        var offset = 0
        while offset < remainingLogins.count {
            let end = min(offset + Self.searchBatchSize, remainingLogins.count)
            for row in remainingLogins[offset..<end] {
                guard let metadata = await extractLoginDisplayMetadata(row: row, accountID: accountID) else {
                    continue
                }
                guard Self.metadataMatchesSearch(metadata, loweredQuery: loweredQuery) else {
                    continue
                }
                let exact = metadata.title.lowercased() == loweredQuery
                    || metadata.domains.contains(loweredQuery)
                appendSearchCandidates(
                    from: metadata,
                    row: row,
                    accountID: accountID,
                    recentRanks: recentRanks,
                    isExactMatch: exact,
                    seenPasskeyCredIDs: &seenDBPasskeyCredIDs,
                    into: &ranked
                )
            }
            offset = end
        }

        // Merge matching pending handoff passkeys.
        let pending = try await loadPendingPasskeys(accountID: accountID)
        for staged in pending {
            guard let stagedRPID = BlindIndex.normalizeRPID(staged.rpId),
                  seenDBPasskeyCredIDs.insert(staged.credentialID).inserted else {
                continue
            }
            let matchesPending = stagedRPID.lowercased().contains(loweredQuery)
                || (staged.rpName?.lowercased().contains(loweredQuery) ?? false)
                || staged.userName.lowercased().contains(loweredQuery)
                || (staged.userDisplayName?.lowercased().contains(loweredQuery) ?? false)
            guard matchesPending else { continue }

            let candidate = makePendingPasskeyCandidate(
                staged: staged,
                normalizedRPID: stagedRPID,
                accountID: accountID,
                recentRanks: recentRanks
            )
            ranked.append(
                RankedCandidate(
                    candidate: candidate,
                    isExactMatch: stagedRPID.lowercased() == loweredQuery,
                    recentRank: recentRanks[candidate.cipherID]
                )
            )
        }

        await appendConfirmedPasswordSaveSearchCandidates(
            accountID: accountID,
            loweredQuery: loweredQuery,
            into: &ranked
        )

        return Array(Self.sortRankedCandidates(ranked).prefix(boundedLimit))
    }

    // MARK: - Single-Item JIT Fill

    /// Verifies an opaque v4 `recordIdentifier`, confirms the live cipher row still matches
    /// `(serviceIdentifier, user)`, and just-in-time decrypts username, password, and optional TOTP.
    public func fillPassword(
        recordIdentifier: String,
        serviceIdentifier: String,
        user: String,
        includeTOTP: Bool = false,
        at date: Date = Date()
    ) async throws -> FilledPasswordCredential {
        let session = try await requireActiveSession()
        guard let rawCipherID = CredentialRecordIdentifier.decode(
            recordIdentifier,
            expectedAccountID: session.accountID,
            expectedKind: .password,
            expectedServiceIdentifier: serviceIdentifier,
            expectedUser: user
        ) else {
            throw VaultReaderError.invalidRecordIdentifier
        }

        // Check un-drained confirmed password saves first so freshly saved/updated credentials
        // work immediately before host-app drain.
        if let staged = await matchingConfirmedPasswordSave(
            accountID: session.accountID,
            cipherOrEntryID: rawCipherID,
            serviceIdentifier: serviceIdentifier,
            user: user
        ) {
            let otp = await computeStagedPasswordTOTP(
                targetCipherID: staged.targetCipherID,
                accountID: session.accountID,
                includeTOTP: includeTOTP,
                at: date
            )
            return FilledPasswordCredential(
                cipherID: staged.targetCipherID ?? staged.id,
                username: staged.username,
                password: staged.password,
                oneTimeCode: otp
            )
        }

        let (row, detail) = try await loadActiveLoginDetail(
            cipherID: rawCipherID,
            accountID: session.accountID
        )
        guard let login = detail.login else {
            throw VaultReaderError.notFound
        }

        guard Self.liveLoginMatchesRecord(
            detail: detail,
            login: login,
            serviceIdentifier: serviceIdentifier,
            user: user
        ) else {
            throw VaultReaderError.invalidRecordIdentifier
        }

        return try makeFilledPassword(
            cipherID: row.id,
            login: login,
            includeTOTP: includeTOTP,
            at: date
        )
    }

    /// Just-in-time decrypts username, password, and optional TOTP for a login selected in the
    /// manual credential picker.
    public func fillPassword(
        cipherID: String,
        includeTOTP: Bool = false,
        at date: Date = Date()
    ) async throws -> FilledPasswordCredential {
        let session = try await requireActiveSession()

        if let staged = await matchingConfirmedPasswordSave(
            accountID: session.accountID,
            cipherOrEntryID: cipherID,
            serviceIdentifier: nil,
            user: nil
        ) {
            let otp = await computeStagedPasswordTOTP(
                targetCipherID: staged.targetCipherID,
                accountID: session.accountID,
                includeTOTP: includeTOTP,
                at: date
            )
            return FilledPasswordCredential(
                cipherID: staged.targetCipherID ?? staged.id,
                username: staged.username,
                password: staged.password,
                oneTimeCode: otp
            )
        }

        let (row, detail) = try await loadActiveLoginDetail(
            cipherID: cipherID,
            accountID: session.accountID
        )
        guard let login = detail.login else {
            throw VaultReaderError.notFound
        }
        return try makeFilledPassword(
            cipherID: row.id,
            login: login,
            includeTOTP: includeTOTP,
            at: date
        )
    }

    /// Verifies an opaque v4 `recordIdentifier`, confirms the live cipher row still matches
    /// `(serviceIdentifier, user)`, and just-in-time computes a fresh RFC 6238 / Steam Guard TOTP.
    public func fillOneTimeCode(
        recordIdentifier: String,
        serviceIdentifier: String,
        user: String,
        at date: Date = Date()
    ) async throws -> FilledOneTimeCodeCredential {
        let session = try await requireActiveSession()
        guard let rawCipherID = CredentialRecordIdentifier.decode(
            recordIdentifier,
            expectedAccountID: session.accountID,
            expectedKind: .oneTimeCode,
            expectedServiceIdentifier: serviceIdentifier,
            expectedUser: user
        ) else {
            throw VaultReaderError.invalidRecordIdentifier
        }

        let (row, detail) = try await loadActiveLoginDetail(
            cipherID: rawCipherID,
            accountID: session.accountID
        )
        guard let login = detail.login else {
            throw VaultReaderError.notFound
        }

        guard Self.liveLoginMatchesRecord(
            detail: detail,
            login: login,
            serviceIdentifier: serviceIdentifier,
            user: user
        ) else {
            throw VaultReaderError.invalidRecordIdentifier
        }

        return try makeFilledOneTimeCode(cipherID: row.id, login: login, at: date)
    }

    /// Just-in-time computes a fresh TOTP code for a login selected in the manual picker.
    public func fillOneTimeCode(
        cipherID: String,
        at date: Date = Date()
    ) async throws -> FilledOneTimeCodeCredential {
        let session = try await requireActiveSession()
        let (row, detail) = try await loadActiveLoginDetail(
            cipherID: cipherID,
            accountID: session.accountID
        )
        guard let login = detail.login else {
            throw VaultReaderError.notFound
        }
        return try makeFilledOneTimeCode(cipherID: row.id, login: login, at: date)
    }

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
                let stagedSignCount = await passkeyHandoff.pendingSignCount(
                    accountID: accountID,
                    credentialID: passkeyCredID
                )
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
                    try? await passkeyHandoff.recordSignCount(
                        accountID: accountID,
                        cipherID: row.id,
                        credentialID: passkeyCredID,
                        signCount: assertion.nextSignCount
                    )
                }
                return assertion
            }
        }

        // 2. Fallback to un-drained staged passkey registrations.
        let pendingRegistrations = try await loadPendingPasskeys(accountID: accountID)
        for staged in pendingRegistrations.reversed() {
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

            return try Self.signPasskeyAssertion(
                rpID: normalizedRPID,
                credentialID: staged.credentialID,
                userHandle: staged.userHandle,
                pkcs8PrivateKeyDER: keyDER,
                storedSignCount: 0,
                clientDataHash: clientDataHash,
                userVerified: userVerified
            )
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
            pkcs8PrivateKeyBase64URL: Base64URL.encode(regResult.credentialKey.pkcs8Representation),
            creationDate: Date()
        )

        // Stage durably BEFORE returning attestationObject to the Relying Party.
        do {
            try await passkeyHandoff.stage(
                staged,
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
            throw VaultReaderError.storageError(String(describing: error))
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

        let resolvedCipherID = (try? await database.resolveCipherID(cipherID, accountID: accountID)) ?? cipherID
        guard let targetRow = try? await database.cipher(id: resolvedCipherID, accountID: accountID),
              targetRow.deletedDate == nil,
              targetRow.archivedDate == nil,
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
        let matchingRows = (try? await database.ciphersMatchingBlindTokens(
            accountID: accountID,
            scope: .rpID,
            tokenHashes: rpTokens,
            scopeFilter: .active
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

    // MARK: - iOS Save Password Handoff (`SupportsSavePasswordCredentials`)

    /// Stages a user-confirmed password save into `PasswordSaveHandoff` under the active unlocked
    /// session and returns the staged entry paired with its v4 `ASCredentialIdentity.recordIdentifier`
    /// so the extension can immediately publish it to `ASCredentialIdentityStore`.
    public func stageConfirmedPasswordSave(
        sessionID: String,
        targetCipherID: String?,
        title: String,
        serviceIdentifier: String,
        username: String,
        password: String
    ) async throws -> (staged: StagedPasswordSave, recordIdentifier: String, normalizedServiceIdentifier: String) {
        let session = try await requireActiveSession()
        guard let passwordSaveHandoff else {
            throw VaultReaderError.storageError("Password save handoff queue unavailable.")
        }

        let trimmedService = serviceIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedService.isEmpty, !password.isEmpty else {
            throw VaultReaderError.invalidCredentialMaterial
        }

        let normalizedHost = BlindIndex.normalizeDomain(trimmedService)?.host ?? trimmedService
        let trimmedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveTitle = trimmedTitle.isEmpty ? normalizedHost : trimmedTitle
        let trimmedUsername = username.trimmingCharacters(in: .whitespacesAndNewlines)

        let entry = StagedPasswordSave(
            accountID: session.accountID,
            sessionID: sessionID.isEmpty ? UUID().uuidString.lowercased() : sessionID,
            state: .confirmed,
            targetCipherID: targetCipherID,
            title: effectiveTitle,
            serviceIdentifier: normalizedHost,
            username: trimmedUsername,
            password: password
        )

        do {
            try await passwordSaveHandoff.stageConfirmed(
                entry,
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
            throw VaultReaderError.storageError(String(describing: error))
        }

        let backingID = targetCipherID ?? entry.id
        let effectiveUser = Self.effectiveUser(username: trimmedUsername, title: effectiveTitle)
        let recordID = CredentialRecordIdentifier.encode(
            accountID: session.accountID,
            cipherID: backingID,
            kind: .password,
            serviceIdentifier: normalizedHost,
            user: effectiveUser
        )
        return (entry, recordID, normalizedHost)
    }

    // MARK: - iOS Text-to-Insert (`ProvidesTextToInsert`)

    /// Stage 1: Lists display-only summaries of insertable vault items (Logins, Cards, Identities,
    /// Secure Notes — strictly excluding SSH keys) without decrypting any secrets.
    public func textInsertableItems(
        query: String = "",
        category: TextInsertableItemCategory? = nil,
        limit: Int = 50
    ) async throws -> [TextInsertableItemSummary] {
        let session = try await requireActiveSession()
        let accountID = session.accountID
        let boundedLimit = min(max(limit, 0), Self.maximumSearchLimit)
        guard boundedLimit > 0 else { return [] }

        let recentRanks = await recentCipherRanks(accountID: accountID)
        let trimmedQuery = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let loweredQuery = trimmedQuery.lowercased()

        let activeRows: [CipherRow]
        do {
            activeRows = try await database.ciphers(accountID: accountID, scope: .active)
        } catch {
            throw Self.mapStorageError(error)
        }

        let eligibleRows = activeRows.filter { row in
            guard row.reprompt == 0,
                  let rowCategory = Self.textInsertableCategory(for: row.type) else {
                return false
            }
            if let category, rowCategory != category {
                return false
            }
            return true
        }

        var summaries: [(summary: TextInsertableItemSummary, recentRank: Int?)] = []
        summaries.reserveCapacity(min(eligibleRows.count, boundedLimit))

        var offset = 0
        while offset < eligibleRows.count {
            let end = min(offset + Self.searchBatchSize, eligibleRows.count)
            for row in eligibleRows[offset..<end] {
                guard let summary = await extractTextInsertableSummary(
                    row: row,
                    accountID: accountID,
                    recentlyUsed: recentRanks[row.id] != nil
                ) else {
                    continue
                }
                if !loweredQuery.isEmpty {
                    let matchesTitle = summary.title.lowercased().contains(loweredQuery)
                    let matchesSubtitle = summary.subtitle?.lowercased().contains(loweredQuery) ?? false
                    guard matchesTitle || matchesSubtitle else { continue }
                }
                summaries.append((summary, recentRanks[row.id]))
            }
            offset = end
        }

        summaries.sort { lhs, rhs in
            switch (lhs.recentRank, rhs.recentRank) {
            case let (l?, r?) where l != r:
                return l < r
            case (_?, nil):
                return true
            case (nil, _?):
                return false
            default:
                break
            }
            let titleOrder = lhs.summary.title.localizedCaseInsensitiveCompare(rhs.summary.title)
            if titleOrder != .orderedSame {
                return titleOrder == .orderedAscending
            }
            return lhs.summary.cipherID < rhs.summary.cipherID
        }

        return Array(summaries.prefix(boundedLimit).map(\.summary))
    }

    /// Stage 2: Just-in-time decrypts a SINGLE chosen vault item into selectable text fields
    /// for iOS `ProvidesTextToInsert`, strictly enforcing `viewPassword` and excluding SSH keys.
    public func textInsertableFields(
        cipherID: String,
        at date: Date = Date()
    ) async throws -> [TextInsertableField] {
        let session = try await requireActiveSession()
        let accountID = session.accountID

        let resolvedID: String
        let row: CipherRow?
        do {
            resolvedID = try await database.resolveCipherID(cipherID, accountID: accountID)
            row = try await database.cipher(id: resolvedID, accountID: accountID)
        } catch {
            throw Self.mapStorageError(error)
        }

        guard let row,
              row.deletedDate == nil,
              row.archivedDate == nil,
              row.reprompt == 0,
              Self.textInsertableCategory(for: row.type) != nil else {
            throw VaultReaderError.notFound
        }

        guard let recordInput = Self.makeCipherRecordInput(from: row) else {
            throw VaultReaderError.invalidCredentialMaterial
        }

        let detail: PlaintextCipher
        do {
            detail = try await keyring.decryptDetail(accountID: accountID, record: recordInput)
        } catch VaultKeyringError.locked {
            throw VaultReaderError.locked
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }

        return Self.buildTextInsertableFields(from: detail, at: date)
    }

    // MARK: - Password Save Handoff & Text-Insert Helpers

    private func computeStagedPasswordTOTP(
        targetCipherID: String?,
        accountID: String,
        includeTOTP: Bool,
        at date: Date
    ) async -> String? {
        guard includeTOTP,
              let targetID = targetCipherID,
              let (_, detail) = try? await loadActiveLoginDetail(cipherID: targetID, accountID: accountID),
              let rawTOTP = detail.login?.totp?.trimmingCharacters(in: .whitespacesAndNewlines),
              !rawTOTP.isEmpty else {
            return nil
        }
        return try? TOTP.code(for: rawTOTP, at: date)
    }

    private func appendConfirmedPasswordSaveSearchCandidates(
        accountID: String,
        loweredQuery: String?,
        into ranked: inout [RankedCandidate]
    ) async {
        let confirmed = await loadConfirmedPasswordSaves(accountID: accountID)
        guard !confirmed.isEmpty else { return }

        var emittedPasswordIDs = Set<String>(
            ranked.filter { $0.candidate.kind == .password }.map(\.candidate.cipherID)
        )
        for staged in confirmed.reversed() {
            let backingID = staged.targetCipherID ?? staged.id
            guard emittedPasswordIDs.insert(backingID).inserted else { continue }
            let host = BlindIndex.normalizeDomain(staged.serviceIdentifier)?.host ?? staged.serviceIdentifier
            let displayTitle = staged.title.isEmpty ? host : staged.title
            if let loweredQuery {
                let matches = displayTitle.lowercased().contains(loweredQuery)
                    || staged.username.lowercased().contains(loweredQuery)
                    || host.lowercased().contains(loweredQuery)
                guard matches else { continue }
            }
            let effectiveUser = Self.effectiveUser(username: staged.username, title: displayTitle)
            let recordID = CredentialRecordIdentifier.encode(
                accountID: accountID,
                cipherID: backingID,
                kind: .password,
                serviceIdentifier: host,
                user: effectiveUser
            )
            let exact = loweredQuery.map { displayTitle.lowercased() == $0 || host.lowercased() == $0 } ?? false
            ranked.append(
                RankedCandidate(
                    candidate: CredentialCandidate(
                        id: recordID,
                        cipherID: backingID,
                        accountID: accountID,
                        kind: .password,
                        title: displayTitle,
                        username: staged.username.isEmpty ? nil : staged.username,
                        domain: host,
                        rpID: nil,
                        credentialID: nil,
                        hasTOTP: false,
                        isPendingHandoff: true,
                        recentlyUsed: true,
                        isExactDomainMatch: exact
                    ),
                    isExactMatch: exact,
                    recentRank: 0
                )
            )
        }
    }

    private func loadConfirmedPasswordSaves(accountID: String) async -> [StagedPasswordSave] {
        guard let passwordSaveHandoff else { return [] }
        guard let snapshot = try? await passwordSaveHandoff.pendingEntries(
            accountID: accountID,
            keyring: keyring
        ) else {
            return []
        }
        return snapshot.confirmed
    }

    private func matchingConfirmedPasswordSave(
        accountID: String,
        cipherOrEntryID: String,
        serviceIdentifier: String?,
        user: String?
    ) async -> StagedPasswordSave? {
        let confirmed = await loadConfirmedPasswordSaves(accountID: accountID)
        for staged in confirmed.reversed() {
            let matchesID = staged.id == cipherOrEntryID || staged.targetCipherID == cipherOrEntryID
            guard matchesID else { continue }
            if let serviceIdentifier {
                let stagedHost = BlindIndex.normalizeDomain(staged.serviceIdentifier)?.host ?? staged.serviceIdentifier.lowercased()
                let queryHost = BlindIndex.normalizeDomain(serviceIdentifier)?.host ?? serviceIdentifier.lowercased()
                guard stagedHost == queryHost else { continue }
            }
            if let user {
                let effectiveUser = Self.effectiveUser(username: staged.username, title: staged.title)
                guard user == staged.username || user == effectiveUser else { continue }
            }
            return staged
        }
        return nil
    }

    private static func textInsertableCategory(for rawType: Int) -> TextInsertableItemCategory? {
        guard let type = CipherType(rawValue: rawType) else { return nil }
        switch type {
        case .login: return .login
        case .card: return .card
        case .identity: return .identity
        case .secureNote: return .secureNote
        case .sshKey: return nil
        }
    }

    private func extractTextInsertableSummary(
        row: CipherRow,
        accountID: String,
        recentlyUsed: Bool
    ) async -> TextInsertableItemSummary? {
        guard let category = Self.textInsertableCategory(for: row.type),
              let rawName = row.encName,
              let encName = try? EncString(parsing: rawName) else {
            return nil
        }

        let cipherKey: SymmetricCryptoKey?
        if let rawCipherKey = row.encCipherKey, !rawCipherKey.isEmpty {
            guard let encKey = try? EncString(parsing: rawCipherKey),
                  let unwrapped = try? await keyring.unwrapCipherKey(
                    encKey,
                    accountID: accountID,
                    organizationID: row.organizationID
                  ) else {
                return nil
            }
            cipherKey = unwrapped
        } else {
            cipherKey = nil
        }
        defer { cipherKey?.erase() }

        guard let title = try? await keyring.decryptString(
            encName,
            accountID: accountID,
            organizationID: row.organizationID,
            cipherKey: cipherKey
        ) else {
            return nil
        }

        let payload = row.encBlob.flatMap { $0.isEmpty ? nil : (try? CipherPayload.decode(from: $0)) }
        var subtitle: String?

        switch category {
        case .login:
            subtitle = await decryptOptionalString(
                payload?.login?.username,
                accountID: accountID,
                organizationID: row.organizationID,
                cipherKey: cipherKey
            )
        case .card:
            // Non-secret metadata only: brand or cardholder name (NEVER card number or CVV).
            let brand = await decryptOptionalString(
                payload?.card?.brand,
                accountID: accountID,
                organizationID: row.organizationID,
                cipherKey: cipherKey
            )
            let holder = await decryptOptionalString(
                payload?.card?.cardholderName,
                accountID: accountID,
                organizationID: row.organizationID,
                cipherKey: cipherKey
            )
            let parts = [brand, holder].compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
            subtitle = parts.isEmpty ? nil : parts.joined(separator: " · ")
        case .identity:
            let first = await decryptOptionalString(
                payload?.identity?.firstName,
                accountID: accountID,
                organizationID: row.organizationID,
                cipherKey: cipherKey
            )
            let last = await decryptOptionalString(
                payload?.identity?.lastName,
                accountID: accountID,
                organizationID: row.organizationID,
                cipherKey: cipherKey
            )
            let email = await decryptOptionalString(
                payload?.identity?.email,
                accountID: accountID,
                organizationID: row.organizationID,
                cipherKey: cipherKey
            )
            let fullName = [first, last].compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }.joined(separator: " ")
            subtitle = !fullName.isEmpty ? fullName : email
        case .secureNote:
            // Strictly never decrypt secure note body in stage-1 listing.
            subtitle = nil
        }

        let normalizedSubtitle = subtitle?.trimmingCharacters(in: .whitespacesAndNewlines)
        return TextInsertableItemSummary(
            cipherID: row.id,
            accountID: accountID,
            category: category,
            title: title,
            subtitle: normalizedSubtitle?.isEmpty == true ? nil : normalizedSubtitle,
            recentlyUsed: recentlyUsed
        )
    }

    private static func buildTextInsertableFields(
        from detail: PlaintextCipher,
        at date: Date
    ) -> [TextInsertableField] {
        var fields: [TextInsertableField] = []
        let canViewSecrets = detail.viewPassword

        func appendIfNonEmpty(
            id: String,
            label: String,
            value: String?,
            displayValue: String? = nil,
            isSensitive: Bool = false
        ) {
            guard let raw = value else { return }
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return }
            fields.append(
                TextInsertableField(
                    id: id,
                    label: label,
                    value: raw,
                    displayValue: displayValue,
                    isSensitive: isSensitive
                )
            )
        }

        switch detail.type {
        case .login:
            if let login = detail.login {
                appendIfNonEmpty(id: "login.username", label: "Username", value: login.username)
                if canViewSecrets {
                    appendIfNonEmpty(
                        id: "login.password",
                        label: "Password",
                        value: login.password,
                        isSensitive: true
                    )
                    if let rawTOTP = login.totp?.trimmingCharacters(in: .whitespacesAndNewlines),
                       !rawTOTP.isEmpty,
                       let code = try? TOTP.code(for: rawTOTP, at: date) {
                        appendIfNonEmpty(
                            id: "login.totp",
                            label: "Verification Code",
                            value: code,
                            displayValue: code,
                            isSensitive: false
                        )
                    }
                }
                for (idx, uri) in login.uris.enumerated() {
                    appendIfNonEmpty(
                        id: "login.uri.\(idx)",
                        label: idx == 0 ? "Website" : "Website \(idx + 1)",
                        value: uri.uri
                    )
                }
            }

        case .card:
            if let card = detail.card {
                appendIfNonEmpty(id: "card.holder", label: "Cardholder Name", value: card.cardholderName)
                if let number = card.number?.trimmingCharacters(in: .whitespacesAndNewlines), !number.isEmpty {
                    let digits = number.filter(\.isNumber)
                    let masked = digits.count >= 4 ? "•••• \(digits.suffix(4))" : "••••••••"
                    fields.append(
                        TextInsertableField(
                            id: "card.number",
                            label: "Card Number",
                            value: number,
                            displayValue: masked,
                            isSensitive: true
                        )
                    )
                }
                let month = card.expMonth?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let year = card.expYear?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                if !month.isEmpty && !year.isEmpty {
                    let paddedMonth = month.count == 1 ? "0\(month)" : month
                    let shortYear = year.count == 4 ? String(year.suffix(2)) : year
                    let combined = "\(paddedMonth)/\(shortYear)"
                    appendIfNonEmpty(id: "card.exp", label: "Expiration", value: combined)
                }
                appendIfNonEmpty(id: "card.expMonth", label: "Expiration Month", value: card.expMonth)
                appendIfNonEmpty(id: "card.expYear", label: "Expiration Year", value: card.expYear)
                if canViewSecrets {
                    appendIfNonEmpty(id: "card.code", label: "Security Code", value: card.code, isSensitive: true)
                }
            }

        case .identity:
            if let id = detail.identity {
                let fullName = [id.firstName, id.middleName, id.lastName]
                    .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                    .joined(separator: " ")
                appendIfNonEmpty(id: "id.fullName", label: "Full Name", value: fullName)
                appendIfNonEmpty(id: "id.email", label: "Email", value: id.email)
                appendIfNonEmpty(id: "id.phone", label: "Phone", value: id.phone)
                appendIfNonEmpty(id: "id.username", label: "Username", value: id.username)
                appendIfNonEmpty(id: "id.company", label: "Company", value: id.company)

                let addressParts = [id.address1, id.address2, id.address3, id.city, id.state, id.postalCode, id.country]
                    .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                if addressParts.count > 1 {
                    appendIfNonEmpty(id: "id.fullAddress", label: "Full Address", value: addressParts.joined(separator: ", "))
                }
                appendIfNonEmpty(id: "id.address1", label: "Address 1", value: id.address1)
                appendIfNonEmpty(id: "id.address2", label: "Address 2", value: id.address2)
                appendIfNonEmpty(id: "id.city", label: "City", value: id.city)
                appendIfNonEmpty(id: "id.state", label: "State / Province", value: id.state)
                appendIfNonEmpty(id: "id.postalCode", label: "Postal Code", value: id.postalCode)
                appendIfNonEmpty(id: "id.country", label: "Country", value: id.country)
                appendIfNonEmpty(id: "id.ssn", label: "Social Security Number", value: id.ssn, isSensitive: true)
                appendIfNonEmpty(id: "id.passport", label: "Passport Number", value: id.passportNumber, isSensitive: true)
                appendIfNonEmpty(id: "id.license", label: "License Number", value: id.licenseNumber, isSensitive: true)
            }

        case .secureNote:
            break

        case .sshKey:
            return []
        }

        // Notes (for Secure Notes or any item with notes).
        if let notes = detail.notes, !notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let preview = notes.count > 40 ? String(notes.prefix(40)) + "…" : notes
            fields.append(
                TextInsertableField(
                    id: "notes",
                    label: "Notes",
                    value: notes,
                    displayValue: detail.type == .secureNote ? "••••••••" : preview,
                    isSensitive: detail.type == .secureNote
                )
            )
        }

        // Custom fields (strictly honoring `viewPassword` for `.hidden` fields).
        for (idx, field) in detail.fields.enumerated() {
            if field.type == .hidden && !canViewSecrets { continue }
            guard let value = field.value, !value.isEmpty else { continue }
            let label = field.name?.trimmingCharacters(in: .whitespacesAndNewlines)
            let effectiveLabel = (label?.isEmpty == false) ? label! : "Custom Field \(idx + 1)"
            fields.append(
                TextInsertableField(
                    id: "field.\(idx)",
                    label: effectiveLabel,
                    value: value,
                    isSensitive: field.type == .hidden
                )
            )
        }

        return fields
    }

    // MARK: - Internal Session & Lease Helpers

    private func validateLeaseOrFail(
        expectedAccountID: String?,
        expectedSessionID: UUID?
    ) async throws -> AutoFillLeaseRecord {
        let validation: LockFreeAutoFillLease.ValidationResult
        do {
            validation = try await lease.validate(
                expectedAccountID: expectedAccountID,
                expectedSessionID: expectedSessionID
            )
        } catch {
            await lock()
            throw VaultReaderError.leaseRevoked
        }

        guard case .valid(let record) = validation else {
            await lock()
            throw VaultReaderError.leaseRevoked
        }
        return record
    }

    private func requireActiveSession() async throws -> AutoFillLeaseRecord {
        guard let activeLease = unlockedLease else {
            throw VaultReaderError.locked
        }
        guard await keyring.isUnlocked(accountID: activeLease.accountID) else {
            unlockedLease = nil
            throw VaultReaderError.locked
        }
        return try await validateLeaseOrFail(
            expectedAccountID: activeLease.accountID,
            expectedSessionID: activeLease.sessionID
        )
    }

    private func installOrganizationKeysBestEffort(
        accountID: String,
        accountRow: AccountRow?,
        organizationRows: [OrganizationRow]
    ) async {
        let protectedPrivateKey: EncString? = accountRow?.encPrivateKey.flatMap {
            try? EncString(parsing: $0)
        }
        var protectedOrgKeys: [String: EncString] = [:]
        for org in organizationRows where org.enabled {
            if let rawKey = org.encOrgKey, let enc = try? EncString(parsing: rawKey) {
                protectedOrgKeys[org.id] = enc
            }
        }

        guard protectedPrivateKey != nil || !protectedOrgKeys.isEmpty else {
            return
        }

        do {
            try await keyring.installOrganizationKeys(
                accountID: accountID,
                protectedPrivateKey: protectedPrivateKey,
                protectedOrgKeys: protectedOrgKeys,
                replaceExisting: true
            )
        } catch {
            // Fall back to installing private key first and then each organization key individually
            // so a single malformed organization key never blocks valid organizations.
            if let protectedPrivateKey {
                try? await keyring.installOrganizationKeys(
                    accountID: accountID,
                    protectedPrivateKey: protectedPrivateKey,
                    protectedOrgKeys: [:],
                    replaceExisting: true
                )
            }
            for (orgID, encKey) in protectedOrgKeys {
                try? await keyring.installOrganizationKeys(
                    accountID: accountID,
                    protectedPrivateKey: nil,
                    protectedOrgKeys: [orgID: encKey],
                    replaceExisting: false
                )
            }
        }
    }

    // MARK: - Display-Metadata-Only Extraction (Listing / Search)

    private struct DecryptedURIMetadata {
        let rawURI: String
        let normalized: NormalizedDomain?
        let match: UriMatchType?
    }

    private struct PasskeyDisplayMetadata {
        let credentialID: Data
        let rpID: String
        let rpName: String?
        let userName: String?
        let userDisplayName: String?
        let isDiscoverable: Bool
    }

    private struct LoginDisplayMetadata {
        let title: String
        let username: String?
        let uris: [DecryptedURIMetadata]
        let domains: [String]
        let hasPassword: Bool
        let hasTOTP: Bool
        let passkeys: [PasskeyDisplayMetadata]
    }

    private struct URIMatchResult {
        let host: String
        let isExactHost: Bool
    }

    private struct RankedCandidate {
        let candidate: CredentialCandidate
        let isExactMatch: Bool
        let recentRank: Int?
    }

    /// Decrypts ONLY display metadata (`name`, `username`, `uris`, and non-secret passkey
    /// descriptors) for a login cipher row. Strictly NEVER decrypts `password`, `totp`, `notes`,
    /// or FIDO2 `keyValue` private keys.
    private func extractLoginDisplayMetadata(
        row: CipherRow,
        accountID: String
    ) async -> LoginDisplayMetadata? {
        guard row.type == CipherType.login.rawValue,
              let rawName = row.encName,
              let encName = try? EncString(parsing: rawName) else {
            return nil
        }

        let cipherKey: SymmetricCryptoKey?
        if let rawCipherKey = row.encCipherKey, !rawCipherKey.isEmpty {
            guard let encKey = try? EncString(parsing: rawCipherKey),
                  let unwrapped = try? await keyring.unwrapCipherKey(
                    encKey,
                    accountID: accountID,
                    organizationID: row.organizationID
                  ) else {
                return nil
            }
            cipherKey = unwrapped
        } else {
            cipherKey = nil
        }
        defer { cipherKey?.erase() }

        guard let title = try? await keyring.decryptString(
            encName,
            accountID: accountID,
            organizationID: row.organizationID,
            cipherKey: cipherKey
        ) else {
            return nil
        }

        let payload: CipherPayload?
        if let blob = row.encBlob, !blob.isEmpty {
            payload = try? CipherPayload.decode(from: blob)
        } else {
            payload = nil
        }

        guard let login = payload?.login else {
            return LoginDisplayMetadata(
                title: title,
                username: nil,
                uris: [],
                domains: [],
                hasPassword: false,
                hasTOTP: false,
                passkeys: []
            )
        }

        let username: String?
        if let encUsername = login.username,
           let decrypted = try? await keyring.decryptString(
                encUsername,
                accountID: accountID,
                organizationID: row.organizationID,
                cipherKey: cipherKey
           ),
           !decrypted.isEmpty {
            username = decrypted
        } else {
            username = nil
        }

        // Presence checks only: never decrypt password or TOTP seed during listing.
        let hasPassword = login.password != nil
        let hasTOTP = login.totp != nil

        var uris: [DecryptedURIMetadata] = []
        var domains: [String] = []
        var seenDomains = Set<String>()
        if let rawURIs = login.uris {
            uris.reserveCapacity(rawURIs.count)
            for uriModel in rawURIs {
                guard let encURI = uriModel.uri,
                      let rawURI = try? await keyring.decryptString(
                        encURI,
                        accountID: accountID,
                        organizationID: row.organizationID,
                        cipherKey: cipherKey
                      ) else {
                    continue
                }
                let normalized = BlindIndex.normalizeDomain(rawURI)
                uris.append(
                    DecryptedURIMetadata(
                        rawURI: rawURI,
                        normalized: normalized,
                        match: uriModel.match
                    )
                )
                if uriModel.match != .never,
                   let host = normalized?.host,
                   seenDomains.insert(host).inserted {
                    domains.append(host)
                }
            }
        }

        var passkeys: [PasskeyDisplayMetadata] = []
        if let rawPasskeys = login.fido2Credentials {
            passkeys.reserveCapacity(rawPasskeys.count)
            for pk in rawPasskeys {
                // Strictly never decrypt pk.keyValue (private key) during listing.
                guard let encRPID = pk.rpId,
                      let rawRPID = try? await keyring.decryptString(
                        encRPID,
                        accountID: accountID,
                        organizationID: row.organizationID,
                        cipherKey: cipherKey
                      ),
                      let normalizedRPID = BlindIndex.normalizeRPID(rawRPID),
                      let encCredID = pk.credentialId,
                      let rawCredID = try? await keyring.decryptString(
                        encCredID,
                        accountID: accountID,
                        organizationID: row.organizationID,
                        cipherKey: cipherKey
                      ),
                      let credID = Self.decodeCredentialIDBytes(rawCredID),
                      !credID.isEmpty else {
                    continue
                }

                let rpName = await decryptOptionalString(
                    pk.rpName,
                    accountID: accountID,
                    organizationID: row.organizationID,
                    cipherKey: cipherKey
                )
                let pkUserName = await decryptOptionalString(
                    pk.userName,
                    accountID: accountID,
                    organizationID: row.organizationID,
                    cipherKey: cipherKey
                )
                let pkDisplayName = await decryptOptionalString(
                    pk.userDisplayName,
                    accountID: accountID,
                    organizationID: row.organizationID,
                    cipherKey: cipherKey
                )
                let discoverableRaw = await decryptOptionalString(
                    pk.discoverable,
                    accountID: accountID,
                    organizationID: row.organizationID,
                    cipherKey: cipherKey
                )
                let isDiscoverable = discoverableRaw?
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .lowercased() != "false"

                passkeys.append(
                    PasskeyDisplayMetadata(
                        credentialID: credID,
                        rpID: normalizedRPID,
                        rpName: rpName,
                        userName: pkUserName,
                        userDisplayName: pkDisplayName,
                        isDiscoverable: isDiscoverable
                    )
                )
            }
        }

        return LoginDisplayMetadata(
            title: title,
            username: username,
            uris: uris,
            domains: domains,
            hasPassword: hasPassword,
            hasTOTP: hasTOTP,
            passkeys: passkeys
        )
    }

    private func appendSearchCandidates(
        from metadata: LoginDisplayMetadata,
        row: CipherRow,
        accountID: String,
        recentRanks: [String: Int],
        isExactMatch: Bool,
        seenPasskeyCredIDs: inout Set<Data>,
        into ranked: inout [RankedCandidate]
    ) {
        let recentRank = recentRanks[row.id]
        let isRecent = recentRank != nil
        let primaryDomain = metadata.domains.first
        let fallbackUser = Self.effectiveUser(username: metadata.username, title: metadata.title)

        if metadata.hasPassword {
            let candidateID: String
            if let primaryDomain {
                candidateID = CredentialRecordIdentifier.encode(
                    accountID: accountID,
                    cipherID: row.id,
                    kind: .password,
                    serviceIdentifier: primaryDomain,
                    user: fallbackUser
                )
            } else {
                candidateID = "\(row.id):\(CredentialCandidateKind.password.rawValue)"
            }
            ranked.append(
                RankedCandidate(
                    candidate: CredentialCandidate(
                        id: candidateID,
                        cipherID: row.id,
                        accountID: accountID,
                        kind: .password,
                        title: metadata.title,
                        username: metadata.username,
                        domain: primaryDomain,
                        rpID: nil,
                        credentialID: nil,
                        hasTOTP: metadata.hasTOTP,
                        isPendingHandoff: false,
                        recentlyUsed: isRecent
                    ),
                    isExactMatch: isExactMatch,
                    recentRank: recentRank
                )
            )
        }

        if metadata.hasTOTP {
            let candidateID: String
            if let primaryDomain {
                candidateID = CredentialRecordIdentifier.encode(
                    accountID: accountID,
                    cipherID: row.id,
                    kind: .oneTimeCode,
                    serviceIdentifier: primaryDomain,
                    user: fallbackUser
                )
            } else {
                candidateID = "\(row.id):\(CredentialCandidateKind.oneTimeCode.rawValue)"
            }
            ranked.append(
                RankedCandidate(
                    candidate: CredentialCandidate(
                        id: candidateID,
                        cipherID: row.id,
                        accountID: accountID,
                        kind: .oneTimeCode,
                        title: metadata.title,
                        username: metadata.username,
                        domain: primaryDomain,
                        rpID: nil,
                        credentialID: nil,
                        hasTOTP: true,
                        isPendingHandoff: false,
                        recentlyUsed: isRecent
                    ),
                    isExactMatch: isExactMatch,
                    recentRank: recentRank
                )
            )
        }

        for passkey in metadata.passkeys where passkey.isDiscoverable {
            guard seenPasskeyCredIDs.insert(passkey.credentialID).inserted else { continue }
            let passkeyUser = Self.effectivePasskeyUser(
                passkeyUserName: passkey.userName,
                passkeyDisplayName: passkey.userDisplayName,
                loginUsername: metadata.username,
                title: metadata.title
            )
            let recordID = CredentialRecordIdentifier.encode(
                accountID: accountID,
                cipherID: row.id,
                kind: .passkey,
                serviceIdentifier: passkey.rpID,
                user: passkeyUser
            )
            let displayTitle = passkey.rpName.flatMap { $0.isEmpty ? nil : $0 } ?? metadata.title
            ranked.append(
                RankedCandidate(
                    candidate: CredentialCandidate(
                        id: recordID,
                        cipherID: row.id,
                        accountID: accountID,
                        kind: .passkey,
                        title: displayTitle,
                        username: passkeyUser,
                        domain: passkey.rpID,
                        rpID: passkey.rpID,
                        credentialID: passkey.credentialID,
                        hasTOTP: metadata.hasTOTP,
                        isPendingHandoff: false,
                        recentlyUsed: isRecent
                    ),
                    isExactMatch: isExactMatch,
                    recentRank: recentRank
                )
            )
        }
    }

    // MARK: - Single-Item Load & Validation Helpers

    private func loadActiveLoginDetail(
        cipherID: String,
        accountID: String
    ) async throws -> (CipherRow, PlaintextCipher) {
        let resolvedID: String
        let row: CipherRow?
        do {
            resolvedID = try await database.resolveCipherID(cipherID, accountID: accountID)
            row = try await database.cipher(id: resolvedID, accountID: accountID)
        } catch {
            throw Self.mapStorageError(error)
        }

        guard let row,
              row.deletedDate == nil,
              row.archivedDate == nil,
              row.type == CipherType.login.rawValue else {
            throw VaultReaderError.notFound
        }

        guard let recordInput = Self.makeCipherRecordInput(from: row) else {
            throw VaultReaderError.invalidCredentialMaterial
        }

        let detail: PlaintextCipher
        do {
            detail = try await keyring.decryptDetail(accountID: accountID, record: recordInput)
        } catch VaultKeyringError.locked {
            throw VaultReaderError.locked
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }

        return (row, detail)
    }

    private func makeFilledPassword(
        cipherID: String,
        login: PlaintextLogin,
        includeTOTP: Bool,
        at date: Date
    ) throws -> FilledPasswordCredential {
        guard let password = login.password, !password.isEmpty else {
            throw VaultReaderError.notFound
        }

        var oneTimeCode: String?
        if includeTOTP,
           let rawTOTP = login.totp?.trimmingCharacters(in: .whitespacesAndNewlines),
           !rawTOTP.isEmpty {
            oneTimeCode = try? TOTP.code(for: rawTOTP, at: date)
        }

        return FilledPasswordCredential(
            cipherID: cipherID,
            username: login.username ?? "",
            password: password,
            oneTimeCode: oneTimeCode
        )
    }

    private func makeFilledOneTimeCode(
        cipherID: String,
        login: PlaintextLogin,
        at date: Date
    ) throws -> FilledOneTimeCodeCredential {
        guard let rawTOTP = login.totp?.trimmingCharacters(in: .whitespacesAndNewlines),
              !rawTOTP.isEmpty else {
            throw VaultReaderError.notFound
        }
        let configuration: TOTPConfiguration
        do {
            configuration = try TOTP.parse(rawTOTP)
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }
        let code = TOTP.code(for: configuration, at: date)
        let remaining = TOTP.secondsRemaining(for: configuration, at: date)
        return FilledOneTimeCodeCredential(
            cipherID: cipherID,
            code: code,
            secondsRemaining: remaining
        )
    }

    // MARK: - Passkey Lookup & ExcludeCredentials Helpers

    private func fetchPasskeyCandidateRows(
        accountID: String,
        normalizedRPID: String,
        credentialID: Data?
    ) async throws -> [CipherRow] {
        var rows: [CipherRow] = []
        var seenIDs = Set<String>()

        if let credentialID, !credentialID.isEmpty {
            let credTokens = try await computeBlindTokens(
                accountID: accountID,
                scope: .credentialID,
                values: Self.credentialIDBlindIndexRepresentations(credentialID)
            )
            let credMatches: [CipherRow]
            do {
                credMatches = try await database.ciphersMatchingBlindTokens(
                    accountID: accountID,
                    scope: .credentialID,
                    tokenHashes: credTokens,
                    scopeFilter: .active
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
            let rpMatches: [CipherRow]
            do {
                rpMatches = try await database.ciphersMatchingBlindTokens(
                    accountID: accountID,
                    scope: .rpID,
                    tokenHashes: rpTokens,
                    scopeFilter: .active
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
        // 1. Complete O(1) .credentialID blind-index check across ALL active vault items.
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

        let matchedRows: [CipherRow]
        do {
            matchedRows = try await database.ciphersMatchingBlindTokens(
                accountID: accountID,
                scope: .credentialID,
                tokenHashes: tokens,
                scopeFilter: .active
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

    private func loadPendingPasskeys(accountID: String) async throws -> [StagedPasskeyRegistration] {
        do {
            let snapshot = try await passkeyHandoff.pendingRegistrations(
                accountID: accountID,
                keyring: keyring
            )
            return snapshot.registrations
        } catch VaultKeyringError.locked {
            throw VaultReaderError.locked
        } catch {
            throw VaultReaderError.storageError(String(describing: error))
        }
    }

    private func makePendingPasskeyCandidate(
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

    private func computeBlindTokens(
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

    private func recentCipherRanks(accountID: String) async -> [String: Int] {
        guard let ids = try? await database.recentItemIDs(
            accountID: accountID,
            limit: Self.recentLookupLimit
        ) else {
            return [:]
        }
        var ranks: [String: Int] = [:]
        ranks.reserveCapacity(ids.count)
        for (index, id) in ids.enumerated() {
            ranks[id] = index
        }
        return ranks
    }

    // MARK: - Pure Static Helpers

    private static func negotiateAlgorithm(from supportedAlgorithms: [COSEAlgorithm]) -> COSEAlgorithm? {
        for alg in supportedAlgorithms {
            switch alg {
            case .es256, .edDSA, .rs256:
                return alg
            }
        }
        return nil
    }

    private static func signPasskeyAssertion(
        rpID: String,
        credentialID: Data,
        userHandle: Data,
        pkcs8PrivateKeyDER: Data,
        storedSignCount: UInt32,
        clientDataHash: Data,
        userVerified: Bool
    ) throws -> FilledPasskeyAssertion {
        let key: CredentialKey
        do {
            key = try CredentialKey(pkcs8Representation: pkcs8PrivateKeyDER)
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }

        let request = AssertionRequest(
            rpId: rpID,
            clientDataHash: clientDataHash,
            credentialKey: key,
            storedSignCount: storedSignCount,
            userVerified: userVerified,
            backupEligible: true,
            backupState: true
        )

        let result: AssertionResult
        do {
            result = try Fido2Authenticator.assert(request)
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }

        return FilledPasskeyAssertion(
            credentialID: credentialID,
            userHandle: userHandle,
            authenticatorData: result.authenticatorData,
            signature: result.signature,
            nextSignCount: result.signCount
        )
    }

    private static func bestMatchingURI(
        in uris: [DecryptedURIMetadata],
        queryRaw: String,
        queryNormalized: NormalizedDomain
    ) -> URIMatchResult? {
        var registrableMatch: URIMatchResult?

        for entry in uris {
            let matchType = entry.match ?? .domain
            switch matchType {
            case .never:
                continue

            case .domain:
                guard let norm = entry.normalized else { continue }
                if norm.host == queryNormalized.host {
                    return URIMatchResult(host: norm.host, isExactHost: true)
                }
                if norm.registrableDomain == queryNormalized.registrableDomain, registrableMatch == nil {
                    registrableMatch = URIMatchResult(host: norm.host, isExactHost: false)
                }

            case .host:
                guard let norm = entry.normalized, norm.host == queryNormalized.host else { continue }
                if let entryPort = Self.effectivePort(of: entry.rawURI),
                   let queryPort = Self.effectivePort(of: queryRaw),
                   entryPort != queryPort {
                    continue
                }
                return URIMatchResult(host: norm.host, isExactHost: true)

            case .startsWith:
                if queryRaw.contains("://") {
                    if let norm = entry.normalized,
                       norm.host == queryNormalized.host,
                       Self.matchesPrefixWithBoundary(queryRaw, prefix: entry.rawURI) {
                        return URIMatchResult(host: norm.host, isExactHost: true)
                    }
                } else if let norm = entry.normalized, norm.host == queryNormalized.host {
                    return URIMatchResult(host: norm.host, isExactHost: true)
                }

            case .exact:
                if queryRaw.contains("://") {
                    if queryRaw == entry.rawURI, let norm = entry.normalized {
                        return URIMatchResult(host: norm.host, isExactHost: norm.host == queryNormalized.host)
                    }
                } else if let norm = entry.normalized, norm.host == queryNormalized.host {
                    return URIMatchResult(host: norm.host, isExactHost: true)
                }

            case .regex:
                guard !entry.rawURI.isEmpty,
                      entry.rawURI.count <= 512,
                      queryRaw.count <= 2048,
                      let regex = try? NSRegularExpression(pattern: entry.rawURI) else {
                    continue
                }
                let candidates: [String] = queryRaw.contains("://")
                    ? [queryRaw]
                    : [queryNormalized.host, "https://\(queryNormalized.host)"]
                for target in candidates {
                    let range = NSRange(target.startIndex..<target.endIndex, in: target)
                    if regex.firstMatch(in: target, range: range) != nil {
                        let host = entry.normalized?.host ?? queryNormalized.host
                        return URIMatchResult(host: host, isExactHost: host == queryNormalized.host)
                    }
                }
            }
        }

        return registrableMatch
    }

    private static func effectivePort(of rawURI: String) -> Int? {
        let candidate = rawURI.contains("://") ? rawURI : "https://\(rawURI)"
        guard let components = URLComponents(string: candidate) else { return nil }
        if let port = components.port {
            return port
        }
        guard rawURI.contains("://") else { return nil }
        switch components.scheme?.lowercased() {
        case "http": return 80
        case "https": return 443
        default: return nil
        }
    }

    private static func matchesPrefixWithBoundary(_ query: String, prefix: String) -> Bool {
        guard !prefix.isEmpty, query.hasPrefix(prefix) else { return false }
        if query.count == prefix.count || prefix.hasSuffix("/") {
            return true
        }
        let nextIndex = query.index(query.startIndex, offsetBy: prefix.count)
        let nextChar = query[nextIndex]
        return nextChar == "/" || nextChar == "?" || nextChar == "#"
    }

    private static func liveLoginMatchesRecord(
        detail: PlaintextCipher,
        login: PlaintextLogin,
        serviceIdentifier: String,
        user: String
    ) -> Bool {
        let liveUsername = login.username ?? ""
        let trimmedUsername = liveUsername.trimmingCharacters(in: .whitespacesAndNewlines)
        let fallbackUser = trimmedUsername.isEmpty ? detail.name : trimmedUsername
        guard user == liveUsername || user == trimmedUsername || user == fallbackUser else {
            return false
        }

        guard let serviceNormalized = BlindIndex.normalizeDomain(serviceIdentifier) else {
            return false
        }

        let uriMetadata = login.uris.map { entry in
            DecryptedURIMetadata(
                rawURI: entry.uri,
                normalized: BlindIndex.normalizeDomain(entry.uri),
                match: entry.match
            )
        }
        return bestMatchingURI(
            in: uriMetadata,
            queryRaw: serviceIdentifier,
            queryNormalized: serviceNormalized
        ) != nil
    }

    private static func metadataMatchesSearch(
        _ metadata: LoginDisplayMetadata,
        loweredQuery: String
    ) -> Bool {
        if metadata.title.lowercased().contains(loweredQuery) {
            return true
        }
        if let username = metadata.username, username.lowercased().contains(loweredQuery) {
            return true
        }
        if metadata.domains.contains(where: { $0.lowercased().contains(loweredQuery) }) {
            return true
        }
        for pk in metadata.passkeys where pk.isDiscoverable {
            if pk.rpID.lowercased().contains(loweredQuery)
                || (pk.rpName?.lowercased().contains(loweredQuery) ?? false)
                || (pk.userName?.lowercased().contains(loweredQuery) ?? false)
                || (pk.userDisplayName?.lowercased().contains(loweredQuery) ?? false) {
                return true
            }
        }
        return false
    }

    private static func sortRankedCandidates(_ ranked: [RankedCandidate]) -> [CredentialCandidate] {
        ranked.sorted { lhs, rhs in
            if lhs.isExactMatch != rhs.isExactMatch {
                return lhs.isExactMatch && !rhs.isExactMatch
            }
            switch (lhs.recentRank, rhs.recentRank) {
            case let (l?, r?) where l != r:
                return l < r
            case (_?, nil):
                return true
            case (nil, _?):
                return false
            default:
                break
            }
            if lhs.candidate.isPendingHandoff != rhs.candidate.isPendingHandoff {
                return lhs.candidate.isPendingHandoff && !rhs.candidate.isPendingHandoff
            }
            let titleOrder = lhs.candidate.title.localizedCaseInsensitiveCompare(rhs.candidate.title)
            if titleOrder != .orderedSame {
                return titleOrder == .orderedAscending
            }
            let lhsUser = lhs.candidate.username ?? ""
            let rhsUser = rhs.candidate.username ?? ""
            if lhsUser != rhsUser {
                return lhsUser < rhsUser
            }
            if lhs.candidate.kind.rawValue != rhs.candidate.kind.rawValue {
                return lhs.candidate.kind.rawValue < rhs.candidate.kind.rawValue
            }
            return lhs.candidate.id < rhs.candidate.id
        }.map(\.candidate)
    }

    private static func effectiveUser(username: String?, title: String) -> String {
        if let trimmed = username?.trimmingCharacters(in: .whitespacesAndNewlines),
           !trimmed.isEmpty {
            return trimmed
        }
        return title
    }

    private static func effectivePasskeyUser(
        passkeyUserName: String?,
        passkeyDisplayName: String?,
        loginUsername: String?,
        title: String
    ) -> String {
        for candidate in [passkeyUserName, passkeyDisplayName, loginUsername] {
            if let trimmed = candidate?.trimmingCharacters(in: .whitespacesAndNewlines),
               !trimmed.isEmpty {
                return trimmed
            }
        }
        return title
    }

    private static func candidatePasskeyUsers(
        passkeyUserName: String?,
        passkeyDisplayName: String?,
        loginUsername: String?,
        title: String
    ) -> [String] {
        var result: [String] = []
        var seen = Set<String>()
        for raw in [passkeyUserName, passkeyDisplayName, loginUsername, title] {
            guard let raw else { continue }
            if !raw.isEmpty, seen.insert(raw).inserted {
                result.append(raw)
            }
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty, seen.insert(trimmed).inserted {
                result.append(trimmed)
            }
        }
        return result
    }

    private static func verifyPasskeyRecordIdentifier(
        _ recordIdentifier: String,
        accountID: String,
        expectedCipherID: String,
        normalizedRPID: String,
        candidateUsers: [String]
    ) -> Bool {
        for user in candidateUsers {
            if let decodedID = CredentialRecordIdentifier.decode(
                recordIdentifier,
                expectedAccountID: accountID,
                expectedKind: .passkey,
                expectedServiceIdentifier: normalizedRPID,
                expectedUser: user
            ), decodedID == expectedCipherID {
                return true
            }
        }
        return false
    }

    private static func hasValidRecordIdentifierEnvelope(_ value: String) -> Bool {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 3 && parts[0] == "v4" && !parts[1].isEmpty && !parts[2].isEmpty
    }

    private static func credentialIDBlindIndexRepresentations(_ credentialID: Data) -> [String] {
        var representations: [String] = [
            Base64URL.encode(credentialID),
            credentialID.base64EncodedString(),
        ]
        if credentialID.count == 16 {
            let uuidString = credentialID.withUnsafeBytes { raw -> String in
                let b = raw.bindMemory(to: UInt8.self)
                let uuid = UUID(uuid: (
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                    b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
                ))
                return uuid.uuidString
            }
            representations.append(uuidString.lowercased())
            representations.append(uuidString.uppercased())
        }
        return representations
    }

    private static func decodeCredentialIDBytes(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.count == 36, trimmed.contains("-"), let uuid = UUID(uuidString: trimmed) {
            return withUnsafeBytes(of: uuid.uuid) { Data($0) }
        }
        return decodeBinaryField(trimmed)
    }

    private static func decodeBinaryField(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let decoded = Base64URL.decode(trimmed) {
            return decoded
        }
        if let decoded = Data(base64Encoded: trimmed) {
            return decoded
        }
        return nil
    }

    private static func parseSignCount(_ raw: String?) -> UInt32 {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              let value = UInt32(trimmed) else {
            return 0
        }
        return value
    }

    private static func makeCipherRecordInput(from row: CipherRow) -> CipherRecordInput? {
        guard let type = CipherType(rawValue: row.type),
              let rawName = row.encName,
              let encName = try? EncString(parsing: rawName) else {
            return nil
        }
        let encNotes = row.encNotes.flatMap { try? EncString(parsing: $0) }
        let encCipherKey: EncString?
        if let rawCipherKey = row.encCipherKey, !rawCipherKey.isEmpty {
            guard let parsed = try? EncString(parsing: rawCipherKey) else {
                return nil
            }
            encCipherKey = parsed
        } else {
            encCipherKey = nil
        }

        return CipherRecordInput(
            id: row.id,
            accountID: row.accountID,
            type: type,
            folderID: row.folderID,
            organizationID: row.organizationID,
            favorite: row.favorite,
            reprompt: row.reprompt,
            edit: row.edit,
            viewPassword: row.viewPassword,
            revisionDate: BitwardenJSON.parseISO8601Date(row.revisionDate) ?? Date(timeIntervalSince1970: 0),
            creationDate: BitwardenJSON.parseISO8601Date(row.creationDate),
            deletedDate: row.deletedDate.flatMap(BitwardenJSON.parseISO8601Date),
            archivedDate: row.archivedDate.flatMap(BitwardenJSON.parseISO8601Date),
            encName: encName,
            encNotes: encNotes,
            encBlob: row.encBlob,
            encCipherKey: encCipherKey
        )
    }

    private static func mapBiometricError(_ error: SecurityBridgeError) -> VaultReaderError {
        switch error {
        case .invalidUserKey:
            return .invalidCredentialMaterial
        case .unavailable, .notFound, .userCanceled, .authenticationFailed, .passwordFallback:
            return .biometricUnavailable
        default:
            return .storageError(error.localizedDescription)
        }
    }

    private func decryptOptionalString(
        _ encString: EncString?,
        accountID: String,
        organizationID: String?,
        cipherKey: SymmetricCryptoKey?
    ) async -> String? {
        guard let encString else { return nil }
        return try? await keyring.decryptString(
            encString,
            accountID: accountID,
            organizationID: organizationID,
            cipherKey: cipherKey
        )
    }

    private static func mapStorageError(_ error: any Error) -> VaultReaderError {
        if let readerError = error as? VaultReaderError {
            return readerError
        }
        return .storageError(String(describing: error))
    }
}
