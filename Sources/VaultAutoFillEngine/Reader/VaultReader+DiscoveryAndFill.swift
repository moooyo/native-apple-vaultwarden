import Foundation
import VaultPrimitives

extension VaultReader {
    // MARK: - O(log N) Blind-Indexed Discovery & Streaming Picker Search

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

    /// Discovers AutoFill credential candidates for `domain` using O(log N) `.ovsnap` v5
    /// fence-pointer blind-index `pread` lookups (zero full-vault scan, zero `0x0030` blob I/O,
    /// zero secret decryption) and merges un-drained entries from `AutoFillEventInbox`.
    public func candidates(
        forDomain domain: String,
        kind: CredentialCandidateKind? = nil
    ) async throws -> [CredentialCandidate] {
        let session = try await requireActiveSession()
        let accountID = session.accountID
        let snapshot = try requireSnapshot()

        let recentRanks = await recentCipherRanks(accountID: accountID)
        let wantPassword = (kind == nil || kind == .password)
        let wantOTP = (kind == nil || kind == .oneTimeCode)
        let wantPasskey = (kind == nil || kind == .passkey)

        var ranked: [RankedCandidate] = []
        let equivalentMatcher = equivalentDomainMatcher()

        // 1. Password and one-time code discovery via `idx_host` (0x0012), `idx_base_domain`
        //    (0x0011 across equivalent domains), and optional `sec_special_uri_rules` (0x0015).
        if (wantPassword || wantOTP), let normalized = BlindIndex.normalizeDomain(domain) {
            let candidateLocators = try collectDomainCandidateLocators(
                snapshot: snapshot,
                queryRaw: domain,
                normalized: normalized,
                equivalentMatcher: equivalentMatcher
            )

            var emittedPasswordCipherIDs = Set<String>()

            for locator in candidateLocators {
                let display: OVSnapDisplayRecord
                do {
                    display = try snapshot.displayRecord(at: locator)
                } catch {
                    throw Self.mapStorageError(error)
                }
                guard display.type == CipherType.login.rawValue else { continue }

                let uriMetadata = Self.decryptedURIs(from: display)
                guard let uriMatch = Self.bestMatchingURI(
                    in: uriMetadata,
                    queryRaw: domain,
                    queryNormalized: normalized,
                    equivalentDomains: equivalentMatcher
                ) else {
                    continue
                }

                let recentRank = recentRanks[display.id]
                let isRecent = recentRank != nil
                let fallbackUser = Self.effectiveUser(username: display.username, title: display.title)

                if wantPassword && display.hasPassword {
                    emittedPasswordCipherIDs.insert(display.id)
                    let recordID = CredentialRecordIdentifier.encode(
                        accountID: accountID,
                        cipherID: display.id,
                        kind: .password,
                        serviceIdentifier: uriMatch.host,
                        user: fallbackUser
                    )
                    ranked.append(
                        RankedCandidate(
                            candidate: CredentialCandidate(
                                id: recordID,
                                cipherID: display.id,
                                accountID: accountID,
                                kind: .password,
                                title: display.title,
                                username: display.username,
                                domain: uriMatch.host,
                                rpID: nil,
                                credentialID: nil,
                                hasTOTP: display.hasTOTP,
                                isPendingHandoff: false,
                                recentlyUsed: isRecent,
                                isExactDomainMatch: uriMatch.isExactHost
                            ),
                            isExactMatch: uriMatch.isExactHost,
                            recentRank: recentRank
                        )
                    )
                }

                if wantOTP && display.hasTOTP {
                    let recordID = CredentialRecordIdentifier.encode(
                        accountID: accountID,
                        cipherID: display.id,
                        kind: .oneTimeCode,
                        serviceIdentifier: uriMatch.host,
                        user: fallbackUser
                    )
                    ranked.append(
                        RankedCandidate(
                            candidate: CredentialCandidate(
                                id: recordID,
                                cipherID: display.id,
                                accountID: accountID,
                                kind: .oneTimeCode,
                                title: display.title,
                                username: display.username,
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
                            || stagedNorm.registrableDomain == normalized.registrableDomain
                            || equivalentMatcher.areEquivalent(stagedNorm.registrableDomain, normalized.registrableDomain) else {
                        continue
                    }
                    let backingID = staged.targetCipherID ?? staged.id
                    if staged.targetCipherID != nil && emittedPasswordCipherIDs.contains(backingID) {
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

        // 2. Passkey discovery via `idx_rp_id` (0x0013) + un-drained handoff merge.
        // WebAuthn requires strict exact `rpId` matching (never walk up parent domains).
        if wantPasskey, let normalizedRPID = BlindIndex.normalizeRPID(domain) {
            var seenCredentialIDs = Set<Data>()
            let rpLocators: [OVSnapRecordLocator]
            do {
                rpLocators = Self.deduplicateAndOrderByMetaPage(
                    try snapshot.lookupBlindIndex(.rpID, key: normalizedRPID)
                )
            } catch {
                throw Self.mapStorageError(error)
            }

            for locator in rpLocators {
                let display: OVSnapDisplayRecord
                do {
                    display = try snapshot.displayRecord(at: locator)
                } catch {
                    throw Self.mapStorageError(error)
                }
                guard display.type == CipherType.login.rawValue else { continue }
                let recentRank = recentRanks[display.id]
                let isRecent = recentRank != nil

                for passkey in display.passkeys {
                    guard passkey.isDiscoverable,
                          passkey.rpID == normalizedRPID else {
                        continue
                    }
                    guard seenCredentialIDs.insert(passkey.credentialID).inserted else {
                        continue
                    }
                    let passkeyUser = Self.effectivePasskeyUser(
                        passkeyUserName: passkey.userName,
                        passkeyDisplayName: passkey.userDisplayName,
                        loginUsername: display.username,
                        title: display.title
                    )
                    let recordID = CredentialRecordIdentifier.encode(
                        accountID: accountID,
                        cipherID: display.id,
                        kind: .passkey,
                        serviceIdentifier: passkey.rpID,
                        user: passkeyUser
                    )
                    let displayTitle = passkey.rpName.flatMap { $0.isEmpty ? nil : $0 } ?? display.title
                    ranked.append(
                        RankedCandidate(
                            candidate: CredentialCandidate(
                                id: recordID,
                                cipherID: display.id,
                                accountID: accountID,
                                kind: .passkey,
                                title: displayTitle,
                                username: passkeyUser,
                                domain: passkey.rpID,
                                rpID: passkey.rpID,
                                credentialID: passkey.credentialID,
                                hasTOTP: display.hasTOTP,
                                isPendingHandoff: false,
                                recentlyUsed: isRecent,
                                isExactDomainMatch: true
                            ),
                            isExactMatch: true,
                            recentRank: recentRank
                        )
                    )
                }
            }

            // Merge un-drained passkeys staged by the AutoFill extension.
            let pendingRegistrations = try await loadPendingPasskeys(accountID: accountID)
            for staged in pendingRegistrations {
                guard let stagedRPID = BlindIndex.normalizeRPID(staged.rpId),
                      stagedRPID == normalizedRPID else {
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
                    isExactDomainMatch: true
                )
                ranked.append(
                    RankedCandidate(
                        candidate: candidate,
                        isExactMatch: true,
                        recentRank: candidate.recentlyUsed ? recentRanks[candidate.cipherID] : nil
                    )
                )
            }
        }

        return Self.sortRankedCandidates(ranked)
    }

    /// Bounded O(1)-RAM streaming display-metadata search for the AutoFill manual credential picker.
    ///
    /// Streams strictly section `0x0020` `.login` zero-secret display pages — never touches
    /// `0x0030` encrypted blobs and never decrypts passwords, TOTP seeds, or FIDO2 private keys.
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

        let snapshot = try requireSnapshot()

        if trimmedQuery.isEmpty {
            let recentRecords: [OVSnapDisplayRecord]
            do {
                recentRecords = try snapshot.recentLoginDisplayRecords(limit: boundedLimit)
            } catch {
                throw Self.mapStorageError(error)
            }

            for record in recentRecords {
                appendSearchCandidates(
                    from: record,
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

        // Stream strictly `.login` zero-secret display pages (`0x0020`) with bounded Top-K retention.
        let retainedCap = max(boundedLimit * 4, boundedLimit)
        do {
            try snapshot.streamDisplayPages(category: .login) { pageRecords in
                for record in pageRecords {
                    guard Self.displayRecordMatchesSearch(record, loweredQuery: loweredQuery) else {
                        continue
                    }
                    let exact = record.title.lowercased() == loweredQuery
                        || record.domains.contains(loweredQuery)
                    appendSearchCandidates(
                        from: record,
                        accountID: accountID,
                        recentRanks: recentRanks,
                        isExactMatch: exact,
                        seenPasskeyCredIDs: &seenDBPasskeyCredIDs,
                        into: &ranked
                    )
                    if ranked.count > retainedCap {
                        ranked = Array(Self.sortedRankedEntries(ranked).prefix(boundedLimit))
                    }
                }
                return true
            }
        } catch {
            throw Self.mapStorageError(error)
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

        if let staged = await matchingConfirmedPasswordSave(
            accountID: session.accountID,
            cipherOrEntryID: rawCipherID,
            serviceIdentifier: serviceIdentifier,
            user: user
        ) {
            if let targetID = staged.targetCipherID {
                let snapshot = try requireSnapshot()
                let existingDisplay: OVSnapDisplayRecord?
                do {
                    existingDisplay = try snapshot.displayRecord(cipherID: targetID)
                } catch {
                    throw Self.mapStorageError(error)
                }
                if let existingDisplay {
                    guard existingDisplay.reprompt == 0 else {
                        throw VaultReaderError.repromptRequired
                    }
                    guard existingDisplay.edit else {
                        throw VaultReaderError.invalidCredentialMaterial
                    }
                }
            }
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
            user: user,
            equivalentDomains: equivalentDomainMatcher()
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

    /// Returns password candidates matching `domain` that are eligible for in-place update
    /// (`edit == true` and `reprompt == 0`), excluding read-only and master-password-protected items.
    public func editablePasswordCandidates(
        forDomain domain: String
    ) async throws -> [CredentialCandidate] {
        let allMatches = try await candidates(forDomain: domain, kind: .password)
        let snapshot = try requireSnapshot()
        return allMatches.filter { candidate in
            if candidate.isPendingHandoff { return false }
            guard let display = try? snapshot.displayRecord(cipherID: candidate.cipherID) else { return false }
            return display.edit && display.reprompt == 0
        }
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
            if let targetID = staged.targetCipherID {
                let snapshot = try requireSnapshot()
                let existingDisplay: OVSnapDisplayRecord?
                do {
                    existingDisplay = try snapshot.displayRecord(cipherID: targetID)
                } catch {
                    throw Self.mapStorageError(error)
                }
                if let existingDisplay {
                    guard existingDisplay.reprompt == 0 else {
                        throw VaultReaderError.repromptRequired
                    }
                    guard existingDisplay.edit else {
                        throw VaultReaderError.invalidCredentialMaterial
                    }
                }
            }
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
            user: user,
            equivalentDomains: equivalentDomainMatcher()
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

    // MARK: - v5 Blind Index Candidate Collection & Display Helpers

    struct DecryptedURIMetadata {
        let rawURI: String
        let normalized: NormalizedDomain?
        let match: UriMatchType?
    }

    struct URIMatchResult {
        let host: String
        let isExactHost: Bool
    }

    struct RankedCandidate {
        let candidate: CredentialCandidate
        let isExactMatch: Bool
        let recentRank: Int?
    }

    static func decryptedURIs(from record: OVSnapDisplayRecord) -> [DecryptedURIMetadata] {
        record.uris.map { uri in
            let normalized: NormalizedDomain?
            if let host = uri.host, let reg = uri.registrableDomain {
                normalized = NormalizedDomain(host: host, registrableDomain: reg)
            } else {
                normalized = nil
            }
            return DecryptedURIMetadata(
                rawURI: uri.rawURI,
                normalized: normalized,
                match: uri.matchType.flatMap(UriMatchType.init(rawValue:))
            )
        }
    }

    static func deduplicateAndOrderByMetaPage(_ locators: [OVSnapRecordLocator]) -> [OVSnapRecordLocator] {
        var seen = Set<UInt32>()
        seen.reserveCapacity(locators.count)
        var unique: [OVSnapRecordLocator] = []
        unique.reserveCapacity(locators.count)
        for loc in locators {
            if seen.insert(loc.recordIndex).inserted {
                unique.append(loc)
            }
        }
        unique.sort { lhs, rhs in
            if lhs.metaPage != rhs.metaPage { return lhs.metaPage < rhs.metaPage }
            return lhs.metaSlot < rhs.metaSlot
        }
        return unique
    }

    private func collectDomainCandidateLocators(
        snapshot: AutoFillSnapshotReader,
        queryRaw: String,
        normalized: NormalizedDomain,
        equivalentMatcher: EquivalentDomainMatcher
    ) throws -> [OVSnapRecordLocator] {
        var allLocators: [OVSnapRecordLocator] = []

        do {
            // Exact host lookup (`0x0012`) covers `.host`, `.domain`, normalizable `.startsWith` & `.exact`.
            let hostHits = try snapshot.lookupBlindIndex(.host, key: normalized.host)
            allLocators.append(contentsOf: hostHits)

            // Base domain lookup (`0x0011`) across the target domain and all equivalent domains.
            let equivalentBases = equivalentMatcher.equivalentDomains(for: normalized.registrableDomain)
            for baseDomain in equivalentBases.sorted() {
                let baseHits = try snapshot.lookupBlindIndex(.baseDomain, key: baseDomain)
                allLocators.append(contentsOf: baseHits)
            }

            // Optional special URI rules (`0x0015`: `.regex` + unnormalizable `.startsWith`/`.exact`).
            // Zero I/O when `hasSpecialURIRules == false`.
            if snapshot.hasSpecialURIRules {
                try snapshot.streamSpecialURIRules { rules in
                    for rule in rules {
                        let singleURI = DecryptedURIMetadata(
                            rawURI: rule.rawURI,
                            normalized: BlindIndex.normalizeDomain(rule.rawURI),
                            match: UriMatchType(rawValue: rule.matchType)
                        )
                        if Self.bestMatchingURI(
                            in: [singleURI],
                            queryRaw: queryRaw,
                            queryNormalized: normalized,
                            equivalentDomains: equivalentMatcher
                        ) != nil {
                            allLocators.append(rule.locator)
                        }
                    }
                    return true
                }
            }
        } catch {
            throw Self.mapStorageError(error)
        }

        return Self.deduplicateAndOrderByMetaPage(allLocators)
    }

    private func appendSearchCandidates(
        from record: OVSnapDisplayRecord,
        accountID: String,
        recentRanks: [String: Int],
        isExactMatch: Bool,
        seenPasskeyCredIDs: inout Set<Data>,
        into ranked: inout [RankedCandidate]
    ) {
        let recentRank = recentRanks[record.id]
        let isRecent = recentRank != nil
        let primaryDomain = record.domains.first
        let fallbackUser = Self.effectiveUser(username: record.username, title: record.title)

        if record.hasPassword {
            let candidateID: String
            if let primaryDomain {
                candidateID = CredentialRecordIdentifier.encode(
                    accountID: accountID,
                    cipherID: record.id,
                    kind: .password,
                    serviceIdentifier: primaryDomain,
                    user: fallbackUser
                )
            } else {
                candidateID = "\(record.id):\(CredentialCandidateKind.password.rawValue)"
            }
            ranked.append(
                RankedCandidate(
                    candidate: CredentialCandidate(
                        id: candidateID,
                        cipherID: record.id,
                        accountID: accountID,
                        kind: .password,
                        title: record.title,
                        username: record.username,
                        domain: primaryDomain,
                        rpID: nil,
                        credentialID: nil,
                        hasTOTP: record.hasTOTP,
                        isPendingHandoff: false,
                        recentlyUsed: isRecent
                    ),
                    isExactMatch: isExactMatch,
                    recentRank: recentRank
                )
            )
        }

        if record.hasTOTP {
            let candidateID: String
            if let primaryDomain {
                candidateID = CredentialRecordIdentifier.encode(
                    accountID: accountID,
                    cipherID: record.id,
                    kind: .oneTimeCode,
                    serviceIdentifier: primaryDomain,
                    user: fallbackUser
                )
            } else {
                candidateID = "\(record.id):\(CredentialCandidateKind.oneTimeCode.rawValue)"
            }
            ranked.append(
                RankedCandidate(
                    candidate: CredentialCandidate(
                        id: candidateID,
                        cipherID: record.id,
                        accountID: accountID,
                        kind: .oneTimeCode,
                        title: record.title,
                        username: record.username,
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

        for passkey in record.passkeys where passkey.isDiscoverable {
            guard seenPasskeyCredIDs.insert(passkey.credentialID).inserted else { continue }
            let passkeyUser = Self.effectivePasskeyUser(
                passkeyUserName: passkey.userName,
                passkeyDisplayName: passkey.userDisplayName,
                loginUsername: record.username,
                title: record.title
            )
            let recordID = CredentialRecordIdentifier.encode(
                accountID: accountID,
                cipherID: record.id,
                kind: .passkey,
                serviceIdentifier: passkey.rpID,
                user: passkeyUser
            )
            let displayTitle = passkey.rpName.flatMap { $0.isEmpty ? nil : $0 } ?? record.title
            ranked.append(
                RankedCandidate(
                    candidate: CredentialCandidate(
                        id: recordID,
                        cipherID: record.id,
                        accountID: accountID,
                        kind: .passkey,
                        title: displayTitle,
                        username: passkeyUser,
                        domain: passkey.rpID,
                        rpID: passkey.rpID,
                        credentialID: passkey.credentialID,
                        hasTOTP: record.hasTOTP,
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

    func loadActiveLoginDetail(
        cipherID: String,
        accountID: String
    ) async throws -> (AutoFillSnapshotCipher, PlaintextCipher) {
        let snapshot = try requireSnapshot()
        let row: AutoFillSnapshotCipher?
        do {
            row = try snapshot.cipher(id: cipherID)
        } catch {
            throw Self.mapStorageError(error)
        }

        guard let row,
              row.type == CipherType.login.rawValue else {
            throw VaultReaderError.notFound
        }

        guard row.reprompt == 0 else {
            throw VaultReaderError.repromptRequired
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
}
