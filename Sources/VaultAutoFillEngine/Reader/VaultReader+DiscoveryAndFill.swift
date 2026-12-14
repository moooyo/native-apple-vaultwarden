import Foundation
import VaultPrimitives

extension VaultReader {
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

        // 1. O(1) blind-indexed password and one-time code discovery (including equivalent domains
        //    and `.regex` URI rules).
        let equivalentMatcher = equivalentDomainMatcher()
        if (wantPassword || wantOTP), let normalized = BlindIndex.normalizeDomain(domain) {
            let equivalentRegDomains = Array(
                equivalentMatcher.equivalentDomains(for: normalized.registrableDomain)
            )
            let domainTokens = try await computeBlindTokens(
                accountID: accountID,
                scope: .domain,
                values: [normalized.host]
            )
            let etldTokens = try await computeBlindTokens(
                accountID: accountID,
                scope: .etldPlusOne,
                values: equivalentRegDomains.isEmpty ? [normalized.registrableDomain] : equivalentRegDomains
            )
            let regexTokens = try await computeBlindTokens(
                accountID: accountID,
                scope: .regexURI,
                values: [BlindIndex.regexSentinelValue]
            )

            let snapshot = try requireSnapshot()
            let exactRows: [AutoFillSnapshotCipher]
            let registrableRows: [AutoFillSnapshotCipher]
            let regexRows: [AutoFillSnapshotCipher]
            do {
                exactRows = try snapshot.ciphersMatchingBlindTokens(
                    scope: .domain,
                    tokenHashes: domainTokens
                )
                registrableRows = try snapshot.ciphersMatchingBlindTokens(
                    scope: .etldPlusOne,
                    tokenHashes: etldTokens
                )
                regexRows = try snapshot.ciphersMatchingBlindTokens(
                    scope: .regexURI,
                    tokenHashes: regexTokens
                )
            } catch {
                throw Self.mapStorageError(error)
            }

            var seenRowIDs = Set<String>()
            var matchedRows: [AutoFillSnapshotCipher] = []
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
                    queryNormalized: normalized,
                    equivalentDomains: equivalentMatcher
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
                            || stagedNorm.registrableDomain == normalized.registrableDomain
                            || equivalentMatcher.areEquivalent(stagedNorm.registrableDomain, normalized.registrableDomain) else {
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
        // WebAuthn requires strict exact `rpId` matching (never walk up parent domains).
        if wantPasskey, let normalizedRPID = BlindIndex.normalizeRPID(domain) {
            let rpTokens = try await computeBlindTokens(
                accountID: accountID,
                scope: .rpID,
                values: [normalizedRPID]
            )

            let snapshot = try requireSnapshot()
            let passkeyRows: [AutoFillSnapshotCipher]
            do {
                passkeyRows = try snapshot.ciphersMatchingBlindTokens(
                    scope: .rpID,
                    tokenHashes: rpTokens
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
                          passkey.rpID == normalizedRPID else {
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
                                isExactDomainMatch: true
                            ),
                            isExactMatch: true,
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

        let snapshot = try requireSnapshot()

        if trimmedQuery.isEmpty {
            let recentRows: [AutoFillSnapshotCipher]
            do {
                recentRows = try snapshot.recentLoginCiphers(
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
        var prioritizedRows: [AutoFillSnapshotCipher] = []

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
                let domainHits = try snapshot.ciphersMatchingBlindTokens(
                    scope: .domain,
                    tokenHashes: domainTokens
                )
                let etldHits = try snapshot.ciphersMatchingBlindTokens(
                    scope: .etldPlusOne,
                    tokenHashes: etldTokens
                )
                let rpHits = rpTokens.isEmpty ? [] : try snapshot.ciphersMatchingBlindTokens(
                    scope: .rpID,
                    tokenHashes: rpTokens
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

        // Stream remaining active login ciphers one 64 KiB page at a time so title/username
        // searches work across large vaults without materializing the full snapshot in RAM.
        let retainedCap = max(boundedLimit * 4, boundedLimit)
        do {
            try await snapshot.forEachCipherPage { pageCiphers in
                for row in pageCiphers {
                    guard row.type == CipherType.login.rawValue,
                          !evaluatedRowIDs.contains(row.id) else {
                        continue
                    }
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
                if ranked.count > retainedCap {
                    ranked = Array(Self.sortedRankedEntries(ranked).prefix(boundedLimit))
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

        // Check un-drained confirmed password saves first so freshly saved/updated credentials
        // work immediately before host-app drain — unless the target cipher is reprompt-protected
        // or read-only in the latest snapshot.
        if let staged = await matchingConfirmedPasswordSave(
            accountID: session.accountID,
            cipherOrEntryID: rawCipherID,
            serviceIdentifier: serviceIdentifier,
            user: user
        ) {
            if let targetID = staged.targetCipherID,
               let snapshot = try? requireSnapshot(),
               let existingRow = try? snapshot.cipher(id: snapshot.resolveCipherID(targetID)) {
                guard existingRow.reprompt == 0 else {
                    throw VaultReaderError.repromptRequired
                }
                guard existingRow.edit else {
                    throw VaultReaderError.invalidCredentialMaterial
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
            let resolvedID = snapshot.resolveCipherID(candidate.cipherID)
            guard let row = try? snapshot.cipher(id: resolvedID) else { return false }
            return row.edit && row.reprompt == 0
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
            if let targetID = staged.targetCipherID,
               let snapshot = try? requireSnapshot(),
               let existingRow = try? snapshot.cipher(id: snapshot.resolveCipherID(targetID)) {
                guard existingRow.reprompt == 0 else {
                    throw VaultReaderError.repromptRequired
                }
                guard existingRow.edit else {
                    throw VaultReaderError.invalidCredentialMaterial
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

    // MARK: - Display-Metadata-Only Extraction (Listing / Search)

    struct DecryptedURIMetadata {
        let rawURI: String
        let normalized: NormalizedDomain?
        let match: UriMatchType?
    }

    struct PasskeyDisplayMetadata {
        let credentialID: Data
        let rpID: String
        let rpName: String?
        let userName: String?
        let userDisplayName: String?
        let isDiscoverable: Bool
    }

    struct LoginDisplayMetadata {
        let title: String
        let username: String?
        let uris: [DecryptedURIMetadata]
        let domains: [String]
        let hasPassword: Bool
        let hasTOTP: Bool
        let passkeys: [PasskeyDisplayMetadata]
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

    /// Decrypts ONLY display metadata (`name`, `username`, `uris`, and non-secret passkey
    /// descriptors) for a login cipher row. Strictly NEVER decrypts `password`, `totp`, `notes`,
    /// or FIDO2 `keyValue` private keys.
    func extractLoginDisplayMetadata(
        row: AutoFillSnapshotCipher,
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
        row: AutoFillSnapshotCipher,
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

    func loadActiveLoginDetail(
        cipherID: String,
        accountID: String
    ) async throws -> (AutoFillSnapshotCipher, PlaintextCipher) {
        let snapshot = try requireSnapshot()
        let resolvedID = snapshot.resolveCipherID(cipherID)
        let row: AutoFillSnapshotCipher?
        do {
            row = try snapshot.cipher(id: resolvedID)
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
