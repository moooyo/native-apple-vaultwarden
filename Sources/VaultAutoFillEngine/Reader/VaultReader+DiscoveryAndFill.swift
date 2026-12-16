import Foundation
import VaultPrimitives

extension VaultReader {
    // MARK: - Candidate Discovery & Search

    public func candidates(
        forDomain domain: String,
        kind: CredentialCandidateKind? = nil
    ) async throws -> [CredentialCandidate] {
        try await candidates(forDomains: [domain], kind: kind)
    }

    public func candidates(
        forDomains domains: [String],
        kind: CredentialCandidateKind? = nil
    ) async throws -> [CredentialCandidate] {
        let (accountID, snapshot) = try await requireActiveSession()
        let equivalentMatcher = equivalentDomainMatcher()

        var normalizedQueries: [(raw: String, normalized: NormalizedDomain, rpID: String?)] = []
        var seenRaw = Set<String>()
        for raw in domains {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, seenRaw.insert(trimmed).inserted,
                  let normalized = DomainNormalizer.normalizeDomain(trimmed) else {
                continue
            }
            normalizedQueries.append((trimmed, normalized, DomainNormalizer.normalizeRPID(normalized.host)))
        }
        if domains.isEmpty {
            return try await searchCandidates(query: "", kind: kind)
        }
        guard !normalizedQueries.isEmpty else { return [] }

        let recentIDs = await snapshot.recentLoginRecords(limit: Self.recentLookupLimit).map(\.id)
        let recentRankByCipher = Dictionary(uniqueKeysWithValues: recentIDs.enumerated().map { ($1, $0) })

        // Collect candidate display records from in-memory OVS2 indexes.
        var candidateRecordsByID: [String: AutoFillDisplayRecord] = [:]
        for query in normalizedQueries {
            let eqDomains = equivalentMatcher.equivalentDomains(for: query.normalized.registrableDomain)
            for domain in eqDomains {
                for rec in await snapshot.records(forBaseDomain: domain) {
                    candidateRecordsByID[rec.id] = rec
                }
            }
            for rec in await snapshot.records(forHost: query.normalized.host) {
                candidateRecordsByID[rec.id] = rec
            }
            if let rpID = query.rpID {
                for rec in await snapshot.records(forRPID: rpID) {
                    candidateRecordsByID[rec.id] = rec
                }
            }
        }
        for rule in await snapshot.allSpecialURIRules() {
            if let rec = await snapshot.record(at: rule.recordIndex) {
                candidateRecordsByID[rec.id] = rec
            }
        }

        var ranked: [RankedCandidate] = []
        var seenPasskeyKeys = Set<String>()

        for display in candidateRecordsByID.values where display.type == CipherType.login.rawValue {
            let recentRank = recentRankByCipher[display.id]
            let isRecent = recentRank != nil

            // Password / TOTP candidates via Bitwarden 5-mode URI matcher.
            if kind == nil || kind == .password || kind == .oneTimeCode {
                var bestMatch: URIMatchResult?
                let decryptedURIs = Self.decryptedURIs(from: display)
                for query in normalizedQueries {
                    if let match = Self.bestMatchingURI(
                        in: decryptedURIs,
                        queryRaw: query.raw,
                        queryNormalized: query.normalized,
                        equivalentDomains: equivalentMatcher
                    ) {
                        if bestMatch == nil || (match.isExactHost && !(bestMatch?.isExactHost ?? false)) {
                            bestMatch = match
                        }
                    }
                }

                if let bestMatch {
                    let effectiveUser = Self.effectiveUser(username: display.username, title: display.title)
                    if (kind == nil || kind == .password) && display.hasPassword {
                        let recordID = CredentialRecordIdentifier.encode(
                            accountID: accountID,
                            cipherID: display.id,
                            kind: .password,
                            serviceIdentifier: bestMatch.host,
                            user: effectiveUser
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
                                    domain: bestMatch.host,
                                    hasTOTP: display.hasTOTP,
                                    recentlyUsed: isRecent,
                                    isExactDomainMatch: bestMatch.isExactHost
                                ),
                                isExactMatch: bestMatch.isExactHost,
                                recentRank: recentRank
                            )
                        )
                    }
                    if (kind == nil || kind == .oneTimeCode) && display.hasTOTP {
                        let recordID = CredentialRecordIdentifier.encode(
                            accountID: accountID,
                            cipherID: display.id,
                            kind: .oneTimeCode,
                            serviceIdentifier: bestMatch.host,
                            user: effectiveUser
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
                                    domain: bestMatch.host,
                                    hasTOTP: true,
                                    recentlyUsed: isRecent,
                                    isExactDomainMatch: bestMatch.isExactHost
                                ),
                                isExactMatch: bestMatch.isExactHost,
                                recentRank: recentRank
                            )
                        )
                    }
                }
            }

            // Passkey candidates via strict RP ID match.
            if kind == nil || kind == .passkey {
                let queriedRPIDs = Set(normalizedQueries.compactMap(\.rpID))
                for pk in display.passkeys where queriedRPIDs.contains(pk.rpID) {
                    let dedupKey = "\(pk.rpID)|\(Base64URL.encode(pk.credentialID))"
                    guard seenPasskeyKeys.insert(dedupKey).inserted else { continue }
                    let user = pk.userName ?? pk.userDisplayName ?? display.username ?? display.title
                    let recordID = CredentialRecordIdentifier.encode(
                        accountID: accountID,
                        cipherID: display.id,
                        kind: .passkey,
                        serviceIdentifier: pk.rpID,
                        user: user
                    )
                    ranked.append(
                        RankedCandidate(
                            candidate: CredentialCandidate(
                                id: recordID,
                                cipherID: display.id,
                                accountID: accountID,
                                kind: .passkey,
                                title: pk.rpName ?? display.title,
                                username: pk.userName ?? display.username,
                                domain: pk.rpID,
                                rpID: pk.rpID,
                                credentialID: pk.credentialID,
                                hasTOTP: display.hasTOTP,
                                recentlyUsed: isRecent,
                                isExactDomainMatch: true
                            ),
                            isExactMatch: true,
                            recentRank: recentRank
                        )
                    )
                }
            }
        }

        // Merge un-drained inbox confirmed passwords and staged passkeys.
        let pending = (try? await cachedPendingInboxSnapshot(accountID: accountID)) ?? AutoFillInboxSnapshot()

        if kind == nil || kind == .password {
            var emittedPasswordIDs = Set(ranked.filter { $0.candidate.kind == .password }.map(\.candidate.cipherID))
            for staged in pending.confirmedPasswordSaves.reversed() {
                guard let stagedNorm = DomainNormalizer.normalizeDomain(staged.serviceIdentifier) else { continue }
                let backingID = staged.targetCipherID ?? staged.id
                guard emittedPasswordIDs.insert(backingID).inserted else { continue }

                var matchedExact = false
                var matchedAny = false
                for query in normalizedQueries {
                    if stagedNorm.host == query.normalized.host {
                        matchedAny = true
                        matchedExact = true
                        break
                    } else if stagedNorm.registrableDomain == query.normalized.registrableDomain
                                || equivalentMatcher.areEquivalent(stagedNorm.registrableDomain, query.normalized.registrableDomain) {
                        matchedAny = true
                    }
                }
                guard matchedAny else { continue }

                let title = staged.title.isEmpty ? stagedNorm.host : staged.title
                let recordID = CredentialRecordIdentifier.encode(
                    accountID: accountID,
                    cipherID: backingID,
                    kind: .password
                )
                ranked.append(
                    RankedCandidate(
                        candidate: CredentialCandidate(
                            id: recordID,
                            cipherID: backingID,
                            accountID: accountID,
                            kind: .password,
                            title: title,
                            username: staged.username.isEmpty ? nil : staged.username,
                            domain: stagedNorm.host,
                            isPendingHandoff: true,
                            recentlyUsed: true,
                            isExactDomainMatch: matchedExact
                        ),
                        isExactMatch: matchedExact,
                        recentRank: 0
                    )
                )
            }
        }

        if kind == nil || kind == .passkey {
            let queriedRPIDs = Set(normalizedQueries.compactMap(\.rpID))
            for staged in pending.passkeyRegistrations.reversed() {
                guard let stagedRP = DomainNormalizer.normalizeRPID(staged.rpId),
                      queriedRPIDs.contains(stagedRP) else {
                    continue
                }
                let dedupKey = "\(stagedRP)|\(Base64URL.encode(staged.credentialID))"
                guard seenPasskeyKeys.insert(dedupKey).inserted else { continue }
                let backingID = staged.cipherID ?? staged.id
                let recordID = CredentialRecordIdentifier.encode(
                    accountID: accountID,
                    cipherID: backingID,
                    kind: .passkey
                )
                ranked.append(
                    RankedCandidate(
                        candidate: CredentialCandidate(
                            id: recordID,
                            cipherID: backingID,
                            accountID: accountID,
                            kind: .passkey,
                            title: staged.rpName ?? stagedRP,
                            username: staged.userName,
                            domain: stagedRP,
                            rpID: stagedRP,
                            credentialID: staged.credentialID,
                            isPendingHandoff: true,
                            recentlyUsed: true,
                            isExactDomainMatch: true
                        ),
                        isExactMatch: true,
                        recentRank: 0
                    )
                )
            }
        }

        return Self.sortRankedCandidates(ranked).map(\.candidate)
    }

    public func searchCandidates(
        query: String,
        kind: CredentialCandidateKind? = nil,
        limit: Int = 50
    ) async throws -> [CredentialCandidate] {
        let (accountID, snapshot) = try await requireActiveSession()
        let boundedLimit = min(max(limit, 0), Self.maximumSearchLimit)
        guard boundedLimit > 0 else { return [] }

        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let loweredQuery = trimmed.isEmpty ? nil : trimmed.lowercased()

        let recentIDs = await snapshot.recentLoginRecords(limit: Self.recentLookupLimit).map(\.id)
        let recentRankByCipher = Dictionary(uniqueKeysWithValues: recentIDs.enumerated().map { ($1, $0) })

        let sourceRecords: [AutoFillDisplayRecord]
        if loweredQuery == nil {
            let recents = await snapshot.recentLoginRecords(limit: boundedLimit)
            if recents.count >= boundedLimit {
                sourceRecords = recents
            } else {
                var seen = Set(recents.map(\.id))
                var combined = recents
                for rec in await snapshot.allRecords() where rec.type == CipherType.login.rawValue {
                    if seen.insert(rec.id).inserted {
                        combined.append(rec)
                    }
                }
                sourceRecords = combined
            }
        } else {
            sourceRecords = await snapshot.allRecords()
        }

        var ranked: [RankedCandidate] = []
        var seenPasskeys = Set<String>()

        for display in sourceRecords where display.type == CipherType.login.rawValue {
            if let loweredQuery {
                let matches = display.title.lowercased().contains(loweredQuery)
                    || (display.username?.lowercased().contains(loweredQuery) ?? false)
                    || display.domains.contains { $0.lowercased().contains(loweredQuery) }
                    || display.passkeys.contains {
                        $0.rpID.lowercased().contains(loweredQuery)
                            || ($0.userName?.lowercased().contains(loweredQuery) ?? false)
                    }
                guard matches else { continue }
            }

            let recentRank = recentRankByCipher[display.id]
            let isRecent = recentRank != nil
            let primaryDomain = display.domains.first
            let exact = loweredQuery.map { q in
                display.title.lowercased() == q || display.domains.contains { $0.lowercased() == q }
            } ?? false

            if (kind == nil || kind == .password) && display.hasPassword {
                ranked.append(
                    RankedCandidate(
                        candidate: CredentialCandidate(
                            id: CredentialRecordIdentifier.encode(accountID: accountID, cipherID: display.id, kind: .password),
                            cipherID: display.id,
                            accountID: accountID,
                            kind: .password,
                            title: display.title,
                            username: display.username,
                            domain: primaryDomain,
                            hasTOTP: display.hasTOTP,
                            recentlyUsed: isRecent,
                            isExactDomainMatch: exact
                        ),
                        isExactMatch: exact,
                        recentRank: recentRank
                    )
                )
            }

            if (kind == nil || kind == .oneTimeCode) && display.hasTOTP {
                ranked.append(
                    RankedCandidate(
                        candidate: CredentialCandidate(
                            id: CredentialRecordIdentifier.encode(accountID: accountID, cipherID: display.id, kind: .oneTimeCode),
                            cipherID: display.id,
                            accountID: accountID,
                            kind: .oneTimeCode,
                            title: display.title,
                            username: display.username,
                            domain: primaryDomain,
                            hasTOTP: true,
                            recentlyUsed: isRecent,
                            isExactDomainMatch: exact
                        ),
                        isExactMatch: exact,
                        recentRank: recentRank
                    )
                )
            }

            if kind == nil || kind == .passkey {
                for pk in display.passkeys {
                    let dedupKey = "\(pk.rpID)|\(Base64URL.encode(pk.credentialID))"
                    guard seenPasskeys.insert(dedupKey).inserted else { continue }
                    ranked.append(
                        RankedCandidate(
                            candidate: CredentialCandidate(
                                id: CredentialRecordIdentifier.encode(accountID: accountID, cipherID: display.id, kind: .passkey),
                                cipherID: display.id,
                                accountID: accountID,
                                kind: .passkey,
                                title: pk.rpName ?? display.title,
                                username: pk.userName ?? display.username,
                                domain: pk.rpID,
                                rpID: pk.rpID,
                                credentialID: pk.credentialID,
                                hasTOTP: display.hasTOTP,
                                recentlyUsed: isRecent,
                                isExactDomainMatch: exact
                            ),
                            isExactMatch: exact,
                            recentRank: recentRank
                        )
                    )
                }
            }
        }

        if kind == nil || kind == .password {
            await appendConfirmedPasswordSaveSearchCandidates(
                accountID: accountID,
                loweredQuery: loweredQuery,
                into: &ranked
            )
        }

        if kind == nil || kind == .passkey {
            let pending = (try? await cachedPendingInboxSnapshot(accountID: accountID)) ?? AutoFillInboxSnapshot()
            for staged in pending.passkeyRegistrations.reversed() {
                guard let stagedRP = DomainNormalizer.normalizeRPID(staged.rpId) else { continue }
                let title = staged.rpName ?? stagedRP
                if let loweredQuery {
                    let matches = title.lowercased().contains(loweredQuery)
                        || stagedRP.lowercased().contains(loweredQuery)
                        || staged.userName.lowercased().contains(loweredQuery)
                    guard matches else { continue }
                }
                let dedupKey = "\(stagedRP)|\(Base64URL.encode(staged.credentialID))"
                guard seenPasskeys.insert(dedupKey).inserted else { continue }
                let backingID = staged.cipherID ?? staged.id
                let exact = loweredQuery.map { stagedRP.lowercased() == $0 || title.lowercased() == $0 } ?? false
                ranked.append(
                    RankedCandidate(
                        candidate: CredentialCandidate(
                            id: CredentialRecordIdentifier.encode(accountID: accountID, cipherID: backingID, kind: .passkey),
                            cipherID: backingID,
                            accountID: accountID,
                            kind: .passkey,
                            title: title,
                            username: staged.userName,
                            domain: stagedRP,
                            rpID: stagedRP,
                            credentialID: staged.credentialID,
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

        return Array(Self.sortRankedCandidates(ranked).prefix(boundedLimit).map(\.candidate))
    }

    // MARK: - Just-in-Time Password & TOTP Filling

    public func fillPassword(
        recordIdentifier: String,
        serviceIdentifier: String,
        user: String,
        includeTOTP: Bool = false,
        at date: Date = Date()
    ) async throws -> FilledPasswordCredential {
        let (accountID, snapshot) = try await requireActiveSession()
        guard let rawCipherID = CredentialRecordIdentifier.decode(
            recordIdentifier,
            expectedAccountID: accountID
        ) else {
            throw VaultReaderError.invalidRecordIdentifier
        }

        if let staged = await matchingConfirmedPasswordSave(
            accountID: accountID,
            cipherOrEntryID: rawCipherID,
            serviceIdentifier: serviceIdentifier,
            user: user
        ) {
            if let targetID = staged.targetCipherID,
               let existingDisplay = await snapshot.record(forCipherID: targetID),
               existingDisplay.reprompt != 0 {
                throw VaultReaderError.repromptRequired
            }
            let otp = await computeStagedPasswordTOTP(
                targetCipherID: staged.targetCipherID,
                accountID: accountID,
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

        let (row, detail) = try await loadActiveLoginDetail(cipherID: rawCipherID, accountID: accountID)
        guard let login = detail.login else { throw VaultReaderError.notFound }
        guard Self.liveLoginMatchesRecord(
            detail: detail,
            login: login,
            serviceIdentifier: serviceIdentifier,
            user: user,
            equivalentDomains: equivalentDomainMatcher()
        ) else {
            throw VaultReaderError.invalidRecordIdentifier
        }

        return try makeFilledPassword(cipherID: row.id, login: login, includeTOTP: includeTOTP, at: date)
    }

    public func editablePasswordCandidates(
        forDomain domain: String
    ) async throws -> [CredentialCandidate] {
        let (_, snapshot) = try await requireActiveSession()
        let allMatches = try await candidates(forDomain: domain, kind: .password)
        var result: [CredentialCandidate] = []
        for candidate in allMatches where !candidate.isPendingHandoff {
            if let display = await snapshot.record(forCipherID: candidate.cipherID),
               display.reprompt == 0 {
                result.append(candidate)
            }
        }
        return result
    }

    public func fillPassword(
        cipherID: String,
        includeTOTP: Bool = false,
        at date: Date = Date()
    ) async throws -> FilledPasswordCredential {
        let (accountID, snapshot) = try await requireActiveSession()

        if let staged = await matchingConfirmedPasswordSave(
            accountID: accountID,
            cipherOrEntryID: cipherID,
            serviceIdentifier: nil,
            user: nil
        ) {
            if let targetID = staged.targetCipherID,
               let existingDisplay = await snapshot.record(forCipherID: targetID),
               existingDisplay.reprompt != 0 {
                throw VaultReaderError.repromptRequired
            }
            let otp = await computeStagedPasswordTOTP(
                targetCipherID: staged.targetCipherID,
                accountID: accountID,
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

        let (row, detail) = try await loadActiveLoginDetail(cipherID: cipherID, accountID: accountID)
        guard let login = detail.login else { throw VaultReaderError.notFound }
        return try makeFilledPassword(cipherID: row.id, login: login, includeTOTP: includeTOTP, at: date)
    }

    public func fillOneTimeCode(
        recordIdentifier: String,
        serviceIdentifier: String,
        user: String,
        at date: Date = Date()
    ) async throws -> FilledOneTimeCodeCredential {
        let (accountID, _) = try await requireActiveSession()
        guard let rawCipherID = CredentialRecordIdentifier.decode(
            recordIdentifier,
            expectedAccountID: accountID
        ) else {
            throw VaultReaderError.invalidRecordIdentifier
        }

        let (row, detail) = try await loadActiveLoginDetail(cipherID: rawCipherID, accountID: accountID)
        guard let login = detail.login else { throw VaultReaderError.notFound }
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

    public func fillOneTimeCode(
        cipherID: String,
        at date: Date = Date()
    ) async throws -> FilledOneTimeCodeCredential {
        let (accountID, _) = try await requireActiveSession()
        let (row, detail) = try await loadActiveLoginDetail(cipherID: cipherID, accountID: accountID)
        guard let login = detail.login else { throw VaultReaderError.notFound }
        return try makeFilledOneTimeCode(cipherID: row.id, login: login, at: date)
    }

    // MARK: - Internal Helpers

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

    static func decryptedURIs(from record: AutoFillDisplayRecord) -> [DecryptedURIMetadata] {
        record.uris.map { uri in
            let normalized: NormalizedDomain? = if let host = uri.host, let reg = uri.registrableDomain {
                NormalizedDomain(host: host, registrableDomain: reg)
            } else {
                nil
            }
            return DecryptedURIMetadata(
                rawURI: uri.rawURI,
                normalized: normalized,
                match: uri.matchType.flatMap(UriMatchType.init(rawValue:))
            )
        }
    }

    func loadActiveLoginDetail(
        cipherID: String,
        accountID: String
    ) async throws -> (AutoFillSnapshotCipher, PlaintextCipher) {
        let (_, snapshot) = try await requireActiveSession()
        let row: AutoFillSnapshotCipher?
        do {
            row = try await snapshot.loadCipher(id: cipherID)
        } catch {
            throw Self.mapStorageError(error)
        }
        guard let row, row.type == CipherType.login.rawValue else {
            throw VaultReaderError.notFound
        }
        if row.reprompt != 0 {
            throw VaultReaderError.repromptRequired
        }
        guard let recordInput = row.toRecordInput(accountID: accountID) else {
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

    func makeFilledPassword(
        cipherID: String,
        login: PlaintextLogin,
        includeTOTP: Bool,
        at date: Date
    ) throws -> FilledPasswordCredential {
        guard let password = login.password, !password.isEmpty else {
            throw VaultReaderError.notFound
        }
        let otp: String?
        if includeTOTP,
           let rawTOTP = login.totp?.trimmingCharacters(in: .whitespacesAndNewlines),
           !rawTOTP.isEmpty {
            otp = try? TOTP.code(for: rawTOTP, at: date)
        } else {
            otp = nil
        }
        return FilledPasswordCredential(
            cipherID: cipherID,
            username: login.username ?? "",
            password: password,
            oneTimeCode: otp
        )
    }

    func makeFilledOneTimeCode(
        cipherID: String,
        login: PlaintextLogin,
        at date: Date
    ) throws -> FilledOneTimeCodeCredential {
        guard let rawTOTP = login.totp?.trimmingCharacters(in: .whitespacesAndNewlines),
              !rawTOTP.isEmpty else {
            throw VaultReaderError.notFound
        }
        do {
            let parsed = try TOTP.parse(rawTOTP)
            let code = TOTP.code(for: parsed, at: date)
            let remaining = TOTP.secondsRemaining(for: parsed, at: date)
            return FilledOneTimeCodeCredential(cipherID: cipherID, code: code, secondsRemaining: remaining)
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }
    }

    static func liveLoginMatchesRecord(
        detail: PlaintextCipher,
        login: PlaintextLogin,
        serviceIdentifier: String,
        user: String,
        equivalentDomains: EquivalentDomainMatcher
    ) -> Bool {
        let effective = effectiveUser(username: login.username, title: detail.name)
        let userMatches = user.isEmpty || user == (login.username ?? "") || user == effective || user == detail.name
        guard userMatches else { return false }

        guard let normalized = DomainNormalizer.normalizeDomain(serviceIdentifier) else {
            return true
        }
        let uris = login.uris.map {
            DecryptedURIMetadata(rawURI: $0.uri, normalized: DomainNormalizer.normalizeDomain($0.uri), match: $0.match)
        }
        return bestMatchingURI(
            in: uris,
            queryRaw: serviceIdentifier,
            queryNormalized: normalized,
            equivalentDomains: equivalentDomains
        ) != nil
    }

    static func mapStorageError(_ error: Error) -> VaultReaderError {
        if let readerError = error as? VaultReaderError { return readerError }
        if case VaultKeyringError.locked = error { return .locked }
        if case SecurityBridgeError.unsupportedSnapshotVersion = error { return .snapshotUpgradeRequired }
        if case SecurityBridgeError.notFound = error { return .notFound }
        return .storageError(LogRedaction.redact(String(describing: error)))
    }
}
