import Foundation
import VaultPrimitives
import VaultStorage

/// Matches Bitwarden equivalent domains (e.g., `apple.com` <-> `icloud.com`) using normalized
/// registrable domains / hosts in O(1) lookup time.
public struct EquivalentDomainMatcher: Sendable, Equatable {
    public let groups: [Set<String>]
    private let domainToGroupIndices: [String: [Int]]

    public init(equivalentDomains: [[String]]) {
        var normalizedGroups: [Set<String>] = []
        var lookup: [String: [Int]] = [:]

        for rawGroup in equivalentDomains {
            var normalizedSet = Set<String>()
            for raw in rawGroup {
                if let norm = Self.normalizeKey(raw) {
                    normalizedSet.insert(norm)
                }
            }
            guard normalizedSet.count >= 2 else { continue }
            let groupIndex = normalizedGroups.count
            normalizedGroups.append(normalizedSet)
            for domain in normalizedSet {
                lookup[domain, default: []].append(groupIndex)
            }
        }

        self.groups = normalizedGroups
        self.domainToGroupIndices = lookup
    }

    public init(domainsResponse: DomainsResponse) {
        var combined: [[String]] = []
        if let custom = domainsResponse.equivalentDomains {
            combined.append(contentsOf: custom)
        }
        if let globals = domainsResponse.globalEquivalentDomains {
            for global in globals where !global.excluded {
                combined.append(global.domains)
            }
        }
        self.init(equivalentDomains: combined)
    }

    public func equivalentDomains(for domain: String) -> Set<String> {
        guard let normalized = Self.normalizeKey(domain) else { return [] }
        var result: Set<String> = [normalized]
        if let indices = domainToGroupIndices[normalized] {
            for idx in indices {
                result.formUnion(groups[idx])
            }
        }
        return result
    }

    public func areEquivalent(_ lhs: String, _ rhs: String) -> Bool {
        guard let normLHS = Self.normalizeKey(lhs),
              let normRHS = Self.normalizeKey(rhs) else {
            return false
        }
        if normLHS == normRHS { return true }
        guard let indices = domainToGroupIndices[normLHS] else { return false }
        return indices.contains { groups[$0].contains(normRHS) }
    }

    private static func normalizeKey(_ raw: String) -> String? {
        if let norm = DomainNormalizer.normalizeURI(raw) {
            return norm.registrableDomain
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return trimmed.isEmpty ? nil : trimmed
    }
}

extension VaultReader {
    // MARK: - iOS Save Password Hybrid Write (`SupportsSavePasswordCredentials`)

    /// Encrypts and commits a confirmed password save/update directly into SQLite (`ciphers` +
    /// `display_index` + `outbox_mutations`), attempting an immediate direct Vaultwarden upload
    /// when online and falling back seamlessly to SQLite Outbox when offline.
    public func stageConfirmedPasswordSave(
        sessionID: String,
        targetCipherID: String?,
        title: String,
        serviceIdentifier: String,
        username: String,
        password: String
    ) async throws -> (staged: StagedPasswordSave, recordIdentifier: String, normalizedServiceIdentifier: String) {
        let (accountID, _) = try await requireActiveSession()

        let trimmedService = serviceIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedService.isEmpty, !password.isEmpty else {
            throw VaultReaderError.invalidCredentialMaterial
        }

        let normalizedHost = DomainNormalizer.normalizeDomain(trimmedService)?.host ?? trimmedService
        let normalizedTarget = DomainNormalizer.normalizeDomain(trimmedService)
        let trimmedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveTitle = trimmedTitle.isEmpty ? normalizedHost : trimmedTitle
        let trimmedUsername = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let now = Date()

        let entry = StagedPasswordSave(
            accountID: accountID,
            sessionID: sessionID.isEmpty ? UUID().uuidString.lowercased() : sessionID,
            state: .confirmed,
            targetCipherID: targetCipherID,
            title: effectiveTitle,
            serviceIdentifier: normalizedHost,
            username: trimmedUsername,
            password: password,
            createdAt: now,
            updatedAt: now
        )

        var finalCipherID: String

        if let targetCipherID {
            let (existingCipher, existingDetail) = try await loadActiveLoginDetail(cipherID: targetCipherID, accountID: accountID)
            guard existingCipher.reprompt == 0 else { throw VaultReaderError.repromptRequired }
            let equivalentMatcher = equivalentDomainMatcher()
            let uris = existingDetail.login?.uris ?? []
            let matchesDomain = uris.contains { uri in
                guard uri.match != .never,
                      let candidate = DomainNormalizer.normalizeDomain(uri.uri) else {
                    return false
                }
                if let normalizedTarget {
                    return candidate.host == normalizedTarget.host
                        || candidate.registrableDomain == normalizedTarget.registrableDomain
                        || equivalentMatcher.areEquivalent(candidate.registrableDomain, normalizedTarget.registrableDomain)
                }
                return candidate.host == normalizedHost
            }
            guard matchesDomain else {
                throw VaultReaderError.invalidCredentialMaterial
            }

            var updatedDetail = existingDetail
            var login = updatedDetail.login ?? PlaintextLogin()
            if !trimmedUsername.isEmpty {
                login.username = trimmedUsername
            }
            login.password = password
            updatedDetail.login = login

            let encrypted = try await keyring.encryptCipher(
                accountID: accountID,
                plaintext: updatedDetail,
                generatePerItemKey: existingCipher.key != nil,
                existingEncCipherKey: existingCipher.key,
                existingAttachments: existingCipher.attachments
            )
            let request = CipherRequest(
                type: existingCipher.type,
                name: encrypted.encName,
                notes: encrypted.encNotes,
                folderId: existingCipher.folderId,
                favorite: existingCipher.favorite,
                reprompt: existingCipher.reprompt,
                key: encrypted.encCipherKey,
                payload: encrypted.payload,
                lastKnownRevision: existingCipher.revision
            )
            let optimistic = Self.makeOptimisticCipherResponse(
                id: existingCipher.id,
                request: request,
                revisionDate: existingCipher.revisionDate,
                creationDate: existingCipher.creationDate,
                attachments: existingCipher.attachments
            )
            let displayEntry = try await AutoFillDisplayIndex.buildEntry(
                accountID: accountID,
                cipher: optimistic,
                plaintext: updatedDetail,
                keyring: keyring
            )
            let sealed = try await sealOutboxCipherRequest(request, accountID: accountID)
            let mutation = OutboxMutation(
                mutationID: entry.id,
                accountID: accountID,
                entityType: .cipher,
                entityID: existingCipher.id,
                operation: .update,
                openedRevision: existingCipher.revision.rawValue,
                encPayload: sealed,
                createdAt: now
            )

            do {
                try await store.applyOptimisticCipherMutation(
                    accountID: accountID,
                    upsertedCipher: optimistic,
                    displayIndexEntry: displayEntry,
                    mutation: mutation
                )
            } catch {
                throw Self.mapStorageError(error)
            }

            finalCipherID = existingCipher.id
            if let directUploader,
               !existingCipher.id.hasPrefix("offline-"),
               let uploaded = await directUploader.updateCipher(id: existingCipher.id, request: request, accountID: accountID) {
                if let uploadedEntry = try? await AutoFillDisplayIndex.buildEntry(
                    accountID: accountID,
                    cipher: uploaded,
                    plaintext: updatedDetail,
                    keyring: keyring
                ) {
                    try? await store.completeOutboxMutation(
                        mutationID: entry.id,
                        committedCipher: uploaded,
                        displayIndexEntry: uploadedEntry,
                        accountID: accountID
                    )
                }
            }
        } else {
            let uriString = normalizedHost.contains("://") ? normalizedHost : "https://\(normalizedHost)"
            let draft = PlaintextCipher(
                type: .login,
                name: effectiveTitle,
                login: PlaintextLogin(
                    username: trimmedUsername.isEmpty ? nil : trimmedUsername,
                    password: password,
                    uris: [PlaintextUri(uri: uriString, match: .domain)]
                )
            )
            let tempID = "offline-\(entry.id)"
            let encrypted = try await keyring.encryptCipher(accountID: accountID, plaintext: draft)
            let request = CipherRequest(
                type: .login,
                name: encrypted.encName,
                notes: encrypted.encNotes,
                folderId: nil,
                favorite: false,
                reprompt: 0,
                key: encrypted.encCipherKey,
                payload: encrypted.payload
            )
            let optimistic = Self.makeOptimisticCipherResponse(
                id: tempID,
                request: request,
                revisionDate: now,
                creationDate: now
            )
            let displayEntry = try await AutoFillDisplayIndex.buildEntry(
                accountID: accountID,
                cipher: optimistic,
                plaintext: draft,
                keyring: keyring
            )
            let sealed = try await sealOutboxCipherRequest(request, accountID: accountID)
            let mutation = OutboxMutation(
                mutationID: entry.id,
                accountID: accountID,
                entityType: .cipher,
                entityID: tempID,
                operation: .create,
                openedRevision: nil,
                encPayload: sealed,
                createdAt: now
            )

            do {
                try await store.applyOptimisticCipherMutation(
                    accountID: accountID,
                    upsertedCipher: optimistic,
                    displayIndexEntry: displayEntry,
                    mutation: mutation
                )
            } catch {
                throw Self.mapStorageError(error)
            }

            finalCipherID = tempID
            if let directUploader,
               let uploaded = await directUploader.createCipher(request, accountID: accountID) {
                if let uploadedEntry = try? await AutoFillDisplayIndex.buildEntry(
                    accountID: accountID,
                    cipher: uploaded,
                    plaintext: draft,
                    keyring: keyring
                ),
                   (try? await store.completeOutboxMutation(
                    mutationID: entry.id,
                    committedCipher: uploaded,
                    replacedTemporaryCipherID: tempID,
                    displayIndexEntry: uploadedEntry,
                    accountID: accountID
                   )) != nil {
                    finalCipherID = uploaded.id
                }
            }
        }

        // Clean up any prior .draft save for this sessionID in the background event outbox.
        if let pending = try? await cachedPendingInboxSnapshot(accountID: accountID, forceRefresh: true) {
            let matchingDraftIDs = pending.draftPasswordSaves
                .filter { $0.sessionID == entry.sessionID }
                .map(\.id)
            if !matchingDraftIDs.isEmpty {
                await eventStore.acknowledge(ids: matchingDraftIDs, accountID: accountID)
                invalidateInboxCache()
            }
        }

        AutoFillOutboxEventStore.postOutboxNotification()

        let recordID = CredentialRecordIdentifier.encode(
            accountID: accountID,
            cipherID: finalCipherID,
            kind: .password,
            serviceIdentifier: normalizedHost,
            user: Self.effectiveUser(username: trimmedUsername, title: effectiveTitle)
        )
        return (entry, recordID, normalizedHost)
    }

    // MARK: - iOS Text-to-Insert (`ProvidesTextToInsert`)

    public func textInsertableItems(
        query: String = "",
        category: TextInsertableItemCategory? = nil,
        limit: Int = 50
    ) async throws -> [TextInsertableItemSummary] {
        let (accountID, keys) = try await requireActiveSession()
        let boundedLimit = min(max(limit, 0), Self.maximumSearchLimit)
        guard boundedLimit > 0 else { return [] }

        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let loweredQuery = trimmed.isEmpty ? nil : trimmed.lowercased()
        let recentRankByCipher = recentRankByCipherID()

        let records: [AutoFillDisplayRecord]
        do {
            records = try await allDisplayRecords(
                accountID: accountID,
                requiredKindMask: AutoFillDisplayKindFlags.textInsert,
                keys: keys
            )
        } catch {
            throw Self.mapStorageError(error)
        }

        var items: [(summary: TextInsertableItemSummary, recentRank: Int?)] = []
        for display in records {
            guard display.reprompt == 0,
                  let itemCategory = Self.textInsertableCategory(for: display.type) else {
                continue
            }
            if let category, itemCategory != category { continue }
            if let loweredQuery {
                let matches = display.title.lowercased().contains(loweredQuery)
                    || (display.subtitle?.lowercased().contains(loweredQuery) ?? false)
                    || (display.username?.lowercased().contains(loweredQuery) ?? false)
                    || display.domains.contains { $0.lowercased().contains(loweredQuery) }
                guard matches else { continue }
            }
            let recentRank = recentRankByCipher[display.id]
            items.append((
                TextInsertableItemSummary(
                    cipherID: display.id,
                    accountID: accountID,
                    category: itemCategory,
                    title: display.title,
                    subtitle: display.subtitle,
                    recentlyUsed: recentRank != nil
                ),
                recentRank
            ))
        }

        items.sort { lhs, rhs in
            switch (lhs.recentRank, rhs.recentRank) {
            case let (l?, r?) where l != r: return l < r
            case (_?, nil): return true
            case (nil, _?): return false
            default:
                let cmp = lhs.summary.title.localizedCaseInsensitiveCompare(rhs.summary.title)
                if cmp != .orderedSame { return cmp == .orderedAscending }
                return lhs.summary.cipherID < rhs.summary.cipherID
            }
        }
        return Array(items.prefix(boundedLimit).map(\.summary))
    }

    public func textInsertableFields(
        cipherID: String,
        at date: Date = Date()
    ) async throws -> [TextInsertableField] {
        let (accountID, _) = try await requireActiveSession()
        let cipher: CipherResponse?
        do {
            cipher = try await store.cipher(accountID: accountID, id: cipherID)
        } catch {
            throw Self.mapStorageError(error)
        }

        guard let cipher,
              cipher.organizationId == nil,
              cipher.deletedDate == nil,
              cipher.archivedDate == nil,
              cipher.reprompt == 0,
              Self.textInsertableCategory(for: cipher.type.rawValue) != nil else {
            throw VaultReaderError.notFound
        }

        let detail: PlaintextCipher
        do {
            detail = try await keyring.decryptDetail(
                accountID: accountID,
                record: CipherRecordInput(accountID: accountID, response: cipher)
            )
        } catch VaultKeyringError.locked {
            throw VaultReaderError.locked
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }

        return Self.buildTextInsertableFields(from: detail, at: date)
    }

    // MARK: - Staged Password Save & Text-Insert Helpers

    func computeStagedPasswordTOTP(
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

    func appendConfirmedPasswordSaveSearchCandidates(
        accountID: String,
        loweredQuery: String?,
        into ranked: inout [RankedCandidate]
    ) async {
        let confirmed = await loadConfirmedPasswordSaves(accountID: accountID)
        guard !confirmed.isEmpty else { return }

        var emittedPasswordIDs = Set(ranked.filter { $0.candidate.kind == .password }.map(\.candidate.cipherID))
        for staged in confirmed.reversed() {
            let backingID = staged.targetCipherID ?? staged.id
            guard emittedPasswordIDs.insert(backingID).inserted else { continue }
            let host = DomainNormalizer.normalizeDomain(staged.serviceIdentifier)?.host ?? staged.serviceIdentifier
            let displayTitle = staged.title.isEmpty ? host : staged.title
            if let loweredQuery {
                let matches = displayTitle.lowercased().contains(loweredQuery)
                    || staged.username.lowercased().contains(loweredQuery)
                    || host.lowercased().contains(loweredQuery)
                guard matches else { continue }
            }
            let exact = loweredQuery.map { displayTitle.lowercased() == $0 || host.lowercased() == $0 } ?? false
            ranked.append(
                RankedCandidate(
                    candidate: CredentialCandidate(
                        id: CredentialRecordIdentifier.encode(accountID: accountID, cipherID: backingID, kind: .password),
                        cipherID: backingID,
                        accountID: accountID,
                        kind: .password,
                        title: displayTitle,
                        username: staged.username.isEmpty ? nil : staged.username,
                        domain: host,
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

    func loadConfirmedPasswordSaves(accountID: String) async -> [StagedPasswordSave] {
        (try? await cachedPendingInboxSnapshot(accountID: accountID).confirmedPasswordSaves) ?? []
    }

    func matchingConfirmedPasswordSave(
        accountID: String,
        cipherOrEntryID: String,
        serviceIdentifier: String?,
        user: String?
    ) async -> StagedPasswordSave? {
        for staged in (await loadConfirmedPasswordSaves(accountID: accountID)).reversed() {
            guard staged.id == cipherOrEntryID || staged.targetCipherID == cipherOrEntryID else { continue }
            if let serviceIdentifier {
                let stagedHost = DomainNormalizer.normalizeDomain(staged.serviceIdentifier)?.host ?? staged.serviceIdentifier.lowercased()
                let queryHost = DomainNormalizer.normalizeDomain(serviceIdentifier)?.host ?? serviceIdentifier.lowercased()
                guard stagedHost == queryHost else { continue }
            }
            if let user, !user.isEmpty {
                let effective = Self.effectiveUser(username: staged.username, title: staged.title)
                guard user == staged.username || user == effective else { continue }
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

    private static func buildTextInsertableFields(
        from detail: PlaintextCipher,
        at date: Date
    ) -> [TextInsertableField] {
        var fields: [TextInsertableField] = []

        func appendIfNonEmpty(
            id: String,
            label: String,
            value: String?,
            displayValue: String? = nil,
            isSensitive: Bool = false
        ) {
            guard let raw = value, !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
            fields.append(TextInsertableField(id: id, label: label, value: raw, displayValue: displayValue, isSensitive: isSensitive))
        }

        switch detail.type {
        case .login:
            if let login = detail.login {
                appendIfNonEmpty(id: "login.username", label: "Username", value: login.username)
                appendIfNonEmpty(id: "login.password", label: "Password", value: login.password, isSensitive: true)
                if let rawTOTP = login.totp?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !rawTOTP.isEmpty,
                   let code = try? TOTP.code(for: rawTOTP, at: date) {
                    appendIfNonEmpty(id: "login.totp", label: "Verification Code", value: code, displayValue: code)
                }
                for (idx, uri) in login.uris.enumerated() {
                    appendIfNonEmpty(id: "login.uri.\(idx)", label: idx == 0 ? "Website" : "Website \(idx + 1)", value: uri.uri)
                }
            }

        case .card:
            if let card = detail.card {
                appendIfNonEmpty(id: "card.holder", label: "Cardholder Name", value: card.cardholderName)
                if let number = card.number?.trimmingCharacters(in: .whitespacesAndNewlines), !number.isEmpty {
                    let digits = number.filter(\.isNumber)
                    let masked = digits.count >= 4 ? "•••• \(digits.suffix(4))" : "••••••••"
                    fields.append(TextInsertableField(id: "card.number", label: "Card Number", value: number, displayValue: masked, isSensitive: true))
                }
                let month = card.expMonth?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let year = card.expYear?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                if !month.isEmpty && !year.isEmpty {
                    let paddedMonth = month.count == 1 ? "0\(month)" : month
                    let shortYear = year.count == 4 ? String(year.suffix(2)) : year
                    appendIfNonEmpty(id: "card.exp", label: "Expiration", value: "\(paddedMonth)/\(shortYear)")
                }
                appendIfNonEmpty(id: "card.expMonth", label: "Expiration Month", value: card.expMonth)
                appendIfNonEmpty(id: "card.expYear", label: "Expiration Year", value: card.expYear)
                appendIfNonEmpty(id: "card.code", label: "Security Code", value: card.code, isSensitive: true)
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

        for (idx, field) in detail.fields.enumerated() {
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

    // MARK: - Pure Static Helpers (FIDO2, URI Matching & Sorting)

    static func negotiateAlgorithm(from supportedAlgorithms: [COSEAlgorithm]) -> COSEAlgorithm? {
        supportedAlgorithms.first { COSEAlgorithm.supportedSigningAlgorithms.contains($0) }
    }

    static func signPasskeyAssertion(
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

        let result: AssertionResult
        do {
            result = try Fido2Authenticator.assert(
                AssertionRequest(
                    rpId: rpID,
                    clientDataHash: clientDataHash,
                    credentialKey: key,
                    storedSignCount: storedSignCount,
                    userVerified: userVerified,
                    backupEligible: true,
                    backupState: true
                )
            )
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

    static func bestMatchingURI(
        in uris: [DecryptedURIMetadata],
        queryRaw: String,
        queryNormalized: NormalizedDomain,
        equivalentDomains: EquivalentDomainMatcher? = nil
    ) -> URIMatchResult? {
        let queryScheme = Self.explicitScheme(of: queryRaw)
        let queryHasScheme = queryScheme != nil
        var registrableMatch: URIMatchResult?

        for entry in uris {
            let matchType = entry.match ?? .domain
            if matchType == .never { continue }

            // Block HTTPS -> HTTP downgrade when the query explicitly specifies `http://`.
            if queryScheme == "http", Self.explicitScheme(of: entry.rawURI) == "https" {
                continue
            }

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
                } else if let equivalentDomains,
                          equivalentDomains.areEquivalent(norm.registrableDomain, queryNormalized.registrableDomain),
                          registrableMatch == nil {
                    registrableMatch = URIMatchResult(host: norm.host, isExactHost: false)
                }

            case .host:
                guard let norm = entry.normalized, norm.host == queryNormalized.host else { continue }
                if let explicitEntryPort = Self.explicitNonDefaultPort(of: entry.rawURI) {
                    guard let queryPort = Self.effectivePort(of: queryRaw),
                          queryPort == explicitEntryPort else { continue }
                } else if Self.explicitNonDefaultPort(of: queryRaw) != nil {
                    continue
                } else if let entryPort = Self.effectivePort(of: entry.rawURI),
                          let queryPort = Self.effectivePort(of: queryRaw),
                          entryPort != queryPort {
                    continue
                }
                return URIMatchResult(host: norm.host, isExactHost: true)

            case .startsWith:
                if queryHasScheme {
                    guard let norm = entry.normalized, norm.host == queryNormalized.host else { continue }
                    if Self.explicitNonDefaultPort(of: entry.rawURI) != Self.explicitNonDefaultPort(of: queryRaw) {
                        continue
                    }
                    let rawMatches = !entry.rawURI.isEmpty && queryRaw.hasPrefix(entry.rawURI)
                    let normalizedMatches: Bool = {
                        guard Self.explicitScheme(of: entry.rawURI) != nil,
                              let normQuery = Self.normalizedURLString(queryRaw),
                              let normEntry = Self.normalizedURLString(entry.rawURI) else { return false }
                        return !normEntry.isEmpty && normQuery.hasPrefix(normEntry)
                    }()
                    if rawMatches || normalizedMatches {
                        return URIMatchResult(host: norm.host, isExactHost: true)
                    }
                } else if let norm = entry.normalized,
                          norm.host == queryNormalized.host,
                          !Self.hasPathOrNonDefaultPortRestriction(in: entry.rawURI),
                          Self.explicitNonDefaultPort(of: queryRaw) == nil {
                    return URIMatchResult(host: norm.host, isExactHost: true)
                }

            case .exact:
                if queryHasScheme {
                    guard let norm = entry.normalized else { continue }
                    let rawMatches = (queryRaw == entry.rawURI)
                    let normalizedMatches: Bool = {
                        guard Self.explicitScheme(of: entry.rawURI) != nil,
                              let normQuery = Self.normalizedURLString(queryRaw),
                              let normEntry = Self.normalizedURLString(entry.rawURI) else { return false }
                        return normQuery == normEntry
                    }()
                    if rawMatches || normalizedMatches {
                        return URIMatchResult(host: norm.host, isExactHost: norm.host == queryNormalized.host)
                    }
                } else if let norm = entry.normalized,
                          norm.host == queryNormalized.host,
                          !Self.hasPathOrNonDefaultPortRestriction(in: entry.rawURI),
                          Self.explicitNonDefaultPort(of: queryRaw) == nil {
                    return URIMatchResult(host: norm.host, isExactHost: true)
                }

            case .regex:
                guard queryRaw.count <= 2048,
                      !entry.rawURI.isEmpty,
                      entry.rawURI.count <= 256,
                      let regex = try? Regex(entry.rawURI).ignoresCase() else {
                    continue
                }
                let targets = queryHasScheme ? [queryRaw] : [queryNormalized.host, "https://\(queryNormalized.host)"]
                for target in targets where target.firstMatch(of: regex) != nil {
                    let host = entry.normalized?.host ?? queryNormalized.host
                    return URIMatchResult(host: host, isExactHost: host == queryNormalized.host)
                }
            }
        }

        return registrableMatch
    }

    static func sortRankedCandidates(_ ranked: [RankedCandidate]) -> [RankedCandidate] {
        ranked.sorted { lhs, rhs in
            if lhs.isExactMatch != rhs.isExactMatch { return lhs.isExactMatch }
            switch (lhs.recentRank, rhs.recentRank) {
            case let (l?, r?) where l != r: return l < r
            case (_?, nil): return true
            case (nil, _?): return false
            default: break
            }
            if lhs.candidate.kind != rhs.candidate.kind {
                return kindOrder(lhs.candidate.kind) < kindOrder(rhs.candidate.kind)
            }
            let titleCmp = lhs.candidate.title.localizedCaseInsensitiveCompare(rhs.candidate.title)
            if titleCmp != .orderedSame { return titleCmp == .orderedAscending }
            return lhs.candidate.id < rhs.candidate.id
        }
    }

    private static func kindOrder(_ kind: CredentialCandidateKind) -> Int {
        switch kind {
        case .passkey: 0
        case .password: 1
        case .oneTimeCode: 2
        }
    }

    static func effectiveUser(username: String?, title: String) -> String {
        let trimmed = username?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return trimmed.isEmpty ? title : trimmed
    }

    static func parseSignCount(_ raw: String?) -> UInt32 {
        guard let raw, let value = UInt32(raw.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            return 0
        }
        return value
    }

    static func decodeBinaryField(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let data = Base64URL.decode(trimmed), !data.isEmpty { return data }
        if let data = Data(base64Encoded: trimmed), !data.isEmpty { return data }
        return nil
    }

    private static func explicitScheme(of raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let range = trimmed.range(of: "://") else { return nil }
        let scheme = trimmed[..<range.lowerBound].lowercased()
        return scheme.isEmpty ? nil : scheme
    }

    private static func effectivePort(of raw: String) -> Int? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let comps = URLComponents(string: candidate) else { return nil }
        if let port = comps.port { return port }
        switch explicitScheme(of: trimmed) {
        case "http": return 80
        case "https": return 443
        default: return nil
        }
    }

    private static func explicitNonDefaultPort(of raw: String) -> Int? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let comps = URLComponents(string: candidate), let port = comps.port else { return nil }
        let scheme = explicitScheme(of: trimmed)
        if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
            return nil
        }
        return port
    }

    private static func normalizedURLString(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var comps = URLComponents(string: trimmed),
              let scheme = comps.scheme?.lowercased(),
              let host = comps.host.flatMap(PublicSuffixList.toASCIIHostname) else {
            return nil
        }
        comps.scheme = scheme
        comps.host = host
        if (scheme == "http" && comps.port == 80) || (scheme == "https" && comps.port == 443) {
            comps.port = nil
        }
        return comps.string
    }

    private static func hasPathOrNonDefaultPortRestriction(in raw: String) -> Bool {
        if explicitNonDefaultPort(of: raw) != nil { return true }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let comps = URLComponents(string: candidate) else { return false }
        let path = comps.path
        return (!path.isEmpty && path != "/") || comps.query != nil || comps.fragment != nil
    }
}
