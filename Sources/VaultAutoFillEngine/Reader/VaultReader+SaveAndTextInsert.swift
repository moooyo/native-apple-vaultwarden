import Foundation
import VaultPrimitives

/// Matches Bitwarden equivalent domains (e.g., `apple.com` <-> `icloud.com`) using normalized
/// registrable domains / hosts in O(1) lookup time.
public struct EquivalentDomainMatcher: Sendable, Equatable {
    /// Normalized non-empty equivalent-domain groups.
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

    /// Builds an `EquivalentDomainMatcher` by combining custom `equivalentDomains` with all
    /// non-excluded `globalEquivalentDomains` from a `/api/sync` `DomainsResponse`.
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

    /// Returns all normalized domains equivalent to `domain` (always including normalized `domain` itself).
    public func equivalentDomains(for domain: String) -> Set<String> {
        guard let normalized = Self.normalizeKey(domain) else {
            return []
        }
        var result: Set<String> = [normalized]
        if let indices = domainToGroupIndices[normalized] {
            for idx in indices {
                result.formUnion(groups[idx])
            }
        }
        return result
    }

    /// Returns `true` if `lhs` and `rhs` normalize to the same domain or belong to a shared
    /// equivalent-domain group.
    public func areEquivalent(_ lhs: String, _ rhs: String) -> Bool {
        guard let normLHS = Self.normalizeKey(lhs),
              let normRHS = Self.normalizeKey(rhs) else {
            return false
        }
        if normLHS == normRHS {
            return true
        }
        guard let indices = domainToGroupIndices[normLHS] else {
            return false
        }
        for idx in indices where groups[idx].contains(normRHS) {
            return true
        }
        return false
    }

    private static func normalizeKey(_ raw: String) -> String? {
        if let norm = BlindIndex.normalizeURI(raw) {
            return norm.registrableDomain
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return trimmed.isEmpty ? nil : trimmed
    }
}

extension VaultReader {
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

        let trimmedService = serviceIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedService.isEmpty, !password.isEmpty else {
            throw VaultReaderError.invalidCredentialMaterial
        }

        let normalizedHost = BlindIndex.normalizeDomain(trimmedService)?.host ?? trimmedService
        let normalizedTarget = BlindIndex.normalizeDomain(trimmedService)
        let trimmedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveTitle = trimmedTitle.isEmpty ? normalizedHost : trimmedTitle
        let trimmedUsername = username.trimmingCharacters(in: .whitespacesAndNewlines)

        // When updating an existing cipher, verify it is an active editable login without
        // master-password reprompt AND that at least one of its URIs belongs to `serviceIdentifier`.
        if let targetCipherID {
            let (row, detail) = try await loadActiveLoginDetail(
                cipherID: targetCipherID,
                accountID: session.accountID
            )
            guard row.edit, row.reprompt == 0 else {
                throw row.reprompt != 0 ? VaultReaderError.repromptRequired : VaultReaderError.invalidCredentialMaterial
            }
            let equivalentMatcher = equivalentDomainMatcher()
            let uris = detail.login?.uris ?? []
            let matchesDomain = uris.contains { uri in
                guard uri.match != .never,
                      let candidate = BlindIndex.normalizeDomain(uri.uri) else {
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
        }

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
            try await eventInbox.append(
                .passwordSaved(entry),
                keyring: keyring,
                lease: lease,
                expectedSessionID: session.sessionID
            )
            invalidateInboxCache()
        } catch SecurityBridgeError.authenticationFailed {
            await lock()
            throw VaultReaderError.leaseRevoked
        } catch VaultKeyringError.locked {
            await lock()
            throw VaultReaderError.locked
        } catch {
            throw VaultReaderError.storageError(LogRedaction.redact(String(describing: error)))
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

        let snapshot = try requireSnapshot()
        let precedes: @Sendable (
            (summary: TextInsertableItemSummary, recentRank: Int?),
            (summary: TextInsertableItemSummary, recentRank: Int?)
        ) -> Bool = { lhs, rhs in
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

        var summaries: [(summary: TextInsertableItemSummary, recentRank: Int?)] = []
        let retainedCap = max(boundedLimit * 4, boundedLimit)
        summaries.reserveCapacity(min(retainedCap, 256))

        let allRows: [AutoFillSnapshotCipher]
        do {
            allRows = try snapshot.allCiphers()
        } catch {
            throw Self.mapStorageError(error)
        }

        for row in allRows {
            guard row.reprompt == 0,
                  let rowCategory = Self.textInsertableCategory(for: row.type) else {
                continue
            }
            if let category, rowCategory != category {
                continue
            }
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
            if summaries.count > retainedCap {
                summaries.sort(by: precedes)
                summaries.removeSubrange(boundedLimit...)
            }
        }

        summaries.sort(by: precedes)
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

        let snapshot = try requireSnapshot()
        let row: AutoFillSnapshotCipher?
        do {
            row = try snapshot.cipher(id: cipherID)
        } catch {
            throw Self.mapStorageError(error)
        }

        guard let row,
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

    func loadConfirmedPasswordSaves(accountID: String) async -> [StagedPasswordSave] {
        guard let snapshot = try? await cachedPendingInboxSnapshot(accountID: accountID) else {
            return []
        }
        return snapshot.confirmedPasswordSaves
    }

    func matchingConfirmedPasswordSave(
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
        row: AutoFillSnapshotCipher,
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

    // MARK: - Pure Static Helpers

    static func negotiateAlgorithm(from supportedAlgorithms: [COSEAlgorithm]) -> COSEAlgorithm? {
        for alg in supportedAlgorithms {
            switch alg {
            case .es256, .edDSA, .rs256:
                return alg
            case .es384, .es512, .ps256, .rs384, .rs512:
                continue
            }
        }
        return nil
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
            if matchType == .never {
                continue
            }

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
                          queryPort == explicitEntryPort else {
                        continue
                    }
                } else if Self.explicitNonDefaultPort(of: queryRaw) != nil {
                    // Entry has no explicit non-default port (default or schemeless host),
                    // so a query on an explicit non-default port (e.g. :8443) must not match.
                    continue
                } else if let entryPort = Self.effectivePort(of: entry.rawURI),
                          let queryPort = Self.effectivePort(of: queryRaw),
                          entryPort != queryPort {
                    continue
                }
                return URIMatchResult(host: norm.host, isExactHost: true)

            case .startsWith:
                if queryHasScheme {
                    if let norm = entry.normalized,
                       norm.host == queryNormalized.host {
                        let entryExplicitPort = Self.explicitNonDefaultPort(of: entry.rawURI)
                        let queryExplicitPort = Self.explicitNonDefaultPort(of: queryRaw)
                        if entryExplicitPort != queryExplicitPort {
                            continue
                        }
                        let rawMatches = !entry.rawURI.isEmpty && queryRaw.hasPrefix(entry.rawURI)
                        let normalizedMatches: Bool = {
                            guard Self.explicitScheme(of: entry.rawURI) != nil,
                                  let normQuery = Self.normalizedURLString(queryRaw),
                                  let normEntry = Self.normalizedURLString(entry.rawURI) else {
                                return false
                            }
                            return !normEntry.isEmpty && normQuery.hasPrefix(normEntry)
                        }()
                        if rawMatches || normalizedMatches {
                            return URIMatchResult(host: norm.host, isExactHost: true)
                        }
                    }
                } else if let norm = entry.normalized,
                          norm.host == queryNormalized.host,
                          !Self.hasPathOrNonDefaultPortRestriction(in: entry.rawURI),
                          Self.explicitNonDefaultPort(of: queryRaw) == nil {
                    return URIMatchResult(host: norm.host, isExactHost: true)
                }

            case .exact:
                if queryHasScheme {
                    if let norm = entry.normalized {
                        let rawMatches = (queryRaw == entry.rawURI)
                        let normalizedMatches: Bool = {
                            // Never synthesize "https://" onto a schemeless `.exact` entry.
                            guard Self.explicitScheme(of: entry.rawURI) != nil,
                                  let normQuery = Self.normalizedURLString(queryRaw),
                                  let normEntry = Self.normalizedURLString(entry.rawURI) else {
                                return false
                            }
                            return normQuery == normEntry
                        }()
                        if rawMatches || normalizedMatches {
                            return URIMatchResult(host: norm.host, isExactHost: norm.host == queryNormalized.host)
                        }
                    }
                } else if let norm = entry.normalized,
                          norm.host == queryNormalized.host,
                          !Self.hasPathOrNonDefaultPortRestriction(in: entry.rawURI),
                          Self.explicitNonDefaultPort(of: queryRaw) == nil {
                    return URIMatchResult(host: norm.host, isExactHost: true)
                }

            case .regex:
                guard queryRaw.count <= 2048,
                      Self.isSafeURIRegex(entry.rawURI),
                      let regex = try? Regex(entry.rawURI).ignoresCase() else {
                    continue
                }
                let candidates: [String] = queryHasScheme
                    ? [queryRaw]
                    : [queryNormalized.host, "https://\(queryNormalized.host)"]
                for target in candidates {
                    if target.firstMatch(of: regex) != nil {
                        let host = entry.normalized?.host ?? queryNormalized.host
                        return URIMatchResult(host: host, isExactHost: host == queryNormalized.host)
                    }
                }
            }
        }

        return registrableMatch
    }

    /// Rejects oversized URI regexes, backreferences, lookarounds, and nested quantifiers
    /// before delegating to Swift's native `Regex` engine.
    private static func isSafeURIRegex(_ pattern: String) -> Bool {
        guard !pattern.isEmpty, pattern.count <= 256 else { return false }
        let chars = Array(pattern)
        var inCharClass = false
        var escaped = false
        var groupHasQuantifierStack: [Bool] = []

        var i = 0
        while i < chars.count {
            let c = chars[i]
            if escaped {
                if !inCharClass, c >= "1", c <= "9" {
                    return false // backreference
                }
                escaped = false
                i += 1
                continue
            }
            if c == "\\" {
                escaped = true
                i += 1
                continue
            }
            if inCharClass {
                if c == "]" { inCharClass = false }
                i += 1
                continue
            }
            if c == "[" {
                inCharClass = true
                i += 1
                continue
            }
            if c == "(" {
                if i + 1 < chars.count, chars[i + 1] == "?" {
                    // Only permit plain non-capturing `(?:` groups; reject lookarounds/conditionals.
                    guard i + 2 < chars.count, chars[i + 2] == ":" else { return false }
                }
                groupHasQuantifierStack.append(false)
                i += 1
                continue
            }
            if c == ")" {
                let hadInnerQuantifier = groupHasQuantifierStack.popLast() ?? false
                if hadInnerQuantifier {
                    if i + 1 < chars.count, (chars[i + 1] == "+" || chars[i + 1] == "*" || chars[i + 1] == "{") {
                        return false // nested quantifier such as (a+)+
                    }
                    if !groupHasQuantifierStack.isEmpty {
                        groupHasQuantifierStack[groupHasQuantifierStack.count - 1] = true
                    }
                }
                i += 1
                continue
            }
            if c == "+" || c == "*" || c == "{" {
                if !groupHasQuantifierStack.isEmpty {
                    groupHasQuantifierStack[groupHasQuantifierStack.count - 1] = true
                }
            }
            i += 1
        }
        return !escaped && !inCharClass
    }

    private static func explicitScheme(of rawURI: String) -> String? {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let range = trimmed.range(of: "://") else { return nil }
        let scheme = trimmed[..<range.lowerBound].lowercased()
        return scheme.isEmpty ? nil : scheme
    }

    private static func explicitNonDefaultPort(of rawURI: String) -> Int? {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        let hasScheme = trimmed.contains("://")
        let candidate = hasScheme ? trimmed : "https://\(trimmed)"
        guard let components = URLComponents(string: candidate),
              let port = components.port else {
            return nil
        }
        if hasScheme {
            switch components.scheme?.lowercased() {
            case "http" where port == 80: return nil
            case "https" where port == 443: return nil
            default: return port
            }
        }
        return port == 443 ? nil : port
    }

    private static func hasPathOrNonDefaultPortRestriction(in rawURI: String) -> Bool {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let components = URLComponents(string: candidate) else {
            return true
        }
        if Self.explicitNonDefaultPort(of: trimmed) != nil {
            return true
        }
        let path = components.path
        if !path.isEmpty && path != "/" {
            return true
        }
        if let query = components.query, !query.isEmpty {
            return true
        }
        if let fragment = components.fragment, !fragment.isEmpty {
            return true
        }
        return false
    }

    private static func normalizedURLString(_ rawURI: String) -> String? {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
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

    private static func effectivePort(of rawURI: String) -> Int? {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let components = URLComponents(string: candidate) else { return nil }
        if let port = components.port {
            return port
        }
        guard trimmed.contains("://") else { return nil }
        switch components.scheme?.lowercased() {
        case "http": return 80
        case "https": return 443
        default: return nil
        }
    }

    static func liveLoginMatchesRecord(
        detail: PlaintextCipher,
        login: PlaintextLogin,
        serviceIdentifier: String,
        user: String,
        equivalentDomains: EquivalentDomainMatcher? = nil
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
            queryNormalized: serviceNormalized,
            equivalentDomains: equivalentDomains
        ) != nil
    }

    static func metadataMatchesSearch(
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

    static func sortedRankedEntries(_ ranked: [RankedCandidate]) -> [RankedCandidate] {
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
        }
    }

    static func sortRankedCandidates(_ ranked: [RankedCandidate]) -> [CredentialCandidate] {
        sortedRankedEntries(ranked).map(\.candidate)
    }

    static func effectiveUser(username: String?, title: String) -> String {
        if let trimmed = username?.trimmingCharacters(in: .whitespacesAndNewlines),
           !trimmed.isEmpty {
            return trimmed
        }
        return title
    }

    static func effectivePasskeyUser(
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

    static func candidatePasskeyUsers(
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

    static func verifyPasskeyRecordIdentifier(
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

    static func hasValidRecordIdentifierEnvelope(_ value: String) -> Bool {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 3 && parts[0] == "v4" && !parts[1].isEmpty && !parts[2].isEmpty
    }

    static func credentialIDBlindIndexRepresentations(_ credentialID: Data) -> [String] {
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

    static func decodeCredentialIDBytes(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.count == 36, trimmed.contains("-"), let uuid = UUID(uuidString: trimmed) {
            return withUnsafeBytes(of: uuid.uuid) { Data($0) }
        }
        return decodeBinaryField(trimmed)
    }

    static func decodeBinaryField(_ raw: String) -> Data? {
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

    static func parseSignCount(_ raw: String?) -> UInt32 {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              let value = UInt32(trimmed) else {
            return 0
        }
        return value
    }

    static func makeCipherRecordInput(from row: AutoFillSnapshotCipher) -> CipherRecordInput? {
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
            folderID: nil,
            organizationID: row.organizationID,
            favorite: false,
            reprompt: row.reprompt,
            edit: row.edit,
            viewPassword: row.viewPassword,
            revisionDate: BitwardenJSON.parseISO8601Date(row.revisionDate) ?? Date(timeIntervalSince1970: 0),
            creationDate: nil,
            deletedDate: nil,
            archivedDate: nil,
            encName: encName,
            encNotes: encNotes,
            encBlob: row.encBlob,
            encCipherKey: encCipherKey
        )
    }

    static func mapBiometricError(_ error: SecurityBridgeError) -> VaultReaderError {
        switch error {
        case .invalidUserKey:
            return .invalidCredentialMaterial
        case .unavailable, .notFound, .userCanceled, .authenticationFailed, .passwordFallback:
            return .biometricUnavailable
        default:
            return .storageError(LogRedaction.redact(error.localizedDescription))
        }
    }

    func decryptOptionalString(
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

    static func mapStorageError(_ error: any Error) -> VaultReaderError {
        if let readerError = error as? VaultReaderError {
            return readerError
        }
        return .storageError(LogRedaction.redact(String(describing: error)))
    }
}
