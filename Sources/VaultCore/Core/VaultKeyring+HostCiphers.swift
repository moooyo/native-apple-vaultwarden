import Foundation
import VaultAutoFillEngine
import VaultPrimitives

/// Strategy controlling how batch summary decryption handles records whose
/// organization key is missing or whose metadata cannot be decrypted.
public enum MissingKeyStrategy: Sendable, Equatable {
    /// Emit a placeholder `CipherSummary` with the supplied display name instead of throwing.
    case placeholder(name: String = "[Unreadable Item]")
    /// Omit unreadable records from the returned summary array.
    case skip
    /// Fail the batch with `VaultKeyringError.organizationKeyUnavailable` or `.decryptionFailed`.
    case fail
}

/// Encrypted outputs produced by `VaultKeyring.encryptCipher(accountID:plaintext:generatePerItemKey:)`.
public struct EncryptedCipherResult: Sendable, Equatable {
    public let encName: EncString
    public let encNotes: EncString?
    public let payload: CipherPayload
    public let encCipherKey: EncString?

    public init(
        encName: EncString,
        encNotes: EncString?,
        payload: CipherPayload,
        encCipherKey: EncString?
    ) {
        self.encName = encName
        self.encNotes = encNotes
        self.payload = payload
        self.encCipherKey = encCipherKey
    }
}

/// Strictly non-secret plaintext fields extracted by `VaultKeyring.decryptSearchDocument`
/// for encrypted full-field search indexing.
///
/// Security boundary: passwords, TOTP seeds, full card numbers, CVVs, SSNs, passport/license
/// numbers, hidden custom fields, password history, SSH/FIDO2 private keys, and `reprompt != 0`
/// notes/fields are NEVER decrypted when building this structure.
public struct SearchDocumentCipher: Sendable, Equatable {
    public struct CustomField: Sendable, Equatable {
        public let name: String?
        public let value: String?

        public init(name: String?, value: String?) {
            self.name = name
            self.value = value
        }
    }

    public let id: String
    public let type: CipherType
    public let name: String
    public let notes: String?
    public let folderID: String?
    public let organizationID: String?
    public let collectionIDs: [String]
    public let favorite: Bool
    public let reprompt: Int
    public let hasTOTP: Bool
    public let hasPasskey: Bool
    public let hasAttachments: Bool
    public let loginUsername: String?
    public let loginURIs: [String]
    public let passkeyRPIDs: [String]
    public let cardBrand: String?
    public let cardholderName: String?
    public let cardLastFour: String?
    public let identityEmail: String?
    public let identityFirstName: String?
    public let identityMiddleName: String?
    public let identityLastName: String?
    public let identityUsername: String?
    public let identityCompany: String?
    public let identitySearchValues: [String]
    public let sshFingerprint: String?
    public let sshPublicKeyComment: String?
    public let customFields: [CustomField]
    public let revisionDate: Date
    public let creationDate: Date?
    public let deletedDate: Date?
    public let archivedDate: Date?

    public init(
        id: String,
        type: CipherType,
        name: String,
        notes: String? = nil,
        folderID: String? = nil,
        organizationID: String? = nil,
        collectionIDs: [String] = [],
        favorite: Bool = false,
        reprompt: Int = 0,
        hasTOTP: Bool = false,
        hasPasskey: Bool = false,
        hasAttachments: Bool = false,
        loginUsername: String? = nil,
        loginURIs: [String] = [],
        passkeyRPIDs: [String] = [],
        cardBrand: String? = nil,
        cardholderName: String? = nil,
        cardLastFour: String? = nil,
        identityEmail: String? = nil,
        identityFirstName: String? = nil,
        identityMiddleName: String? = nil,
        identityLastName: String? = nil,
        identityUsername: String? = nil,
        identityCompany: String? = nil,
        identitySearchValues: [String] = [],
        sshFingerprint: String? = nil,
        sshPublicKeyComment: String? = nil,
        customFields: [CustomField] = [],
        revisionDate: Date,
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil
    ) {
        self.id = id
        self.type = type
        self.name = name
        self.notes = notes
        self.folderID = folderID
        self.organizationID = organizationID
        self.collectionIDs = collectionIDs
        self.favorite = favorite
        self.reprompt = reprompt
        self.hasTOTP = hasTOTP
        self.hasPasskey = hasPasskey
        self.hasAttachments = hasAttachments
        self.loginUsername = loginUsername
        self.loginURIs = loginURIs
        self.passkeyRPIDs = passkeyRPIDs
        self.cardBrand = cardBrand
        self.cardholderName = cardholderName
        self.cardLastFour = cardLastFour
        self.identityEmail = identityEmail
        self.identityFirstName = identityFirstName
        self.identityMiddleName = identityMiddleName
        self.identityLastName = identityLastName
        self.identityUsername = identityUsername
        self.identityCompany = identityCompany
        self.identitySearchValues = identitySearchValues
        self.sshFingerprint = sshFingerprint
        self.sshPublicKeyComment = sshPublicKeyComment
        self.customFields = customFields
        self.revisionDate = revisionDate
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
    }
}

/// Zero-secret projection of an active login cipher used strictly for OS AutoFill credential
/// identity publishing (`ASCredentialIdentityStore`).
///
/// Security boundary: NEVER contains plaintext passwords, TOTP seeds, notes, custom fields,
/// password history, or FIDO2 private keys. Secret fields are validated strictly inside
/// zeroized `ErasableBuffer`s and reduced to boolean presence/validity flags.
public struct LoginIdentityProjection: Sendable, Equatable {
    public struct Passkey: Sendable, Equatable {
        public let rpID: String?
        public let credentialID: String?
        public let userHandle: String?
        public let userName: String?
        public let userDisplayName: String?
        public let discoverable: String?
        public let hasValidPrivateKey: Bool

        public init(
            rpID: String?,
            credentialID: String?,
            userHandle: String?,
            userName: String?,
            userDisplayName: String?,
            discoverable: String?,
            hasValidPrivateKey: Bool
        ) {
            self.rpID = rpID
            self.credentialID = credentialID
            self.userHandle = userHandle
            self.userName = userName
            self.userDisplayName = userDisplayName
            self.discoverable = discoverable
            self.hasValidPrivateKey = hasValidPrivateKey
        }
    }

    public let cipherID: String
    public let name: String
    public let favorite: Bool
    public let username: String?
    public let uris: [PlaintextUri]
    public let hasPassword: Bool
    public let hasValidTOTP: Bool
    public let passkeys: [Passkey]

    public init(
        cipherID: String,
        name: String,
        favorite: Bool,
        username: String?,
        uris: [PlaintextUri],
        hasPassword: Bool,
        hasValidTOTP: Bool,
        passkeys: [Passkey]
    ) {
        self.cipherID = cipherID
        self.name = name
        self.favorite = favorite
        self.username = username
        self.uris = uris
        self.hasPassword = hasPassword
        self.hasValidTOTP = hasValidTOTP
        self.passkeys = passkeys
    }
}

extension VaultKeyring {
    private struct SummaryKeySnapshot: Sendable {
        let userKey: SymmetricCryptoKey
        let organizationKeys: [String: SymmetricCryptoKey]
        let generation: UInt64
    }

    private static let concurrentSummaryBatchThreshold = 64
    private static let maxSummaryConcurrency = 8

    // MARK: - High-Performance Batch Summary & Search Operations

    /// Decrypts ONLY UI-safe display metadata for a batch of cipher records in a single actor hop.
    /// Strictly NEVER decrypts passwords, notes, TOTP seeds, card CVVs, identity SSNs/IDs,
    /// custom field values, password history, or SSH/FIDO2 private keys.
    public func decryptSummaries(
        accountID: String,
        records: [CipherRecordInput],
        onMissingKey: MissingKeyStrategy = .placeholder()
    ) async throws -> [CipherSummary] {
        let context = try requireContext(for: accountID)
        let snapshot = SummaryKeySnapshot(
            userKey: context.userKey,
            organizationKeys: context.organizationKeys,
            generation: context.generation
        )

        if records.count < Self.concurrentSummaryBatchThreshold {
            return try Self.decryptSummaryRange(
                records,
                range: 0..<records.count,
                snapshot: snapshot,
                onMissingKey: onMissingKey
            )
        }

        let summaries = try await Self.decryptSummariesConcurrently(
            records: records,
            snapshot: snapshot,
            onMissingKey: onMissingKey
        )

        guard generation(for: accountID) == snapshot.generation else {
            throw VaultKeyringError.locked
        }

        return summaries
    }

    nonisolated private static func decryptSummariesConcurrently(
        records: [CipherRecordInput],
        snapshot: SummaryKeySnapshot,
        onMissingKey: MissingKeyStrategy
    ) async throws -> [CipherSummary] {
        let total = records.count
        let workerCount = max(1, min(ProcessInfo.processInfo.activeProcessorCount, maxSummaryConcurrency))
        let chunkCount = min(workerCount, total)
        let baseChunkSize = total / chunkCount
        let remainder = total % chunkCount

        return try await withThrowingTaskGroup(of: (Int, [CipherSummary]).self) { group in
            var start = 0
            for chunkIndex in 0..<chunkCount {
                let length = baseChunkSize + (chunkIndex < remainder ? 1 : 0)
                let end = start + length
                let range = start..<end
                start = end

                group.addTask {
                    let chunk = try Self.decryptSummaryRange(
                        records,
                        range: range,
                        snapshot: snapshot,
                        onMissingKey: onMissingKey
                    )
                    return (chunkIndex, chunk)
                }
            }

            var orderedChunks = Array(repeating: [CipherSummary](), count: chunkCount)
            var totalSummaries = 0
            for try await (chunkIndex, chunk) in group {
                orderedChunks[chunkIndex] = chunk
                totalSummaries += chunk.count
            }

            var combined: [CipherSummary] = []
            combined.reserveCapacity(totalSummaries)
            for chunk in orderedChunks {
                combined.append(contentsOf: chunk)
            }
            return combined
        }
    }

    nonisolated private static func decryptSummaryRange(
        _ records: [CipherRecordInput],
        range: Range<Int>,
        snapshot: SummaryKeySnapshot,
        onMissingKey: MissingKeyStrategy
    ) throws -> [CipherSummary] {
        let decoder = BitwardenJSON.decoder()
        var summaries: [CipherSummary] = []
        summaries.reserveCapacity(range.count)

        for index in range {
            if snapshot.userKey.isErased { throw VaultKeyringError.locked }

            let record = records[index]
            let payload: CipherPayload? = if let blob = record.encBlob, !blob.isEmpty {
                try? decoder.decode(CipherPayload.self, from: Data(blob.utf8))
            } else {
                nil
            }

            let collectionIDs = payload?.collectionIds ?? []
            let hasAttachments = !(payload?.attachments?.isEmpty ?? true)

            let baseKey: SymmetricCryptoKey
            if let orgID = record.organizationID {
                guard let orgKey = snapshot.organizationKeys[orgID] else {
                    switch onMissingKey {
                    case .placeholder(let placeholderName):
                        summaries.append(Self.makePlaceholderSummary(
                            record: record, name: placeholderName,
                            collectionIDs: collectionIDs, hasAttachments: hasAttachments
                        ))
                        continue
                    case .skip:
                        continue
                    case .fail:
                        throw VaultKeyringError.organizationKeyUnavailable(orgID)
                    }
                }
                baseKey = orgKey
            } else {
                baseKey = snapshot.userKey
            }

            if baseKey.isErased { throw VaultKeyringError.locked }

            let itemKey: SymmetricCryptoKey?
            if let encCipherKey = record.encCipherKey {
                do {
                    itemKey = try Self.unwrapSymmetricKey(encCipherKey, using: baseKey)
                } catch VaultKeyringError.locked {
                    throw VaultKeyringError.locked
                } catch {
                    switch onMissingKey {
                    case .placeholder(let placeholderName):
                        summaries.append(Self.makePlaceholderSummary(
                            record: record, name: placeholderName,
                            collectionIDs: collectionIDs, hasAttachments: hasAttachments
                        ))
                        continue
                    case .skip:
                        continue
                    case .fail:
                        throw error
                    }
                }
            } else {
                itemKey = nil
            }
            defer { itemKey?.erase() }

            let effectiveKey = itemKey ?? baseKey

            let name: String
            do {
                name = try Self.decryptText(record.encName, using: effectiveKey)
            } catch VaultKeyringError.locked {
                throw VaultKeyringError.locked
            } catch {
                switch onMissingKey {
                case .placeholder(let placeholderName):
                    summaries.append(Self.makePlaceholderSummary(
                        record: record, name: placeholderName,
                        collectionIDs: collectionIDs, hasAttachments: hasAttachments
                    ))
                    continue
                case .skip:
                    continue
                case .fail:
                    throw error
                }
            }

            var subtitle: String?
            var domains: [String] = []
            var hasTOTP = false
            var hasPasskey = false

            switch record.type {
            case .login:
                if let login = payload?.login {
                    if let encUsername = login.username,
                       let username = try Self.decryptOptionalSummaryText(encUsername, using: effectiveKey),
                       !username.isEmpty {
                        subtitle = username
                    }
                    hasTOTP = login.totp != nil
                    hasPasskey = !(login.fido2Credentials?.isEmpty ?? true)

                    if let uris = login.uris, !uris.isEmpty {
                        var seenDomains = Set<String>()
                        domains.reserveCapacity(uris.count)
                        for uriEntry in uris {
                            guard let encURI = uriEntry.uri,
                                  let rawURI = try Self.decryptOptionalSummaryText(encURI, using: effectiveKey),
                                  let normalized = BlindIndex.normalizeDomain(rawURI) else {
                                continue
                            }
                            if seenDomains.insert(normalized.host).inserted {
                                domains.append(normalized.host)
                            }
                        }
                    }
                }

            case .card:
                if let card = payload?.card {
                    subtitle = try Self.cardSummarySubtitle(card: card, using: effectiveKey)
                }

            case .identity:
                if let identity = payload?.identity {
                    subtitle = try Self.identitySummarySubtitle(identity: identity, using: effectiveKey)
                }

            case .secureNote:
                subtitle = nil

            case .sshKey:
                if let encFingerprint = payload?.sshKey?.keyFingerprint,
                   let fingerprint = try Self.decryptOptionalSummaryText(encFingerprint, using: effectiveKey),
                   !fingerprint.isEmpty {
                    subtitle = fingerprint
                }
            }

            summaries.append(
                CipherSummary(
                    id: record.id,
                    accountID: record.accountID,
                    type: record.type,
                    name: name,
                    subtitle: subtitle,
                    folderID: record.folderID,
                    organizationID: record.organizationID,
                    collectionIDs: collectionIDs,
                    favorite: record.favorite,
                    reprompt: record.reprompt,
                    hasTOTP: hasTOTP,
                    hasPasskey: hasPasskey,
                    hasAttachments: hasAttachments,
                    domains: domains,
                    revisionDate: record.revisionDate,
                    creationDate: record.creationDate,
                    deletedDate: record.deletedDate,
                    archivedDate: record.archivedDate
                )
            )
        }

        return summaries
    }

    /// Decrypts only the login TOTP secret field for a single cipher record.
    public func decryptLoginTOTP(
        accountID: String,
        record: CipherRecordInput
    ) throws -> String? {
        guard record.type == .login,
              let blob = record.encBlob,
              !blob.isEmpty else {
            return nil
        }

        let payload: CipherPayload
        do {
            payload = try CipherPayload.decode(from: blob)
        } catch {
            throw VaultKeyringError.decryptionFailed
        }

        guard let encTOTP = payload.login?.totp else { return nil }

        let context = try requireContext(for: accountID)
        let baseKey = try resolveBaseKey(in: context, organizationID: record.organizationID)
        let itemKey = try record.encCipherKey.map { try Self.unwrapSymmetricKey($0, using: baseKey) }
        defer { itemKey?.erase() }
        return try Self.decryptText(encTOTP, using: itemKey ?? baseKey)
    }

    /// Decrypts ONLY strictly allowlisted non-secret fields of a cipher for in-memory search indexing.
    public func decryptSearchDocument(
        accountID: String,
        record: CipherRecordInput
    ) throws -> SearchDocumentCipher {
        let context = try requireContext(for: accountID)
        let baseKey = try resolveBaseKey(in: context, organizationID: record.organizationID)
        return try Self.decryptSingleSearchDocument(
            record: record,
            baseKey: baseKey,
            decoder: BitwardenJSON.decoder()
        )
    }

    /// Decrypts ONLY strictly allowlisted non-secret search documents for a batch of cipher records
    /// in a single actor hop, using bounded concurrent chunking for large batches.
    ///
    /// Individual unreadable records or records whose organization key is unavailable are omitted
    /// from the returned dictionary instead of aborting the batch (best-effort indexing semantics).
    public func decryptSearchDocuments(
        accountID: String,
        records: [CipherRecordInput]
    ) async throws -> [String: SearchDocumentCipher] {
        let context = try requireContext(for: accountID)
        if records.isEmpty { return [:] }

        let snapshot = SummaryKeySnapshot(
            userKey: context.userKey,
            organizationKeys: context.organizationKeys,
            generation: context.generation
        )

        if records.count < Self.concurrentSummaryBatchThreshold {
            let docs = try Self.decryptSearchDocumentRange(
                records,
                range: 0..<records.count,
                snapshot: snapshot
            )
            var result: [String: SearchDocumentCipher] = [:]
            result.reserveCapacity(docs.count)
            for doc in docs {
                result[doc.id] = doc
            }
            return result
        }

        let documents = try await Self.decryptSearchDocumentsConcurrently(
            records: records,
            snapshot: snapshot
        )

        guard generation(for: accountID) == snapshot.generation else {
            throw VaultKeyringError.locked
        }

        return documents
    }

    nonisolated private static func decryptSearchDocumentsConcurrently(
        records: [CipherRecordInput],
        snapshot: SummaryKeySnapshot
    ) async throws -> [String: SearchDocumentCipher] {
        let total = records.count
        let workerCount = max(1, min(ProcessInfo.processInfo.activeProcessorCount, maxSummaryConcurrency))
        let chunkCount = min(workerCount, total)
        let baseChunkSize = total / chunkCount
        let remainder = total % chunkCount

        return try await withThrowingTaskGroup(of: (Int, [SearchDocumentCipher]).self) { group in
            var start = 0
            for chunkIndex in 0..<chunkCount {
                let length = baseChunkSize + (chunkIndex < remainder ? 1 : 0)
                let end = start + length
                let range = start..<end
                start = end

                group.addTask {
                    let chunk = try Self.decryptSearchDocumentRange(
                        records,
                        range: range,
                        snapshot: snapshot
                    )
                    return (chunkIndex, chunk)
                }
            }

            var orderedChunks = Array(repeating: [SearchDocumentCipher](), count: chunkCount)
            var totalCount = 0
            for try await (chunkIndex, chunk) in group {
                orderedChunks[chunkIndex] = chunk
                totalCount += chunk.count
            }

            var combined: [String: SearchDocumentCipher] = [:]
            combined.reserveCapacity(totalCount)
            for chunk in orderedChunks {
                for doc in chunk {
                    combined[doc.id] = doc
                }
            }
            return combined
        }
    }

    nonisolated private static func decryptSearchDocumentRange(
        _ records: [CipherRecordInput],
        range: Range<Int>,
        snapshot: SummaryKeySnapshot
    ) throws -> [SearchDocumentCipher] {
        let decoder = BitwardenJSON.decoder()
        var documents: [SearchDocumentCipher] = []
        documents.reserveCapacity(range.count)

        for index in range {
            try Task.checkCancellation()
            if snapshot.userKey.isErased { throw VaultKeyringError.locked }

            let record = records[index]
            let baseKey: SymmetricCryptoKey
            if let orgID = record.organizationID {
                guard let orgKey = snapshot.organizationKeys[orgID] else {
                    continue
                }
                baseKey = orgKey
            } else {
                baseKey = snapshot.userKey
            }

            if baseKey.isErased { throw VaultKeyringError.locked }

            do {
                let doc = try Self.decryptSingleSearchDocument(
                    record: record,
                    baseKey: baseKey,
                    decoder: decoder
                )
                documents.append(doc)
            } catch VaultKeyringError.locked {
                throw VaultKeyringError.locked
            } catch {
                // Skip individual unreadable records cleanly so callers can emit placeholders.
                continue
            }
        }

        return documents
    }

    nonisolated private static func decryptSingleSearchDocument(
        record: CipherRecordInput,
        baseKey: SymmetricCryptoKey,
        decoder: JSONDecoder
    ) throws -> SearchDocumentCipher {
        if baseKey.isErased { throw VaultKeyringError.locked }
        let itemKey = try record.encCipherKey.map { try Self.unwrapSymmetricKey($0, using: baseKey) }
        defer { itemKey?.erase() }
        let effectiveKey = itemKey ?? baseKey

        let payload: CipherPayload
        if let blob = record.encBlob, !blob.isEmpty {
            do {
                payload = try decoder.decode(CipherPayload.self, from: Data(blob.utf8))
            } catch {
                throw VaultKeyringError.decryptionFailed
            }
        } else {
            payload = CipherPayload()
        }

        let name = try Self.decryptText(record.encName, using: effectiveKey)
        let notes: String? = if record.reprompt == 0, let encNotes = record.encNotes {
            try Self.decryptText(encNotes, using: effectiveKey)
        } else {
            nil
        }

        var loginUsername: String?
        var loginURIs: [String] = []
        var passkeyRPIDs: [String] = []
        var hasTOTP = false
        var hasPasskey = false
        if let login = payload.login {
            hasTOTP = login.totp != nil
            hasPasskey = !(login.fido2Credentials?.isEmpty ?? true)
            if let encUsername = login.username {
                loginUsername = try Self.decryptText(encUsername, using: effectiveKey)
            }
            for entry in login.uris ?? [] {
                if let encURI = entry.uri {
                    loginURIs.append(try Self.decryptText(encURI, using: effectiveKey))
                }
            }
            for cred in login.fido2Credentials ?? [] {
                if let encRPID = cred.rpId {
                    passkeyRPIDs.append(try Self.decryptText(encRPID, using: effectiveKey))
                }
            }
        }

        var cardBrand: String?
        var cardholderName: String?
        var cardLastFour: String?
        if let card = payload.card {
            if let encBrand = card.brand {
                cardBrand = try Self.decryptText(encBrand, using: effectiveKey)
            }
            if let encHolder = card.cardholderName {
                cardholderName = try Self.decryptText(encHolder, using: effectiveKey)
            }
            if let encNumber = card.number {
                cardLastFour = try Self.decryptCardLastFourDigits(encNumber, using: effectiveKey)
            }
        }

        var identityEmail: String?
        var identityFirstName: String?
        var identityMiddleName: String?
        var identityLastName: String?
        var identityUsername: String?
        var identityCompany: String?
        var identitySearchValues: [String] = []
        if let identity = payload.identity {
            func decryptAllowed(_ enc: EncString?) throws -> String? {
                guard let enc else { return nil }
                let value = try Self.decryptText(enc, using: effectiveKey)
                let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty { identitySearchValues.append(trimmed) }
                return value
            }
            _ = try decryptAllowed(identity.title)
            identityFirstName = try decryptAllowed(identity.firstName)
            identityMiddleName = try decryptAllowed(identity.middleName)
            identityLastName = try decryptAllowed(identity.lastName)
            identityUsername = try decryptAllowed(identity.username)
            identityCompany = try decryptAllowed(identity.company)
            identityEmail = try decryptAllowed(identity.email)
            _ = try decryptAllowed(identity.phone)
            _ = try decryptAllowed(identity.address1)
            _ = try decryptAllowed(identity.address2)
            _ = try decryptAllowed(identity.address3)
            _ = try decryptAllowed(identity.city)
            _ = try decryptAllowed(identity.state)
            _ = try decryptAllowed(identity.postalCode)
            _ = try decryptAllowed(identity.country)
        }

        var sshFingerprint: String?
        var sshPublicKeyComment: String?
        if let ssh = payload.sshKey {
            if let encFP = ssh.keyFingerprint {
                sshFingerprint = try Self.decryptText(encFP, using: effectiveKey)
            }
            if let encPub = ssh.publicKey {
                var pubBytes = try Self.decryptData(encPub, using: effectiveKey)
                defer { pubBytes.withUnsafeMutableBytes(SecureBytes.erase) }
                if let pubText = String(data: pubBytes, encoding: .utf8) {
                    let parts = pubText.trimmingCharacters(in: .whitespacesAndNewlines)
                        .split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: \.isWhitespace)
                    if parts.count == 3 {
                        let comment = String(parts[2]).trimmingCharacters(in: .whitespacesAndNewlines)
                        if !comment.isEmpty { sshPublicKeyComment = comment }
                    }
                }
            }
        }

        var customFields: [SearchDocumentCipher.CustomField] = []
        if record.reprompt == 0 {
            for field in payload.fields ?? [] where field.type != .hidden {
                let fieldName = try field.name.map { try Self.decryptText($0, using: effectiveKey) }
                let fieldValue = try field.value.map { try Self.decryptText($0, using: effectiveKey) }
                customFields.append(.init(name: fieldName, value: fieldValue))
            }
        }

        return SearchDocumentCipher(
            id: record.id,
            type: record.type,
            name: name,
            notes: notes,
            folderID: record.folderID,
            organizationID: record.organizationID,
            collectionIDs: payload.collectionIds ?? [],
            favorite: record.favorite,
            reprompt: record.reprompt,
            hasTOTP: hasTOTP,
            hasPasskey: hasPasskey,
            hasAttachments: !(payload.attachments?.isEmpty ?? true),
            loginUsername: loginUsername,
            loginURIs: loginURIs,
            passkeyRPIDs: passkeyRPIDs,
            cardBrand: cardBrand,
            cardholderName: cardholderName,
            cardLastFour: cardLastFour,
            identityEmail: identityEmail,
            identityFirstName: identityFirstName,
            identityMiddleName: identityMiddleName,
            identityLastName: identityLastName,
            identityUsername: identityUsername,
            identityCompany: identityCompany,
            identitySearchValues: identitySearchValues,
            sshFingerprint: sshFingerprint,
            sshPublicKeyComment: sshPublicKeyComment,
            customFields: customFields,
            revisionDate: record.revisionDate,
            creationDate: record.creationDate,
            deletedDate: record.deletedDate,
            archivedDate: record.archivedDate
        )
    }

    /// Decrypts a batch of folder names in a single actor hop.
    public func decryptFolderNames(
        accountID: String,
        folders: [(id: String, encName: EncString?, revisionDate: Date)]
    ) throws -> [FolderSummary] {
        let context = try requireContext(for: accountID)
        var summaries: [FolderSummary] = []
        summaries.reserveCapacity(folders.count)

        for folder in folders {
            let name = try folder.encName.map { try Self.decryptText($0, using: context.userKey) } ?? ""
            summaries.append(
                FolderSummary(
                    id: folder.id,
                    accountID: accountID,
                    name: name,
                    itemCount: 0,
                    revisionDate: folder.revisionDate
                )
            )
        }
        return summaries
    }

    /// Decrypts a batch of organization collection names in a single actor hop.
    /// Individual unreadable collections or collections whose organization key is unavailable
    /// are omitted from the returned dictionary.
    public func decryptCollectionNames(
        accountID: String,
        items: [(id: String, organizationID: String, encName: String?)]
    ) async throws -> [String: String] {
        let context = try requireContext(for: accountID)
        var names: [String: String] = [:]
        names.reserveCapacity(items.count)

        for item in items {
            if context.userKey.isErased { throw VaultKeyringError.locked }
            guard let rawEncName = item.encName,
                  let encName = try? EncString(parsing: rawEncName),
                  let orgKey = context.organizationKeys[item.organizationID] else {
                continue
            }
            if orgKey.isErased { throw VaultKeyringError.locked }
            do {
                names[item.id] = try Self.decryptText(encName, using: orgKey)
            } catch VaultKeyringError.locked {
                throw VaultKeyringError.locked
            } catch {
                continue
            }
        }
        return names
    }

    /// Encrypts a full `PlaintextCipher` using an existing per-item key, a fresh per-item key,
    /// or the account/organization key directly.
    public func encryptCipher(
        accountID: String,
        plaintext: PlaintextCipher,
        generatePerItemKey: Bool = true,
        existingEncCipherKey: EncString? = nil,
        existingAttachments: [AttachmentModel]? = nil
    ) throws -> EncryptedCipherResult {
        try encryptCipher(
            accountID: accountID,
            plaintext: plaintext,
            generatePerItemKey: generatePerItemKey,
            existingEncCipherKey: existingEncCipherKey,
            existingAttachments: existingAttachments,
            sourceOrganizationID: plaintext.organizationID
        )
    }

    /// Encrypts a full `PlaintextCipher` with explicit cross-vault `sourceOrganizationID` re-keying.
    public func encryptCipher(
        accountID: String,
        plaintext: PlaintextCipher,
        generatePerItemKey: Bool = true,
        existingEncCipherKey: EncString? = nil,
        existingAttachments: [AttachmentModel]? = nil,
        sourceOrganizationID: String?
    ) throws -> EncryptedCipherResult {
        let context = try requireContext(for: accountID)
        let baseKey = try resolveBaseKey(in: context, organizationID: plaintext.organizationID)

        let itemKey: SymmetricCryptoKey?
        let encCipherKey: EncString?
        if let existingEncCipherKey {
            if sourceOrganizationID != plaintext.organizationID {
                let sourceBaseKey = try resolveBaseKey(in: context, organizationID: sourceOrganizationID)
                let unwrapped = try Self.unwrapSymmetricKey(existingEncCipherKey, using: sourceBaseKey)
                itemKey = unwrapped
                encCipherKey = try Self.wrapSymmetricKey(unwrapped, using: baseKey)
            } else {
                itemKey = try Self.unwrapSymmetricKey(existingEncCipherKey, using: baseKey)
                encCipherKey = existingEncCipherKey
            }
        } else if generatePerItemKey && (existingAttachments?.isEmpty ?? true) {
            let generated: SymmetricCryptoKey
            do {
                generated = try SymmetricCryptoKey.random()
            } catch {
                throw VaultKeyringError.encryptionFailed
            }
            itemKey = generated
            encCipherKey = try Self.wrapSymmetricKey(generated, using: baseKey)
        } else {
            itemKey = nil
            encCipherKey = nil
        }
        defer { itemKey?.erase() }

        let effectiveKey = itemKey ?? baseKey
        let encName = try Self.encryptText(plaintext.name, using: effectiveKey)
        let encNotes = try plaintext.notes.map { try Self.encryptText($0, using: effectiveKey) }

        let encLogin: LoginModel? = try plaintext.login.map { login in
            let uris: [LoginUriModel]? = try login.uris.isEmpty ? nil : login.uris.map { entry in
                let checksum = LoginURIChecksum.encoded(entry.uri)
                return LoginUriModel(
                    uri: try Self.encryptText(entry.uri, using: effectiveKey),
                    match: entry.match,
                    uriChecksum: try Self.encryptText(checksum, using: effectiveKey)
                )
            }
            let passkeys: [Fido2CredentialModel]? = try login.passkeys.isEmpty ? nil : login.passkeys.map { pk in
                Fido2CredentialModel(
                    credentialId: try pk.credentialID.map { try Self.encryptText($0, using: effectiveKey) },
                    keyType: try pk.keyType.map { try Self.encryptText($0, using: effectiveKey) },
                    keyAlgorithm: try pk.keyAlgorithm.map { try Self.encryptText($0, using: effectiveKey) },
                    keyCurve: try pk.keyCurve.map { try Self.encryptText($0, using: effectiveKey) },
                    keyValue: try pk.keyValue.map { try Self.encryptText($0, using: effectiveKey) },
                    rpId: try pk.rpID.map { try Self.encryptText($0, using: effectiveKey) },
                    rpName: try pk.rpName.map { try Self.encryptText($0, using: effectiveKey) },
                    userHandle: try pk.userHandle.map { try Self.encryptText($0, using: effectiveKey) },
                    userName: try pk.userName.map { try Self.encryptText($0, using: effectiveKey) },
                    userDisplayName: try pk.userDisplayName.map { try Self.encryptText($0, using: effectiveKey) },
                    counter: try pk.counter.map { try Self.encryptText($0, using: effectiveKey) },
                    discoverable: try pk.discoverable.map { try Self.encryptText($0, using: effectiveKey) },
                    creationDate: pk.creationDate
                )
            }
            return LoginModel(
                username: try login.username.map { try Self.encryptText($0, using: effectiveKey) },
                password: try login.password.map { try Self.encryptText($0, using: effectiveKey) },
                totp: try login.totp.map { try Self.encryptText($0, using: effectiveKey) },
                uris: uris,
                fido2Credentials: passkeys,
                passwordRevisionDate: login.passwordRevisionDate
            )
        }

        let encCard: CardModel? = try plaintext.card.map { card in
            CardModel(
                cardholderName: try card.cardholderName.map { try Self.encryptText($0, using: effectiveKey) },
                brand: try card.brand.map { try Self.encryptText($0, using: effectiveKey) },
                number: try card.number.map { try Self.encryptText($0, using: effectiveKey) },
                expMonth: try card.expMonth.map { try Self.encryptText($0, using: effectiveKey) },
                expYear: try card.expYear.map { try Self.encryptText($0, using: effectiveKey) },
                code: try card.code.map { try Self.encryptText($0, using: effectiveKey) }
            )
        }

        let encIdentity: IdentityModel? = try plaintext.identity.map { identity in
            IdentityModel(
                title: try identity.title.map { try Self.encryptText($0, using: effectiveKey) },
                firstName: try identity.firstName.map { try Self.encryptText($0, using: effectiveKey) },
                middleName: try identity.middleName.map { try Self.encryptText($0, using: effectiveKey) },
                lastName: try identity.lastName.map { try Self.encryptText($0, using: effectiveKey) },
                address1: try identity.address1.map { try Self.encryptText($0, using: effectiveKey) },
                address2: try identity.address2.map { try Self.encryptText($0, using: effectiveKey) },
                address3: try identity.address3.map { try Self.encryptText($0, using: effectiveKey) },
                city: try identity.city.map { try Self.encryptText($0, using: effectiveKey) },
                state: try identity.state.map { try Self.encryptText($0, using: effectiveKey) },
                postalCode: try identity.postalCode.map { try Self.encryptText($0, using: effectiveKey) },
                country: try identity.country.map { try Self.encryptText($0, using: effectiveKey) },
                company: try identity.company.map { try Self.encryptText($0, using: effectiveKey) },
                email: try identity.email.map { try Self.encryptText($0, using: effectiveKey) },
                phone: try identity.phone.map { try Self.encryptText($0, using: effectiveKey) },
                ssn: try identity.ssn.map { try Self.encryptText($0, using: effectiveKey) },
                username: try identity.username.map { try Self.encryptText($0, using: effectiveKey) },
                passportNumber: try identity.passportNumber.map { try Self.encryptText($0, using: effectiveKey) },
                licenseNumber: try identity.licenseNumber.map { try Self.encryptText($0, using: effectiveKey) }
            )
        }

        let encSecureNote: SecureNoteModel? = plaintext.secureNote.map { SecureNoteModel(type: $0.type) }

        let encSshKey: SshKeyModel? = try plaintext.sshKey.map { ssh in
            SshKeyModel(
                privateKey: try ssh.privateKey.map { try Self.encryptText($0, using: effectiveKey) },
                publicKey: try ssh.publicKey.map { try Self.encryptText($0, using: effectiveKey) },
                keyFingerprint: try ssh.keyFingerprint.map { try Self.encryptText($0, using: effectiveKey) }
            )
        }

        let encFields: [FieldModel]? = try plaintext.fields.isEmpty ? nil : plaintext.fields.map { field in
            FieldModel(
                type: field.type,
                name: try field.name.map { try Self.encryptText($0, using: effectiveKey) },
                value: try field.value.map { try Self.encryptText($0, using: effectiveKey) },
                linkedId: field.linkedID
            )
        }

        let encHistory: [PasswordHistoryModel]? = try plaintext.passwordHistory.isEmpty ? nil : plaintext.passwordHistory.map { entry in
            PasswordHistoryModel(
                password: try Self.encryptText(entry.password, using: effectiveKey),
                lastUsedDate: entry.lastUsedDate
            )
        }

        let payload = CipherPayload(
            login: encLogin,
            card: encCard,
            identity: encIdentity,
            secureNote: encSecureNote,
            sshKey: encSshKey,
            fields: encFields,
            attachments: existingAttachments?.isEmpty == false ? existingAttachments : nil,
            collectionIds: plaintext.collectionIDs.isEmpty ? nil : plaintext.collectionIDs,
            passwordHistory: encHistory
        )

        return EncryptedCipherResult(
            encName: encName,
            encNotes: encNotes,
            payload: payload,
            encCipherKey: encCipherKey
        )
    }

    // MARK: - Summary Subtitle Helpers

    nonisolated private static func decryptOptionalSummaryText(
        _ encString: EncString,
        using key: SymmetricCryptoKey
    ) throws -> String? {
        do {
            return try Self.decryptText(encString, using: key)
        } catch VaultKeyringError.locked {
            throw VaultKeyringError.locked
        } catch {
            return nil
        }
    }

    nonisolated private static func decryptCardLastFourDigits(
        _ encNumber: EncString,
        using key: SymmetricCryptoKey
    ) throws -> String? {
        var numberBytes = try Self.decryptData(encNumber, using: key)
        defer { numberBytes.withUnsafeMutableBytes(SecureBytes.erase) }
        var lastFourASCII: [UInt8] = []
        lastFourASCII.reserveCapacity(4)
        for byte in numberBytes.reversed() where byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9") {
            lastFourASCII.append(byte)
            if lastFourASCII.count == 4 { break }
        }
        guard lastFourASCII.count == 4 else { return nil }
        lastFourASCII.reverse()
        return String(decoding: lastFourASCII, as: UTF8.self)
    }

    nonisolated private static func makePlaceholderSummary(
        record: CipherRecordInput,
        name: String,
        collectionIDs: [String],
        hasAttachments: Bool
    ) -> CipherSummary {
        CipherSummary(
            id: record.id,
            accountID: record.accountID,
            type: record.type,
            name: name,
            subtitle: nil,
            folderID: record.folderID,
            organizationID: record.organizationID,
            collectionIDs: collectionIDs,
            favorite: record.favorite,
            reprompt: record.reprompt,
            hasTOTP: false,
            hasPasskey: false,
            hasAttachments: hasAttachments,
            domains: [],
            revisionDate: record.revisionDate,
            creationDate: record.creationDate,
            deletedDate: record.deletedDate,
            archivedDate: record.archivedDate
        )
    }

    nonisolated private static func cardSummarySubtitle(
        card: CardModel,
        using key: SymmetricCryptoKey
    ) throws -> String? {
        let brand = try card.brand.flatMap { try decryptOptionalSummaryText($0, using: key) }?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let nonEmptyBrand = (brand?.isEmpty == false) ? brand : nil

        if let encNumber = card.number {
            do {
                if let last4 = try decryptCardLastFourDigits(encNumber, using: key) {
                    let masked = "•••• \(last4)"
                    return nonEmptyBrand.map { "\($0) \(masked)" } ?? masked
                }
            } catch VaultKeyringError.locked {
                throw VaultKeyringError.locked
            } catch {
                // Ignore corrupt optional subtitle field in summary mode.
            }
        }
        if let nonEmptyBrand { return nonEmptyBrand }
        if let encHolder = card.cardholderName,
           let holder = try decryptOptionalSummaryText(encHolder, using: key) {
            let trimmed = holder.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }
        return nil
    }

    nonisolated private static func identitySummarySubtitle(
        identity: IdentityModel,
        using key: SymmetricCryptoKey
    ) throws -> String? {
        if let encEmail = identity.email,
           let email = try decryptOptionalSummaryText(encEmail, using: key) {
            let trimmed = email.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }
        let firstName = try identity.firstName.flatMap { try decryptOptionalSummaryText($0, using: key) }?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let lastName = try identity.lastName.flatMap { try decryptOptionalSummaryText($0, using: key) }?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let fullName = [firstName, lastName].compactMap { ($0?.isEmpty == false) ? $0 : nil }.joined(separator: " ")
        if !fullName.isEmpty { return fullName }
        if let encUsername = identity.username,
           let username = try decryptOptionalSummaryText(encUsername, using: key) {
            let trimmed = username.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }
        return nil
    }

    // MARK: - Zero-Secret Login Identity Projections (OS AutoFill Credential Store)

    /// Decrypts ONLY non-secret AutoFill identity projection metadata for active login records
    /// in a single actor hop + concurrent chunked worker pass.
    ///
    /// Checks `password`, `totp`, and `passkey.keyValue` strictly inside zeroized `ErasableBuffer`s,
    /// returning only boolean flags and NEVER returning secrets or touching notes, custom fields,
    /// or password history.
    public func decryptIdentityProjections(
        accountID: String,
        records: [CipherRecordInput]
    ) async throws -> [LoginIdentityProjection] {
        let context = try requireContext(for: accountID)
        let snapshot = SummaryKeySnapshot(
            userKey: context.userKey,
            organizationKeys: context.organizationKeys,
            generation: context.generation
        )

        if records.count < Self.concurrentSummaryBatchThreshold {
            return try Self.decryptIdentityProjectionRange(
                records,
                range: 0..<records.count,
                snapshot: snapshot
            )
        }

        let projections = try await Self.decryptIdentityProjectionsConcurrently(
            records: records,
            snapshot: snapshot
        )

        guard generation(for: accountID) == snapshot.generation else {
            throw VaultKeyringError.locked
        }

        return projections
    }

    nonisolated private static func decryptIdentityProjectionsConcurrently(
        records: [CipherRecordInput],
        snapshot: SummaryKeySnapshot
    ) async throws -> [LoginIdentityProjection] {
        let total = records.count
        let workerCount = max(1, min(ProcessInfo.processInfo.activeProcessorCount, maxSummaryConcurrency))
        let chunkCount = min(workerCount, total)
        let baseChunkSize = total / chunkCount
        let remainder = total % chunkCount

        return try await withThrowingTaskGroup(of: (Int, [LoginIdentityProjection]).self) { group in
            var start = 0
            for chunkIndex in 0..<chunkCount {
                let length = baseChunkSize + (chunkIndex < remainder ? 1 : 0)
                let end = start + length
                let range = start..<end
                start = end

                group.addTask {
                    let chunk = try Self.decryptIdentityProjectionRange(
                        records,
                        range: range,
                        snapshot: snapshot
                    )
                    return (chunkIndex, chunk)
                }
            }

            var orderedChunks = Array(repeating: [LoginIdentityProjection](), count: chunkCount)
            var totalCount = 0
            for try await (chunkIndex, chunk) in group {
                orderedChunks[chunkIndex] = chunk
                totalCount += chunk.count
            }

            var combined: [LoginIdentityProjection] = []
            combined.reserveCapacity(totalCount)
            for chunk in orderedChunks {
                combined.append(contentsOf: chunk)
            }
            return combined
        }
    }

    nonisolated private static func decryptIdentityProjectionRange(
        _ records: [CipherRecordInput],
        range: Range<Int>,
        snapshot: SummaryKeySnapshot
    ) throws -> [LoginIdentityProjection] {
        let decoder = BitwardenJSON.decoder()
        var projections: [LoginIdentityProjection] = []
        projections.reserveCapacity(range.count)

        for index in range {
            if snapshot.userKey.isErased { throw VaultKeyringError.locked }

            let record = records[index]
            guard record.type == .login,
                  record.deletedDate == nil,
                  record.archivedDate == nil,
                  let blob = record.encBlob,
                  !blob.isEmpty,
                  let payload = try? decoder.decode(CipherPayload.self, from: Data(blob.utf8)),
                  let login = payload.login else {
                continue
            }

            let baseKey: SymmetricCryptoKey
            if let orgID = record.organizationID {
                guard let orgKey = snapshot.organizationKeys[orgID] else { continue }
                baseKey = orgKey
            } else {
                baseKey = snapshot.userKey
            }
            if baseKey.isErased { throw VaultKeyringError.locked }

            let itemKey: SymmetricCryptoKey?
            if let encCipherKey = record.encCipherKey {
                do {
                    itemKey = try Self.unwrapSymmetricKey(encCipherKey, using: baseKey)
                } catch VaultKeyringError.locked {
                    throw VaultKeyringError.locked
                } catch {
                    continue
                }
            } else {
                itemKey = nil
            }
            defer { itemKey?.erase() }
            let effectiveKey = itemKey ?? baseKey

            let name: String
            do {
                name = try Self.decryptText(record.encName, using: effectiveKey)
            } catch VaultKeyringError.locked {
                throw VaultKeyringError.locked
            } catch {
                continue
            }

            let username: String?
            do {
                username = try login.username.map { try Self.decryptText($0, using: effectiveKey) }
            } catch VaultKeyringError.locked {
                throw VaultKeyringError.locked
            } catch {
                continue
            }

            var uris: [PlaintextUri] = []
            if let rawURIs = login.uris, !rawURIs.isEmpty {
                uris.reserveCapacity(rawURIs.count)
                var failedURI = false
                for entry in rawURIs {
                    guard let encURI = entry.uri else { continue }
                    do {
                        let decryptedURI = try Self.decryptText(encURI, using: effectiveKey)
                        uris.append(PlaintextUri(uri: decryptedURI, match: entry.match))
                    } catch VaultKeyringError.locked {
                        throw VaultKeyringError.locked
                    } catch {
                        failedURI = true
                        break
                    }
                }
                if failedURI { continue }
            }

            // Strictly check password presence inside a zeroized ErasableBuffer; never emit secret text.
            let hasPassword: Bool
            if let encPassword = login.password {
                do {
                    var raw = try Self.decryptData(encPassword, using: effectiveKey)
                    let buffer = ErasableBuffer(copying: raw)
                    raw.withUnsafeMutableBytes(SecureBytes.erase)
                    defer { buffer.erase() }
                    hasPassword = buffer.count > 0
                } catch VaultKeyringError.locked {
                    throw VaultKeyringError.locked
                } catch {
                    continue
                }
            } else {
                hasPassword = false
            }

            // Strictly validate TOTP directly over UTF-8 bytes inside a zeroized ErasableBuffer;
            // never allocate an unzeroized Swift.String copy of the seed.
            let hasValidTOTP: Bool
            if let encTOTP = login.totp {
                do {
                    var raw = try Self.decryptData(encTOTP, using: effectiveKey)
                    let buffer = ErasableBuffer(copying: raw)
                    raw.withUnsafeMutableBytes(SecureBytes.erase)
                    defer { buffer.erase() }
                    hasValidTOTP = try buffer.withLiveBytes { bytes -> Bool in
                        TOTP.isValidConfiguration(utf8Bytes: bytes)
                    }
                } catch VaultKeyringError.locked {
                    throw VaultKeyringError.locked
                } catch {
                    continue
                }
            } else {
                hasValidTOTP = false
            }

            var passkeyProjections: [LoginIdentityProjection.Passkey] = []
            if let creds = login.fido2Credentials, !creds.isEmpty {
                passkeyProjections.reserveCapacity(creds.count)
                var failedPasskey = false
                for cred in creds {
                    do {
                        let rpID = try cred.rpId.map { try Self.decryptText($0, using: effectiveKey) }
                        let credID = try cred.credentialId.map { try Self.decryptText($0, using: effectiveKey) }
                        let userHandle = try cred.userHandle.map { try Self.decryptText($0, using: effectiveKey) }
                        let userName = try cred.userName.map { try Self.decryptText($0, using: effectiveKey) }
                        let userDisplayName = try cred.userDisplayName.map { try Self.decryptText($0, using: effectiveKey) }
                        let discoverable = try cred.discoverable.map { try Self.decryptText($0, using: effectiveKey) }

                        let hasValidPrivateKey: Bool
                        if let encKeyValue = cred.keyValue {
                            var raw = try Self.decryptData(encKeyValue, using: effectiveKey)
                            let buffer = ErasableBuffer(copying: raw)
                            raw.withUnsafeMutableBytes(SecureBytes.erase)
                            defer { buffer.erase() }
                            hasValidPrivateKey = try buffer.withLiveBytes { bytes -> Bool in
                                guard var keyDER = Self.decodeBase64OrBase64URLSecretBytes(bytes) else {
                                    return false
                                }
                                defer { keyDER.withUnsafeMutableBytes(SecureBytes.erase) }
                                return (try? CredentialKey(pkcs8Representation: keyDER)) != nil
                            }
                        } else {
                            hasValidPrivateKey = false
                        }

                        passkeyProjections.append(
                            LoginIdentityProjection.Passkey(
                                rpID: rpID,
                                credentialID: credID,
                                userHandle: userHandle,
                                userName: userName,
                                userDisplayName: userDisplayName,
                                discoverable: discoverable,
                                hasValidPrivateKey: hasValidPrivateKey
                            )
                        )
                    } catch VaultKeyringError.locked {
                        throw VaultKeyringError.locked
                    } catch {
                        failedPasskey = true
                        break
                    }
                }
                if failedPasskey { continue }
            }

            projections.append(
                LoginIdentityProjection(
                    cipherID: record.id,
                    name: name,
                    favorite: record.favorite,
                    username: username,
                    uris: uris,
                    hasPassword: hasPassword,
                    hasValidTOTP: hasValidTOTP,
                    passkeys: passkeyProjections
                )
            )
        }

        return projections
    }

    /// Decodes canonical unpadded Base64URL or standard Base64 directly from UTF-8 bytes without
    /// ever allocating a `Swift.String`. Caller MUST erase the returned `Data`.
    nonisolated private static func decodeBase64OrBase64URLSecretBytes(
        _ rawBytes: UnsafeRawBufferPointer
    ) -> Data? {
        guard !rawBytes.isEmpty else { return nil }
        let bytes = rawBytes.bindMemory(to: UInt8.self)
        var start = bytes.startIndex
        var end = bytes.endIndex
        while start < end && (bytes[start] == 0x20 || (bytes[start] >= 0x09 && bytes[start] <= 0x0D)) {
            start += 1
        }
        while end > start && (bytes[end - 1] == 0x20 || (bytes[end - 1] >= 0x09 && bytes[end - 1] <= 0x0D)) {
            end -= 1
        }
        let count = end - start
        guard count > 0, let baseAddress = bytes.baseAddress else { return nil }
        let trimmed = UnsafeBufferPointer(start: baseAddress.advanced(by: start), count: count)

        if let decoded = Base64URL.decode(utf8: trimmed.span), !decoded.isEmpty {
            return decoded
        }

        // Standard Base64 fallback (supports '+', '/', and '=' padding) directly over UTF-8 bytes.
        guard count % 4 == 0 else { return nil }
        var padding = 0
        if trimmed[count - 1] == 0x3D { padding += 1 }
        if trimmed[count - 2] == 0x3D { padding += 1 }
        let outputLength = (count / 4) * 3 - padding
        guard outputLength > 0 else { return nil }

        @inline(__always)
        func sextet(_ b: UInt8) -> UInt8 {
            switch b {
            case 0x41...0x5A: return b - 0x41
            case 0x61...0x7A: return b - 0x61 + 26
            case 0x30...0x39: return b - 0x30 + 52
            case 0x2B: return 62 // '+'
            case 0x2F: return 63 // '/'
            default: return 0xFF
            }
        }

        var out = Data(count: outputLength)
        let ok: Bool = out.withUnsafeMutableBytes { dst in
            var i = 0
            var o = 0
            let fullGroupsEnd = padding == 0 ? count : count - 4
            while i < fullGroupsEnd {
                let v0 = sextet(trimmed[i])
                let v1 = sextet(trimmed[i + 1])
                let v2 = sextet(trimmed[i + 2])
                let v3 = sextet(trimmed[i + 3])
                guard ((v0 | v1 | v2 | v3) & 0xC0) == 0 else { return false }
                dst[o] = (v0 << 2) | (v1 >> 4)
                dst[o + 1] = ((v1 & 0x0F) << 4) | (v2 >> 2)
                dst[o + 2] = ((v2 & 0x03) << 6) | v3
                i += 4
                o += 3
            }

            if padding == 1 {
                let v0 = sextet(trimmed[i])
                let v1 = sextet(trimmed[i + 1])
                let v2 = sextet(trimmed[i + 2])
                guard ((v0 | v1 | v2) & 0xC0) == 0 else { return false }
                dst[o] = (v0 << 2) | (v1 >> 4)
                dst[o + 1] = ((v1 & 0x0F) << 4) | (v2 >> 2)
            } else if padding == 2 {
                let v0 = sextet(trimmed[i])
                let v1 = sextet(trimmed[i + 1])
                guard ((v0 | v1) & 0xC0) == 0 else { return false }
                dst[o] = (v0 << 2) | (v1 >> 4)
            }
            return true
        }
        if !ok {
            out.withUnsafeMutableBytes(SecureBytes.erase)
            return nil
        }
        return out
    }
}
