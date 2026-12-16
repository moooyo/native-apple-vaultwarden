import Foundation
import VaultAutoFillEngine
import VaultPrimitives

/// Strategy controlling how batch summary decryption handles unreadable records.
public enum MissingKeyStrategy: Sendable, Equatable {
    /// Emit a placeholder `CipherSummary` with the supplied display name instead of throwing.
    case placeholder(name: String = "[Unreadable Item]")
    /// Omit unreadable records from the returned summary array.
    case skip
    /// Fail the batch with `VaultKeyringError.decryptionFailed`.
    case fail
}

/// Selects which zero-secret projections `VaultKeyring.decryptVaultProjections` builds in a single pass.
public struct VaultProjectionScope: OptionSet, Sendable {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let summaries = VaultProjectionScope(rawValue: 1 << 0)
    public static let searchDocuments = VaultProjectionScope(rawValue: 1 << 1)
    public static let identityAndAutoFill = VaultProjectionScope(rawValue: 1 << 2)
    public static let all: VaultProjectionScope = [.summaries, .searchDocuments, .identityAndAutoFill]
}

/// Combined zero-secret projections produced by a single decryption pass over personal vault ciphers.
public struct VaultDecryptedProjections: Sendable {
    public let summaries: [CipherSummary]
    public let searchDocuments: [String: SearchDocumentCipher]
    public let identityProjections: [LoginIdentityProjection]
    public let autoFillDisplayInputs: [String: AutoFillDisplayRecordInput]

    public init(
        summaries: [CipherSummary] = [],
        searchDocuments: [String: SearchDocumentCipher] = [:],
        identityProjections: [LoginIdentityProjection] = [],
        autoFillDisplayInputs: [String: AutoFillDisplayRecordInput] = [:]
    ) {
        self.summaries = summaries
        self.searchDocuments = searchDocuments
        self.identityProjections = identityProjections
        self.autoFillDisplayInputs = autoFillDisplayInputs
    }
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

/// Strictly non-secret plaintext fields extracted for encrypted full-field search indexing.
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
    private struct ProjectedItem: Sendable {
        var summary: CipherSummary?
        var searchDocument: SearchDocumentCipher?
        var identityProjection: LoginIdentityProjection?
        var autoFillDisplay: (String, AutoFillDisplayRecordInput)?
    }

    private struct BatchKeySnapshot: Sendable {
        let userKey: SymmetricCryptoKey
        let generation: UInt64
    }

    private static let concurrentBatchThreshold = 64
    private static let maxBatchConcurrency = 8

    /// Executes a single-hop batch decryption using an isolated copy of `UserKey` (eliminating
    /// concurrent-`lock()` key-erasure races) with bounded chunked concurrency and a post-batch
    /// generation check.
    private func decryptBatch<Element: Sendable>(
        accountID: String,
        records: [CipherRecordInput],
        decryptRange: @escaping @Sendable ([CipherRecordInput], Range<Int>, BatchKeySnapshot) throws -> [Element]
    ) async throws -> [Element] {
        let context = try requireContext(for: accountID)
        guard !records.isEmpty else { return [] }

        let isolatedKey = context.userKey.isolatedCopy()
        defer { isolatedKey.erase() }

        let snapshot = BatchKeySnapshot(
            userKey: isolatedKey,
            generation: context.generation
        )

        let total = records.count
        if total < Self.concurrentBatchThreshold {
            let result = try decryptRange(records, 0..<total, snapshot)
            guard generation(for: accountID) == snapshot.generation else {
                throw VaultKeyringError.locked
            }
            return result
        }

        let workerCount = max(1, min(ProcessInfo.processInfo.activeProcessorCount, Self.maxBatchConcurrency))
        let chunkCount = min(workerCount, total)
        let baseChunkSize = total / chunkCount
        let remainder = total % chunkCount

        let combined: [Element] = try await withThrowingTaskGroup(of: (Int, [Element]).self) { group in
            var start = 0
            for chunkIndex in 0..<chunkCount {
                let length = baseChunkSize + (chunkIndex < remainder ? 1 : 0)
                let end = start + length
                let range = start..<end
                start = end

                group.addTask {
                    let chunk = try decryptRange(records, range, snapshot)
                    return (chunkIndex, chunk)
                }
            }

            var orderedChunks = Array(repeating: [Element](), count: chunkCount)
            var totalCount = 0
            for try await (chunkIndex, chunk) in group {
                orderedChunks[chunkIndex] = chunk
                totalCount += chunk.count
            }

            var result: [Element] = []
            result.reserveCapacity(totalCount)
            for chunk in orderedChunks {
                result.append(contentsOf: chunk)
            }
            return result
        }

        guard generation(for: accountID) == snapshot.generation else {
            throw VaultKeyringError.locked
        }

        return combined
    }

    // MARK: - Unified Single-Pass Vault Projections

    /// Decrypts all requested zero-secret vault projections (`CipherSummary`, `SearchDocumentCipher`,
    /// `LoginIdentityProjection`, and `AutoFillDisplayRecordInput`) in **one** single pass over
    /// `records`, decoding each `CipherPayload` JSON and unwrapping each per-item key at most once
    /// and never materializing plaintext secrets into `Swift.String`s.
    public func decryptVaultProjections(
        accountID: String,
        records: [CipherRecordInput],
        scope: VaultProjectionScope = .all,
        onMissingKey: MissingKeyStrategy = .placeholder()
    ) async throws -> VaultDecryptedProjections {
        let items = try await decryptBatch(accountID: accountID, records: records) { records, range, snapshot in
            try Self.decryptProjectionRange(
                records,
                range: range,
                snapshot: snapshot,
                scope: scope,
                onMissingKey: onMissingKey
            )
        }

        var summaries: [CipherSummary] = []
        var searchDocuments: [String: SearchDocumentCipher] = [:]
        var identityProjections: [LoginIdentityProjection] = []
        var autoFillDisplayInputs: [String: AutoFillDisplayRecordInput] = [:]

        if scope.contains(.summaries) { summaries.reserveCapacity(items.count) }
        if scope.contains(.searchDocuments) { searchDocuments.reserveCapacity(items.count) }
        if scope.contains(.identityAndAutoFill) {
            identityProjections.reserveCapacity(items.count)
            autoFillDisplayInputs.reserveCapacity(items.count)
        }

        for item in items {
            if let summary = item.summary { summaries.append(summary) }
            if let doc = item.searchDocument { searchDocuments[doc.id] = doc }
            if let projection = item.identityProjection { identityProjections.append(projection) }
            if let (id, display) = item.autoFillDisplay { autoFillDisplayInputs[id] = display }
        }

        return VaultDecryptedProjections(
            summaries: summaries,
            searchDocuments: searchDocuments,
            identityProjections: identityProjections,
            autoFillDisplayInputs: autoFillDisplayInputs
        )
    }

    /// Decrypts ONLY UI-safe display metadata for a batch of cipher records in a single actor hop.
    /// Strictly NEVER decrypts passwords, notes, TOTP seeds, card CVVs, identity SSNs/IDs,
    /// custom field values, password history, or SSH/FIDO2 private keys.
    public func decryptSummaries(
        accountID: String,
        records: [CipherRecordInput],
        onMissingKey: MissingKeyStrategy = .placeholder()
    ) async throws -> [CipherSummary] {
        try await decryptVaultProjections(
            accountID: accountID,
            records: records,
            scope: .summaries,
            onMissingKey: onMissingKey
        ).summaries
    }

    /// Decrypts ONLY strictly allowlisted non-secret fields of a single cipher for search indexing.
    public func decryptSearchDocument(
        accountID: String,
        record: CipherRecordInput
    ) throws -> SearchDocumentCipher {
        let context = try requireContext(for: accountID)
        let projected = try Self.decryptProjectionRecord(
            record: record,
            baseKey: context.userKey,
            decoder: BitwardenJSON.decoder(),
            scope: .searchDocuments,
            onMissingKey: .fail,
            strictSearchDocument: true
        )
        guard let doc = projected.searchDocument else {
            throw VaultKeyringError.decryptionFailed
        }
        return doc
    }

    /// Decrypts ONLY strictly allowlisted non-secret search documents for a batch of cipher records.
    public func decryptSearchDocuments(
        accountID: String,
        records: [CipherRecordInput]
    ) async throws -> [String: SearchDocumentCipher] {
        try await decryptVaultProjections(
            accountID: accountID,
            records: records,
            scope: .searchDocuments,
            onMissingKey: .skip
        ).searchDocuments
    }

    /// Decrypts ONLY non-secret AutoFill identity projection metadata for active login records.
    public func decryptIdentityProjections(
        accountID: String,
        records: [CipherRecordInput]
    ) async throws -> [LoginIdentityProjection] {
        try await decryptVaultProjections(
            accountID: accountID,
            records: records,
            scope: .identityAndAutoFill,
            onMissingKey: .skip
        ).identityProjections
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
        let baseKey = context.userKey
        let itemKey = try record.encCipherKey.map { try Self.unwrapSymmetricKey($0, using: baseKey) }
        defer { itemKey?.erase() }
        return try Self.decryptText(encTOTP, using: itemKey ?? baseKey)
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

    // MARK: - Single-Pass Projection Worker

    nonisolated private static func decryptProjectionRange(
        _ records: [CipherRecordInput],
        range: Range<Int>,
        snapshot: BatchKeySnapshot,
        scope: VaultProjectionScope,
        onMissingKey: MissingKeyStrategy
    ) throws -> [ProjectedItem] {
        let decoder = BitwardenJSON.decoder()
        var output: [ProjectedItem] = []
        output.reserveCapacity(range.count)

        for index in range {
            try Task.checkCancellation()
            if snapshot.userKey.isErased { throw VaultKeyringError.locked }
            let item = try decryptProjectionRecord(
                record: records[index],
                baseKey: snapshot.userKey,
                decoder: decoder,
                scope: scope,
                onMissingKey: onMissingKey,
                strictSearchDocument: false
            )
            output.append(item)
        }

        return output
    }

    nonisolated private static func decryptProjectionRecord(
        record: CipherRecordInput,
        baseKey: SymmetricCryptoKey,
        decoder: JSONDecoder,
        scope: VaultProjectionScope,
        onMissingKey: MissingKeyStrategy,
        strictSearchDocument: Bool
    ) throws -> ProjectedItem {
        if baseKey.isErased { throw VaultKeyringError.locked }

        let wantSummary = scope.contains(.summaries)
        let wantSearch = scope.contains(.searchDocuments)
        let wantAutoFill = scope.contains(.identityAndAutoFill)
            && record.deletedDate == nil
            && record.archivedDate == nil

        // 1. Decode CipherPayload JSON ONCE.
        let payload: CipherPayload?
        let payloadDecodeFailed: Bool
        if let blob = record.encBlob, !blob.isEmpty {
            if let decoded = try? decoder.decode(CipherPayload.self, from: Data(blob.utf8)) {
                payload = decoded
                payloadDecodeFailed = false
            } else {
                payload = nil
                payloadDecodeFailed = true
            }
        } else {
            payload = nil
            payloadDecodeFailed = false
        }

        if strictSearchDocument && payloadDecodeFailed {
            throw VaultKeyringError.decryptionFailed
        }

        let hasAttachments = !(payload?.attachments?.isEmpty ?? true)

        // 2. Unwrap optional per-item key ONCE.
        let itemKey: SymmetricCryptoKey?
        if let encCipherKey = record.encCipherKey {
            do {
                itemKey = try Self.unwrapSymmetricKey(encCipherKey, using: baseKey)
            } catch VaultKeyringError.locked {
                throw VaultKeyringError.locked
            } catch {
                return try handleUnreadableRecord(
                    record: record,
                    hasAttachments: hasAttachments,
                    wantSummary: wantSummary,
                    onMissingKey: onMissingKey,
                    error: error
                )
            }
        } else {
            itemKey = nil
        }
        defer { itemKey?.erase() }
        let effectiveKey = itemKey ?? baseKey

        // 3. Decrypt display name ONCE.
        let name: String
        do {
            name = try Self.decryptText(record.encName, using: effectiveKey)
        } catch VaultKeyringError.locked {
            throw VaultKeyringError.locked
        } catch {
            return try handleUnreadableRecord(
                record: record,
                hasAttachments: hasAttachments,
                wantSummary: wantSummary,
                onMissingKey: onMissingKey,
                error: error
            )
        }

        // Shared non-secret fields extracted ONCE per cipher and reused across all requested projections.
        var summarySubtitle: String?
        var summaryDomains: [String] = []
        var hasTOTP = false
        var hasPasskey = false

        var loginUsername: String?
        var loginURIs: [PlaintextUri] = []
        var passkeyRPIDs: [String] = []
        var loginIdentityProjection: LoginIdentityProjection?
        var autoFillDisplay: AutoFillDisplayRecordInput?

        var cardBrand: String?
        var cardholderName: String?
        var cardLastFour: String?

        var identityEmail: String?
        var identityFirstName: String?
        var identityMiddleName: String?
        var identityLastName: String?
        var identityUsername: String?
        var identityCompany: String?
        var identitySearchValues: [String] = []

        var sshFingerprint: String?
        var sshPublicKeyComment: String?

        var searchFieldFailed = payloadDecodeFailed

        // 4. Type-specific single-pass field decryption.
        switch record.type {
        case .login:
            if let login = payload?.login {
                hasTOTP = login.totp != nil
                hasPasskey = !(login.fido2Credentials?.isEmpty ?? true)

                var loginProjectionValid = true

                if let encUsername = login.username {
                    do {
                        let decoded = try Self.decryptText(encUsername, using: effectiveKey)
                        loginUsername = decoded
                        if !decoded.isEmpty { summarySubtitle = decoded }
                    } catch VaultKeyringError.locked {
                        throw VaultKeyringError.locked
                    } catch {
                        if strictSearchDocument { throw error }
                        searchFieldFailed = true
                        loginProjectionValid = false
                    }
                }

                if let rawURIs = login.uris, !rawURIs.isEmpty {
                    loginURIs.reserveCapacity(rawURIs.count)
                    var seenDomains = Set<String>()
                    summaryDomains.reserveCapacity(rawURIs.count)
                    for entry in rawURIs {
                        guard let encURI = entry.uri else { continue }
                        do {
                            let rawURI = try Self.decryptText(encURI, using: effectiveKey)
                            loginURIs.append(PlaintextUri(uri: rawURI, match: entry.match))
                            if let normalized = BlindIndex.normalizeDomain(rawURI),
                               seenDomains.insert(normalized.host).inserted {
                                summaryDomains.append(normalized.host)
                            }
                        } catch VaultKeyringError.locked {
                            throw VaultKeyringError.locked
                        } catch {
                            if strictSearchDocument { throw error }
                            searchFieldFailed = true
                            loginProjectionValid = false
                        }
                    }
                }

                // Only decrypt passkey non-secret metadata when search or AutoFill/identity projections need it.
                if wantSearch || wantAutoFill {
                    var passkeyProjections: [LoginIdentityProjection.Passkey] = []
                    var displayPasskeys: [AutoFillDisplayPasskey] = []
                    if let creds = login.fido2Credentials, !creds.isEmpty {
                        if wantSearch { passkeyRPIDs.reserveCapacity(creds.count) }
                        if wantAutoFill {
                            passkeyProjections.reserveCapacity(creds.count)
                            displayPasskeys.reserveCapacity(creds.count)
                        }
                        for cred in creds {
                            do {
                                let rpID = try cred.rpId.map { try Self.decryptText($0, using: effectiveKey) }
                                if let rpID { passkeyRPIDs.append(rpID) }

                                if wantAutoFill && loginProjectionValid {
                                    let credID = try cred.credentialId.map { try Self.decryptText($0, using: effectiveKey) }
                                    let rpName = try cred.rpName.map { try Self.decryptText($0, using: effectiveKey) }
                                    let userHandle = try cred.userHandle.map { try Self.decryptText($0, using: effectiveKey) }
                                    let userName = try cred.userName.map { try Self.decryptText($0, using: effectiveKey) }
                                    let userDisplayName = try cred.userDisplayName.map { try Self.decryptText($0, using: effectiveKey) }
                                    let discoverable = try cred.discoverable.map { try Self.decryptText($0, using: effectiveKey) }

                                    let hasValidPrivateKey: Bool
                                    if let encKeyValue = cred.keyValue {
                                        hasValidPrivateKey = try Self.validateSecretBytes(encKeyValue, using: effectiveKey) { bytes in
                                            Self.isValidPKCS8PrivateKey(utf8Bytes: bytes)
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

                                    if let rawRP = rpID,
                                       let normalizedRP = BlindIndex.normalizeRPID(rawRP),
                                       let credBytes = credID.flatMap(AutoFillSnapshotStore.decodeCredentialIDBytes),
                                       !credBytes.isEmpty {
                                        let isDiscoverable = discoverable.map { $0.lowercased() != "false" } ?? true
                                        displayPasskeys.append(
                                            AutoFillDisplayPasskey(
                                                credentialID: credBytes,
                                                rpID: normalizedRP,
                                                rpName: rpName,
                                                userName: userName,
                                                userDisplayName: userDisplayName,
                                                isDiscoverable: isDiscoverable
                                            )
                                        )
                                    }
                                }
                            } catch VaultKeyringError.locked {
                                throw VaultKeyringError.locked
                            } catch {
                                if strictSearchDocument { throw error }
                                searchFieldFailed = true
                                loginProjectionValid = false
                            }
                        }
                    }

                    if wantAutoFill && loginProjectionValid {
                        let hasPassword: Bool
                        if let encPassword = login.password {
                            do {
                                hasPassword = try Self.validateSecretBytes(encPassword, using: effectiveKey) { !$0.isEmpty }
                            } catch VaultKeyringError.locked {
                                throw VaultKeyringError.locked
                            } catch {
                                hasPassword = false
                                loginProjectionValid = false
                            }
                        } else {
                            hasPassword = false
                        }

                        let hasNonEmptyTOTP: Bool
                        let hasValidTOTP: Bool
                        if loginProjectionValid, let encTOTP = login.totp {
                            do {
                                (hasNonEmptyTOTP, hasValidTOTP) = try Self.validateSecretBytes(encTOTP, using: effectiveKey) { bytes in
                                    let nonEmpty = Self.hasNonWhitespaceASCII(bytes)
                                    let valid = nonEmpty && TOTP.isValidConfiguration(utf8Bytes: bytes)
                                    return (nonEmpty, valid)
                                }
                            } catch VaultKeyringError.locked {
                                throw VaultKeyringError.locked
                            } catch {
                                hasNonEmptyTOTP = false
                                hasValidTOTP = false
                                loginProjectionValid = false
                            }
                        } else {
                            hasNonEmptyTOTP = false
                            hasValidTOTP = false
                        }

                        if loginProjectionValid {
                            loginIdentityProjection = LoginIdentityProjection(
                                cipherID: record.id,
                                name: name,
                                favorite: record.favorite,
                                username: loginUsername,
                                uris: loginURIs,
                                hasPassword: hasPassword,
                                hasValidTOTP: hasValidTOTP,
                                passkeys: passkeyProjections
                            )

                            autoFillDisplay = Self.makeLoginAutoFillDisplay(
                                name: name,
                                username: loginUsername,
                                uris: loginURIs,
                                hasPassword: hasPassword,
                                hasTOTP: hasNonEmptyTOTP,
                                passkeys: displayPasskeys
                            )
                        }
                    }
                }
            }

        case .card:
            if let card = payload?.card {
                if let encBrand = card.brand {
                    do {
                        cardBrand = try Self.decryptText(encBrand, using: effectiveKey)
                    } catch VaultKeyringError.locked {
                        throw VaultKeyringError.locked
                    } catch {
                        if strictSearchDocument { throw error }
                        searchFieldFailed = true
                    }
                }
                if let encHolder = card.cardholderName {
                    do {
                        cardholderName = try Self.decryptText(encHolder, using: effectiveKey)
                    } catch VaultKeyringError.locked {
                        throw VaultKeyringError.locked
                    } catch {
                        if strictSearchDocument { throw error }
                        searchFieldFailed = true
                    }
                }
                if let encNumber = card.number {
                    do {
                        cardLastFour = try Self.decryptCardLastFourDigits(encNumber, using: effectiveKey)
                    } catch VaultKeyringError.locked {
                        throw VaultKeyringError.locked
                    } catch {
                        if strictSearchDocument { throw error }
                        searchFieldFailed = true
                    }
                }

                let trimmedBrand = cardBrand?.trimmingCharacters(in: .whitespacesAndNewlines)
                let nonEmptyBrand = (trimmedBrand?.isEmpty == false) ? trimmedBrand : nil
                let trimmedHolder = cardholderName?.trimmingCharacters(in: .whitespacesAndNewlines)
                let nonEmptyHolder = (trimmedHolder?.isEmpty == false) ? trimmedHolder : nil

                if let last4 = cardLastFour {
                    let masked = "•••• \(last4)"
                    summarySubtitle = nonEmptyBrand.map { "\($0) \(masked)" } ?? masked
                } else {
                    summarySubtitle = nonEmptyBrand ?? nonEmptyHolder
                }

                if wantAutoFill && !payloadDecodeFailed {
                    let afSubtitle = [nonEmptyBrand, nonEmptyHolder]
                        .compactMap { $0 }
                        .joined(separator: " · ")
                    let trimmedTitle = name.trimmingCharacters(in: .whitespacesAndNewlines)
                    autoFillDisplay = AutoFillDisplayRecordInput(
                        title: trimmedTitle.isEmpty ? "Untitled" : trimmedTitle,
                        subtitle: afSubtitle.isEmpty ? nil : afSubtitle,
                        username: nil,
                        uris: [],
                        domains: [],
                        hasPassword: false,
                        hasTOTP: false,
                        passkeys: []
                    )
                }
            } else if wantAutoFill && !payloadDecodeFailed {
                autoFillDisplay = Self.makeBasicAutoFillDisplay(name: name, subtitle: nil)
            }

        case .identity:
            if let identity = payload?.identity {
                func decryptOptionalIdentityField(
                    _ enc: EncString?,
                    appendToSearch: Bool
                ) throws -> String? {
                    guard let enc else { return nil }
                    do {
                        let value = try Self.decryptText(enc, using: effectiveKey)
                        if appendToSearch {
                            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                            if !trimmed.isEmpty { identitySearchValues.append(trimmed) }
                        }
                        return value
                    } catch VaultKeyringError.locked {
                        throw VaultKeyringError.locked
                    } catch {
                        if strictSearchDocument { throw error }
                        searchFieldFailed = true
                        return nil
                    }
                }

                if wantSearch {
                    _ = try decryptOptionalIdentityField(identity.title, appendToSearch: true)
                }
                identityFirstName = try decryptOptionalIdentityField(identity.firstName, appendToSearch: wantSearch)
                if wantSearch {
                    identityMiddleName = try decryptOptionalIdentityField(identity.middleName, appendToSearch: true)
                }
                identityLastName = try decryptOptionalIdentityField(identity.lastName, appendToSearch: wantSearch)
                identityUsername = try decryptOptionalIdentityField(identity.username, appendToSearch: wantSearch)
                if wantSearch || wantAutoFill {
                    identityCompany = try decryptOptionalIdentityField(identity.company, appendToSearch: wantSearch)
                }
                identityEmail = try decryptOptionalIdentityField(identity.email, appendToSearch: wantSearch)

                if wantSearch {
                    _ = try decryptOptionalIdentityField(identity.phone, appendToSearch: true)
                    _ = try decryptOptionalIdentityField(identity.address1, appendToSearch: true)
                    _ = try decryptOptionalIdentityField(identity.address2, appendToSearch: true)
                    _ = try decryptOptionalIdentityField(identity.address3, appendToSearch: true)
                    _ = try decryptOptionalIdentityField(identity.city, appendToSearch: true)
                    _ = try decryptOptionalIdentityField(identity.state, appendToSearch: true)
                    _ = try decryptOptionalIdentityField(identity.postalCode, appendToSearch: true)
                    _ = try decryptOptionalIdentityField(identity.country, appendToSearch: true)
                }

                let trimmedEmail = identityEmail?.trimmingCharacters(in: .whitespacesAndNewlines)
                let trimmedFirst = identityFirstName?.trimmingCharacters(in: .whitespacesAndNewlines)
                let trimmedLast = identityLastName?.trimmingCharacters(in: .whitespacesAndNewlines)
                let trimmedUser = identityUsername?.trimmingCharacters(in: .whitespacesAndNewlines)
                let trimmedCompany = identityCompany?.trimmingCharacters(in: .whitespacesAndNewlines)
                let fullName = [trimmedFirst, trimmedLast]
                    .compactMap { ($0?.isEmpty == false) ? $0 : nil }
                    .joined(separator: " ")

                if let trimmedEmail, !trimmedEmail.isEmpty {
                    summarySubtitle = trimmedEmail
                } else if !fullName.isEmpty {
                    summarySubtitle = fullName
                } else if let trimmedUser, !trimmedUser.isEmpty {
                    summarySubtitle = trimmedUser
                }

                if wantAutoFill && !payloadDecodeFailed {
                    let afSubtitle = !fullName.isEmpty
                        ? fullName
                        : ((trimmedCompany?.isEmpty == false) ? trimmedCompany : nil)
                    autoFillDisplay = Self.makeBasicAutoFillDisplay(name: name, subtitle: afSubtitle)
                }
            } else if wantAutoFill && !payloadDecodeFailed {
                autoFillDisplay = Self.makeBasicAutoFillDisplay(name: name, subtitle: nil)
            }

        case .secureNote:
            summarySubtitle = nil
            if wantAutoFill && !payloadDecodeFailed {
                autoFillDisplay = Self.makeBasicAutoFillDisplay(name: name, subtitle: nil)
            }

        case .sshKey:
            if let ssh = payload?.sshKey {
                if let encFP = ssh.keyFingerprint {
                    do {
                        let fp = try Self.decryptText(encFP, using: effectiveKey)
                        sshFingerprint = fp
                        if !fp.isEmpty { summarySubtitle = fp }
                    } catch VaultKeyringError.locked {
                        throw VaultKeyringError.locked
                    } catch {
                        if strictSearchDocument { throw error }
                        searchFieldFailed = true
                    }
                }
                if wantSearch, let encPub = ssh.publicKey {
                    do {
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
                    } catch VaultKeyringError.locked {
                        throw VaultKeyringError.locked
                    } catch {
                        if strictSearchDocument { throw error }
                        searchFieldFailed = true
                    }
                }
            }
        }

        // 5. Assemble requested projections.
        var result = ProjectedItem()

        if wantSummary {
            result.summary = CipherSummary(
                id: record.id,
                accountID: record.accountID,
                type: record.type,
                name: name,
                subtitle: summarySubtitle,
                folderID: record.folderID,
                favorite: record.favorite,
                reprompt: record.reprompt,
                hasTOTP: hasTOTP,
                hasPasskey: hasPasskey,
                hasAttachments: hasAttachments,
                domains: summaryDomains,
                revisionDate: record.revisionDate,
                creationDate: record.creationDate,
                deletedDate: record.deletedDate,
                archivedDate: record.archivedDate
            )
        }

        if wantSearch && !searchFieldFailed {
            var notes: String?
            var customFields: [SearchDocumentCipher.CustomField] = []
            var notesOrFieldsFailed = false

            if record.reprompt == 0 {
                if let encNotes = record.encNotes {
                    do {
                        notes = try Self.decryptText(encNotes, using: effectiveKey)
                    } catch VaultKeyringError.locked {
                        throw VaultKeyringError.locked
                    } catch {
                        if strictSearchDocument { throw error }
                        notesOrFieldsFailed = true
                    }
                }
                if !notesOrFieldsFailed {
                    for field in payload?.fields ?? [] where field.type != .hidden {
                        do {
                            let fieldName = try field.name.map { try Self.decryptText($0, using: effectiveKey) }
                            let fieldValue = try field.value.map { try Self.decryptText($0, using: effectiveKey) }
                            customFields.append(.init(name: fieldName, value: fieldValue))
                        } catch VaultKeyringError.locked {
                            throw VaultKeyringError.locked
                        } catch {
                            if strictSearchDocument { throw error }
                            notesOrFieldsFailed = true
                            break
                        }
                    }
                }
            }

            if !notesOrFieldsFailed {
                result.searchDocument = SearchDocumentCipher(
                    id: record.id,
                    type: record.type,
                    name: name,
                    notes: notes,
                    folderID: record.folderID,
                    favorite: record.favorite,
                    reprompt: record.reprompt,
                    hasTOTP: hasTOTP,
                    hasPasskey: hasPasskey,
                    hasAttachments: hasAttachments,
                    loginUsername: loginUsername,
                    loginURIs: loginURIs.map(\.uri),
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
        }

        if wantAutoFill {
            result.identityProjection = loginIdentityProjection
            if let autoFillDisplay {
                result.autoFillDisplay = (record.id, autoFillDisplay)
            }
        }

        return result
    }

    // MARK: - Host Cipher Encryption

    /// Encrypts a full personal `PlaintextCipher` using an existing per-item key, a fresh per-item key,
    /// or the account's `UserKey` directly.
    public func encryptCipher(
        accountID: String,
        plaintext: PlaintextCipher,
        generatePerItemKey: Bool = true,
        existingEncCipherKey: EncString? = nil,
        existingAttachments: [AttachmentModel]? = nil
    ) throws -> EncryptedCipherResult {
        let context = try requireContext(for: accountID)
        let baseKey = context.userKey

        let itemKey: SymmetricCryptoKey?
        let encCipherKey: EncString?
        if let existingEncCipherKey {
            itemKey = try Self.unwrapSymmetricKey(existingEncCipherKey, using: baseKey)
            encCipherKey = existingEncCipherKey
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
            passwordHistory: encHistory
        )

        return EncryptedCipherResult(
            encName: encName,
            encNotes: encNotes,
            payload: payload,
            encCipherKey: encCipherKey
        )
    }

    // MARK: - Private Zero-Secret Helpers

    nonisolated private static func handleUnreadableRecord(
        record: CipherRecordInput,
        hasAttachments: Bool,
        wantSummary: Bool,
        onMissingKey: MissingKeyStrategy,
        error: any Error
    ) throws -> ProjectedItem {
        switch onMissingKey {
        case .placeholder(let placeholderName):
            var item = ProjectedItem()
            if wantSummary {
                item.summary = CipherSummary(
                    id: record.id,
                    accountID: record.accountID,
                    type: record.type,
                    name: placeholderName,
                    subtitle: nil,
                    folderID: record.folderID,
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
            return item
        case .skip:
            return ProjectedItem()
        case .fail:
            throw error
        }
    }

    nonisolated private static func validateSecretBytes<T>(
        _ encString: EncString,
        using key: SymmetricCryptoKey,
        _ validator: (UnsafeRawBufferPointer) throws -> T
    ) throws -> T {
        var raw = try Self.decryptData(encString, using: key)
        let buffer = ErasableBuffer(copying: raw)
        raw.withUnsafeMutableBytes(SecureBytes.erase)
        defer { buffer.erase() }
        return try buffer.withLiveBytes(validator)
    }

    nonisolated private static func hasNonWhitespaceASCII(_ rawBytes: UnsafeRawBufferPointer) -> Bool {
        let bytes = rawBytes.bindMemory(to: UInt8.self)
        for byte in bytes {
            if byte != 0x20 && !(byte >= 0x09 && byte <= 0x0D) {
                return true
            }
        }
        return false
    }

    nonisolated private static func makeBasicAutoFillDisplay(
        name: String,
        subtitle: String?
    ) -> AutoFillDisplayRecordInput {
        let trimmedTitle = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return AutoFillDisplayRecordInput(
            title: trimmedTitle.isEmpty ? "Untitled" : trimmedTitle,
            subtitle: subtitle,
            username: nil,
            uris: [],
            domains: [],
            hasPassword: false,
            hasTOTP: false,
            passkeys: []
        )
    }

    nonisolated private static func makeLoginAutoFillDisplay(
        name: String,
        username: String?,
        uris: [PlaintextUri],
        hasPassword: Bool,
        hasTOTP: Bool,
        passkeys: [AutoFillDisplayPasskey]
    ) -> AutoFillDisplayRecordInput {
        let trimmedTitle = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedUser = username?.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanUser = (trimmedUser?.isEmpty == false) ? trimmedUser : nil

        var displayURIs: [AutoFillDisplayURI] = []
        displayURIs.reserveCapacity(uris.count)
        var domains: [String] = []
        var seenDomains = Set<String>()

        for entry in uris {
            let raw = entry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !raw.isEmpty else { continue }
            let normalized = BlindIndex.normalizeDomain(raw)
            displayURIs.append(
                AutoFillDisplayURI(
                    rawURI: raw,
                    host: normalized?.host,
                    registrableDomain: normalized?.registrableDomain,
                    matchType: entry.match?.rawValue
                )
            )
            if let host = normalized?.host, seenDomains.insert(host).inserted {
                domains.append(host)
            }
        }

        for pk in passkeys {
            if seenDomains.insert(pk.rpID).inserted {
                domains.append(pk.rpID)
            }
        }

        return AutoFillDisplayRecordInput(
            title: trimmedTitle.isEmpty ? "Untitled" : trimmedTitle,
            subtitle: cleanUser ?? domains.first,
            username: cleanUser,
            uris: displayURIs,
            domains: domains,
            hasPassword: hasPassword,
            hasTOTP: hasTOTP,
            passkeys: passkeys
        )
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

    /// Validates a canonical unpadded Base64URL or standard Base64 PKCS#8 FIDO2 private key
    /// directly from UTF-8 bytes without ever allocating a `Swift.String`, erasing all decoded
    /// key material before returning.
    nonisolated private static func isValidPKCS8PrivateKey(
        utf8Bytes rawBytes: UnsafeRawBufferPointer
    ) -> Bool {
        guard !rawBytes.isEmpty else { return false }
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
        guard count > 0, let baseAddress = bytes.baseAddress else { return false }
        let trimmed = UnsafeBufferPointer(start: baseAddress.advanced(by: start), count: count)

        if var decoded = Base64URL.decode(utf8: trimmed.span), !decoded.isEmpty {
            defer { decoded.withUnsafeMutableBytes(SecureBytes.erase) }
            return (try? CredentialKey(pkcs8Representation: decoded)) != nil
        }

        var encodedBytes = Array(trimmed)
        defer { encodedBytes.withUnsafeMutableBytes(SecureBytes.erase) }
        do {
            let secretBox = try StrictBase64.decodeIntoSecretBox(encodedBytes)
            guard !secretBox.isEmpty else { return false }
            return secretBox.withUnsafeBytes { rawDER in
                var keyDER = Data(rawDER)
                defer { keyDER.withUnsafeMutableBytes(SecureBytes.erase) }
                return (try? CredentialKey(pkcs8Representation: keyDER)) != nil
            }
        } catch {
            return false
        }
    }
}
