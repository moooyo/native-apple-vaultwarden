import Foundation
import VaultPrimitives
import VaultAutoFillEngine

extension SyncEngine {
    // MARK: - Keyring & Blind Index Helpers

    func installOrganizationKeysIfUnlocked(
        accountID: String,
        profile: ProfileResponse, generation: UInt64?
    ) async -> [String] {
        guard let generation else {
            return []
        }

        var protectedOrgKeys: [String: EncString] = [:]
        for org in profile.organizations where org.enabled && org.status == 2 {
            if let key = org.key {
                protectedOrgKeys[org.id] = key
            }
        }

        do {
            try await keyring.installOrganizationKeys(
                accountID: accountID,
                protectedPrivateKey: profile.privateKey,
                protectedOrgKeys: protectedOrgKeys,
                replaceExisting: true,
                expectedGeneration: generation
            )
            return []
        } catch {
            // Fall back to installing private key first and then each organization key individually
            // so one malformed organization key never blocks valid organizations.
            // Revoke old keys even when a different membership failed to
            // unwrap. A fallback must never retain an obsolete membership.
            try? await keyring.installOrganizationKeys(accountID: accountID, protectedOrgKeys: [:],
                                                       replaceExisting: true, expectedGeneration: generation)
            var warnings: [String] = []
            if let privateKey = profile.privateKey {
                do {
                    try await keyring.installOrganizationKeys(
                        accountID: accountID,
                        protectedPrivateKey: privateKey,
                        protectedOrgKeys: [:],
                        replaceExisting: true,
                        expectedGeneration: generation
                    )
                } catch {
                    warnings.append("Failed to unwrap account private key for organization decryption")
                    return warnings
                }
            }

            for (orgID, encOrgKey) in protectedOrgKeys {
                do {
                    try await keyring.installOrganizationKeys(
                        accountID: accountID,
                        protectedPrivateKey: nil,
                        protectedOrgKeys: [orgID: encOrgKey],
                        replaceExisting: false,
                        expectedGeneration: generation
                    )
                } catch {
                    warnings.append("Failed to unwrap organization key for \(LogRedaction.redact(orgID))")
                }
            }
            return warnings
        }
    }

    func computeBlindIndexesIfUnlocked(
        accountID: String,
        payload: CipherPayload,
        encCipherKey: EncString?,
        organizationID: String?
    ) async -> [BlindIndexEntry]? {
        guard await keyring.isUnlocked(accountID: accountID) else {
            return nil
        }
        do {
            let rawEntries = try await keyring.computeCipherBlindIndexes(
                accountID: accountID,
                payload: payload,
                encCipherKey: encCipherKey,
                organizationID: organizationID
            )
            return rawEntries.map { BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash) }
        } catch {
            // Return `nil` (rather than `[]`) on lock/missing-key errors so existing blind indexes
            // in SQLCipher are preserved rather than wiped.
            return nil
        }
    }

    // MARK: - Static Classification, Conversion & Reconciliation Helpers

    func validateLease(_ lease: AccountSessionLease, for accountID: String) throws {
        guard lease.accountID == accountID else {
            throw SyncError.leaseAccountMismatch(expected: accountID, actual: lease.accountID)
        }
    }

    static func canonicalRevisionString(from response: RevisionDateResponse) -> String? {
        if let date = response.revisionDate {
            return BitwardenJSON.formatISO8601Date(date)
        }
        if let ms = response.rawMilliseconds {
            return BitwardenJSON.formatISO8601Date(Date(timeIntervalSince1970: Double(ms) / 1000.0))
        }
        return nil
    }

    static func revisionDatesMatch(_ lhs: String?, _ rhs: String?) -> Bool {
        guard let lhs, let rhs, !lhs.isEmpty, !rhs.isEmpty else { return false }
        if lhs == rhs { return true }
        if let d1 = BitwardenJSON.parseISO8601Date(lhs),
           let d2 = BitwardenJSON.parseISO8601Date(rhs) {
            return Int64((d1.timeIntervalSince1970 * 1000.0).rounded())
                == Int64((d2.timeIntervalSince1970 * 1000.0).rounded())
        }
        return false
    }

    static func didAccountKeyChange(storedKey: String?, remoteKey: String?) -> Bool {
        guard let storedKey, !storedKey.isEmpty,
              let remoteKey, !remoteKey.isEmpty else {
            return false
        }
        return storedKey != remoteKey
    }

    static func isPreConnectError(_ error: NetworkingError) -> Bool {
        switch error {
        case .offline,
             .accessTokenUnavailable,
             .unauthorized,
             .pinningFailed,
             .redirectBlocked,
             .invalidServerURL,
             .insecureScheme,
             .invalidPathComponent,
             .encodingFailed:
            return true
        case .transport(let code, _):
            return HTTPTransport.isDefinitePreConnectURLErrorCode(code)
        case .cipherCreateUnconfirmed,
             .httpStatus,
             .twoFactorRequired,
             .decodingFailed,
             .cancelled,
             .paginationUnsupported:
            return false
        }
    }

    static func classifyUpdateHTTP400(message: String?) -> OutboxIssue {
        guard let raw = message?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return .updateConflict
        }
        let lower = raw.lowercased()
        let concurrencyKeywords = [
            "revision",
            "outdated",
            "conflict",
            "modified",
            "stale",
            "concurrent",
            "newer",
            "lastknownrevisiondate",
            "not found",
            "does not exist",
        ]
        if concurrencyKeywords.contains(where: { lower.contains($0) }) {
            return .updateConflict
        }

        let validationKeywords = [
            "validation",
            "invalid",
            "required",
            "too long",
            "exceeds",
            "maximum",
            "cannot be empty",
            "must be",
            "malformed",
            "unsupported",
            "length",
            "field",
        ]
        if validationKeywords.contains(where: { lower.contains($0) }) {
            return .validationRejected
        }

        return .updateConflict
    }

    static func collectRawDecodeDrops(from response: SyncResponse) -> [String] {
        var drops: [String] = []
        if response.hasContinuation { drops.append("Incomplete paged inventory") }
        if response.droppedPolicies { drops.append("Incomplete policy listing") }
        for scope in SyncResponse.Scope.allCases where scope != .policies && response.presence(scope) != .present {
            drops.append("Incomplete \(scope.rawValue) listing")
        }
        for err in response.droppedCipherErrors {
            drops.append("Dropped cipher: \(LogRedaction.redact(err))")
        }
        for err in response.droppedFolderErrors {
            drops.append("Dropped folder: \(LogRedaction.redact(err))")
        }
        for err in response.droppedCollectionErrors {
            drops.append("Dropped collection: \(LogRedaction.redact(err))")
        }
        for err in response.droppedSendErrors {
            drops.append("Dropped send: \(LogRedaction.redact(err))")
        }
        return drops
    }

    static func latestRevisionString(
        ciphers: [CipherResponse],
        folders: [FolderResponse]
    ) -> String? {
        var latest: Date?
        for cipher in ciphers {
            if latest == nil || cipher.revisionDate > latest! {
                latest = cipher.revisionDate
            }
        }
        for folder in folders {
            if latest == nil || folder.revisionDate > latest! {
                latest = folder.revisionDate
            }
        }
        return latest.map(BitwardenJSON.formatISO8601Date)
    }

    static func firstNonType2EncryptionType(in cipher: CipherResponse) -> EncryptionType? {
        func check(_ enc: EncString?) -> EncryptionType? {
            guard let enc,
                  enc.type != .aesCbc256_HmacSha256_B64,
                  enc.type != .coseEncrypt0_B64 else {
                return nil
            }
            return enc.type
        }

        if let bad = check(cipher.name) { return bad }
        if let bad = check(cipher.notes) { return bad }
        if let bad = check(cipher.key) { return bad }

        if let login = cipher.login {
            if let bad = check(login.username) { return bad }
            if let bad = check(login.password) { return bad }
            if let bad = check(login.totp) { return bad }
            for uri in login.uris ?? [] {
                if let bad = check(uri.uri) { return bad }
                if let bad = check(uri.uriChecksum) { return bad }
            }
            for pk in login.fido2Credentials ?? [] {
                for enc in [
                    pk.credentialId, pk.keyType, pk.keyAlgorithm, pk.keyCurve, pk.keyValue,
                    pk.rpId, pk.rpName, pk.userHandle, pk.userName, pk.userDisplayName,
                    pk.counter, pk.discoverable,
                ] {
                    if let bad = check(enc) { return bad }
                }
            }
        }

        if let card = cipher.card {
            for enc in [
                card.cardholderName, card.brand, card.number,
                card.expMonth, card.expYear, card.code,
            ] {
                if let bad = check(enc) { return bad }
            }
        }

        if let identity = cipher.identity {
            for enc in [
                identity.title, identity.firstName, identity.middleName, identity.lastName,
                identity.address1, identity.address2, identity.address3,
                identity.city, identity.state, identity.postalCode, identity.country,
                identity.company, identity.email, identity.phone, identity.ssn,
                identity.username, identity.passportNumber, identity.licenseNumber,
            ] {
                if let bad = check(enc) { return bad }
            }
        }

        if let sshKey = cipher.sshKey {
            for enc in [sshKey.privateKey, sshKey.publicKey, sshKey.keyFingerprint] {
                if let bad = check(enc) { return bad }
            }
        }

        for field in cipher.fields ?? [] {
            if let bad = check(field.name) { return bad }
            if let bad = check(field.value) { return bad }
        }

        for attachment in cipher.attachments ?? [] {
            if let bad = check(attachment.fileName) { return bad }
            if let bad = check(attachment.key) { return bad }
        }

        for history in cipher.passwordHistory ?? [] {
            if let bad = check(history.password) { return bad }
        }

        return nil
    }

    static func computeUniqueUnconfirmedCreateReconciliations(
        outbox: [OutboxRow],
        pendingCipherIDs: Set<String>,
        candidateIDs: inout Set<String>,
        preparedCiphersByID: [String: (response: CipherResponse, row: CipherRow, payload: CipherPayload)]
    ) -> [SyncUnconfirmedCreateReconciliation] {
        let unconfirmedCreates = outbox.filter {
            $0.entityType == .cipher
                && $0.opType == .create
                && $0.issue == .unconfirmedCreate
        }
        guard !unconfirmedCreates.isEmpty else { return [] }

        // Pre-normalize server payloads once.
        let serverCandidates: [(
            id: String,
            type: CipherType,
            encName: EncString,
            encNotes: EncString?,
            encCipherKey: EncString?,
            normalizedPayload: CipherPayload,
            row: CipherRow
        )] = preparedCiphersByID.values.compactMap { entry in
            // Do not match a server cipher that already has unrelated pending outbox work.
            if pendingCipherIDs.contains(entry.response.id) {
                return nil
            }
            return (
                id: entry.response.id,
                type: entry.response.type,
                encName: entry.response.name,
                encNotes: entry.response.notes,
                encCipherKey: entry.response.key,
                normalizedPayload: entry.payload.normalizedForCreateConfirmation(),
                row: entry.row
            )
        }

        var provisionalMatches: [(outboxRow: OutboxRow, serverRow: CipherRow)] = []
        var serverMatchCounts: [String: Int] = [:]

        for outboxRow in unconfirmedCreates {
            guard let localDraft = try? OutboxCipherPayload
                .decode(from: outboxRow.payloadJSON)
                .normalizedForCreateConfirmation() else {
                continue
            }

            let matchingServerRows = serverCandidates.filter { candidate in
                candidate.type == localDraft.type
                    && candidate.encName == localDraft.name
                    && candidate.encNotes == localDraft.notes
                    && candidate.encCipherKey == localDraft.key
                    && candidate.normalizedPayload == localDraft.payload
            }

            candidateIDs.formUnion(matchingServerRows.map(\.id))
            // Reconcile strictly when there is a UNIQUE single server match.
            guard matchingServerRows.count == 1, let uniqueMatch = matchingServerRows.first else {
                continue
            }

            provisionalMatches.append((outboxRow, uniqueMatch.row))
            serverMatchCounts[uniqueMatch.id, default: 0] += 1
        }

        // Also reject ambiguity if two distinct outbox rows matched the same server cipher.
        var reconciliations: [SyncUnconfirmedCreateReconciliation] = []
        for match in provisionalMatches where serverMatchCounts[match.serverRow.id] == 1 {
            reconciliations.append(
                SyncUnconfirmedCreateReconciliation(
                    outboxID: match.outboxRow.id,
                    localEntityID: match.outboxRow.entityID,
                    serverCipher: match.serverRow
                )
            )
        }
        return reconciliations
    }

    static func makeCipherRow(
        from response: CipherResponse,
        payload: CipherPayload,
        accountID: String
    ) throws -> CipherRow {
        let encBlob = try payload.encodedJSON()
        return CipherRow(
            id: response.id,
            accountID: accountID,
            type: response.type.rawValue,
            folderID: response.folderId,
            organizationID: response.organizationId,
            favorite: response.favorite,
            reprompt: response.reprompt,
            edit: response.edit ?? true,
            viewPassword: response.viewPassword ?? true,
            revisionDate: BitwardenJSON.formatISO8601Date(response.revisionDate),
            creationDate: BitwardenJSON.formatISO8601Date(response.creationDate ?? response.revisionDate),
            deletedDate: response.deletedDate.map(BitwardenJSON.formatISO8601Date),
            archivedDate: response.archivedDate.map(BitwardenJSON.formatISO8601Date),
            encName: response.name.stringValue,
            encNotes: response.notes?.stringValue,
            encBlob: encBlob,
            encCipherKey: response.key?.stringValue
        )
    }

    static func makeAttachmentRows(
        from response: CipherResponse,
        accountID: String
    ) -> [AttachmentRow] {
        (response.attachments ?? []).compactMap { att in
            guard let id = att.id, !id.isEmpty else { return nil }
            return AttachmentRow(
                id: id,
                accountID: accountID,
                cipherID: response.id,
                encKey: att.key?.stringValue,
                encFileName: att.fileName?.stringValue,
                fileSize: att.size.flatMap(Int64.init),
                url: att.url
            )
        }
    }

    static func decodeCredentialIDBytes(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        // Bitwarden stores some WebAuthn credential IDs as hyphenated UUID strings (16 bytes).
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

    static func sortedIdentities(
        _ set: Set<PublishedCredentialIdentity>
    ) -> [PublishedCredentialIdentity] {
        set.sorted { lhs, rhs in
            if lhs.rank != rhs.rank { return lhs.rank > rhs.rank }
            if lhs.serviceIdentifier != rhs.serviceIdentifier {
                return lhs.serviceIdentifier < rhs.serviceIdentifier
            }
            if lhs.kind.rawValue != rhs.kind.rawValue {
                return lhs.kind.rawValue < rhs.kind.rawValue
            }
            if lhs.user != rhs.user {
                return lhs.user < rhs.user
            }
            return lhs.recordIdentifier < rhs.recordIdentifier
        }
    }
}


extension SyncResponse {
    /// Reject ambiguous input before touching keys, bindings, or durable state.
    func validateInventoryIdentities() throws {
        func check(_ ids: [String]) throws {
            guard !ids.contains(where: { $0.isEmpty }), Set(ids).count == ids.count else {
                throw VaultStorageError.constraintViolation("Ambiguous inventory identity")
            }
        }
        try check(ciphers.map(\.id))
        try check(folders.map(\.id))
        try check(collections.map(\.id))
        try check(profile.organizations.map(\.id))
        try check(sends.map(\.id))
        try check((policies ?? []).map(\.id))
    }
}
