import Foundation
import VaultCrypto
import VaultProtocol

/// Importer and exporter for Bitwarden unencrypted JSON and password-protected
/// encrypted JSON (supporting both PBKDF2-SHA256 and Argon2id envelopes).
public enum BitwardenJSONTransfer {
    // MARK: - Import

    /// Imports an unencrypted Bitwarden JSON vault export (`encrypted: false`).
    public static func importUnencrypted(
        _ data: Data,
        destinationFolderID: String? = nil
    ) throws -> TransferImportResult {
        guard data.count <= TransferLimits.maxPayloadBytes else {
            throw TransferError.fileTooLarge
        }

        let cleaned = TransferHelpers.strippingUTF8BOM(data)
        guard !cleaned.isEmpty else {
            throw TransferError.emptyImport
        }

        let decoder = BitwardenJSON.decoder()
        let document: ExportDocument
        do {
            document = try decoder.decode(ExportDocument.self, from: cleaned)
        } catch {
            throw TransferError.invalidFormat("Unable to decode Bitwarden JSON: \(error.localizedDescription)")
        }

        if document.encrypted == true {
            throw TransferError.invalidFormat(
                "File is encrypted. Select Bitwarden Encrypted JSON format to import."
            )
        }

        guard document.items != nil || document.folders != nil else {
            throw TransferError.invalidFormat("Bitwarden JSON is missing both 'items' and 'folders'.")
        }

        var warnings: [String] = []
        var skippedCount = 0

        var folders: [PlaintextFolder] = []
        var seenFolderIDs: Set<String> = []
        for rawFolder in document.folders ?? [] {
            guard let name = TransferHelpers.nonEmptyTrimmed(rawFolder.name) else {
                skippedCount += 1
                warnings.append("Skipped folder with missing name.")
                continue
            }
            let folderID = TransferHelpers.nonEmptyTrimmed(rawFolder.id) ?? UUID().uuidString.lowercased()
            if seenFolderIDs.insert(folderID).inserted {
                folders.append(PlaintextFolder(id: folderID, name: name))
            }
        }

        var ciphers: [PlaintextCipher] = []
        for (index, itemResult) in (document.items ?? []).enumerated() {
            guard let rawItem = itemResult.value else {
                skippedCount += 1
                warnings.append("Skipped malformed item at index \(index).")
                continue
            }
            guard let cipherType = CipherType(rawValue: rawItem.type) else {
                skippedCount += 1
                warnings.append("Skipped item '\(rawItem.name ?? "Untitled")' with unsupported type \(rawItem.type).")
                continue
            }

            let cipherName = TransferHelpers.nonEmptyTrimmed(rawItem.name) ?? "Untitled"
            let cipher = mapItemToCipher(rawItem, type: cipherType, name: cipherName)
            ciphers.append(cipher)
        }

        // Validate all SSH keys before returning any items.
        try TransferHelpers.validateSSHKeys(in: ciphers)

        if ciphers.isEmpty && folders.isEmpty {
            throw TransferError.emptyImport
        }

        TransferHelpers.applyDestinationFolder(
            destinationFolderID,
            folders: &folders,
            ciphers: &ciphers
        )

        return TransferImportResult(
            folders: folders,
            ciphers: ciphers,
            skippedCount: skippedCount,
            warnings: warnings
        )
    }

    /// Decrypts and imports a Bitwarden password-protected encrypted JSON export
    /// (supports both PBKDF2-SHA256 and Argon2id KDF envelopes).
    public static func importEncrypted(
        _ data: Data,
        password: String?,
        destinationFolderID: String? = nil
    ) throws -> TransferImportResult {
        guard data.count <= TransferLimits.maxPayloadBytes else {
            throw TransferError.fileTooLarge
        }
        guard let password,
              !password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw TransferError.passwordRequired
        }

        let cleaned = TransferHelpers.strippingUTF8BOM(data)
        let decryptedPayload: Data
        do {
            decryptedPayload = try PasswordProtectedExport.decrypt(cleaned, password: password)
        } catch let error as PasswordProtectedExportError {
            throw mapExportCryptoError(error)
        } catch {
            throw TransferError.decryptionFailed
        }

        return try importUnencrypted(decryptedPayload, destinationFolderID: destinationFolderID)
    }

    // MARK: - Export

    /// Exports non-trashed vault ciphers and folders as unencrypted Bitwarden JSON.
    public static func exportUnencrypted(
        ciphers: [PlaintextCipher],
        folders: [PlaintextFolder]
    ) throws -> TransferExportPayload {
        let (document, excludedTrashCount, excludedAttachmentsCount) = buildExportDocument(
            ciphers: ciphers,
            folders: folders
        )

        let encoder = BitwardenJSON.encoder(sortedKeys: true)
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let encoded = try encoder.encode(document)
        guard encoded.count <= TransferLimits.maxPayloadBytes else {
            throw TransferError.fileTooLarge
        }

        return TransferExportPayload(
            data: encoded,
            suggestedFileExtension: "json",
            isEncrypted: false,
            excludedAttachmentsCount: excludedAttachmentsCount,
            excludedTrashCount: excludedTrashCount
        )
    }

    /// Exports non-trashed vault ciphers and folders as a Bitwarden password-protected
    /// encrypted JSON envelope using PBKDF2-SHA256 or Argon2id.
    public static func exportEncrypted(
        ciphers: [PlaintextCipher],
        folders: [PlaintextFolder],
        password: String?,
        kdf: KdfParameters = .pbkdf2(iterations: KDF.recommendedPBKDF2Iterations)
    ) throws -> TransferExportPayload {
        guard let password,
              !password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw TransferError.passwordRequired
        }

        let (document, excludedTrashCount, excludedAttachmentsCount) = buildExportDocument(
            ciphers: ciphers,
            folders: folders
        )

        let encoder = BitwardenJSON.encoder(sortedKeys: true)
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let plaintextJSON = try encoder.encode(document)

        let encryptedData: Data
        do {
            encryptedData = try PasswordProtectedExport.encrypt(
                plaintextJSON,
                password: password,
                kdf: kdf
            )
        } catch let error as PasswordProtectedExportError {
            throw mapExportCryptoError(error)
        } catch {
            throw TransferError.invalidFormat("Failed to encrypt Bitwarden JSON export: \(error.localizedDescription)")
        }

        return TransferExportPayload(
            data: encryptedData,
            suggestedFileExtension: "json",
            isEncrypted: true,
            excludedAttachmentsCount: excludedAttachmentsCount,
            excludedTrashCount: excludedTrashCount
        )
    }

    // MARK: - Mapping Helpers

    private static func buildExportDocument(
        ciphers: [PlaintextCipher],
        folders: [PlaintextFolder]
    ) -> (ExportDocument, excludedTrashCount: Int, excludedAttachmentsCount: Int) {
        var excludedTrashCount = 0
        var excludedAttachmentsCount = 0
        var exportItems: [ExportItem] = []
        exportItems.reserveCapacity(ciphers.count)

        for cipher in ciphers {
            if cipher.deletedDate != nil {
                excludedTrashCount += 1
                continue
            }
            excludedAttachmentsCount += cipher.attachments.count
            exportItems.append(mapCipherToItem(cipher))
        }

        var seenFolderIDs: Set<String> = []
        var exportFolders: [ExportFolder] = []
        exportFolders.reserveCapacity(folders.count)
        for folder in folders where seenFolderIDs.insert(folder.id).inserted {
            exportFolders.append(ExportFolder(id: folder.id, name: folder.name))
        }

        let document = ExportDocument(
            encrypted: false,
            folders: exportFolders,
            items: exportItems.map { Failable(value: $0) }
        )
        return (document, excludedTrashCount, excludedAttachmentsCount)
    }

    private static func mapCipherToItem(_ cipher: PlaintextCipher) -> ExportItem {
        let fields: [ExportField]? = cipher.fields.isEmpty ? nil : cipher.fields.map { field in
            ExportField(
                name: field.name,
                value: field.value,
                type: field.type.rawValue,
                linkedId: field.linkedID
            )
        }

        let passwordHistory: [ExportPasswordHistory]? = cipher.passwordHistory.isEmpty
            ? nil
            : cipher.passwordHistory.map { entry in
                ExportPasswordHistory(password: entry.password, lastUsedDate: entry.lastUsedDate)
            }

        let login: ExportLogin? = cipher.login.map { src in
            ExportLogin(
                fido2Credentials: src.passkeys.isEmpty ? nil : src.passkeys.map { passkey in
                    ExportFido2Credential(
                        credentialId: passkey.credentialID,
                        keyType: passkey.keyType,
                        keyAlgorithm: passkey.keyAlgorithm,
                        keyCurve: passkey.keyCurve,
                        keyValue: passkey.keyValue,
                        rpId: passkey.rpID,
                        rpName: passkey.rpName,
                        userHandle: passkey.userHandle,
                        userName: passkey.userName,
                        userDisplayName: passkey.userDisplayName,
                        counter: passkey.counter,
                        discoverable: passkey.discoverable,
                        creationDate: passkey.creationDate
                    )
                },
                uris: src.uris.isEmpty ? nil : src.uris.map { uri in
                    ExportUri(match: uri.match?.rawValue, uri: uri.uri)
                },
                username: src.username,
                password: src.password,
                totp: src.totp,
                passwordRevisionDate: src.passwordRevisionDate
            )
        }

        let secureNote: ExportSecureNote? = cipher.secureNote.map { note in
            ExportSecureNote(type: note.type.rawValue)
        }

        let card: ExportCard? = cipher.card.map { src in
            ExportCard(
                cardholderName: src.cardholderName,
                brand: src.brand,
                number: src.number,
                expMonth: src.expMonth,
                expYear: src.expYear,
                code: src.code
            )
        }

        let identity: ExportIdentity? = cipher.identity.map { src in
            ExportIdentity(
                title: src.title,
                firstName: src.firstName,
                middleName: src.middleName,
                lastName: src.lastName,
                address1: src.address1,
                address2: src.address2,
                address3: src.address3,
                city: src.city,
                state: src.state,
                postalCode: src.postalCode,
                country: src.country,
                company: src.company,
                email: src.email,
                phone: src.phone,
                ssn: src.ssn,
                username: src.username,
                passportNumber: src.passportNumber,
                licenseNumber: src.licenseNumber
            )
        }

        let sshKey: ExportSshKey? = cipher.sshKey.map { src in
            ExportSshKey(
                privateKey: src.privateKey,
                publicKey: src.publicKey,
                keyFingerprint: src.keyFingerprint
            )
        }

        return ExportItem(
            id: cipher.id,
            organizationId: cipher.organizationID,
            folderId: cipher.folderID,
            type: cipher.type.rawValue,
            reprompt: cipher.reprompt,
            name: cipher.name,
            notes: cipher.notes,
            favorite: cipher.favorite,
            fields: fields,
            login: login,
            secureNote: secureNote,
            card: card,
            identity: identity,
            sshKey: sshKey,
            passwordHistory: passwordHistory,
            collectionIds: cipher.collectionIDs.isEmpty ? nil : cipher.collectionIDs,
            creationDate: cipher.creationDate,
            revisionDate: cipher.revisionDate,
            deletedDate: nil,
            archivedDate: cipher.archivedDate
        )
    }

    private static func mapItemToCipher(
        _ item: ExportItem,
        type: CipherType,
        name: String
    ) -> PlaintextCipher {
        let fields: [PlaintextField] = (item.fields ?? []).map { field in
            PlaintextField(
                type: FieldType(rawValue: field.type ?? 0) ?? .text,
                name: field.name,
                value: field.value,
                linkedID: field.linkedId
            )
        }

        let passwordHistory: [PlaintextPasswordHistory] = (item.passwordHistory ?? []).compactMap { entry in
            guard let password = entry.password, let date = entry.lastUsedDate else { return nil }
            return PlaintextPasswordHistory(password: password, lastUsedDate: date)
        }

        let login: PlaintextLogin? = {
            if let src = item.login {
                let uris = (src.uris ?? []).compactMap { entry -> PlaintextUri? in
                    guard let uri = TransferHelpers.nonEmptyTrimmed(entry.uri) else { return nil }
                    let match = entry.match.flatMap(UriMatchType.init(rawValue:))
                    return PlaintextUri(uri: uri, match: match)
                }
                let passkeys = (src.fido2Credentials ?? []).map { cred in
                    PlaintextPasskey(
                        credentialID: cred.credentialId,
                        keyType: cred.keyType,
                        keyAlgorithm: cred.keyAlgorithm,
                        keyCurve: cred.keyCurve,
                        keyValue: cred.keyValue,
                        rpID: cred.rpId,
                        rpName: cred.rpName,
                        userHandle: cred.userHandle,
                        userName: cred.userName,
                        userDisplayName: cred.userDisplayName,
                        counter: cred.counter,
                        discoverable: cred.discoverable,
                        creationDate: cred.creationDate
                    )
                }
                return PlaintextLogin(
                    username: src.username,
                    password: src.password,
                    totp: src.totp,
                    uris: uris,
                    passkeys: passkeys,
                    passwordRevisionDate: src.passwordRevisionDate
                )
            }
            return type == .login ? PlaintextLogin() : nil
        }()

        let secureNote: PlaintextSecureNote? = {
            if let src = item.secureNote {
                return PlaintextSecureNote(type: SecureNoteType(rawValue: src.type ?? 0) ?? .generic)
            }
            return type == .secureNote ? PlaintextSecureNote(type: .generic) : nil
        }()

        let card: PlaintextCard? = {
            if let src = item.card {
                return PlaintextCard(
                    cardholderName: src.cardholderName,
                    brand: src.brand,
                    number: src.number,
                    expMonth: src.expMonth,
                    expYear: src.expYear,
                    code: src.code
                )
            }
            return type == .card ? PlaintextCard() : nil
        }()

        let identity: PlaintextIdentity? = {
            if let src = item.identity {
                return PlaintextIdentity(
                    title: src.title,
                    firstName: src.firstName,
                    middleName: src.middleName,
                    lastName: src.lastName,
                    address1: src.address1,
                    address2: src.address2,
                    address3: src.address3,
                    city: src.city,
                    state: src.state,
                    postalCode: src.postalCode,
                    country: src.country,
                    company: src.company,
                    email: src.email,
                    phone: src.phone,
                    ssn: src.ssn,
                    username: src.username,
                    passportNumber: src.passportNumber,
                    licenseNumber: src.licenseNumber
                )
            }
            return type == .identity ? PlaintextIdentity() : nil
        }()

        let sshKey: PlaintextSshKey? = item.sshKey.map { src in
            PlaintextSshKey(
                privateKey: src.privateKey,
                publicKey: src.publicKey,
                keyFingerprint: src.keyFingerprint
            )
        }

        return PlaintextCipher(
            id: TransferHelpers.nonEmptyTrimmed(item.id),
            type: type,
            name: name,
            notes: item.notes,
            folderID: TransferHelpers.nonEmptyTrimmed(item.folderId),
            organizationID: TransferHelpers.nonEmptyTrimmed(item.organizationId),
            collectionIDs: item.collectionIds ?? [],
            favorite: item.favorite ?? false,
            reprompt: item.reprompt ?? 0,
            login: login,
            card: card,
            identity: identity,
            secureNote: secureNote,
            sshKey: sshKey,
            fields: fields,
            passwordHistory: passwordHistory,
            revisionDate: item.revisionDate,
            creationDate: item.creationDate,
            deletedDate: item.deletedDate,
            archivedDate: item.archivedDate
        )
    }

    private static func mapExportCryptoError(_ error: PasswordProtectedExportError) -> TransferError {
        switch error {
        case .emptyPassword:
            return .passwordRequired
        case .exceedsSizeLimit:
            return .fileTooLarge
        case .authenticationFailed:
            return .decryptionFailed
        case .unsupportedFormat:
            return .invalidFormat("Only password-protected Bitwarden JSON exports are supported.")
        case .unsupportedKDF:
            return .invalidFormat("Unsupported KDF algorithm in encrypted export.")
        case .unsupportedIterations:
            return .invalidFormat("KDF parameters in encrypted export are out of supported bounds.")
        case .invalidEnvelope:
            return .invalidFormat("Malformed Bitwarden encrypted JSON envelope.")
        }
    }

    // MARK: - Wire DTOs

    private struct ExportDocument: Codable, Sendable {
        let encrypted: Bool?
        let folders: [ExportFolder]?
        let items: [Failable<ExportItem>]?

        enum CodingKeys: String, CodingKey {
            case encrypted
            case folders
            case items
        }

        func encode(to encoder: any Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(encrypted ?? false, forKey: .encrypted)
            try container.encode(folders ?? [], forKey: .folders)
            let validItems = (items ?? []).compactMap(\.value)
            try container.encode(validItems, forKey: .items)
        }
    }

    private struct ExportFolder: Codable, Sendable {
        let id: String?
        let name: String?
    }

    private struct ExportItem: Codable, Sendable {
        let id: String?
        let organizationId: String?
        let folderId: String?
        let type: Int
        let reprompt: Int?
        let name: String?
        let notes: String?
        let favorite: Bool?
        let fields: [ExportField]?
        let login: ExportLogin?
        let secureNote: ExportSecureNote?
        let card: ExportCard?
        let identity: ExportIdentity?
        let sshKey: ExportSshKey?
        let passwordHistory: [ExportPasswordHistory]?
        let collectionIds: [String]?
        let creationDate: Date?
        let revisionDate: Date?
        let deletedDate: Date?
        let archivedDate: Date?
    }

    private struct ExportField: Codable, Sendable {
        let name: String?
        let value: String?
        let type: Int?
        let linkedId: Int?
    }

    private struct ExportLogin: Codable, Sendable {
        let fido2Credentials: [ExportFido2Credential]?
        let uris: [ExportUri]?
        let username: String?
        let password: String?
        let totp: String?
        let passwordRevisionDate: Date?
    }

    private struct ExportUri: Codable, Sendable {
        let match: Int?
        let uri: String?
    }

    private struct ExportFido2Credential: Codable, Sendable {
        let credentialId: String?
        let keyType: String?
        let keyAlgorithm: String?
        let keyCurve: String?
        let keyValue: String?
        let rpId: String?
        let rpName: String?
        let userHandle: String?
        let userName: String?
        let userDisplayName: String?
        let counter: String?
        let discoverable: String?
        let creationDate: Date?

        enum CodingKeys: String, CodingKey {
            case credentialId, keyType, keyAlgorithm, keyCurve, keyValue
            case rpId, rpName, userHandle, userName, userDisplayName
            case counter, discoverable, creationDate
        }

        init(
            credentialId: String?,
            keyType: String?,
            keyAlgorithm: String?,
            keyCurve: String?,
            keyValue: String?,
            rpId: String?,
            rpName: String?,
            userHandle: String?,
            userName: String?,
            userDisplayName: String?,
            counter: String?,
            discoverable: String?,
            creationDate: Date?
        ) {
            self.credentialId = credentialId
            self.keyType = keyType
            self.keyAlgorithm = keyAlgorithm
            self.keyCurve = keyCurve
            self.keyValue = keyValue
            self.rpId = rpId
            self.rpName = rpName
            self.userHandle = userHandle
            self.userName = userName
            self.userDisplayName = userDisplayName
            self.counter = counter
            self.discoverable = discoverable
            self.creationDate = creationDate
        }

        init(from decoder: any Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            self.credentialId = try container.decodeIfPresent(String.self, forKey: .credentialId)
            self.keyType = try container.decodeIfPresent(String.self, forKey: .keyType)
            self.keyAlgorithm = try container.decodeIfPresent(String.self, forKey: .keyAlgorithm)
            self.keyCurve = try container.decodeIfPresent(String.self, forKey: .keyCurve)
            self.keyValue = try container.decodeIfPresent(String.self, forKey: .keyValue)
            self.rpId = try container.decodeIfPresent(String.self, forKey: .rpId)
            self.rpName = try container.decodeIfPresent(String.self, forKey: .rpName)
            self.userHandle = try container.decodeIfPresent(String.self, forKey: .userHandle)
            self.userName = try container.decodeIfPresent(String.self, forKey: .userName)
            self.userDisplayName = try container.decodeIfPresent(String.self, forKey: .userDisplayName)
            self.creationDate = try container.decodeIfPresent(Date.self, forKey: .creationDate)

            if let value = try? container.decodeIfPresent(String.self, forKey: .counter) {
                self.counter = value
            } else if let intValue = try? container.decodeIfPresent(Int64.self, forKey: .counter) {
                self.counter = String(intValue)
            } else {
                self.counter = nil
            }

            if let value = try? container.decodeIfPresent(String.self, forKey: .discoverable) {
                self.discoverable = value
            } else if let boolValue = try? container.decodeIfPresent(Bool.self, forKey: .discoverable) {
                self.discoverable = boolValue ? "true" : "false"
            } else {
                self.discoverable = nil
            }
        }
    }

    private struct ExportSecureNote: Codable, Sendable {
        let type: Int?
    }

    private struct ExportCard: Codable, Sendable {
        let cardholderName: String?
        let brand: String?
        let number: String?
        let expMonth: String?
        let expYear: String?
        let code: String?
    }

    private struct ExportIdentity: Codable, Sendable {
        let title: String?
        let firstName: String?
        let middleName: String?
        let lastName: String?
        let address1: String?
        let address2: String?
        let address3: String?
        let city: String?
        let state: String?
        let postalCode: String?
        let country: String?
        let company: String?
        let email: String?
        let phone: String?
        let ssn: String?
        let username: String?
        let passportNumber: String?
        let licenseNumber: String?
    }

    private struct ExportSshKey: Codable, Sendable {
        let privateKey: String?
        let publicKey: String?
        let keyFingerprint: String?
    }

    private struct ExportPasswordHistory: Codable, Sendable {
        let password: String?
        let lastUsedDate: Date?
    }
}
