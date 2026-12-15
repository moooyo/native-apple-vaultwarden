import Compression
import Foundation
import VaultPrimitives
#if canImport(zlib)
import zlib
#endif

/// Importer for 1Password `.1pux` unencrypted ZIP archives containing `export.data`.
public enum OnePasswordTransfer {
    /// Imports a 1Password `.1pux` ZIP archive into plaintext folders and ciphers.
    public static func import1PUX(
        _ data: Data,
        destinationFolderID: String? = nil
    ) throws -> TransferImportResult {
        guard data.count <= TransferLimits.maxPayloadBytes else {
            throw TransferError.fileTooLarge
        }
        guard !data.isEmpty else {
            throw TransferError.emptyImport
        }

        let exportDataBytes = try ZipArchiveReader.extractEntry(
            named: "export.data",
            from: data,
            maxUncompressedBytes: TransferLimits.maxPayloadBytes
        )

        return try parseExportDataJSON(
            exportDataBytes,
            destinationFolderID: destinationFolderID
        )
    }

    /// Parses the extracted `export.data` JSON payload from a `.1pux` archive.
    static func parseExportDataJSON(
        _ data: Data,
        destinationFolderID: String? = nil
    ) throws -> TransferImportResult {
        let cleaned = TransferHelpers.strippingUTF8BOM(data)
        guard !cleaned.isEmpty else {
            throw TransferError.emptyImport
        }

        let document: OnePasswordExportDocument
        do {
            document = try JSONDecoder().decode(OnePasswordExportDocument.self, from: cleaned)
        } catch {
            throw TransferError.invalidFormat("Unable to decode 1Password export.data JSON: \(error.localizedDescription)")
        }

        guard let accounts = document.accounts else {
            throw TransferError.invalidFormat("1Password export.data is missing 'accounts'.")
        }

        var folders: [PlaintextFolder] = []
        var seenFolderIDs: Set<String> = []
        var ciphers: [PlaintextCipher] = []
        var skippedCount = 0
        var warnings: [String] = []

        for account in accounts {
            for vault in account.vaults ?? [] {
                let vaultName = TransferHelpers.nonEmptyTrimmed(vault.attrs?.name)
                let vaultID: String?
                if let vaultName {
                    vaultID = TransferHelpers.appendUniqueFolder(
                        id: vault.attrs?.uuid,
                        name: vaultName,
                        into: &folders,
                        seenIDs: &seenFolderIDs
                    )
                } else {
                    vaultID = nil
                }

                for item in vault.items ?? [] {
                    let state = item.state?.lowercased()
                    if state == "trashed" || state == "deleted" {
                        skippedCount += 1
                        let title = TransferHelpers.nonEmptyTrimmed(item.overview?.title) ?? "Untitled"
                        warnings.append("Skipped \(state ?? "inactive") 1Password item '\(title)'.")
                        continue
                    }

                    try TransferHelpers.enforceItemLimit(currentCount: ciphers.count)
                    let isArchived = (state == "archived")
                    let cipher = mapItemToCipher(item, folderID: vaultID, isArchived: isArchived)
                    guard TransferHelpers.acceptOrSkipIncompleteSSHKey(
                        cipher,
                        skippedCount: &skippedCount,
                        warnings: &warnings
                    ) else {
                        continue
                    }
                    ciphers.append(cipher)
                }
            }
        }

        if ciphers.isEmpty && folders.isEmpty && skippedCount == 0 {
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

    // MARK: - 1PUX Item Mapping

    private static func mapItemToCipher(
        _ item: OnePasswordItem,
        folderID: String?,
        isArchived: Bool
    ) -> PlaintextCipher {
        let title = TransferHelpers.nonEmptyTrimmed(item.overview?.title) ?? "Untitled"
        let notes = TransferHelpers.nonEmpty(item.details?.notesPlain)
        let favorite = (item.favIndex ?? 0) > 0
        let creationDate = item.createdAt.map { Date(timeIntervalSince1970: $0) }
        let revisionDate = item.updatedAt.map { Date(timeIntervalSince1970: $0) }
        let archivedDate: Date? = isArchived ? (revisionDate ?? creationDate ?? Date()) : nil
        let passwordHistory: [PlaintextPasswordHistory] = (item.details?.passwordHistory ?? []).compactMap { entry in
            guard let password = entry.value, !password.isEmpty else { return nil }
            let date = entry.time.map { Date(timeIntervalSince1970: $0) } ?? Date(timeIntervalSince1970: 0)
            return PlaintextPasswordHistory(password: password, lastUsedDate: date)
        }

        let category = item.categoryUuid ?? "003"
        let allSectionFields = collectSectionFields(item.details?.sections ?? [])

        switch category {
        case "001":
            return buildLoginCipher(
                item: item,
                title: title,
                notes: notes,
                folderID: folderID,
                favorite: favorite,
                creationDate: creationDate,
                revisionDate: revisionDate,
                archivedDate: archivedDate,
                passwordHistory: passwordHistory,
                sectionFields: allSectionFields
            )

        case "005":
            return buildPasswordItemAsLoginCipher(
                item: item,
                title: title,
                notes: notes,
                folderID: folderID,
                favorite: favorite,
                creationDate: creationDate,
                revisionDate: revisionDate,
                archivedDate: archivedDate,
                passwordHistory: passwordHistory,
                sectionFields: allSectionFields
            )

        case "002":
            return buildCardCipher(
                item: item,
                title: title,
                notes: notes,
                folderID: folderID,
                favorite: favorite,
                creationDate: creationDate,
                revisionDate: revisionDate,
                archivedDate: archivedDate,
                sectionFields: allSectionFields
            )

        case "004":
            return buildIdentityCipher(
                item: item,
                title: title,
                notes: notes,
                folderID: folderID,
                favorite: favorite,
                creationDate: creationDate,
                revisionDate: revisionDate,
                archivedDate: archivedDate,
                sectionFields: allSectionFields
            )

        case "114":
            return buildSSHKeyCipher(
                item: item,
                title: title,
                notes: notes,
                folderID: folderID,
                favorite: favorite,
                creationDate: creationDate,
                revisionDate: revisionDate,
                archivedDate: archivedDate,
                sectionFields: allSectionFields
            )

        default:
            // Secure Note ("003") and all other 1Password categories map cleanly to Secure Note
            // with preserved notes and section fields.
            let customFields = allSectionFields.compactMap(mapSectionFieldToCustomField)
            return PlaintextCipher(
                id: TransferHelpers.nonEmptyTrimmed(item.uuid),
                type: .secureNote,
                name: title,
                notes: notes,
                folderID: folderID,
                favorite: favorite,
                secureNote: PlaintextSecureNote(type: .generic),
                fields: customFields,
                passwordHistory: passwordHistory,
                revisionDate: revisionDate,
                creationDate: creationDate,
                archivedDate: archivedDate
            )
        }
    }

    private static func buildLoginCipher(
        item: OnePasswordItem,
        title: String,
        notes: String?,
        folderID: String?,
        favorite: Bool,
        creationDate: Date?,
        revisionDate: Date?,
        archivedDate: Date?,
        passwordHistory: [PlaintextPasswordHistory],
        sectionFields: [OnePasswordSectionField]
    ) -> PlaintextCipher {
        var username: String?
        var password: String?
        var customFields: [PlaintextField] = []

        for field in item.details?.loginFields ?? [] {
            let value = field.value
            let designation = field.designation?.lowercased()
            let fieldType = field.fieldType?.uppercased()

            if designation == "username" && username == nil {
                username = TransferHelpers.nonEmpty(value)
                continue
            }
            if designation == "password" && password == nil {
                password = TransferHelpers.nonEmpty(value)
                continue
            }

            // Fallback when designation is absent on older exports.
            if username == nil && designation == nil && (fieldType == "T" || fieldType == "E")
                && (field.name?.lowercased().contains("user") == true || field.name?.lowercased().contains("email") == true) {
                username = TransferHelpers.nonEmpty(value)
                continue
            }
            if password == nil && designation == nil && fieldType == "P" {
                password = TransferHelpers.nonEmpty(value)
                continue
            }

            if let nonEmptyValue = TransferHelpers.nonEmpty(value) {
                let mappedType: FieldType
                switch fieldType {
                case "P": mappedType = .hidden
                case "C": mappedType = .boolean
                default: mappedType = .text
                }
                let fieldName = TransferHelpers.nonEmptyTrimmed(field.name) ?? TransferHelpers.nonEmptyTrimmed(field.id)
                customFields.append(PlaintextField(type: mappedType, name: fieldName, value: nonEmptyValue))
            }
        }

        let uris = collectLoginURIs(overview: item.overview)
        var totp: String?
        var passkeys: [PlaintextPasskey] = []
        for field in sectionFields {
            if let passkey = field.value?.passkey {
                let mapped = mapPasskey(passkey, fallbackCreationDate: creationDate)
                passkeys.append(mapped)
                if username == nil {
                    username = mapped.userName
                }
                continue
            }
            if totp == nil, let totpValue = TransferHelpers.nonEmptyTrimmed(field.value?.totp) {
                totp = totpValue
                continue
            }
            if let custom = mapSectionFieldToCustomField(field) {
                customFields.append(custom)
            }
        }

        return PlaintextCipher(
            id: TransferHelpers.nonEmptyTrimmed(item.uuid),
            type: .login,
            name: title,
            notes: notes,
            folderID: folderID,
            favorite: favorite,
            login: PlaintextLogin(
                username: username,
                password: password,
                totp: totp,
                uris: uris,
                passkeys: passkeys
            ),
            fields: customFields,
            passwordHistory: passwordHistory,
            revisionDate: revisionDate,
            creationDate: creationDate,
            archivedDate: archivedDate
        )
    }

    private static func buildPasswordItemAsLoginCipher(
        item: OnePasswordItem,
        title: String,
        notes: String?,
        folderID: String?,
        favorite: Bool,
        creationDate: Date?,
        revisionDate: Date?,
        archivedDate: Date?,
        passwordHistory: [PlaintextPasswordHistory],
        sectionFields: [OnePasswordSectionField]
    ) -> PlaintextCipher {
        var password = TransferHelpers.nonEmpty(item.details?.password)
        if password == nil {
            password = item.details?.loginFields?
                .first(where: { $0.designation?.lowercased() == "password" || $0.fieldType?.uppercased() == "P" })
                .flatMap { TransferHelpers.nonEmpty($0.value) }
        }
        let uris = collectLoginURIs(overview: item.overview)
        var totp: String?
        var passkeys: [PlaintextPasskey] = []
        var customFields: [PlaintextField] = []
        for field in sectionFields {
            if let passkey = field.value?.passkey {
                passkeys.append(mapPasskey(passkey, fallbackCreationDate: creationDate))
                continue
            }
            if totp == nil, let totpValue = TransferHelpers.nonEmptyTrimmed(field.value?.totp) {
                totp = totpValue
                continue
            }
            if let custom = mapSectionFieldToCustomField(field) {
                customFields.append(custom)
            }
        }

        return PlaintextCipher(
            id: TransferHelpers.nonEmptyTrimmed(item.uuid),
            type: .login,
            name: title,
            notes: notes,
            folderID: folderID,
            favorite: favorite,
            login: PlaintextLogin(
                password: password,
                totp: totp,
                uris: uris,
                passkeys: passkeys
            ),
            fields: customFields,
            passwordHistory: passwordHistory,
            revisionDate: revisionDate,
            creationDate: creationDate,
            archivedDate: archivedDate
        )
    }

    private static func buildCardCipher(
        item: OnePasswordItem,
        title: String,
        notes: String?,
        folderID: String?,
        favorite: Bool,
        creationDate: Date?,
        revisionDate: Date?,
        archivedDate: Date?,
        sectionFields: [OnePasswordSectionField]
    ) -> PlaintextCipher {
        var card = PlaintextCard()
        var customFields: [PlaintextField] = []

        for field in sectionFields {
            let fieldID = field.id?.lowercased() ?? ""
            guard let value = field.value else { continue }

            switch fieldID {
            case "cardholder":
                card.cardholderName = TransferHelpers.nonEmptyTrimmed(value.bestScalarString)
            case "type", "cctype":
                if let rawBrand = TransferHelpers.nonEmptyTrimmed(value.creditCardType ?? value.bestScalarString) {
                    card.brand = TransferHelpers.normalizeCardBrand(rawBrand)
                }
            case "ccnum":
                card.number = TransferHelpers.nonEmptyTrimmed(value.creditCardNumber ?? value.bestScalarString)
            case "cvv":
                card.code = TransferHelpers.nonEmptyTrimmed(value.concealed ?? value.bestScalarString)
            case "expiry":
                if let monthYear = value.monthYear {
                    let (month, year) = splitMonthYear(monthYear)
                    card.expMonth = month
                    card.expYear = year
                } else if let text = TransferHelpers.nonEmptyTrimmed(value.bestScalarString),
                          let (month, year) = parseMonthYearString(text) {
                    card.expMonth = month
                    card.expYear = year
                }
            default:
                if let custom = mapSectionFieldToCustomField(field) {
                    customFields.append(custom)
                }
            }
        }

        return PlaintextCipher(
            id: TransferHelpers.nonEmptyTrimmed(item.uuid),
            type: .card,
            name: title,
            notes: notes,
            folderID: folderID,
            favorite: favorite,
            card: card,
            fields: customFields,
            revisionDate: revisionDate,
            creationDate: creationDate,
            archivedDate: archivedDate
        )
    }

    private static func buildIdentityCipher(
        item: OnePasswordItem,
        title: String,
        notes: String?,
        folderID: String?,
        favorite: Bool,
        creationDate: Date?,
        revisionDate: Date?,
        archivedDate: Date?,
        sectionFields: [OnePasswordSectionField]
    ) -> PlaintextCipher {
        var identity = PlaintextIdentity()
        var customFields: [PlaintextField] = []

        for field in sectionFields {
            let fieldID = field.id?.lowercased() ?? ""
            guard let value = field.value else { continue }

            switch fieldID {
            case "firstname":
                identity.firstName = TransferHelpers.nonEmptyTrimmed(value.bestScalarString)
            case "initial", "middlename":
                identity.middleName = TransferHelpers.nonEmptyTrimmed(value.bestScalarString)
            case "lastname":
                identity.lastName = TransferHelpers.nonEmptyTrimmed(value.bestScalarString)
            case "company":
                identity.company = TransferHelpers.nonEmptyTrimmed(value.bestScalarString)
            case "email":
                identity.email = TransferHelpers.nonEmptyTrimmed(value.bestScalarString)
            case "username":
                identity.username = TransferHelpers.nonEmptyTrimmed(value.bestScalarString)
            case "defphone", "homephone", "cellphone", "busphone":
                let phone = TransferHelpers.nonEmptyTrimmed(value.bestScalarString)
                if identity.phone == nil {
                    identity.phone = phone
                } else if let custom = mapSectionFieldToCustomField(field) {
                    customFields.append(custom)
                }
            case "ssn":
                identity.ssn = TransferHelpers.nonEmptyTrimmed(value.bestScalarString)
            case "passport", "passportnumber":
                identity.passportNumber = TransferHelpers.nonEmptyTrimmed(value.bestScalarString)
            case "license", "licensenumber":
                identity.licenseNumber = TransferHelpers.nonEmptyTrimmed(value.bestScalarString)
            case "address":
                if let addr = value.address {
                    identity.address1 = TransferHelpers.nonEmptyTrimmed(addr.street)
                    identity.city = TransferHelpers.nonEmptyTrimmed(addr.city)
                    identity.state = TransferHelpers.nonEmptyTrimmed(addr.state)
                    identity.postalCode = TransferHelpers.nonEmptyTrimmed(addr.zip)
                    identity.country = TransferHelpers.nonEmptyTrimmed(addr.country)
                } else if let custom = mapSectionFieldToCustomField(field) {
                    customFields.append(custom)
                }
            default:
                if let custom = mapSectionFieldToCustomField(field) {
                    customFields.append(custom)
                }
            }
        }

        return PlaintextCipher(
            id: TransferHelpers.nonEmptyTrimmed(item.uuid),
            type: .identity,
            name: title,
            notes: notes,
            folderID: folderID,
            favorite: favorite,
            identity: identity,
            fields: customFields,
            revisionDate: revisionDate,
            creationDate: creationDate,
            archivedDate: archivedDate
        )
    }

    private static func buildSSHKeyCipher(
        item: OnePasswordItem,
        title: String,
        notes: String?,
        folderID: String?,
        favorite: Bool,
        creationDate: Date?,
        revisionDate: Date?,
        archivedDate: Date?,
        sectionFields: [OnePasswordSectionField]
    ) -> PlaintextCipher {
        var privateKey: String?
        var publicKey: String?
        var fingerprint: String?
        var customFields: [PlaintextField] = []

        for field in sectionFields {
            let fieldID = field.id?.lowercased() ?? ""
            guard let value = field.value else { continue }

            if let ssh = value.sshKey {
                if privateKey == nil {
                    privateKey = TransferHelpers.nonEmpty(ssh.privateKey ?? ssh.metadata?.privateKey)
                }
                if publicKey == nil {
                    publicKey = TransferHelpers.nonEmptyTrimmed(ssh.publicKey ?? ssh.metadata?.publicKey)
                }
                if fingerprint == nil {
                    fingerprint = TransferHelpers.nonEmptyTrimmed(ssh.fingerprint ?? ssh.metadata?.fingerprint)
                }
                continue
            }

            switch fieldID {
            case "private_key", "privatekey":
                privateKey = privateKey ?? TransferHelpers.nonEmpty(value.concealed ?? value.string)
            case "public_key", "publickey":
                publicKey = publicKey ?? TransferHelpers.nonEmptyTrimmed(value.string ?? value.bestScalarString)
            case "fingerprint", "key_fingerprint", "keyfingerprint":
                fingerprint = fingerprint ?? TransferHelpers.nonEmptyTrimmed(value.string ?? value.bestScalarString)
            default:
                if let custom = mapSectionFieldToCustomField(field) {
                    customFields.append(custom)
                }
            }
        }

        return PlaintextCipher(
            id: TransferHelpers.nonEmptyTrimmed(item.uuid),
            type: .sshKey,
            name: title,
            notes: notes,
            folderID: folderID,
            favorite: favorite,
            sshKey: PlaintextSshKey(
                privateKey: privateKey,
                publicKey: publicKey,
                keyFingerprint: fingerprint
            ),
            fields: customFields,
            revisionDate: revisionDate,
            creationDate: creationDate,
            archivedDate: archivedDate
        )
    }

    private static func mapPasskey(
        _ passkey: OnePasswordPasskeyValue,
        fallbackCreationDate: Date?
    ) -> PlaintextPasskey {
        PlaintextPasskey(
            credentialID: TransferHelpers.nonEmptyTrimmed(passkey.credentialID),
            keyType: TransferHelpers.nonEmptyTrimmed(passkey.keyType) ?? "public-key",
            keyAlgorithm: TransferHelpers.nonEmptyTrimmed(passkey.keyAlgorithm) ?? "ECDSA",
            keyCurve: TransferHelpers.nonEmptyTrimmed(passkey.keyCurve) ?? "P-256",
            keyValue: TransferHelpers.nonEmpty(passkey.keyValue),
            rpID: TransferHelpers.nonEmptyTrimmed(passkey.rpID),
            rpName: TransferHelpers.nonEmptyTrimmed(passkey.rpName),
            userHandle: TransferHelpers.nonEmptyTrimmed(passkey.userHandle),
            userName: TransferHelpers.nonEmpty(passkey.userName),
            userDisplayName: TransferHelpers.nonEmpty(passkey.userDisplayName),
            counter: TransferHelpers.nonEmptyTrimmed(passkey.counter) ?? "0",
            discoverable: TransferHelpers.nonEmptyTrimmed(passkey.discoverable) ?? "true",
            creationDate: passkey.creationDate ?? fallbackCreationDate
        )
    }

    private static func collectLoginURIs(overview: OnePasswordOverview?) -> [PlaintextUri] {
        var uris: [PlaintextUri] = []
        var seen: Set<String> = []

        if let primary = TransferHelpers.nonEmptyTrimmed(overview?.url),
           seen.insert(primary).inserted {
            uris.append(PlaintextUri(uri: primary))
        }
        for entry in overview?.urls ?? [] {
            if let url = TransferHelpers.nonEmptyTrimmed(entry.url),
               seen.insert(url).inserted {
                uris.append(PlaintextUri(uri: url))
            }
        }
        return uris
    }

    private static func collectSectionFields(_ sections: [OnePasswordSection]) -> [OnePasswordSectionField] {
        sections.flatMap { $0.fields ?? [] }
    }

    private static func mapSectionFieldToCustomField(_ field: OnePasswordSectionField) -> PlaintextField? {
        guard let value = field.value else { return nil }
        let name = TransferHelpers.nonEmptyTrimmed(field.title) ?? TransferHelpers.nonEmptyTrimmed(field.id)

        if let concealed = TransferHelpers.nonEmpty(value.concealed) {
            return PlaintextField(type: .hidden, name: name, value: concealed)
        }
        if let totp = TransferHelpers.nonEmptyTrimmed(value.totp) {
            return PlaintextField(type: .hidden, name: name ?? "TOTP", value: totp)
        }
        if let address = value.address {
            let parts = [address.street, address.city, address.state, address.zip, address.country]
                .compactMap(TransferHelpers.nonEmptyTrimmed)
            guard !parts.isEmpty else { return nil }
            return PlaintextField(type: .text, name: name, value: parts.joined(separator: ", "))
        }
        if let scalar = TransferHelpers.nonEmpty(value.bestScalarString) {
            return PlaintextField(type: .text, name: name, value: scalar)
        }
        return nil
    }

    private static func splitMonthYear(_ value: Int) -> (month: String?, year: String?) {
        guard value >= 100001 else { return (nil, nil) }
        let year = value / 100
        let month = value % 100
        guard (1...12).contains(month), year >= 1900 else { return (nil, nil) }
        return (String(month), String(year))
    }

    private static func parseMonthYearString(_ text: String) -> (month: String?, year: String?)? {
        if let intVal = Int(text) {
            return splitMonthYear(intVal)
        }
        let parts = text.split(separator: "/")
        if parts.count == 2,
           let m = Int(parts[0].trimmingCharacters(in: .whitespaces)),
           let y = Int(parts[1].trimmingCharacters(in: .whitespaces)),
           (1...12).contains(m) {
            let fullYear = y < 100 ? (2000 + y) : y
            return (String(m), String(fullYear))
        }
        return nil
    }

    // MARK: - 1PUX JSON DTOs

    private struct OnePasswordExportDocument: Decodable, Sendable {
        let accounts: [OnePasswordAccount]?
    }

    private struct OnePasswordAccount: Decodable, Sendable {
        let vaults: [OnePasswordVault]?
    }

    private struct OnePasswordVault: Decodable, Sendable {
        let attrs: OnePasswordVaultAttrs?
        let items: [OnePasswordItem]?
    }

    private struct OnePasswordVaultAttrs: Decodable, Sendable {
        let uuid: String?
        let name: String?
    }

    private struct OnePasswordItem: Decodable, Sendable {
        let uuid: String?
        let favIndex: Int?
        let createdAt: Double?
        let updatedAt: Double?
        let state: String?
        let categoryUuid: String?
        let overview: OnePasswordOverview?
        let details: OnePasswordDetails?
    }

    private struct OnePasswordOverview: Decodable, Sendable {
        let title: String?
        let url: String?
        let urls: [OnePasswordURL]?
    }

    private struct OnePasswordURL: Decodable, Sendable {
        let label: String?
        let url: String?
    }

    private struct OnePasswordDetails: Decodable, Sendable {
        let loginFields: [OnePasswordLoginField]?
        let notesPlain: String?
        let password: String?
        let sections: [OnePasswordSection]?
        let passwordHistory: [OnePasswordPasswordHistory]?
    }

    private struct OnePasswordLoginField: Decodable, Sendable {
        let value: String?
        let id: String?
        let name: String?
        let fieldType: String?
        let designation: String?
    }

    private struct OnePasswordPasswordHistory: Decodable, Sendable {
        let value: String?
        let time: Double?
    }

    private struct OnePasswordSection: Decodable, Sendable {
        let title: String?
        let name: String?
        let fields: [OnePasswordSectionField]?
    }

    private struct OnePasswordSectionField: Decodable, Sendable {
        let title: String?
        let id: String?
        let value: OnePasswordFieldValue?
    }

    private struct OnePasswordFieldValue: Decodable, Sendable {
        let string: String?
        let concealed: String?
        let totp: String?
        let url: String?
        let phone: String?
        let reference: String?
        let menu: String?
        let gender: String?
        let creditCardNumber: String?
        let creditCardType: String?
        let monthYear: Int?
        let date: Double?
        let emailString: String?
        let address: OnePasswordAddress?
        let sshKey: OnePasswordSSHKeyValue?
        let passkey: OnePasswordPasskeyValue?

        enum CodingKeys: String, CodingKey {
            case string, concealed, totp, url, phone, reference, menu, gender
            case creditCardNumber, creditCardType, monthYear, date, email, address, sshKey, passkey
        }

        init(from decoder: any Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            self.string = try container.decodeIfPresent(String.self, forKey: .string)
            self.concealed = try container.decodeIfPresent(String.self, forKey: .concealed)
            self.totp = try container.decodeIfPresent(String.self, forKey: .totp)
            self.url = try container.decodeIfPresent(String.self, forKey: .url)
            self.phone = try container.decodeIfPresent(String.self, forKey: .phone)
            self.reference = try container.decodeIfPresent(String.self, forKey: .reference)
            self.menu = try container.decodeIfPresent(String.self, forKey: .menu)
            self.gender = try container.decodeIfPresent(String.self, forKey: .gender)
            self.creditCardNumber = try container.decodeIfPresent(String.self, forKey: .creditCardNumber)
            self.creditCardType = try container.decodeIfPresent(String.self, forKey: .creditCardType)
            self.monthYear = try container.decodeIfPresent(Int.self, forKey: .monthYear)
            self.date = try container.decodeIfPresent(Double.self, forKey: .date)
            self.address = try container.decodeIfPresent(OnePasswordAddress.self, forKey: .address)
            self.sshKey = try container.decodeIfPresent(OnePasswordSSHKeyValue.self, forKey: .sshKey)
            self.passkey = try container.decodeIfPresent(OnePasswordPasskeyValue.self, forKey: .passkey)

            if let emailObj = try? container.decodeIfPresent(OnePasswordEmailObject.self, forKey: .email) {
                self.emailString = emailObj.emailAddress
            } else if let plainEmail = try? container.decodeIfPresent(String.self, forKey: .email) {
                self.emailString = plainEmail
            } else {
                self.emailString = nil
            }
        }

        var bestScalarString: String? {
            if let value = string ?? concealed ?? url ?? phone ?? emailString
                ?? creditCardNumber ?? creditCardType ?? reference ?? menu ?? gender {
                return value
            }
            if let monthYear {
                return String(monthYear)
            }
            if let date {
                return BitwardenJSON.formatISO8601Date(Date(timeIntervalSince1970: date))
            }
            return nil
        }
    }

    private struct OnePasswordEmailObject: Decodable, Sendable {
        let emailAddress: String?

        enum CodingKeys: String, CodingKey {
            case emailAddress = "email_address"
        }
    }

    private struct OnePasswordAddress: Decodable, Sendable {
        let street: String?
        let city: String?
        let state: String?
        let zip: String?
        let country: String?
    }

    private struct OnePasswordSSHKeyValue: Decodable, Sendable {
        let privateKey: String?
        let publicKey: String?
        let fingerprint: String?
        let metadata: OnePasswordSSHKeyMetadata?
    }

    private struct OnePasswordSSHKeyMetadata: Decodable, Sendable {
        let privateKey: String?
        let publicKey: String?
        let fingerprint: String?
    }

    private struct OnePasswordPasskeyValue: Decodable, Sendable {
        let credentialID: String?
        let keyType: String?
        let keyAlgorithm: String?
        let keyCurve: String?
        let keyValue: String?
        let rpID: String?
        let rpName: String?
        let userHandle: String?
        let userName: String?
        let userDisplayName: String?
        let counter: String?
        let discoverable: String?
        let creationDate: Date?

        enum CodingKeys: String, CodingKey {
            case credentialId, credential_id
            case keyType, key_type
            case keyAlgorithm, key_algorithm
            case keyCurve, key_curve
            case key, keyValue, key_value, privateKey, private_key
            case rpId, rp_id
            case rpName, rp_name
            case userHandle, user_handle
            case userName, user_name
            case userDisplayName, user_display_name
            case counter, discoverable
            case creationDate, creation_date
        }

        init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.credentialID =
                try c.decodeIfPresent(String.self, forKey: .credentialId)
                ?? c.decodeIfPresent(String.self, forKey: .credential_id)
            self.keyType =
                try c.decodeIfPresent(String.self, forKey: .keyType)
                ?? c.decodeIfPresent(String.self, forKey: .key_type)
            self.keyAlgorithm =
                try c.decodeIfPresent(String.self, forKey: .keyAlgorithm)
                ?? c.decodeIfPresent(String.self, forKey: .key_algorithm)
            self.keyCurve =
                try c.decodeIfPresent(String.self, forKey: .keyCurve)
                ?? c.decodeIfPresent(String.self, forKey: .key_curve)
            var resolvedKeyValue: String?
            for keyCandidate in [CodingKeys.key, .keyValue, .key_value, .privateKey, .private_key] {
                if let decoded = try c.decodeIfPresent(String.self, forKey: keyCandidate) {
                    resolvedKeyValue = decoded
                    break
                }
            }
            self.keyValue = resolvedKeyValue
            self.rpID =
                try c.decodeIfPresent(String.self, forKey: .rpId)
                ?? c.decodeIfPresent(String.self, forKey: .rp_id)
            self.rpName =
                try c.decodeIfPresent(String.self, forKey: .rpName)
                ?? c.decodeIfPresent(String.self, forKey: .rp_name)
            self.userHandle =
                try c.decodeIfPresent(String.self, forKey: .userHandle)
                ?? c.decodeIfPresent(String.self, forKey: .user_handle)
            self.userName =
                try c.decodeIfPresent(String.self, forKey: .userName)
                ?? c.decodeIfPresent(String.self, forKey: .user_name)
            self.userDisplayName =
                try c.decodeIfPresent(String.self, forKey: .userDisplayName)
                ?? c.decodeIfPresent(String.self, forKey: .user_display_name)

            if let str = try? c.decodeIfPresent(String.self, forKey: .counter) {
                self.counter = str
            } else if let intVal = try? c.decodeIfPresent(Int64.self, forKey: .counter) {
                self.counter = String(intVal)
            } else {
                self.counter = nil
            }

            if let str = try? c.decodeIfPresent(String.self, forKey: .discoverable) {
                self.discoverable = str
            } else if let boolVal = try? c.decodeIfPresent(Bool.self, forKey: .discoverable) {
                self.discoverable = boolVal ? "true" : "false"
            } else {
                self.discoverable = nil
            }

            if let ts = try? c.decodeIfPresent(Double.self, forKey: .creationDate) {
                self.creationDate = Date(timeIntervalSince1970: ts)
            } else if let ts = try? c.decodeIfPresent(Double.self, forKey: .creation_date) {
                self.creationDate = Date(timeIntervalSince1970: ts)
            } else if let iso = try? c.decodeIfPresent(String.self, forKey: .creationDate) {
                self.creationDate = BitwardenJSON.parseISO8601Date(iso)
            } else if let iso = try? c.decodeIfPresent(String.self, forKey: .creation_date) {
                self.creationDate = BitwardenJSON.parseISO8601Date(iso)
            } else {
                self.creationDate = nil
            }
        }
    }
}

// MARK: - Self-Contained ZIP / ZIP64 Central-Directory Reader & IEEE 802.3 CRC32

enum ZipArchiveReader {
    private static let eocdSignature: UInt32 = 0x0605_4B50
    private static let zip64EOCDLocatorSignature: UInt32 = 0x0706_4B50
    private static let zip64EOCDSignature: UInt32 = 0x0606_4B50
    private static let centralDirectorySignature: UInt32 = 0x0201_4B50
    private static let localFileHeaderSignature: UInt32 = 0x0403_4B50
    private static let zip64ExtraFieldHeaderID: UInt16 = 0x0001
    static let maxCentralDirectoryEntries: UInt64 = 10_000

    struct CentralDirectoryEntry: Sendable {
        let name: String
        let generalPurposeFlags: UInt16
        let compressionMethod: UInt16
        let crc32: UInt32
        let compressedSize: UInt64
        let uncompressedSize: UInt64
        let localHeaderOffset: UInt64
    }

    /// Extracts and verifies a single named entry from a ZIP or ZIP64 archive via its Central Directory.
    /// Scans the Central Directory lazily without materializing all entries and rejects archives
    /// containing duplicate entries matching `targetName`.
    static func extractEntry(
        named targetName: String,
        from archive: Data,
        maxUncompressedBytes: Int
    ) throws -> Data {
        var matchedEntry: CentralDirectoryEntry?
        try scanCentralDirectory(from: archive) { entry in
            if normalizePath(entry.name) == targetName {
                if matchedEntry != nil {
                    throw TransferError.unsupportedArchive(
                        "Archive contains duplicate '\(targetName)' entries."
                    )
                }
                matchedEntry = entry
            }
        }
        guard let entry = matchedEntry else {
            throw TransferError.unsupportedArchive("Archive does not contain '\(targetName)'.")
        }

        if (entry.generalPurposeFlags & 0x0001) != 0 {
            throw TransferError.unsupportedArchive("Encrypted ZIP entries are not supported.")
        }

        guard entry.uncompressedSize <= UInt64(maxUncompressedBytes) else {
            throw TransferError.fileTooLarge
        }
        let expectedUncompressedSize = Int(entry.uncompressedSize)

        let compressedSlice = try readCompressedPayload(for: entry, in: archive)
        let output: Data

        switch entry.compressionMethod {
        case 0:
            guard entry.compressedSize == entry.uncompressedSize else {
                throw TransferError.unsupportedArchive(
                    "Stored ZIP entry '\(entry.name)' has mismatched compressed and uncompressed sizes."
                )
            }
            guard compressedSlice.count <= maxUncompressedBytes else {
                throw TransferError.fileTooLarge
            }
            output = compressedSlice

        case 8:
            output = try inflateRawDeflate(
                compressedSlice,
                expectedUncompressedSize: expectedUncompressedSize,
                maxUncompressedBytes: maxUncompressedBytes
            )

        default:
            throw TransferError.unsupportedArchive(
                "Unsupported ZIP compression method \(entry.compressionMethod) for '\(entry.name)'."
            )
        }

        guard output.count == expectedUncompressedSize else {
            throw TransferError.unsupportedArchive(
                "Decompressed size mismatch for '\(entry.name)' (expected \(expectedUncompressedSize), got \(output.count))."
            )
        }

        let actualCRC = CRC32.checksum(output)
        guard actualCRC == entry.crc32 else {
            throw TransferError.unsupportedArchive(
                "CRC32 checksum mismatch for '\(entry.name)'."
            )
        }

        return output
    }

    static func parseCentralDirectory(from archive: Data) throws -> [CentralDirectoryEntry] {
        var entries: [CentralDirectoryEntry] = []
        try scanCentralDirectory(from: archive) { entry in
            entries.append(entry)
        }
        return entries
    }

    private static func scanCentralDirectory(
        from archive: Data,
        visitor: (CentralDirectoryEntry) throws -> Void
    ) throws {
        guard archive.count >= 22 else {
            throw TransferError.unsupportedArchive("Data is too small to be a valid ZIP archive.")
        }

        let eocdOffset = try findEOCDOffset(in: archive)
        let diskNumber = readUInt16LE(archive, at: eocdOffset + 4)
        let cdStartDisk = readUInt16LE(archive, at: eocdOffset + 6)
        let diskEntries = readUInt16LE(archive, at: eocdOffset + 8)
        let totalEntries16 = readUInt16LE(archive, at: eocdOffset + 10)
        let cdSize32 = readUInt32LE(archive, at: eocdOffset + 12)
        let cdOffset32 = readUInt32LE(archive, at: eocdOffset + 16)

        let hasZip64Sentinel = (diskNumber == 0xFFFF
            || cdStartDisk == 0xFFFF
            || diskEntries == 0xFFFF
            || totalEntries16 == 0xFFFF
            || cdSize32 == 0xFFFF_FFFF
            || cdOffset32 == 0xFFFF_FFFF)

        let hasZip64Locator = eocdOffset >= 20
            && readUInt32LE(archive, at: eocdOffset - 20) == zip64EOCDLocatorSignature

        let totalEntries: UInt64
        let cdStart: Int
        let cdLength: Int
        let cdUpperBound: Int

        if hasZip64Sentinel || hasZip64Locator {
            guard hasZip64Locator else {
                throw TransferError.unsupportedArchive("Missing ZIP64 End of Central Directory Locator.")
            }
            let locatorOffset = eocdOffset - 20
            let zip64EOCDDisk = readUInt32LE(archive, at: locatorOffset + 4)
            let zip64EOCDOffset64 = readUInt64LE(archive, at: locatorOffset + 8)
            let totalDisks = readUInt32LE(archive, at: locatorOffset + 16)

            guard zip64EOCDDisk == 0 && (totalDisks == 0 || totalDisks == 1) else {
                throw TransferError.unsupportedArchive("Multi-disk ZIP64 archives are not supported.")
            }
            guard zip64EOCDOffset64 <= UInt64(locatorOffset),
                  let zip64EOCDOffset = Int(exactly: zip64EOCDOffset64),
                  zip64EOCDOffset >= 0,
                  zip64EOCDOffset + 56 <= locatorOffset else {
                throw TransferError.unsupportedArchive("ZIP64 End of Central Directory offset is out of bounds.")
            }
            guard readUInt32LE(archive, at: zip64EOCDOffset) == zip64EOCDSignature else {
                throw TransferError.unsupportedArchive("Invalid ZIP64 End of Central Directory signature.")
            }

            let recordSize = readUInt64LE(archive, at: zip64EOCDOffset + 4)
            guard recordSize >= 44,
                  recordSize <= UInt64(locatorOffset - zip64EOCDOffset - 12) else {
                throw TransferError.unsupportedArchive("Invalid ZIP64 End of Central Directory size.")
            }

            let diskNumber64 = readUInt32LE(archive, at: zip64EOCDOffset + 16)
            let cdStartDisk64 = readUInt32LE(archive, at: zip64EOCDOffset + 20)
            let diskEntries64 = readUInt64LE(archive, at: zip64EOCDOffset + 24)
            let totalEntries64 = readUInt64LE(archive, at: zip64EOCDOffset + 32)
            let cdSize64 = readUInt64LE(archive, at: zip64EOCDOffset + 40)
            let cdOffset64 = readUInt64LE(archive, at: zip64EOCDOffset + 48)

            guard diskNumber64 == 0 && cdStartDisk64 == 0 && diskEntries64 == totalEntries64 else {
                throw TransferError.unsupportedArchive("Multi-disk ZIP64 archives are not supported.")
            }
            guard totalEntries64 <= maxCentralDirectoryEntries else {
                throw TransferError.unsupportedArchive("ZIP64 archive exceeds maximum supported entry count.")
            }
            guard let start = Int(exactly: cdOffset64),
                  let length = Int(exactly: cdSize64) else {
                throw TransferError.unsupportedArchive("ZIP64 Central Directory bounds overflow.")
            }

            totalEntries = totalEntries64
            cdStart = start
            cdLength = length
            cdUpperBound = zip64EOCDOffset
        } else {
            guard diskNumber == 0 && cdStartDisk == 0 && diskEntries == totalEntries16 else {
                throw TransferError.unsupportedArchive("Multi-disk ZIP archives are not supported.")
            }
            totalEntries = UInt64(totalEntries16)
            guard totalEntries <= maxCentralDirectoryEntries else {
                throw TransferError.unsupportedArchive("ZIP archive exceeds maximum supported entry count.")
            }
            cdStart = Int(cdOffset32)
            cdLength = Int(cdSize32)
            cdUpperBound = eocdOffset
        }

        guard cdStart >= 0, cdLength >= 0, cdStart <= cdUpperBound, cdLength <= cdUpperBound - cdStart else {
            throw TransferError.unsupportedArchive("ZIP Central Directory bounds are invalid.")
        }

        var cursor = cdStart
        let cdEnd = cdStart + cdLength

        for _ in 0..<Int(totalEntries) {
            guard cursor + 46 <= cdEnd else {
                throw TransferError.unsupportedArchive("Truncated ZIP Central Directory entry.")
            }
            guard readUInt32LE(archive, at: cursor) == centralDirectorySignature else {
                throw TransferError.unsupportedArchive("Invalid ZIP Central Directory header signature.")
            }

            let flags = readUInt16LE(archive, at: cursor + 8)
            let method = readUInt16LE(archive, at: cursor + 10)
            let crc = readUInt32LE(archive, at: cursor + 16)
            let compSize32 = readUInt32LE(archive, at: cursor + 20)
            let uncompSize32 = readUInt32LE(archive, at: cursor + 24)
            let nameLen = Int(readUInt16LE(archive, at: cursor + 28))
            let extraLen = Int(readUInt16LE(archive, at: cursor + 30))
            let commentLen = Int(readUInt16LE(archive, at: cursor + 32))
            let diskNumberStart16 = readUInt16LE(archive, at: cursor + 34)
            guard diskNumberStart16 == 0 || diskNumberStart16 == 0xFFFF else {
                throw TransferError.unsupportedArchive("Multi-disk ZIP entries are not supported.")
            }
            let localHeaderOffset32 = readUInt32LE(archive, at: cursor + 42)

            let nameStart = cursor + 46
            let extraStart = nameStart + nameLen
            let nextCursor = extraStart + extraLen + commentLen
            guard nextCursor <= cdEnd else {
                throw TransferError.unsupportedArchive("ZIP Central Directory entry extends past directory end.")
            }

            var compSize = UInt64(compSize32)
            var uncompSize = UInt64(uncompSize32)
            var localHeaderOffset = UInt64(localHeaderOffset32)

            let needsZip64Extra = (uncompSize32 == 0xFFFF_FFFF
                || compSize32 == 0xFFFF_FFFF
                || localHeaderOffset32 == 0xFFFF_FFFF
                || diskNumberStart16 == 0xFFFF)

            if needsZip64Extra {
                let resolved = try parseZip64ExtraField(
                    in: archive,
                    extraStart: extraStart,
                    extraLength: extraLen,
                    needsUncompressedSize: uncompSize32 == 0xFFFF_FFFF,
                    needsCompressedSize: compSize32 == 0xFFFF_FFFF,
                    needsLocalHeaderOffset: localHeaderOffset32 == 0xFFFF_FFFF,
                    needsDiskNumberStart: diskNumberStart16 == 0xFFFF
                )
                if let resolvedUncomp = resolved.uncompressedSize { uncompSize = resolvedUncomp }
                if let resolvedComp = resolved.compressedSize { compSize = resolvedComp }
                if let resolvedOffset = resolved.localHeaderOffset { localHeaderOffset = resolvedOffset }
                if let resolvedDisk = resolved.diskNumberStart, resolvedDisk != 0 {
                    throw TransferError.unsupportedArchive("Multi-disk ZIP64 entries are not supported.")
                }
            }

            let nameRange = archive.index(archive.startIndex, offsetBy: nameStart)
                ..< archive.index(archive.startIndex, offsetBy: extraStart)
            guard let name = String(data: archive[nameRange], encoding: .utf8) else {
                throw TransferError.unsupportedArchive("ZIP entry name is not valid UTF-8.")
            }

            try visitor(
                CentralDirectoryEntry(
                    name: name,
                    generalPurposeFlags: flags,
                    compressionMethod: method,
                    crc32: crc,
                    compressedSize: compSize,
                    uncompressedSize: uncompSize,
                    localHeaderOffset: localHeaderOffset
                )
            )
            cursor = nextCursor
        }
    }

    private struct Zip64ExtraValues {
        var uncompressedSize: UInt64?
        var compressedSize: UInt64?
        var localHeaderOffset: UInt64?
        var diskNumberStart: UInt32?
    }

    private static func parseZip64ExtraField(
        in archive: Data,
        extraStart: Int,
        extraLength: Int,
        needsUncompressedSize: Bool,
        needsCompressedSize: Bool,
        needsLocalHeaderOffset: Bool,
        needsDiskNumberStart: Bool
    ) throws -> Zip64ExtraValues {
        var cursor = extraStart
        let extraEnd = extraStart + extraLength

        while cursor + 4 <= extraEnd {
            let headerID = readUInt16LE(archive, at: cursor)
            let dataSize = Int(readUInt16LE(archive, at: cursor + 2))
            let fieldStart = cursor + 4
            let fieldEnd = fieldStart + dataSize
            guard fieldEnd <= extraEnd else {
                throw TransferError.unsupportedArchive("Malformed ZIP64 extra field bounds.")
            }

            if headerID == zip64ExtraFieldHeaderID {
                var pos = fieldStart
                var values = Zip64ExtraValues()

                if needsUncompressedSize {
                    guard pos + 8 <= fieldEnd else {
                        throw TransferError.unsupportedArchive("Truncated ZIP64 uncompressed size in extra field.")
                    }
                    values.uncompressedSize = readUInt64LE(archive, at: pos)
                    pos += 8
                }
                if needsCompressedSize {
                    guard pos + 8 <= fieldEnd else {
                        throw TransferError.unsupportedArchive("Truncated ZIP64 compressed size in extra field.")
                    }
                    values.compressedSize = readUInt64LE(archive, at: pos)
                    pos += 8
                }
                if needsLocalHeaderOffset {
                    guard pos + 8 <= fieldEnd else {
                        throw TransferError.unsupportedArchive("Truncated ZIP64 local header offset in extra field.")
                    }
                    values.localHeaderOffset = readUInt64LE(archive, at: pos)
                    pos += 8
                }
                if needsDiskNumberStart {
                    guard pos + 4 <= fieldEnd else {
                        throw TransferError.unsupportedArchive("Truncated ZIP64 disk number in extra field.")
                    }
                    values.diskNumberStart = readUInt32LE(archive, at: pos)
                }

                return values
            }

            cursor = fieldEnd
        }

        throw TransferError.unsupportedArchive("Missing ZIP64 Extended Information extra field (0x0001).")
    }

    private static func findEOCDOffset(in archive: Data) throws -> Int {
        let maxCommentLength = min(65_535, archive.count - 22)
        let minOffset = archive.count - 22 - maxCommentLength
        var offset = archive.count - 22

        while offset >= minOffset {
            if readUInt32LE(archive, at: offset) == eocdSignature {
                let commentLength = Int(readUInt16LE(archive, at: offset + 20))
                if offset + 22 + commentLength == archive.count {
                    return offset
                }
            }
            if offset == 0 { break }
            offset -= 1
        }

        throw TransferError.unsupportedArchive("Missing ZIP End of Central Directory record.")
    }

    private static func readCompressedPayload(
        for entry: CentralDirectoryEntry,
        in archive: Data
    ) throws -> Data {
        guard let lfhOffset = Int(exactly: entry.localHeaderOffset),
              let compressedLength = Int(exactly: entry.compressedSize),
              lfhOffset >= 0,
              lfhOffset + 30 <= archive.count else {
            throw TransferError.unsupportedArchive("ZIP Local File Header offset is out of bounds.")
        }
        guard readUInt32LE(archive, at: lfhOffset) == localFileHeaderSignature else {
            throw TransferError.unsupportedArchive("Invalid ZIP Local File Header signature.")
        }
        let lfhCompressionMethod = readUInt16LE(archive, at: lfhOffset + 8)
        guard lfhCompressionMethod == entry.compressionMethod else {
            throw TransferError.unsupportedArchive(
                "ZIP Local File Header compression method (\(lfhCompressionMethod)) does not match Central Directory (\(entry.compressionMethod))."
            )
        }

        let nameLen = Int(readUInt16LE(archive, at: lfhOffset + 26))
        let extraLen = Int(readUInt16LE(archive, at: lfhOffset + 28))
        let payloadStart = lfhOffset + 30 + nameLen + extraLen
        guard payloadStart >= lfhOffset + 30,
              payloadStart <= archive.count,
              compressedLength <= archive.count - payloadStart else {
            throw TransferError.unsupportedArchive("ZIP compressed payload extends past end of archive.")
        }
        let payloadEnd = payloadStart + compressedLength

        let startIndex = archive.index(archive.startIndex, offsetBy: payloadStart)
        let endIndex = archive.index(archive.startIndex, offsetBy: payloadEnd)
        return Data(archive[startIndex..<endIndex])
    }

    private static func inflateRawDeflate(
        _ compressed: Data,
        expectedUncompressedSize: Int,
        maxUncompressedBytes: Int
    ) throws -> Data {
        if compressed.isEmpty {
            if expectedUncompressedSize == 0 {
                return Data()
            }
            throw TransferError.unsupportedArchive("Empty deflate payload for non-empty ZIP entry.")
        }

        let streamPtr = UnsafeMutablePointer<compression_stream>.allocate(capacity: 1)
        defer { streamPtr.deallocate() }

        guard compression_stream_init(streamPtr, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK else {
            throw TransferError.unsupportedArchive("Unable to initialize raw deflate stream.")
        }
        defer { compression_stream_destroy(streamPtr) }

        let chunkSize = 64 * 1_024
        let dstBuffer = UnsafeMutablePointer<UInt8>.allocate(capacity: chunkSize)
        defer { dstBuffer.deallocate() }

        var output = Data()
        output.reserveCapacity(min(expectedUncompressedSize, 1_024 * 1_024))

        try compressed.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.bindMemory(to: UInt8.self).baseAddress else {
                throw TransferError.unsupportedArchive("Invalid deflate input buffer.")
            }
            streamPtr.pointee.src_ptr = base
            streamPtr.pointee.src_size = rawBuffer.count

            while true {
                streamPtr.pointee.dst_ptr = dstBuffer
                streamPtr.pointee.dst_size = chunkSize

                let status = compression_stream_process(streamPtr, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                let produced = chunkSize - streamPtr.pointee.dst_size

                if produced > 0 {
                    if output.count + produced > maxUncompressedBytes {
                        throw TransferError.fileTooLarge
                    }
                    output.append(dstBuffer, count: produced)
                }

                switch status {
                case COMPRESSION_STATUS_OK:
                    if produced == 0 && streamPtr.pointee.src_size == 0 {
                        throw TransferError.unsupportedArchive("Truncated deflate stream in ZIP archive.")
                    }
                case COMPRESSION_STATUS_END:
                    return
                default:
                    throw TransferError.unsupportedArchive("Corrupt deflate stream in ZIP archive.")
                }
            }
        }

        return output
    }

    private static func normalizePath(_ path: String) -> String {
        var normalized = path
        while normalized.hasPrefix("./") {
            normalized.removeFirst(2)
        }
        return normalized
    }

    private static func readUInt16LE(_ data: Data, at offset: Int) -> UInt16 {
        let i0 = data.index(data.startIndex, offsetBy: offset)
        let i1 = data.index(after: i0)
        return UInt16(data[i0]) | (UInt16(data[i1]) << 8)
    }

    private static func readUInt32LE(_ data: Data, at offset: Int) -> UInt32 {
        let i0 = data.index(data.startIndex, offsetBy: offset)
        let i1 = data.index(i0, offsetBy: 1)
        let i2 = data.index(i0, offsetBy: 2)
        let i3 = data.index(i0, offsetBy: 3)
        return UInt32(data[i0])
            | (UInt32(data[i1]) << 8)
            | (UInt32(data[i2]) << 16)
            | (UInt32(data[i3]) << 24)
    }

    private static func readUInt64LE(_ data: Data, at offset: Int) -> UInt64 {
        let low = UInt64(readUInt32LE(data, at: offset))
        let high = UInt64(readUInt32LE(data, at: offset + 4))
        return low | (high << 32)
    }
}

/// Hardware-accelerated IEEE 802.3 CRC-32 checksum backed by Darwin `zlib.crc32`.
enum CRC32 {
    #if canImport(zlib)
    static func checksum(_ data: Data) -> UInt32 {
        guard !data.isEmpty else { return 0 }
        return data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.bindMemory(to: Bytef.self).baseAddress else {
                return 0
            }
            let maxChunk = Int(Int32.max)
            var crc: uLong = zlib.crc32(0, nil, 0)
            var offset = 0
            while offset < rawBuffer.count {
                let len = min(maxChunk, rawBuffer.count - offset)
                crc = zlib.crc32(crc, base.advanced(by: offset), uInt(len))
                offset += len
            }
            return UInt32(truncatingIfNeeded: crc)
        }
    }
    #else
    private static let table: [UInt32] = (0..<256).map { index in
        var crc = UInt32(index)
        for _ in 0..<8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >>= 1
            }
        }
        return crc
    }

    static func checksum(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in data {
            let lookupIndex = Int((crc ^ UInt32(byte)) & 0xFF)
            crc = (crc >> 8) ^ table[lookupIndex]
        }
        return crc ^ 0xFFFF_FFFF
    }
    #endif
}
