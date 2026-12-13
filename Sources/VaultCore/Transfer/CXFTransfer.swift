import Foundation
import VaultPrimitives

/// Importer for FIDO Alliance / Apple Passwords Credential Exchange Format (CXF v0/v1 JSON).
///
/// Parses `accounts[].collections[]` and `accounts[].items[]` supporting `basic-auth`,
/// `totp`, `passkey`, `note`, `credit-card`, `ssh-key`, and `custom-fields` credentials.
public enum CXFTransfer {
    /// Imports a CXF JSON payload into plaintext folders and ciphers.
    public static func importCXF(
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

        let document: CXFDocument
        do {
            document = try JSONDecoder().decode(CXFDocument.self, from: cleaned)
        } catch {
            throw TransferError.invalidFormat("Unable to decode CXF JSON: \(error.localizedDescription)")
        }

        if let version = document.version, version.major > 1 {
            throw TransferError.invalidFormat("Unsupported CXF major version \(version.major).")
        }

        guard let accounts = document.accounts else {
            throw TransferError.invalidFormat("CXF JSON is missing 'accounts'.")
        }

        var folders: [PlaintextFolder] = []
        var seenFolderIDs: Set<String> = []
        var ciphers: [PlaintextCipher] = []
        var skippedCount = 0
        var warnings: [String] = []

        for account in accounts {
            var itemToFolderID: [String: String] = [:]

            for collection in account.collections ?? [] {
                guard let title = TransferHelpers.nonEmptyTrimmed(collection.title ?? collection.name) else {
                    continue
                }
                let folderID = TransferHelpers.nonEmptyTrimmed(collection.id) ?? UUID().uuidString.lowercased()
                if seenFolderIDs.insert(folderID).inserted {
                    folders.append(PlaintextFolder(id: folderID, name: title))
                }
                for linked in collection.items ?? [] {
                    if let linkedItemID = TransferHelpers.nonEmptyTrimmed(linked.itemID),
                       itemToFolderID[linkedItemID] == nil {
                        itemToFolderID[linkedItemID] = folderID
                    }
                }
            }

            for (itemIndex, item) in (account.items ?? []).enumerated() {
                let itemID = TransferHelpers.nonEmptyTrimmed(item.id)
                let resolvedFolderID =
                    TransferHelpers.nonEmptyTrimmed(item.collectionId)
                    ?? item.collectionIds?.compactMap(TransferHelpers.nonEmptyTrimmed).first
                    ?? itemID.flatMap { itemToFolderID[$0] }

                let mapped = mapItemToCiphers(
                    item,
                    itemIndex: itemIndex,
                    folderID: resolvedFolderID,
                    skippedCount: &skippedCount,
                    warnings: &warnings
                )
                ciphers.append(contentsOf: mapped)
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

    // MARK: - Item Mapping

    private static func mapItemToCiphers(
        _ item: CXFItem,
        itemIndex: Int,
        folderID: String?,
        skippedCount: inout Int,
        warnings: inout [String]
    ) -> [PlaintextCipher] {
        let itemID = TransferHelpers.nonEmptyTrimmed(item.id)
        let creationDate = item.creationAt?.date
        let revisionDate = item.modifiedAt?.date
        let favorite = item.favorite ?? false
        let archivedDate: Date? = (item.archived == true) ? (revisionDate ?? creationDate ?? Date()) : nil

        var allURLs: [String] = []
        var seenURLs: Set<String> = []
        func appendURL(_ raw: String?) {
            if let cleaned = TransferHelpers.nonEmptyTrimmed(raw), seenURLs.insert(cleaned).inserted {
                allURLs.append(cleaned)
            }
        }
        for url in item.scope?.urls ?? [] { appendURL(url) }
        for url in item.urls ?? [] { appendURL(url) }

        var hasLoginCredential = false
        var username: String?
        var password: String?
        var totp: String?
        var passkeys: [PlaintextPasskey] = []
        var noteParts: [String] = []
        var customFields: [PlaintextField] = []
        var card: PlaintextCard?
        var sshKey: PlaintextSshKey?

        if let topLevelNote = TransferHelpers.nonEmpty(item.notes?.text) {
            noteParts.append(topLevelNote)
        }

        for credential in item.credentials ?? [] {
            let type = credential.type.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            switch type {
            case "basic-auth":
                hasLoginCredential = true
                if username == nil {
                    username = TransferHelpers.nonEmpty(credential.userName?.text ?? credential.username?.text)
                }
                if password == nil {
                    password = TransferHelpers.nonEmpty(credential.password?.text)
                }
                for url in credential.urls ?? [] { appendURL(url) }

            case "totp":
                hasLoginCredential = true
                if totp == nil, let formatted = formatTOTPCredential(credential, itemTitle: item.title) {
                    totp = formatted
                }

            case "passkey":
                hasLoginCredential = true
                let mappedPasskey = PlaintextPasskey(
                    credentialID: TransferHelpers.nonEmptyTrimmed(credential.credentialId),
                    keyType: TransferHelpers.nonEmptyTrimmed(credential.keyType) ?? "public-key",
                    keyAlgorithm: TransferHelpers.nonEmptyTrimmed(credential.keyAlgorithm) ?? "ECDSA",
                    keyCurve: TransferHelpers.nonEmptyTrimmed(credential.keyCurve) ?? "P-256",
                    keyValue: TransferHelpers.nonEmpty(credential.key?.text ?? credential.keyValue?.text),
                    rpID: TransferHelpers.nonEmptyTrimmed(credential.rpId),
                    rpName: TransferHelpers.nonEmptyTrimmed(credential.rpName),
                    userHandle: TransferHelpers.nonEmptyTrimmed(credential.userHandle),
                    userName: TransferHelpers.nonEmpty(credential.userName?.text ?? credential.username?.text),
                    userDisplayName: TransferHelpers.nonEmpty(credential.userDisplayName?.text),
                    counter: TransferHelpers.nonEmptyTrimmed(credential.counter) ?? "0",
                    discoverable: TransferHelpers.nonEmptyTrimmed(credential.discoverable) ?? "true",
                    creationDate: credential.creationDate?.date ?? creationDate
                )
                passkeys.append(mappedPasskey)
                if username == nil {
                    username = mappedPasskey.userName
                }

            case "note":
                if let content = TransferHelpers.nonEmpty(credential.content?.text) {
                    noteParts.append(content)
                }

            case "credit-card", "card":
                let (parsedMonth, parsedYear) = parseExpiry(
                    expiryDate: credential.expiryDate?.text,
                    expMonth: credential.expMonth?.text,
                    expYear: credential.expYear?.text
                )
                let brandRaw = TransferHelpers.nonEmptyTrimmed(credential.cardType?.text ?? credential.brand?.text)
                card = PlaintextCard(
                    cardholderName: TransferHelpers.nonEmptyTrimmed(
                        credential.fullName?.text ?? credential.cardholderName?.text
                    ),
                    brand: brandRaw.map(normalizeCardBrand),
                    number: TransferHelpers.nonEmptyTrimmed(credential.number?.text),
                    expMonth: parsedMonth,
                    expYear: parsedYear,
                    code: TransferHelpers.nonEmptyTrimmed(
                        credential.verificationNumber?.text ?? credential.code?.text ?? credential.cvv?.text
                    )
                )

            case "ssh-key":
                sshKey = PlaintextSshKey(
                    privateKey: TransferHelpers.nonEmpty(credential.privateKey?.text),
                    publicKey: TransferHelpers.nonEmptyTrimmed(credential.publicKey?.text),
                    keyFingerprint: TransferHelpers.nonEmptyTrimmed(
                        credential.keyFingerprint?.text ?? credential.fingerprint?.text
                    )
                )

            case "custom-fields":
                for field in credential.fields ?? [] {
                    guard let value = TransferHelpers.nonEmpty(field.value) else { continue }
                    let fieldType: FieldType
                    switch field.fieldType?.lowercased() {
                    case "concealed-string", "password", "hidden":
                        fieldType = .hidden
                    case "boolean", "bool":
                        fieldType = .boolean
                    default:
                        fieldType = .text
                    }
                    let fieldName = TransferHelpers.nonEmptyTrimmed(field.label)
                        ?? TransferHelpers.nonEmptyTrimmed(field.id)
                    customFields.append(PlaintextField(type: fieldType, name: fieldName, value: value))
                }

            default:
                let label = TransferHelpers.nonEmptyTrimmed(item.title) ?? "item #\(itemIndex + 1)"
                warnings.append("Ignored unsupported CXF credential type '\(credential.type)' on '\(label)'.")
            }
        }

        if allURLs.isEmpty, let rpID = passkeys.first?.rpID {
            appendURL("https://\(rpID)")
        }

        let title = TransferHelpers.nonEmptyTrimmed(item.title)
            ?? fallbackTitle(urls: allURLs, username: username, rpID: passkeys.first?.rpID)
        let combinedNotes = noteParts.isEmpty ? nil : noteParts.joined(separator: "\n\n")

        // Prioritize the primary credential class represented by this CXF item.
        if let sshKey {
            guard sshKey.isComplete else {
                skippedCount += 1
                warnings.append(
                    "Skipped incomplete SSH key item '\(title)' (missing private key, public key, or fingerprint)."
                )
                return []
            }
            return [
                PlaintextCipher(
                    id: itemID,
                    type: .sshKey,
                    name: title,
                    notes: combinedNotes,
                    folderID: folderID,
                    favorite: favorite,
                    sshKey: sshKey,
                    fields: customFields,
                    revisionDate: revisionDate,
                    creationDate: creationDate,
                    archivedDate: archivedDate
                ),
            ]
        }

        if let card, !hasLoginCredential {
            return [
                PlaintextCipher(
                    id: itemID,
                    type: .card,
                    name: title,
                    notes: combinedNotes,
                    folderID: folderID,
                    favorite: favorite,
                    card: card,
                    fields: customFields,
                    revisionDate: revisionDate,
                    creationDate: creationDate,
                    archivedDate: archivedDate
                ),
            ]
        }

        if hasLoginCredential {
            let uris = allURLs.map { PlaintextUri(uri: $0) }
            return [
                PlaintextCipher(
                    id: itemID,
                    type: .login,
                    name: title,
                    notes: combinedNotes,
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
                    revisionDate: revisionDate,
                    creationDate: creationDate,
                    archivedDate: archivedDate
                ),
            ]
        }

        if combinedNotes != nil || !customFields.isEmpty {
            return [
                PlaintextCipher(
                    id: itemID,
                    type: .secureNote,
                    name: title,
                    notes: combinedNotes,
                    folderID: folderID,
                    favorite: favorite,
                    secureNote: PlaintextSecureNote(type: .generic),
                    fields: customFields,
                    revisionDate: revisionDate,
                    creationDate: creationDate,
                    archivedDate: archivedDate
                ),
            ]
        }

        skippedCount += 1
        warnings.append("Skipped CXF item '\(title)' with no importable credentials.")
        return []
    }

    // MARK: - Formatting & Normalization Helpers

    private static func formatTOTPCredential(_ cred: CXFCredential, itemTitle: String?) -> String? {
        guard let rawSecret = TransferHelpers.nonEmptyTrimmed(cred.secret?.text) else {
            return nil
        }
        let lowerSecret = rawSecret.lowercased()
        if lowerSecret.hasPrefix("otpauth://") || lowerSecret.hasPrefix("steam://") {
            return rawSecret
        }

        let issuer = TransferHelpers.nonEmptyTrimmed(cred.issuer)
        let account = TransferHelpers.nonEmptyTrimmed(cred.username?.text ?? cred.userName?.text)
            ?? TransferHelpers.nonEmptyTrimmed(itemTitle)
        let algorithm = TransferHelpers.nonEmptyTrimmed(cred.algorithm)?.uppercased() ?? "SHA1"
        let digits = cred.digits ?? 6
        let period = cred.period ?? 30

        var components = URLComponents()
        components.scheme = "otpauth"
        components.host = "totp"
        if let issuer, let account {
            components.path = "/\(issuer):\(account)"
        } else if let account {
            components.path = "/\(account)"
        } else if let issuer {
            components.path = "/\(issuer)"
        } else {
            components.path = "/Account"
        }

        var queryItems = [URLQueryItem(name: "secret", value: rawSecret)]
        if let issuer {
            queryItems.append(URLQueryItem(name: "issuer", value: issuer))
        }
        if algorithm != "SHA1" {
            queryItems.append(URLQueryItem(name: "algorithm", value: algorithm))
        }
        if digits != 6 {
            queryItems.append(URLQueryItem(name: "digits", value: String(digits)))
        }
        if period != 30 {
            queryItems.append(URLQueryItem(name: "period", value: String(period)))
        }
        components.queryItems = queryItems
        return components.string ?? rawSecret
    }

    private static func parseExpiry(
        expiryDate: String?,
        expMonth: String?,
        expYear: String?
    ) -> (month: String?, year: String?) {
        if let m = TransferHelpers.nonEmptyTrimmed(expMonth),
           let y = TransferHelpers.nonEmptyTrimmed(expYear) {
            return (normalizeMonth(m), normalizeYear(y))
        }
        guard let raw = TransferHelpers.nonEmptyTrimmed(expiryDate) else {
            return (TransferHelpers.nonEmptyTrimmed(expMonth), TransferHelpers.nonEmptyTrimmed(expYear))
        }

        // ISO "YYYY-MM" or "YYYY-MM-DD"
        let dashParts = raw.split(separator: "-")
        if dashParts.count >= 2,
           let y = Int(dashParts[0]),
           let m = Int(dashParts[1]),
           y >= 1900, (1...12).contains(m) {
            return (String(m), String(y))
        }

        // "MM/YYYY" or "MM/YY"
        let slashParts = raw.split(separator: "/")
        if slashParts.count == 2,
           let m = Int(slashParts[0].trimmingCharacters(in: .whitespaces)),
           let y = Int(slashParts[1].trimmingCharacters(in: .whitespaces)),
           (1...12).contains(m) {
            let fullYear = y < 100 ? (2000 + y) : y
            return (String(m), String(fullYear))
        }

        // "YYYYMM"
        if raw.count == 6, let intVal = Int(raw) {
            let y = intVal / 100
            let m = intVal % 100
            if y >= 1900, (1...12).contains(m) {
                return (String(m), String(y))
            }
        }

        return (nil, nil)
    }

    private static func normalizeMonth(_ raw: String) -> String {
        if let intVal = Int(raw), (1...12).contains(intVal) {
            return String(intVal)
        }
        return raw
    }

    private static func normalizeYear(_ raw: String) -> String {
        if let intVal = Int(raw) {
            return intVal < 100 ? String(2000 + intVal) : String(intVal)
        }
        return raw
    }

    private static func normalizeCardBrand(_ raw: String) -> String {
        switch raw.lowercased() {
        case "visa": return "Visa"
        case "mc", "mastercard": return "Mastercard"
        case "amex", "american express", "american-express": return "Amex"
        case "discover": return "Discover"
        case "diners", "diners club", "diners-club": return "Diners Club"
        case "jcb": return "JCB"
        case "maestro": return "Maestro"
        case "unionpay": return "UnionPay"
        default: return raw
        }
    }

    private static func fallbackTitle(urls: [String], username: String?, rpID: String?) -> String {
        if let firstURL = urls.first {
            if let host = URL(string: firstURL)?.host, !host.isEmpty {
                return host
            }
            if let host = URL(string: "https://\(firstURL)")?.host, !host.isEmpty {
                return host
            }
            return firstURL
        }
        if let rpID, !rpID.isEmpty {
            return rpID
        }
        if let username = TransferHelpers.nonEmptyTrimmed(username) {
            return username
        }
        return "Untitled"
    }

    // MARK: - CXF JSON DTOs

    private struct CXFDocument: Decodable, Sendable {
        let version: CXFVersion?
        let exporter: String?
        let timestamp: CXFDateValue?
        let accounts: [CXFAccount]?
    }

    private struct CXFVersion: Decodable, Sendable {
        let major: Int
        let minor: Int

        enum CodingKeys: String, CodingKey {
            case major, minor
        }

        init(from decoder: any Decoder) throws {
            if let single = try? decoder.singleValueContainer(),
               let majorInt = try? single.decode(Int.self) {
                self.major = majorInt
                self.minor = 0
                return
            }
            let container = try decoder.container(keyedBy: CodingKeys.self)
            self.major = try container.decodeIfPresent(Int.self, forKey: .major) ?? 0
            self.minor = try container.decodeIfPresent(Int.self, forKey: .minor) ?? 0
        }
    }

    private struct CXFAccount: Decodable, Sendable {
        let id: String?
        let userName: String?
        let email: String?
        let fullName: String?
        let collections: [CXFCollection]?
        let items: [CXFItem]?
    }

    private struct CXFCollection: Decodable, Sendable {
        let id: String?
        let title: String?
        let name: String?
        let items: [CXFLinkedItem]?
    }

    private struct CXFLinkedItem: Decodable, Sendable {
        let itemID: String?

        enum CodingKeys: String, CodingKey {
            case item, id
        }

        init(from decoder: any Decoder) throws {
            if let single = try? decoder.singleValueContainer(),
               let rawID = try? single.decode(String.self) {
                self.itemID = rawID
                return
            }
            let container = try decoder.container(keyedBy: CodingKeys.self)
            self.itemID =
                try container.decodeIfPresent(String.self, forKey: .item)
                ?? container.decodeIfPresent(String.self, forKey: .id)
        }
    }

    private struct CXFItem: Decodable, Sendable {
        let id: String?
        let title: String?
        let subtitle: String?
        let favorite: Bool?
        let archived: Bool?
        let creationAt: CXFDateValue?
        let modifiedAt: CXFDateValue?
        let scope: CXFScope?
        let urls: [String]?
        let collectionId: String?
        let collectionIds: [String]?
        let notes: CXFFieldValue?
        let credentials: [CXFCredential]?
    }

    private struct CXFScope: Decodable, Sendable {
        let urls: [String]?
    }

    private struct CXFFieldValue: Decodable, Sendable {
        let text: String?

        enum CodingKeys: String, CodingKey {
            case value
        }

        init(from decoder: any Decoder) throws {
            if let single = try? decoder.singleValueContainer(),
               let stringValue = try? single.decode(String.self) {
                self.text = stringValue
                return
            }
            let container = try decoder.container(keyedBy: CodingKeys.self)
            self.text = try container.decodeIfPresent(String.self, forKey: .value)
        }
    }

    private struct CXFDateValue: Decodable, Sendable {
        let date: Date?

        init(from decoder: any Decoder) throws {
            let single = try decoder.singleValueContainer()
            if let timestamp = try? single.decode(Double.self) {
                self.date = Date(timeIntervalSince1970: timestamp)
            } else if let isoString = try? single.decode(String.self) {
                self.date = BitwardenJSON.parseISO8601Date(isoString)
            } else {
                self.date = nil
            }
        }
    }

    private struct CXFCustomField: Decodable, Sendable {
        let id: String?
        let fieldType: String?
        let label: String?
        let value: String?
    }

    private struct CXFCredential: Decodable, Sendable {
        let type: String
        // basic-auth
        let userName: CXFFieldValue?
        let username: CXFFieldValue?
        let password: CXFFieldValue?
        let urls: [String]?
        // totp
        let secret: CXFFieldValue?
        let period: Int?
        let digits: Int?
        let algorithm: String?
        let issuer: String?
        // passkey
        let credentialId: String?
        let rpId: String?
        let rpName: String?
        let userHandle: String?
        let userDisplayName: CXFFieldValue?
        let key: CXFFieldValue?
        let keyValue: CXFFieldValue?
        let keyType: String?
        let keyAlgorithm: String?
        let keyCurve: String?
        let counter: String?
        let discoverable: String?
        let creationDate: CXFDateValue?
        // note
        let content: CXFFieldValue?
        // credit-card
        let number: CXFFieldValue?
        let fullName: CXFFieldValue?
        let cardholderName: CXFFieldValue?
        let cardType: CXFFieldValue?
        let brand: CXFFieldValue?
        let verificationNumber: CXFFieldValue?
        let code: CXFFieldValue?
        let cvv: CXFFieldValue?
        let expiryDate: CXFFieldValue?
        let expMonth: CXFFieldValue?
        let expYear: CXFFieldValue?
        // ssh-key
        let privateKey: CXFFieldValue?
        let publicKey: CXFFieldValue?
        let keyFingerprint: CXFFieldValue?
        let fingerprint: CXFFieldValue?
        // custom-fields
        let fields: [CXFCustomField]?

        enum CodingKeys: String, CodingKey {
            case type
            case userName, username, password, urls
            case secret, period, digits, algorithm, issuer
            case credentialId, rpId, rpName, userHandle, userDisplayName
            case key, keyValue, keyType, keyAlgorithm, keyCurve, counter, discoverable, creationDate
            case content
            case number, fullName, cardholderName, cardType, brand, verificationNumber, code, cvv
            case expiryDate, expMonth, expYear
            case privateKey, publicKey, keyFingerprint, fingerprint
            case fields
        }

        init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.type = try c.decode(String.self, forKey: .type)
            self.userName = try c.decodeIfPresent(CXFFieldValue.self, forKey: .userName)
            self.username = try c.decodeIfPresent(CXFFieldValue.self, forKey: .username)
            self.password = try c.decodeIfPresent(CXFFieldValue.self, forKey: .password)
            self.urls = try c.decodeIfPresent([String].self, forKey: .urls)
            self.secret = try c.decodeIfPresent(CXFFieldValue.self, forKey: .secret)
            self.period = try c.decodeIfPresent(Int.self, forKey: .period)
            self.digits = try c.decodeIfPresent(Int.self, forKey: .digits)
            self.algorithm = try c.decodeIfPresent(String.self, forKey: .algorithm)
            self.issuer = try c.decodeIfPresent(String.self, forKey: .issuer)
            self.credentialId = try c.decodeIfPresent(String.self, forKey: .credentialId)
            self.rpId = try c.decodeIfPresent(String.self, forKey: .rpId)
            self.rpName = try c.decodeIfPresent(String.self, forKey: .rpName)
            self.userHandle = try c.decodeIfPresent(String.self, forKey: .userHandle)
            self.userDisplayName = try c.decodeIfPresent(CXFFieldValue.self, forKey: .userDisplayName)
            self.key = try c.decodeIfPresent(CXFFieldValue.self, forKey: .key)
            self.keyValue = try c.decodeIfPresent(CXFFieldValue.self, forKey: .keyValue)
            self.keyType = try c.decodeIfPresent(String.self, forKey: .keyType)
            self.keyAlgorithm = try c.decodeIfPresent(String.self, forKey: .keyAlgorithm)
            self.keyCurve = try c.decodeIfPresent(String.self, forKey: .keyCurve)
            self.creationDate = try c.decodeIfPresent(CXFDateValue.self, forKey: .creationDate)
            self.content = try c.decodeIfPresent(CXFFieldValue.self, forKey: .content)
            self.number = try c.decodeIfPresent(CXFFieldValue.self, forKey: .number)
            self.fullName = try c.decodeIfPresent(CXFFieldValue.self, forKey: .fullName)
            self.cardholderName = try c.decodeIfPresent(CXFFieldValue.self, forKey: .cardholderName)
            self.cardType = try c.decodeIfPresent(CXFFieldValue.self, forKey: .cardType)
            self.brand = try c.decodeIfPresent(CXFFieldValue.self, forKey: .brand)
            self.verificationNumber = try c.decodeIfPresent(CXFFieldValue.self, forKey: .verificationNumber)
            self.code = try c.decodeIfPresent(CXFFieldValue.self, forKey: .code)
            self.cvv = try c.decodeIfPresent(CXFFieldValue.self, forKey: .cvv)
            self.expiryDate = try c.decodeIfPresent(CXFFieldValue.self, forKey: .expiryDate)
            self.expMonth = try c.decodeIfPresent(CXFFieldValue.self, forKey: .expMonth)
            self.expYear = try c.decodeIfPresent(CXFFieldValue.self, forKey: .expYear)
            self.privateKey = try c.decodeIfPresent(CXFFieldValue.self, forKey: .privateKey)
            self.publicKey = try c.decodeIfPresent(CXFFieldValue.self, forKey: .publicKey)
            self.keyFingerprint = try c.decodeIfPresent(CXFFieldValue.self, forKey: .keyFingerprint)
            self.fingerprint = try c.decodeIfPresent(CXFFieldValue.self, forKey: .fingerprint)
            self.fields = try c.decodeIfPresent([CXFCustomField].self, forKey: .fields)

            if let value = try? c.decodeIfPresent(String.self, forKey: .counter) {
                self.counter = value
            } else if let intValue = try? c.decodeIfPresent(Int64.self, forKey: .counter) {
                self.counter = String(intValue)
            } else {
                self.counter = nil
            }

            if let value = try? c.decodeIfPresent(String.self, forKey: .discoverable) {
                self.discoverable = value
            } else if let boolValue = try? c.decodeIfPresent(Bool.self, forKey: .discoverable) {
                self.discoverable = boolValue ? "true" : "false"
            } else {
                self.discoverable = nil
            }
        }
    }
}
