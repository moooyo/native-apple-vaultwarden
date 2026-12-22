import Foundation

// MARK: - Import / Export Types

public enum VaultImportSource: String, Codable, Sendable, Equatable, Hashable, CaseIterable, Identifiable {
    case bitwardenJSON
    case bitwardenCSV
    case applePasswordsCSV
    case chromeEdgeCSV
    case onePassword1PUX

    public var id: String { rawValue }
}

public enum VaultExportFormat: String, Codable, Sendable, Equatable, Hashable, CaseIterable, Identifiable {
    case json
    case encryptedJSON
    case csv

    public var id: String { rawValue }

    public var fileExtension: String {
        switch self {
        case .json, .encryptedJSON: return "json"
        case .csv: return "csv"
        }
    }
}

public struct ParsedVaultImport: Sendable, Equatable {
    public struct ParsedItem: Sendable, Equatable {
        public let cipher: PlaintextCipher
        public let sourceFolderName: String?

        public init(cipher: PlaintextCipher, sourceFolderName: String? = nil) {
            self.cipher = cipher
            self.sourceFolderName = sourceFolderName
        }
    }

    public let folderNames: [String]
    public let items: [ParsedItem]

    public init(folderNames: [String] = [], items: [ParsedItem] = []) {
        self.folderNames = folderNames
        self.items = items
    }
}

public enum VaultImportError: Error, LocalizedError, Sendable, Equatable {
    case invalidUTF8
    case invalidFormat(String)
    case emptyImport

    public var errorDescription: String? {
        switch self {
        case .invalidUTF8: return "The selected file is not valid UTF-8 text."
        case .invalidFormat(let detail): return detail
        case .emptyImport: return "No importable items were found in the selected file."
        }
    }
}

/// Wire request body for `POST /api/ciphers/import`.
public struct ImportCiphersRequest: Encodable, Sendable, Equatable {
    public struct FolderRelationship: Encodable, Sendable, Equatable {
        public let key: Int
        public let value: Int

        public init(key: Int, value: Int) {
            self.key = key
            self.value = value
        }
    }

    public let folders: [FolderRequest]
    public let ciphers: [CipherRequest]
    public let folderRelationships: [FolderRelationship]

    public init(
        folders: [FolderRequest],
        ciphers: [CipherRequest],
        folderRelationships: [FolderRelationship]
    ) {
        self.folders = folders
        self.ciphers = ciphers
        self.folderRelationships = folderRelationships
    }
}

// MARK: - Zero-I/O Importers

public enum VaultImporter {
    /// Maximum supported import payload size (100 MiB) to guard against accidental OOM on huge files.
    public static let maxImportBytes = 100 * 1024 * 1024

    public static func parse(data: Data, source: VaultImportSource) throws -> ParsedVaultImport {
        guard data.count <= maxImportBytes else {
            throw VaultImportError.invalidFormat("Import file exceeds the maximum supported size (100 MB).")
        }
        switch source {
        case .bitwardenJSON:
            return try parseBitwardenJSON(data)
        case .bitwardenCSV:
            return try parseBitwardenCSV(data)
        case .applePasswordsCSV:
            return try parseApplePasswordsCSV(data)
        case .chromeEdgeCSV:
            return try parseChromeCSV(data)
        case .onePassword1PUX:
            return try parseOnePasswordExportJSON(data)
        }
    }

    // MARK: Bitwarden JSON

    private struct BWJSONRoot: Decodable {
        let encrypted: Bool?
        let folders: [BWJSONFolder]?
        let items: [BWJSONItem]?
    }

    private struct BWJSONFolder: Decodable {
        let id: String?
        let name: String
    }

    private struct BWJSONURI: Decodable {
        let uri: String?
        let match: Int?
    }

    private struct BWJSONFido2Credential: Decodable {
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
        let creationDate: String?
    }

    private struct BWJSONPasswordHistory: Decodable {
        let password: String?
        let lastUsedDate: String?
    }

    private struct BWJSONLogin: Decodable {
        let username: String?
        let password: String?
        let totp: String?
        let uris: [BWJSONURI]?
        let fido2Credentials: [BWJSONFido2Credential]?
    }

    private struct BWJSONCard: Decodable {
        let cardholderName: String?
        let brand: String?
        let number: String?
        let expMonth: String?
        let expYear: String?
        let code: String?
    }

    private struct BWJSONIdentity: Decodable {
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

    private struct BWJSONSshKey: Decodable {
        let privateKey: String?
        let publicKey: String?
        let keyFingerprint: String?
    }

    private struct BWJSONField: Decodable {
        let name: String?
        let value: String?
        let type: Int?
        let linkedId: Int?
    }

    private struct BWJSONItem: Decodable {
        let type: Int
        let folderId: String?
        let name: String
        let notes: String?
        let favorite: Bool?
        let reprompt: Int?
        let login: BWJSONLogin?
        let card: BWJSONCard?
        let identity: BWJSONIdentity?
        let sshKey: BWJSONSshKey?
        let fields: [BWJSONField]?
        let passwordHistory: [BWJSONPasswordHistory]?
    }

    private static func parseBitwardenJSON(_ data: Data) throws -> ParsedVaultImport {
        let root: BWJSONRoot
        do {
            root = try JSONDecoder().decode(BWJSONRoot.self, from: data)
        } catch {
            throw VaultImportError.invalidFormat("Invalid Bitwarden JSON file.")
        }
        if root.encrypted == true {
            throw VaultImportError.invalidFormat("Encrypted Bitwarden JSON files are not supported for import.")
        }

        var folderNamesByID: [String: String] = [:]
        var orderedFolders: [String] = []
        var seenFolders: Set<String> = []
        for f in root.folders ?? [] {
            let trimmed = f.name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            if let id = f.id { folderNamesByID[id] = trimmed }
            if seenFolders.insert(trimmed).inserted { orderedFolders.append(trimmed) }
        }

        var parsedItems: [ParsedVaultImport.ParsedItem] = []
        for item in root.items ?? [] {
            let name = item.name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty else { continue }
            let cipherType = CipherType(rawValue: item.type) ?? .secureNote
            let body: CipherBody
            switch cipherType {
            case .login:
                let uris = (item.login?.uris ?? []).compactMap { entry -> PlaintextUri? in
                    guard let raw = entry.uri?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else { return nil }
                    return PlaintextUri(uri: raw, match: entry.match.flatMap(UriMatchType.init(rawValue:)))
                }
                let passkeys = (item.login?.fido2Credentials ?? []).map { pk in
                    PlaintextPasskey(
                        credentialID: pk.credentialId,
                        keyType: pk.keyType,
                        keyAlgorithm: pk.keyAlgorithm,
                        keyCurve: pk.keyCurve,
                        keyValue: pk.keyValue,
                        rpID: pk.rpId,
                        rpName: pk.rpName,
                        userHandle: pk.userHandle,
                        userName: pk.userName,
                        userDisplayName: pk.userDisplayName,
                        counter: pk.counter,
                        discoverable: pk.discoverable,
                        creationDate: pk.creationDate.flatMap(BitwardenJSON.parseISO8601Date)
                    )
                }
                body = .login(PlaintextLogin(
                    username: item.login?.username,
                    password: item.login?.password,
                    totp: item.login?.totp,
                    uris: uris,
                    passkeys: passkeys
                ))
            case .secureNote:
                body = .secureNote(PlaintextSecureNote(type: .generic))
            case .card:
                body = .card(PlaintextCard(
                    cardholderName: item.card?.cardholderName,
                    brand: item.card?.brand,
                    number: item.card?.number,
                    expMonth: item.card?.expMonth,
                    expYear: item.card?.expYear,
                    code: item.card?.code
                ))
            case .identity:
                body = .identity(PlaintextIdentity(
                    title: item.identity?.title,
                    firstName: item.identity?.firstName,
                    middleName: item.identity?.middleName,
                    lastName: item.identity?.lastName,
                    address1: item.identity?.address1,
                    address2: item.identity?.address2,
                    address3: item.identity?.address3,
                    city: item.identity?.city,
                    state: item.identity?.state,
                    postalCode: item.identity?.postalCode,
                    country: item.identity?.country,
                    company: item.identity?.company,
                    email: item.identity?.email,
                    phone: item.identity?.phone,
                    ssn: item.identity?.ssn,
                    username: item.identity?.username,
                    passportNumber: item.identity?.passportNumber,
                    licenseNumber: item.identity?.licenseNumber
                ))
            case .sshKey:
                body = .sshKey(PlaintextSshKey(
                    privateKey: item.sshKey?.privateKey,
                    publicKey: item.sshKey?.publicKey,
                    keyFingerprint: item.sshKey?.keyFingerprint
                ))
            }

            let fields = (item.fields ?? []).map {
                PlaintextField(
                    type: $0.type.flatMap(FieldType.init(rawValue:)) ?? .text,
                    name: $0.name,
                    value: $0.value,
                    linkedID: $0.linkedId
                )
            }
            let history = (item.passwordHistory ?? []).compactMap { entry -> PlaintextPasswordHistory? in
                guard let pw = entry.password, !pw.isEmpty,
                      let dateStr = entry.lastUsedDate,
                      let date = BitwardenJSON.parseISO8601Date(dateStr) else { return nil }
                return PlaintextPasswordHistory(password: pw, lastUsedDate: date)
            }
            let cipher = PlaintextCipher(
                body: body,
                name: name,
                notes: item.notes,
                favorite: item.favorite ?? false,
                reprompt: item.reprompt ?? 0,
                fields: fields,
                passwordHistory: history
            )
            let folderName = item.folderId.flatMap { folderNamesByID[$0] }
            parsedItems.append(.init(cipher: cipher, sourceFolderName: folderName))
        }

        guard !parsedItems.isEmpty else { throw VaultImportError.emptyImport }
        return ParsedVaultImport(folderNames: orderedFolders, items: parsedItems)
    }

    // MARK: Bitwarden CSV

    private static func parseBitwardenCSV(_ data: Data) throws -> ParsedVaultImport {
        let rows = try parseCSVTable(data)
        var folders: [String] = []
        var seenFolders: Set<String> = []
        var items: [ParsedVaultImport.ParsedItem] = []

        for row in rows {
            let name = row.value(for: ["name"]) ?? ""
            guard !name.isEmpty else { continue }
            let typeRaw = (row.value(for: ["type"]) ?? "login").lowercased()
            let folder = row.value(for: ["folder"])
            if let folder, !folder.isEmpty, seenFolders.insert(folder).inserted {
                folders.append(folder)
            }
            let favorite = (row.value(for: ["favorite"]) ?? "").lowercased() == "1"
                || (row.value(for: ["favorite"]) ?? "").lowercased() == "true"
            let reprompt = Int(row.value(for: ["reprompt"]) ?? "") ?? 0
            let notes = row.rawValue(for: ["notes"])
            let fields = parseBitwardenCSVFields(row.rawValue(for: ["fields"]))

            let body: CipherBody
            if typeRaw == "note" || typeRaw == "securenote" {
                body = .secureNote(PlaintextSecureNote())
            } else {
                let rawURIs = (row.value(for: ["login_uri"]) ?? "")
                    .split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                    .map { PlaintextUri(uri: $0) }
                body = .login(PlaintextLogin(
                    username: row.value(for: ["login_username"]),
                    password: row.rawValue(for: ["login_password"]),
                    totp: row.value(for: ["login_totp"]),
                    uris: rawURIs
                ))
            }

            let cipher = PlaintextCipher(
                body: body,
                name: name,
                notes: notes,
                favorite: favorite,
                reprompt: reprompt,
                fields: fields
            )
            items.append(.init(cipher: cipher, sourceFolderName: folder))
        }

        guard !items.isEmpty else { throw VaultImportError.emptyImport }
        return ParsedVaultImport(folderNames: folders, items: items)
    }

    private static func parseBitwardenCSVFields(_ raw: String?) -> [PlaintextField] {
        guard let raw, !raw.isEmpty else { return [] }
        var result: [PlaintextField] = []
        raw.enumerateLines { line, _ in
            guard !line.isEmpty, let colon = line.firstIndex(of: ":") else { return }
            let name = String(line[..<colon])
            guard !name.isEmpty else { return }
            var valueStart = line.index(after: colon)
            if valueStart < line.endIndex, line[valueStart] == " " {
                valueStart = line.index(after: valueStart)
            }
            let value = String(line[valueStart...])
            result.append(PlaintextField(type: .text, name: name, value: value))
        }
        return result
    }

    // MARK: Apple Passwords CSV

    private static func parseApplePasswordsCSV(_ data: Data) throws -> ParsedVaultImport {
        let rows = try parseCSVTable(data)
        var items: [ParsedVaultImport.ParsedItem] = []

        for row in rows {
            let url = row.value(for: ["url", "website"])
            let title = row.value(for: ["title", "name"])
                ?? url.flatMap { DomainNormalizer.normalizeURI($0)?.host }
                ?? ""
            guard !title.isEmpty else { continue }
            let uris = url.map { [PlaintextUri(uri: $0)] } ?? []
            let login = PlaintextLogin(
                username: row.value(for: ["username", "user name"]),
                password: row.rawValue(for: ["password"]),
                totp: row.value(for: ["otpauth", "otp"]),
                uris: uris
            )
            items.append(.init(
                cipher: PlaintextCipher(
                    body: .login(login),
                    name: title,
                    notes: row.rawValue(for: ["notes", "note"])
                ),
                sourceFolderName: nil
            ))
        }

        guard !items.isEmpty else { throw VaultImportError.emptyImport }
        return ParsedVaultImport(folderNames: [], items: items)
    }

    // MARK: Chrome / Edge CSV

    private static func parseChromeCSV(_ data: Data) throws -> ParsedVaultImport {
        let rows = try parseCSVTable(data)
        var items: [ParsedVaultImport.ParsedItem] = []

        for row in rows {
            let url = row.value(for: ["url", "origin_url"])
            let name = row.value(for: ["name", "title"])
                ?? url.flatMap { DomainNormalizer.normalizeURI($0)?.host }
                ?? ""
            guard !name.isEmpty else { continue }
            let uris = url.map { [PlaintextUri(uri: $0)] } ?? []
            let login = PlaintextLogin(
                username: row.value(for: ["username"]),
                password: row.rawValue(for: ["password"]),
                uris: uris
            )
            items.append(.init(
                cipher: PlaintextCipher(
                    body: .login(login),
                    name: name,
                    notes: row.rawValue(for: ["note", "notes"])
                ),
                sourceFolderName: nil
            ))
        }

        guard !items.isEmpty else { throw VaultImportError.emptyImport }
        return ParsedVaultImport(folderNames: [], items: items)
    }

    // MARK: 1Password 1PUX (`export.data` JSON)

    private struct PUXRoot: Decodable {
        let accounts: [PUXAccount]?
    }

    private struct PUXAccount: Decodable {
        let vaults: [PUXVault]?
    }

    private struct PUXVault: Decodable {
        struct Attrs: Decodable { let name: String? }
        let attrs: Attrs?
        let items: [PUXItem]?
    }

    private struct PUXItem: Decodable {
        let categoryUuid: String?
        let favIndex: Int?
        let overview: PUXOverview?
        let details: PUXDetails?
    }

    private struct PUXOverview: Decodable {
        struct URLItem: Decodable { let url: String? }
        let title: String?
        let url: String?
        let urls: [URLItem]?
    }

    private struct PUXDetails: Decodable {
        struct LoginField: Decodable {
            let value: String?
            let designation: String?
        }
        struct Section: Decodable {
            struct Field: Decodable {
                let title: String?
                let id: String?
                let value: PUXFieldValue?
            }
            let title: String?
            let fields: [Field]?
        }
        let loginFields: [LoginField]?
        let notesPlain: String?
        let sections: [Section]?
    }

    private struct PUXFieldValue: Decodable {
        let string: String?
        let totp: String?
        let concealed: String?
        let email: String?
        let phone: String?
        let url: String?
        let creditCardNumber: String?
        let creditCardType: String?
        let monthYear: Int?
        let address: PUXAddress?
        let sshKey: PUXSSHKey?

        struct PUXAddress: Decodable {
            let street: String?
            let city: String?
            let state: String?
            let zip: String?
            let country: String?
        }

        struct PUXSSHKey: Decodable {
            let privateKey: String?
            let publicKey: String?
            let fingerprint: String?
        }

        var firstText: String? {
            string ?? concealed ?? email ?? phone ?? url ?? creditCardNumber ?? creditCardType ?? totp
        }

        var isConcealed: Bool {
            concealed != nil
        }
    }

    private static func parseOnePasswordExportJSON(_ data: Data) throws -> ParsedVaultImport {
        let root: PUXRoot
        do {
            root = try JSONDecoder().decode(PUXRoot.self, from: data)
        } catch {
            throw VaultImportError.invalidFormat("Invalid 1Password 1PUX export data.")
        }

        var folders: [String] = []
        var seenFolders: Set<String> = []
        var items: [ParsedVaultImport.ParsedItem] = []

        func nonEmpty(_ s: String?) -> String? {
            guard let s, !s.isEmpty else { return nil }
            return s
        }

        func fieldText(in fields: [PUXDetails.Section.Field], ids: [String]) -> String? {
            for id in ids {
                if let val = nonEmpty(fields.first(where: { $0.id == id })?.value?.firstText) {
                    return val
                }
            }
            return nil
        }

        func collectCustomFields(
            from fields: [PUXDetails.Section.Field],
            excludingIDs: Set<String>,
            excludingPredicate: (PUXDetails.Section.Field) -> Bool = { _ in false }
        ) -> [PlaintextField] {
            var out: [PlaintextField] = []
            for f in fields {
                if let id = f.id, excludingIDs.contains(id) { continue }
                if excludingPredicate(f) { continue }
                guard let val = nonEmpty(f.value?.firstText) else { continue }
                let label = nonEmpty(f.title?.trimmingCharacters(in: .whitespacesAndNewlines))
                    ?? nonEmpty(f.id?.trimmingCharacters(in: .whitespacesAndNewlines))
                guard let label else { continue }
                let isHidden = f.value?.isConcealed == true || f.id == "pin"
                out.append(PlaintextField(type: isHidden ? .hidden : .text, name: label, value: val))
            }
            return out
        }

        for account in root.accounts ?? [] {
            for vault in account.vaults ?? [] {
                let folderName = vault.attrs?.name?.trimmingCharacters(in: .whitespacesAndNewlines)
                let cleanFolder = (folderName?.isEmpty == false && folderName != "Personal" && folderName != "Private") ? folderName : nil
                if let cleanFolder, seenFolders.insert(cleanFolder).inserted {
                    folders.append(cleanFolder)
                }

                for item in vault.items ?? [] {
                    let title = item.overview?.title?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    guard !title.isEmpty else { continue }
                    let favorite = (item.favIndex ?? 0) > 0
                    let category = item.categoryUuid ?? ""
                    let sections = item.details?.sections ?? []
                    let allFields = sections.flatMap { $0.fields ?? [] }

                    let body: CipherBody
                    var notes = item.details?.notesPlain
                    var customFields: [PlaintextField] = []

                    switch category {
                    case "001": // Login
                        let username = item.details?.loginFields?.first(where: { $0.designation == "username" })?.value
                        let password = item.details?.loginFields?.first(where: { $0.designation == "password" })?.value
                        let totpIndex = allFields.firstIndex(where: { $0.value?.totp != nil })
                        let totp = totpIndex.flatMap { allFields[$0].value?.totp }
                        var rawURIs: [String] = []
                        if let primary = item.overview?.url, !primary.isEmpty { rawURIs.append(primary) }
                        for u in item.overview?.urls ?? [] {
                            if let raw = u.url, !raw.isEmpty, !rawURIs.contains(raw) { rawURIs.append(raw) }
                        }
                        body = .login(PlaintextLogin(
                            username: username,
                            password: password,
                            totp: totp,
                            uris: rawURIs.map { PlaintextUri(uri: $0) }
                        ))
                        customFields = collectCustomFields(from: allFields, excludingIDs: []) { field in
                            field.value?.totp != nil
                        }

                    case "002": // Credit Card
                        let number = allFields.compactMap { $0.value?.creditCardNumber }.first
                        let holder = fieldText(in: allFields, ids: ["cardholder"])
                        let cvv = fieldText(in: allFields, ids: ["cvv"])
                        let brand = nonEmpty(allFields.first(where: { $0.id == "type" })?.value?.creditCardType)
                            ?? nonEmpty(allFields.compactMap { $0.value?.creditCardType }.first)
                            ?? fieldText(in: allFields, ids: ["type"])
                        var expMonth: String?
                        var expYear: String?
                        if let my = allFields.first(where: { $0.id == "expiry" })?.value?.monthYear, my > 0 {
                            let year = my / 100
                            let month = my % 100
                            if year > 0, (1...12).contains(month) {
                                expYear = String(year)
                                expMonth = String(format: "%02d", month)
                            }
                        }
                        body = .card(PlaintextCard(
                            cardholderName: holder,
                            brand: brand,
                            number: number,
                            expMonth: expMonth,
                            expYear: expYear,
                            code: cvv
                        ))
                        customFields = collectCustomFields(
                            from: allFields,
                            excludingIDs: ["cardholder", "cvv", "type", "expiry", "ccnum"]
                        ) { field in
                            field.value?.creditCardNumber != nil || field.value?.creditCardType != nil
                        }

                    case "004": // Identity
                        let addr = allFields.compactMap { $0.value?.address }.first
                        let streetLines = addr?.street?
                            .split(whereSeparator: \.isNewline)
                            .map { String($0).trimmingCharacters(in: .whitespaces) }
                            .filter { !$0.isEmpty } ?? []
                        let address1 = fieldText(in: allFields, ids: ["address1"]) ?? streetLines.first
                        let address2 = fieldText(in: allFields, ids: ["address2"]) ?? (streetLines.count > 1 ? streetLines[1] : nil)
                        let address3 = fieldText(in: allFields, ids: ["address3"]) ?? (streetLines.count > 2 ? streetLines[2...].joined(separator: ", ") : nil)
                        let city = fieldText(in: allFields, ids: ["city"]) ?? nonEmpty(addr?.city)
                        let state = fieldText(in: allFields, ids: ["state"]) ?? nonEmpty(addr?.state)
                        let postalCode = fieldText(in: allFields, ids: ["postalCode", "zip"]) ?? nonEmpty(addr?.zip)
                        let country = fieldText(in: allFields, ids: ["country"]) ?? nonEmpty(addr?.country)

                        body = .identity(PlaintextIdentity(
                            title: fieldText(in: allFields, ids: ["title", "salutation"]),
                            firstName: fieldText(in: allFields, ids: ["firstname"]),
                            middleName: fieldText(in: allFields, ids: ["middlename", "initial"]),
                            lastName: fieldText(in: allFields, ids: ["lastname"]),
                            address1: address1,
                            address2: address2,
                            address3: address3,
                            city: city,
                            state: state,
                            postalCode: postalCode,
                            country: country,
                            company: fieldText(in: allFields, ids: ["company"]),
                            email: fieldText(in: allFields, ids: ["email"]),
                            phone: fieldText(in: allFields, ids: ["defphone", "homephone", "cellphone", "busphone"]),
                            ssn: fieldText(in: allFields, ids: ["ssn", "socialSecurityNumber"]),
                            username: fieldText(in: allFields, ids: ["username"]),
                            passportNumber: fieldText(in: allFields, ids: ["passport", "passportNumber"]),
                            licenseNumber: fieldText(in: allFields, ids: ["driverlicense", "licenseNumber"])
                        ))
                        let consumedIdentityIDs: Set<String> = [
                            "title", "salutation", "firstname", "middlename", "initial", "lastname",
                            "address", "address1", "address2", "address3", "city", "state", "postalCode", "zip", "country",
                            "company", "email", "defphone", "homephone", "cellphone", "busphone",
                            "ssn", "socialSecurityNumber", "username",
                            "passport", "passportNumber", "driverlicense", "licenseNumber",
                        ]
                        customFields = collectCustomFields(from: allFields, excludingIDs: consumedIdentityIDs) { field in
                            field.value?.address != nil
                        }

                    case "114": // SSH Key
                        let ssh = allFields.compactMap { $0.value?.sshKey }.first
                        body = .sshKey(PlaintextSshKey(
                            privateKey: ssh?.privateKey,
                            publicKey: ssh?.publicKey,
                            keyFingerprint: ssh?.fingerprint
                        ))
                        customFields = collectCustomFields(from: allFields, excludingIDs: []) { field in
                            field.value?.sshKey != nil
                        }

                    default: // Secure Note & all other categories convert to Secure Note
                        var noteLines: [String] = []
                        if let existing = notes, !existing.isEmpty { noteLines.append(existing) }
                        for f in allFields {
                            if let label = f.title, let val = f.value?.firstText, !val.isEmpty {
                                noteLines.append("\(label): \(val)")
                            }
                        }
                        notes = noteLines.isEmpty ? nil : noteLines.joined(separator: "\n")
                        body = .secureNote(PlaintextSecureNote())
                    }

                    items.append(.init(
                        cipher: PlaintextCipher(
                            body: body,
                            name: title,
                            notes: notes,
                            favorite: favorite,
                            fields: customFields
                        ),
                        sourceFolderName: cleanFolder
                    ))
                }
            }
        }

        guard !items.isEmpty else { throw VaultImportError.emptyImport }
        return ParsedVaultImport(folderNames: folders, items: items)
    }

    // MARK: RFC 4180 CSV Table Parser

    private struct CSVRow {
        let headerIndex: [String: Int]
        let columns: [String]

        func value(for keys: [String]) -> String? {
            for key in keys {
                if let idx = headerIndex[key], idx < columns.count {
                    let trimmed = columns[idx].trimmingCharacters(in: .whitespacesAndNewlines)
                    if !trimmed.isEmpty { return trimmed }
                }
            }
            return nil
        }

        /// Returns the first non-empty column value verbatim without stripping leading/trailing whitespace.
        func rawValue(for keys: [String]) -> String? {
            for key in keys {
                if let idx = headerIndex[key], idx < columns.count {
                    let raw = columns[idx]
                    if !raw.isEmpty { return raw }
                }
            }
            return nil
        }
    }

    private struct CSVTable: Sequence {
        let headerIndex: [String: Int]
        let rows: [[String]]

        func makeIterator() -> Iterator {
            Iterator(headerIndex: headerIndex, rows: rows)
        }

        struct Iterator: IteratorProtocol {
            let headerIndex: [String: Int]
            let rows: [[String]]
            var index = 0

            mutating func next() -> CSVRow? {
                while index < rows.count {
                    let cols = rows[index]
                    index += 1
                    if cols.allSatisfy({ $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }) {
                        continue
                    }
                    return CSVRow(headerIndex: headerIndex, columns: cols)
                }
                return nil
            }
        }
    }

    private static func parseCSVTable(_ data: Data) throws -> CSVTable {
        guard var text = String(data: data, encoding: .utf8) else {
            throw VaultImportError.invalidUTF8
        }
        if text.hasPrefix("\u{FEFF}") { text.removeFirst() }
        let matrix = parseCSVRecords(text)
        guard let header = matrix.first, !header.isEmpty else {
            throw VaultImportError.emptyImport
        }
        var headerIndex: [String: Int] = [:]
        headerIndex.reserveCapacity(header.count)
        for (idx, col) in header.enumerated() {
            let normalized = col.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            // Preserve first occurrence on duplicate header names.
            if !normalized.isEmpty, headerIndex[normalized] == nil {
                headerIndex[normalized] = idx
            }
        }
        return CSVTable(headerIndex: headerIndex, rows: Array(matrix.dropFirst()))
    }

    /// Parses RFC 4180 CSV records directly over UTF-8 bytes so CRLF pairs and quotes followed
    /// by combining Unicode marks are handled accurately without `Character` grapheme merging.
    static func parseCSVRecords(_ text: String) -> [[String]] {
        var copy = text
        return copy.withUTF8 { utf8 in
            var records: [[String]] = []
            var row: [String] = []
            var fieldBytes: [UInt8] = []
            var inQuotes = false
            let count = utf8.count
            var i = 0

            while i < count {
                let byte = utf8[i]
                if inQuotes {
                    if byte == 0x22 { // '"'
                        if i + 1 < count && utf8[i + 1] == 0x22 {
                            fieldBytes.append(0x22)
                            i += 2
                        } else {
                            inQuotes = false
                            i += 1
                        }
                    } else {
                        fieldBytes.append(byte)
                        i += 1
                    }
                } else {
                    switch byte {
                    case 0x22: // '"'
                        if fieldBytes.isEmpty {
                            inQuotes = true
                        } else {
                            fieldBytes.append(byte)
                        }
                        i += 1
                    case 0x2C: // ','
                        row.append(String(decoding: fieldBytes, as: UTF8.self))
                        fieldBytes.removeAll(keepingCapacity: true)
                        i += 1
                    case 0x0D: // '\r'
                        if i + 1 < count && utf8[i + 1] == 0x0A {
                            i += 2
                        } else {
                            i += 1
                        }
                        row.append(String(decoding: fieldBytes, as: UTF8.self))
                        fieldBytes.removeAll(keepingCapacity: true)
                        records.append(row)
                        row = []
                    case 0x0A: // '\n'
                        row.append(String(decoding: fieldBytes, as: UTF8.self))
                        fieldBytes.removeAll(keepingCapacity: true)
                        records.append(row)
                        row = []
                        i += 1
                    default:
                        fieldBytes.append(byte)
                        i += 1
                    }
                }
            }

            if !fieldBytes.isEmpty || !row.isEmpty {
                row.append(String(decoding: fieldBytes, as: UTF8.self))
                records.append(row)
            }
            return records
        }
    }
}

// MARK: - Zero-I/O Exporters

public enum VaultExporter {
    public static let encryptedExportKdfIterations = 600_000

    public static func exportPlaintextJSON(
        folders: [FolderSummary],
        items: [PlaintextCipher]
    ) throws -> Data {
        let payload = ExportJSONPayload(
            encrypted: false,
            folders: folders.map { ExportFolder(id: $0.id, name: $0.name) },
            items: items.map(ExportItem.init(from:))
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(payload)
    }

    /// Bitwarden password-protected encrypted JSON export (`PBKDF2-SHA256`, 600,000 iterations).
    public static func exportPasswordEncryptedJSON(
        folders: [FolderSummary],
        items: [PlaintextCipher],
        filePassword: String,
        iterations: Int = encryptedExportKdfIterations
    ) throws -> Data {
        guard !filePassword.isEmpty else { throw CryptoError.kdfFailed }
        var plaintextData = try exportPlaintextJSON(folders: folders, items: items)
        defer { plaintextData.withUnsafeMutableBytes(SecureBytes.erase) }

        let saltBytes = try SecureRandom.bytes(32)
        let saltString = saltBytes.base64EncodedString()
        // Bitwarden password-encrypted JSON exports derive PBKDF2 with the exact UTF-8 salt string
        // (case-sensitive; must NOT be lowercased like account email).
        let masterKey = try KDF.deriveKey(
            password: filePassword,
            rawSalt: Data(saltString.utf8),
            parameters: .pbkdf2(iterations: iterations)
        )
        defer { masterKey.erase() }
        let stretched = try KeyStretch.stretchMasterKey(masterKey)
        defer { stretched.erase() }

        let validation = try SymmetricCrypto.encrypt(UUID().uuidString.lowercased(), using: stretched)
        let encryptedData = try SymmetricCrypto.encrypt(plaintextData, using: stretched)

        let envelope = PasswordEncryptedExportEnvelope(
            encrypted: true,
            passwordProtected: true,
            salt: saltString,
            kdfIterations: iterations,
            kdfType: 0,
            encKeyValidation: validation.stringValue,
            data: encryptedData.stringValue
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(envelope)
    }

    /// Bitwarden CSV export (includes Login and Secure Note items only).
    public static func exportCSV(
        folders: [FolderSummary],
        items: [PlaintextCipher]
    ) -> Data {
        let folderNames = Dictionary(folders.map { ($0.id, $0.name) }, uniquingKeysWith: { first, _ in first })
        var lines: [String] = [
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp"
        ]
        for item in items where item.type == .login || item.type == .secureNote {
            let folder = item.folderID.flatMap { folderNames[$0] } ?? ""
            let favorite = item.favorite ? "1" : ""
            let type = item.type == .login ? "login" : "note"
            let fields = item.fields
                .compactMap { f -> String? in
                    guard let n = f.name, !n.isEmpty else { return nil }
                    return "\(n): \(f.value ?? "")"
                }
                .joined(separator: "\n")
            let reprompt = item.reprompt > 0 ? String(item.reprompt) : ""
            let uris = item.login?.uris.map(\.uri).joined(separator: ",") ?? ""
            let username = item.login?.username ?? ""
            let password = item.login?.password ?? ""
            let totp = item.login?.totp ?? ""
            let cols = [folder, favorite, type, item.name, item.notes ?? "", fields, reprompt, uris, username, password, totp]
            lines.append(cols.map(escapeCSV).joined(separator: ","))
        }
        return Data((lines.joined(separator: "\n") + "\n").utf8)
    }

    private static func escapeCSV(_ value: String) -> String {
        let utf8 = value.utf8
        var needsQuoting = false
        var quoteCount = 0
        for byte in utf8 {
            if byte == 0x22 { // '"'
                needsQuoting = true
                quoteCount += 1
            } else if byte == 0x2C || byte == 0x0A || byte == 0x0D { // ',', '\n', '\r'
                needsQuoting = true
            }
        }
        guard needsQuoting else { return value }

        var out: [UInt8] = []
        out.reserveCapacity(utf8.count + quoteCount + 2)
        out.append(0x22)
        for byte in utf8 {
            if byte == 0x22 {
                out.append(0x22)
                out.append(0x22)
            } else {
                out.append(byte)
            }
        }
        out.append(0x22)
        return String(decoding: out, as: UTF8.self)
    }

    // MARK: Export DTOs

    private struct ExportFolder: Encodable {
        let id: String
        let name: String
    }

    private struct ExportJSONPayload: Encodable {
        let encrypted: Bool
        let folders: [ExportFolder]
        let items: [ExportItem]
    }

    private struct PasswordEncryptedExportEnvelope: Encodable {
        let encrypted: Bool
        let passwordProtected: Bool
        let salt: String
        let kdfIterations: Int
        let kdfType: Int
        let encKeyValidation: String
        let data: String

        enum CodingKeys: String, CodingKey {
            case encrypted
            case passwordProtected
            case salt
            case kdfIterations
            case kdfType
            case encKeyValidation = "encKeyValidation_DO_NOT_EDIT"
            case data
        }
    }

    private struct ExportURI: Encodable {
        let match: Int?
        let uri: String
    }

    private struct ExportFido2Credential: Encodable {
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
        let creationDate: String?
    }

    private struct ExportPasswordHistory: Encodable {
        let password: String
        let lastUsedDate: String
    }

    private struct ExportLogin: Encodable {
        let uris: [ExportURI]
        let username: String?
        let password: String?
        let totp: String?
        let fido2Credentials: [ExportFido2Credential]?
    }

    private struct ExportSecureNote: Encodable {
        let type: Int
    }

    private struct ExportCard: Encodable {
        let cardholderName: String?
        let brand: String?
        let number: String?
        let expMonth: String?
        let expYear: String?
        let code: String?
    }

    private struct ExportIdentity: Encodable {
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

    private struct ExportSSHKey: Encodable {
        let privateKey: String?
        let publicKey: String?
        let keyFingerprint: String?
    }

    private struct ExportField: Encodable {
        let name: String?
        let value: String?
        let type: Int
        let linkedId: Int?
    }

    private struct ExportItem: Encodable {
        let id: String?
        let folderId: String?
        let type: Int
        let reprompt: Int
        let name: String
        let notes: String?
        let favorite: Bool
        let fields: [ExportField]?
        let passwordHistory: [ExportPasswordHistory]?
        let login: ExportLogin?
        let secureNote: ExportSecureNote?
        let card: ExportCard?
        let identity: ExportIdentity?
        let sshKey: ExportSSHKey?

        init(from cipher: PlaintextCipher) {
            self.id = cipher.id
            self.folderId = cipher.folderID
            self.type = cipher.type.rawValue
            self.reprompt = cipher.reprompt
            self.name = cipher.name
            self.notes = cipher.notes
            self.favorite = cipher.favorite
            self.fields = cipher.fields.isEmpty ? nil : cipher.fields.map {
                ExportField(name: $0.name, value: $0.value, type: $0.type.rawValue, linkedId: $0.linkedID)
            }
            self.passwordHistory = cipher.passwordHistory.isEmpty ? nil : cipher.passwordHistory.map {
                ExportPasswordHistory(
                    password: $0.password,
                    lastUsedDate: BitwardenJSON.formatISO8601Date($0.lastUsedDate)
                )
            }
            switch cipher.body {
            case .login(let l):
                let exportedPasskeys: [ExportFido2Credential]? = l.passkeys.isEmpty ? nil : l.passkeys.map { pk in
                    ExportFido2Credential(
                        credentialId: pk.credentialID,
                        keyType: pk.keyType,
                        keyAlgorithm: pk.keyAlgorithm,
                        keyCurve: pk.keyCurve,
                        keyValue: pk.keyValue,
                        rpId: pk.rpID,
                        rpName: pk.rpName,
                        userHandle: pk.userHandle,
                        userName: pk.userName,
                        userDisplayName: pk.userDisplayName,
                        counter: pk.counter,
                        discoverable: pk.discoverable,
                        creationDate: pk.creationDate.map(BitwardenJSON.formatISO8601Date)
                    )
                }
                self.login = ExportLogin(
                    uris: l.uris.map { ExportURI(match: $0.match?.rawValue, uri: $0.uri) },
                    username: l.username,
                    password: l.password,
                    totp: l.totp,
                    fido2Credentials: exportedPasskeys
                )
                self.secureNote = nil
                self.card = nil
                self.identity = nil
                self.sshKey = nil
            case .secureNote(let n):
                self.login = nil
                self.secureNote = ExportSecureNote(type: n.type.rawValue)
                self.card = nil
                self.identity = nil
                self.sshKey = nil
            case .card(let c):
                self.login = nil
                self.secureNote = nil
                self.card = ExportCard(
                    cardholderName: c.cardholderName,
                    brand: c.brand,
                    number: c.number,
                    expMonth: c.expMonth,
                    expYear: c.expYear,
                    code: c.code
                )
                self.identity = nil
                self.sshKey = nil
            case .identity(let i):
                self.login = nil
                self.secureNote = nil
                self.card = nil
                self.identity = ExportIdentity(
                    title: i.title,
                    firstName: i.firstName,
                    middleName: i.middleName,
                    lastName: i.lastName,
                    address1: i.address1,
                    address2: i.address2,
                    address3: i.address3,
                    city: i.city,
                    state: i.state,
                    postalCode: i.postalCode,
                    country: i.country,
                    company: i.company,
                    email: i.email,
                    phone: i.phone,
                    ssn: i.ssn,
                    username: i.username,
                    passportNumber: i.passportNumber,
                    licenseNumber: i.licenseNumber
                )
                self.sshKey = nil
            case .sshKey(let s):
                self.login = nil
                self.secureNote = nil
                self.card = nil
                self.identity = nil
                self.sshKey = ExportSSHKey(
                    privateKey: s.privateKey,
                    publicKey: s.publicKey,
                    keyFingerprint: s.keyFingerprint
                )
            }
        }
    }
}
