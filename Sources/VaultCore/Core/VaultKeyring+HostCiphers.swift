import Foundation
import VaultAutoFillEngine
import VaultPrimitives

public enum MissingKeyStrategy: Sendable, Equatable {
    case placeholder(name: String = "[Unreadable Item]")
    case skip
    case fail
}

public struct VaultProjectionScope: OptionSet, Sendable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    public static let summaries = VaultProjectionScope(rawValue: 1 << 0)
    public static let searchDocuments = VaultProjectionScope(rawValue: 1 << 1)
    public static let identityAndAutoFill = VaultProjectionScope(rawValue: 1 << 2)
    public static let all: VaultProjectionScope = [.summaries, .searchDocuments, .identityAndAutoFill]
}

public struct VaultDecryptedProjections: Sendable {
    public let summaries: [CipherSummary]
    public let searchDocuments: [String: SearchDocumentCipher]
    public let identityProjections: [LoginIdentityProjection]
    public let autoFillDisplays: [String: AutoFillDisplayRecord]

    public init(
        summaries: [CipherSummary] = [],
        searchDocuments: [String: SearchDocumentCipher] = [:],
        identityProjections: [LoginIdentityProjection] = [],
        autoFillDisplays: [String: AutoFillDisplayRecord] = [:]
    ) {
        self.summaries = summaries
        self.searchDocuments = searchDocuments
        self.identityProjections = identityProjections
        self.autoFillDisplays = autoFillDisplays
    }
}

/// Strictly non-secret plaintext fields extracted for in-memory full-field search.
public struct SearchDocumentCipher: Sendable, Equatable {
    public struct CustomField: Sendable, Equatable {
        public let name: String?
        public let value: String?
        public init(name: String?, value: String?) { self.name = name; self.value = value }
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
        var autoFillDisplay: (String, AutoFillDisplayRecord)?
    }

    // MARK: - Single-Pass Vault Projections

    public func decryptVaultProjections(
        accountID: String,
        ciphers: [CipherResponse],
        scope: VaultProjectionScope = .all,
        onMissingKey: MissingKeyStrategy = .placeholder()
    ) async throws -> VaultDecryptedProjections {
        let context = try requireContext(for: accountID)
        guard !ciphers.isEmpty else { return VaultDecryptedProjections() }

        let isolatedKey = context.userKey.isolatedCopy()
        let expectedGen = context.generation
        defer { isolatedKey.erase() }

        let items: [ProjectedItem] = try await NonCooperativeWorkerPool.shared.run { context in
            return try ciphers.map { cipher in
                try context.checkCancellation()
                return try Self.decryptProjectionRecord(
                    accountID: accountID,
                    cipher: cipher,
                    baseKey: isolatedKey,
                    scope: scope,
                    onMissingKey: onMissingKey
                )
            }
        }

        guard generation(for: accountID) == expectedGen else {
            throw VaultKeyringError.locked
        }

        var summaries: [CipherSummary] = []
        var searchDocuments: [String: SearchDocumentCipher] = [:]
        var identityProjections: [LoginIdentityProjection] = []
        var autoFillDisplays: [String: AutoFillDisplayRecord] = [:]

        if scope.contains(.summaries) { summaries.reserveCapacity(items.count) }
        if scope.contains(.searchDocuments) { searchDocuments.reserveCapacity(items.count) }
        if scope.contains(.identityAndAutoFill) {
            identityProjections.reserveCapacity(items.count)
            autoFillDisplays.reserveCapacity(items.count)
        }

        for item in items {
            if let s = item.summary { summaries.append(s) }
            if let d = item.searchDocument { searchDocuments[d.id] = d }
            if let p = item.identityProjection { identityProjections.append(p) }
            if let (id, display) = item.autoFillDisplay { autoFillDisplays[id] = display }
        }

        return VaultDecryptedProjections(
            summaries: summaries,
            searchDocuments: searchDocuments,
            identityProjections: identityProjections,
            autoFillDisplays: autoFillDisplays
        )
    }

    public func decryptSummaries(
        accountID: String,
        ciphers: [CipherResponse],
        onMissingKey: MissingKeyStrategy = .placeholder()
    ) async throws -> [CipherSummary] {
        try await decryptVaultProjections(
            accountID: accountID,
            ciphers: ciphers,
            scope: .summaries,
            onMissingKey: onMissingKey
        ).summaries
    }

    public func decryptIdentityProjections(
        accountID: String,
        ciphers: [CipherResponse]
    ) async throws -> [LoginIdentityProjection] {
        try await decryptVaultProjections(
            accountID: accountID,
            ciphers: ciphers,
            scope: .identityAndAutoFill,
            onMissingKey: .skip
        ).identityProjections
    }

    public func decryptLoginTOTP(accountID: String, cipher: CipherResponse) throws -> String? {
        guard cipher.type == .login, let encTOTP = cipher.login?.totp else { return nil }

        let context = try requireContext(for: accountID)
        let baseKey = context.userKey
        let itemKey = try cipher.key.map { try Self.unwrapSymmetricKey($0, using: baseKey) }
        defer { itemKey?.erase() }
        return try Self.decryptText(encTOTP, using: itemKey ?? baseKey)
    }

    public func decryptFolderNames(
        accountID: String,
        folders: [(id: String, encName: EncString?, revisionDate: Date)]
    ) throws -> [FolderSummary] {
        let context = try requireContext(for: accountID)
        return try folders.map { folder in
            let name = try folder.encName.map { try Self.decryptText($0, using: context.userKey) } ?? ""
            return FolderSummary(
                id: folder.id,
                accountID: accountID,
                name: name,
                itemCount: 0,
                revisionDate: folder.revisionDate
            )
        }
    }

    // MARK: - Single-Record Projection

    nonisolated private static func decryptProjectionRecord(
        accountID: String,
        cipher: CipherResponse,
        baseKey: SymmetricCryptoKey,
        scope: VaultProjectionScope,
        onMissingKey: MissingKeyStrategy
    ) throws -> ProjectedItem {
        let wantSummary = scope.contains(.summaries)
        let wantSearch = scope.contains(.searchDocuments)
        let wantAutoFill = scope.contains(.identityAndAutoFill)
            && cipher.deletedDate == nil
            && cipher.archivedDate == nil

        let hasAttachments = !(cipher.attachments?.isEmpty ?? true)

        let itemKey: SymmetricCryptoKey?
        let name: String
        do {
            itemKey = try cipher.key.map { try Self.unwrapSymmetricKey($0, using: baseKey) }
            name = try Self.decryptText(cipher.name, using: itemKey ?? baseKey)
        } catch VaultKeyringError.locked {
            throw VaultKeyringError.locked
        } catch {
            return try handleUnreadableRecord(
                accountID: accountID,
                cipher: cipher,
                hasAttachments: hasAttachments,
                wantSummary: wantSummary,
                onMissingKey: onMissingKey,
                error: error
            )
        }
        defer { itemKey?.erase() }
        let key = itemKey ?? baseKey

        var fieldFailed = false
        func tryField(_ enc: EncString?) throws -> String? {
            guard let enc else { return nil }
            do {
                return try Self.decryptText(enc, using: key)
            } catch VaultKeyringError.locked {
                throw VaultKeyringError.locked
            } catch {
                fieldFailed = true
                return nil
            }
        }

        var subtitle: String?
        var domains: [String] = []
        var hasTOTP = false
        var hasPasskey = false
        var loginUsername: String?
        var loginURIs: [PlaintextUri] = []
        var passkeyRPIDs: [String] = []
        var identityProjection: LoginIdentityProjection?
        var autoFillDisplay: AutoFillDisplayRecord?
        var cardBrand: String?
        var cardholderName: String?
        var cardLastFour: String?
        var idEmail: String?
        var idFirst: String?
        var idMiddle: String?
        var idLast: String?
        var idUser: String?
        var idCompany: String?
        var idSearchValues: [String] = []
        var sshFP: String?
        var sshComment: String?

        switch cipher.type {
        case .login:
            if let login = cipher.login {
                hasTOTP = login.totp != nil
                hasPasskey = !(login.fido2Credentials?.isEmpty ?? true)

                let beforeLoginFail = fieldFailed
                if let u = try tryField(login.username) {
                    loginUsername = u
                    if !u.isEmpty { subtitle = u }
                }

                var seenDomains = Set<String>()
                for entry in login.uris ?? [] {
                    guard let encURI = entry.uri else { continue }
                    if let raw = try tryField(encURI) {
                        loginURIs.append(PlaintextUri(uri: raw, match: entry.match))
                        if let norm = DomainNormalizer.normalizeDomain(raw), seenDomains.insert(norm.host).inserted {
                            domains.append(norm.host)
                        }
                    }
                }
                let loginFieldsOK = !fieldFailed || beforeLoginFail

                if wantSearch || wantAutoFill {
                    var pkProjections: [LoginIdentityProjection.Passkey] = []
                    var displayPKs: [AutoFillDisplayPasskey] = []

                    for cred in login.fido2Credentials ?? [] {
                        let rpID = try tryField(cred.rpId)
                        if let rpID { passkeyRPIDs.append(rpID) }
                        guard wantAutoFill && loginFieldsOK else { continue }

                        let credID = try tryField(cred.credentialId)
                        let rpName = try tryField(cred.rpName)
                        let userHandle = try tryField(cred.userHandle)
                        let userName = try tryField(cred.userName)
                        let userDisplayName = try tryField(cred.userDisplayName)
                        let discoverable = try tryField(cred.discoverable)
                        let validPK: Bool = try cred.keyValue.map { enc in
                            guard let raw = try tryField(enc) else { return false }
                            return Self.isValidPKCS8Key(raw)
                        } ?? false

                        pkProjections.append(.init(
                            rpID: rpID,
                            credentialID: credID,
                            userHandle: userHandle,
                            userName: userName,
                            userDisplayName: userDisplayName,
                            discoverable: discoverable,
                            hasValidPrivateKey: validPK
                        ))

                        if let rawRP = rpID,
                           let normRP = DomainNormalizer.normalizeRPID(rawRP),
                           let credBytes = credID.flatMap(VaultKeyring.decodeCredentialIDBytes),
                           !credBytes.isEmpty {
                            displayPKs.append(AutoFillDisplayPasskey(
                                credentialID: credBytes,
                                rpID: normRP,
                                rpName: rpName,
                                userName: userName,
                                userDisplayName: userDisplayName,
                                isDiscoverable: discoverable.map { $0.lowercased() != "false" } ?? true
                            ))
                        }
                    }

                    if wantAutoFill && loginFieldsOK {
                        let hasPassword = try login.password.map { enc in
                            (try tryField(enc))?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
                        } ?? false
                        let totpRaw = try login.totp.flatMap { try tryField($0) }
                        let hasNonEmptyTOTP = totpRaw?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
                        let hasValidTOTP = totpRaw.flatMap { try? TOTP.parse($0) } != nil

                        identityProjection = LoginIdentityProjection(
                            cipherID: cipher.id,
                            name: name,
                            favorite: cipher.favorite,
                            username: loginUsername,
                            uris: loginURIs,
                            hasPassword: hasPassword,
                            hasValidTOTP: hasValidTOTP,
                            passkeys: pkProjections
                        )
                        autoFillDisplay = Self.makeLoginAutoFillDisplay(
                            cipher: cipher,
                            name: name,
                            username: loginUsername,
                            uris: loginURIs,
                            hasPassword: hasPassword,
                            hasTOTP: hasNonEmptyTOTP,
                            passkeys: displayPKs
                        )
                    }
                }
            }

        case .card:
            if let card = cipher.card {
                cardBrand = try tryField(card.brand)
                cardholderName = try tryField(card.cardholderName)
                if let encNumber = card.number {
                    do {
                        cardLastFour = try Self.decryptCardLastFourDigits(encNumber, using: key)
                    } catch VaultKeyringError.locked {
                        throw VaultKeyringError.locked
                    } catch {
                        fieldFailed = true
                    }
                }
                let brand = nonEmptyTrimmed(cardBrand)
                let holder = nonEmptyTrimmed(cardholderName)
                if let last4 = cardLastFour {
                    subtitle = brand.map { "\($0) •••• \(last4)" } ?? "•••• \(last4)"
                } else {
                    subtitle = brand ?? holder
                }
                if wantAutoFill {
                    let afSub = [brand, holder].compactMap { $0 }.joined(separator: " · ")
                    autoFillDisplay = makeBasicAutoFillDisplay(cipher: cipher, name: name, subtitle: afSub.isEmpty ? nil : afSub)
                }
            } else if wantAutoFill {
                autoFillDisplay = makeBasicAutoFillDisplay(cipher: cipher, name: name, subtitle: nil)
            }

        case .identity:
            if let id = cipher.identity {
                func idField(_ enc: EncString?, index: Bool) throws -> String? {
                    let value = try tryField(enc)
                    if index, let t = nonEmptyTrimmed(value) { idSearchValues.append(t) }
                    return value
                }
                if wantSearch { _ = try idField(id.title, index: true) }
                idFirst = try idField(id.firstName, index: wantSearch)
                if wantSearch { idMiddle = try idField(id.middleName, index: true) }
                idLast = try idField(id.lastName, index: wantSearch)
                idUser = try idField(id.username, index: wantSearch)
                if wantSearch || wantAutoFill { idCompany = try idField(id.company, index: wantSearch) }
                idEmail = try idField(id.email, index: wantSearch)
                if wantSearch {
                    for enc in [id.phone, id.address1, id.address2, id.address3, id.city, id.state, id.postalCode, id.country] {
                        _ = try idField(enc, index: true)
                    }
                }
                let fullName = [nonEmptyTrimmed(idFirst), nonEmptyTrimmed(idLast)].compactMap { $0 }.joined(separator: " ")
                subtitle = nonEmptyTrimmed(idEmail) ?? (fullName.isEmpty ? nil : fullName) ?? nonEmptyTrimmed(idUser)
                if wantAutoFill {
                    autoFillDisplay = makeBasicAutoFillDisplay(
                        cipher: cipher,
                        name: name,
                        subtitle: nonEmptyTrimmed(fullName) ?? nonEmptyTrimmed(idEmail) ?? nonEmptyTrimmed(idCompany)
                    )
                }
            } else if wantAutoFill {
                autoFillDisplay = makeBasicAutoFillDisplay(cipher: cipher, name: name, subtitle: nil)
            }

        case .secureNote:
            if wantAutoFill {
                autoFillDisplay = makeBasicAutoFillDisplay(cipher: cipher, name: name, subtitle: nil)
            }

        case .sshKey:
            if let ssh = cipher.sshKey {
                if let fp = try tryField(ssh.keyFingerprint) {
                    sshFP = fp
                    if !fp.isEmpty { subtitle = fp }
                }
                if wantSearch, let pub = try tryField(ssh.publicKey) {
                    let parts = pub.trimmingCharacters(in: .whitespacesAndNewlines)
                        .split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: \.isWhitespace)
                    if parts.count == 3 {
                        sshComment = nonEmptyTrimmed(String(parts[2]))
                    }
                }
            }
        }

        var result = ProjectedItem()
        if wantSummary {
            result.summary = CipherSummary(
                id: cipher.id,
                accountID: accountID,
                type: cipher.type,
                name: name,
                subtitle: subtitle,
                folderID: cipher.folderId,
                favorite: cipher.favorite,
                reprompt: cipher.reprompt,
                hasTOTP: hasTOTP,
                hasPasskey: hasPasskey,
                hasAttachments: hasAttachments,
                domains: domains,
                revisionDate: cipher.revisionDate,
                creationDate: cipher.creationDate,
                deletedDate: cipher.deletedDate,
                archivedDate: cipher.archivedDate
            )
        }

        if wantSearch && !fieldFailed {
            var notes: String?
            var customFields: [SearchDocumentCipher.CustomField] = []
            if cipher.reprompt == 0 {
                notes = try tryField(cipher.notes)
                if !fieldFailed {
                    for field in cipher.fields ?? [] where field.type != .hidden {
                        let fName = try tryField(field.name)
                        let fVal = try tryField(field.value)
                        if fieldFailed { break }
                        customFields.append(.init(name: fName, value: fVal))
                    }
                }
            }
            if !fieldFailed {
                result.searchDocument = SearchDocumentCipher(
                    id: cipher.id,
                    type: cipher.type,
                    name: name,
                    notes: notes,
                    folderID: cipher.folderId,
                    favorite: cipher.favorite,
                    reprompt: cipher.reprompt,
                    hasTOTP: hasTOTP,
                    hasPasskey: hasPasskey,
                    hasAttachments: hasAttachments,
                    loginUsername: loginUsername,
                    loginURIs: loginURIs.map(\.uri),
                    passkeyRPIDs: passkeyRPIDs,
                    cardBrand: cardBrand,
                    cardholderName: cardholderName,
                    cardLastFour: cardLastFour,
                    identityEmail: idEmail,
                    identityFirstName: idFirst,
                    identityMiddleName: idMiddle,
                    identityLastName: idLast,
                    identityUsername: idUser,
                    identityCompany: idCompany,
                    identitySearchValues: idSearchValues,
                    sshFingerprint: sshFP,
                    sshPublicKeyComment: sshComment,
                    customFields: customFields,
                    revisionDate: cipher.revisionDate,
                    creationDate: cipher.creationDate,
                    deletedDate: cipher.deletedDate,
                    archivedDate: cipher.archivedDate
                )
            }
        }

        if wantAutoFill {
            result.identityProjection = identityProjection
            if let autoFillDisplay {
                result.autoFillDisplay = (cipher.id, autoFillDisplay)
            }
        }
        return result
    }

    // MARK: - Private Helpers

    nonisolated private static func nonEmptyTrimmed(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }

    nonisolated private static func handleUnreadableRecord(
        accountID: String,
        cipher: CipherResponse,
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
                    id: cipher.id,
                    accountID: accountID,
                    type: cipher.type,
                    name: placeholderName,
                    subtitle: nil,
                    folderID: cipher.folderId,
                    favorite: cipher.favorite,
                    reprompt: cipher.reprompt,
                    hasTOTP: false,
                    hasPasskey: false,
                    hasAttachments: hasAttachments,
                    domains: [],
                    revisionDate: cipher.revisionDate,
                    creationDate: cipher.creationDate,
                    deletedDate: cipher.deletedDate,
                    archivedDate: cipher.archivedDate
                )
            }
            return item
        case .skip:
            return ProjectedItem()
        case .fail:
            throw error
        }
    }

    nonisolated private static func makeBasicAutoFillDisplay(
        cipher: CipherResponse,
        name: String,
        subtitle: String?
    ) -> AutoFillDisplayRecord {
        AutoFillDisplayRecord(
            id: cipher.id,
            type: cipher.type.rawValue,
            reprompt: cipher.reprompt,
            revisionDate: BitwardenJSON.formatISO8601Date(cipher.revisionDate),
            title: nonEmptyTrimmed(name) ?? "Untitled",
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
        cipher: CipherResponse,
        name: String,
        username: String?,
        uris: [PlaintextUri],
        hasPassword: Bool,
        hasTOTP: Bool,
        passkeys: [AutoFillDisplayPasskey]
    ) -> AutoFillDisplayRecord {
        let cleanUser = nonEmptyTrimmed(username)
        var displayURIs: [AutoFillDisplayURI] = []
        var domains: [String] = []
        var seen = Set<String>()

        for entry in uris {
            let raw = entry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !raw.isEmpty else { continue }
            let norm = DomainNormalizer.normalizeDomain(raw)
            displayURIs.append(.init(rawURI: raw, host: norm?.host, registrableDomain: norm?.registrableDomain, matchType: entry.match?.rawValue))
            if let host = norm?.host, seen.insert(host).inserted { domains.append(host) }
        }
        for pk in passkeys where seen.insert(pk.rpID).inserted {
            domains.append(pk.rpID)
        }
        return AutoFillDisplayRecord(
            id: cipher.id,
            type: cipher.type.rawValue,
            reprompt: cipher.reprompt,
            revisionDate: BitwardenJSON.formatISO8601Date(cipher.revisionDate),
            title: nonEmptyTrimmed(name) ?? "Untitled",
            subtitle: cleanUser ?? domains.first,
            username: cleanUser,
            uris: displayURIs,
            domains: domains,
            hasPassword: hasPassword,
            hasTOTP: hasTOTP,
            passkeys: passkeys
        )
    }

    nonisolated private static func decryptCardLastFourDigits(_ encNumber: EncString, using key: SymmetricCryptoKey) throws -> String? {
        var bytes = try Self.decryptData(encNumber, using: key)
        defer { bytes.withUnsafeMutableBytes(SecureBytes.erase) }
        var lastFour: [UInt8] = []
        for byte in bytes.reversed() where byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9") {
            lastFour.append(byte)
            if lastFour.count == 4 { break }
        }
        guard lastFour.count == 4 else { return nil }
        lastFour.reverse()
        return String(decoding: lastFour, as: UTF8.self)
    }

    nonisolated private static func isValidPKCS8Key(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let der = Base64URL.decode(trimmed) ?? Data(base64Encoded: trimmed),
              !der.isEmpty else {
            return false
        }
        return (try? CredentialKey(pkcs8Representation: der)) != nil
    }
}
