import Foundation

// MARK: - Read-Only Redacted Detail Projection

/// Read-only detail projection safe to hold in long-lived UI memory and transmit over XPC.
///
/// Never carries passwords, TOTP seeds, notes, CVVs, raw card numbers, SSNs, passport/license
/// numbers, hidden custom field values, SSH private keys, FIDO2 passkey private keys, or
/// plaintext password history strings.
public struct CipherDetailView: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let type: CipherType
    public let name: String
    public let folderID: String?
    public let organizationID: String?
    public let collectionIDs: [String]
    public let favorite: Bool
    public let reprompt: Int
    public let edit: Bool
    public let viewPassword: Bool
    public let usesPerItemKey: Bool
    public let hasNotes: Bool
    public let login: LoginDetailView?
    public let card: CardDetailView?
    public let identity: IdentityDetailView?
    public let secureNote: PlaintextSecureNote?
    public let sshKey: SSHKeyDetailView?
    public let fields: [FieldDetailView]
    public let attachments: [PlaintextAttachment]
    public let passwordHistoryDates: [Date]
    public let revisionDate: Date?
    public let creationDate: Date?
    public let deletedDate: Date?
    public let archivedDate: Date?

    public init(
        id: String,
        type: CipherType,
        name: String,
        folderID: String? = nil,
        organizationID: String? = nil,
        collectionIDs: [String] = [],
        favorite: Bool = false,
        reprompt: Int = 0,
        edit: Bool = true,
        viewPassword: Bool = true,
        usesPerItemKey: Bool = false,
        hasNotes: Bool = false,
        login: LoginDetailView? = nil,
        card: CardDetailView? = nil,
        identity: IdentityDetailView? = nil,
        secureNote: PlaintextSecureNote? = nil,
        sshKey: SSHKeyDetailView? = nil,
        fields: [FieldDetailView] = [],
        attachments: [PlaintextAttachment] = [],
        passwordHistoryDates: [Date] = [],
        revisionDate: Date? = nil,
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil
    ) {
        self.id = id
        self.type = type
        self.name = name
        self.folderID = folderID
        self.organizationID = organizationID
        self.collectionIDs = collectionIDs
        self.favorite = favorite
        self.reprompt = reprompt
        self.edit = edit
        self.viewPassword = viewPassword
        self.usesPerItemKey = usesPerItemKey
        self.hasNotes = hasNotes
        self.login = login
        self.card = card
        self.identity = identity
        self.secureNote = secureNote
        self.sshKey = sshKey
        self.fields = fields
        self.attachments = attachments
        self.passwordHistoryDates = passwordHistoryDates
        self.revisionDate = revisionDate
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
    }

    /// Projects an internal `PlaintextCipher` into a zero-secret `CipherDetailView`.
    public init(redacting cipher: PlaintextCipher, id fallbackID: String = "") {
        let resolvedID = cipher.id ?? fallbackID
        let canView = cipher.viewPassword

        self.id = resolvedID
        self.type = cipher.type
        self.name = cipher.name
        self.folderID = cipher.folderID
        self.organizationID = cipher.organizationID
        self.collectionIDs = cipher.collectionIDs
        self.favorite = cipher.favorite
        self.reprompt = cipher.reprompt
        self.edit = cipher.edit
        self.viewPassword = canView
        self.usesPerItemKey = cipher.usesPerItemKey
        self.hasNotes = !(cipher.notes?.isEmpty ?? true)

        if let login = cipher.login {
            let hasPassword = !(login.password?.isEmpty ?? true)
            let hasTOTP = !(login.totp?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
            self.login = LoginDetailView(
                username: login.username,
                hasPassword: hasPassword,
                passwordLength: (canView && hasPassword) ? login.password?.count : nil,
                hasTOTP: hasTOTP,
                uris: login.uris,
                passkeys: login.passkeys.map(PasskeyPublicView.init(redacting:)),
                passwordRevisionDate: login.passwordRevisionDate
            )
        } else {
            self.login = nil
        }

        if let card = cipher.card {
            let hasNumber = !(card.number?.isEmpty ?? true)
            self.card = CardDetailView(
                cardholderName: card.cardholderName,
                brand: card.brand,
                maskedNumber: hasNumber ? Self.maskCardNumber(card.number) : nil,
                hasNumber: hasNumber,
                expMonth: card.expMonth,
                expYear: card.expYear,
                hasCode: !(card.code?.isEmpty ?? true)
            )
        } else {
            self.card = nil
        }

        if let identity = cipher.identity {
            self.identity = IdentityDetailView(
                title: identity.title,
                firstName: identity.firstName,
                middleName: identity.middleName,
                lastName: identity.lastName,
                username: identity.username,
                company: identity.company,
                email: identity.email,
                phone: identity.phone,
                address1: identity.address1,
                address2: identity.address2,
                address3: identity.address3,
                city: identity.city,
                state: identity.state,
                postalCode: identity.postalCode,
                country: identity.country,
                hasSSN: !(identity.ssn?.isEmpty ?? true),
                hasPassportNumber: !(identity.passportNumber?.isEmpty ?? true),
                hasLicenseNumber: !(identity.licenseNumber?.isEmpty ?? true)
            )
        } else {
            self.identity = nil
        }

        self.secureNote = cipher.secureNote

        if let ssh = cipher.sshKey {
            self.sshKey = SSHKeyDetailView(
                publicKey: ssh.publicKey,
                keyFingerprint: ssh.keyFingerprint,
                hasPrivateKey: !(ssh.privateKey?.isEmpty ?? true)
            )
        } else {
            self.sshKey = nil
        }

        self.fields = cipher.fields.enumerated().map { index, field in
            if field.type == .hidden {
                return FieldDetailView(
                    index: index,
                    type: .hidden,
                    name: field.name,
                    plainValue: nil,
                    hasHiddenValue: !(field.value?.isEmpty ?? true),
                    linkedID: nil
                )
            } else {
                return FieldDetailView(
                    index: index,
                    type: field.type,
                    name: field.name,
                    plainValue: field.value,
                    hasHiddenValue: false,
                    linkedID: field.linkedID
                )
            }
        }

        self.attachments = cipher.attachments
        self.passwordHistoryDates = canView ? cipher.passwordHistory.map(\.lastUsedDate) : []
        self.revisionDate = cipher.revisionDate
        self.creationDate = cipher.creationDate
        self.deletedDate = cipher.deletedDate
        self.archivedDate = cipher.archivedDate
    }

    private static func maskCardNumber(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let digits = raw.filter(\.isNumber)
        guard !digits.isEmpty else { return "••••" }
        let suffix = String(digits.suffix(4))
        return "•••• \(suffix)"
    }
}

public struct LoginDetailView: Codable, Sendable, Equatable {
    public let username: String?
    public let hasPassword: Bool
    public let passwordLength: Int?
    public let hasTOTP: Bool
    public let uris: [PlaintextUri]
    public let passkeys: [PasskeyPublicView]
    public let passwordRevisionDate: Date?

    public init(
        username: String? = nil,
        hasPassword: Bool = false,
        passwordLength: Int? = nil,
        hasTOTP: Bool = false,
        uris: [PlaintextUri] = [],
        passkeys: [PasskeyPublicView] = [],
        passwordRevisionDate: Date? = nil
    ) {
        self.username = username
        self.hasPassword = hasPassword
        self.passwordLength = passwordLength
        self.hasTOTP = hasTOTP
        self.uris = uris
        self.passkeys = passkeys
        self.passwordRevisionDate = passwordRevisionDate
    }
}

public struct PasskeyPublicView: Codable, Sendable, Equatable, Hashable {
    public let credentialID: String?
    public let rpID: String?
    public let rpName: String?
    public let userName: String?
    public let userDisplayName: String?
    public let creationDate: Date?

    public init(
        credentialID: String? = nil,
        rpID: String? = nil,
        rpName: String? = nil,
        userName: String? = nil,
        userDisplayName: String? = nil,
        creationDate: Date? = nil
    ) {
        self.credentialID = credentialID
        self.rpID = rpID
        self.rpName = rpName
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.creationDate = creationDate
    }

    public init(redacting passkey: PlaintextPasskey) {
        self.credentialID = passkey.credentialID
        self.rpID = passkey.rpID
        self.rpName = passkey.rpName
        self.userName = passkey.userName
        self.userDisplayName = passkey.userDisplayName
        self.creationDate = passkey.creationDate
    }
}

public struct CardDetailView: Codable, Sendable, Equatable, Hashable {
    public let cardholderName: String?
    public let brand: String?
    public let maskedNumber: String?
    public let hasNumber: Bool
    public let expMonth: String?
    public let expYear: String?
    public let hasCode: Bool

    public init(
        cardholderName: String? = nil,
        brand: String? = nil,
        maskedNumber: String? = nil,
        hasNumber: Bool = false,
        expMonth: String? = nil,
        expYear: String? = nil,
        hasCode: Bool = false
    ) {
        self.cardholderName = cardholderName
        self.brand = brand
        self.maskedNumber = maskedNumber
        self.hasNumber = hasNumber
        self.expMonth = expMonth
        self.expYear = expYear
        self.hasCode = hasCode
    }
}

public struct IdentityDetailView: Codable, Sendable, Equatable, Hashable {
    public let title: String?
    public let firstName: String?
    public let middleName: String?
    public let lastName: String?
    public let username: String?
    public let company: String?
    public let email: String?
    public let phone: String?
    public let address1: String?
    public let address2: String?
    public let address3: String?
    public let city: String?
    public let state: String?
    public let postalCode: String?
    public let country: String?
    public let hasSSN: Bool
    public let hasPassportNumber: Bool
    public let hasLicenseNumber: Bool

    public init(
        title: String? = nil,
        firstName: String? = nil,
        middleName: String? = nil,
        lastName: String? = nil,
        username: String? = nil,
        company: String? = nil,
        email: String? = nil,
        phone: String? = nil,
        address1: String? = nil,
        address2: String? = nil,
        address3: String? = nil,
        city: String? = nil,
        state: String? = nil,
        postalCode: String? = nil,
        country: String? = nil,
        hasSSN: Bool = false,
        hasPassportNumber: Bool = false,
        hasLicenseNumber: Bool = false
    ) {
        self.title = title
        self.firstName = firstName
        self.middleName = middleName
        self.lastName = lastName
        self.username = username
        self.company = company
        self.email = email
        self.phone = phone
        self.address1 = address1
        self.address2 = address2
        self.address3 = address3
        self.city = city
        self.state = state
        self.postalCode = postalCode
        self.country = country
        self.hasSSN = hasSSN
        self.hasPassportNumber = hasPassportNumber
        self.hasLicenseNumber = hasLicenseNumber
    }
}

public struct SSHKeyDetailView: Codable, Sendable, Equatable, Hashable {
    public let publicKey: String?
    public let keyFingerprint: String?
    public let hasPrivateKey: Bool

    public init(
        publicKey: String? = nil,
        keyFingerprint: String? = nil,
        hasPrivateKey: Bool = false
    ) {
        self.publicKey = publicKey
        self.keyFingerprint = keyFingerprint
        self.hasPrivateKey = hasPrivateKey
    }
}

public struct FieldDetailView: Codable, Sendable, Equatable, Hashable {
    public let index: Int
    public let type: FieldType
    public let name: String?
    public let plainValue: String?
    public let hasHiddenValue: Bool
    public let linkedID: Int?

    public init(
        index: Int,
        type: FieldType,
        name: String? = nil,
        plainValue: String? = nil,
        hasHiddenValue: Bool = false,
        linkedID: Int? = nil
    ) {
        self.index = index
        self.type = type
        self.name = name
        self.plainValue = plainValue
        self.hasHiddenValue = hasHiddenValue
        self.linkedID = linkedID
    }
}

// MARK: - Edit Draft, Create Input & Tri-State Patch

/// Tri-state representation of an editable secret value crossing the Core/XPC boundary.
public enum EditableSecretValue: Codable, Sendable, Equatable, Hashable {
    case value(String)
    case empty
    /// Field is populated on the cipher, but the active user lacks `viewPassword` permission.
    case redacted

    public var stringValue: String {
        if case .value(let raw) = self { return raw }
        return ""
    }

    public var isRedacted: Bool {
        if case .redacted = self { return true }
        return false
    }

    public static func from(_ optional: String?, allowPlaintext: Bool) -> EditableSecretValue {
        guard let optional, !optional.isEmpty else { return .empty }
        return allowPlaintext ? .value(optional) : .redacted
    }
}

/// Tri-state mutation delta so unmodified or redacted secrets never cross XPC during save.
public enum SecretPatch<Value: Codable & Sendable & Equatable>: Codable, Sendable, Equatable {
    case unchanged
    case replace(Value)
    case clear
}

/// Editable draft returned by `cipherEditDraft(accountID:cipherID:)`.
///
/// Never carries `passkeys[].keyValue` or `passwordHistory` plaintext.
/// When `viewPassword == false`, password, TOTP seed, card security code, SSH private key,
/// and hidden custom field values arrive as `.redacted`.
public struct CipherEditDraft: Identifiable, Codable, Sendable, Equatable {
    /// Opaque version of the encrypted working copy when this editor opened.
    public package(set) var baseVersion: Data?
    public var id: String { cipherID }
    public let cipherID: String
    public let type: CipherType
    public let name: String
    public let folderID: String?
    public let organizationID: String?
    public let collectionIDs: [String]
    public let favorite: Bool
    public let reprompt: Int
    public let edit: Bool
    public let viewPassword: Bool
    public let notes: EditableSecretValue
    public let login: LoginEditDraft?
    public let card: CardEditDraft?
    public let identity: IdentityEditDraft?
    public let secureNote: PlaintextSecureNote?
    public let sshKey: SSHKeyEditDraft?
    public let fields: [FieldEditDraft]

    public init(
        cipherID: String,
        type: CipherType,
        name: String,
        folderID: String? = nil,
        organizationID: String? = nil,
        collectionIDs: [String] = [],
        favorite: Bool = false,
        reprompt: Int = 0,
        edit: Bool = true,
        viewPassword: Bool = true,
        notes: EditableSecretValue = .empty,
        login: LoginEditDraft? = nil,
        card: CardEditDraft? = nil,
        identity: IdentityEditDraft? = nil,
        secureNote: PlaintextSecureNote? = nil,
        sshKey: SSHKeyEditDraft? = nil,
        fields: [FieldEditDraft] = []
    ) {
        self.cipherID = cipherID
        self.type = type
        self.name = name
        self.folderID = folderID
        self.organizationID = organizationID
        self.collectionIDs = collectionIDs
        self.favorite = favorite
        self.reprompt = reprompt
        self.edit = edit
        self.viewPassword = viewPassword
        self.notes = notes
        self.login = login
        self.card = card
        self.identity = identity
        self.secureNote = secureNote
        self.sshKey = sshKey
        self.fields = fields
    }

    public init(redacting cipher: PlaintextCipher, id fallbackID: String = "") {
        let canView = cipher.viewPassword
        self.cipherID = cipher.id ?? fallbackID
        self.type = cipher.type
        self.name = cipher.name
        self.folderID = cipher.folderID
        self.organizationID = cipher.organizationID
        self.collectionIDs = cipher.collectionIDs
        self.favorite = cipher.favorite
        self.reprompt = cipher.reprompt
        self.edit = cipher.edit
        self.viewPassword = canView
        self.notes = .from(cipher.notes, allowPlaintext: true)

        if let login = cipher.login {
            self.login = LoginEditDraft(
                username: login.username,
                password: .from(login.password, allowPlaintext: canView),
                totp: .from(login.totp, allowPlaintext: canView),
                uris: login.uris
            )
        } else {
            self.login = nil
        }

        if let card = cipher.card {
            self.card = CardEditDraft(
                cardholderName: card.cardholderName,
                brand: card.brand,
                number: card.number,
                expMonth: card.expMonth,
                expYear: card.expYear,
                code: .from(card.code, allowPlaintext: canView)
            )
        } else {
            self.card = nil
        }

        if let identity = cipher.identity {
            self.identity = IdentityEditDraft(identity: identity)
        } else {
            self.identity = nil
        }

        self.secureNote = cipher.secureNote

        if let ssh = cipher.sshKey {
            self.sshKey = SSHKeyEditDraft(
                privateKey: .from(ssh.privateKey, allowPlaintext: canView),
                publicKey: ssh.publicKey,
                keyFingerprint: ssh.keyFingerprint
            )
        } else {
            self.sshKey = nil
        }

        self.fields = cipher.fields.enumerated().map { index, field in
            FieldEditDraft(
                originalIndex: index,
                type: field.type,
                name: field.name,
                value: field.type == .hidden
                    ? .from(field.value, allowPlaintext: canView)
                    : .from(field.value, allowPlaintext: true),
                linkedID: field.linkedID
            )
        }
    }
}

public struct LoginEditDraft: Codable, Sendable, Equatable {
    public let username: String?
    public let password: EditableSecretValue
    public let totp: EditableSecretValue
    public let uris: [PlaintextUri]

    public init(
        username: String? = nil,
        password: EditableSecretValue = .empty,
        totp: EditableSecretValue = .empty,
        uris: [PlaintextUri] = []
    ) {
        self.username = username
        self.password = password
        self.totp = totp
        self.uris = uris
    }
}

public struct CardEditDraft: Codable, Sendable, Equatable {
    public let cardholderName: String?
    public let brand: String?
    public let number: String?
    public let expMonth: String?
    public let expYear: String?
    public let code: EditableSecretValue

    public init(
        cardholderName: String? = nil,
        brand: String? = nil,
        number: String? = nil,
        expMonth: String? = nil,
        expYear: String? = nil,
        code: EditableSecretValue = .empty
    ) {
        self.cardholderName = cardholderName
        self.brand = brand
        self.number = number
        self.expMonth = expMonth
        self.expYear = expYear
        self.code = code
    }
}

public struct IdentityEditDraft: Codable, Sendable, Equatable {
    public let title: String?
    public let firstName: String?
    public let middleName: String?
    public let lastName: String?
    public let address1: String?
    public let address2: String?
    public let address3: String?
    public let city: String?
    public let state: String?
    public let postalCode: String?
    public let country: String?
    public let company: String?
    public let email: String?
    public let phone: String?
    public let ssn: String?
    public let username: String?
    public let passportNumber: String?
    public let licenseNumber: String?

    public init(identity: PlaintextIdentity) {
        self.title = identity.title
        self.firstName = identity.firstName
        self.middleName = identity.middleName
        self.lastName = identity.lastName
        self.address1 = identity.address1
        self.address2 = identity.address2
        self.address3 = identity.address3
        self.city = identity.city
        self.state = identity.state
        self.postalCode = identity.postalCode
        self.country = identity.country
        self.company = identity.company
        self.email = identity.email
        self.phone = identity.phone
        self.ssn = identity.ssn
        self.username = identity.username
        self.passportNumber = identity.passportNumber
        self.licenseNumber = identity.licenseNumber
    }

    public init(
        title: String? = nil,
        firstName: String? = nil,
        middleName: String? = nil,
        lastName: String? = nil,
        address1: String? = nil,
        address2: String? = nil,
        address3: String? = nil,
        city: String? = nil,
        state: String? = nil,
        postalCode: String? = nil,
        country: String? = nil,
        company: String? = nil,
        email: String? = nil,
        phone: String? = nil,
        ssn: String? = nil,
        username: String? = nil,
        passportNumber: String? = nil,
        licenseNumber: String? = nil
    ) {
        self.title = title
        self.firstName = firstName
        self.middleName = middleName
        self.lastName = lastName
        self.address1 = address1
        self.address2 = address2
        self.address3 = address3
        self.city = city
        self.state = state
        self.postalCode = postalCode
        self.country = country
        self.company = company
        self.email = email
        self.phone = phone
        self.ssn = ssn
        self.username = username
        self.passportNumber = passportNumber
        self.licenseNumber = licenseNumber
    }
}

public struct SSHKeyEditDraft: Codable, Sendable, Equatable {
    public let privateKey: EditableSecretValue
    public let publicKey: String?
    public let keyFingerprint: String?

    public init(
        privateKey: EditableSecretValue = .empty,
        publicKey: String? = nil,
        keyFingerprint: String? = nil
    ) {
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.keyFingerprint = keyFingerprint
    }
}

public struct FieldEditDraft: Codable, Sendable, Equatable, Hashable {
    public let originalIndex: Int
    public let type: FieldType
    public let name: String?
    public let value: EditableSecretValue
    public let linkedID: Int?

    public init(
        originalIndex: Int,
        type: FieldType,
        name: String? = nil,
        value: EditableSecretValue = .empty,
        linkedID: Int? = nil
    ) {
        self.originalIndex = originalIndex
        self.type = type
        self.name = name
        self.value = value
        self.linkedID = linkedID
    }
}

// MARK: - Create Input & Patch

/// Input payload for creating a new vault cipher from the UI layer.
public struct CipherCreateInput: Codable, Sendable, Equatable {
    public var type: CipherType
    public var name: String
    public var notes: String?
    public var folderID: String?
    public var organizationID: String?
    public var collectionIDs: [String]
    public var favorite: Bool
    public var reprompt: Int
    public var login: PlaintextLogin?
    public var card: PlaintextCard?
    public var identity: PlaintextIdentity?
    public var secureNote: PlaintextSecureNote?
    public var sshKey: PlaintextSshKey?
    public var fields: [PlaintextField]

    public init(
        type: CipherType = .login,
        name: String,
        notes: String? = nil,
        folderID: String? = nil,
        organizationID: String? = nil,
        collectionIDs: [String] = [],
        favorite: Bool = false,
        reprompt: Int = 0,
        login: PlaintextLogin? = nil,
        card: PlaintextCard? = nil,
        identity: PlaintextIdentity? = nil,
        secureNote: PlaintextSecureNote? = nil,
        sshKey: PlaintextSshKey? = nil,
        fields: [PlaintextField] = []
    ) {
        self.type = type
        self.name = name
        self.notes = notes
        self.folderID = folderID
        self.organizationID = organizationID
        self.collectionIDs = collectionIDs
        self.favorite = favorite
        self.reprompt = reprompt
        self.login = login
        self.card = card
        self.identity = identity
        self.secureNote = secureNote
        self.sshKey = sshKey
        self.fields = fields
    }

    public func toPlaintextCipher() -> PlaintextCipher {
        PlaintextCipher(
            id: nil,
            type: type,
            name: name,
            notes: notes,
            folderID: folderID,
            organizationID: organizationID,
            collectionIDs: collectionIDs,
            favorite: favorite,
            reprompt: reprompt,
            edit: true,
            viewPassword: true,
            usesPerItemKey: false,
            login: login,
            card: card,
            identity: identity,
            secureNote: secureNote,
            sshKey: sshKey,
            fields: fields
        )
    }
}

public struct LoginPatch: Codable, Sendable, Equatable {
    public var username: SecretPatch<String>
    public var password: SecretPatch<String>
    public var totp: SecretPatch<String>
    public var uris: [PlaintextUri]?

    public init(
        username: SecretPatch<String> = .unchanged,
        password: SecretPatch<String> = .unchanged,
        totp: SecretPatch<String> = .unchanged,
        uris: [PlaintextUri]? = nil
    ) {
        self.username = username
        self.password = password
        self.totp = totp
        self.uris = uris
    }
}

public struct CardPatch: Codable, Sendable, Equatable {
    public var cardholderName: SecretPatch<String>
    public var brand: SecretPatch<String>
    public var number: SecretPatch<String>
    public var expMonth: SecretPatch<String>
    public var expYear: SecretPatch<String>
    public var code: SecretPatch<String>

    public init(
        cardholderName: SecretPatch<String> = .unchanged,
        brand: SecretPatch<String> = .unchanged,
        number: SecretPatch<String> = .unchanged,
        expMonth: SecretPatch<String> = .unchanged,
        expYear: SecretPatch<String> = .unchanged,
        code: SecretPatch<String> = .unchanged
    ) {
        self.cardholderName = cardholderName
        self.brand = brand
        self.number = number
        self.expMonth = expMonth
        self.expYear = expYear
        self.code = code
    }
}

public struct IdentityPatch: Codable, Sendable, Equatable {
    public var title: SecretPatch<String>
    public var firstName: SecretPatch<String>
    public var middleName: SecretPatch<String>
    public var lastName: SecretPatch<String>
    public var address1: SecretPatch<String>
    public var address2: SecretPatch<String>
    public var address3: SecretPatch<String>
    public var city: SecretPatch<String>
    public var state: SecretPatch<String>
    public var postalCode: SecretPatch<String>
    public var country: SecretPatch<String>
    public var company: SecretPatch<String>
    public var email: SecretPatch<String>
    public var phone: SecretPatch<String>
    public var ssn: SecretPatch<String>
    public var username: SecretPatch<String>
    public var passportNumber: SecretPatch<String>
    public var licenseNumber: SecretPatch<String>

    public init(
        title: SecretPatch<String> = .unchanged,
        firstName: SecretPatch<String> = .unchanged,
        middleName: SecretPatch<String> = .unchanged,
        lastName: SecretPatch<String> = .unchanged,
        address1: SecretPatch<String> = .unchanged,
        address2: SecretPatch<String> = .unchanged,
        address3: SecretPatch<String> = .unchanged,
        city: SecretPatch<String> = .unchanged,
        state: SecretPatch<String> = .unchanged,
        postalCode: SecretPatch<String> = .unchanged,
        country: SecretPatch<String> = .unchanged,
        company: SecretPatch<String> = .unchanged,
        email: SecretPatch<String> = .unchanged,
        phone: SecretPatch<String> = .unchanged,
        ssn: SecretPatch<String> = .unchanged,
        username: SecretPatch<String> = .unchanged,
        passportNumber: SecretPatch<String> = .unchanged,
        licenseNumber: SecretPatch<String> = .unchanged
    ) {
        self.title = title
        self.firstName = firstName
        self.middleName = middleName
        self.lastName = lastName
        self.address1 = address1
        self.address2 = address2
        self.address3 = address3
        self.city = city
        self.state = state
        self.postalCode = postalCode
        self.country = country
        self.company = company
        self.email = email
        self.phone = phone
        self.ssn = ssn
        self.username = username
        self.passportNumber = passportNumber
        self.licenseNumber = licenseNumber
    }
}

public struct SSHKeyPatch: Codable, Sendable, Equatable {
    public var privateKey: SecretPatch<String>
    public var publicKey: SecretPatch<String>
    public var keyFingerprint: SecretPatch<String>

    public init(
        privateKey: SecretPatch<String> = .unchanged,
        publicKey: SecretPatch<String> = .unchanged,
        keyFingerprint: SecretPatch<String> = .unchanged
    ) {
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.keyFingerprint = keyFingerprint
    }
}

public struct FieldPatch: Codable, Sendable, Equatable {
    /// Original index in the existing cipher's `fields` array when preserving an unchanged hidden value.
    public var originalIndex: Int?
    public var type: FieldType
    public var name: String?
    public var value: SecretPatch<String>
    public var linkedID: Int?

    public init(
        originalIndex: Int? = nil,
        type: FieldType,
        name: String? = nil,
        value: SecretPatch<String>,
        linkedID: Int? = nil
    ) {
        self.originalIndex = originalIndex
        self.type = type
        self.name = name
        self.value = value
        self.linkedID = linkedID
    }
}

/// Partial update delta applied to an existing cipher strictly inside Core.
public struct CipherPatch: Codable, Sendable, Equatable {
    public var expectedVersion: Data?
    public let cipherID: String
    public var name: String?
    public var folderID: SecretPatch<String>
    public var favorite: Bool?
    public var reprompt: Int?
    public var notes: SecretPatch<String>
    public var login: LoginPatch?
    public var card: CardPatch?
    public var identity: IdentityPatch?
    public var secureNote: PlaintextSecureNote?
    public var sshKey: SSHKeyPatch?
    public var fields: [FieldPatch]?
    public var repromptPassword: String?

    public init(
        cipherID: String,
        name: String? = nil,
        folderID: SecretPatch<String> = .unchanged,
        favorite: Bool? = nil,
        reprompt: Int? = nil,
        notes: SecretPatch<String> = .unchanged,
        login: LoginPatch? = nil,
        card: CardPatch? = nil,
        identity: IdentityPatch? = nil,
        secureNote: PlaintextSecureNote? = nil,
        sshKey: SSHKeyPatch? = nil,
        fields: [FieldPatch]? = nil,
        repromptPassword: String? = nil
    ) {
        self.cipherID = cipherID
        self.name = name
        self.folderID = folderID
        self.favorite = favorite
        self.reprompt = reprompt
        self.notes = notes
        self.login = login
        self.card = card
        self.identity = identity
        self.secureNote = secureNote
        self.sshKey = sshKey
        self.fields = fields
        self.repromptPassword = repromptPassword
    }
}

/// Errors raised when applying a `CipherPatch` violates organization permissions or cipher invariants.
public enum CipherPatchError: Error, Sendable, Equatable, LocalizedError {
    case readOnlyCipher
    case restrictedFieldMutation(String)
    case invalidFieldReference

    public var errorDescription: String? {
        switch self {
        case .readOnlyCipher:
            return "This item cannot be edited with your organization permissions."
        case .restrictedFieldMutation(let field):
            return "Modifying '\(field)' is restricted by organization permissions."
        case .invalidFieldReference:
            return "Referenced hidden custom field no longer exists."
        }
    }
}

extension PlaintextCipher {
    /// Applies a `CipherPatch` to an authoritative decrypted cipher inside Core, enforcing
    /// `edit` and `viewPassword` organization restrictions and preserving immutable secrets
    /// (passkeys, attachments, password history).
    public func applying(_ patch: CipherPatch) throws -> PlaintextCipher {
        guard edit else {
            throw CipherPatchError.readOnlyCipher
        }

        var updated = self
        if let name = patch.name {
            updated.name = name
        }
        updated.folderID = Self.applySecretPatch(patch.folderID, to: updated.folderID)
        if let favorite = patch.favorite {
            updated.favorite = favorite
        }
        if let reprompt = patch.reprompt {
            updated.reprompt = reprompt
        }
        updated.notes = Self.applySecretPatch(patch.notes, to: updated.notes)

        if let loginPatch = patch.login, updated.type == .login {
            if !viewPassword {
                if case .unchanged = loginPatch.password {} else {
                    throw CipherPatchError.restrictedFieldMutation("password")
                }
                if case .unchanged = loginPatch.totp {} else {
                    throw CipherPatchError.restrictedFieldMutation("totp")
                }
            }
            var login = updated.login ?? PlaintextLogin()
            login.username = Self.applySecretPatch(loginPatch.username, to: login.username)
            login.password = Self.applySecretPatch(loginPatch.password, to: login.password)
            login.totp = Self.applySecretPatch(loginPatch.totp, to: login.totp)
            if let uris = loginPatch.uris {
                login.uris = uris
            }
            updated.login = login
        }

        if let cardPatch = patch.card, updated.type == .card {
            if !viewPassword {
                if case .unchanged = cardPatch.code {} else {
                    throw CipherPatchError.restrictedFieldMutation("cardCode")
                }
            }
            var card = updated.card ?? PlaintextCard()
            card.cardholderName = Self.applySecretPatch(cardPatch.cardholderName, to: card.cardholderName)
            card.brand = Self.applySecretPatch(cardPatch.brand, to: card.brand)
            card.number = Self.applySecretPatch(cardPatch.number, to: card.number)
            card.expMonth = Self.applySecretPatch(cardPatch.expMonth, to: card.expMonth)
            card.expYear = Self.applySecretPatch(cardPatch.expYear, to: card.expYear)
            card.code = Self.applySecretPatch(cardPatch.code, to: card.code)
            updated.card = card
        }

        if let identityPatch = patch.identity, updated.type == .identity {
            var identity = updated.identity ?? PlaintextIdentity()
            identity.title = Self.applySecretPatch(identityPatch.title, to: identity.title)
            identity.firstName = Self.applySecretPatch(identityPatch.firstName, to: identity.firstName)
            identity.middleName = Self.applySecretPatch(identityPatch.middleName, to: identity.middleName)
            identity.lastName = Self.applySecretPatch(identityPatch.lastName, to: identity.lastName)
            identity.address1 = Self.applySecretPatch(identityPatch.address1, to: identity.address1)
            identity.address2 = Self.applySecretPatch(identityPatch.address2, to: identity.address2)
            identity.address3 = Self.applySecretPatch(identityPatch.address3, to: identity.address3)
            identity.city = Self.applySecretPatch(identityPatch.city, to: identity.city)
            identity.state = Self.applySecretPatch(identityPatch.state, to: identity.state)
            identity.postalCode = Self.applySecretPatch(identityPatch.postalCode, to: identity.postalCode)
            identity.country = Self.applySecretPatch(identityPatch.country, to: identity.country)
            identity.company = Self.applySecretPatch(identityPatch.company, to: identity.company)
            identity.email = Self.applySecretPatch(identityPatch.email, to: identity.email)
            identity.phone = Self.applySecretPatch(identityPatch.phone, to: identity.phone)
            identity.ssn = Self.applySecretPatch(identityPatch.ssn, to: identity.ssn)
            identity.username = Self.applySecretPatch(identityPatch.username, to: identity.username)
            identity.passportNumber = Self.applySecretPatch(identityPatch.passportNumber, to: identity.passportNumber)
            identity.licenseNumber = Self.applySecretPatch(identityPatch.licenseNumber, to: identity.licenseNumber)
            updated.identity = identity
        }

        if let secureNote = patch.secureNote, updated.type == .secureNote {
            updated.secureNote = secureNote
        }

        if let sshPatch = patch.sshKey, updated.type == .sshKey {
            if !viewPassword {
                if case .unchanged = sshPatch.privateKey {} else {
                    throw CipherPatchError.restrictedFieldMutation("sshPrivateKey")
                }
            }
            var ssh = updated.sshKey ?? PlaintextSshKey()
            ssh.privateKey = Self.applySecretPatch(sshPatch.privateKey, to: ssh.privateKey)
            ssh.publicKey = Self.applySecretPatch(sshPatch.publicKey, to: ssh.publicKey)
            ssh.keyFingerprint = Self.applySecretPatch(sshPatch.keyFingerprint, to: ssh.keyFingerprint)
            updated.sshKey = ssh
        }

        if let fieldPatches = patch.fields {
            let existingFields = updated.fields
            var resolved: [PlaintextField] = []
            resolved.reserveCapacity(fieldPatches.count)
            var usedOriginalIndices = Set<Int>()

            if !viewPassword {
                let existingHiddenIndices = Set(
                    existingFields.enumerated().compactMap { $0.element.type == .hidden ? $0.offset : nil }
                )
                let retainedHiddenIndices = Set(
                    fieldPatches.compactMap { entry -> Int? in
                        guard entry.type == .hidden,
                              case .unchanged = entry.value,
                              let idx = entry.originalIndex else { return nil }
                        return idx
                    }
                )
                if !existingHiddenIndices.isSubset(of: retainedHiddenIndices) {
                    throw CipherPatchError.restrictedFieldMutation("hiddenCustomField")
                }
            }

            for entry in fieldPatches {
                if let idx = entry.originalIndex {
                    guard existingFields.indices.contains(idx) else {
                        throw CipherPatchError.invalidFieldReference
                    }
                    guard usedOriginalIndices.insert(idx).inserted else {
                        throw CipherPatchError.invalidFieldReference
                    }
                }

                let value: String?
                switch entry.value {
                case .unchanged:
                    guard let idx = entry.originalIndex, existingFields.indices.contains(idx) else {
                        throw CipherPatchError.invalidFieldReference
                    }
                    if !viewPassword && existingFields[idx].type == .hidden && entry.type != .hidden {
                        throw CipherPatchError.restrictedFieldMutation("hiddenCustomField")
                    }
                    value = existingFields[idx].value
                case .replace(let newValue):
                    if !viewPassword && entry.type == .hidden {
                        throw CipherPatchError.restrictedFieldMutation("hiddenCustomField")
                    }
                    value = newValue.isEmpty ? nil : newValue
                case .clear:
                    if !viewPassword && entry.type == .hidden {
                        throw CipherPatchError.restrictedFieldMutation("hiddenCustomField")
                    }
                    value = nil
                }

                resolved.append(
                    PlaintextField(
                        type: entry.type,
                        name: entry.name,
                        value: value,
                        linkedID: entry.type == .linked ? entry.linkedID : nil
                    )
                )
            }
            updated.fields = resolved
        }

        return updated
    }

    private static func applySecretPatch(_ patch: SecretPatch<String>, to current: String?) -> String? {
        switch patch {
        case .unchanged:
            return current
        case .replace(let newValue):
            return newValue.isEmpty ? nil : newValue
        case .clear:
            return nil
        }
    }
}
