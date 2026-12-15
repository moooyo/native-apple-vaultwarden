import Foundation
import VaultPrimitives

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

