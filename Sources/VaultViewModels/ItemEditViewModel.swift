import Foundation
import Observation
import VaultCoreAPI
import VaultGenerators
import VaultProtocol

/// Identifiable editable wrapper for a login URI entry.
public struct EditableLoginURI: Identifiable, Sendable, Equatable, Hashable {
    public let id: UUID
    public var uri: String
    public var match: UriMatchType?

    public init(id: UUID = UUID(), uri: String = "", match: UriMatchType? = nil) {
        self.id = id
        self.uri = uri
        self.match = match
    }
}

/// Identifiable editable wrapper for a custom field entry.
public struct EditableCustomField: Identifiable, Sendable, Equatable, Hashable {
    public let id: UUID
    public var type: FieldType
    public var name: String
    public var value: String
    public var linkedID: Int?

    public init(
        id: UUID = UUID(),
        type: FieldType = .text,
        name: String = "",
        value: String = "",
        linkedID: Int? = nil
    ) {
        self.id = id
        self.type = type
        self.name = name
        self.value = value
        self.linkedID = linkedID
    }
}

/// Unified iOS and macOS cipher editor ViewModel covering all 5 cipher types with
/// identical validation rules across platforms.
@MainActor
@Observable
public final class ItemEditViewModel {
    public enum ValidationError: Error, Equatable, Sendable, LocalizedError {
        case emptyName
        case invalidTOTPSeed(String)
        case incompleteSSHKey

        public var errorDescription: String? {
            switch self {
            case .emptyName:
                return "Item name is required."
            case .invalidTOTPSeed(let detail):
                return "Invalid authenticator key: \(detail)"
            case .incompleteSSHKey:
                return "SSH key requires a private key, public key, and key fingerprint."
            }
        }
    }

    public let isEditing: Bool
    public let existingCipherID: String?

    public var type: CipherType
    public var name: String = ""
    public var notes: String = ""
    public var folderID: String?
    public var favorite: Bool = false
    public var reprompt: Bool = false
    public var fields: [EditableCustomField] = []

    // Login
    public var loginUsername: String = ""
    public var loginPassword: String = ""
    public var loginTOTP: String = ""
    public var loginURIs: [EditableLoginURI] = []

    // Secure Note
    public var secureNoteType: SecureNoteType = .generic

    // Card
    public var cardholderName: String = ""
    public var cardBrand: String = ""
    public var cardNumber: String = ""
    public var cardExpMonth: String = ""
    public var cardExpYear: String = ""
    public var cardCode: String = ""

    // Identity
    public var identityTitle: String = ""
    public var identityFirstName: String = ""
    public var identityMiddleName: String = ""
    public var identityLastName: String = ""
    public var identityUsername: String = ""
    public var identityCompany: String = ""
    public var identitySSN: String = ""
    public var identityPassportNumber: String = ""
    public var identityLicenseNumber: String = ""
    public var identityEmail: String = ""
    public var identityPhone: String = ""
    public var identityAddress1: String = ""
    public var identityAddress2: String = ""
    public var identityAddress3: String = ""
    public var identityCity: String = ""
    public var identityState: String = ""
    public var identityPostalCode: String = ""
    public var identityCountry: String = ""

    // SSH Key
    public var sshPrivateKey: String = ""
    public var sshPublicKey: String = ""
    public var sshKeyFingerprint: String = ""

    public private(set) var isSaving: Bool = false
    public var errorMessage: String?

    private let core: any VaultCoreServicing
    private let originalLoginTOTP: String?
    private let preservedOrganizationID: String?
    private let preservedCollectionIDs: [String]
    private let preservedEdit: Bool
    private let preservedViewPassword: Bool

    /// Whether the active account has organization permission to view/reveal passwords and hidden secrets.
    public var canViewPassword: Bool { preservedViewPassword }
    private let preservedUsesPerItemKey: Bool
    private let preservedPasskeys: [PlaintextPasskey]
    private let preservedPasswordRevisionDate: Date?
    private let preservedAttachments: [PlaintextAttachment]
    private let preservedPasswordHistory: [PlaintextPasswordHistory]
    private let preservedRevisionDate: Date?
    private let preservedCreationDate: Date?
    private let preservedDeletedDate: Date?
    private let preservedArchivedDate: Date?

    /// Creates a draft editor for a new cipher of `type`.
    public init(
        core: any VaultCoreServicing,
        type: CipherType = .login,
        folderID: String? = nil
    ) {
        self.core = core
        self.isEditing = false
        self.existingCipherID = nil
        self.type = type
        self.folderID = folderID
        if type == .login {
            self.loginURIs = [EditableLoginURI()]
        }
        self.originalLoginTOTP = nil
        self.preservedOrganizationID = nil
        self.preservedCollectionIDs = []
        self.preservedEdit = true
        self.preservedViewPassword = true
        self.preservedUsesPerItemKey = false
        self.preservedPasskeys = []
        self.preservedPasswordRevisionDate = nil
        self.preservedAttachments = []
        self.preservedPasswordHistory = []
        self.preservedRevisionDate = nil
        self.preservedCreationDate = nil
        self.preservedDeletedDate = nil
        self.preservedArchivedDate = nil
    }

    /// Creates an editor pre-populated with an existing decrypted cipher.
    public init(
        core: any VaultCoreServicing,
        existing: PlaintextCipher
    ) {
        self.core = core
        self.isEditing = existing.id != nil
        self.existingCipherID = existing.id
        self.type = existing.type
        self.name = existing.name
        self.notes = existing.notes ?? ""
        self.folderID = existing.folderID
        self.favorite = existing.favorite
        self.reprompt = existing.reprompt != 0
        self.fields = existing.fields.map {
            EditableCustomField(
                type: $0.type,
                name: $0.name ?? "",
                value: $0.value ?? "",
                linkedID: $0.linkedID
            )
        }

        self.loginUsername = existing.login?.username ?? ""
        self.loginPassword = existing.login?.password ?? ""
        self.loginTOTP = existing.login?.totp ?? ""
        self.originalLoginTOTP = existing.login?.totp
        self.loginURIs = (existing.login?.uris ?? []).map {
            EditableLoginURI(uri: $0.uri, match: $0.match)
        }

        self.secureNoteType = existing.secureNote?.type ?? .generic

        self.cardholderName = existing.card?.cardholderName ?? ""
        self.cardBrand = existing.card?.brand ?? ""
        self.cardNumber = existing.card?.number ?? ""
        self.cardExpMonth = existing.card?.expMonth ?? ""
        self.cardExpYear = existing.card?.expYear ?? ""
        self.cardCode = existing.card?.code ?? ""

        self.identityTitle = existing.identity?.title ?? ""
        self.identityFirstName = existing.identity?.firstName ?? ""
        self.identityMiddleName = existing.identity?.middleName ?? ""
        self.identityLastName = existing.identity?.lastName ?? ""
        self.identityUsername = existing.identity?.username ?? ""
        self.identityCompany = existing.identity?.company ?? ""
        self.identitySSN = existing.identity?.ssn ?? ""
        self.identityPassportNumber = existing.identity?.passportNumber ?? ""
        self.identityLicenseNumber = existing.identity?.licenseNumber ?? ""
        self.identityEmail = existing.identity?.email ?? ""
        self.identityPhone = existing.identity?.phone ?? ""
        self.identityAddress1 = existing.identity?.address1 ?? ""
        self.identityAddress2 = existing.identity?.address2 ?? ""
        self.identityAddress3 = existing.identity?.address3 ?? ""
        self.identityCity = existing.identity?.city ?? ""
        self.identityState = existing.identity?.state ?? ""
        self.identityPostalCode = existing.identity?.postalCode ?? ""
        self.identityCountry = existing.identity?.country ?? ""

        self.sshPrivateKey = existing.sshKey?.privateKey ?? ""
        self.sshPublicKey = existing.sshKey?.publicKey ?? ""
        self.sshKeyFingerprint = existing.sshKey?.keyFingerprint ?? ""

        self.preservedOrganizationID = existing.organizationID
        self.preservedCollectionIDs = existing.collectionIDs
        self.preservedEdit = existing.edit
        self.preservedViewPassword = existing.viewPassword
        self.preservedUsesPerItemKey = existing.usesPerItemKey
        self.preservedPasskeys = existing.login?.passkeys ?? []
        self.preservedPasswordRevisionDate = existing.login?.passwordRevisionDate
        self.preservedAttachments = existing.attachments
        self.preservedPasswordHistory = existing.passwordHistory
        self.preservedRevisionDate = existing.revisionDate
        self.preservedCreationDate = existing.creationDate
        self.preservedDeletedDate = existing.deletedDate
        self.preservedArchivedDate = existing.archivedDate
    }

    // MARK: - Collection Helpers

    public func addURI(uri: String = "", match: UriMatchType? = nil) {
        loginURIs.append(EditableLoginURI(uri: uri, match: match))
    }

    public func removeURI(id: UUID) {
        loginURIs.removeAll { $0.id == id }
    }

    public func addCustomField(type: FieldType = .text) {
        fields.append(EditableCustomField(type: type))
    }

    public func removeCustomField(id: UUID) {
        fields.removeAll { $0.id == id }
    }

    // MARK: - Validation & Serialization

    /// Returns the first validation failure, or `nil` when the draft is valid.
    public var validationError: ValidationError? {
        do {
            try validate()
            return nil
        } catch let error as ValidationError {
            return error
        } catch {
            return nil
        }
    }

    public var isValid: Bool {
        validationError == nil
    }

    /// Validates all cross-platform invariants before persistence.
    public func validate() throws {
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ValidationError.emptyName
        }

        switch type {
        case .login:
            let trimmedTOTP = loginTOTP.trimmingCharacters(in: .whitespacesAndNewlines)
            let originalTrimmed = originalLoginTOTP?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if !trimmedTOTP.isEmpty && trimmedTOTP != originalTrimmed {
                do {
                    _ = try TOTP.parse(trimmedTOTP)
                } catch {
                    throw ValidationError.invalidTOTPSeed(String(describing: error))
                }
            }

        case .sshKey:
            let ssh = PlaintextSshKey(
                privateKey: nonEmptyTrimmed(sshPrivateKey),
                publicKey: nonEmptyTrimmed(sshPublicKey),
                keyFingerprint: nonEmptyTrimmed(sshKeyFingerprint)
            )
            guard ssh.isComplete else {
                throw ValidationError.incompleteSSHKey
            }

        case .secureNote, .card, .identity:
            break
        }
    }

    /// Validates and builds the canonical `PlaintextCipher` draft.
    public func buildPlaintextCipher() throws -> PlaintextCipher {
        try validate()

        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedFields = fields.compactMap { field -> PlaintextField? in
            let trimmedFieldName = field.name.trimmingCharacters(in: .whitespacesAndNewlines)
            let hasValue = !field.value.isEmpty
            guard !trimmedFieldName.isEmpty || hasValue || field.linkedID != nil else {
                return nil
            }
            return PlaintextField(
                type: field.type,
                name: trimmedFieldName.isEmpty ? nil : trimmedFieldName,
                value: field.value.isEmpty ? nil : field.value,
                linkedID: field.type == .linked ? field.linkedID : nil
            )
        }

        var loginPayload: PlaintextLogin?
        var secureNotePayload: PlaintextSecureNote?
        var cardPayload: PlaintextCard?
        var identityPayload: PlaintextIdentity?
        var sshKeyPayload: PlaintextSshKey?

        switch type {
        case .login:
            let normalizedURIs = loginURIs.compactMap { entry -> PlaintextUri? in
                let trimmedURI = entry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmedURI.isEmpty else { return nil }
                return PlaintextUri(uri: trimmedURI, match: entry.match)
            }
            loginPayload = PlaintextLogin(
                username: nonEmptyTrimmed(loginUsername),
                password: loginPassword.isEmpty ? nil : loginPassword,
                totp: nonEmptyTrimmed(loginTOTP),
                uris: normalizedURIs,
                passkeys: preservedPasskeys,
                passwordRevisionDate: preservedPasswordRevisionDate
            )

        case .secureNote:
            secureNotePayload = PlaintextSecureNote(type: secureNoteType)

        case .card:
            cardPayload = PlaintextCard(
                cardholderName: nonEmptyTrimmed(cardholderName),
                brand: nonEmptyTrimmed(cardBrand),
                number: nonEmptyTrimmed(cardNumber),
                expMonth: nonEmptyTrimmed(cardExpMonth),
                expYear: nonEmptyTrimmed(cardExpYear),
                code: nonEmptyTrimmed(cardCode)
            )

        case .identity:
            identityPayload = PlaintextIdentity(
                title: nonEmptyTrimmed(identityTitle),
                firstName: nonEmptyTrimmed(identityFirstName),
                middleName: nonEmptyTrimmed(identityMiddleName),
                lastName: nonEmptyTrimmed(identityLastName),
                address1: nonEmptyTrimmed(identityAddress1),
                address2: nonEmptyTrimmed(identityAddress2),
                address3: nonEmptyTrimmed(identityAddress3),
                city: nonEmptyTrimmed(identityCity),
                state: nonEmptyTrimmed(identityState),
                postalCode: nonEmptyTrimmed(identityPostalCode),
                country: nonEmptyTrimmed(identityCountry),
                company: nonEmptyTrimmed(identityCompany),
                email: nonEmptyTrimmed(identityEmail),
                phone: nonEmptyTrimmed(identityPhone),
                ssn: nonEmptyTrimmed(identitySSN),
                username: nonEmptyTrimmed(identityUsername),
                passportNumber: nonEmptyTrimmed(identityPassportNumber),
                licenseNumber: nonEmptyTrimmed(identityLicenseNumber)
            )

        case .sshKey:
            sshKeyPayload = PlaintextSshKey(
                privateKey: sshPrivateKey.trimmingCharacters(in: .whitespacesAndNewlines),
                publicKey: sshPublicKey.trimmingCharacters(in: .whitespacesAndNewlines),
                keyFingerprint: sshKeyFingerprint.trimmingCharacters(in: .whitespacesAndNewlines)
            )
        }

        return PlaintextCipher(
            id: existingCipherID,
            type: type,
            name: trimmedName,
            notes: nonEmpty(notes),
            folderID: nonEmptyTrimmed(folderID),
            organizationID: preservedOrganizationID,
            collectionIDs: preservedCollectionIDs,
            favorite: favorite,
            reprompt: reprompt ? 1 : 0,
            edit: preservedEdit,
            viewPassword: preservedViewPassword,
            usesPerItemKey: preservedUsesPerItemKey,
            login: loginPayload,
            card: cardPayload,
            identity: identityPayload,
            secureNote: secureNotePayload,
            sshKey: sshKeyPayload,
            fields: normalizedFields,
            attachments: preservedAttachments,
            passwordHistory: preservedPasswordHistory,
            revisionDate: preservedRevisionDate,
            creationDate: preservedCreationDate,
            deletedDate: preservedDeletedDate,
            archivedDate: preservedArchivedDate
        )
    }

    /// Validates and saves the cipher via `core.createCipher` or `core.updateCipher`.
    @discardableResult
    public func save(accountID: String) async throws -> CipherSummary {
        errorMessage = nil
        let cipher: PlaintextCipher
        do {
            cipher = try buildPlaintextCipher()
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }

        isSaving = true
        defer { isSaving = false }

        do {
            if isEditing, existingCipherID != nil {
                return try await core.updateCipher(accountID: accountID, cipher: cipher)
            } else {
                return try await core.createCipher(accountID: accountID, draft: cipher)
            }
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    // MARK: - Private Helpers

    private func nonEmptyTrimmed(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private func nonEmpty(_ value: String) -> String? {
        value.isEmpty ? nil : value
    }
}
