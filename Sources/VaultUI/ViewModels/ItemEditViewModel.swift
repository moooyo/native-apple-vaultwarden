import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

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
    public let originalIndex: Int?
    public let isRedacted: Bool
    public var type: FieldType
    public var name: String
    public var value: String
    public var linkedID: Int?

    public init(
        id: UUID = UUID(),
        originalIndex: Int? = nil,
        isRedacted: Bool = false,
        type: FieldType = .text,
        name: String = "",
        value: String = "",
        linkedID: Int? = nil
    ) {
        self.id = id
        self.originalIndex = originalIndex
        self.isRedacted = isRedacted
        self.type = type
        self.name = name
        self.value = value
        self.linkedID = linkedID
    }
}

/// Unified iOS and macOS cipher editor ViewModel covering all 5 cipher types with
/// identical validation rules and redacted tri-state patch generation.
@MainActor
@Observable
public final class ItemEditViewModel {
    public enum ValidationError: Error, Equatable, Sendable, LocalizedError {
        case emptyName
        case invalidTOTPSeed(String)
        case incompleteSSHKey
        case missingOrganizationCollection

        public var errorDescription: String? {
            switch self {
            case .emptyName:
                return "Item name is required."
            case .invalidTOTPSeed(let detail):
                return "Invalid authenticator key: \(detail)"
            case .incompleteSSHKey:
                return "SSH key requires a private key, public key, and key fingerprint."
            case .missingOrganizationCollection:
                return "Select at least one collection for an organization item."
            }
        }
    }

    public let isEditing: Bool
    public let existingCipherID: String?
    @ObservationIgnored private var baseVersion: Data?

    public var type: CipherType
    public var name: String = ""
    public var notes: String = ""
    public var folderID: String?
    public var organizationID: String? {
        didSet {
            if !isEditing && oldValue != organizationID {
                selectedCollectionIDs = []
            }
        }
    }
    public var selectedCollectionIDs: Set<String> = []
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

    /// Whether the active account has organization permission to view/edit passwords and hidden secrets.
    public var canViewPassword: Bool { preservedViewPassword }
    public private(set) var isPasswordRedacted: Bool = false
    public private(set) var isTOTPRedacted: Bool = false
    public private(set) var isCardCodeRedacted: Bool = false
    public private(set) var isSSHPrivateKeyRedacted: Bool = false

    public private(set) var hasRepromptPassword: Bool = false

    @ObservationIgnored private let service: any VaultItemServicing
    @ObservationIgnored private let passwordGenerator: @Sendable () throws -> String
    @ObservationIgnored private let originalLoginTOTP: String?
    @ObservationIgnored private var originalCollectionIDs: Set<String>
    @ObservationIgnored private var lastCommittedPatch: CipherPatch?
    @ObservationIgnored private let preservedViewPassword: Bool
    @ObservationIgnored private let existingReprompt: Int
    @ObservationIgnored private var repromptPassword: String? {
        didSet {
            let next = !(repromptPassword?.isEmpty ?? true)
            if hasRepromptPassword != next {
                hasRepromptPassword = next
            }
        }
    }
    @ObservationIgnored private var generation: UInt64 = 0

    /// Whether saving edits to this cipher requires a master-password reprompt that has not yet been provided.
    public var requiresRepromptForSave: Bool {
        isEditing && existingReprompt != 0 && !hasRepromptPassword
    }

    /// Applies a scanned `otpauth://` or `steam://` QR code payload to `loginTOTP`,
    /// auto-populating `name` and `loginUsername` only when those fields are currently empty.
    @discardableResult
    public func applyScannedTOTP(_ rawPayload: String) throws -> TOTPConfiguration {
        guard type == .login else {
            throw VaultCoreError.invalidInput("Authenticator keys can only be added to login items.")
        }
        guard !isTOTPRedacted, canViewPassword else {
            throw VaultCoreError.invalidInput("Authenticator key cannot be modified due to organization policy.")
        }
        let (uri, configuration) = try TOTPQRCodeDecoder.validateScannedPayload(rawPayload)
        loginTOTP = uri

        if name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            if let issuer = configuration.issuer?.trimmingCharacters(in: .whitespacesAndNewlines), !issuer.isEmpty {
                name = issuer
            } else if let account = configuration.accountName?.trimmingCharacters(in: .whitespacesAndNewlines), !account.isEmpty {
                name = account
            }
        }
        if loginUsername.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           let account = configuration.accountName?.trimmingCharacters(in: .whitespacesAndNewlines),
           !account.isEmpty {
            loginUsername = account
        }
        return configuration
    }

    /// Generates a new login password using the injected generator and assigns it to `loginPassword`.
    @discardableResult
    public func generateLoginPassword() -> String? {
        guard let generated = try? passwordGenerator() else { return nil }
        loginPassword = generated
        return generated
    }

    /// Live password strength level for the current `loginPassword`.
    public var loginPasswordStrength: PasswordStrengthLevel {
        guard !loginPassword.isEmpty else { return .veryWeak }
        let bits = PasswordGenerator.entropyBits(for: loginPassword)
        return PasswordGenerator.strengthLevel(forEntropyBits: bits)
    }

    /// Creates a draft editor for a new cipher of `type`.
    public init(
        core: any VaultItemServicing,
        type: CipherType = .login,
        folderID: String? = nil,
        organizationID: String? = nil,
        collectionIDs: [String] = [],
        passwordGenerator: @escaping @Sendable () throws -> String = { try PasswordGenerator.generate() }
    ) {
        self.service = core
        self.passwordGenerator = passwordGenerator
        self.isEditing = false
        self.existingCipherID = nil
        self.type = type
        self.folderID = folderID
        self.organizationID = organizationID
        self.selectedCollectionIDs = Set(collectionIDs)
        self.originalCollectionIDs = []
        if type == .login {
            self.loginURIs = [EditableLoginURI()]
        }
        self.originalLoginTOTP = nil
        self.preservedViewPassword = true
        self.existingReprompt = 0
        self.repromptPassword = nil
        self.hasRepromptPassword = false
    }

    /// Creates an editor pre-populated with a redacted `CipherEditDraft` returned by Core.
    public init(
        core: any VaultItemServicing,
        existing: CipherEditDraft,
        repromptPassword: String? = nil,
        passwordGenerator: @escaping @Sendable () throws -> String = { try PasswordGenerator.generate() }
    ) {
        self.service = core
        self.passwordGenerator = passwordGenerator
        self.isEditing = true
        self.existingCipherID = existing.cipherID
        self.baseVersion = existing.baseVersion
        self.type = existing.type
        self.name = existing.name
        self.notes = existing.notes.stringValue
        self.folderID = existing.folderID
        self.organizationID = existing.organizationID
        let initialCollections = Set(existing.collectionIDs)
        self.selectedCollectionIDs = initialCollections
        self.originalCollectionIDs = initialCollections
        self.favorite = existing.favorite
        self.reprompt = existing.reprompt != 0
        self.fields = existing.fields.map {
            EditableCustomField(
                originalIndex: $0.originalIndex,
                isRedacted: $0.value.isRedacted,
                type: $0.type,
                name: $0.name ?? "",
                value: $0.value.stringValue,
                linkedID: $0.linkedID
            )
        }

        self.loginUsername = existing.login?.username ?? ""
        self.loginPassword = existing.login?.password.stringValue ?? ""
        self.isPasswordRedacted = existing.login?.password.isRedacted ?? false
        self.loginTOTP = existing.login?.totp.stringValue ?? ""
        self.isTOTPRedacted = existing.login?.totp.isRedacted ?? false
        self.originalLoginTOTP = existing.login?.totp.isRedacted == true ? nil : existing.login?.totp.stringValue
        self.loginURIs = (existing.login?.uris ?? []).map {
            EditableLoginURI(uri: $0.uri, match: $0.match)
        }

        self.secureNoteType = existing.secureNote?.type ?? .generic

        self.cardholderName = existing.card?.cardholderName ?? ""
        self.cardBrand = existing.card?.brand ?? ""
        self.cardNumber = existing.card?.number ?? ""
        self.cardExpMonth = existing.card?.expMonth ?? ""
        self.cardExpYear = existing.card?.expYear ?? ""
        self.cardCode = existing.card?.code.stringValue ?? ""
        self.isCardCodeRedacted = existing.card?.code.isRedacted ?? false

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

        self.isSSHPrivateKeyRedacted = existing.sshKey?.privateKey.isRedacted ?? false
        self.sshPrivateKey = existing.sshKey?.privateKey.stringValue ?? ""
        self.sshPublicKey = existing.sshKey?.publicKey ?? ""
        self.sshKeyFingerprint = existing.sshKey?.keyFingerprint ?? ""

        self.preservedViewPassword = existing.viewPassword
        self.existingReprompt = existing.reprompt
        let initialRepromptPassword = existing.reprompt != 0 ? repromptPassword : nil
        self.repromptPassword = initialRepromptPassword
        self.hasRepromptPassword = !(initialRepromptPassword?.isEmpty ?? true)
    }

    /// Supplies a freshly entered master password for saving a reprompt-protected cipher.
    public func setRepromptPassword(_ password: String?) {
        repromptPassword = password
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
        fields.removeAll { $0.id == id && !$0.isRedacted }
    }

    // MARK: - Validation & Serialization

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

    public func validate() throws {
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ValidationError.emptyName
        }

        if let orgID = nonEmptyTrimmed(organizationID),
           !orgID.isEmpty,
           (!isEditing || selectedCollectionIDs != originalCollectionIDs),
           selectedCollectionIDs.isEmpty {
            throw ValidationError.missingOrganizationCollection
        }

        switch type {
        case .login:
            if !isTOTPRedacted {
                let trimmedTOTP = loginTOTP.trimmingCharacters(in: .whitespacesAndNewlines)
                let originalTrimmed = originalLoginTOTP?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                if !trimmedTOTP.isEmpty && trimmedTOTP != originalTrimmed {
                    do {
                        _ = try TOTPQRCodeDecoder.validateSeed(trimmedTOTP)
                    } catch {
                        throw ValidationError.invalidTOTPSeed(String(describing: error))
                    }
                }
            }

        case .sshKey:
            if isSSHPrivateKeyRedacted || !canViewPassword {
                guard nonEmptyTrimmed(sshPublicKey) != nil,
                      nonEmptyTrimmed(sshKeyFingerprint) != nil else {
                    throw ValidationError.incompleteSSHKey
                }
            } else {
                let ssh = PlaintextSshKey(
                    privateKey: nonEmptyTrimmed(sshPrivateKey),
                    publicKey: nonEmptyTrimmed(sshPublicKey),
                    keyFingerprint: nonEmptyTrimmed(sshKeyFingerprint)
                )
                guard ssh.isComplete else {
                    throw ValidationError.incompleteSSHKey
                }
            }

        case .secureNote, .card, .identity:
            break
        }
    }

    /// Validates and builds a `CipherCreateInput` for creating a new cipher.
    public func buildCreateInput() throws -> CipherCreateInput {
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
            loginPayload = PlaintextLogin(
                username: nonEmptyTrimmed(loginUsername),
                password: loginPassword.isEmpty ? nil : loginPassword,
                totp: nonEmptyTrimmed(loginTOTP),
                uris: normalizedURIs()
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

        let effectiveOrgID = nonEmptyTrimmed(organizationID)
        return CipherCreateInput(
            type: type,
            name: trimmedName,
            notes: nonEmpty(notes),
            folderID: nonEmptyTrimmed(folderID),
            organizationID: effectiveOrgID,
            collectionIDs: effectiveOrgID != nil ? Array(selectedCollectionIDs).sorted() : [],
            favorite: favorite,
            reprompt: reprompt ? 1 : 0,
            login: loginPayload,
            card: cardPayload,
            identity: identityPayload,
            secureNote: secureNotePayload,
            sshKey: sshKeyPayload,
            fields: normalizedFields
        )
    }

    /// Validates and builds a tri-state `CipherPatch` for updating an existing cipher.
    /// Redacted fields are always emitted as `.unchanged` so restricted secrets are never overwritten.
    public func buildPatch() throws -> CipherPatch {
        try validate()
        guard let existingCipherID, !existingCipherID.isEmpty else {
            throw VaultCoreError.invalidInput("Cipher ID is required for update.")
        }

        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let fieldPatches: [FieldPatch] = fields.compactMap { field in
            let trimmedFieldName = field.name.trimmingCharacters(in: .whitespacesAndNewlines)
            if field.isRedacted || (!canViewPassword && field.type == .hidden) {
                return FieldPatch(
                    originalIndex: field.originalIndex,
                    type: field.type,
                    name: trimmedFieldName.isEmpty ? nil : trimmedFieldName,
                    value: .unchanged,
                    linkedID: nil
                )
            }
            let hasValue = !field.value.isEmpty
            guard !trimmedFieldName.isEmpty || hasValue || field.linkedID != nil else {
                return nil
            }
            return FieldPatch(
                originalIndex: field.originalIndex,
                type: field.type,
                name: trimmedFieldName.isEmpty ? nil : trimmedFieldName,
                value: field.value.isEmpty ? .clear : .replace(field.value),
                linkedID: field.type == .linked ? field.linkedID : nil
            )
        }

        var patch = CipherPatch(
            cipherID: existingCipherID,
            name: trimmedName,
            folderID: secretPatch(nonEmptyTrimmed(folderID)),
            favorite: favorite,
            reprompt: reprompt ? 1 : 0,
            notes: secretPatch(nonEmpty(notes)),
            fields: fieldPatches,
            repromptPassword: repromptPassword
        )

        patch.expectedVersion = baseVersion
        switch type {
        case .login:
            patch.login = LoginPatch(
                username: secretPatch(nonEmptyTrimmed(loginUsername)),
                password: (isPasswordRedacted || !canViewPassword)
                    ? .unchanged
                    : secretPatch(loginPassword.isEmpty ? nil : loginPassword),
                totp: (isTOTPRedacted || !canViewPassword)
                    ? .unchanged
                    : secretPatch(nonEmptyTrimmed(loginTOTP)),
                uris: normalizedURIs()
            )
        case .secureNote:
            patch.secureNote = PlaintextSecureNote(type: secureNoteType)
        case .card:
            patch.card = CardPatch(
                cardholderName: secretPatch(nonEmptyTrimmed(cardholderName)),
                brand: secretPatch(nonEmptyTrimmed(cardBrand)),
                number: secretPatch(nonEmptyTrimmed(cardNumber)),
                expMonth: secretPatch(nonEmptyTrimmed(cardExpMonth)),
                expYear: secretPatch(nonEmptyTrimmed(cardExpYear)),
                code: (isCardCodeRedacted || !canViewPassword)
                    ? .unchanged
                    : secretPatch(nonEmptyTrimmed(cardCode))
            )
        case .identity:
            patch.identity = IdentityPatch(
                title: secretPatch(nonEmptyTrimmed(identityTitle)),
                firstName: secretPatch(nonEmptyTrimmed(identityFirstName)),
                middleName: secretPatch(nonEmptyTrimmed(identityMiddleName)),
                lastName: secretPatch(nonEmptyTrimmed(identityLastName)),
                address1: secretPatch(nonEmptyTrimmed(identityAddress1)),
                address2: secretPatch(nonEmptyTrimmed(identityAddress2)),
                address3: secretPatch(nonEmptyTrimmed(identityAddress3)),
                city: secretPatch(nonEmptyTrimmed(identityCity)),
                state: secretPatch(nonEmptyTrimmed(identityState)),
                postalCode: secretPatch(nonEmptyTrimmed(identityPostalCode)),
                country: secretPatch(nonEmptyTrimmed(identityCountry)),
                company: secretPatch(nonEmptyTrimmed(identityCompany)),
                email: secretPatch(nonEmptyTrimmed(identityEmail)),
                phone: secretPatch(nonEmptyTrimmed(identityPhone)),
                ssn: secretPatch(nonEmptyTrimmed(identitySSN)),
                username: secretPatch(nonEmptyTrimmed(identityUsername)),
                passportNumber: secretPatch(nonEmptyTrimmed(identityPassportNumber)),
                licenseNumber: secretPatch(nonEmptyTrimmed(identityLicenseNumber))
            )
        case .sshKey:
            patch.sshKey = SSHKeyPatch(
                privateKey: (isSSHPrivateKeyRedacted || !canViewPassword)
                    ? .unchanged
                    : secretPatch(nonEmptyTrimmed(sshPrivateKey)),
                publicKey: secretPatch(nonEmptyTrimmed(sshPublicKey)),
                keyFingerprint: secretPatch(nonEmptyTrimmed(sshKeyFingerprint))
            )
        }

        return patch
    }

    /// Validates and saves the cipher via `core.createCipher` or `core.patchCipher`.
    /// Fenced by `generation` so a concurrent lock/clear rejects stale completions.
    @discardableResult
    public func save(accountID: String) async throws -> CipherSummary {
        errorMessage = nil
        let opGeneration = generation
        isSaving = true
        defer {
            if generation == opGeneration {
                isSaving = false
            }
        }

        do {
            var summary: CipherSummary
            if isEditing, let cipherID = existingCipherID {
                let needsCollectionUpdate = nonEmptyTrimmed(organizationID) != nil
                    && selectedCollectionIDs != originalCollectionIDs
                    && !selectedCollectionIDs.isEmpty

                let currentPatch = try buildPatch()
                if lastCommittedPatch != currentPatch {
                    summary = try await service.patchCipher(accountID: accountID, patch: currentPatch)
                    guard generation == opGeneration else {
                        throw VaultCoreError.locked
                    }
                    // Our own commit updated the stored cipher hash, so clear `baseVersion` and
                    // normalize `expectedVersion` before recording `lastCommittedPatch`:
                    // - Retrying without further edits matches `lastCommittedPatch` and skips re-patching.
                    // - Retrying after further edits builds a different patch and submits cleanly.
                    baseVersion = nil
                    var committedPatch = currentPatch
                    committedPatch.expectedVersion = nil
                    lastCommittedPatch = committedPatch
                } else {
                    // Retry path after a prior `patchCipher` succeeded with the identical patch
                    // and only collection reassignment failed.
                    let detail = try await service.cipherDetail(accountID: accountID, cipherID: cipherID)
                    summary = CipherSummary(
                        id: detail.id,
                        accountID: accountID,
                        type: detail.type,
                        name: detail.name,
                        subtitle: detail.login?.username,
                        folderID: detail.folderID,
                        organizationID: detail.organizationID,
                        collectionIDs: detail.collectionIDs,
                        favorite: detail.favorite,
                        hasTOTP: detail.login?.hasTOTP ?? false,
                        revisionDate: detail.revisionDate ?? Date()
                    )
                }

                if needsCollectionUpdate {
                    let sortedIDs = Array(selectedCollectionIDs).sorted()
                    summary = try await service.updateCipherCollections(
                        accountID: accountID,
                        cipherID: cipherID,
                        collectionIDs: sortedIDs,
                        repromptPassword: repromptPassword
                    )
                    guard generation == opGeneration else {
                        throw VaultCoreError.locked
                    }
                    originalCollectionIDs = Set(sortedIDs)
                }
                lastCommittedPatch = nil
            } else {
                let draft = try buildCreateInput()
                summary = try await service.createCipher(accountID: accountID, draft: draft)
            }
            guard generation == opGeneration else {
                throw VaultCoreError.locked
            }
            repromptPassword = nil
            return summary
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Purges all editable secret strings and advances `generation` to fence in-flight saves.
    public func clear() {
        generation &+= 1
        repromptPassword = nil
        name = ""
        notes = ""
        folderID = nil
        organizationID = nil
        selectedCollectionIDs = []
        originalCollectionIDs = []
        lastCommittedPatch = nil
        baseVersion = nil
        favorite = false
        reprompt = false
        fields = []
        loginUsername = ""
        loginPassword = ""
        loginTOTP = ""
        loginURIs = []
        cardholderName = ""
        cardBrand = ""
        cardNumber = ""
        cardExpMonth = ""
        cardExpYear = ""
        cardCode = ""
        identityTitle = ""
        identityFirstName = ""
        identityMiddleName = ""
        identityLastName = ""
        identityUsername = ""
        identityCompany = ""
        identitySSN = ""
        identityPassportNumber = ""
        identityLicenseNumber = ""
        identityEmail = ""
        identityPhone = ""
        identityAddress1 = ""
        identityAddress2 = ""
        identityAddress3 = ""
        identityCity = ""
        identityState = ""
        identityPostalCode = ""
        identityCountry = ""
        isSSHPrivateKeyRedacted = false
        sshPrivateKey = ""
        sshPublicKey = ""
        sshKeyFingerprint = ""
        isSaving = false
        errorMessage = nil
    }

    // MARK: - Private Helpers

    private func normalizedURIs() -> [PlaintextUri] {
        loginURIs.compactMap { entry in
            let trimmedURI = entry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedURI.isEmpty else { return nil }
            return PlaintextUri(uri: trimmedURI, match: entry.match)
        }
    }

    private func secretPatch(_ value: String?) -> SecretPatch<String> {
        guard let value, !value.isEmpty else { return .clear }
        return .replace(value)
    }

    private func nonEmptyTrimmed(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private func nonEmpty(_ value: String) -> String? {
        value.isEmpty ? nil : value
    }
}
