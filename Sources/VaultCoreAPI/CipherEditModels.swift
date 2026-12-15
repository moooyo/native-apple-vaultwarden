import Foundation
import VaultPrimitives

// MARK: - Edit Draft, Create Input & Tri-State Patch

/// Tri-state representation of an editable secret value crossing the Core/UI boundary.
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

/// Tri-state mutation delta so unmodified or redacted secrets never cross the Core/UI boundary during save.
public enum SecretPatch<Value: Sendable & Equatable>: Sendable, Equatable {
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
    public let identity: PlaintextIdentity?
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
        identity: PlaintextIdentity? = nil,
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

        self.identity = cipher.identity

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
public struct CipherCreateInput: Sendable, Equatable {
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

public struct LoginPatch: Sendable, Equatable {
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

public struct CardPatch: Sendable, Equatable {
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

public struct SSHKeyPatch: Sendable, Equatable {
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

public struct FieldPatch: Sendable, Equatable {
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
public struct CipherPatch: Sendable, Equatable {
    public var expectedVersion: Data?
    public let cipherID: String
    public var name: String?
    public var folderID: SecretPatch<String>
    public var favorite: Bool?
    public var reprompt: Int?
    public var notes: SecretPatch<String>
    public var login: LoginPatch?
    public var card: CardPatch?
    public var identity: PlaintextIdentity?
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
        identity: PlaintextIdentity? = nil,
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

        if let identity = patch.identity, updated.type == .identity {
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
