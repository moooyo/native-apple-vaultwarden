import Foundation

/// Strongly-typed decrypted payload body for a `PlaintextCipher`.
///
/// Makes `CipherType` vs payload mismatches structurally unrepresentable.
/// Intentionally non-`Codable` so decrypted secrets cannot be accidentally persisted.
public enum CipherBody: Sendable, Equatable {
    case login(PlaintextLogin)
    case secureNote(PlaintextSecureNote)
    case card(PlaintextCard)
    case identity(PlaintextIdentity)
    case sshKey(PlaintextSshKey)

    public var cipherType: CipherType {
        switch self {
        case .login: return .login
        case .secureNote: return .secureNote
        case .card: return .card
        case .identity: return .identity
        case .sshKey: return .sshKey
        }
    }

    public static func defaultBody(for type: CipherType) -> CipherBody {
        switch type {
        case .login: return .login(PlaintextLogin())
        case .secureNote: return .secureNote(PlaintextSecureNote())
        case .card: return .card(PlaintextCard())
        case .identity: return .identity(PlaintextIdentity())
        case .sshKey: return .sshKey(PlaintextSshKey())
        }
    }
}

/// Full just-in-time decrypted cipher used for single-item inspection and editing.
///
/// Intentionally carries zero cryptographic wire types (`EncString` is never exposed here)
/// and is structurally non-`Codable` to prevent accidental plaintext serialization.
public struct PlaintextCipher: Sendable, Equatable {
    public var id: String?
    public var body: CipherBody
    public var name: String
    public var notes: String?
    public var folderID: String?
    public var favorite: Bool
    public var reprompt: Int
    public var usesPerItemKey: Bool
    public var fields: [PlaintextField]
    public var attachments: [PlaintextAttachment]
    public var passwordHistory: [PlaintextPasswordHistory]
    public var revision: RevisionTimestamp?
    public var creationDate: Date?
    public var deletedDate: Date?
    public var archivedDate: Date?

    /// Derived from `body.cipherType`; assigning a different `CipherType` switches `body`
    /// to that type's default payload.
    public var type: CipherType {
        get { body.cipherType }
        set {
            if body.cipherType != newValue {
                body = .defaultBody(for: newValue)
            }
        }
    }

    /// Derived directly from `revision` so the two can never drift out of sync.
    public var revisionDate: Date? { revision?.date }

    public var login: PlaintextLogin? {
        get { if case .login(let v) = body { return v }; return nil }
        set { if let v = newValue { body = .login(v) } }
    }

    public var card: PlaintextCard? {
        get { if case .card(let v) = body { return v }; return nil }
        set { if let v = newValue { body = .card(v) } }
    }

    public var identity: PlaintextIdentity? {
        get { if case .identity(let v) = body { return v }; return nil }
        set { if let v = newValue { body = .identity(v) } }
    }

    public var secureNote: PlaintextSecureNote? {
        get { if case .secureNote(let v) = body { return v }; return nil }
        set { if let v = newValue { body = .secureNote(v) } }
    }

    public var sshKey: PlaintextSshKey? {
        get { if case .sshKey(let v) = body { return v }; return nil }
        set { if let v = newValue { body = .sshKey(v) } }
    }

    public init(
        id: String? = nil,
        body: CipherBody = .login(PlaintextLogin()),
        name: String = "",
        notes: String? = nil,
        folderID: String? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        usesPerItemKey: Bool = true,
        fields: [PlaintextField] = [],
        attachments: [PlaintextAttachment] = [],
        passwordHistory: [PlaintextPasswordHistory] = [],
        revision: RevisionTimestamp? = nil,
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil
    ) {
        self.id = id
        self.body = body
        self.name = name
        self.notes = notes
        self.folderID = folderID
        self.favorite = favorite
        self.reprompt = reprompt
        self.usesPerItemKey = usesPerItemKey
        self.fields = fields
        self.attachments = attachments
        self.passwordHistory = passwordHistory
        self.revision = revision
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
    }
}

/// Decrypted login sub-payload.
public struct PlaintextLogin: Sendable, Equatable {
    public var username: String?
    public var password: String?
    public var totp: String?
    public var uris: [PlaintextUri]
    public var passkeys: [PlaintextPasskey]
    public var passwordRevisionDate: Date?

    public init(
        username: String? = nil,
        password: String? = nil,
        totp: String? = nil,
        uris: [PlaintextUri] = [],
        passkeys: [PlaintextPasskey] = [],
        passwordRevisionDate: Date? = nil
    ) {
        self.username = username
        self.password = password
        self.totp = totp
        self.uris = uris
        self.passkeys = passkeys
        self.passwordRevisionDate = passwordRevisionDate
    }
}

/// Decrypted login URI and optional match strategy.
public struct PlaintextUri: Sendable, Equatable, Hashable {
    public var uri: String
    public var match: UriMatchType?

    public init(uri: String, match: UriMatchType? = nil) {
        self.uri = uri
        self.match = match
    }
}

/// Decrypted sub-payload aliases sharing structure with wire `CipherModels` via generic `Payload<String>`.
public typealias PlaintextPasskey = Fido2CredentialPayload<String>
public typealias PlaintextCard = CardPayload<String>
public typealias PlaintextIdentity = IdentityPayload<String>
public typealias PlaintextSecureNote = SecureNoteModel
public typealias PlaintextSshKey = SshKeyPayload<String>
public typealias PlaintextField = FieldPayload<String>
public typealias PlaintextPasswordHistory = PasswordHistoryPayload<String>

extension SshKeyPayload where Field == String {
    public var isComplete: Bool {
        [privateKey, publicKey, keyFingerprint].allSatisfy { value in
            value?.contains { !$0.isWhitespace } == true
        }
    }
}

/// Decrypted attachment metadata (encrypted file bytes are downloaded on demand).
public struct PlaintextAttachment: Identifiable, Sendable, Equatable, Hashable {
    public var id: String
    public var fileName: String
    public var size: String?
    public var sizeName: String?
    public var url: String?

    public init(
        id: String,
        fileName: String,
        size: String? = nil,
        sizeName: String? = nil,
        url: String? = nil
    ) {
        self.id = id
        self.fileName = fileName
        self.size = size
        self.sizeName = sizeName
        self.url = url
    }
}

// MARK: - Secret-Redacted Descriptions & Mirrors

extension CipherBody: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "CipherBody.\(cipherType)(<redacted>)"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: ["type": cipherType, "payload": "<redacted>"])
    }
}

extension PlaintextCipher: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "PlaintextCipher(id: \(id ?? "nil"), type: \(type), favorite: \(favorite), fields: \(fields.count), attachments: \(attachments.count))"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "id": id ?? "nil",
            "type": type,
            "favorite": favorite,
            "fieldsCount": fields.count,
            "attachmentsCount": attachments.count,
            "passwordHistoryCount": passwordHistory.count,
            "body": "<redacted>",
            "notes": notes == nil ? "nil" : "<redacted>",
        ])
    }
}

extension PlaintextLogin: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "PlaintextLogin(hasUsername: \(username != nil), hasPassword: \(password != nil), hasTOTP: \(totp != nil), uris: \(uris.count), passkeys: \(passkeys.count))"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "username": username == nil ? "nil" : "<redacted>",
            "password": password == nil ? "nil" : "<redacted>",
            "totp": totp == nil ? "nil" : "<redacted>",
            "urisCount": uris.count,
            "passkeysCount": passkeys.count,
        ])
    }
}

extension CardPayload: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable where Field == String {
    public var description: String {
        "PlaintextCard(hasNumber: \(number != nil), hasCode: \(code != nil))"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "hasCardholderName": cardholderName != nil,
            "hasNumber": number != nil,
            "hasCode": code != nil,
        ])
    }
}

extension IdentityPayload: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable where Field == String {
    public var description: String {
        "PlaintextIdentity(hasEmail: \(email != nil), hasSSN: \(ssn != nil))"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "hasEmail": email != nil,
            "hasPhone": phone != nil,
            "hasSSN": ssn != nil,
        ])
    }
}

extension SshKeyPayload: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable where Field == String {
    public var description: String {
        "PlaintextSshKey(hasPrivateKey: \(privateKey != nil), hasPublicKey: \(publicKey != nil), hasFingerprint: \(keyFingerprint != nil))"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "privateKey": privateKey == nil ? "nil" : "<redacted>",
            "hasPublicKey": publicKey != nil,
            "hasFingerprint": keyFingerprint != nil,
        ])
    }
}

extension Fido2CredentialPayload: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable where Field == String {
    public var description: String {
        "PlaintextPasskey(hasCredentialID: \(credentialID != nil), hasKeyValue: \(keyValue != nil))"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "hasCredentialID": credentialID != nil,
            "keyValue": keyValue == nil ? "nil" : "<redacted>",
            "hasRPID": rpID != nil,
        ])
    }
}

extension FieldPayload: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable where Field == String {
    public var description: String {
        "PlaintextField(type: \(type), hasName: \(name != nil), hasValue: \(value != nil))"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "type": type,
            "name": name == nil ? "nil" : "<redacted>",
            "value": value == nil ? "nil" : "<redacted>",
        ])
    }
}

extension PasswordHistoryPayload: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable where Field == String {
    public var description: String {
        "PlaintextPasswordHistory(lastUsedDate: \(lastUsedDate), password: <redacted>)"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "lastUsedDate": lastUsedDate,
            "password": "<redacted>",
        ])
    }
}
