import CryptoKit
import Foundation
import Observation
import SwiftUI
import VaultBase
import VaultCore

/// Mutable URI row used inside `ItemEditSheet`.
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

/// Mutable custom field row used inside `ItemEditSheet`.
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

/// Direct `PlaintextCipher`-backed item editor ViewModel.
///
/// Replaces 40+ flattened form properties and manual string form-signature hashing with
/// direct `PlaintextCipher` value editing and `Equatable` dirty detection (`buildPlaintext() != initialPlaintext`).
@MainActor
@Observable
public final class ItemEditViewModel {
    public enum ValidationError: Error, Equatable, Sendable, LocalizedError {
        case emptyName
        case invalidTOTPSeed(String)
        case invalidCardExpiration
        case incompleteSSHKey

        public var errorDescription: String? {
            switch self {
            case .emptyName:
                return String(localized: "Name is required.", bundle: .module)
            case .invalidTOTPSeed(let detail):
                return String(localized: "Authenticator key is invalid: \(detail)", bundle: .module)
            case .invalidCardExpiration:
                return String(localized: "Expiration must be a valid month (01–12) and 4-digit year.", bundle: .module)
            case .incompleteSSHKey:
                return String(localized: "SSH Key requires both a private key and a public key.", bundle: .module)
            }
        }
    }

    public let store: VaultStore
    public var engine: VaultEngine { store.engine }
    public let isEditing: Bool

    /// Mutable domain model bound directly by `ItemEditSheet`.
    public var draft: PlaintextCipher
    public var loginURIs: [EditableLoginURI]
    public var fields: [EditableCustomField]

    // MARK: - Zero-Copy Computed Projections into `draft: PlaintextCipher`

    public var type: CipherType {
        get { draft.type }
        set { setType(newValue) }
    }
    public var name: String {
        get { draft.name }
        set { draft.name = newValue }
    }
    public var notes: String {
        get { draft.notes ?? "" }
        set { draft.notes = newValue }
    }
    public var folderID: String? {
        get { draft.folderID }
        set { draft.folderID = newValue }
    }
    public var favorite: Bool {
        get { draft.favorite }
        set { draft.favorite = newValue }
    }
    public var reprompt: Bool {
        get { draft.reprompt != 0 }
        set { draft.reprompt = newValue ? 1 : 0 }
    }
    public var canSave: Bool { validationError == nil && !isSaving }

    public var uris: [EditableLoginURI] {
        get { loginURIs }
        set { loginURIs = newValue }
    }

    public var username: String {
        get { draft.login?.username ?? "" }
        set { var l = draft.login ?? PlaintextLogin(); l.username = newValue; draft.login = l }
    }
    public var password: String {
        get { draft.login?.password ?? "" }
        set { var l = draft.login ?? PlaintextLogin(); l.password = newValue; draft.login = l }
    }
    public var totp: String {
        get { draft.login?.totp ?? "" }
        set { var l = draft.login ?? PlaintextLogin(); l.totp = newValue; draft.login = l }
    }
    public var cardholderName: String {
        get { draft.card?.cardholderName ?? "" }
        set { var c = draft.card ?? PlaintextCard(); c.cardholderName = newValue; draft.card = c }
    }
    public var cardBrand: String {
        get { draft.card?.brand ?? "" }
        set { var c = draft.card ?? PlaintextCard(); c.brand = newValue; draft.card = c }
    }
    public var cardNumber: String {
        get { draft.card?.number ?? "" }
        set { var c = draft.card ?? PlaintextCard(); c.number = newValue; draft.card = c }
    }
    public var cardExpMonth: String {
        get { draft.card?.expMonth ?? "" }
        set { var c = draft.card ?? PlaintextCard(); c.expMonth = newValue; draft.card = c }
    }
    public var cardExpYear: String {
        get { draft.card?.expYear ?? "" }
        set { var c = draft.card ?? PlaintextCard(); c.expYear = newValue; draft.card = c }
    }
    public var cardCode: String {
        get { draft.card?.code ?? "" }
        set { var c = draft.card ?? PlaintextCard(); c.code = newValue; draft.card = c }
    }
    public var identityTitle: String {
        get { draft.identity?.title ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.title = newValue; draft.identity = i }
    }
    public var identityFirstName: String {
        get { draft.identity?.firstName ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.firstName = newValue; draft.identity = i }
    }
    public var identityMiddleName: String {
        get { draft.identity?.middleName ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.middleName = newValue; draft.identity = i }
    }
    public var identityLastName: String {
        get { draft.identity?.lastName ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.lastName = newValue; draft.identity = i }
    }
    public var identityUsername: String {
        get { draft.identity?.username ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.username = newValue; draft.identity = i }
    }
    public var identityCompany: String {
        get { draft.identity?.company ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.company = newValue; draft.identity = i }
    }
    public var identityEmail: String {
        get { draft.identity?.email ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.email = newValue; draft.identity = i }
    }
    public var identityPhone: String {
        get { draft.identity?.phone ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.phone = newValue; draft.identity = i }
    }
    public var identityAddress1: String {
        get { draft.identity?.address1 ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.address1 = newValue; draft.identity = i }
    }
    public var identityAddress2: String {
        get { draft.identity?.address2 ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.address2 = newValue; draft.identity = i }
    }
    public var identityAddress3: String {
        get { draft.identity?.address3 ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.address3 = newValue; draft.identity = i }
    }
    public var identityCity: String {
        get { draft.identity?.city ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.city = newValue; draft.identity = i }
    }
    public var identityState: String {
        get { draft.identity?.state ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.state = newValue; draft.identity = i }
    }
    public var identityPostalCode: String {
        get { draft.identity?.postalCode ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.postalCode = newValue; draft.identity = i }
    }
    public var identityCountry: String {
        get { draft.identity?.country ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.country = newValue; draft.identity = i }
    }
    public var identitySSN: String {
        get { draft.identity?.ssn ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.ssn = newValue; draft.identity = i }
    }
    public var identityPassportNumber: String {
        get { draft.identity?.passportNumber ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.passportNumber = newValue; draft.identity = i }
    }
    public var identityLicenseNumber: String {
        get { draft.identity?.licenseNumber ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.licenseNumber = newValue; draft.identity = i }
    }
    public var sshPrivateKey: String {
        get { draft.sshKey?.privateKey ?? "" }
        set { var s = draft.sshKey ?? PlaintextSshKey(); s.privateKey = newValue; draft.sshKey = s }
    }
    public var sshPublicKey: String {
        get { draft.sshKey?.publicKey ?? "" }
        set {
            var s = draft.sshKey ?? PlaintextSshKey()
            s.publicKey = newValue
            if (s.keyFingerprint?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true),
               let fp = Self.computeOpenSSHFingerprint(from: newValue) {
                s.keyFingerprint = fp
            }
            draft.sshKey = s
        }
    }
    public var sshKeyFingerprint: String {
        get { draft.sshKey?.keyFingerprint ?? "" }
        set { var s = draft.sshKey ?? PlaintextSshKey(); s.keyFingerprint = newValue; draft.sshKey = s }
    }

    public func generateStrongPassword(options: PasswordOptions = PasswordOptions(length: 20)) {
        let generated = (try? PasswordGenerator.generate(options: options)) ?? UUID().uuidString
        var login = draft.login ?? PlaintextLogin()
        login.password = generated
        draft.login = login
    }

    public func generatePassphrase(options: PassphraseOptions = PassphraseOptions()) {
        guard let generated = try? PassphraseGenerator.generate(options: options), !generated.isEmpty else { return }
        var login = draft.login ?? PlaintextLogin()
        login.password = generated
        draft.login = login
    }

    /// Computes an OpenSSH `SHA256:...` fingerprint from an authorized public key line.
    public static func computeOpenSSHFingerprint(from authorizedKeyLine: String) -> String? {
        let trimmed = authorizedKeyLine.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: \.isWhitespace)
        guard parts.count >= 2, let blob = Data(base64Encoded: String(parts[1])), !blob.isEmpty else {
            return nil
        }
        let digest = SHA256.hash(data: blob)
        let b64 = Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
        return "SHA256:\(b64)"
    }

    /// Generates a new Ed25519 SSH key pair in standard unencrypted OpenSSH PEM format.
    public func generateEd25519SSHKey(comment: String = "openvault") {
        func appendUInt32(_ value: UInt32, to data: inout Data) {
            var be = value.bigEndian
            withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
        }
        func appendChunk(_ chunk: Data, to data: inout Data) {
            appendUInt32(UInt32(chunk.count), to: &data)
            data.append(chunk)
        }
        func appendString(_ text: String, to data: inout Data) {
            appendChunk(Data(text.utf8), to: &data)
        }

        let priv = Curve25519.Signing.PrivateKey()
        let pubRaw = priv.publicKey.rawRepresentation
        var pubBlob = Data()
        appendString("ssh-ed25519", to: &pubBlob)
        appendChunk(pubRaw, to: &pubBlob)

        let checkInt = UInt32.random(in: 0...UInt32.max)
        var privSection = Data()
        appendUInt32(checkInt, to: &privSection)
        appendUInt32(checkInt, to: &privSection)
        appendString("ssh-ed25519", to: &privSection)
        appendChunk(pubRaw, to: &privSection)
        appendChunk(priv.rawRepresentation + pubRaw, to: &privSection)
        appendString(comment, to: &privSection)
        var pad: UInt8 = 1
        while privSection.count % 8 != 0 {
            privSection.append(pad)
            pad &+= 1
        }

        var body = Data("openssh-key-v1\0".utf8)
        appendString("none", to: &body)
        appendString("none", to: &body)
        appendChunk(Data(), to: &body)
        appendUInt32(1, to: &body)
        appendChunk(pubBlob, to: &body)
        appendChunk(privSection, to: &body)

        let b64 = body.base64EncodedString()
        var wrappedLines: [String] = []
        var idx = b64.startIndex
        while idx < b64.endIndex {
            let next = b64.index(idx, offsetBy: 70, limitedBy: b64.endIndex) ?? b64.endIndex
            wrappedLines.append(String(b64[idx..<next]))
            idx = next
        }
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n\(wrappedLines.joined(separator: "\n"))\n-----END OPENSSH PRIVATE KEY-----\n"
        let pubLine = "ssh-ed25519 \(pubBlob.base64EncodedString()) \(comment)"
        let digest = SHA256.hash(data: pubBlob)
        let fp = "SHA256:\(Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: ""))"

        draft.sshKey = PlaintextSshKey(privateKey: pem, publicKey: pubLine, keyFingerprint: fp)
    }

    public private(set) var isSaving: Bool = false
    public var errorMessage: String?

    @ObservationIgnored
    private var initialSnapshot: PlaintextCipher
    @ObservationIgnored
    private var repromptPassword: String?
    @ObservationIgnored
    private var cachedTOTPValidation: (raw: String, error: String?)?

    public var hasUnsavedChanges: Bool {
        materializedCipher() != initialSnapshot
    }

    public var validationError: ValidationError? {
        if draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return .emptyName
        }
        if draft.type == .login,
           let rawTOTP = draft.login?.totp?.trimmingCharacters(in: .whitespacesAndNewlines),
           !rawTOTP.isEmpty {
            let errorDesc: String?
            if let cached = cachedTOTPValidation, cached.raw == rawTOTP {
                errorDesc = cached.error
            } else {
                do {
                    _ = try TOTP.parse(rawTOTP)
                    errorDesc = nil
                } catch {
                    errorDesc = error.localizedDescription
                }
                cachedTOTPValidation = (rawTOTP, errorDesc)
            }
            if let errorDesc {
                return .invalidTOTPSeed(errorDesc)
            }
        }
        if draft.type == .card {
            let month = draft.card?.expMonth?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let year = draft.card?.expYear?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if !month.isEmpty {
                guard let m = Int(month), (1...12).contains(m), month.allSatisfy(\.isASCII), month.allSatisfy(\.isNumber) else {
                    return .invalidCardExpiration
                }
            }
            if !year.isEmpty {
                guard year.count == 4, let y = Int(year), (1900...2199).contains(y), year.allSatisfy(\.isASCII), year.allSatisfy(\.isNumber) else {
                    return .invalidCardExpiration
                }
            }
        }
        if draft.type == .sshKey {
            let priv = draft.sshKey?.privateKey?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let pub = draft.sshKey?.publicKey?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if priv.isEmpty || pub.isEmpty {
                return .incompleteSSHKey
            }
        }
        return nil
    }

    /// True when the current type's specific fields contain non-empty user input.
    public var hasTypeSpecificContent: Bool {
        let normalized = materializedCipher()
        return normalized.body != .defaultBody(for: normalized.type)
    }

    public init(
        store: VaultStore,
        type: CipherType = .login,
        folderID: String? = nil,
        favorite: Bool = false
    ) {
        self.store = store
        self.isEditing = false
        let initial = PlaintextCipher(
            body: .defaultBody(for: type),
            name: "",
            folderID: folderID,
            favorite: favorite
        )
        self.draft = initial
        self.loginURIs = []
        self.fields = []
        self.initialSnapshot = Self.normalize(initial, uris: [], fields: [])
    }

    public init(
        store: VaultStore,
        existing: PlaintextCipher,
        repromptPassword: String? = nil
    ) {
        self.store = store
        self.isEditing = true
        self.repromptPassword = repromptPassword
        let uris = (existing.login?.uris ?? []).map { EditableLoginURI(uri: $0.uri, match: $0.match) }
        let fields = existing.fields.map {
            EditableCustomField(
                type: $0.type,
                name: $0.name ?? "",
                value: $0.value ?? "",
                linkedID: $0.linkedID
            )
        }
        self.draft = existing
        self.loginURIs = uris
        self.fields = fields
        self.initialSnapshot = Self.normalize(existing, uris: uris, fields: fields)
    }

    public func setType(_ newType: CipherType) {
        guard !isEditing, newType != draft.type else { return }
        let wasPristine = !hasUnsavedChanges
        draft.type = newType
        if newType != .login {
            loginURIs = []
            cachedTOTPValidation = nil
        }
        if wasPristine {
            initialSnapshot = materializedCipher()
        }
    }

    public func applyScannedTOTP(_ raw: String) throws {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        var parsed = try TOTP.parse(trimmed)
        defer { parsed.eraseSecret() }
        var login = draft.login ?? PlaintextLogin()
        login.totp = trimmed
        if (login.username?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true),
           let account = parsed.accountName?.trimmingCharacters(in: .whitespacesAndNewlines),
           !account.isEmpty {
            login.username = account
        }
        draft.login = login
        if draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let candidate = parsed.issuer?.trimmingCharacters(in: .whitespacesAndNewlines)
                ?? parsed.accountName?.trimmingCharacters(in: .whitespacesAndNewlines)
            if let candidate, !candidate.isEmpty {
                draft.name = candidate
            }
        }
    }

    public func addURI() {
        loginURIs.append(EditableLoginURI())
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

    @discardableResult
    public func save() async throws -> PlaintextCipher {
        guard !isSaving else { throw VaultCoreError.cancelled }
        if let validationError {
            errorMessage = validationError.localizedDescription
            throw validationError
        }

        isSaving = true
        defer { isSaving = false }
        errorMessage = nil

        let payload = materializedCipher()
        do {
            let result: PlaintextCipher
            if isEditing {
                guard let id = payload.id else {
                    let err = VaultCoreError.invalidInput("Cannot update an item without an identifier.")
                    errorMessage = err.localizedDescription
                    throw err
                }
                result = try await engine.updateCipher(id: id, draft: payload, repromptPassword: repromptPassword)
            } else {
                result = try await engine.createCipher(payload)
            }
            return result
        } catch {
            let mapped = VaultCoreError.map(error)
            errorMessage = mapped.localizedDescription
            throw mapped
        }
    }

    public func clear() {
        let empty = PlaintextCipher(body: .defaultBody(for: draft.type), name: "")
        draft = empty
        loginURIs = []
        fields = []
        repromptPassword = nil
        errorMessage = nil
        cachedTOTPValidation = nil
        initialSnapshot = Self.normalize(empty, uris: [], fields: [])
    }

    // MARK: - Normalization

    public func materializedCipher() -> PlaintextCipher {
        Self.normalize(draft, uris: loginURIs, fields: fields)
    }

    private static func normalize(
        _ source: PlaintextCipher,
        uris: [EditableLoginURI],
        fields: [EditableCustomField]
    ) -> PlaintextCipher {
        func nilIfBlank(_ text: String?) -> String? {
            guard let text else { return nil }
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : trimmed
        }

        var result = source
        result.name = source.name.trimmingCharacters(in: .whitespacesAndNewlines)
        result.notes = nilIfBlank(source.notes)
        result.fields = fields.compactMap { row in
            let n = nilIfBlank(row.name)
            let v = row.value.isEmpty ? nil : row.value
            guard n != nil || v != nil else { return nil }
            return PlaintextField(type: row.type, name: n, value: v, linkedID: row.linkedID)
        }

        switch result.body {
        case .login(var login):
            login.username = nilIfBlank(login.username)
            login.password = (login.password?.isEmpty == true) ? nil : login.password
            login.totp = nilIfBlank(login.totp)
            login.uris = uris.compactMap { entry in
                guard let u = nilIfBlank(entry.uri) else { return nil }
                return PlaintextUri(uri: u, match: entry.match)
            }
            result.body = .login(login)

        case .card(let card):
            result.body = .card(card.mapFields(nilIfBlank))

        case .identity(let identity):
            result.body = .identity(identity.mapFields(nilIfBlank))

        case .secureNote(let note):
            result.body = .secureNote(note)

        case .sshKey(let ssh):
            result.body = .sshKey(ssh.mapFields(nilIfBlank))
        }

        return result
    }
}
