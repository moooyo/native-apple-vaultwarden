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
        case incompleteSSHKey

        public var errorDescription: String? {
            switch self {
            case .emptyName:
                return "Name is required."
            case .invalidTOTPSeed(let detail):
                return "Authenticator key is invalid: \(detail)"
            case .incompleteSSHKey:
                return "SSH Key requires both a private key and a public key."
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
    public var identityFirstName: String {
        get { draft.identity?.firstName ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.firstName = newValue; draft.identity = i }
    }
    public var identityLastName: String {
        get { draft.identity?.lastName ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.lastName = newValue; draft.identity = i }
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
    public var identityPassportNumber: String {
        get { draft.identity?.passportNumber ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.passportNumber = newValue; draft.identity = i }
    }
    public var identityCountry: String {
        get { draft.identity?.country ?? "" }
        set { var i = draft.identity ?? PlaintextIdentity(); i.country = newValue; draft.identity = i }
    }
    public var sshPrivateKey: String {
        get { draft.sshKey?.privateKey ?? "" }
        set { var s = draft.sshKey ?? PlaintextSshKey(); s.privateKey = newValue; draft.sshKey = s }
    }
    public var sshPublicKey: String {
        get { draft.sshKey?.publicKey ?? "" }
        set { var s = draft.sshKey ?? PlaintextSshKey(); s.publicKey = newValue; draft.sshKey = s }
    }
    public var sshKeyFingerprint: String {
        get { draft.sshKey?.keyFingerprint ?? "" }
        set { var s = draft.sshKey ?? PlaintextSshKey(); s.keyFingerprint = newValue; draft.sshKey = s }
    }

    public func generateStrongPassword() {
        _ = generateLoginPassword()
    }

    public func removeURI(at index: Int) {
        guard loginURIs.indices.contains(index) else { return }
        loginURIs.remove(at: index)
    }

    public func removeCustomField(at index: Int) {
        guard fields.indices.contains(index) else { return }
        fields.remove(at: index)
    }

    public func textBinding<Sub>(
        _ sub: WritableKeyPath<PlaintextCipher, Sub?>,
        default defaultSub: @autoclosure @escaping () -> Sub,
        _ field: WritableKeyPath<Sub, String?>
    ) -> Binding<String> {
        Binding(
            get: { self.draft[keyPath: sub]?[keyPath: field] ?? "" },
            set: { newValue in
                var current = self.draft[keyPath: sub] ?? defaultSub()
                current[keyPath: field] = newValue
                self.draft[keyPath: sub] = current
            }
        )
    }

    public private(set) var isSaving: Bool = false
    public var errorMessage: String?

    @ObservationIgnored
    private let initialSnapshot: PlaintextCipher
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
        if draft.type == .sshKey {
            let priv = draft.sshKey?.privateKey?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let pub = draft.sshKey?.publicKey?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if priv.isEmpty || pub.isEmpty {
                return .incompleteSSHKey
            }
        }
        return nil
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
        guard !isEditing else { return }
        draft.type = newType
    }

    @discardableResult
    public func generateLoginPassword() -> String {
        let generated = (try? PasswordGenerator.generate(options: PasswordOptions(length: 20))) ?? UUID().uuidString
        var login = draft.login ?? PlaintextLogin()
        login.password = generated
        draft.login = login
        return generated
    }

    public func applyScannedTOTP(_ raw: String) throws {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        _ = try TOTP.parse(trimmed)
        var login = draft.login ?? PlaintextLogin()
        login.totp = trimmed
        draft.login = login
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
            if isEditing, let id = payload.id {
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
        draft = PlaintextCipher(body: .defaultBody(for: draft.type), name: "")
        loginURIs = []
        fields = []
        repromptPassword = nil
        errorMessage = nil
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
