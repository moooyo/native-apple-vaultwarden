import Foundation
import Observation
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
    private func loginText(_ kp: WritableKeyPath<PlaintextLogin, String?>) -> String { draft.login?[keyPath: kp] ?? "" }
    private func setLoginText(_ kp: WritableKeyPath<PlaintextLogin, String?>, _ v: String) {
        var l = draft.login ?? PlaintextLogin(); l[keyPath: kp] = v; draft.login = l
    }
    private func cardText(_ kp: WritableKeyPath<PlaintextCard, String?>) -> String { draft.card?[keyPath: kp] ?? "" }
    private func setCardText(_ kp: WritableKeyPath<PlaintextCard, String?>, _ v: String) {
        var c = draft.card ?? PlaintextCard(); c[keyPath: kp] = v; draft.card = c
    }
    private func identityText(_ kp: WritableKeyPath<PlaintextIdentity, String?>) -> String { draft.identity?[keyPath: kp] ?? "" }
    private func setIdentityText(_ kp: WritableKeyPath<PlaintextIdentity, String?>, _ v: String) {
        var i = draft.identity ?? PlaintextIdentity(); i[keyPath: kp] = v; draft.identity = i
    }
    private func sshText(_ kp: WritableKeyPath<PlaintextSshKey, String?>) -> String { draft.sshKey?[keyPath: kp] ?? "" }
    private func setSSHText(_ kp: WritableKeyPath<PlaintextSshKey, String?>, _ v: String) {
        var s = draft.sshKey ?? PlaintextSshKey(); s[keyPath: kp] = v; draft.sshKey = s
    }

    public var loginUsername: String { get { loginText(\.username) } set { setLoginText(\.username, newValue) } }
    public var loginPassword: String { get { loginText(\.password) } set { setLoginText(\.password, newValue) } }
    public var loginTOTP: String { get { loginText(\.totp) } set { setLoginText(\.totp, newValue) } }
    public var cardholderName: String { get { cardText(\.cardholderName) } set { setCardText(\.cardholderName, newValue) } }
    public var cardBrand: String { get { cardText(\.brand) } set { setCardText(\.brand, newValue) } }
    public var cardNumber: String { get { cardText(\.number) } set { setCardText(\.number, newValue) } }
    public var cardExpMonth: String { get { cardText(\.expMonth) } set { setCardText(\.expMonth, newValue) } }
    public var cardExpYear: String { get { cardText(\.expYear) } set { setCardText(\.expYear, newValue) } }
    public var cardCode: String { get { cardText(\.code) } set { setCardText(\.code, newValue) } }
    public var identityTitle: String { get { identityText(\.title) } set { setIdentityText(\.title, newValue) } }
    public var identityFirstName: String { get { identityText(\.firstName) } set { setIdentityText(\.firstName, newValue) } }
    public var identityMiddleName: String { get { identityText(\.middleName) } set { setIdentityText(\.middleName, newValue) } }
    public var identityLastName: String { get { identityText(\.lastName) } set { setIdentityText(\.lastName, newValue) } }
    public var identityUsername: String { get { identityText(\.username) } set { setIdentityText(\.username, newValue) } }
    public var identityCompany: String { get { identityText(\.company) } set { setIdentityText(\.company, newValue) } }
    public var identitySSN: String { get { identityText(\.ssn) } set { setIdentityText(\.ssn, newValue) } }
    public var identityPassportNumber: String { get { identityText(\.passportNumber) } set { setIdentityText(\.passportNumber, newValue) } }
    public var identityLicenseNumber: String { get { identityText(\.licenseNumber) } set { setIdentityText(\.licenseNumber, newValue) } }
    public var identityEmail: String { get { identityText(\.email) } set { setIdentityText(\.email, newValue) } }
    public var identityPhone: String { get { identityText(\.phone) } set { setIdentityText(\.phone, newValue) } }
    public var identityAddress1: String { get { identityText(\.address1) } set { setIdentityText(\.address1, newValue) } }
    public var identityAddress2: String { get { identityText(\.address2) } set { setIdentityText(\.address2, newValue) } }
    public var identityAddress3: String { get { identityText(\.address3) } set { setIdentityText(\.address3, newValue) } }
    public var identityCity: String { get { identityText(\.city) } set { setIdentityText(\.city, newValue) } }
    public var identityState: String { get { identityText(\.state) } set { setIdentityText(\.state, newValue) } }
    public var identityPostalCode: String { get { identityText(\.postalCode) } set { setIdentityText(\.postalCode, newValue) } }
    public var identityCountry: String { get { identityText(\.country) } set { setIdentityText(\.country, newValue) } }
    public var sshPrivateKey: String { get { sshText(\.privateKey) } set { setSSHText(\.privateKey, newValue) } }
    public var sshPublicKey: String { get { sshText(\.publicKey) } set { setSSHText(\.publicKey, newValue) } }
    public var sshKeyFingerprint: String { get { sshText(\.keyFingerprint) } set { setSSHText(\.keyFingerprint, newValue) } }

    public private(set) var isSaving: Bool = false
    public var errorMessage: String?

    @ObservationIgnored
    private let initialSnapshot: PlaintextCipher
    @ObservationIgnored
    private var repromptPassword: String?

    public var requiresRepromptForSave: Bool {
        isEditing && initialSnapshot.reprompt != 0 && repromptPassword == nil
    }

    public var hasUnsavedChanges: Bool {
        materializedCipher() != initialSnapshot
    }

    public var loginPasswordStrength: PasswordStrengthLevel {
        PasswordGenerator.strengthLevel(for: draft.login?.password ?? "")
    }

    public var validationError: ValidationError? {
        if draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return .emptyName
        }
        if draft.type == .login,
           let rawTOTP = draft.login?.totp?.trimmingCharacters(in: .whitespacesAndNewlines),
           !rawTOTP.isEmpty {
            do {
                _ = try TOTP.parse(rawTOTP)
            } catch {
                return .invalidTOTPSeed(error.localizedDescription)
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

    public var isValid: Bool {
        validationError == nil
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
        var loaded = existing
        Self.ensureSubpayload(for: &loaded)
        let uris = (loaded.login?.uris ?? []).map { EditableLoginURI(uri: $0.uri, match: $0.match) }
        let fields = loaded.fields.map {
            EditableCustomField(
                type: $0.type,
                name: $0.name ?? "",
                value: $0.value ?? "",
                linkedID: $0.linkedID
            )
        }
        self.draft = loaded
        self.loginURIs = uris
        self.fields = fields
        self.initialSnapshot = Self.normalize(loaded, uris: uris, fields: fields)
    }

    public func setType(_ newType: CipherType) {
        guard !isEditing else { return }
        draft.type = newType
        Self.ensureSubpayload(for: &draft)
    }

    public func setRepromptPassword(_ password: String?) {
        repromptPassword = password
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
            await store.refreshProjections()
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

    private static func ensureSubpayload(for cipher: inout PlaintextCipher) {
        switch cipher.type {
        case .login:
            if cipher.login == nil { cipher.login = PlaintextLogin() }
        case .card:
            if cipher.card == nil { cipher.card = PlaintextCard() }
        case .identity:
            if cipher.identity == nil { cipher.identity = PlaintextIdentity() }
        case .secureNote:
            if cipher.secureNote == nil { cipher.secureNote = PlaintextSecureNote(type: .generic) }
        case .sshKey:
            if cipher.sshKey == nil { cipher.sshKey = PlaintextSshKey() }
        }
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

        switch result.type {
        case .login:
            var login = source.login ?? PlaintextLogin()
            login.username = nilIfBlank(login.username)
            login.password = (login.password?.isEmpty == true) ? nil : login.password
            login.totp = nilIfBlank(login.totp)
            login.uris = uris.compactMap { entry in
                guard let u = nilIfBlank(entry.uri) else { return nil }
                return PlaintextUri(uri: u, match: entry.match)
            }
            result.login = login
            result.card = nil
            result.identity = nil
            result.secureNote = nil
            result.sshKey = nil

        case .card:
            var card = source.card ?? PlaintextCard()
            card.cardholderName = nilIfBlank(card.cardholderName)
            card.brand = nilIfBlank(card.brand)
            card.number = nilIfBlank(card.number)
            card.expMonth = nilIfBlank(card.expMonth)
            card.expYear = nilIfBlank(card.expYear)
            card.code = nilIfBlank(card.code)
            result.card = card
            result.login = nil
            result.identity = nil
            result.secureNote = nil
            result.sshKey = nil

        case .identity:
            var id = source.identity ?? PlaintextIdentity()
            id.title = nilIfBlank(id.title)
            id.firstName = nilIfBlank(id.firstName)
            id.middleName = nilIfBlank(id.middleName)
            id.lastName = nilIfBlank(id.lastName)
            id.username = nilIfBlank(id.username)
            id.company = nilIfBlank(id.company)
            id.ssn = nilIfBlank(id.ssn)
            id.passportNumber = nilIfBlank(id.passportNumber)
            id.licenseNumber = nilIfBlank(id.licenseNumber)
            id.email = nilIfBlank(id.email)
            id.phone = nilIfBlank(id.phone)
            id.address1 = nilIfBlank(id.address1)
            id.address2 = nilIfBlank(id.address2)
            id.address3 = nilIfBlank(id.address3)
            id.city = nilIfBlank(id.city)
            id.state = nilIfBlank(id.state)
            id.postalCode = nilIfBlank(id.postalCode)
            id.country = nilIfBlank(id.country)
            result.identity = id
            result.login = nil
            result.card = nil
            result.secureNote = nil
            result.sshKey = nil

        case .secureNote:
            result.secureNote = source.secureNote ?? PlaintextSecureNote(type: .generic)
            result.login = nil
            result.card = nil
            result.identity = nil
            result.sshKey = nil

        case .sshKey:
            var ssh = source.sshKey ?? PlaintextSshKey()
            ssh.privateKey = nilIfBlank(ssh.privateKey)
            ssh.publicKey = nilIfBlank(ssh.publicKey)
            ssh.keyFingerprint = nilIfBlank(ssh.keyFingerprint)
            result.sshKey = ssh
            result.login = nil
            result.card = nil
            result.identity = nil
            result.secureNote = nil
        }

        return result
    }
}
