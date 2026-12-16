import CryptoKit
import Foundation
import os
import VaultAutoFillEngine
import VaultPrimitives
import VaultStorage
import VaultTestSupport

/// Controllable in-memory `AutoFillDirectUploader` for verifying hybrid online upload vs offline SQLite Outbox fallback.
final class MockAutoFillDirectUploader: AutoFillDirectUploader, Sendable {
    private struct State {
        var isOnline: Bool = false
        var createdRequests: [CipherRequest] = []
        var updatedRequests: [(id: String, request: CipherRequest)] = []
        var nextServerID: Int = 1
    }

    private let state = OSAllocatedUnfairLock<State>(initialState: State())

    var isOnline: Bool {
        get { state.withLock { $0.isOnline } }
        set { state.withLock { $0.isOnline = newValue } }
    }

    var createdCount: Int { state.withLock { $0.createdRequests.count } }
    var updatedCount: Int { state.withLock { $0.updatedRequests.count } }

    func createCipher(_ request: CipherRequest, accountID _: String) async -> CipherResponse? {
        state.withLock { st in
            guard st.isOnline else { return nil }
            st.createdRequests.append(request)
            let serverID = "srv-\(st.nextServerID)"
            st.nextServerID += 1
            let now = Date()
            return CipherResponse(
                id: serverID,
                folderId: request.folderId,
                type: request.type,
                name: request.name,
                notes: request.notes,
                favorite: request.favorite,
                reprompt: request.reprompt,
                login: request.login,
                card: request.card,
                identity: request.identity,
                secureNote: request.secureNote,
                sshKey: request.sshKey,
                fields: request.fields,
                passwordHistory: request.passwordHistory,
                key: request.key,
                revisionDate: now,
                creationDate: now
            )
        }
    }

    func updateCipher(id: String, request: CipherRequest, accountID _: String) async -> CipherResponse? {
        state.withLock { st in
            guard st.isOnline else { return nil }
            st.updatedRequests.append((id, request))
            let now = Date()
            return CipherResponse(
                id: id,
                folderId: request.folderId,
                type: request.type,
                name: request.name,
                notes: request.notes,
                favorite: request.favorite,
                reprompt: request.reprompt,
                login: request.login,
                card: request.card,
                identity: request.identity,
                secureNote: request.secureNote,
                sshKey: request.sshKey,
                fields: request.fields,
                passwordHistory: request.passwordHistory,
                key: request.key,
                revisionDate: now,
                creationDate: now
            )
        }
    }
}

/// Mutable SQLite fixture builder populating `ciphers`, `display_index`, `local_state`, and `accounts`.
actor SQLiteAutoFillFixtureBuilder {
    let accountID: String
    let store: VaultSQLiteStore
    private let writerKeyring: VaultKeyring
    private var equivalentDomains: [[String]] = []
    private var ciphers: [String: CipherResponse] = [:]
    private var recentUse: [String: Date] = [:]

    init(
        accountID: String,
        userKey: SymmetricCryptoKey,
        store: VaultSQLiteStore
    ) async throws {
        self.accountID = accountID
        self.store = store
        let writer = VaultKeyring()
        _ = try await writer.unlock(accountID: accountID, userKey: userKey)
        self.writerKeyring = writer

        try await store.upsertAccount(
            StoredAccount(
                id: accountID,
                email: "\(accountID)@example.com",
                serverURL: "https://vault.example.com",
                kdfConfig: .pbkdf2(iterations: 100_000),
                protectedUserKey: "2.dummy|dummy|dummy",
                biometricUnlockEnabled: true
            ),
            setActive: true
        )
    }

    func setEquivalentDomains(_ groups: [[String]]) async throws {
        equivalentDomains = groups
        try await republish()
    }

    func upsertCiphers(_ rows: [CipherResponse], republishNow: Bool = true) async throws {
        for row in rows {
            ciphers[row.id] = row
        }
        if republishNow {
            try await republish()
        }
    }

    func recordUse(of cipherID: String) async throws {
        recentUse[cipherID] = Date().addingTimeInterval(TimeInterval(recentUse.count + 1))
        try await republish()
    }

    func allCiphers() -> [CipherResponse] {
        Array(ciphers.values)
    }

    func republish() async throws {
        let cache = VaultCache(
            ciphers: ciphers,
            folders: [:],
            syncState: VaultSyncState(lastSyncDate: Date()),
            equivalentDomains: equivalentDomains
        )
        try await store.saveVaultCache(cache, accountID: accountID)
        let recentSnapshot = recentUse
        _ = try await store.mutateLocalState(accountID: accountID) { state in
            state.recentUse = recentSnapshot
            state.autoFillIndexPublishedAt = Date()
        }
        try await AutoFillDisplayIndex.publishAll(
            accountID: accountID,
            ciphers: Array(ciphers.values),
            store: store,
            keyring: writerKeyring
        )
    }
}

/// End-to-end SQLite-backed Hybrid AutoFill test environment wiring real `VaultSQLiteStore`,
/// `AutoFillDisplayIndex`, real `VaultKeyring`, real `Fido2Authenticator`, in-memory `KeychainBridge`,
/// `AutoFillOutboxEventStore`, and controllable `MockAutoFillDirectUploader`.
struct VaultReaderTestFixture {
    let tempDir: URL
    let accountID: String
    let userKey: SymmetricCryptoKey
    let store: VaultSQLiteStore
    let builder: SQLiteAutoFillFixtureBuilder
    let keyring: VaultKeyring
    let itemStore: InMemoryKeychainItemStore
    let seStore: InMemorySecureEnclaveKeyStore
    let keychain: KeychainBridge
    let eventStore: AutoFillOutboxEventStore
    let directUploader: MockAutoFillDirectUploader
    let reader: VaultReader

    init(accountID: String = "acct-autofill-1", onlineDirectUpload: Bool = false) async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("VaultReaderTests-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let userKey = try SymmetricCryptoKey.random()
        let store = try VaultSQLiteStore(rootDirectory: dir)
        let builder = try await SQLiteAutoFillFixtureBuilder(
            accountID: accountID,
            userKey: userKey,
            store: store
        )
        try await builder.republish()

        let itemStore = InMemoryKeychainItemStore()
        let seStore = InMemorySecureEnclaveKeyStore()
        let keychain = KeychainBridge(
            configuration: .dataProtection(
                accessGroup: "test.group",
                service: "test.service"
            ),
            itemStore: itemStore,
            secureEnclave: seStore
        )
        try await keychain.enableBiometricUnlock(userKey: userKey, accountID: accountID)

        let eventStore = AutoFillOutboxEventStore(keychain: keychain, store: store)
        let directUploader = MockAutoFillDirectUploader()
        directUploader.isOnline = onlineDirectUpload
        let keyring = VaultKeyring()
        let reader = VaultReader(
            store: store,
            keyring: keyring,
            keychain: keychain,
            eventStore: eventStore,
            directUploader: directUploader
        )

        self.tempDir = dir
        self.accountID = accountID
        self.userKey = userKey
        self.store = store
        self.builder = builder
        self.keyring = keyring
        self.itemStore = itemStore
        self.seStore = seStore
        self.keychain = keychain
        self.eventStore = eventStore
        self.directUploader = directUploader
        self.reader = reader
    }

    func cleanup() async {
        await reader.lock()
        userKey.erase()
        try? FileManager.default.removeItem(at: tempDir)
    }

    /// Encrypts and inserts a login cipher into SQLite + `display_index`.
    func insertLogin(
        id: String,
        name: String,
        username: String? = nil,
        password: String? = nil,
        totp: String? = nil,
        uris: [PlaintextUri] = [],
        passkeys: [PlaintextPasskey] = [],
        reprompt: Int = 0,
        organizationID: String? = nil,
        organizationKey: SymmetricCryptoKey? = nil,
        revisionDate: Date = Date(),
        deletedDate: Date? = nil,
        archivedDate: Date? = nil
    ) async throws {
        let keyToUse = organizationKey ?? userKey

        let encName = try SymmetricCrypto.encrypt(name, using: keyToUse)
        let encURIs: [LoginUriModel]? = try uris.isEmpty ? nil : uris.map { entry in
            LoginUriModel(
                uri: try SymmetricCrypto.encrypt(entry.uri, using: keyToUse),
                match: entry.match,
                uriChecksum: nil
            )
        }
        let encPasskeys: [Fido2CredentialModel]? = try passkeys.isEmpty ? nil : passkeys.map { pk in
            Fido2CredentialModel(
                credentialId: try pk.credentialID.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                keyType: try pk.keyType.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                keyAlgorithm: try pk.keyAlgorithm.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                keyCurve: try pk.keyCurve.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                keyValue: try pk.keyValue.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                rpId: try pk.rpID.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                rpName: try pk.rpName.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                userHandle: try pk.userHandle.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                userName: try pk.userName.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                userDisplayName: try pk.userDisplayName.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                counter: try pk.counter.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                discoverable: try pk.discoverable.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                creationDate: pk.creationDate
            )
        }

        let response = CipherResponse(
            id: id,
            organizationId: organizationID,
            type: .login,
            name: encName,
            reprompt: reprompt,
            login: LoginModel(
                username: try username.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                password: try password.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                totp: try totp.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                uris: encURIs,
                fido2Credentials: encPasskeys
            ),
            revisionDate: revisionDate,
            deletedDate: deletedDate,
            archivedDate: archivedDate
        )
        try await builder.upsertCiphers([response], republishNow: true)
    }

    /// Generates a real FIDO2 `PlaintextPasskey` backed by a freshly generated `CredentialKey`.
    static func makePasskey(
        rpID: String,
        rpName: String = "Example RP",
        userName: String = "alice@example.com",
        userDisplayName: String = "Alice",
        userHandle: Data = Data("user-handle-alice".utf8),
        credentialID: Data = Data("cred-id-default-0123456789".utf8),
        algorithm: COSEAlgorithm = .es256,
        counter: UInt32 = 0,
        discoverable: Bool = true
    ) throws -> (passkey: PlaintextPasskey, key: CredentialKey) {
        let key = try CredentialKey.generate(algorithm: algorithm)
        let passkey = PlaintextPasskey(
            credentialID: Base64URL.encode(credentialID),
            keyType: "public-key",
            keyAlgorithm: algorithm == .es256 ? "ES256" : "EdDSA",
            keyCurve: algorithm == .es256 ? "P-256" : "Ed25519",
            keyValue: Base64URL.encode(key.pkcs8Representation),
            rpID: rpID,
            rpName: rpName,
            userHandle: Base64URL.encode(userHandle),
            userName: userName,
            userDisplayName: userDisplayName,
            counter: String(counter),
            discoverable: discoverable ? "true" : "false",
            creationDate: Date()
        )
        return (passkey, key)
    }
}
