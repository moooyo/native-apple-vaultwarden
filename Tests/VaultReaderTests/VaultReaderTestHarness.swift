import CryptoKit
import Foundation
import VaultAutoFillEngine
import VaultPrimitives
import VaultTestSupport

/// Mutable in-memory fixture builder that publishes single-sealed `OVS2` snapshots to `snapshotStore`.
actor SnapshotFixtureBuilder {
    let accountID: String
    let snapshotStore: AutoFillSnapshotStore
    private let writerKeyring: VaultKeyring
    private var equivalentDomains: [[String]] = []
    private var ciphers: [String: AutoFillSnapshotCipher] = [:]
    private var recentCipherIDs: [String] = []

    init(
        accountID: String,
        userKey: SymmetricCryptoKey,
        snapshotStore: AutoFillSnapshotStore
    ) async throws {
        self.accountID = accountID
        self.snapshotStore = snapshotStore
        let writer = VaultKeyring()
        _ = try await writer.unlock(accountID: accountID, userKey: userKey)
        self.writerKeyring = writer
    }

    func setEquivalentDomains(_ groups: [[String]]) async throws {
        equivalentDomains = groups
        try await republish()
    }

    func upsertCiphers(_ rows: [AutoFillSnapshotCipher], republishNow: Bool = true) async throws {
        for row in rows {
            ciphers[row.id] = row
        }
        if republishNow {
            try await republish()
        }
    }

    func recordUse(of cipherID: String) async throws {
        recentCipherIDs.removeAll { $0 == cipherID }
        recentCipherIDs.insert(cipherID, at: 0)
        try await republish()
    }

    func allCiphers() -> [AutoFillSnapshotCipher] {
        Array(ciphers.values)
    }

    func republish() async throws {
        let input = AutoFillSnapshotBuildInput(
            accountID: accountID,
            equivalentDomains: equivalentDomains,
            recentCipherIDs: recentCipherIDs,
            ciphers: Array(ciphers.values)
        )
        try await snapshotStore.publish(input, keyring: writerKeyring)
    }
}

/// End-to-end zero-SQLite test environment wiring a single-sealed `OVS2` `AutoFillSnapshotStore`,
/// real `VaultKeyring`, real `VaultFido2`, in-memory `KeychainBridge`, `AutoFillAccessStateStore`,
/// and encrypted App Group `AutoFillEventInbox`.
struct VaultReaderTestFixture {
    let tempDir: URL
    let snapshotsDir: URL
    let accountID: String
    let userKey: SymmetricCryptoKey
    let snapshotStore: AutoFillSnapshotStore
    let snapshotBuilder: SnapshotFixtureBuilder
    let keyring: VaultKeyring
    let itemStore: InMemoryKeychainItemStore
    let seStore: InMemorySecureEnclaveKeyStore
    let keychain: KeychainBridge
    let accessState: AutoFillAccessStateStore
    let eventInbox: AutoFillEventInbox
    let reader: VaultReader

    init(accountID: String = "acct-autofill-1") async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("VaultReaderTests-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let snapshotsDir = dir.appendingPathComponent("snapshots", isDirectory: true)
        let userKey = try SymmetricCryptoKey.random()

        let snapshotStore = AutoFillSnapshotStore(directoryURL: snapshotsDir)
        let snapshotBuilder = try await SnapshotFixtureBuilder(
            accountID: accountID,
            userKey: userKey,
            snapshotStore: snapshotStore
        )
        try await snapshotBuilder.republish()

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

        let accessState = AutoFillAccessStateStore(keychain: keychain)
        let inboxDir = dir.appendingPathComponent("inbox", isDirectory: true)
        let eventInbox = AutoFillEventInbox(keychain: keychain, directoryURL: inboxDir) {}
        let keyring = VaultKeyring()
        let reader = VaultReader(
            snapshotStore: snapshotStore,
            keyring: keyring,
            keychain: keychain,
            accessState: accessState,
            eventInbox: eventInbox
        )

        self.tempDir = dir
        self.snapshotsDir = snapshotsDir
        self.accountID = accountID
        self.userKey = userKey
        self.snapshotStore = snapshotStore
        self.snapshotBuilder = snapshotBuilder
        self.keyring = keyring
        self.itemStore = itemStore
        self.seStore = seStore
        self.keychain = keychain
        self.accessState = accessState
        self.eventInbox = eventInbox
        self.reader = reader
    }

    func cleanup() async {
        await reader.lock()
        userKey.erase()
        try? FileManager.default.removeItem(at: tempDir)
    }

    @discardableResult
    func publishLease(
        accountID: String? = nil,
        mode: AutoFillAccessMode = .independentBiometric,
        hostUnlocked: Bool = true
    ) async throws -> AutoFillAccessState {
        try await accessState.publish(
            accountID: accountID ?? self.accountID,
            mode: mode,
            hostUnlocked: hostUnlocked
        )
    }

    /// Encrypts and inserts a login cipher with its blind-index entries using a separate
    /// writer keyring so the reader's `VaultKeyring` stays completely untouched before unlock.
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

        let payload = CipherPayload(
            login: LoginModel(
                username: try username.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                password: try password.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                totp: try totp.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                uris: encURIs,
                fido2Credentials: encPasskeys
            )
        )
        let encBlob = try payload.encodedJSON()

        // Trashed or archived ciphers are strictly excluded from immutable `.ovsnap` snapshots.
        guard deletedDate == nil, archivedDate == nil else {
            return
        }

        let row = AutoFillSnapshotCipher(
            id: id,
            type: CipherType.login.rawValue,
            reprompt: reprompt,
            revisionDate: BitwardenJSON.formatISO8601Date(revisionDate),
            encName: encName.stringValue,
            encBlob: encBlob
        )
        try await snapshotBuilder.upsertCiphers([row], republishNow: true)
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
            keyAlgorithm: algorithm == .es256 ? "ES256" : (algorithm == .edDSA ? "EdDSA" : "RS256"),
            keyCurve: algorithm == .es256 ? "P-256" : (algorithm == .edDSA ? "Ed25519" : nil),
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
