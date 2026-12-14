import Foundation
import os
import VaultPrimitives
import VaultAutoFillEngine
import VaultCore

/// Configurable fake `VaultSyncAPI` actor for deterministic `SyncEngine` tests.
actor FakeVaultSyncAPI: VaultSyncAPI {
    enum RecordedCall: Equatable, Sendable {
        case revisionDate(accountID: String)
        case sync(accountID: String, excludeDomains: Bool)
        case createCipher(accountID: String)
        case createCipherWithCollections(accountID: String, collectionIDs: [String])
        case updateCipher(id: String, accountID: String, lastKnownRevisionDate: Date?)
        case deleteCipher(id: String, accountID: String)
        case softDeleteCipher(id: String, accountID: String)
        case restoreCipher(id: String, accountID: String)
        case archiveCipher(id: String, accountID: String)
        case unarchiveCipher(id: String, accountID: String)
        case createFolder(accountID: String)
        case updateFolder(id: String, accountID: String)
        case deleteFolder(id: String, accountID: String)
        case deleteSend(id: String, accountID: String)
    }

    private(set) var calls: [RecordedCall] = []

    var revisionDateHandler: @Sendable (String, AccountSessionLease) async throws -> RevisionDateResponse
    var syncHandler: @Sendable (String, AccountSessionLease, Bool) async throws -> SyncResponse
    var createCipherHandler: @Sendable (CipherRequest, String, AccountSessionLease) async throws -> CipherResponse
    var createCipherWithCollectionsHandler: @Sendable (CipherCreateWithCollectionsRequest, String, AccountSessionLease) async throws -> CipherResponse
    var updateCipherHandler: @Sendable (String, CipherRequest, String, AccountSessionLease) async throws -> CipherResponse
    var deleteCipherHandler: @Sendable (String, String, AccountSessionLease) async throws -> Void
    var createFolderHandler: @Sendable (FolderRequest, String, AccountSessionLease) async throws -> FolderResponse
    var updateFolderHandler: @Sendable (String, FolderRequest, String, AccountSessionLease) async throws -> FolderResponse
    var deleteFolderHandler: @Sendable (String, String, AccountSessionLease) async throws -> Void

    init(
        defaultRevisionDate: RevisionDateResponse = RevisionDateResponse(milliseconds: 1_767_225_600_000),
        defaultSyncResponse: SyncResponse? = nil
    ) {
        self.revisionDateHandler = { _, _ in defaultRevisionDate }
        self.syncHandler = { accountID, _, _ in
            if let defaultSyncResponse {
                return defaultSyncResponse
            }
            return SyncResponse(
                profile: ProfileResponse(id: accountID, email: "user@example.com")
            )
        }
        self.createCipherHandler = { _, _, _ in
            throw NetworkingError.httpStatus(501, message: "Unconfigured createCipher", retryAfter: nil)
        }
        self.createCipherWithCollectionsHandler = { _, _, _ in
            throw NetworkingError.httpStatus(501, message: "Unconfigured createCipherWithCollections", retryAfter: nil)
        }
        self.updateCipherHandler = { _, _, _, _ in
            throw NetworkingError.httpStatus(501, message: "Unconfigured updateCipher", retryAfter: nil)
        }
        self.deleteCipherHandler = { _, _, _ in }
        self.createFolderHandler = { req, _, _ in
            FolderResponse(id: "server-folder-\(UUID().uuidString)", name: req.name, revisionDate: Date())
        }
        self.updateFolderHandler = { id, req, _, _ in
            FolderResponse(id: id, name: req.name, revisionDate: Date())
        }
        self.deleteFolderHandler = { _, _, _ in }
    }

    func setRevisionDateHandler(
        _ handler: @escaping @Sendable (String, AccountSessionLease) async throws -> RevisionDateResponse
    ) {
        self.revisionDateHandler = handler
    }

    func setSyncHandler(
        _ handler: @escaping @Sendable (String, AccountSessionLease, Bool) async throws -> SyncResponse
    ) {
        self.syncHandler = handler
    }

    func setCreateCipherHandler(
        _ handler: @escaping @Sendable (CipherRequest, String, AccountSessionLease) async throws -> CipherResponse
    ) {
        self.createCipherHandler = handler
    }

    func setCreateCipherWithCollectionsHandler(
        _ handler: @escaping @Sendable (CipherCreateWithCollectionsRequest, String, AccountSessionLease) async throws -> CipherResponse
    ) {
        self.createCipherWithCollectionsHandler = handler
    }

    func setUpdateCipherHandler(
        _ handler: @escaping @Sendable (String, CipherRequest, String, AccountSessionLease) async throws -> CipherResponse
    ) {
        self.updateCipherHandler = handler
    }

    func setDeleteCipherHandler(
        _ handler: @escaping @Sendable (String, String, AccountSessionLease) async throws -> Void
    ) {
        self.deleteCipherHandler = handler
    }

    func setCreateFolderHandler(
        _ handler: @escaping @Sendable (FolderRequest, String, AccountSessionLease) async throws -> FolderResponse
    ) {
        self.createFolderHandler = handler
    }

    func resetCalls() {
        calls.removeAll()
    }

    func syncCallCount() -> Int {
        calls.filter {
            if case .sync = $0 { return true }
            return false
        }.count
    }

    func revisionDateCallCount() -> Int {
        calls.filter {
            if case .revisionDate = $0 { return true }
            return false
        }.count
    }

    func revisionDate(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> RevisionDateResponse {
        calls.append(.revisionDate(accountID: accountID))
        return try await revisionDateHandler(accountID, lease)
    }

    func sync(
        accountID: String,
        lease: AccountSessionLease,
        excludeDomains: Bool
    ) async throws -> SyncResponse {
        calls.append(.sync(accountID: accountID, excludeDomains: excludeDomains))
        return try await syncHandler(accountID, lease, excludeDomains)
    }

    func createCipher(
        _ requestBody: CipherRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse {
        calls.append(.createCipher(accountID: accountID))
        return try await createCipherHandler(requestBody, accountID, lease)
    }

    func createCipherWithCollections(
        _ requestBody: CipherCreateWithCollectionsRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse {
        calls.append(
            .createCipherWithCollections(
                accountID: accountID,
                collectionIDs: requestBody.collectionIds
            )
        )
        return try await createCipherWithCollectionsHandler(requestBody, accountID, lease)
    }

    func updateCipher(
        id: String,
        request requestBody: CipherRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse {
        calls.append(
            .updateCipher(
                id: id,
                accountID: accountID,
                lastKnownRevisionDate: requestBody.lastKnownRevisionDate
            )
        )
        return try await updateCipherHandler(id, requestBody, accountID, lease)
    }

    func deleteCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        calls.append(.deleteCipher(id: id, accountID: accountID))
        try await deleteCipherHandler(id, accountID, lease)
    }

    enum VisibilityOp: Sendable { case trash, restore, archive, unarchive }
    typealias VisibilityHandler = @Sendable (VisibilityOp, String) async throws -> CipherResponse
    private var visibilityHandler: VisibilityHandler?

    func setVisibilityHandler(_ handler: @escaping VisibilityHandler) { visibilityHandler = handler }
    func setUpdateFolderHandler(_ handler: @escaping @Sendable (String, FolderRequest, String, AccountSessionLease) async throws -> FolderResponse) {
        updateFolderHandler = handler
    }

    func softDeleteCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        calls.append(.softDeleteCipher(id: id, accountID: accountID))
        if let visibilityHandler { _ = try await visibilityHandler(.trash, id) }
    }

    func restoreCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse {
        calls.append(.restoreCipher(id: id, accountID: accountID))
        if let visibilityHandler { return try await visibilityHandler(.restore, id) }
        throw NetworkingError.httpStatus(501, message: "Unconfigured restoreCipher", retryAfter: nil)
    }

    func archiveCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse {
        calls.append(.archiveCipher(id: id, accountID: accountID))
        if let visibilityHandler { return try await visibilityHandler(.archive, id) }
        throw NetworkingError.httpStatus(501, message: "Unconfigured archiveCipher", retryAfter: nil)
    }

    func unarchiveCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse {
        calls.append(.unarchiveCipher(id: id, accountID: accountID))
        if let visibilityHandler { return try await visibilityHandler(.unarchive, id) }
        throw NetworkingError.httpStatus(501, message: "Unconfigured unarchiveCipher", retryAfter: nil)
    }

    func deleteSend(id: String, accountID: String, lease: AccountSessionLease) async throws {
        calls.append(.deleteSend(id: id, accountID: accountID))
    }

    func createFolder(
        _ requestBody: FolderRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> FolderResponse {
        calls.append(.createFolder(accountID: accountID))
        return try await createFolderHandler(requestBody, accountID, lease)
    }

    func updateFolder(
        id: String,
        request requestBody: FolderRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> FolderResponse {
        calls.append(.updateFolder(id: id, accountID: accountID))
        return try await updateFolderHandler(id, requestBody, accountID, lease)
    }

    func deleteFolder(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        calls.append(.deleteFolder(id: id, accountID: accountID))
        try await deleteFolderHandler(id, accountID, lease)
    }
}

/// Recording fake `CredentialIdentityPublishing` actor for verifying exact `replaceAll`
/// vs `applyIncremental` AutoFill diff behavior.
actor FakeCredentialIdentityPublisher: CredentialIdentityPublishing {
    enum Event: Equatable, Sendable {
        case replaceAll([PublishedCredentialIdentity])
        case applyIncremental(add: [PublishedCredentialIdentity], remove: [PublishedCredentialIdentity])
        case removeAll
    }

    private(set) var events: [Event] = []
    private(set) var currentStore: Set<PublishedCredentialIdentity> = []

    func replaceAll(_ identities: [PublishedCredentialIdentity]) async {
        events.append(.replaceAll(identities))
        currentStore = Set(identities)
    }

    func applyIncremental(
        add: [PublishedCredentialIdentity],
        remove: [PublishedCredentialIdentity]
    ) async {
        events.append(.applyIncremental(add: add, remove: remove))
        currentStore.subtract(remove)
        currentStore.formUnion(add)
    }

    func removeAll() async {
        events.append(.removeAll)
        currentStore.removeAll()
    }

    func resetEvents() {
        events.removeAll()
    }
}

/// Real SQLCipher + real `VaultKeyring` test harness for `SyncEngine`.
struct SyncTestHarness {
    let tempDir: URL
    let database: VaultDatabase
    let keyring: VaultKeyring
    let coordinator: VaultMutationCoordinator
    let api: FakeVaultSyncAPI
    let publisher: FakeCredentialIdentityPublisher
    let engine: SyncEngine
    let accountID: String
    let lease: AccountSessionLease
    let userKey: SymmetricCryptoKey
    let protectedUserKey: EncString
    private let clock: OSAllocatedUnfairLock<Date>

    init(accountID: String = "acct-sync-1") async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vault-sync-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let dbURL = dir.appendingPathComponent("vault.sqlite")
        let passphrase = Data(repeating: 0x5A, count: 32)
        let db = try VaultDatabase(databaseURL: dbURL, passphrase: passphrase, mode: .readWrite)

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        let wrappingKey = try SymmetricCryptoKey.random()
        let rawUserKey = userKey.withCombinedBytes { Data($0) }
        let protectedUserKey = try SymmetricCrypto.encrypt(rawUserKey, using: wrappingKey)
        wrappingKey.erase()

        try await keyring.unlock(accountID: accountID, userKey: userKey)

        let coordinator = VaultMutationCoordinator()
        let api = FakeVaultSyncAPI()
        let publisher = FakeCredentialIdentityPublisher()
        let fixedNow = Date(timeIntervalSince1970: 1_767_225_600)
        let clock = OSAllocatedUnfairLock(initialState: fixedNow)
        let engine = SyncEngine(
            api: api,
            database: db,
            keyring: keyring,
            mutationCoordinator: coordinator,
            identityPublisher: publisher,
            now: { clock.withLock { $0 } }
        )

        self.tempDir = dir
        self.database = db
        self.keyring = keyring
        self.coordinator = coordinator
        self.api = api
        self.publisher = publisher
        self.engine = engine
        self.accountID = accountID
        self.lease = AccountSessionLease(accountID: accountID, sessionID: UUID(), generation: 1)
        self.userKey = userKey
        self.protectedUserKey = protectedUserKey
        self.clock = clock
    }

    func advanceClock(by seconds: TimeInterval) {
        clock.withLock { $0 = $0.addingTimeInterval(seconds) }
    }

    func cleanup() async {
        try? await database.suspendAndClose()
        await keyring.lockAll()
        userKey.erase()
        try? FileManager.default.removeItem(at: tempDir)
    }

    func makeEncryptedLoginCipher(
        id: String,
        name: String,
        username: String? = "alice@example.com",
        password: String? = "s3cr3t-pass",
        totp: String? = nil,
        uris: [String] = ["https://app.example.com/login"],
        uriEntries: [PlaintextUri]? = nil,
        passkeys: [PlaintextPasskey] = [],
        folderID: String? = nil,
        organizationID: String? = nil,
        collectionIDs: [String] = [],
        favorite: Bool = false,
        revisionDate: Date = Date(timeIntervalSince1970: 1_767_225_600),
        deletedDate: Date? = nil,
        archivedDate: Date? = nil,
        usingKey overrideKey: SymmetricCryptoKey? = nil
    ) async throws -> CipherResponse {
        let keyToUse = overrideKey ?? userKey
        let encName = try SymmetricCrypto.encrypt(name, using: keyToUse)
        let encUsername = try username.map { try SymmetricCrypto.encrypt($0, using: keyToUse) }
        let encPassword = try password.map { try SymmetricCrypto.encrypt($0, using: keyToUse) }
        let encTOTP = try totp.map { try SymmetricCrypto.encrypt($0, using: keyToUse) }
        let encURIs: [LoginUriModel]?
        if let uriEntries {
            encURIs = try uriEntries.isEmpty ? nil : uriEntries.map { entry in
                LoginUriModel(
                    uri: try SymmetricCrypto.encrypt(entry.uri, using: keyToUse),
                    match: entry.match,
                    uriChecksum: nil
                )
            }
        } else {
            encURIs = try uris.isEmpty ? nil : uris.map { rawURI in
                LoginUriModel(
                    uri: try SymmetricCrypto.encrypt(rawURI, using: keyToUse),
                    match: .domain,
                    uriChecksum: nil
                )
            }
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

        return CipherResponse(
            id: id,
            organizationId: organizationID,
            folderId: folderID,
            type: .login,
            name: encName,
            notes: nil,
            favorite: favorite,
            reprompt: 0,
            edit: true,
            viewPassword: true,
            login: LoginModel(
                username: encUsername,
                password: encPassword,
                totp: encTOTP,
                uris: encURIs,
                fido2Credentials: encPasskeys
            ),
            collectionIds: collectionIDs.isEmpty ? nil : collectionIDs,
            revisionDate: revisionDate,
            creationDate: revisionDate,
            deletedDate: deletedDate,
            archivedDate: archivedDate
        )
    }

    func makeValidPasskey(
        rpID: String = "passkey.example.com",
        userName: String = "alice@example.com",
        credentialIDBytes: Data = Data([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80]),
        userHandleBytes: Data = Data("user-handle-1".utf8)
    ) throws -> PlaintextPasskey {
        let key = try CredentialKey.generate(algorithm: .es256)
        return PlaintextPasskey(
            credentialID: Base64URL.encode(credentialIDBytes),
            keyType: "public-key",
            keyAlgorithm: "ECDSA",
            keyCurve: "P-256",
            keyValue: Base64URL.encode(key.pkcs8Representation),
            rpID: rpID,
            rpName: "Example RP",
            userHandle: Base64URL.encode(userHandleBytes),
            userName: userName,
            userDisplayName: "Alice",
            counter: "0",
            discoverable: "true",
            creationDate: Date(timeIntervalSince1970: 1_767_225_600)
        )
    }
}
