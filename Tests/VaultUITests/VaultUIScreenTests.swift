import Foundation
import SwiftUI
import Testing
import VaultBase
import VaultCore
@testable import VaultUI

private final class UIStubKeychainItemStore: KeychainItemStore, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: Data] = [:]
    func set(_ data: Data, account: String, accessGroup: String) async throws { lock.withLock { storage[account] = data } }
    func get(account: String, accessGroup: String) async throws -> Data? { lock.withLock { storage[account] } }
    func remove(account: String, accessGroup: String) async throws { _ = lock.withLock { storage.removeValue(forKey: account) } }
}

private final class UIFolderURLProtocol: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        let url = request.url!
        let data: Data
        let status: Int
        switch url.path {
        case "/identity/connect/token":
            status = 200
            data = Data(#"{"access_token":"test-token","expires_in":3600,"token_type":"Bearer"}"#.utf8)
        case "/api/folders":
            do {
                let decoder = BitwardenJSON.decoder()
                let folder: FolderRequest
                if let body = request.httpBody {
                    folder = try decoder.decode(FolderRequest.self, from: body)
                } else {
                    let stream = try #require(request.httpBodyStream)
                    stream.open()
                    defer { stream.close() }
                    var bytes = [UInt8](repeating: 0, count: 4096)
                    let count = stream.read(&bytes, maxLength: bytes.count)
                    folder = try decoder.decode(FolderRequest.self, from: Data(bytes.prefix(max(count, 0))))
                }
                data = try BitwardenJSON.encoder().encode(FolderResponse(id: "new-folder", name: folder.name, revisionDate: Date()))
                status = 200
            } catch {
                client?.urlProtocol(self, didFailWithError: error)
                return
            }
        default:
            status = 404
            data = Data()
        }
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }
}

@Suite("VaultUI Store & Screens")
@MainActor
struct VaultUIScreenTests {
    private func makeEngine(rootDir: URL) -> VaultEngine {
        let database = VaultDatabase(directoryURL: rootDir)
        let keychain = KeychainStore(
            configuration: .dataProtection(accessGroup: "test.ui", service: "dev.openvault.test.ui"),
            itemStore: UIStubKeychainItemStore()
        )
        return VaultEngine(
            database: database,
            keychain: keychain,
            identityPublisher: NoopCredentialIdentityPublisher()
        )
    }

    @Test("Folder save uses the submitted name after the presentation clears its draft")
    func folderSaveAfterDismissal() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-folder-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let database = VaultDatabase(directoryURL: root)
        let keychain = KeychainStore(configuration: .dataProtection(accessGroup: "test.ui", service: "test.ui"), itemStore: UIStubKeychainItemStore())
        let session = URLSessionConfiguration.ephemeral
        session.protocolClasses = [UIFolderURLProtocol.self]
        let engine = VaultEngine(
            database: database,
            keychain: keychain,
            identityPublisher: NoopCredentialIdentityPublisher(),
            configuration: .init(urlSessionConfiguration: session, enableAutomaticBackgroundSync: false)
        )
        let password = "FixturePassword123!"
        let email = "ui@example.com"
        let kdf = KdfParameters.pbkdf2(iterations: 5_000)
        let masterKey = try KDF.deriveMasterKey(password: password, email: email, parameters: kdf)
        defer { masterKey.erase() }
        let stretched = try KeyStretch.stretchMasterKey(masterKey)
        defer { stretched.erase() }
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let wrappedKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }
        try await database.saveAccount(.init(id: "ui", email: email, serverURL: "https://vault.example.com", kdfConfig: kdf, protectedUserKey: wrappedKey.stringValue))
        try await keychain.setRefreshToken("fixture-token")

        let store = VaultStore(engine: engine)
        try await store.unlockWithPassword(password)
        store.beginCreateFolder()
        store.folderNameDraft = "  Projects  "
        let submittedName = store.folderNameDraft
        store.activeDialog = nil
        store.folderNameDraft = ""

        await store.confirmCreateFolder(name: submittedName)

        #expect(store.folders.map(\.name) == ["Projects"])
        #expect(store.errorMessage == nil)
    }

    @Test("All SharedUI screens instantiate cleanly with VaultEngine & Store-First VaultStore")
    func sharedScreensInstantiate() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-ui-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let engine = makeEngine(rootDir: root)
        let store = VaultStore(engine: engine)
        let generatorVM = GeneratorViewModel(engine: engine)
        let editVM = ItemEditViewModel(store: store, type: .login)
        let loginVM = LoginViewModel(store: store)

        let sampleAccount = AccountInfo(
            id: "acct-ui",
            email: "ui@example.com",
            serverURL: "https://vault.example.com"
        )

        _ = LoginScreen(viewModel: loginVM, onAuthenticated: {})
        _ = UnlockScreen(store: store, account: sampleAccount, onSignOut: {})
        _ = CodesScreen(store: store)
        _ = GeneratorScreen(viewModel: generatorVM, clipboardLifetime: 30)
        _ = SyncStatusScreen(store: store)
        _ = SettingsScreen(store: store)
        _ = ItemDetailScreen(
            store: store,
            cipherID: "c-1",
            onEdit: { _, _ in }
        )
        _ = ItemEditSheet(
            viewModel: editVM,
            onSaved: { _ in },
            onCancel: {}
        )
    }

    @Test("ItemEditViewModel dirty detection, LoginViewModel secret clearing, and hiddenSubtitle work cleanly")
    func editDirtyDetectionAndHiddenSubtitle() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-ui-fmt-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let engine = makeEngine(rootDir: root)
        let store = VaultStore(engine: engine)

        let editVM = ItemEditViewModel(store: store, type: .login)
        #expect(editVM.hasUnsavedChanges == false)
        #expect(editVM.validationError == .emptyName)
        editVM.name = "GitHub"
        #expect(editVM.hasUnsavedChanges == true)
        #expect(editVM.validationError == nil)

        let loginVM = LoginViewModel(store: store)
        loginVM.password = "TopSecret!"
        loginVM.twoFactorCode = "123456"
        loginVM.clearSecretsOnBackground()
        #expect(loginVM.password.isEmpty)
        #expect(loginVM.twoFactorCode.isEmpty)

        let item = VaultItemIndex(
            id: "c-1",
            type: .login,
            name: "Example",
            subtitle: "user@example.com",
            folderID: "f-1",
            revisionDate: Date(),
            archivedDate: Date()
        )
        let subtitle = item.hiddenSubtitle(folderNamesByID: ["f-1": "Work"])
        #expect(!subtitle.isEmpty)

        // Pure VaultQuery tokenized search and GeneratorViewModel reactive regeneration.
        let tokens = VaultStore.searchTokens(from: "  git   hub  ")
        #expect(tokens == ["git", "hub"])
        let gen = GeneratorViewModel(engine: engine)
        gen.passwordOptions.length = 24
        #expect(gen.generatedValue.count == 24)
        gen.mode = .passphrase
        #expect(!gen.generatedValue.isEmpty)
        gen.clear()
        #expect(gen.generatedValue.isEmpty)
    }
}
