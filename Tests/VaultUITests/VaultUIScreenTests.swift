import Foundation
#if os(macOS)
import AppKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
#endif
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

private final class UIStubVaultURLProtocol: URLProtocol, @unchecked Sendable {
    static let cipherID = "sample-login"

    static func fixtureKey() throws -> SymmetricCryptoKey {
        try SymmetricCryptoKey(combined: Data(repeating: 0x5A, count: 64))
    }

    static func fixtureCipher() throws -> CipherResponse {
        let key = try fixtureKey()
        defer { key.erase() }
        return CipherResponse(
            id: cipherID,
            type: .login,
            name: try SymmetricCrypto.encrypt("Sample Login", using: key),
            reprompt: 1,
            login: LoginModel(password: try SymmetricCrypto.encrypt("fixture-secret", using: key)),
            revisionDate: Date()
        )
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        let url = request.url!
        do {
            let (status, data) = try response(path: url.path, method: request.httpMethod)
            client?.urlProtocol(self, didReceive: HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
            if !data.isEmpty { client?.urlProtocol(self, didLoad: data) }
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    private func response(path: String, method: String?) throws -> (Int, Data) {
        let encoder = BitwardenJSON.encoder()
        switch (method, path) {
        case ("POST", "/identity/connect/token"):
            return (200, Data(#"{"access_token":"test-token","expires_in":3600,"token_type":"Bearer"}"#.utf8))
        case ("POST", "/api/folders"):
            let input = try decodeBody(FolderRequest.self)
            return (200, try encoder.encode(FolderResponse(id: "new-folder", name: input.name, revisionDate: Date())))
        case ("PUT", "/api/ciphers/\(Self.cipherID)"):
            let input = try decodeBody(CipherRequest.self)
            return (200, try encoder.encode(CipherResponse(
                id: Self.cipherID, type: input.type, name: input.name, notes: input.notes,
                favorite: input.favorite, reprompt: input.reprompt, login: input.login,
                key: input.key, revisionDate: Date()
            )))
        case ("PUT", "/api/ciphers/\(Self.cipherID)/delete"):
            return (204, Data())
        case ("PUT", "/api/ciphers/\(Self.cipherID)/restore"):
            return (200, try encoder.encode(Self.fixtureCipher()))
        default:
            return (404, Data())
        }
    }

    private func decodeBody<T: Decodable>(_ type: T.Type) throws -> T {
        if let body = request.httpBody {
            return try BitwardenJSON.decoder().decode(type, from: body)
        }
        let stream = try #require(request.httpBodyStream)
        stream.open()
        defer { stream.close() }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = stream.read(&buffer, maxLength: buffer.count)
            if count == 0 { break }
            guard count > 0 else { throw URLError(.cannotDecodeRawData) }
            data.append(contentsOf: buffer.prefix(count))
        }
        return try BitwardenJSON.decoder().decode(type, from: data)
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

    private static let fixturePassword = "FixturePassword123!"

    private func makeUnlockedStore(rootDir: URL) async throws -> VaultStore {
        let database = VaultDatabase(directoryURL: rootDir)
        let keychain = KeychainStore(configuration: .dataProtection(accessGroup: "test.ui", service: "test.ui"), itemStore: UIStubKeychainItemStore())
        let session = URLSessionConfiguration.ephemeral
        session.protocolClasses = [UIStubVaultURLProtocol.self]
        let engine = VaultEngine(
            database: database,
            keychain: keychain,
            identityPublisher: NoopCredentialIdentityPublisher(),
            configuration: .init(urlSessionConfiguration: session, enableAutomaticBackgroundSync: false)
        )
        let email = "ui@example.com"
        let kdf = KdfParameters.pbkdf2(iterations: 5_000)
        let masterKey = try KDF.deriveMasterKey(password: Self.fixturePassword, email: email, parameters: kdf)
        defer { masterKey.erase() }
        let stretched = try KeyStretch.stretchMasterKey(masterKey)
        defer { stretched.erase() }
        let userKey = try UIStubVaultURLProtocol.fixtureKey()
        defer { userKey.erase() }
        let wrappedKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }
        try await database.saveAccount(.init(id: "ui", email: email, serverURL: "https://vault.example.com", kdfConfig: kdf, protectedUserKey: wrappedKey.stringValue))
        try await database.upsertCipher(UIStubVaultURLProtocol.fixtureCipher())
        try await keychain.setRefreshToken("fixture-token")

        let store = VaultStore(engine: engine)
        try await store.unlockWithPassword(Self.fixturePassword)
        return store
    }

    @Test("Folder save uses the submitted name after the presentation clears its draft")
    func folderSaveAfterDismissal() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-folder-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try await makeUnlockedStore(rootDir: root)
        store.beginCreateFolder()
        store.folderNameDraft = "  Projects  "
        let submittedName = store.folderNameDraft
        store.activeDialog = nil
        store.folderNameDraft = ""

        await store.confirmCreateFolder(name: submittedName)

        #expect(store.folders.map(\.name) == ["Projects"])
        #expect(store.errorMessage == nil)
    }

    @Test("Editing a login saves encrypted changes and reopens with the new values")
    func saveAndReopenEditedLogin() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-edit-\(UUID())", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try await makeUnlockedStore(rootDir: root)
        let id = UIStubVaultURLProtocol.cipherID
        let original = try await store.engine.cipherDetail(id: id, repromptPassword: Self.fixturePassword)
        let editor = ItemEditViewModel(store: store, existing: original, repromptPassword: Self.fixturePassword)
        editor.name = "Updated Login"
        editor.notes = "Updated notes"

        let saved = try await editor.save()
        #expect(saved.id == id)
        #expect(saved.name == "Updated Login")

        await store.engine.lock()
        try await store.unlockWithPassword(Self.fixturePassword)
        let reopened = try await store.engine.cipherDetail(id: id, repromptPassword: Self.fixturePassword)
        #expect(reopened.name == "Updated Login")
        #expect(reopened.notes == "Updated notes")
        #expect(reopened.login?.password == "fixture-secret")
        #expect(store.items(matching: VaultQuery(searchQuery: "updated")).map(\.id) == [id])
    }

    @Test("Trash reprompt can be cancelled and the undo action restores the item")
    func trashAndUndo() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-undo-\(UUID())", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try await makeUnlockedStore(rootDir: root)
        let id = UIStubVaultURLProtocol.cipherID
        let item = try #require(store.item(for: id))
        var didDelete = false

        store.softDelete(item: item) { didDelete = true }
        #expect(store.pendingReprompt != nil)
        store.pendingReprompt = nil
        #expect(!didDelete)
        #expect(store.items(matching: VaultQuery(scope: .active)).map(\.id) == [id])
        #expect(store.toastCoordinator.activeToast == nil)

        store.softDelete(item: item) { didDelete = true }
        try await store.confirmReprompt(password: Self.fixturePassword)
        #expect(didDelete)
        #expect(store.items(matching: VaultQuery(scope: .active)).isEmpty)
        #expect(store.items(matching: VaultQuery(scope: .trashed)).map(\.id) == [id])

        let toast = try #require(store.toastCoordinator.activeToast)
        let undo = try #require(toast.onUndo)
        store.toastCoordinator.dismiss(id: toast.id)
        undo()
        let deadline = ContinuousClock.now + .seconds(2)
        while store.item(for: id)?.isTrashed == true, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(store.items(matching: VaultQuery(scope: .active)).map(\.id) == [id])
        #expect(store.items(matching: VaultQuery(scope: .trashed)).isEmpty)
        #expect(store.errorMessage == nil)

        await store.engine.lock()
        try await store.unlockWithPassword(Self.fixturePassword)
        #expect(store.items(matching: VaultQuery(scope: .active)).map(\.id) == [id])
        let restored = try await store.engine.cipherDetail(id: id, repromptPassword: Self.fixturePassword)
        #expect(restored.login?.password == "fixture-secret")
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
        #if os(macOS)
        _ = MacMenuBarPopoverContent(
            store: store,
            autoPromptBiometrics: false,
            onNavigateToCipher: { _ in },
            onGenerateAndCopyPassword: { false },
            onOpenMainWindow: {}
        )
        #endif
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
        let sampleItem = VaultItemIndex(
            id: "totp-1",
            type: .login,
            name: "GitHub",
            subtitle: "moooyo",
            folderID: nil,
            favorite: true,
            reprompt: 0,
            username: "moooyo",
            uris: [],
            domains: ["github.com"],
            hasPassword: true,
            hasTOTP: true,
            hasValidTOTP: true,
            revisionDate: Date()
        )
        let now = Date()
        let sampleSnap = TOTPCodeSnapshot(
            cipherID: "totp-1",
            name: "GitHub",
            subtitle: "moooyo",
            reprompt: 0,
            code: "482913",
            nextCode: "130552",
            period: 30,
            remainingSeconds: 4,
            expirationDate: now.addingTimeInterval(4)
        )
        let sampleEntry = TOTPEntry(item: sampleItem, snapshot: sampleSnap)
        for style in [CodeCardStyle.regular, .compact] {
            _ = CodeCardView(
                entry: sampleEntry,
                style: style,
                now: now,
                isCopied: false,
                showWebsiteIcons: true,
                onCopyPrimary: {},
                onCopyCurrent: {},
                onCopyNext: {},
                onOpenLoginItem: {},
                onTogglePin: {},
                onEditLoginItem: {}
            )
        }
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

    #if os(macOS)
    @Test("MacEmbeddedTouchIDView pairs LAContext with regular-sized LAAuthenticationView and error maps cleanly")
    func macEmbeddedTouchIDViewConfiguration() {
        let context = LAContext()
        defer { context.invalidate() }

        let bridge = MacEmbeddedTouchIDView(context: context, controlSize: .regular)
        #expect(bridge.context === context)
        #expect(bridge.controlSize == .regular)

        let nativeView = LAAuthenticationView(context: context, controlSize: .regular)
        #expect(nativeView.context === context)
        #expect(nativeView.controlSize == .regular)
        #expect(nativeView.fittingSize == NSSize(width: 64, height: 64))

        let mapped = VaultCoreError.map(SecurityBridgeError.embeddedPresentationUnavailable)
        #expect(mapped == .securityBridge(.embeddedPresentationUnavailable))

        let prompt = MacSSHApprovalPrompt(
            callingAppName: "Terminal",
            callingAppBundlePath: nil,
            commandDescription: "git push",
            keyName: "GitHub",
            keyAlgorithm: "ed25519",
            fingerprint: "SHA256:test",
            isVaultLocked: false,
            defaultPolicy: .askEveryTime
        )
        _ = MacSSHApprovalPanelContent(
            prompt: prompt,
            canUseBiometrics: true,
            autoPromptBiometrics: false,
            isPanelKey: true,
            onRequestFocus: {},
            onAuthenticateUnlocked: { _ in .embeddedPresentationUnavailable },
            onUnlockWithBiometrics: { _ in .approved },
            onUnlockWithPassword: { _ in nil },
            onApprove: { _ in },
            onCancel: {}
        )
        #expect(MacSSHApprovalAuthResult.approved != .embeddedPresentationUnavailable)
    }

    @Test("BiometricContextBox invalidates underlying LAContext at most once")
    func biometricContextBoxInvalidateIsIdempotent() {
        final class CountingLAContext: LAContext {
            var invalidateCount = 0
            override func invalidate() {
                invalidateCount += 1
                super.invalidate()
            }
        }
        let context = CountingLAContext()
        let box = BiometricContextBox(context)
        box.invalidate()
        box.invalidate()
        #expect(context.invalidateCount == 1)
    }
    #endif
}
