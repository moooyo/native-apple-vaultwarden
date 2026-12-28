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

private final class UIStubSecureEnclaveKeyStore: SecureEnclaveKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: Set<String> = []
    private var nextUnwrapError: SecurityBridgeError?

    func injectNextUnwrapError(_ error: SecurityBridgeError?) {
        lock.withLock { nextUnwrapError = error }
    }

    func createBiometricKey(tag: String, accessGroup: String) async throws {
        _ = lock.withLock { keys.insert("\(accessGroup)|\(tag)") }
    }

    func hasKey(tag: String, accessGroup: String) async -> Bool {
        lock.withLock { keys.contains("\(accessGroup)|\(tag)") }
    }

    func deleteKey(tag: String, accessGroup: String) async {
        _ = lock.withLock { keys.remove("\(accessGroup)|\(tag)") }
    }

    func wrap(_ plaintext: Data, tag: String, accessGroup: String) async throws -> Data {
        let present = lock.withLock { keys.contains("\(accessGroup)|\(tag)") }
        guard present else { throw SecurityBridgeError.notFound }
        return plaintext
    }

    func unwrap(
        _ ciphertext: Data,
        tag: String,
        accessGroup: String,
        reason: String,
        fallbackTitle: String?
    ) async throws -> Data {
        let (present, err): (Bool, SecurityBridgeError?) = lock.withLock {
            let e = nextUnwrapError
            nextUnwrapError = nil
            return (keys.contains("\(accessGroup)|\(tag)"), e)
        }
        if let err { throw err }
        guard present else { throw SecurityBridgeError.notFound }
        return ciphertext
    }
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

    @Test("MacEmbeddedBiometricController honors cancel() inside onOutcome and resets fallback cleanly")
    func macEmbeddedBiometricControllerCancelAndResetFallback() async throws {
        let controller = MacEmbeddedBiometricController()
        var evalCount = 0
        var lastOutcome: MacEmbeddedBiometricController.Outcome?

        controller.start(
            automatic: false,
            useEmbedded: true,
            canRearm: { true },
            evaluate: { _ in
                evalCount += 1
                return .embeddedUnavailable
            },
            onOutcome: { outcome, _ in
                lastOutcome = outcome
                controller.cancel()
            }
        )

        let deadline = ContinuousClock.now + .seconds(2)
        while lastOutcome == nil, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        try await Task.sleep(for: .milliseconds(50))

        #expect(evalCount == 1)
        #expect(controller.fallbackActive == true)
        #expect(controller.isRunning == false)

        controller.resetFallback()
        #expect(controller.fallbackActive == false)
    }

    @Test("MacSecurePasswordField places caret at end of seeded text instead of selecting all")
    func macSecurePasswordFieldCaretAtEnd() {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)

        let window = NSWindow(
            contentRect: NSRect(x: -10000, y: -10000, width: 320, height: 80),
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        window.isReleasedWhenClosed = false
        let field = MacSecurePasswordField.CaretEndSecureTextField(frame: NSRect(x: 0, y: 0, width: 240, height: 24))
        field.stringValue = "a"
        window.contentView?.addSubview(field)
        field.focusAndPlaceCaretAtEnd()

        let editor = field.currentEditor() as? NSTextView
        #expect(editor != nil)
        #expect(editor?.selectedRange == NSRange(location: 1, length: 0))

        editor?.insertText("b", replacementRange: NSRange(location: NSNotFound, length: 0))
        #expect(field.stringValue == "ab")
        window.close()
    }

    @Test("Menu bar inline reprompt verifies master password and copies secret without routing to main window")
    func menuBarInlineRepromptCopiesPasswordAndTOTP() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-mb-reprompt-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try await makeUnlockedStore(rootDir: root)
        let key = try UIStubVaultURLProtocol.fixtureKey()
        defer { key.erase() }
        let totpCipher = CipherResponse(
            id: "reprompt-totp",
            type: .login,
            name: try SymmetricCrypto.encrypt("Protected Login", using: key),
            reprompt: 1,
            login: LoginModel(
                password: try SymmetricCrypto.encrypt("top-secret-pw", using: key),
                totp: try SymmetricCrypto.encrypt("JBSWY3DPEHPK3PXP", using: key)
            ),
            revisionDate: Date()
        )
        try await store.engine.database.upsertCipher(totpCipher)
        await store.lock()
        try await store.unlockWithPassword(Self.fixturePassword)

        let item = try #require(store.item(for: "reprompt-totp"))
        #expect(item.reprompt == 1)

        var copied: [(value: String, label: String, cipherID: String)] = []
        let capture: @MainActor (String, String, String) -> Void = { value, label, cipherID in
            copied.append((value, label, cipherID))
        }

        // Wrong master password fails without touching clipboard or delegating to store.pendingReprompt.
        await #expect(throws: VaultCoreError.invalidCredentials) {
            _ = try await MacMenuBarPopoverContent.executeInlineRepromptCopy(
                item: item,
                action: .copyPassword,
                password: "WrongPassword!",
                store: store,
                copySecret: capture
            )
        }
        #expect(copied.isEmpty)
        #expect(store.pendingReprompt == nil)

        // Correct master password decrypts and copies password inline.
        let copiedPw = try await MacMenuBarPopoverContent.executeInlineRepromptCopy(
            item: item,
            action: .copyPassword,
            password: Self.fixturePassword,
            store: store,
            copySecret: capture
        )
        #expect(copiedPw == true)
        #expect(copied.count == 1)
        #expect(copied[0].value == "top-secret-pw")
        #expect(copied[0].cipherID == "reprompt-totp")
        #expect(store.pendingReprompt == nil)

        // Correct master password decrypts and copies TOTP inline.
        let copiedTOTP = try await MacMenuBarPopoverContent.executeInlineRepromptCopy(
            item: item,
            action: .copyTOTP,
            password: Self.fixturePassword,
            store: store,
            copySecret: capture
        )
        #expect(copiedTOTP == true)
        #expect(copied.count == 2)
        #expect(copied[1].value.count == 6)
        let isAllDigits = copied[1].value.allSatisfy(\.isNumber)
        #expect(isAllDigits)
        #expect(store.pendingReprompt == nil)

        // Stale contentGeneration aborts without copying.
        let staleResult = try await MacMenuBarPopoverContent.executeInlineRepromptCopy(
            item: item,
            action: .copyPassword,
            password: Self.fixturePassword,
            store: store,
            expectedContentGeneration: store.contentGeneration &+ 1,
            copySecret: capture
        )
        #expect(staleResult == false)
        #expect(copied.count == 2)
    }

    @Test("MacMenuBarPopoverContent excludes non-logins, defaults to current website + TOTP, searches all logins, and prioritizes TOTP on primary click")
    func macMenuBarFilteringRankingAndPrimaryAction() {
        let now = Date()
        let ghTOTP = VaultItemIndex(
            id: "gh-totp",
            type: .login,
            name: "GitHub",
            subtitle: "work@dev.io",
            username: "work@dev.io",
            hasPassword: true,
            hasTOTP: true,
            hasValidTOTP: true,
            searchTerms: ["github", "work@dev.io", "github.com"],
            revisionDate: now
        )
        let ghNoTOTP = VaultItemIndex(
            id: "gh-plain",
            type: .login,
            name: "GitHub OSS",
            subtitle: "oss@dev.io",
            username: "oss@dev.io",
            hasPassword: true,
            hasTOTP: false,
            hasValidTOTP: false,
            searchTerms: ["github oss", "oss@dev.io", "github.com"],
            revisionDate: now
        )
        let cfTOTP = VaultItemIndex(
            id: "cf-totp",
            type: .login,
            name: "Cloudflare",
            subtitle: "ops@dev.io",
            favorite: true,
            username: "ops@dev.io",
            hasPassword: true,
            hasTOTP: true,
            hasValidTOTP: true,
            searchTerms: ["cloudflare", "ops@dev.io"],
            revisionDate: now
        )
        let awsTOTP = VaultItemIndex(
            id: "aws-totp",
            type: .login,
            name: "AWS",
            subtitle: "root@dev.io",
            username: "root@dev.io",
            hasPassword: true,
            hasTOTP: true,
            hasValidTOTP: true,
            searchTerms: ["aws", "root@dev.io"],
            revisionDate: now
        )
        let nasNoTOTP = VaultItemIndex(
            id: "nas-plain",
            type: .login,
            name: "Synology NAS",
            subtitle: "admin",
            username: "admin",
            hasPassword: true,
            hasTOTP: false,
            hasValidTOTP: false,
            searchTerms: ["synology nas", "admin", "nas.local"],
            revisionDate: now
        )
        let usernameOnly = VaultItemIndex(
            id: "user-only",
            type: .login,
            name: "SSO Portal",
            subtitle: "alice@corp.io",
            username: "alice@corp.io",
            hasPassword: false,
            hasTOTP: false,
            hasValidTOTP: false,
            searchTerms: ["sso portal", "alice@corp.io"],
            revisionDate: now
        )
        let emptyLogin = VaultItemIndex(
            id: "empty-login",
            type: .login,
            name: "Empty Login",
            hasPassword: false,
            hasTOTP: false,
            hasValidTOTP: false,
            searchTerms: ["empty login"],
            revisionDate: now
        )
        let sshKey = VaultItemIndex(
            id: "ssh-1",
            type: .sshKey,
            name: "GitHub SSH Key",
            searchTerms: ["github ssh key", "nas"],
            revisionDate: now
        )
        let card = VaultItemIndex(
            id: "card-1",
            type: .card,
            name: "Corporate Card",
            searchTerms: ["corporate card", "github"],
            revisionDate: now
        )
        let note = VaultItemIndex(
            id: "note-1",
            type: .secureNote,
            name: "Recovery Note",
            searchTerms: ["recovery note", "github"],
            revisionDate: now
        )
        let allItems = [ghTOTP, ghNoTOTP, cfTOTP, awsTOTP, nasNoTOTP, usernameOnly, emptyLogin, sshKey, card, note]

        // Default list: current website matches (both TOTP and non-TOTP) + deduplicated TOTP codes;
        // excludes non-matched non-TOTP logins and all SSH/card/note items.
        let defaultSections = MacMenuBarPopoverContent.buildQuickListSections(
            allItems: allItems,
            matchedSiteItems: [ghTOTP, ghNoTOTP],
            recentUseDates: ["aws-totp": now],
            query: ""
        )
        #expect(defaultSections.isSearching == false)
        #expect(defaultSections.matchedSiteItems.map(\.id) == ["gh-totp", "gh-plain"])
        #expect(defaultSections.verificationCodeItems.map(\.id) == ["cf-totp", "aws-totp"])
        #expect(!defaultSections.orderedItems.contains(where: { $0.type != .login }))
        #expect(!defaultSections.orderedItems.contains(where: { $0.id == "nas-plain" }))

        // Search queries ALL active logins (including non-TOTP logins like Synology NAS), still excluding SSH/cards/notes.
        let nasSearch = MacMenuBarPopoverContent.buildQuickListSections(
            allItems: allItems,
            matchedSiteItems: [ghTOTP, ghNoTOTP],
            recentUseDates: [:],
            query: "nas"
        )
        #expect(nasSearch.isSearching == true)
        #expect(nasSearch.searchResultItems.map(\.id) == ["nas-plain"])

        // Search matching multiple logins ranks current-site & TOTP logins ahead of others and excludes non-logins.
        let ghSearch = MacMenuBarPopoverContent.buildQuickListSections(
            allItems: allItems,
            matchedSiteItems: [ghTOTP, ghNoTOTP],
            recentUseDates: [:],
            query: "github"
        )
        #expect(ghSearch.searchResultItems.map(\.id) == ["gh-totp", "gh-plain"])

        // Primary row click copies TOTP when available, falling back to password -> username -> open in app.
        #expect(MacMenuBarPopoverContent.primaryRowAction(for: ghTOTP) == .copyTOTP)
        #expect(MacMenuBarPopoverContent.primaryRowAction(for: ghNoTOTP) == .copyPassword)
        #expect(MacMenuBarPopoverContent.primaryRowAction(for: usernameOnly) == .copyUsername("alice@corp.io"))
        #expect(MacMenuBarPopoverContent.primaryRowAction(for: emptyLogin) == .openInApp)
    }

    @Test("MacSystemActivityAdapter ignores display-only sleep and screensaver start, locking only on true system sleep or screen lock")
    func macSystemActivityAdapterSleepAndScreenLockSemantics() async throws {
        func waitUntilLocked(_ store: VaultStore) async -> Bool {
            for _ in 0..<40 {
                if !store.isUnlocked { return true }
                try? await Task.sleep(for: .milliseconds(15))
            }
            return !store.isUnlocked
        }

        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-mac-activity-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try await makeUnlockedStore(rootDir: root)
        await store.updatePolicy { policy in
            policy.autoLockPolicy = .onSleep
            policy.lockOnSleep = true
            policy.lockOnScreenLock = true
            policy.timeoutAction = .lock
        }

        let workspaceCenter = NotificationCenter()
        let appCenter = NotificationCenter()
        let distributedCenter = NotificationCenter()
        let coordinator = SessionTimeoutCoordinator(store: store)
        let adapter = MacSystemActivityAdapter(
            coordinator: coordinator,
            workspaceNotificationCenter: workspaceCenter,
            appNotificationCenter: appCenter,
            distributedNotificationCenter: distributedCenter,
            installLocalEventMonitor: false
        )
        adapter.start()
        defer { adapter.stop() }

        // Display-only sleep (e.g. `pmset displaysleepnow` / closed-lid awake utilities) must NOT trigger `.sleep`.
        workspaceCenter.post(name: NSWorkspace.screensDidSleepNotification, object: nil)
        try? await Task.sleep(for: .milliseconds(60))
        #expect(store.isUnlocked)

        // Screen saver start without a true lock must NOT trigger `.screenLock`.
        distributedCenter.post(name: Notification.Name("com.apple.screensaver.didstart"), object: nil)
        try? await Task.sleep(for: .milliseconds(60))
        #expect(store.isUnlocked)

        // Genuine system sleep (`willSleepNotification`) MUST lock.
        workspaceCenter.post(name: NSWorkspace.willSleepNotification, object: nil)
        #expect(await waitUntilLocked(store))

        // Genuine screen lock (`com.apple.screenIsLocked`) MUST lock.
        try await store.unlockWithPassword(Self.fixturePassword)
        #expect(store.isUnlocked)
        distributedCenter.post(name: MacSystemActivityAdapter.screenLockedNotification, object: nil)
        #expect(await waitUntilLocked(store))

        // Fast user switching (`sessionDidResignActiveNotification`) MUST lock.
        try await store.unlockWithPassword(Self.fixturePassword)
        #expect(store.isUnlocked)
        workspaceCenter.post(name: NSWorkspace.sessionDidResignActiveNotification, object: nil)
        #expect(await waitUntilLocked(store))
    }

    @Test("MacSystemActivityAdapter screensDidWakeNotification evaluates elapsed idle timeout")
    func macSystemActivityAdapterScreensDidWakeEvaluatesIdleTimeout() async throws {
        final class FakeClock: @unchecked Sendable {
            private let lock = NSLock()
            private var current: ContinuousClock.Instant = .now
            func now() -> ContinuousClock.Instant { lock.withLock { current } }
            func advance(by duration: Duration) { lock.withLock { current = current.advanced(by: duration) } }
        }

        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-mac-wake-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try await makeUnlockedStore(rootDir: root)
        await store.updatePolicy { policy in
            policy.autoLockPolicy = .minutes(5)
            policy.lockOnSleep = true
            policy.lockOnScreenLock = true
            policy.timeoutAction = .lock
        }

        let clock = FakeClock()
        let workspaceCenter = NotificationCenter()
        let coordinator = SessionTimeoutCoordinator(store: store, now: { clock.now() })
        let adapter = MacSystemActivityAdapter(
            coordinator: coordinator,
            workspaceNotificationCenter: workspaceCenter,
            appNotificationCenter: NotificationCenter(),
            distributedNotificationCenter: NotificationCenter(),
            installLocalEventMonitor: false
        )
        adapter.start()
        defer { adapter.stop() }
        coordinator.recordUserActivity()

        // Display sleeps and wakes after 2 minutes: still below 5-minute idle timeout.
        workspaceCenter.post(name: NSWorkspace.screensDidSleepNotification, object: nil)
        clock.advance(by: .seconds(120))
        workspaceCenter.post(name: NSWorkspace.screensDidWakeNotification, object: nil)
        try? await Task.sleep(for: .milliseconds(60))
        #expect(store.isUnlocked)

        // Advance past 5-minute idle timeout and wake display: catch-up idle evaluation MUST lock.
        clock.advance(by: .seconds(200))
        workspaceCenter.post(name: NSWorkspace.screensDidWakeNotification, object: nil)
        var locked = false
        for _ in 0..<40 {
            if !store.isUnlocked { locked = true; break }
            try? await Task.sleep(for: .milliseconds(15))
        }
        #expect(locked)
    }

    @Test("macOS Security settings split lockOnSleep and lockOnScreenLock independently and reflect .onSleep auto-lock")
    func macSecuritySplitSleepAndScreenLockToggles() async throws {
        func waitUntilLocked(_ store: VaultStore) async -> Bool {
            for _ in 0..<40 {
                if !store.isUnlocked { return true }
                try? await Task.sleep(for: .milliseconds(15))
            }
            return !store.isUnlocked
        }

        // Toggle state helper: `.onSleep` forces the sleep toggle ON and disabled without mutating stored `lockOnSleep`.
        var policy = CorePolicySnapshot(autoLockPolicy: .onSleep, lockOnSleep: false, lockOnScreenLock: false)
        let forcedState = SettingsScreen.macLockOnSleepToggleState(for: policy)
        #expect(forcedState.isOn == true)
        #expect(forcedState.isForcedByAutoLock == true)

        policy.autoLockPolicy = .minutes(15)
        let offState = SettingsScreen.macLockOnSleepToggleState(for: policy)
        #expect(offState.isOn == false)
        #expect(offState.isForcedByAutoLock == false)

        policy.lockOnSleep = true
        let onState = SettingsScreen.macLockOnSleepToggleState(for: policy)
        #expect(onState.isOn == true)
        #expect(onState.isForcedByAutoLock == false)

        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-mac-split-lock-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try await makeUnlockedStore(rootDir: root)
        let workspaceCenter = NotificationCenter()
        let distributedCenter = NotificationCenter()
        let coordinator = SessionTimeoutCoordinator(store: store)
        let adapter = MacSystemActivityAdapter(
            coordinator: coordinator,
            workspaceNotificationCenter: workspaceCenter,
            appNotificationCenter: NotificationCenter(),
            distributedNotificationCenter: distributedCenter,
            installLocalEventMonitor: false
        )
        adapter.start()
        defer { adapter.stop() }

        // Scenario A: Auto-Lock = On System Sleep, lockOnScreenLock = false -> screen lock must NOT lock vault; system sleep MUST lock.
        await store.updatePolicy {
            $0.autoLockPolicy = .onSleep
            $0.lockOnSleep = true
            $0.lockOnScreenLock = false
            $0.timeoutAction = .lock
        }
        #expect(store.policy.lockOnSleep == true)
        #expect(store.policy.lockOnScreenLock == false)
        _ = SettingsScreen(store: store)

        distributedCenter.post(name: MacSystemActivityAdapter.screenLockedNotification, object: nil)
        workspaceCenter.post(name: NSWorkspace.sessionDidResignActiveNotification, object: nil)
        try? await Task.sleep(for: .milliseconds(60))
        #expect(store.isUnlocked)

        workspaceCenter.post(name: NSWorkspace.willSleepNotification, object: nil)
        #expect(await waitUntilLocked(store))

        // Scenario B: Auto-Lock = 15 min, lockOnSleep = false, lockOnScreenLock = true -> system sleep must NOT lock; screen lock MUST lock.
        try await store.unlockWithPassword(Self.fixturePassword)
        await store.updatePolicy {
            $0.autoLockPolicy = .minutes(15)
            $0.lockOnSleep = false
            $0.lockOnScreenLock = true
        }
        #expect(store.policy.lockOnSleep == false)
        #expect(store.policy.lockOnScreenLock == true)
        _ = SettingsScreen(store: store)

        workspaceCenter.post(name: NSWorkspace.willSleepNotification, object: nil)
        try? await Task.sleep(for: .milliseconds(60))
        #expect(store.isUnlocked)

        distributedCenter.post(name: MacSystemActivityAdapter.screenLockedNotification, object: nil)
        #expect(await waitUntilLocked(store))
    }
    #endif

    @Test("SessionTimeoutCoordinator start() after stop() preserves lastActivityAt while unlocked")
    func sessionTimeoutPreservesActivityAcrossBackgroundStopStart() async throws {
        final class FakeClock: @unchecked Sendable {
            private let lock = NSLock()
            private var current: ContinuousClock.Instant = .now
            func now() -> ContinuousClock.Instant { lock.withLock { current } }
            func advance(by duration: Duration) { lock.withLock { current = current.advanced(by: duration) } }
        }

        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-timeout-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try await makeUnlockedStore(rootDir: root)
        await store.updatePolicy { policy in
            policy.autoLockPolicy = .minutes(5)
            policy.timeoutAction = .lock
        }
        #expect(store.isUnlocked)

        let clock = FakeClock()
        let coordinator = SessionTimeoutCoordinator(store: store, now: { clock.now() })
        coordinator.start()
        coordinator.recordUserActivity()

        // Simulate iOS backgrounding: stop watchdog, advance wall/monotonic clock past 5 minutes, resume.
        coordinator.stop()
        clock.advance(by: .seconds(301))
        coordinator.start()
        await coordinator.evaluateIdleTimeout()
        coordinator.stop()

        #expect(!store.isUnlocked)
    }

    @Test("LoginViewModel 2FA grace period, background teardown, and header preservation on failure")
    func loginViewModelTwoFactorAndHeaders() async throws {
        final class LoginStubProtocol: URLProtocol, @unchecked Sendable {
            nonisolated(unsafe) static var mode: String = "invalid"

            override class func canInit(with request: URLRequest) -> Bool { true }
            override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
            override func stopLoading() {}

            override func startLoading() {
                let url = request.url!
                let (status, body): (Int, String)
                switch (request.httpMethod, url.path) {
                case ("POST", "/identity/accounts/prelogin"):
                    (status, body) = (200, #"{"kdf":0,"kdfIterations":5000}"#)
                case ("POST", "/identity/connect/token"):
                    if Self.mode == "2fa" {
                        (status, body) = (
                            400,
                            #"{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0","1"],"TwoFactorProviders2":{"0":null,"1":{"Email":"u***@example.com"}}}"#
                        )
                    } else {
                        (status, body) = (400, #"{"error":"invalid_grant","error_description":"Username or password is incorrect."}"#)
                    }
                default:
                    (status, body) = (404, "{}")
                }
                client?.urlProtocol(
                    self,
                    didReceive: HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!,
                    cacheStoragePolicy: .notAllowed
                )
                client?.urlProtocol(self, didLoad: Data(body.utf8))
                client?.urlProtocolDidFinishLoading(self)
            }
        }

        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-login-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let session = URLSessionConfiguration.ephemeral
        session.protocolClasses = [LoginStubProtocol.self]
        let engine = VaultEngine(
            database: VaultDatabase(directoryURL: root),
            keychain: KeychainStore(configuration: .dataProtection(accessGroup: "test.ui", service: "test.login"), itemStore: UIStubKeychainItemStore()),
            identityPublisher: NoopCredentialIdentityPublisher(),
            configuration: .init(urlSessionConfiguration: session, enableAutomaticBackgroundSync: false)
        )
        let store = VaultStore(engine: engine)
        let suiteName = "ov-login-prefs-\(UUID().uuidString)"
        let prefs = UserDefaults(suiteName: suiteName)!
        defer { prefs.removePersistentDomain(forName: suiteName) }

        let vm = LoginViewModel(
            store: store,
            preferences: prefs,
            initialServerURL: "https://vault.example.com",
            twoFactorBackgroundGraceDuration: .milliseconds(80)
        )
        vm.email = "user@example.com"
        vm.password = "WrongPassword!"
        vm.customHeadersText = "CF-Access-Client-Id: demo-id\nCF-Access-Client-Secret: demo-secret"

        // 1. Failed non-2FA sign-in preserves customHeadersText for retry.
        LoginStubProtocol.mode = "invalid"
        _ = await vm.submit()
        #expect(vm.errorMessage != nil)
        #expect(vm.customHeadersText.contains("CF-Access-Client-Id: demo-id"))
        #expect(vm.hasHomelabOverrides == true)

        // 2. Malformed custom headers surface error in requestPasswordHint().
        let savedHeaders = vm.customHeadersText
        vm.customHeadersText = "MalformedHeaderWithoutColon"
        await vm.requestPasswordHint()
        #expect(vm.errorMessage != nil)
        vm.customHeadersText = savedHeaders

        // 3. Entering 2FA stores pending password + pending headers, and brief .inactive preserves them.
        LoginStubProtocol.mode = "2fa"
        vm.password = "CorrectPassword!"
        _ = await vm.submit()
        #expect(vm.twoFactorChallenge != nil)
        #expect(vm.hasPendingTwoFactorPassword == true)
        #expect(vm.hasPendingCustomHeaders == true)
        #expect(vm.hasHomelabOverrides == true)

        vm.handleScenePhaseChange(isActive: false, isBackground: false)
        #expect(vm.twoFactorChallenge != nil)
        #expect(vm.hasPendingTwoFactorPassword == true)
        #expect(vm.hasPendingCustomHeaders == true)

        // 4. Returning to active cancels any background grace period; expiring grace period exits 2FA cleanly.
        vm.handleScenePhaseChange(isActive: false, isBackground: true)
        vm.handleScenePhaseChange(isActive: true, isBackground: false)
        try await Task.sleep(for: .milliseconds(120))
        #expect(vm.twoFactorChallenge != nil)
        #expect(vm.hasPendingTwoFactorPassword == true)

        vm.handleScenePhaseChange(isActive: false, isBackground: true)
        try await Task.sleep(for: .milliseconds(150))
        #expect(vm.twoFactorChallenge == nil)
        #expect(vm.hasPendingTwoFactorPassword == false)
        #expect(vm.hasPendingCustomHeaders == false)
        #expect(vm.errorMessage != nil)

        // 5. Direct clearSecretsOnBackground() clears both password AND twoFactorChallenge (no deadlock).
        vm.password = "CorrectPassword!"
        vm.customHeadersText = savedHeaders
        _ = await vm.submit()
        #expect(vm.twoFactorChallenge != nil)
        vm.clearSecretsOnBackground()
        #expect(vm.password.isEmpty)
        #expect(vm.twoFactorChallenge == nil)
        #expect(vm.twoFactorProvider == nil)
        #expect(vm.hasPendingTwoFactorPassword == false)
        #expect(vm.hasPendingCustomHeaders == false)
    }

    @Test("ItemEditViewModel clear() wipes initialSnapshot/TOTP cache and setType clears loginURIs")
    func itemEditViewModelClearAndSetType() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-edit-clear-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try await makeUnlockedStore(rootDir: root)
        let existing = PlaintextCipher(
            id: "edit-1",
            body: .login(PlaintextLogin(
                username: "alice",
                password: "super-secret-password",
                totp: "INVALID-SEED!!!",
                uris: [PlaintextUri(uri: "https://example.com")]
            )),
            name: "Example"
        )
        let editVM = ItemEditViewModel(store: store, existing: existing)
        #expect(editVM.validationError != nil) // populates cachedTOTPValidation
        editVM.clear()
        #expect(editVM.hasUnsavedChanges == false)
        #expect(editVM.name.isEmpty)
        #expect(editVM.password.isEmpty)
        #expect(editVM.loginURIs.isEmpty)
        // Re-entering a valid name with no TOTP should have no stale validation error from cache.
        editVM.name = "Fresh"
        #expect(editVM.validationError == nil)

        let createVM = ItemEditViewModel(store: store, type: .login)
        createVM.addURI()
        createVM.loginURIs[0].uri = "https://stale.example.com"
        #expect(createVM.loginURIs.count == 1)
        createVM.setType(.secureNote)
        #expect(createVM.loginURIs.isEmpty)
    }

    @Test("VaultStore items(matching:) enforces deterministic id tie-breaking and pre-sorted order")
    func vaultStoreDeterministicSortingAndPreSortedOrder() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-sort-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let database = VaultDatabase(directoryURL: root)
        let keychain = KeychainStore(configuration: .dataProtection(accessGroup: "test.ui", service: "test.sort"), itemStore: UIStubKeychainItemStore())
        let engine = VaultEngine(
            database: database,
            keychain: keychain,
            identityPublisher: NoopCredentialIdentityPublisher(),
            configuration: .init(enableAutomaticBackgroundSync: false)
        )
        let email = "sort@example.com"
        let kdf = KdfParameters.pbkdf2(iterations: 5_000)
        let masterKey = try KDF.deriveMasterKey(password: Self.fixturePassword, email: email, parameters: kdf)
        defer { masterKey.erase() }
        let stretched = try KeyStretch.stretchMasterKey(masterKey)
        defer { stretched.erase() }
        let userKey = try UIStubVaultURLProtocol.fixtureKey()
        defer { userKey.erase() }
        let wrappedKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }
        try await database.saveAccount(.init(id: "sort", email: email, serverURL: "https://vault.example.com", kdfConfig: kdf, protectedUserKey: wrappedKey.stringValue))

        let sharedDate = Date(timeIntervalSince1970: 1_700_000_000)
        // Insert out-of-order same-named items to verify pre-sort and deterministic `id` tie-breaking.
        for (id, name, favorite) in [
            ("id-c", "Shared", false),
            ("id-a", "Shared", false),
            ("id-b", "Shared", true),
            ("id-z", "Alpha", false),
        ] {
            try await database.upsertCipher(CipherResponse(
                id: id,
                type: .login,
                name: try SymmetricCrypto.encrypt(name, using: userKey),
                favorite: favorite,
                login: LoginModel(username: try SymmetricCrypto.encrypt("u", using: userKey)),
                revisionDate: sharedDate
            ))
        }

        let store = VaultStore(engine: engine)
        try await store.unlockWithPassword(Self.fixturePassword)

        // Pre-sorted `allItems` must already be in `.nameAscending` order with `id` tie-breaker.
        #expect(store.allItems.map(\.id) == ["id-z", "id-a", "id-b", "id-c"])

        let nameOrder = store.items(matching: VaultQuery(pinnedFirst: false, sortOrder: .nameAscending))
        #expect(nameOrder.map(\.id) == ["id-z", "id-a", "id-b", "id-c"])

        let pinnedOrder = store.items(matching: VaultQuery(pinnedFirst: true, sortOrder: .nameAscending))
        #expect(pinnedOrder.map(\.id) == ["id-b", "id-z", "id-a", "id-c"])

        let modifiedOrder = store.items(matching: VaultQuery(pinnedFirst: false, sortOrder: .modifiedDescending))
        #expect(modifiedOrder.map(\.id) == ["id-z", "id-a", "id-b", "id-c"])

        // Normalized search query returns identical deterministic results.
        let s1 = store.items(matching: VaultQuery(searchQuery: "shared"))
        let s2 = store.items(matching: VaultQuery(searchQuery: "  SHARED  "))
        #expect(s1.map(\.id) == ["id-a", "id-b", "id-c"])
        #expect(s2.map(\.id) == s1.map(\.id))

        // Locking clears transient UI state and projections.
        store.folderNameDraft = "Temp"
        store.errorMessage = "Transient"
        store.toastCoordinator.show(message: "Copied")
        await store.lock()
        #expect(store.allItems.isEmpty)
        #expect(store.folderNameDraft.isEmpty)
        #expect(store.errorMessage == nil)
        #expect(store.toastCoordinator.activeToast == nil)
    }

    @Test("GeneratorViewModel clear() removes alias PII and OTPRingMath.isResetting detects true rollovers")
    func generatorClearAndOTPRollover() {
        let gen = GeneratorViewModel(engine: nil, defaultEmail: "alice@company.example")
        #expect(gen.aliasBaseName == "alice")
        #expect(gen.aliasDomain == "company.example")
        gen.clear()
        #expect(gen.aliasBaseName.isEmpty)
        #expect(gen.aliasDomain.isEmpty)
        gen.configureDefaultAlias(fromEmail: "bob@other.example")
        #expect(gen.aliasBaseName == "bob")
        #expect(gen.aliasDomain == "other.example")

        // Clamping back to an already-active bound does not spuriously regenerate.
        gen.mode = .username
        gen.aliasSuffixLength = 2
        let valueAtLowerBound = gen.generatedValue
        gen.aliasSuffixLength = 1
        #expect(gen.aliasSuffixLength == 2)
        #expect(gen.generatedValue == valueAtLowerBound)

        // OTPRingMath.isResetting: smooth during (29.0, 30.0) countdown, true on rollover jump or >= 0.999.
        #expect(OTPRingMath.isResetting(fraction: 29.5 / 30.0, previousFraction: 29.8 / 30.0) == false)
        #expect(OTPRingMath.isResetting(fraction: 29.8 / 30.0, previousFraction: 0.2 / 30.0) == true)
        #expect(OTPRingMath.isResetting(fraction: 1.0, previousFraction: nil) == true)
    }

    @Test("LoginViewModel 2FA monotonic deadline expires across app suspension without relying on sleep timer")
    func loginViewModelTwoFactorMonotonicDeadlineAcrossSuspension() async throws {
        final class FakeClock: @unchecked Sendable {
            private let lock = NSLock()
            private var current: ContinuousClock.Instant = .now
            func now() -> ContinuousClock.Instant { lock.withLock { current } }
            func advance(by duration: Duration) { lock.withLock { current = current.advanced(by: duration) } }
        }

        final class TwoFactorStubProtocol: URLProtocol, @unchecked Sendable {
            override class func canInit(with request: URLRequest) -> Bool { true }
            override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
            override func stopLoading() {}

            override func startLoading() {
                let url = request.url!
                let (status, body): (Int, String) = switch (request.httpMethod, url.path) {
                case ("POST", "/identity/accounts/prelogin"):
                    (200, #"{"kdf":0,"kdfIterations":5000}"#)
                case ("POST", "/identity/connect/token"):
                    (
                        400,
                        #"{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0"],"TwoFactorProviders2":{"0":null}}"#
                    )
                default:
                    (404, "{}")
                }
                client?.urlProtocol(
                    self,
                    didReceive: HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!,
                    cacheStoragePolicy: .notAllowed
                )
                client?.urlProtocol(self, didLoad: Data(body.utf8))
                client?.urlProtocolDidFinishLoading(self)
            }
        }

        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-2fa-deadline-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let session = URLSessionConfiguration.ephemeral
        session.protocolClasses = [TwoFactorStubProtocol.self]
        let engine = VaultEngine(
            database: VaultDatabase(directoryURL: root),
            keychain: KeychainStore(configuration: .dataProtection(accessGroup: "test.ui", service: "test.2fa.deadline"), itemStore: UIStubKeychainItemStore()),
            identityPublisher: NoopCredentialIdentityPublisher(),
            configuration: .init(urlSessionConfiguration: session, enableAutomaticBackgroundSync: false)
        )
        let store = VaultStore(engine: engine)
        let suiteName = "ov-2fa-deadline-prefs-\(UUID().uuidString)"
        let prefs = UserDefaults(suiteName: suiteName)!
        defer { prefs.removePersistentDomain(forName: suiteName) }

        let clock = FakeClock()
        let vm = LoginViewModel(
            store: store,
            preferences: prefs,
            initialServerURL: "https://vault.example.com",
            twoFactorBackgroundGraceDuration: .seconds(120),
            now: { clock.now() }
        )
        vm.email = "user@example.com"
        vm.password = "CorrectPassword!"
        vm.customHeadersText = "X-Test: secret"
        _ = await vm.submit()
        #expect(vm.twoFactorChallenge != nil)
        #expect(vm.hasPendingTwoFactorPassword == true)

        // Returning before the 120s deadline preserves 2FA state.
        vm.handleScenePhaseChange(isActive: false, isBackground: true)
        clock.advance(by: .seconds(60))
        vm.handleScenePhaseChange(isActive: true, isBackground: false)
        #expect(vm.twoFactorChallenge != nil)
        #expect(vm.hasPendingTwoFactorPassword == true)
        #expect(vm.errorMessage == nil)

        // Simulating OS suspension past the 120s monotonic deadline immediately expires 2FA on foreground return.
        vm.handleScenePhaseChange(isActive: false, isBackground: true)
        clock.advance(by: .seconds(121))
        vm.handleScenePhaseChange(isActive: true, isBackground: false)
        #expect(vm.twoFactorChallenge == nil)
        #expect(vm.hasPendingTwoFactorPassword == false)
        #expect(vm.hasPendingCustomHeaders == false)
        #expect(vm.errorMessage != nil)

        #if os(macOS)
        // On macOS, losing active focus (.inactive) also enforces the 120s monotonic deadline.
        vm.password = "CorrectPassword!"
        _ = await vm.submit()
        #expect(vm.twoFactorChallenge != nil)
        vm.handleScenePhaseChange(isActive: false, isBackground: false)
        clock.advance(by: .seconds(121))
        vm.handleScenePhaseChange(isActive: true, isBackground: false)
        #expect(vm.twoFactorChallenge == nil)
        #expect(vm.hasPendingTwoFactorPassword == false)
        #expect(vm.errorMessage != nil)
        #endif
    }

    @Test("VaultStore.refreshAll atomically updates phase, projections, and contentGeneration under concurrent calls")
    func vaultStoreRefreshAllAtomicContentGeneration() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-atomic-gen-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try await makeUnlockedStore(rootDir: root)
        await store.lock()
        let lockedGen = store.contentGeneration
        #expect(!store.isUnlocked)
        #expect(store.allItems.isEmpty)

        // Unlock engine directly and fire overlapping refreshAll() calls; contentGeneration must bump exactly once.
        _ = try await store.engine.unlockWithPassword(Self.fixturePassword)
        let r1 = Task { @MainActor in await store.refreshAll() }
        let r2 = Task { @MainActor in await store.refreshAll() }
        await r1.value
        await r2.value

        #expect(store.isUnlocked)
        #expect(store.contentGeneration == lockedGen + 1)
        #expect(store.allItems.map(\.id) == [UIStubVaultURLProtocol.cipherID])

        // Lock engine directly and fire overlapping refreshAll() calls; contentGeneration must bump again cleanly.
        await store.engine.lock()
        let l1 = Task { @MainActor in await store.refreshAll() }
        let l2 = Task { @MainActor in await store.refreshAll() }
        await l1.value
        await l2.value

        #expect(!store.isUnlocked)
        #expect(store.contentGeneration == lockedGen + 2)
        #expect(store.allItems.isEmpty)
    }

    @Test("VaultStore.unlockWithBiometrics refreshes biometricAvailable immediately on biometricInvalidated")
    func vaultStoreUnlockWithBiometricsRefreshesOnInvalidation() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-bio-inv-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let database = VaultDatabase(directoryURL: root)
        let secureEnclave = UIStubSecureEnclaveKeyStore()
        let keychain = KeychainStore(
            configuration: .dataProtection(accessGroup: "test.ui", service: "test.bio.inv"),
            itemStore: UIStubKeychainItemStore(),
            secureEnclave: secureEnclave
        )
        let engine = VaultEngine(
            database: database,
            keychain: keychain,
            identityPublisher: NoopCredentialIdentityPublisher(),
            configuration: .init(enableAutomaticBackgroundSync: false)
        )
        let email = "bio@example.com"
        let kdf = KdfParameters.pbkdf2(iterations: 5_000)
        let masterKey = try KDF.deriveMasterKey(password: Self.fixturePassword, email: email, parameters: kdf)
        defer { masterKey.erase() }
        let stretched = try KeyStretch.stretchMasterKey(masterKey)
        defer { stretched.erase() }
        let userKey = try UIStubVaultURLProtocol.fixtureKey()
        defer { userKey.erase() }
        let wrappedKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }
        try await database.saveAccount(.init(id: "bio", email: email, serverURL: "https://vault.example.com", kdfConfig: kdf, protectedUserKey: wrappedKey.stringValue))

        let store = VaultStore(engine: engine)
        await store.bootstrap()
        defer { store.suspendForBackground() }

        try await store.unlockWithPassword(Self.fixturePassword)
        try await store.engine.enableBiometricUnlock()
        await store.refreshAll()
        #expect(store.biometricAvailable == true)
        #expect(store.activeAccount?.biometricUnlockEnabled == true)

        await store.lock()
        #expect(!store.isUnlocked)
        #expect(store.biometricAvailable == true)
        #expect(store.activeAccount?.biometricUnlockEnabled == true)

        secureEnclave.injectNextUnwrapError(.biometricInvalidated)
        var caughtError: VaultCoreError?
        do {
            try await store.unlockWithBiometrics()
        } catch let error as VaultCoreError {
            caughtError = error
        }

        #expect(caughtError == .securityBridge(.biometricInvalidated))
        #expect(store.biometricAvailable == false)
        #expect(store.activeAccount?.biometricUnlockEnabled == false)
    }

    @Test("UX walkthrough contracts: plus-address/catch-all alias, pristine type switch, TOTP autofill, SSH keygen, localized errors, and undo toast queue")
    func uxWalkthroughContracts() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ov-ux-contracts-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        // 1. GeneratorViewModel: RFC 5233 + subaddressing, Catch-All mode, @ sanitization, and clearTransientSecrets preservation.
        let gen = GeneratorViewModel(engine: nil, defaultEmail: "alice@gmail.com")
        gen.mode = .username
        #expect(gen.aliasMode == .plusAddress)
        #expect(gen.generatedValue.hasPrefix("alice+"))
        #expect(gen.generatedValue.hasSuffix("@gmail.com"))
        gen.aliasBaseName = "bob@other.org"
        #expect(gen.aliasBaseName == "bob")
        #expect(gen.generatedValue.hasPrefix("bob+"))
        gen.aliasMode = .catchAll
        gen.aliasDomain = "alias.example.org"
        #expect(gen.generatedValue.hasPrefix("bob-"))
        #expect(gen.generatedValue.hasSuffix("@alias.example.org"))
        gen.clearTransientSecrets()
        #expect(gen.generatedValue.isEmpty)
        #expect(gen.aliasBaseName == "bob")
        #expect(gen.aliasDomain == "alias.example.org")

        // 2. Human-readable LocalizedError descriptions for TOTP & PasswordGenerator.
        #expect(!TOTPError.invalidSecret.localizedDescription.contains("TOTPError error"))
        #expect(!PasswordGeneratorError.noCharacterSetsSelected.localizedDescription.contains("PasswordGeneratorError error"))

        // 3. ItemEditViewModel: pristine type switch keeps hasUnsavedChanges == false, TOTP autofills name/username, card expiration validates, Ed25519 keygen produces SHA256 fingerprint.
        let store = try await makeUnlockedStore(rootDir: root)
        let edit = ItemEditViewModel(store: store, type: .login)
        #expect(!edit.hasUnsavedChanges)
        edit.setType(.card)
        #expect(!edit.hasUnsavedChanges)
        edit.name = "My Card"
        edit.cardExpMonth = "99"
        #expect(edit.validationError == .invalidCardExpiration)
        edit.cardExpMonth = "09"
        edit.cardExpYear = "28"
        #expect(edit.validationError == .invalidCardExpiration)
        edit.cardExpYear = "2028"
        #expect(edit.validationError == nil)

        let totpEdit = ItemEditViewModel(store: store, type: .login)
        try totpEdit.applyScannedTOTP("otpauth://totp/GitHub:alice@company.dev?secret=JBSWY3DPEHPK3PXP&issuer=GitHub")
        #expect(totpEdit.name == "GitHub")
        #expect(totpEdit.username == "alice@company.dev")

        let sshEdit = ItemEditViewModel(store: store, type: .sshKey)
        sshEdit.name = "Deploy Key"
        sshEdit.generateEd25519SSHKey(comment: "alice@mac")
        #expect(sshEdit.sshPrivateKey.contains("-----BEGIN OPENSSH PRIVATE KEY-----"))
        #expect(sshEdit.sshPublicKey.hasPrefix("ssh-ed25519 "))
        #expect(sshEdit.sshKeyFingerprint.hasPrefix("SHA256:"))
        #expect(sshEdit.validationError == nil)

        // 4. VaultToastCoordinator preserves active undoable toast and queues result-only toast.
        let coordinator = VaultToastCoordinator()
        coordinator.show(message: "Moved to Trash", undoTitle: "Undo", onUndo: {})
        let undoID = coordinator.activeToast?.id
        coordinator.show(message: "Copied Password")
        #expect(coordinator.activeToast?.id == undoID)
        #expect(coordinator.activeToast?.message == "Moved to Trash")
        coordinator.dismiss(id: undoID)
        #expect(coordinator.activeToast?.message == "Copied Password")

        // 5. LoginViewModel: serverHostDisplay preserves subpaths, selectServer rejects invalid URLs.
        let suiteName = "ov-ux-login-\(UUID().uuidString)"
        let prefs = UserDefaults(suiteName: suiteName) ?? .standard
        defer { prefs.removePersistentDomain(forName: suiteName) }
        let loginVM = LoginViewModel(store: store, preferences: prefs, initialServerURL: "")
        #expect(loginVM.selectServer(url: "https://home.example.com/vault") == true)
        #expect(loginVM.serverHostDisplay == "home.example.com/vault")
        #expect(loginVM.selectServer(url: "http://bad host with spaces") == false)
        #expect(loginVM.errorMessage != nil)
    }
}
