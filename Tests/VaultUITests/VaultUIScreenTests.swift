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
