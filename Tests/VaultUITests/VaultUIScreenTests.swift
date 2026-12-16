import Foundation
import SwiftUI
import Testing
import VaultBase
import VaultCore
import VaultTestSupport
@testable import VaultUI

@Suite("VaultUI V9 Store & Screens")
@MainActor
struct VaultUIScreenTests {
    private func makeEngine(rootDir: URL) -> VaultEngine {
        let database = VaultDatabase(directoryURL: rootDir)
        let keychain = KeychainStore(
            configuration: .dataProtection(accessGroup: "test.ui", service: "dev.openvault.test.ui"),
            itemStore: InMemoryKeychainItemStore()
        )
        return VaultEngine(
            database: database,
            keychain: keychain,
            identityPublisher: NoopCredentialIdentityPublisher()
        )
    }

    @Test("All V9 SharedUI screens instantiate cleanly with VaultEngine & Store-First VaultStore")
    func sharedScreensInstantiate() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov9-ui-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let engine = makeEngine(rootDir: root)
        let store = VaultStore(engine: engine)
        let generatorVM = GeneratorViewModel(engine: engine)
        let detailVM = ItemDetailViewModel(store: store)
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
            viewModel: detailVM,
            cipherID: "c-1",
            clipboardLifetime: 30,
            folders: [],
            onEdit: { _ in },
            onTrash: {},
            onArchive: {}
        )
        _ = ItemEditSheet(
            viewModel: editVM,
            folders: [],
            onSaved: { _ in },
            onCancel: {}
        )
    }

    @Test("VaultFeedbackFormatter & ItemEditViewModel dirty detection work cleanly")
    func feedbackAndEditDirtyDetection() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov9-ui-fmt-\(UUID().uuidString)", isDirectory: true)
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
        let subtitle = VaultFeedbackFormatter.hiddenSubtitle(
            for: item,
            folderNamesByID: ["f-1": "Work"],
            locale: Locale(identifier: "en")
        )
        #expect(subtitle != nil)
        #expect(subtitle?.isEmpty == false)
    }
}
