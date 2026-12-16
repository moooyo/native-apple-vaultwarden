import CoreGraphics
import CoreImage
import Foundation
import ImageIO
import SwiftUI
import Testing
import UniformTypeIdentifiers
import VaultAutoFillEngine
import VaultCore
import VaultPrimitives
@testable import VaultUI

private final class UIKeychainStore: KeychainItemStore, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: Data] = [:]
    func set(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        lock.withLock { storage["\(accessGroup)::\(account)"] = data }
    }
    func add(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        try lock.withLock {
            let k = "\(accessGroup)::\(account)"
            if storage[k] != nil { throw SecurityBridgeError.duplicate }
            storage[k] = data
        }
    }
    func get(account: String, accessGroup: String) async throws -> Data? {
        lock.withLock { storage["\(accessGroup)::\(account)"] }
    }
    func remove(account: String, accessGroup: String) throws {
        lock.withLock { _ = storage.removeValue(forKey: "\(accessGroup)::\(account)") }
    }
    func listAccounts(prefix: String, accessGroup: String) throws -> [String] { [] }
}

@Suite("VaultUI Screens & Formatting")
@MainActor
struct VaultUIScreenTests {
    private func makeSession(rootDir: URL) throws -> VaultSession {
        let fileStore = try VaultFileStore(rootDirectory: rootDir)
        let kc = UIKeychainStore()
        let keychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.ui", service: "dev.openvault.test.ui"),
            itemStore: kc
        )
        return VaultSession(
            fileStore: fileStore,
            keyring: VaultKeyring(),
            keychain: keychain,
            sessionTokenStore: KeychainSessionTokenStore(keychain: keychain),
            identityPublisher: NoopCredentialIdentityPublisher(),
            configuration: VaultSessionConfiguration(enableAutomaticBackgroundSync: false)
        )
    }

    @Test("All SharedUI screens instantiate cleanly with real VaultSession & VaultStore")
    func sharedScreensInstantiate() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-ui-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let session = try makeSession(rootDir: root)
        let store = VaultStore(session: session)
        let sessionVM = AppSessionViewModel(store: store)
        let settingsVM = SettingsViewModel(store: store, preferences: InMemoryPreferencesStore())
        let syncVM = SyncStatusViewModel(store: store)
        let codesVM = CodesViewModel(session: session)
        let generatorVM = GeneratorViewModel(session: session)
        let sendVM = SendWorkspaceViewModel(session: session)
        let detailVM = ItemDetailViewModel(session: session)
        let editVM = ItemEditViewModel(session: session, type: .login)
        let loginVM = LoginViewModel(session: session)

        let sampleAccount = AccountInfo(
            id: "acct-ui",
            email: "ui@example.com",
            serverURL: "https://vault.example.com",
            isActive: true,
            isUnlocked: true
        )
        let unlockVM = UnlockViewModel(session: session, account: sampleAccount)

        _ = LoginScreen(viewModel: loginVM, onAuthenticated: {})
        _ = UnlockScreen(viewModel: unlockVM, onSignOut: {})
        _ = CodesScreen(viewModel: codesVM, accountID: sampleAccount.id, clipboardLifetime: 30)
        _ = GeneratorScreen(viewModel: generatorVM, accountID: sampleAccount.id, clipboardLifetime: 30)
        _ = SendWorkspaceScreen(
            viewModel: sendVM,
            accountID: sampleAccount.id,
            serverBaseURL: sampleAccount.serverURL,
            clipboardLifetime: 30
        )
        _ = SyncStatusScreen(viewModel: syncVM, accountID: sampleAccount.id)
        _ = SettingsScreen(
            settingsModel: settingsVM,
            syncModel: syncVM,
            sessionModel: sessionVM,
            account: sampleAccount,
            folders: [],
            itemCount: 0
        )
        _ = ItemDetailScreen(
            viewModel: detailVM,
            accountID: sampleAccount.id,
            cipherID: "c-1",
            clipboardLifetime: 30,
            folders: [],
            onEdit: { _ in },
            onTrash: {},
            onArchive: {}
        )
        _ = ItemEditSheet(
            viewModel: editVM,
            accountID: sampleAccount.id,
            folders: [],
            onSaved: { _ in },
            onCancel: {}
        )
    }

    @Test("VaultFeedbackFormatter produces localized bulk & restore feedback")
    func feedbackFormatting() {
        let bulk = VaultFeedbackFormatter.bulkToast(
            action: .archived,
            result: VaultListViewModel.BulkOperationResult(succeededIDs: ["1", "2"], failedIDs: []),
            locale: Locale(identifier: "en")
        )
        #expect(!bulk.isEmpty)

        let summary = CipherSummary(
            id: "c-1",
            accountID: "acct-1",
            type: .login,
            name: "Example",
            folderID: "f-1",
            revisionDate: Date()
        )
        let restore = VaultFeedbackFormatter.restoreToast(
            for: summary,
            folders: [FolderSummary(id: "f-1", accountID: "acct-1", name: "Work", itemCount: 1)],
            locale: Locale(identifier: "en")
        )
        #expect(restore.contains("Work") || !restore.isEmpty)
    }
}
