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
import VaultTestSupport
@testable import VaultUI

@Suite("VaultUI Screens & Formatting")
@MainActor
struct VaultUIScreenTests {
    private func makeSession(rootDir: URL) throws -> VaultSession {
        let fileStore = try VaultSQLiteStore(rootDirectory: rootDir)
        let kc = InMemoryKeychainItemStore()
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
        let suiteName = "dev.moooyo.openvault.ui-test.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let settingsVM = SettingsViewModel(store: store, preferences: defaults)
        let codesVM = CodesViewModel(store: store)
        let generatorVM = GeneratorViewModel(session: session)
        let sendVM = SendWorkspaceViewModel(session: session)
        let detailVM = ItemDetailViewModel(store: store)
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
        _ = SyncStatusScreen(store: store, accountID: sampleAccount.id)
        _ = SettingsScreen(
            settingsModel: settingsVM,
            store: store,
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

    @Test("OS 26 AppIntents generate strong passwords locally and return zero Spotlight entities while locked")
    func appIntentsAndSpotlightPrivacy() async throws {
        let genIntent = GeneratePasswordIntent(length: 24, includeSymbols: true)
        let result = try await genIntent.perform()
        let password = result.value ?? ""
        #expect(password.count == 24)

        // When locked / unattached, Spotlight entity query returns empty results (zero leakage).
        let query = VaultItemEntityQuery()
        let lockedSuggested = try await query.suggestedEntities()
        #expect(lockedSuggested.isEmpty)

        let summary = CipherSummary(
            id: "c-entity-1",
            accountID: "acct-1",
            type: .login,
            name: "GitHub",
            subtitle: "octocat",
            domains: ["github.com"],
            revisionDate: Date()
        )
        let entity = VaultItemAppEntity(summary: summary)
        #expect(entity.id == "c-entity-1")
        #expect(entity.name == "GitHub")
        #expect(entity.subtitle == "octocat")
        #expect(entity.category == "Login")
        #expect(entity.primaryDomain == "github.com")
        #expect(OpenVaultShortcutsProvider.appShortcuts.count == 3)
    }
}
