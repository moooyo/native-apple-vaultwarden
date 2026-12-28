#if os(macOS)
import AppKit
#endif
import Foundation
import SwiftUI
import Testing
import VaultBase
import VaultCore
@testable import VaultUI

private final class WalkthroughKeychainStore: KeychainItemStore, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: Data] = [:]
    func set(_ data: Data, account: String, accessGroup: String) async throws { lock.withLock { storage[account] = data } }
    func get(account: String, accessGroup: String) async throws -> Data? { lock.withLock { storage[account] } }
    func remove(account: String, accessGroup: String) async throws { _ = lock.withLock { storage.removeValue(forKey: account) } }
}

@Suite("Design Walkthrough Interactions & macOS Light/Dark Snapshots")
@MainActor
struct MacDesignWalkthroughTests {
    private static let masterPassword = "WalkthroughPassword123!"

    private func makeRichUnlockedStore(rootDir: URL) async throws -> (VaultStore, AccountInfo) {
        let database = VaultDatabase(directoryURL: rootDir)
        let keychain = KeychainStore(
            configuration: .dataProtection(accessGroup: "walkthrough", service: "walkthrough"),
            itemStore: WalkthroughKeychainStore()
        )
        let email = "alex@example.com"
        let kdf = KdfParameters.pbkdf2(iterations: 5_000)
        let masterKey = try KDF.deriveMasterKey(password: Self.masterPassword, email: email, parameters: kdf)
        defer { masterKey.erase() }
        let stretched = try KeyStretch.stretchMasterKey(masterKey)
        defer { stretched.erase() }
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let protectedUserKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }

        func enc(_ s: String) throws -> EncString { try SymmetricCrypto.encrypt(s, using: userKey) }
        let now = Date()

        try await database.saveAccount(StoredAccount(
            id: "walkthrough-account",
            email: email,
            name: "Alex Chen",
            serverURL: "https://vault.example.com",
            kdfConfig: kdf,
            protectedUserKey: protectedUserKey.stringValue,
            lastSyncDate: now.addingTimeInterval(-90)
        ))
        try await database.recordRecentServer(url: "https://vault.example.com")
        try await database.recordRecentServer(url: "https://vault.bitwarden.com")

        let workID = "folder-work"
        let financeID = "folder-finance"
        try await database.upsertFolder(FolderResponse(id: workID, name: try enc("Work"), revisionDate: now))
        try await database.upsertFolder(FolderResponse(id: financeID, name: try enc("Finance"), revisionDate: now))

        let ciphers: [CipherResponse] = [
            CipherResponse(
                id: "item-github",
                folderId: workID,
                type: .login,
                name: try enc("GitHub"),
                notes: try enc("Primary engineering account with passkey backup."),
                favorite: true,
                login: LoginModel(
                    username: try enc("alex@company.dev"),
                    password: try enc("K9#mP2$vL8qX!4nR7wZ"),
                    totp: try enc("JBSWY3DPEHPK3PXP"),
                    uris: [LoginUriModel(uri: try enc("https://github.com"))],
                    fido2Credentials: [
                        Fido2CredentialModel(
                            credentialID: try enc("cred-gh-1"),
                            keyType: try enc("public-key"),
                            keyAlgorithm: try enc("ECDSA"),
                            keyCurve: try enc("P-256"),
                            keyValue: try enc("MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEH"),
                            rpID: try enc("github.com"),
                            rpName: try enc("GitHub"),
                            userHandle: try enc("dXNlci1hbGV4"),
                            userName: try enc("alex@company.dev"),
                            userDisplayName: try enc("Alex Chen"),
                            counter: try enc("4"),
                            discoverable: try enc("true"),
                            creationDate: now.addingTimeInterval(-86400 * 14)
                        ),
                    ]
                ),
                revisionDate: now.addingTimeInterval(-120)
            ),
            CipherResponse(
                id: "item-cloudflare",
                folderId: workID,
                type: .login,
                name: try enc("Cloudflare"),
                favorite: true,
                login: LoginModel(
                    username: try enc("ops@company.dev"),
                    password: try enc("Cf8!qW3@eR9$tY2#uI"),
                    totp: try enc("GEZDGNBVGY3TQOJQ"),
                    uris: [LoginUriModel(uri: try enc("https://dash.cloudflare.com"))]
                ),
                revisionDate: now.addingTimeInterval(-3600)
            ),
            CipherResponse(
                id: "item-card",
                folderId: financeID,
                type: .card,
                name: try enc("Chase Sapphire"),
                card: CardModel(
                    cardholderName: try enc("Alex Chen"),
                    brand: try enc("Visa"),
                    number: try enc("4111111111114242"),
                    expMonth: try enc("09"),
                    expYear: try enc("2029"),
                    code: try enc("842")
                ),
                revisionDate: now.addingTimeInterval(-86400)
            ),
            CipherResponse(
                id: "item-identity",
                type: .identity,
                name: try enc("Alex Chen"),
                identity: IdentityModel(
                    firstName: try enc("Alex"),
                    lastName: try enc("Chen"),
                    email: try enc("alex@example.com")
                ),
                revisionDate: now.addingTimeInterval(-86400 * 2)
            ),
            CipherResponse(
                id: "item-ssh",
                folderId: workID,
                type: .sshKey,
                name: try enc("Prod Bastion"),
                sshKey: SshKeyModel(
                    privateKey: try enc("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----"),
                    publicKey: try enc("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderKey alex@macbook"),
                    keyFingerprint: try enc("SHA256:9xK3mP2vL8qX4nR7wZ5tY1uI6oP0aS3dF8gH2jK4lM")
                ),
                revisionDate: now.addingTimeInterval(-86400 * 3)
            ),
            CipherResponse(
                id: "item-archived",
                folderId: financeID,
                type: .secureNote,
                name: try enc("2024 Tax Filing"),
                notes: try enc("Archived tax confirmation: TX-2024-88291."),
                secureNote: SecureNoteModel(),
                revisionDate: now.addingTimeInterval(-86400 * 30),
                archivedDate: now.addingTimeInterval(-86400 * 10)
            ),
            CipherResponse(
                id: "item-trashed",
                folderId: workID,
                type: .login,
                name: try enc("Old Staging Portal"),
                login: LoginModel(
                    username: try enc("staging@example.com"),
                    password: try enc("OldPassword123!"),
                    uris: [LoginUriModel(uri: try enc("https://old-staging.example.com"))]
                ),
                revisionDate: now.addingTimeInterval(-86400 * 5),
                deletedDate: now.addingTimeInterval(-86400 * 2)
            ),
        ]
        for c in ciphers {
            try await database.upsertCipher(c)
        }

        let sendDraft1 = SendDraft(
            type: .text,
            name: "Staging API Token",
            text: "sk_staging_9f2a8c4e1b7d3056",
            textHidden: true,
            notes: "Rotate after QA sign-off",
            deletionDate: now.addingTimeInterval(86400 * 7),
            expirationDate: now.addingTimeInterval(86400 * 3),
            maxAccessCount: 5,
            password: "send-password"
        )
        let built1 = try SendCrypto.encrypt(draft: sendDraft1, using: userKey)
        built1.sendKey.erase()
        built1.symmetricKey.erase()

        let sendDraft2 = SendDraft(
            type: .file,
            name: "Q4 Release Spec.pdf",
            fileName: "Q4-Release-Spec.pdf",
            deletionDate: now.addingTimeInterval(86400 * 14),
            expirationDate: now.addingTimeInterval(86400 * 7)
        )
        let built2 = try SendCrypto.encrypt(draft: sendDraft2, using: userKey)
        built2.sendKey.erase()
        built2.symmetricKey.erase()

        try await database.saveSends([
            SendResponse(
                id: "send-1",
                accessId: "sTagIng92a",
                type: .text,
                name: built1.request.name,
                notes: built1.request.notes,
                key: built1.request.key,
                text: built1.request.text,
                maxAccessCount: 5,
                accessCount: 1,
                hasPassword: true,
                disabled: false,
                hideEmail: true,
                revisionDate: now.addingTimeInterval(-1800),
                expirationDate: now.addingTimeInterval(86400 * 3),
                deletionDate: now.addingTimeInterval(86400 * 7)
            ),
            SendResponse(
                id: "send-2",
                accessId: "rElEasE40b",
                type: .file,
                name: built2.request.name,
                key: built2.request.key,
                file: SendFileModel(id: "file-1", fileName: built2.request.file?.fileName, size: "245760", sizeName: "240 KB"),
                maxAccessCount: nil,
                accessCount: 0,
                hasPassword: false,
                disabled: false,
                hideEmail: false,
                revisionDate: now.addingTimeInterval(-7200),
                expirationDate: now.addingTimeInterval(86400 * 7),
                deletionDate: now.addingTimeInterval(86400 * 14)
            ),
        ])

        let engine = VaultEngine(
            database: database,
            keychain: keychain,
            identityPublisher: NoopCredentialIdentityPublisher(),
            configuration: .init(enableAutomaticBackgroundSync: false)
        )
        let store = VaultStore(engine: engine)
        await store.bootstrap()
        try await store.unlockWithPassword(Self.masterPassword)
        let account = try #require(store.activeAccount)
        return (store, account)
    }

    @Test("Interactive query filters, subtitles, TOTP epoch alignment, and generator modes behave per handoff")
    func verifyInteractiveContracts() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("openvault-walkthrough-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let (store, _) = try await makeRichUnlockedStore(rootDir: dir)

        // Subtitles contract
        let card = try #require(store.item(for: "item-card"))
        #expect(card.subtitle == "Visa •••• 4242")
        #expect(VaultItemRow.defaultSubtitle(for: card, showLoginUsername: false) == "Visa •••• 4242")

        let ssh = try #require(store.item(for: "item-ssh"))
        #expect(ssh.subtitle == "ed25519")
        #expect(VaultItemRow.defaultSubtitle(for: ssh, showLoginUsername: false)?.hasSuffix("ed25519") == true)

        let login = try #require(store.item(for: "item-github"))
        #expect(VaultItemRow.defaultSubtitle(for: login, showLoginUsername: true) == "alex@company.dev")
        #expect(VaultItemRow.defaultSubtitle(for: login, showLoginUsername: false) == nil)

        // Query filters & sort orders
        #expect(store.items(matching: VaultQuery(scope: .active, totpOnly: true)).count == 2)
        #expect(store.items(matching: VaultQuery(scope: .archived)).count == 1)
        #expect(store.items(matching: VaultQuery(scope: .trashed)).count == 1)
        let byType = store.items(matching: VaultQuery(scope: .active, sortOrder: .type))
        #expect(byType.first?.type == .login)

        // TOTP epoch-aligned expirationDate (fractional seconds == 0)
        let codes = try await store.engine.totpCodes(at: Date())
        #expect(codes.count == 2)
        for snap in codes {
            let frac = abs(snap.expirationDate.timeIntervalSince1970 - floor(snap.expirationDate.timeIntervalSince1970))
            #expect(frac < 0.0001)
            #expect(snap.expirationDate > Date().addingTimeInterval(-1))
        }

        // Sends loaded
        #expect(store.sends.count == 2)

        // Generator default 20 chars + all 3 modes
        let gen = GeneratorViewModel(engine: store.engine)
        #expect(gen.passwordOptions.length == 20)
        let pw = gen.generate()
        #expect(pw.count == 20)
        gen.mode = .passphrase
        #expect(!gen.generatedValue.isEmpty)
        gen.configureDefaultAlias(fromEmail: "alex@example.com")
        gen.mode = .username
        #expect(gen.generatedValue.contains("@example.com"))
    }

    #if os(macOS)
    @Test("Render macOS Light and Dark Mode design walkthrough snapshots when OPENVAULT_MAC_SNAPSHOT_DIR is set")
    func renderMacLightAndDarkWalkthroughSnapshots() async throws {
        guard let outputDirPath = ProcessInfo.processInfo.environment["OPENVAULT_MAC_SNAPSHOT_DIR"],
              !outputDirPath.isEmpty else {
            return
        }

        // Initialize AppKit application for headless offscreen NSWindow rendering.
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)

        let outRoot = URL(fileURLWithPath: outputDirPath, isDirectory: true)
        try FileManager.default.createDirectory(at: outRoot, withIntermediateDirectories: true)

        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("openvault-mac-snap-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let (store, account) = try await makeRichUnlockedStore(rootDir: dir)
        let loginVM = LoginViewModel(store: store)
        await loginVM.loadRecentServers()

        let emptyDir = dir.appendingPathComponent("empty-first-launch", isDirectory: true)
        try FileManager.default.createDirectory(at: emptyDir, withIntermediateDirectories: true)
        let emptyDB = VaultDatabase(directoryURL: emptyDir)
        let emptyKeychain = KeychainStore(
            configuration: .dataProtection(accessGroup: "walkthrough-empty", service: "walkthrough-empty"),
            itemStore: WalkthroughKeychainStore()
        )
        let emptyEngine = VaultEngine(database: emptyDB, keychain: emptyKeychain)
        let emptyStore = VaultStore(engine: emptyEngine)
        let emptySuiteName = "openvault-walkthrough-empty-\(UUID().uuidString)"
        let emptyPrefs = UserDefaults(suiteName: emptySuiteName) ?? .standard
        defer { emptyPrefs.removePersistentDomain(forName: emptySuiteName) }
        let emptyLoginVM = LoginViewModel(store: emptyStore, preferences: emptyPrefs)
        emptyLoginVM.serverURL = ""

        // Unlocked 0-item account so empty-vault screens (Codes, Send, Export, SyncStatus) render true empty states
        let emptyUnlockedDir = dir.appendingPathComponent("empty-unlocked", isDirectory: true)
        try FileManager.default.createDirectory(at: emptyUnlockedDir, withIntermediateDirectories: true)
        let emptyUnlockedDB = VaultDatabase(directoryURL: emptyUnlockedDir)
        let emptyUnlockedKeychain = KeychainStore(
            configuration: .dataProtection(accessGroup: "walkthrough-empty-unlocked", service: "walkthrough-empty-unlocked"),
            itemStore: WalkthroughKeychainStore()
        )
        let emptyKdf = KdfParameters.pbkdf2(iterations: 5_000)
        let emptyMK = try KDF.deriveMasterKey(password: Self.masterPassword, email: "empty@example.com", parameters: emptyKdf)
        defer { emptyMK.erase() }
        let emptyStretched = try KeyStretch.stretchMasterKey(emptyMK)
        defer { emptyStretched.erase() }
        let emptyUK = try SymmetricCryptoKey.random()
        defer { emptyUK.erase() }
        let emptyProtectedUK = try emptyUK.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: emptyStretched) }
        try await emptyUnlockedDB.saveAccount(StoredAccount(
            id: "walkthrough-empty-account",
            email: "empty@example.com",
            name: "New User",
            serverURL: "https://vault.example.com",
            kdfConfig: emptyKdf,
            protectedUserKey: emptyProtectedUK.stringValue,
            lastSyncDate: nil
        ))
        let emptyUnlockedEngine = VaultEngine(database: emptyUnlockedDB, keychain: emptyUnlockedKeychain)
        let emptyUnlockedStore = VaultStore(engine: emptyUnlockedEngine)
        await emptyUnlockedStore.bootstrap()
        try await emptyUnlockedStore.unlockWithPassword(Self.masterPassword)

        // Locked account store for Menu Bar Locked popover verification
        let lockedDir = dir.appendingPathComponent("locked-menubar", isDirectory: true)
        try FileManager.default.createDirectory(at: lockedDir, withIntermediateDirectories: true)
        let lockedDB = VaultDatabase(directoryURL: lockedDir)
        let lockedKeychain = KeychainStore(
            configuration: .dataProtection(accessGroup: "walkthrough-locked", service: "walkthrough-locked"),
            itemStore: WalkthroughKeychainStore()
        )
        try await lockedDB.saveAccount(StoredAccount(
            id: "walkthrough-locked-account",
            email: "alex@example.com",
            name: "Alex Chen",
            serverURL: "https://vault.example.com",
            kdfConfig: emptyKdf,
            protectedUserKey: emptyProtectedUK.stringValue,
            lastSyncDate: Date()
        ))
        let lockedStore = VaultStore(engine: VaultEngine(database: lockedDB, keychain: lockedKeychain))
        await lockedStore.bootstrap()

        for (themeName, appearanceName, scheme) in [
            ("light", NSAppearance.Name.aqua, ColorScheme.light),
            ("dark", NSAppearance.Name.darkAqua, ColorScheme.dark),
        ] {
            let themeDir = outRoot.appendingPathComponent(themeName, isDirectory: true)
            try FileManager.default.createDirectory(at: themeDir, withIntermediateDirectories: true)
            let appearance = NSAppearance(named: appearanceName)
            app.appearance = appearance

            func snap<V: View>(_ name: String, size: CGSize, waitMs: Int = 250, borderless: Bool = false, captureWindowFrame: Bool = false, @ViewBuilder content: () -> V) async throws {
                let rootView = content()
                    .environment(\.colorScheme, scheme)
                    .environment(\.locale, Locale(identifier: "zh-Hans"))
                    .frame(width: size.width, height: size.height)
                    .background(Color(nsColor: .windowBackgroundColor))

                let hosting = NSHostingView(rootView: rootView)
                hosting.frame = NSRect(origin: .zero, size: size)
                hosting.appearance = appearance

                let window = NSWindow(
                    contentRect: NSRect(origin: .zero, size: size),
                    styleMask: borderless ? [.borderless] : [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                    backing: .buffered,
                    defer: false
                )
                window.isReleasedWhenClosed = false
                window.appearance = appearance
                window.contentView = hosting
                window.layoutIfNeeded()
                hosting.layoutSubtreeIfNeeded()

                // Allow async `.task` / `@State` loads (e.g. ItemDetailScreen, CodesScreen, GeneratorScreen) to settle.
                try await Task.sleep(for: .milliseconds(waitMs))
                window.layoutIfNeeded()
                hosting.layoutSubtreeIfNeeded()

                let targetView: NSView = (captureWindowFrame ? window.contentView?.superview : nil) ?? hosting
                guard let rep = targetView.bitmapImageRepForCachingDisplay(in: targetView.bounds) else {
                    Issue.record("Failed to create bitmapImageRep for \(name)")
                    return
                }
                targetView.cacheDisplay(in: targetView.bounds, to: rep)
                guard let png = rep.representation(using: .png, properties: [:]) else {
                    Issue.record("Failed to encode PNG for \(name)")
                    return
                }
                try png.write(to: themeDir.appendingPathComponent("\(name).png"))
                window.close()
            }

            try await snap("Mac-01-Login", size: CGSize(width: 560, height: 500)) {
                LoginScreen(viewModel: loginVM, onAuthenticated: {})
            }
            try await snap("Mac-01b-Login-Empty", size: CGSize(width: 560, height: 500)) {
                LoginScreen(viewModel: emptyLoginVM, onAuthenticated: {})
            }
            try await snap("Mac-02-Unlock", size: CGSize(width: 1280, height: 800)) {
                UnlockScreen(store: store, account: account, isBiometricAutoTriggerPaused: true, onSignOut: {})
            }
            try await snap("Mac-03-Detail-Login", size: CGSize(width: 660, height: 740), waitMs: 350) {
                NavigationStack { ItemDetailScreen(store: store, cipherID: "item-github") }
            }
            try await snap("Mac-04-Detail-Card", size: CGSize(width: 660, height: 640), waitMs: 350) {
                NavigationStack { ItemDetailScreen(store: store, cipherID: "item-card") }
            }
            try await snap("Mac-05-Detail-SSH", size: CGSize(width: 660, height: 640), waitMs: 350) {
                NavigationStack { ItemDetailScreen(store: store, cipherID: "item-ssh") }
            }
            try await snap("Mac-06-Detail-Trash", size: CGSize(width: 660, height: 640), waitMs: 350) {
                NavigationStack { ItemDetailScreen(store: store, cipherID: "item-trashed") }
            }
            try await snap("Mac-07-Detail-Archive", size: CGSize(width: 660, height: 640), waitMs: 350) {
                NavigationStack { ItemDetailScreen(store: store, cipherID: "item-archived") }
            }
            try await snap("Mac-08-NewItem-Login", size: CGSize(width: 600, height: 614)) {
                ItemEditSheet(viewModel: ItemEditViewModel(store: store, type: .login), onSaved: { _ in }, onCancel: {})
            }
            try await snap("Mac-09-Codes", size: CGSize(width: 1200, height: 760), waitMs: 400) {
                NavigationStack { CodesScreen(store: store, onAddCodeLogin: {}, onOpenLoginItem: { _ in }) }
            }
            try await snap("Mac-09b-Codes-States", size: CGSize(width: 820, height: 320)) {
                let sampleNow = Date(timeIntervalSince1970: 1_700_000_012)
                let mkItem: (String, String, String, Int) -> VaultItemIndex = { id, name, user, reprompt in
                    VaultItemIndex(
                        id: id, type: .login, name: name, subtitle: user, folderID: nil,
                        favorite: false, reprompt: reprompt, username: user,
                        uris: [], domains: [], hasPassword: true, hasTOTP: true,
                        hasValidTOTP: true, revisionDate: sampleNow
                    )
                }
                let defaultEntry = TOTPEntry(
                    item: mkItem("s1", "GitHub", "moooyo", 0),
                    snapshot: TOTPCodeSnapshot(
                        cipherID: "s1", name: "GitHub", subtitle: "moooyo",
                        reprompt: 0, code: "482913", nextCode: "130552",
                        period: 30, remainingSeconds: 18, expirationDate: sampleNow.addingTimeInterval(18)
                    )
                )
                let hoverEntry = TOTPEntry(
                    item: mkItem("s2", "backpack.exchange", "alex@example.com", 0),
                    snapshot: TOTPCodeSnapshot(
                        cipherID: "s2", name: "backpack.exchange", subtitle: "alex@example.com",
                        reprompt: 0, code: "824878", nextCode: "910244",
                        period: 30, remainingSeconds: 18, expirationDate: sampleNow.addingTimeInterval(18)
                    )
                )
                let copiedEntry = TOTPEntry(
                    item: mkItem("s3", "Google", "alex@gmail.com", 0),
                    snapshot: TOTPCodeSnapshot(
                        cipherID: "s3", name: "Google", subtitle: "alex@gmail.com",
                        reprompt: 0, code: "071554", nextCode: "332198",
                        period: 30, remainingSeconds: 18, expirationDate: sampleNow.addingTimeInterval(18)
                    )
                )
                let expiringEntry = TOTPEntry(
                    item: mkItem("s4", "Cloudflare", "ops@studio.dev", 0),
                    snapshot: TOTPCodeSnapshot(
                        cipherID: "s4", name: "Cloudflare", subtitle: "ops@studio.dev",
                        reprompt: 0, code: "930228", nextCode: "130552",
                        period: 30, remainingSeconds: 4, expirationDate: sampleNow.addingTimeInterval(4)
                    )
                )
                let lockedEntry = TOTPEntry(
                    item: mkItem("s5", "Brokerage", "****6620", 1),
                    snapshot: TOTPCodeSnapshot(
                        cipherID: "s5", name: "Brokerage", subtitle: "****6620",
                        reprompt: 1, code: nil, nextCode: nil,
                        period: 30, remainingSeconds: 18, expirationDate: sampleNow.addingTimeInterval(18)
                    )
                )
                let vpn60Entry = TOTPEntry(
                    item: mkItem("s6", "Corporate VPN", "zhang.wei", 0),
                    snapshot: TOTPCodeSnapshot(
                        cipherID: "s6", name: "Corporate VPN", subtitle: "zhang.wei",
                        reprompt: 0, code: "88412905", nextCode: "11904421",
                        period: 60, remainingSeconds: 45, expirationDate: sampleNow.addingTimeInterval(45)
                    )
                )
                let cols = [GridItem(.adaptive(minimum: 220, maximum: 250), spacing: 14)]
                LazyVGrid(columns: cols, spacing: 14) {
                    CodeCardView(entry: defaultEntry, style: .regular, now: sampleNow, isCopied: false, showWebsiteIcons: true, onCopyPrimary: {}, onCopyCurrent: {}, onCopyNext: {}, onOpenLoginItem: {}, onTogglePin: {}, onEditLoginItem: {})
                    CodeCardView(entry: hoverEntry, style: .regular, now: sampleNow, isCopied: false, showWebsiteIcons: true, previewForceHover: true, onCopyPrimary: {}, onCopyCurrent: {}, onCopyNext: {}, onOpenLoginItem: {}, onTogglePin: {}, onEditLoginItem: {})
                    CodeCardView(entry: copiedEntry, style: .regular, now: sampleNow, isCopied: true, showWebsiteIcons: true, onCopyPrimary: {}, onCopyCurrent: {}, onCopyNext: {}, onOpenLoginItem: {}, onTogglePin: {}, onEditLoginItem: {})
                    CodeCardView(entry: expiringEntry, style: .regular, now: sampleNow, isCopied: false, showWebsiteIcons: true, onCopyPrimary: {}, onCopyCurrent: {}, onCopyNext: {}, onOpenLoginItem: {}, onTogglePin: {}, onEditLoginItem: {})
                    CodeCardView(entry: lockedEntry, style: .regular, now: sampleNow, isCopied: false, showWebsiteIcons: true, onCopyPrimary: {}, onCopyCurrent: {}, onCopyNext: {}, onOpenLoginItem: {}, onTogglePin: {}, onEditLoginItem: {})
                    CodeCardView(entry: vpn60Entry, style: .regular, now: sampleNow, isCopied: false, showWebsiteIcons: true, onCopyPrimary: {}, onCopyCurrent: {}, onCopyNext: {}, onOpenLoginItem: {}, onTogglePin: {}, onEditLoginItem: {})
                }
                .padding(28)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(VaultTokens.Colors.codeWallCanvasBackground(colorScheme: scheme))
            }
            try await snap("Mac-10-Send", size: CGSize(width: 920, height: 660), waitMs: 350) {
                NavigationStack { SendScreen(store: store) }
            }
            try await snap("Mac-11-Send-New", size: CGSize(width: 600, height: 616)) {
                SendEditSheet(store: store, existing: nil, onSaved: { _ in }, onCancel: {})
            }
            try await snap("Mac-12-Generator", size: CGSize(width: 920, height: 660), waitMs: 350) {
                NavigationStack { GeneratorScreen(store: store) }
            }
            try await snap("Mac-13-Settings", size: CGSize(width: 680, height: 520)) {
                SettingsScreen(store: store, onLock: {}, onSignOut: {})
            }
            let savedSecurityPolicy = store.policy
            await store.updatePolicy {
                $0.autoLockPolicy = .minutes(15)
                $0.lockOnSleep = true
                $0.lockOnScreenLock = false
            }
            try await snap("Mac-13b-Settings-Security", size: CGSize(width: 680, height: 340)) {
                SettingsScreen(store: store, onLock: {}, onSignOut: {}).macSecuritySettingsForm
            }
            await store.updatePolicy {
                $0.autoLockPolicy = .onSleep
                $0.lockOnSleep = true
                $0.lockOnScreenLock = false
            }
            try await snap("Mac-13c-Settings-Security-OnSleep", size: CGSize(width: 680, height: 360)) {
                SettingsScreen(store: store, onLock: {}, onSignOut: {}).macSecuritySettingsForm
            }
            await store.updatePolicy { $0 = savedSecurityPolicy }
            try await snap("Mac-14-Import", size: CGSize(width: 560, height: 264)) {
                MacImportSheet(store: store, onDismiss: {})
            }
            try await snap("Mac-15-Export", size: CGSize(width: 560, height: 336)) {
                MacExportSheet(store: store, onDismiss: {})
            }

            // First-launch, empty-state, and modal walkthrough coverage
            try await snap("Mac-E02-Codes-Empty", size: CGSize(width: 920, height: 660), waitMs: 300) {
                NavigationStack { CodesScreen(store: emptyUnlockedStore, onAddCodeLogin: {}, onOpenLoginItem: { _ in }) }
            }
            try await snap("Mac-E03-Send-Empty", size: CGSize(width: 920, height: 660), waitMs: 300) {
                NavigationStack { SendScreen(store: emptyUnlockedStore) }
            }
            try await snap("Mac-E04-Homelab-Sheet", size: CGSize(width: 480, height: 320)) {
                HomelabNetworkSheet(loginViewModel: emptyLoginVM, onDismiss: {})
            }
            try await snap("Mac-E05-Reprompt-Sheet", size: CGSize(width: 420, height: 210)) {
                RepromptPasswordSheet(onVerify: { _ in }, onCancel: {})
            }
            try await snap("Mac-E06-NewItem-Card", size: CGSize(width: 600, height: 614)) {
                ItemEditSheet(viewModel: ItemEditViewModel(store: emptyUnlockedStore, type: .card), onSaved: { _ in }, onCancel: {})
            }
            try await snap("Mac-E07-NewItem-Identity", size: CGSize(width: 600, height: 614)) {
                ItemEditSheet(viewModel: ItemEditViewModel(store: emptyUnlockedStore, type: .identity), onSaved: { _ in }, onCancel: {})
            }
            try await snap("Mac-E08-NewItem-Note", size: CGSize(width: 600, height: 614)) {
                ItemEditSheet(viewModel: ItemEditViewModel(store: emptyUnlockedStore, type: .secureNote), onSaved: { _ in }, onCancel: {})
            }
            try await snap("Mac-E09-NewItem-SSH", size: CGSize(width: 600, height: 614)) {
                ItemEditSheet(viewModel: ItemEditViewModel(store: emptyUnlockedStore, type: .sshKey), onSaved: { _ in }, onCancel: {})
            }
            try await snap("Mac-E10-SyncStatus-Empty", size: CGSize(width: 560, height: 420)) {
                NavigationStack { SyncStatusScreen(store: emptyUnlockedStore) }
            }
            let emptyGenVM = GeneratorViewModel(engine: emptyUnlockedEngine)
            emptyGenVM.mode = .username
            emptyGenVM.aliasBaseName = ""
            emptyGenVM.aliasDomain = ""
            try await snap("Mac-E11-Generator-Username-Empty", size: CGSize(width: 920, height: 660), waitMs: 300) {
                NavigationStack { GeneratorScreen(viewModel: emptyGenVM, clipboardLifetime: 30) }
            }
            try await snap("Mac-E12-Export-EmptyVault", size: CGSize(width: 560, height: 396)) {
                MacExportSheet(store: emptyUnlockedStore, onDismiss: {})
            }

            // Menu Bar Popover (all states, including matched website & browser permission prompt)
            try await snap("Mac-M01-MenuBar-Unlocked", size: CGSize(width: 380, height: 560), waitMs: 350, borderless: true) {
                MacMenuBarPopoverContent(
                    store: store,
                    onNavigateToCipher: { _ in },
                    onGenerateAndCopyPassword: { true },
                    onOpenMainWindow: {}
                )
            }
            try await snap("Mac-M05-MenuBar-MatchedSite", size: CGSize(width: 380, height: 560), waitMs: 350, borderless: true) {
                MacMenuBarPopoverContent(
                    store: store,
                    siteContext: MacMenuBarSiteContext(
                        rawURL: "https://github.com/sessions/two-factor",
                        displayHost: "github.com",
                        source: .browser(name: "Safari")
                    ),
                    onNavigateToCipher: { _ in },
                    onGenerateAndCopyPassword: { true },
                    onOpenMainWindow: {}
                )
            }
            try await snap("Mac-M06-MenuBar-PermissionPrompt", size: CGSize(width: 380, height: 560), waitMs: 350, borderless: true) {
                MacMenuBarPopoverContent(
                    store: store,
                    browserPermissionPrompt: MacMenuBarSiteContext.PermissionPrompt(
                        browserBundleID: "com.apple.Safari",
                        browserName: "Safari"
                    ),
                    onAuthorizeBrowser: { _ in },
                    onDismissBrowserPrompt: { _ in },
                    onNavigateToCipher: { _ in },
                    onGenerateAndCopyPassword: { true },
                    onOpenMainWindow: {}
                )
            }
            try await snap("Mac-M02-MenuBar-Empty", size: CGSize(width: 380, height: 360), waitMs: 250, borderless: true) {
                MacMenuBarPopoverContent(
                    store: emptyUnlockedStore,
                    onNavigateToCipher: { _ in },
                    onGenerateAndCopyPassword: { true },
                    onOpenMainWindow: {}
                )
            }
            try await snap("Mac-M03-MenuBar-Locked", size: CGSize(width: 380, height: 170), borderless: true) {
                MacMenuBarPopoverContent(
                    store: lockedStore,
                    onNavigateToCipher: { _ in },
                    onGenerateAndCopyPassword: { true },
                    onOpenMainWindow: {}
                )
            }
            try await snap("Mac-M04-MenuBar-SignedOut", size: CGSize(width: 380, height: 160), borderless: true) {
                MacMenuBarPopoverContent(
                    store: emptyStore,
                    onNavigateToCipher: { _ in },
                    onGenerateAndCopyPassword: { true },
                    onOpenMainWindow: {}
                )
            }

            let sshUnlockedPrompt = MacSSHApprovalPrompt(
                callingAppName: "Terminal",
                callingAppBundlePath: "/System/Applications/Utilities/Terminal.app",
                commandDescription: "git push origin main",
                keyName: "GitHub",
                keyAlgorithm: "ed25519",
                fingerprint: "SHA256:q3XfVb7Lr2mK9pT0sWc4nYh1Jd6Ze8uQaG5xRtE8kPw",
                isVaultLocked: false,
                defaultPolicy: .askEveryTime
            )
            let sshLockedPrompt = MacSSHApprovalPrompt(
                callingAppName: "Terminal",
                callingAppBundlePath: "/System/Applications/Utilities/Terminal.app",
                commandDescription: "git push origin main",
                keyName: "GitHub",
                keyAlgorithm: "ed25519",
                fingerprint: "SHA256:q3XfVb7Lr2mK9pT0sWc4nYh1Jd6Ze8uQaG5xRtE8kPw",
                isVaultLocked: true,
                defaultPolicy: .askEveryTime
            )

            try await snap("Mac-S01-SSHApprove-Unlocked", size: CGSize(width: 400, height: 444), borderless: true) {
                MacSSHApprovalPanelContent(
                    prompt: sshUnlockedPrompt,
                    canUseBiometrics: true,
                    autoPromptBiometrics: false,
                    forceActiveAppearance: true,
                    onAuthenticateUnlocked: { _ in .approved },
                    onUnlockWithBiometrics: { _ in .approved },
                    onUnlockWithPassword: { _ in nil },
                    onApprove: { _ in },
                    onCancel: {}
                )
            }
            try await snap("Mac-S02-SSHApprove-Locked-TouchID", size: CGSize(width: 400, height: 444), borderless: true) {
                MacSSHApprovalPanelContent(
                    prompt: sshLockedPrompt,
                    canUseBiometrics: true,
                    initialShowPasswordField: false,
                    autoPromptBiometrics: false,
                    forceActiveAppearance: true,
                    onAuthenticateUnlocked: { _ in .approved },
                    onUnlockWithBiometrics: { _ in .approved },
                    onUnlockWithPassword: { _ in nil },
                    onApprove: { _ in },
                    onCancel: {}
                )
            }
            try await snap("Mac-S03-SSHApprove-Locked-Password", size: CGSize(width: 400, height: 444), borderless: true) {
                MacSSHApprovalPanelContent(
                    prompt: sshLockedPrompt,
                    canUseBiometrics: false,
                    initialShowPasswordField: true,
                    autoPromptBiometrics: false,
                    forceActiveAppearance: true,
                    onAuthenticateUnlocked: { _ in .approved },
                    onUnlockWithBiometrics: { _ in .approved },
                    onUnlockWithPassword: { _ in nil },
                    onApprove: { _ in },
                    onCancel: {}
                )
            }

            // Full 1280×800 3-column & 2-column workspace snapshots capturing real macOS NSToolbar
            try await snap("Mac-W01-Workspace-Selected", size: CGSize(width: 1280, height: 800), waitMs: 450, captureWindowFrame: true) {
                WalkthroughMacWorkspaceHarness(store: store, account: account, selectedID: "item-github")
            }
            try await snap("Mac-W02-Workspace-EmptyDetail", size: CGSize(width: 1280, height: 800), waitMs: 400, captureWindowFrame: true) {
                WalkthroughMacWorkspaceHarness(store: store, account: account, selectedID: nil)
            }
            try await snap("Mac-W03-Workspace-Send", size: CGSize(width: 1280, height: 800), waitMs: 400, captureWindowFrame: true) {
                NavigationSplitView {
                    WalkthroughMacSidebarView(account: account)
                        .navigationSplitViewColumnWidth(min: 224, ideal: 248, max: 300)
                } detail: {
                    SendScreen(store: store)
                }
            }
            try await snap("Mac-W04-Workspace-Codes", size: CGSize(width: 1280, height: 800), waitMs: 400, captureWindowFrame: true) {
                NavigationSplitView {
                    WalkthroughMacSidebarView(account: account)
                        .navigationSplitViewColumnWidth(min: 224, ideal: 248, max: 300)
                } detail: {
                    CodesScreen(store: store, onAddCodeLogin: {}, onOpenLoginItem: { _ in })
                }
            }
            try await snap("Mac-W05-Workspace-Generator", size: CGSize(width: 1280, height: 800), waitMs: 400, captureWindowFrame: true) {
                NavigationSplitView {
                    WalkthroughMacSidebarView(account: account)
                        .navigationSplitViewColumnWidth(min: 224, ideal: 248, max: 300)
                } detail: {
                    GeneratorScreen(store: store)
                }
            }
        }
    }
    #endif
}

#if os(macOS)
private struct WalkthroughMacWorkspaceHarness: View {
    @Environment(\.locale) private var locale
    let store: VaultStore
    let account: AccountInfo
    let selectedID: String?
    @State private var searchQuery = ""
    @State private var isSearchPresented = false

    var body: some View {
        let searchConfig = MacToolbarSearchConfig(
            text: $searchQuery,
            isPresented: $isSearchPresented,
            prompt: Text("Search Vault", bundle: .vaultUI)
        )
        NavigationSplitView {
            WalkthroughMacSidebarView(account: account)
                .navigationSplitViewColumnWidth(min: 224, ideal: 248, max: 300)
        } content: {
            let items = store.items(matching: VaultQuery(scope: .active, sortOrder: .nameAscending))
            List {
                ForEach(items) { item in
                    VaultItemRow(summary: item, showUsername: true, showWebsiteIcons: false)
                        .listRowSeparator(.hidden)
                }
            }
            .listStyle(.inset)
            .navigationTitle(String(localized: "All Items", bundle: .vaultUI, locale: locale))
            .navigationSplitViewColumnWidth(min: 270, ideal: 300, max: 420)
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    Menu {
                        Text("Name", bundle: .vaultUI)
                    } label: {
                        Label { Text("Sort", bundle: .vaultUI) } icon: { Image(systemName: "arrow.up.arrow.down") }
                    }
                    Button {} label: {
                        Label { Text("New Item", bundle: .vaultUI) } icon: { Image(systemName: "plus") }
                    }
                }
            }
        } detail: {
            if let selectedID {
                ItemDetailScreen(store: store, cipherID: selectedID, macToolbarSearch: searchConfig)
                    .navigationSplitViewColumnWidth(min: 420, ideal: 620)
            } else {
                ContentUnavailableView {
                    Label { Text("No Item Selected", bundle: .vaultUI) } icon: { Image(systemName: "lock.shield") }
                }
                .toolbar {
                    ToolbarSpacer(.flexible, placement: .primaryAction)
                    ToolbarItem(placement: .primaryAction) {
                        MacToolbarSearchField(text: $searchQuery, isPresented: $isSearchPresented, prompt: Text("Search Vault", bundle: .vaultUI))
                    }
                }
                .navigationSplitViewColumnWidth(min: 420, ideal: 620)
            }
        }
    }
}

private struct WalkthroughMacSidebarView: View {
    let account: AccountInfo

    var body: some View {
        VStack(spacing: 0) {
            List {
                Section {
                    Label { Text("All Items", bundle: .vaultUI) } icon: { Image(systemName: "tray.full.fill") }.badge(6)
                    Label { Text("Pinned", bundle: .vaultUI) } icon: { Image(systemName: "star.fill").foregroundStyle(VaultTokens.Colors.pinned) }.badge(1)
                    Label { Text("Codes", bundle: .vaultUI) } icon: { Image(systemName: "clock.badge.checkmark.fill") }.badge(2)
                }
                Section {
                    Label { Text("Archive", bundle: .vaultUI) } icon: { Image(systemName: "archivebox.fill") }.badge(1)
                    Label { Text("Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash.fill") }.badge(1)
                } header: {
                    Text("Hidden Items", bundle: .vaultUI)
                }
            }
            .listStyle(.sidebar)

            Divider()

            HStack(spacing: 4) {
                HStack(spacing: 9) {
                    AccountInitialsAvatar(email: account.email, name: account.name, size: 26)
                    Text(verbatim: account.email)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer(minLength: 0)
                }
                .padding(.leading, 4)
                .padding(.trailing, 6)
                .frame(height: 34)

                Image(systemName: "lock.fill")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(.secondary)
                    .frame(width: 28, height: 28)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
        }
    }
}
#endif
