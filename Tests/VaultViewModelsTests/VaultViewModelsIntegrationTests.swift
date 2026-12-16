import Foundation
import os
import Testing
import VaultAutoFillEngine
import VaultCore
import VaultPrimitives
@testable import VaultUI

// MARK: - Real-Core Test Harness (Replaces 4,300-LOC MockVaultCoreService)

private final class VMKeychainStore: KeychainItemStore, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: Data] = [:]
    private func k(_ g: String, _ a: String) -> String { "\(g)::\(a)" }

    func set(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        lock.withLock { storage[k(accessGroup, account)] = data }
    }
    func add(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        try lock.withLock {
            let key = k(accessGroup, account)
            if storage[key] != nil { throw SecurityBridgeError.duplicate }
            storage[key] = data
        }
    }
    func get(account: String, accessGroup: String) async throws -> Data? {
        lock.withLock { storage[k(accessGroup, account)] }
    }
    func remove(account: String, accessGroup: String) throws {
        lock.withLock { _ = storage.removeValue(forKey: k(accessGroup, account)) }
    }
    func listAccounts(prefix: String, accessGroup: String) throws -> [String] {
        let p = "\(accessGroup)::\(prefix)"
        let gp = "\(accessGroup)::"
        return lock.withLock { storage.keys.filter { $0.hasPrefix(p) }.map { String($0.dropFirst(gp.count)) } }
    }
}

private final class VMStubURLProtocol: URLProtocol, @unchecked Sendable {
    typealias Handler = @Sendable (URLRequest, Data) -> (Int, Data)
    private static let handlers = OSAllocatedUnfairLock<[String: Handler]>(initialState: [:])

    static func register(host: String, handler: @escaping Handler) { handlers.withLock { $0[host] = handler } }
    static func unregister(host: String) { handlers.withLock { _ = $0.removeValue(forKey: host) } }
    static func makeConfig() -> URLSessionConfiguration {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [VMStubURLProtocol.self]
        return cfg
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url, let host = url.host,
              let handler = Self.handlers.withLock({ $0[host] }) else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotFindHost))
            return
        }
        var body = request.httpBody ?? Data()
        if body.isEmpty, let stream = request.httpBodyStream {
            stream.open()
            var buf = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let n = stream.read(&buf, maxLength: buf.count)
                if n > 0 { body.append(contentsOf: buf[0..<n]) } else { break }
            }
            stream.close()
        }
        let (status, data) = handler(request, body)
        let resp = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

private final class VMTestHarness: @unchecked Sendable {
    let rootDir: URL
    let host: String
    let email = "vm@example.com"
    let password = "vm-master-password"
    let accountID = "acct-vm"
    let session: VaultSession
    private let userKey: SymmetricCryptoKey
    private let protectedUserKey: EncString
    private let lock = NSLock()
    private var ciphers: [String: CipherResponse] = [:]
    private var folders: [String: FolderResponse] = [:]

    init() throws {
        self.rootDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-vm-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: rootDir, withIntermediateDirectories: true)
        self.host = "vm-\(UUID().uuidString.prefix(8)).example.test"
        self.userKey = try SymmetricCryptoKey.random()

        var masterKey = try KDF.deriveMasterKey(password: password, email: email, parameters: .pbkdf2(iterations: 10_000))
        defer { masterKey.erase() }
        let stretched = KeyStretch.stretchMasterKey(masterKey)
        defer { stretched.erase() }
        self.protectedUserKey = try SymmetricCrypto.encrypt(
            try userKey.withLiveCombinedBytes { Data($0) },
            using: stretched
        )

        let store = try VaultFileStore(rootDirectory: rootDir)
        let kc = VMKeychainStore()
        let keychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.vm", service: "dev.openvault.test.vm"),
            itemStore: kc
        )
        self.session = VaultSession(
            fileStore: store,
            keyring: VaultKeyring(),
            keychain: keychain,
            sessionTokenStore: KeychainSessionTokenStore(keychain: keychain),
            identityPublisher: NoopCredentialIdentityPublisher(),
            configuration: VaultSessionConfiguration(
                urlSessionConfiguration: VMStubURLProtocol.makeConfig(),
                enableAutomaticBackgroundSync: false
            )
        )

        VMStubURLProtocol.register(host: host) { [self] req, body in
            self.handle(req, body)
        }
    }

    deinit {
        userKey.erase()
        VMStubURLProtocol.unregister(host: host)
        try? FileManager.default.removeItem(at: rootDir)
    }

    private func handle(_ request: URLRequest, _ body: Data) -> (Int, Data) {
        let method = request.httpMethod ?? "GET"
        let path = request.url?.path ?? ""
        let encoder = BitwardenJSON.encoder()
        let decoder = BitwardenJSON.decoder()
        let now = Date()

        switch (method, path) {
        case ("POST", "/identity/accounts/prelogin"):
            return (200, Data(#"{"Kdf":0,"KdfIterations":10000}"#.utf8))
        case ("POST", "/identity/connect/token"):
            let payload: [String: Any] = [
                "access_token": "tok-vm",
                "refresh_token": "rt-vm",
                "expires_in": 3600,
                "token_type": "Bearer",
                "Key": protectedUserKey.stringValue,
                "Kdf": 0,
                "KdfIterations": 10_000
            ]
            return (200, (try? JSONSerialization.data(withJSONObject: payload)) ?? Data())
        case ("GET", "/api/accounts/profile"):
            return (200, Data(#"{"Id":"\#(accountID)","Email":"\#(email)","Key":"\#(protectedUserKey.stringValue)"}"#.utf8))
        case ("GET", "/api/accounts/revision-date"):
            return (200, Data("\"\(BitwardenJSON.formatISO8601Date(now))\"".utf8))
        case ("GET", "/api/sync"):
            let (cs, fs) = lock.withLock { (Array(ciphers.values), Array(folders.values)) }
            let csStr = (try? encoder.encode(cs)).flatMap { String(data: $0, encoding: .utf8) } ?? "[]"
            let fsStr = (try? encoder.encode(fs)).flatMap { String(data: $0, encoding: .utf8) } ?? "[]"
            let json = """
            {"Profile":{"Id":"\(accountID)","Email":"\(email)","Key":"\(protectedUserKey.stringValue)"},"Folders":\(fsStr),"Ciphers":\(csStr),"Sends":[]}
            """
            return (200, Data(json.utf8))
        case ("POST", "/api/ciphers"):
            guard let req = try? decoder.decode(CipherRequest.self, from: body) else { return (400, Data()) }
            let created = CipherResponse(
                id: "c-\(UUID().uuidString.prefix(8))", folderId: req.folderId, type: req.type,
                name: req.name, notes: req.notes, favorite: req.favorite, reprompt: req.reprompt,
                login: req.login, card: req.card, identity: req.identity, secureNote: req.secureNote,
                sshKey: req.sshKey, fields: req.fields, passwordHistory: req.passwordHistory,
                key: req.key, revisionDate: now, creationDate: now
            )
            lock.withLock { ciphers[created.id] = created }
            return (200, (try? encoder.encode(created)) ?? Data())
        case ("PUT", let p) where p.hasPrefix("/api/ciphers/"):
            let id = String(p.dropFirst("/api/ciphers/".count))
            guard let req = try? decoder.decode(CipherRequest.self, from: body) else { return (400, Data()) }
            let updated = CipherResponse(
                id: id, folderId: req.folderId, type: req.type, name: req.name, notes: req.notes,
                favorite: req.favorite, reprompt: req.reprompt, login: req.login, card: req.card,
                identity: req.identity, secureNote: req.secureNote, sshKey: req.sshKey, fields: req.fields,
                passwordHistory: req.passwordHistory, key: req.key, revisionDate: now, creationDate: now
            )
            lock.withLock { ciphers[id] = updated }
            return (200, (try? encoder.encode(updated)) ?? Data())
        case ("POST", "/api/folders"):
            guard let req = try? decoder.decode(FolderRequest.self, from: body) else { return (400, Data()) }
            let created = FolderResponse(id: "f-\(UUID().uuidString.prefix(8))", name: req.name, revisionDate: now)
            lock.withLock { folders[created.id] = created }
            return (200, (try? encoder.encode(created)) ?? Data())
        default:
            return (404, Data())
        }
    }
}

// MARK: - ViewModel End-to-End Tests

@Suite("VaultUI ViewModels Integration")
@MainActor
struct VaultViewModelsIntegrationTests {
    @Test("LoginViewModel -> VaultStore -> ItemEditViewModel -> VaultListViewModel -> ItemDetailViewModel -> CodesViewModel -> UnlockViewModel")
    func endToEndViewModelFlow() async throws {
        let harness = try VMTestHarness()
        let store = VaultStore(session: harness.session)
        await store.bootstrap()
        #expect(store.phase == .signedOut)

        // 1. LoginViewModel signs in cleanly and wipes password field
        let loginVM = LoginViewModel(session: harness.session)
        loginVM.serverURL = "https://\(harness.host)"
        loginVM.email = harness.email
        loginVM.password = harness.password
        let signedIn = await loginVM.submit()
        guard case .authenticated(let account) = signedIn else {
            Issue.record("Expected authenticated login outcome")
            return
        }
        #expect(account.id == harness.accountID)
        #expect(loginVM.password.isEmpty)

        await store.refreshAll()
        #expect(store.phase.isUnlocked == true)
        let genAfterSignIn = store.contentGeneration

        // 2. ItemEditViewModel edits PlaintextCipher directly with Equatable dirty detection
        let editVM = ItemEditViewModel(session: harness.session, type: .login)
        #expect(editVM.hasUnsavedChanges == false)
        #expect(editVM.validationError == .emptyName)
        editVM.name = "Work GitLab"
        editVM.loginUsername = "dev@company.com"
        editVM.loginPassword = "very-strong-password-123"
        editVM.loginTOTP = "JBSWY3DPEHPK3PXP"
        editVM.loginURIs = [EditableLoginURI(uri: "https://gitlab.company.com")]
        #expect(editVM.hasUnsavedChanges == true)
        #expect(editVM.isValid == true)

        let savedSummary = try await editVM.save()
        #expect(savedSummary.name == "Work GitLab")
        #expect(savedSummary.hasTOTP == true)

        // 3. VaultListViewModel filters synchronously in memory without reload() calls
        await store.refreshVaultProjections()
        let listVM = VaultListViewModel(store: store)
        #expect(listVM.items.count == 1)
        listVM.searchQuery = "gitlab"
        #expect(listVM.items.count == 1)
        listVM.searchQuery = "dev@company.com"
        #expect(listVM.items.count == 1)
        listVM.searchQuery = "nonexistent-xyz"
        #expect(listVM.items.isEmpty)

        // 4. ItemDetailViewModel loads PlaintextCipher directly and reads fallback summary from VaultStore
        let detailVM = ItemDetailViewModel(store: store)
        await detailVM.load(cipherID: savedSummary.id)
        #expect(detailVM.summaryFallback?.id == savedSummary.id)
        #expect(detailVM.cipher?.name == "Work GitLab")
        #expect(detailVM.cipher?.login?.password == "very-strong-password-123")
        #expect(detailVM.isRevealed(.password) == false)
        detailVM.toggleReveal(.password)
        #expect(detailVM.isRevealed(.password) == true)
        detailVM.hideAllSecrets()
        #expect(detailVM.isRevealed(.password) == false)

        // 5. CodesViewModel surfaces live TOTP entry using VaultStore summaries
        let codesVM = CodesViewModel(store: store)
        await codesVM.load()
        #expect(codesVM.entries.count == 1)
        #expect(codesVM.entries[0].snapshot.code.count == 6)

        // 6. Lock rotates contentGeneration; UnlockViewModel unlocks again
        await store.lock()
        #expect(store.phase.isUnlocked == false)
        #expect(store.contentGeneration != genAfterSignIn)

        let lockedAccount = try #require(store.activeAccount)
        let unlockVM = UnlockViewModel(session: harness.session, account: lockedAccount)
        unlockVM.password = harness.password
        let unlocked = await unlockVM.unlockWithPassword()
        #expect(unlocked?.isUnlocked == true)
        #expect(unlockVM.password.isEmpty)
        await store.refreshAll()
        #expect(store.phase.isUnlocked == true)
    }

    @Test("GeneratorViewModel, SettingsViewModel, and SessionTimeoutCoordinator enforce auto-lock")
    func generatorSettingsAndTimeoutCoordinator() async throws {
        let harness = try VMTestHarness()
        _ = try await harness.session.signIn(
            serverURL: "https://\(harness.host)",
            email: harness.email,
            masterPassword: harness.password
        )

        let store = VaultStore(session: harness.session)
        await store.bootstrap()
        #expect(store.isUnlocked == true)

        let generatorVM = GeneratorViewModel(session: harness.session)
        generatorVM.generate()
        #expect(!generatorVM.generatedValue.isEmpty)

        let clockState = OSAllocatedUnfairLock<ContinuousClock.Instant>(initialState: .now)
        let settingsVM = SettingsViewModel(store: store, preferences: InMemoryPreferencesStore())
        settingsVM.autoLockPolicy = .minutes(5)

        let timeout = SessionTimeoutCoordinator(
            store: store,
            settingsModel: settingsVM,
            now: { clockState.withLock { $0 } }
        )
        timeout.recordUserActivity()

        // 4 minutes elapsed -> still unlocked
        clockState.withLock { $0 = $0.advanced(by: .seconds(240)) }
        await timeout.evaluateIdleTimeout()
        #expect(store.isUnlocked == true)

        // 6 minutes elapsed -> locked automatically
        clockState.withLock { $0 = $0.advanced(by: .seconds(120)) }
        await timeout.evaluateIdleTimeout()
        #expect(store.isUnlocked == false)
    }

    @Test("SettingsViewModel persists non-minute AutoLockPolicy, publishes AutoFill provider policy, and shares custom endpoints with LoginViewModel")
    func settingsPersistsPoliciesProviderFlagsAndCustomEndpoints() async throws {
        let harness = try VMTestHarness()
        _ = try await harness.session.signIn(
            serverURL: "https://\(harness.host)",
            email: harness.email,
            masterPassword: harness.password
        )

        let store = VaultStore(session: harness.session)
        await store.bootstrap()

        let suiteName = "dev.moooyo.openvault.test.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let preferences = UserDefaultsPreferencesStore(defaults: defaults)

        let settingsVM = SettingsViewModel(store: store, preferences: preferences)
        // Initial publish sets default AutoFill provider policy & clipboard timeout
        #expect(OpenVaultConstants.Preference.shouldCopyCodeAfterFill(in: defaults) == true)
        #expect(OpenVaultConstants.Preference.isConditionalPasskeyUpgradeEnabled(in: defaults) == true)
        #expect(OpenVaultConstants.Preference.clipboardLifetime(in: defaults) == 30)

        // Toggle AutoFill policies and clipboard lifetime -> reflected immediately in shared defaults
        settingsVM.copyCodeAfterFill = false
        settingsVM.autoFillConditionalPasskeyUpgrade = false
        settingsVM.clipboardLifetime = .twoMinutes
        #expect(OpenVaultConstants.Preference.shouldCopyCodeAfterFill(in: defaults) == false)
        #expect(OpenVaultConstants.Preference.isConditionalPasskeyUpgradeEnabled(in: defaults) == false)
        #expect(OpenVaultConstants.Preference.clipboardLifetime(in: defaults) == 120)

        // Non-minute AutoLockPolicy persists losslessly through CorePolicySnapshot
        for preset in [AutoLockPolicy.immediately, .onSleep, .onScreenLock, .onSystemIdle(15), .onRestart, .never] {
            _ = try await harness.session.updatePolicy(CorePolicyPatch(autoLockPolicy: preset))
            let reloaded = SettingsViewModel(store: store, preferences: preferences)
            await reloaded.loadFromCore()
            #expect(reloaded.autoLockPolicy == preset)
        }

        // Custom Identity / API URL persisted in Settings is resolved by LoginViewModel
        settingsVM.customIdentityURL = "https://id.example.com"
        settingsVM.customAPIURL = "https://api.example.com"
        let loginVM = LoginViewModel(session: harness.session, preferences: preferences)
        #expect(loginVM.homelab.resolvedIdentityURL(fallbackPreferences: preferences) == "https://id.example.com")
        #expect(loginVM.homelab.resolvedAPIURL(fallbackPreferences: preferences) == "https://api.example.com")

        // SessionTimeoutCoordinator honors .onScreenLock and .onSystemIdle
        settingsVM.lockOnSleepOrScreenLock = false
        settingsVM.autoLockPolicy = .onScreenLock
        let idleSeconds = OSAllocatedUnfairLock<TimeInterval>(initialState: 0)
        let coordinator = SessionTimeoutCoordinator(
            store: store,
            settingsModel: settingsVM,
            systemIdleSeconds: { idleSeconds.withLock { $0 } }
        )
        await coordinator.handleSystemEvent(.screenLock)
        #expect(store.isUnlocked == false)

        _ = try await harness.session.unlockWithPassword(harness.password, accountID: harness.accountID)
        await store.refreshAll()
        #expect(store.isUnlocked == true)

        settingsVM.autoLockPolicy = .onSystemIdle(5)
        idleSeconds.withLock { $0 = 240 }
        await coordinator.evaluateIdleTimeout()
        #expect(store.isUnlocked == true)

        idleSeconds.withLock { $0 = 301 }
        await coordinator.evaluateIdleTimeout()
        #expect(store.isUnlocked == false)
    }

    @Test("WorkspaceCommandCoordinator forwards verified reprompt password to edit draft without double prompt")
    func commandCoordinatorForwardsRepromptPasswordToEdit() async throws {
        let harness = try VMTestHarness()
        _ = try await harness.session.signIn(
            serverURL: "https://\(harness.host)",
            email: harness.email,
            masterPassword: harness.password
        )
        let store = VaultStore(session: harness.session)
        await store.bootstrap()

        let created = try await harness.session.createCipher(
            PlaintextCipher(
                type: .login,
                name: "Protected Bank",
                reprompt: 1,
                login: PlaintextLogin(username: "alice", password: "bank-secret")
            )
        )
        await store.refreshVaultProjections()

        let coordinator = WorkspaceCommandCoordinator(store: store)
        var capturedDraft: PlaintextCipher?
        var capturedPassword: String?
        coordinator.onOpenEditDraft = { draft, password in
            capturedDraft = draft
            capturedPassword = password
        }

        try await coordinator.performPendingRepromptAction(
            .editCipher(cipherID: created.id),
            password: harness.password
        )
        #expect(capturedDraft?.id == created.id)
        #expect(capturedPassword == harness.password)

        let editVM = ItemEditViewModel(
            session: harness.session,
            existing: try #require(capturedDraft),
            repromptPassword: capturedPassword
        )
        #expect(editVM.requiresRepromptForSave == false)
    }
}
