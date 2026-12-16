import Foundation
import VaultBase
import VaultCore

/// Composes the V9 GRDB + direct-network AutoFill runtime inside `OpenVaultAutoFill.appex`.
///
/// - **Reads**: local GRDB `item_index` + O(1) single-row cipher reads.
/// - **Interactive writes**: direct Vaultwarden REST API commits + atomic GRDB `ciphers` & `item_index` updates.
/// - **Headless Safari callbacks**: minimal write-only X25519 `HeadlessEventQueue` in GRDB `headless_events`.
/// - Explicit `lock()` / `closeConnection()` on completion, disappearance, or memory warning (`0xdead10cc` safety).
actor AutoFillExtensionEnvironment {
    private var engine: AutoFillEngine?
    private var sharedDatabase: VaultDatabase?

    private nonisolated func sharedKeychain() -> KeychainStore {
        KeychainStore(
            configuration: .dataProtection(
                accessGroup: OpenVaultConstants.keychainAccessGroup,
                service: OpenVaultConstants.keychainService
            )
        )
    }

    private nonisolated func sharedGroupURL() throws -> URL {
        guard let groupURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: OpenVaultConstants.appGroupID
        ) else {
            throw AutoFillError.noAccount
        }
        return groupURL
    }

    func makeDatabase() throws -> VaultDatabase {
        if let sharedDatabase { return sharedDatabase }
        let db = VaultDatabase(directoryURL: try sharedGroupURL())
        self.sharedDatabase = db
        return db
    }

    /// Creates an isolated GRDB handle + `HeadlessEventQueue` for headless background callbacks
    /// (`ASCredentialUpdater.report*`) so closing its connection never disrupts an active interactive picker.
    func makeIsolatedHeadlessQueue() throws -> (database: VaultDatabase, queue: HeadlessEventQueue) {
        let isolatedDB = VaultDatabase(directoryURL: try sharedGroupURL())
        let queue = HeadlessEventQueue(keychain: sharedKeychain(), database: isolatedDB)
        return (isolatedDB, queue)
    }

    func makeEngine() throws -> AutoFillEngine {
        if let engine { return engine }
        let db = try makeDatabase()
        let keychain = sharedKeychain()
        #if os(macOS)
        let deviceType = DeviceMetadata.DeviceType.macOSDesktop
        #else
        let deviceType = DeviceMetadata.DeviceType.iOS
        #endif
        let created = AutoFillEngine(
            database: db,
            keychain: keychain,
            device: DeviceMetadata(
                type: deviceType,
                identifier: OpenVaultConstants.persistentDeviceIdentifier(),
                name: "OpenVault AutoFill"
            )
        )
        self.engine = created
        return created
    }

    func ensureUnlocked(reason: String) async throws -> AutoFillEngine {
        let current = try makeEngine()
        if !(await current.isUnlocked) {
            try await current.unlockWithBiometrics(reason: reason)
        }
        guard self.engine === current else {
            await current.lock()
            throw CancellationError()
        }
        return current
    }

    func handleMemoryWarning() async {
        if let engine {
            await engine.handleMemoryWarning()
        } else if let sharedDatabase {
            await sharedDatabase.closeConnection()
        }
    }

    func lockAndReset() async {
        let existing = self.engine
        self.engine = nil
        if let existing {
            await existing.lock()
        }
        if let sharedDatabase {
            await sharedDatabase.closeConnection()
        }
    }
}
