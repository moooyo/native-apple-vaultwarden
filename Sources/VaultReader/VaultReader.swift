import Foundation
import VaultCrypto
import VaultFido2
import VaultGenerators
import VaultKeyring
import VaultProtocol
import VaultSecurityBridge
import VaultStorage

/// Least-privilege, read-only AutoFill facade designed for the strict iOS/macOS
/// AutoFill credential provider extension memory budget (<120 MB).
///
/// Architectural guarantees:
/// - Opens and queries `VaultDatabase` strictly read-only (never takes SQLite write locks).
/// - Validates `LockFreeAutoFillLease` on unlock (before and after biometrics) and before every
///   credential operation without any background timer or App Group `flock`.
/// - Performs O(1) blind-indexed discovery across arbitrarily large vaults (zero 200-item cap).
/// - Decrypts only display metadata during listing and search; passwords, TOTP seeds, and FIDO2
///   private keys are decrypted strictly just-in-time for a single chosen credential.
/// - Merges un-drained `PasskeyRegistrationHandoff` entries into discovery, search, direct
///   assertion, and complete `excludeCredentials` checks.
public actor VaultReader {
    static let searchBatchSize = 200
    static let maximumSearchLimit = 500
    static let recentLookupLimit = 100

    let database: VaultDatabase
    let keyring: VaultKeyring
    private let keychain: KeychainBridge
    let lease: LockFreeAutoFillLease
    let passkeyHandoff: PasskeyRegistrationHandoff
    let passwordSaveHandoff: PasswordSaveHandoff?

    private var unlockedLease: AutoFillLeaseRecord?

    /// Creates a `VaultReader` over an existing (ideally `.readOnly`) `VaultDatabase`.
    public init(
        database: VaultDatabase,
        keyring: VaultKeyring = VaultKeyring(),
        keychain: KeychainBridge,
        lease: LockFreeAutoFillLease,
        passkeyHandoff: PasskeyRegistrationHandoff,
        passwordSaveHandoff: PasswordSaveHandoff? = nil
    ) {
        self.database = database
        self.keyring = keyring
        self.keychain = keychain
        self.lease = lease
        self.passkeyHandoff = passkeyHandoff
        self.passwordSaveHandoff = passwordSaveHandoff
    }

    /// Opens the SQLCipher database at `databaseURL` strictly in `.readOnly` mode and
    /// initializes a `VaultReader` around it.
    public init(
        databaseURL: URL,
        passphrase: Data,
        keyring: VaultKeyring = VaultKeyring(),
        keychain: KeychainBridge,
        lease: LockFreeAutoFillLease,
        passkeyHandoff: PasskeyRegistrationHandoff,
        passwordSaveHandoff: PasswordSaveHandoff? = nil
    ) throws {
        let db: VaultDatabase
        do {
            db = try VaultDatabase(databaseURL: databaseURL, passphrase: passphrase, mode: .readOnly)
        } catch {
            throw Self.mapStorageError(error)
        }
        self.init(
            database: db,
            keyring: keyring,
            keychain: keychain,
            lease: lease,
            passkeyHandoff: passkeyHandoff,
            passwordSaveHandoff: passwordSaveHandoff
        )
    }

    /// Account identifier of the currently unlocked session, if any.
    public var activeAccountID: String? {
        unlockedLease?.accountID
    }

    /// Returns `true` when an account session is unlocked in both `VaultReader` and `VaultKeyring`.
    public var isUnlocked: Bool {
        get async {
            guard let activeLease = unlockedLease else { return false }
            return await keyring.isUnlocked(accountID: activeLease.accountID)
        }
    }

    // MARK: - Unlock & Lock-Free Lease Validation

    /// Validates the active cross-process AutoFill lease, unwraps the account's `UserKey` via
    /// biometrics, re-validates the lease to close cross-process account-switch/lock races,
    /// unlocks `VaultKeyring`, and installs any enabled organization keys from the read-only DB.
    ///
    /// - Parameter reason: Localized biometric prompt reason shown to the user.
    /// - Returns: The unlocked account identifier.
    @discardableResult
    public func unlockWithBiometrics(reason: String) async throws -> String {
        let initialLease = try await validateLeaseOrFail(expectedAccountID: nil, expectedSessionID: nil)

        let userKey: SymmetricCryptoKey
        do {
            userKey = try await keychain.unlockWithBiometrics(
                reason: reason,
                accountID: initialLease.accountID
            )
        } catch let bridgeError as SecurityBridgeError {
            throw Self.mapBiometricError(bridgeError)
        } catch {
            throw VaultReaderError.biometricUnavailable
        }
        defer { userKey.erase() }

        // Re-validate lease after the interactive biometric prompt to fence against
        // cross-process lock, sign-out, expiry, or account switch during user interaction.
        let confirmedLease = try await validateLeaseOrFail(
            expectedAccountID: initialLease.accountID,
            expectedSessionID: initialLease.sessionID
        )

        let accountRow: AccountRow?
        let organizationRows: [OrganizationRow]
        do {
            accountRow = try await database.account(id: confirmedLease.accountID)
            organizationRows = try await database.organizations(accountID: confirmedLease.accountID)
        } catch {
            throw Self.mapStorageError(error)
        }

        await keyring.lockAll()
        unlockedLease = nil

        do {
            _ = try await keyring.unlock(
                accountID: confirmedLease.accountID,
                userKey: userKey
            )
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }

        await installOrganizationKeysBestEffort(
            accountID: confirmedLease.accountID,
            accountRow: accountRow,
            organizationRows: organizationRows
        )

        unlockedLease = confirmedLease
        return confirmedLease.accountID
    }

    /// Immediately wipes all in-memory key material in `VaultKeyring` and clears active session state.
    public func lock() async {
        unlockedLease = nil
        await keyring.lockAll()
    }

    // MARK: - Internal Session & Lease Helpers

    private func validateLeaseOrFail(
        expectedAccountID: String?,
        expectedSessionID: UUID?
    ) async throws -> AutoFillLeaseRecord {
        let validation: LockFreeAutoFillLease.ValidationResult
        do {
            validation = try await lease.validate(
                expectedAccountID: expectedAccountID,
                expectedSessionID: expectedSessionID
            )
        } catch {
            await lock()
            throw VaultReaderError.leaseRevoked
        }

        guard case .valid(let record) = validation else {
            await lock()
            throw VaultReaderError.leaseRevoked
        }
        return record
    }

    func requireActiveSession() async throws -> AutoFillLeaseRecord {
        guard let activeLease = unlockedLease else {
            throw VaultReaderError.locked
        }
        guard await keyring.isUnlocked(accountID: activeLease.accountID) else {
            unlockedLease = nil
            throw VaultReaderError.locked
        }
        return try await validateLeaseOrFail(
            expectedAccountID: activeLease.accountID,
            expectedSessionID: activeLease.sessionID
        )
    }

    private func installOrganizationKeysBestEffort(
        accountID: String,
        accountRow: AccountRow?,
        organizationRows: [OrganizationRow]
    ) async {
        let protectedPrivateKey: EncString? = accountRow?.encPrivateKey.flatMap {
            try? EncString(parsing: $0)
        }
        var protectedOrgKeys: [String: EncString] = [:]
        for org in organizationRows where org.enabled {
            if let rawKey = org.encOrgKey, let enc = try? EncString(parsing: rawKey) {
                protectedOrgKeys[org.id] = enc
            }
        }

        guard protectedPrivateKey != nil || !protectedOrgKeys.isEmpty else {
            return
        }

        do {
            try await keyring.installOrganizationKeys(
                accountID: accountID,
                protectedPrivateKey: protectedPrivateKey,
                protectedOrgKeys: protectedOrgKeys,
                replaceExisting: true
            )
        } catch {
            // Fall back to installing private key first and then each organization key individually
            // so a single malformed organization key never blocks valid organizations.
            if let protectedPrivateKey {
                try? await keyring.installOrganizationKeys(
                    accountID: accountID,
                    protectedPrivateKey: protectedPrivateKey,
                    protectedOrgKeys: [:],
                    replaceExisting: true
                )
            }
            for (orgID, encKey) in protectedOrgKeys {
                try? await keyring.installOrganizationKeys(
                    accountID: accountID,
                    protectedPrivateKey: nil,
                    protectedOrgKeys: [orgID: encKey],
                    replaceExisting: false
                )
            }
        }
    }
}
