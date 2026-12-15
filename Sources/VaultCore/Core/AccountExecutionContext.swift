import Darwin
import Foundation
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives

/// Cached decrypted folder, organization, and collection metadata per unlocked account.
struct SnapshotMetadataCache: Sendable {
    let folders: [FolderSummary]
    let organizations: [OrganizationSummary]
    let collections: [CollectionSummary]
}

/// Shared stateless security & cryptographic utility helpers used across `VaultCore` services
/// without coupling domain services back to `VaultHub` (`VaultContainer`).
enum VaultCoreHelpers {
    /// Creates an owner-only (`0o600`), non-symlink temporary file (`O_EXCL | O_NOFOLLOW | O_CLOEXEC`)
    /// with `NSFileProtectionComplete` on iOS.
    static func createPrivateAttachmentTempFile(prefix: String) throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString.lowercased()).tmp", isDirectory: false)
        let fd = Darwin.open(
            url.path,
            O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            0o600
        )
        guard fd >= 0 else {
            throw VaultCoreError.storage("Unable to create temporary file for attachment processing.")
        }
        _ = Darwin.close(fd)
        #if os(iOS)
        do {
            try FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: url.path)
        } catch {
            try? FileManager.default.removeItem(at: url)
            throw VaultCoreError.storage("Could not protect the temporary encrypted file.")
        }
        #endif
        return url
    }

    /// Validates and builds `KdfParameters` from raw Bitwarden wire integers.
    static func makeKdfParameters(
        kdfTypeRaw: Int,
        iterations: Int,
        memory: Int?,
        parallelism: Int?
    ) throws -> KdfParameters {
        guard let kdfType = KdfType(rawValue: kdfTypeRaw) else {
            throw VaultCoreError.crypto("Unsupported KDF type \(kdfTypeRaw).")
        }
        let parameters: KdfParameters
        switch kdfType {
        case .pbkdf2:
            parameters = .pbkdf2(iterations: iterations)
        case .argon2id:
            guard let memory, let parallelism else {
                throw VaultCoreError.crypto("Missing Argon2id memory or parallelism parameters.")
            }
            parameters = .argon2id(
                iterations: iterations,
                memoryMiB: memory,
                parallelism: parallelism
            )
        }
        do {
            try KDF.validate(parameters)
        } catch {
            throw VaultCoreError.crypto("Invalid KDF parameters: \(error)")
        }
        return parameters
    }

    /// Extracts the `sub` claim from a JWT access token without verifying its signature
    /// (used strictly as a fallback when `/api/accounts/profile` returns 404).
    static func extractJWTSubject(from token: String) -> String? {
        let parts = token.split(separator: ".")
        guard parts.count >= 2,
              let payloadData = Base64URL.decode(String(parts[1])),
              let json = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any],
              let sub = json["sub"] as? String,
              !sub.isEmpty else {
            return nil
        }
        return sub
    }
}

/// Global coordinator serializing `CorePolicySnapshot` mutations and provider policy publication,
/// decoupled from per-account `AccountRuntime.networkConfigGate`.
final class CorePolicyCoordinator: Sendable {
    private let gate = VaultMutationCoordinator()

    func run<T: Sendable>(_ operation: @Sendable () async throws -> T) async throws -> T {
        try await gate.run(operation)
    }
}

/// Scoped per-account execution context passed from `VaultHub` to extracted domain services
/// (`SendService`, `TwoFactorService`, `TransferService`, `DeviceApprovalService`), replacing
/// ad-hoc multi-closure parameter lists with one cohesive, lease-fenced capability bundle.
struct AccountExecutionContext: Sendable {
    let accountID: String
    let lease: AccountSessionLease
    let runtime: AccountRuntime
    private let resolveAPIClient: @Sendable () async throws -> BitwardenAPIClient
    private let resolveAccountRow: @Sendable () async throws -> AccountRow
    private let verifyUnlockedHandler: @Sendable () async throws -> Void

    init(
        accountID: String,
        lease: AccountSessionLease,
        runtime: AccountRuntime,
        resolveAPIClient: @escaping @Sendable () async throws -> BitwardenAPIClient,
        resolveAccountRow: @escaping @Sendable () async throws -> AccountRow,
        verifyUnlocked: @escaping @Sendable () async throws -> Void
    ) {
        self.accountID = accountID
        self.lease = lease
        self.runtime = runtime
        self.resolveAPIClient = resolveAPIClient
        self.resolveAccountRow = resolveAccountRow
        self.verifyUnlockedHandler = verifyUnlocked
    }

    var localCommitGate: VaultMutationCoordinator { runtime.localCommitGate }
    var syncGate: VaultMutationCoordinator { runtime.syncGate }
    var importGate: VaultMutationCoordinator { runtime.importGate }
    var handoffDrainGate: VaultMutationCoordinator { runtime.handoffDrainGate }
    var networkConfigGate: VaultMutationCoordinator { runtime.networkConfigGate }

    func requireActiveLease() throws {
        guard runtime.sessionActor.matchesActiveLease(lease) else {
            throw VaultCoreError.locked
        }
    }

    func requireUnlocked() async throws {
        try await verifyUnlockedHandler()
    }

    func apiClient() async throws -> BitwardenAPIClient {
        try await resolveAPIClient()
    }

    func accountRow() async throws -> AccountRow {
        try await resolveAccountRow()
    }
}

/// Thin host delegate consumed by `TransferService` for vault folder/cipher commits and decryption.
protocol TransferHostDelegate: Sendable {
    func requireUnlocked(accountID: String) async throws
    func createFolder(accountID: String, name: String) async throws -> FolderSummary
    func commitImportedCiphers(
        accountID: String,
        drafts: [PlaintextCipher],
        expectedLease: AccountSessionLease?,
        refreshAfterCommit: Bool
    ) async throws -> [String]
    func postVaultMutationRefresh(
        accountID: String,
        changedCipherIDs: [String],
        mutatedCipherTypes: [CipherType]?,
        delta: CommittedCipherDelta?,
        skipIndexPatch: Bool,
        lease: AccountSessionLease?
    ) async
    func decryptSingleRow(accountID: String, row: CipherRow) async throws -> PlaintextCipher
}

/// Thin host delegate consumed by `SSHAgentController` for policy persistence, lease lookup,
/// and ephemeral re-lock callbacks.
protocol SSHAgentHostDelegate: Sendable {
    func applyCorePolicyPatch(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot
    func currentLeaseSync(for accountID: String) -> AccountSessionLease?
    func lock(accountID: String) async -> LockResult
}
