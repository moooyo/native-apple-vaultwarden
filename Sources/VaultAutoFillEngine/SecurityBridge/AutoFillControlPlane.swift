import CryptoKit
import Foundation

/// Shared ABA session, kernel boot-session (`kern.bootsessionuuid`), and sleep-advancing
/// monotonic uptime fence used by both `LockFreeAutoFillLease` and
/// `ConditionalPasskeyUpgradeTicketStore` across the AutoFill control plane.
public struct MonotonicSessionFence: Codable, Sendable, Equatable {
    public enum Status: Sendable, Equatable {
        case valid
        case accountMismatch
        case sessionMismatch
        case bootSessionChanged
        case expired
    }

    public let accountID: String
    public let sessionID: UUID
    public let bootSessionID: String
    public let issuedAtMonotonicUptime: TimeInterval
    public let expiresAtMonotonicUptime: TimeInterval?

    public init(
        accountID: String,
        sessionID: UUID,
        bootSessionID: String,
        issuedAtMonotonicUptime: TimeInterval,
        expiresAtMonotonicUptime: TimeInterval?
    ) {
        self.accountID = accountID
        self.sessionID = sessionID
        self.bootSessionID = bootSessionID
        self.issuedAtMonotonicUptime = issuedAtMonotonicUptime
        self.expiresAtMonotonicUptime = expiresAtMonotonicUptime
    }

    /// Evaluates identity and monotonic/boot-session liveness.
    /// When `enforceBootAndUptime` is `false` (unbounded `.independentBiometric` leases),
    /// boot-session and uptime checks are skipped unless `expiresAtMonotonicUptime` is set.
    public func evaluate(
        expectedAccountID: String? = nil,
        expectedSessionID: UUID? = nil,
        currentBootSessionID: String,
        nowMonotonicUptime: TimeInterval,
        enforceBootAndUptime: Bool = true
    ) -> Status {
        if let expectedAccountID, accountID != expectedAccountID {
            return .accountMismatch
        }
        if let expectedSessionID, sessionID != expectedSessionID {
            return .sessionMismatch
        }

        if enforceBootAndUptime || expiresAtMonotonicUptime != nil {
            guard !currentBootSessionID.isEmpty, bootSessionID == currentBootSessionID else {
                return .bootSessionChanged
            }
            if nowMonotonicUptime < issuedAtMonotonicUptime {
                return .expired
            }
            if let expiresAt = expiresAtMonotonicUptime, nowMonotonicUptime >= expiresAt {
                return .expired
            }
        }
        return .valid
    }
}

/// Monotonic per-account anti-rollback watermark store for immutable `.ovsnap` AutoFill
/// snapshots. Backed by shared Data Protection Keychain (`KeychainBridge`) in production
/// (using isolated per-account key `openvault.autofill-snapshot.watermark.v2|<accountTag>`)
/// or an in-memory map for isolated unit tests.
///
/// Guarantees that deleting `<AppGroup>/snapshots/<accountTag>/snapshot.ovsnap` or replacing it
/// with an older authentic snapshot file can never reset the generation counter or trick
/// `AutoFillSnapshotStore.openSnapshot` into accepting a rolled-back snapshot.
public actor SnapshotGenerationWatermarkStore {
    public static let keyPrefix = "openvault.autofill-snapshot.watermark.v2|"

    private struct StoredWatermark: Codable, Sendable {
        static let currentVersion = 2
        let version: Int
        let minimumGeneration: UInt64
    }

    private let keychain: KeychainBridge?
    private var inMemoryWatermarks: [String: UInt64] = [:]

    /// Creates a durable Keychain-backed watermark store shared across host Core and AutoFill.
    public init(keychain: KeychainBridge) {
        self.keychain = keychain
    }

    /// Creates an in-memory watermark store for unit tests and isolated fixtures.
    public init() {
        self.keychain = nil
    }

    /// Deterministic Keychain generic-password account key for `accountID`'s anti-rollback watermark.
    public static func keychainAccount(for accountID: String) -> String {
        let digest = SHA256.hash(data: Data("OpenVault.AutoFillSnapshot.AccountTag.v1:\(accountID)".utf8))
        let tagHex = digest.prefix(16).map { String(format: "%02x", $0) }.joined()
        return "\(keyPrefix)\(tagHex)"
    }

    /// Returns the highest published snapshot generation recorded for `accountID`, or `0` if no
    /// watermark has ever been persisted.
    ///
    /// Fails closed by propagating all non-`.notFound` Keychain errors and throwing on corrupt
    /// payloads so rollback enforcement can never silently degrade to `0` on a cold AutoFill extension.
    public func minimumGeneration(for accountID: String) async throws -> UInt64 {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let cached = inMemoryWatermarks[accountID] ?? 0
        guard let keychain else { return cached }

        let key = Self.keychainAccount(for: accountID)
        let raw: Data?
        do {
            raw = try await keychain.getSecret(account: key)
        } catch SecurityBridgeError.notFound {
            return cached
        }
        guard let raw else {
            return cached
        }
        guard let decoded = Self.decode(raw) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let best = max(decoded.minimumGeneration, cached)
        inMemoryWatermarks[accountID] = best
        return best
    }

    /// Authoritatively reads Keychain and monotonically advances the minimum accepted snapshot
    /// generation for `accountID` to `max(storedKeychain, inMemory, generation)`.
    public func advanceMinimumGeneration(_ generation: UInt64, for accountID: String) async throws {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        if let keychain {
            let key = Self.keychainAccount(for: accountID)
            let storedExisting: UInt64
            do {
                if let raw = try await keychain.getSecret(account: key) {
                    guard let decoded = Self.decode(raw) else {
                        throw SecurityBridgeError.invalidHandoffEnvelope
                    }
                    storedExisting = decoded.minimumGeneration
                } else {
                    storedExisting = 0
                }
            } catch SecurityBridgeError.notFound {
                storedExisting = 0
            }

            let existing = max(storedExisting, inMemoryWatermarks[accountID] ?? 0)
            let target = max(existing, generation)
            if target > storedExisting || (storedExisting == 0 && target > 0) {
                let record = StoredWatermark(
                    version: StoredWatermark.currentVersion,
                    minimumGeneration: target
                )
                let encoded = try JSONEncoder().encode(record)
                try await keychain.setSecret(encoded, account: key, biometryGated: false)
            }
            inMemoryWatermarks[accountID] = target
            return
        }

        let existing = inMemoryWatermarks[accountID] ?? 0
        inMemoryWatermarks[accountID] = max(existing, generation)
    }

    /// Clears the recorded anti-rollback watermark for `accountID` (called on sign-out / account removal).
    public func clear(accountID: String) async {
        guard !accountID.isEmpty else { return }
        inMemoryWatermarks.removeValue(forKey: accountID)
        if let keychain {
            try? await keychain.removeSecret(account: Self.keychainAccount(for: accountID))
        }
    }

    private static func decode(_ data: Data) -> StoredWatermark? {
        guard let record = try? JSONDecoder().decode(StoredWatermark.self, from: data),
              record.version == StoredWatermark.currentVersion else {
            return nil
        }
        return record
    }
}
