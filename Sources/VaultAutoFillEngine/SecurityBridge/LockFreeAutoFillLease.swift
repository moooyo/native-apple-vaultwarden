import CryptoKit
import Darwin
import Foundation
import VaultPrimitives

/// Sleep-advancing monotonic clock helper using Darwin `CLOCK_MONOTONIC_RAW`
/// (`mach_continuous_time`), preventing short security TTLs from freezing across device sleep.
public enum SystemMonotonicClock {
    public static func continuousSeconds() -> TimeInterval {
        #if canImport(Darwin)
        let nanos = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)
        if nanos > 0 {
            return TimeInterval(nanos) / 1_000_000_000.0
        }
        #endif
        return ProcessInfo.processInfo.systemUptime
    }
}

/// Controls how the AutoFill credential provider extension authorizes vault access.
public enum AutoFillAccessMode: String, Sendable, Codable, Equatable, Hashable {
    /// Extension can unlock independently using Secure Enclave biometrics even when
    /// the main app is suspended or terminated.
    case independentBiometric

    /// Extension requires an unexpired active session lease published by the main app
    /// within the current kernel boot session.
    case activeAppSession
}

/// Serializable AutoFill session lease persisted in shared Keychain (zero App Group file locks).
public struct AutoFillLeaseRecord: Sendable, Codable, Equatable {
    public let accountID: String
    public let sessionID: UUID
    public let bootSessionID: String
    public let issuedAtMonotonicUptime: TimeInterval
    public let expiresAtMonotonicUptime: TimeInterval?
    public let mode: AutoFillAccessMode

    public init(
        accountID: String,
        sessionID: UUID,
        bootSessionID: String,
        issuedAtMonotonicUptime: TimeInterval,
        expiresAtMonotonicUptime: TimeInterval?,
        mode: AutoFillAccessMode
    ) {
        self.accountID = accountID
        self.sessionID = sessionID
        self.bootSessionID = bootSessionID
        self.issuedAtMonotonicUptime = issuedAtMonotonicUptime
        self.expiresAtMonotonicUptime = expiresAtMonotonicUptime
        self.mode = mode
    }
}

/// Reads the Darwin kernel's per-boot session UUID (`kern.bootsessionuuid`).
public enum SystemBootSession {
    public static func currentID() -> String {
        var length = 0
        guard sysctlbyname("kern.bootsessionuuid", nil, &length, nil, 0) == 0, length > 0 else {
            return ""
        }
        var buffer = [CChar](repeating: 0, count: length)
        guard sysctlbyname("kern.bootsessionuuid", &buffer, &length, nil, 0) == 0 else {
            return ""
        }
        let utf8Bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(decoding: utf8Bytes, as: UTF8.self)
    }
}

/// Per-account Keychain payload persisted by `LockFreeAutoFillLease` (v3).
private struct StoredLeaseEntry: Sendable, Codable, Equatable {
    static let currentVersion = 3

    let version: Int
    let record: AutoFillLeaseRecord
}

/// Active-account pointer payload persisted at `openvault.autofill.active-account.v3`.
private struct ActiveAccountPointer: Sendable, Codable, Equatable {
    static let currentVersion = 3

    let version: Int
    let accountID: String
}

/// Race-free, lock-free cross-process multi-account AutoFill session lease backed by
/// independent per-account Keychain items (`openvault.autofill.lease.v3|<accountTag>`)
/// plus a dedicated active-account pointer (`openvault.autofill.active-account.v3`).
///
/// Architectural guarantees:
/// - **Zero shared read-modify-write JSON blob**: publishing or revoking account A's lease
///   touches ONLY account A's Keychain item, eliminating lost updates between concurrent
///   account transitions and preventing transient Keychain errors from wiping unrelated accounts.
/// - **Zero `try?` wipeouts**: transient Keychain errors propagate cleanly instead of being
///   treated as empty/missing state.
/// - **Monotonic & boot-session fenced**: validates `kern.bootsessionuuid` and sleep-advancing
///   `CLOCK_MONOTONIC_RAW` uptime against wall-clock rollback and reboot persistence.
public actor LockFreeAutoFillLease {
    public static let leaseKeyPrefix = "openvault.autofill.lease.v3|"
    public static let activeAccountKey = "openvault.autofill.active-account.v3"

    public enum ValidationResult: Sendable, Equatable {
        case valid(AutoFillLeaseRecord)
        case missing
        case invalid
        case accountMismatch
        case sessionMismatch
        case bootSessionChanged
        case expired
    }

    private let keychain: KeychainBridge
    private let monotonicUptime: @Sendable () -> TimeInterval
    private let bootSessionID: @Sendable () -> String

    public init(
        keychain: KeychainBridge,
        monotonicUptime: @escaping @Sendable () -> TimeInterval = { SystemMonotonicClock.continuousSeconds() },
        bootSessionID: @escaping @Sendable () -> String = { SystemBootSession.currentID() }
    ) {
        self.keychain = keychain
        self.monotonicUptime = monotonicUptime
        self.bootSessionID = bootSessionID
    }

    /// Deterministic 128-bit hex account tag for Keychain key namespacing without exposing
    /// plaintext account identifiers in Keychain attributes.
    public static func accountTag(for accountID: String) -> String {
        let digest = SHA256.hash(data: Data("OpenVault.AutoFillLease.AccountTag.v1:\(accountID)".utf8))
        return digest.prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    /// Keychain generic-password account key for `accountID`'s isolated lease item.
    public static func leaseAccountKey(for accountID: String) -> String {
        "\(leaseKeyPrefix)\(accountTag(for: accountID))"
    }

    /// Publishes or updates the AutoFill lease for `accountID` in its dedicated Keychain item
    /// without reading or overwriting any other account's lease.
    @discardableResult
    public func publish(
        accountID: String,
        sessionID: UUID = UUID(),
        mode: AutoFillAccessMode,
        lifetime: TimeInterval? = nil,
        setAsActive: Bool = true
    ) async throws -> AutoFillLeaseRecord {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let currentBoot = bootSessionID()
        guard !currentBoot.isEmpty else {
            throw SecurityBridgeError.unavailable
        }

        let now = monotonicUptime()
        let expiresAt: TimeInterval? = lifetime.map { now + max(0, $0) }

        let record = AutoFillLeaseRecord(
            accountID: accountID,
            sessionID: sessionID,
            bootSessionID: currentBoot,
            issuedAtMonotonicUptime: now,
            expiresAtMonotonicUptime: expiresAt,
            mode: mode
        )

        try await saveLeaseEntry(record)

        if setAsActive {
            try await saveActiveAccountPointer(accountID)
        } else {
            let existingActive = try await loadActiveAccountPointer()
            if existingActive == nil {
                try await saveActiveAccountPointer(accountID)
            }
        }
        return record
    }

    /// Updates the default active account pointer (may point to a locked/unleased account so
    /// untargeted `activeLease()` returns `nil` while preserving other accounts' targeted leases).
    public func setActiveAccount(_ accountID: String?) async throws {
        if let accountID, !accountID.isEmpty {
            try await saveActiveAccountPointer(accountID)
        } else {
            try await keychain.removeSecret(account: Self.activeAccountKey)
        }
    }

    /// Immediately revokes ALL stored AutoFill leases across every account.
    public func revoke() async throws {
        let keys = try await keychain.listAccounts(prefix: Self.leaseKeyPrefix)
        for key in keys {
            try await keychain.removeSecret(account: key)
        }
        try await keychain.removeSecret(account: Self.activeAccountKey)
    }

    /// Revokes ONLY `accountID`'s stored lease (if present and matching optional `sessionID`),
    /// preserving leases belonging to other signed-in accounts.
    public func revokeIfMatching(accountID: String, sessionID: UUID? = nil) async throws {
        guard !accountID.isEmpty else { return }
        let key = Self.leaseAccountKey(for: accountID)
        guard let raw = try await readSecretPropagatingErrors(account: key) else {
            return
        }
        if let sessionID {
            guard let decoded = decodeLeaseEntry(raw),
                  decoded.accountID == accountID else {
                // Corrupt entry cannot match a specific sessionID.
                return
            }
            if decoded.sessionID != sessionID {
                return
            }
        }

        try await keychain.removeSecret(account: key)

        if let activeID = try await loadActiveAccountPointer(), activeID == accountID {
            let remaining = try await loadAllLeaseRecords()
            if let next = remaining.sorted(by: { $0.accountID < $1.accountID }).first {
                try await saveActiveAccountPointer(next.accountID)
            } else {
                try await keychain.removeSecret(account: Self.activeAccountKey)
            }
        }
    }

    /// Returns the raw stored lease record for `accountID` (or the active account when `nil`)
    /// without evaluating expiry or boot-session status.
    public func currentRecord(accountID: String? = nil) async throws -> AutoFillLeaseRecord? {
        if let accountID {
            guard !accountID.isEmpty else { return nil }
            guard let raw = try await readSecretPropagatingErrors(account: Self.leaseAccountKey(for: accountID)) else {
                return nil
            }
            return decodeLeaseEntry(raw)
        }

        if let activeID = try await loadActiveAccountPointer(),
           let raw = try await readSecretPropagatingErrors(account: Self.leaseAccountKey(for: activeID)),
           let record = decodeLeaseEntry(raw) {
            return record
        }
        let all = try await loadAllLeaseRecords()
        return all.sorted(by: { $0.accountID < $1.accountID }).first
    }

    /// Returns all raw stored lease records ordered with `activeAccountID` first, then sorted by `accountID`.
    public func allCurrentRecords() async throws -> [AutoFillLeaseRecord] {
        let all = try await loadAllLeaseRecords()
        guard !all.isEmpty else { return [] }
        let activeID = try await loadActiveAccountPointer()

        var sorted = all.sorted { $0.accountID < $1.accountID }
        if let activeID, let idx = sorted.firstIndex(where: { $0.accountID == activeID }), idx != 0 {
            let active = sorted.remove(at: idx)
            sorted.insert(active, at: 0)
        }
        return sorted
    }

    /// Returns all currently valid (unexpired, boot-session-valid) leases across all accounts,
    /// ordered with the active account first.
    public func allActiveLeases() async throws -> [AutoFillLeaseRecord] {
        let records = try await allCurrentRecords()
        let currentBoot = bootSessionID()
        let now = monotonicUptime()
        return records.filter { record in
            evaluateRecord(
                record,
                expectedAccountID: record.accountID,
                expectedSessionID: nil,
                currentBoot: currentBoot,
                now: now
            ) == .valid(record)
        }
    }

    /// Cryptographically identifies which valid leased account owns a v4 `CredentialRecordIdentifier`
    /// without exposing plaintext account IDs in `ASCredentialIdentityStore`.
    public func resolveTargetLease(
        recordIdentifier: String,
        kind: CredentialRecordIdentifier.Kind,
        serviceIdentifier: String,
        user: String
    ) async -> AutoFillLeaseRecord? {
        guard let leases = try? await allActiveLeases() else { return nil }
        for candidate in leases {
            if CredentialRecordIdentifier.decode(
                recordIdentifier,
                expectedAccountID: candidate.accountID,
                expectedKind: kind,
                expectedServiceIdentifier: serviceIdentifier,
                expectedUser: user
            ) != nil {
                return candidate
            }
        }
        return nil
    }

    /// Evaluates the stored lease for `expectedAccountID` (or the default active account when `nil`)
    /// against expected account/session identity, kernel boot session, and monotonic uptime.
    public func validate(
        expectedAccountID: String? = nil,
        expectedSessionID: UUID? = nil
    ) async throws -> ValidationResult {
        let record: AutoFillLeaseRecord

        if let expectedAccountID {
            guard !expectedAccountID.isEmpty else { return .invalid }
            let key = Self.leaseAccountKey(for: expectedAccountID)
            guard let data = try await readSecretPropagatingErrors(account: key) else {
                let anyKeys = try await keychain.listAccounts(prefix: Self.leaseKeyPrefix)
                return anyKeys.isEmpty ? .missing : .accountMismatch
            }
            guard let decoded = decodeLeaseEntry(data),
                  decoded.accountID == expectedAccountID,
                  !decoded.bootSessionID.isEmpty else {
                return .invalid
            }
            record = decoded
        } else {
            if let pointerData = try await readSecretPropagatingErrors(account: Self.activeAccountKey) {
                guard let pointer = decodeActiveAccountPointer(pointerData) else {
                    return .invalid
                }
                guard let leaseData = try await readSecretPropagatingErrors(
                    account: Self.leaseAccountKey(for: pointer.accountID)
                ) else {
                    return .missing
                }
                guard let decoded = decodeLeaseEntry(leaseData),
                      decoded.accountID == pointer.accountID,
                      !decoded.bootSessionID.isEmpty else {
                    return .invalid
                }
                record = decoded
            } else {
                let keys = try await keychain.listAccounts(prefix: Self.leaseKeyPrefix)
                guard !keys.isEmpty else {
                    return .missing
                }
                var decodedRecords: [AutoFillLeaseRecord] = []
                decodedRecords.reserveCapacity(keys.count)
                var sawCorrupt = false
                for key in keys {
                    guard let data = try await readSecretPropagatingErrors(account: key) else {
                        continue
                    }
                    if let decoded = decodeLeaseEntry(data), !decoded.bootSessionID.isEmpty {
                        decodedRecords.append(decoded)
                    } else {
                        sawCorrupt = true
                    }
                }
                if let first = decodedRecords.sorted(by: { $0.accountID < $1.accountID }).first {
                    record = first
                } else {
                    return sawCorrupt ? .invalid : .missing
                }
            }
        }

        return evaluateRecord(
            record,
            expectedAccountID: expectedAccountID,
            expectedSessionID: expectedSessionID,
            currentBoot: bootSessionID(),
            now: monotonicUptime()
        )
    }

    /// Returns the active lease record when valid, or `nil` when missing, revoked, expired,
    /// or invalidated by a reboot or session change.
    public func activeLease(
        expectedAccountID: String? = nil,
        expectedSessionID: UUID? = nil
    ) async throws -> AutoFillLeaseRecord? {
        if case .valid(let record) = try await validate(
            expectedAccountID: expectedAccountID,
            expectedSessionID: expectedSessionID
        ) {
            return record
        }
        return nil
    }

    /// Convenience predicate returning `true` when AutoFill access is currently authorized.
    public func isPermitted(accountID: String, sessionID: UUID? = nil) async -> Bool {
        (try? await activeLease(expectedAccountID: accountID, expectedSessionID: sessionID)) != nil
    }

    // MARK: - Private Helpers

    private func readSecretPropagatingErrors(account: String) async throws -> Data? {
        do {
            return try await keychain.getSecret(account: account)
        } catch SecurityBridgeError.notFound {
            return nil
        }
    }

    private func saveLeaseEntry(_ record: AutoFillLeaseRecord) async throws {
        let entry = StoredLeaseEntry(version: StoredLeaseEntry.currentVersion, record: record)
        let data: Data
        do {
            data = try JSONEncoder().encode(entry)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        try await keychain.setSecret(
            data,
            account: Self.leaseAccountKey(for: record.accountID),
            biometryGated: false
        )
    }

    private func decodeLeaseEntry(_ data: Data) -> AutoFillLeaseRecord? {
        guard let decoded = try? JSONDecoder().decode(StoredLeaseEntry.self, from: data),
              decoded.version == StoredLeaseEntry.currentVersion,
              !decoded.record.accountID.isEmpty else {
            return nil
        }
        return decoded.record
    }

    private func saveActiveAccountPointer(_ accountID: String) async throws {
        let pointer = ActiveAccountPointer(
            version: ActiveAccountPointer.currentVersion,
            accountID: accountID
        )
        let data: Data
        do {
            data = try JSONEncoder().encode(pointer)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        try await keychain.setSecret(data, account: Self.activeAccountKey, biometryGated: false)
    }

    private func loadActiveAccountPointer() async throws -> String? {
        guard let data = try await readSecretPropagatingErrors(account: Self.activeAccountKey) else {
            return nil
        }
        return decodeActiveAccountPointer(data)?.accountID
    }

    private func decodeActiveAccountPointer(_ data: Data) -> ActiveAccountPointer? {
        guard let pointer = try? JSONDecoder().decode(ActiveAccountPointer.self, from: data),
              pointer.version == ActiveAccountPointer.currentVersion,
              !pointer.accountID.isEmpty else {
            return nil
        }
        return pointer
    }

    private func loadAllLeaseRecords() async throws -> [AutoFillLeaseRecord] {
        let keys = try await keychain.listAccounts(prefix: Self.leaseKeyPrefix)
        guard !keys.isEmpty else { return [] }
        var records: [AutoFillLeaseRecord] = []
        records.reserveCapacity(keys.count)
        for key in keys {
            guard let data = try await readSecretPropagatingErrors(account: key),
                  let record = decodeLeaseEntry(data) else {
                continue
            }
            records.append(record)
        }
        return records
    }

    private func evaluateRecord(
        _ record: AutoFillLeaseRecord,
        expectedAccountID: String?,
        expectedSessionID: UUID?,
        currentBoot: String,
        now: TimeInterval
    ) -> ValidationResult {
        let fence = MonotonicSessionFence(
            accountID: record.accountID,
            sessionID: record.sessionID,
            bootSessionID: record.bootSessionID,
            issuedAtMonotonicUptime: record.issuedAtMonotonicUptime,
            expiresAtMonotonicUptime: record.expiresAtMonotonicUptime
        )
        switch fence.evaluate(
            expectedAccountID: expectedAccountID,
            expectedSessionID: expectedSessionID,
            currentBootSessionID: currentBoot,
            nowMonotonicUptime: now,
            enforceBootAndUptime: record.mode == .activeAppSession
        ) {
        case .valid:
            return .valid(record)
        case .accountMismatch:
            return .accountMismatch
        case .sessionMismatch:
            return .sessionMismatch
        case .bootSessionChanged:
            return .bootSessionChanged
        case .expired:
            return .expired
        }
    }
}
