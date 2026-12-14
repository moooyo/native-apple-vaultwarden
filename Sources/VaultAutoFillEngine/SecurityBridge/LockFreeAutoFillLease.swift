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

/// Multi-account Keychain envelope persisted atomically by `LockFreeAutoFillLease`.
private struct AutoFillLeaseEnvelope: Sendable, Codable, Equatable {
    static let currentVersion = 2

    let version: Int
    var activeAccountID: String?
    var leasesByAccountID: [String: AutoFillLeaseRecord]
}

/// Lock-free cross-process multi-account AutoFill session lease backed exclusively by shared Keychain.
///
/// Replaces `flock`-based App Group gates (which risk iOS `0xdead10cc` termination on suspend)
/// with an atomic Keychain JSON map keyed by `accountID` (plus an `activeAccountID` pointer)
/// validated against `kern.bootsessionuuid` and monotonic system uptime, making expiry immune to
/// wall-clock rollback and background `Task.sleep` freezing while allowing multiple signed-in
/// accounts to serve AutoFill QuickType suggestions simultaneously without overwriting each other.
public actor LockFreeAutoFillLease {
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
    private let keychainAccount: String
    private let monotonicUptime: @Sendable () -> TimeInterval
    private let bootSessionID: @Sendable () -> String

    public init(
        keychain: KeychainBridge,
        keychainAccount: String = OpenVaultConstants.KeychainAccount.activeSessionID,
        monotonicUptime: @escaping @Sendable () -> TimeInterval = { SystemMonotonicClock.continuousSeconds() },
        bootSessionID: @escaping @Sendable () -> String = { SystemBootSession.currentID() }
    ) {
        self.keychain = keychain
        self.keychainAccount = keychainAccount
        self.monotonicUptime = monotonicUptime
        self.bootSessionID = bootSessionID
    }

    /// Publishes or updates the AutoFill lease for `accountID` in shared Keychain while
    /// preserving other accounts' leases.
    ///
    /// - Parameters:
    ///   - accountID: Account authorized for AutoFill access.
    ///   - sessionID: Incarnation UUID for ABA fencing.
    ///   - mode: `.independentBiometric` or `.activeAppSession`.
    ///   - lifetime: Optional monotonic validity duration in seconds. Typically `nil` for
    ///     `.independentBiometric` (valid until explicit lock/signout) and positive for
    ///     `.activeAppSession` (matching the user's auto-lock timeout).
    ///   - setAsActive: When `true` (default), updates `activeAccountID` to `accountID`.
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

        var envelope = (try? await loadEnvelope()) ?? AutoFillLeaseEnvelope(
            version: AutoFillLeaseEnvelope.currentVersion,
            activeAccountID: nil,
            leasesByAccountID: [:]
        )
        envelope.leasesByAccountID[accountID] = record
        if setAsActive || envelope.activeAccountID == nil {
            envelope.activeAccountID = accountID
        }

        try await saveEnvelope(envelope)
        return record
    }

    /// Updates the default active account pointer (may point to a locked/unleased account so
    /// untargeted `activeLease()` returns `nil` while preserving other accounts' targeted leases).
    public func setActiveAccount(_ accountID: String?) async throws {
        guard var envelope = try await loadEnvelope() else {
            return
        }
        envelope.activeAccountID = accountID
        try await saveEnvelope(envelope)
    }

    /// Immediately revokes ALL stored AutoFill leases across every account.
    public func revoke() async throws {
        try await keychain.removeSecret(account: keychainAccount)
    }

    /// Revokes ONLY `accountID`'s stored lease (if present and matching optional `sessionID`),
    /// preserving leases belonging to other signed-in accounts.
    public func revokeIfMatching(accountID: String, sessionID: UUID? = nil) async throws {
        guard var envelope = try await loadEnvelope(),
              let existing = envelope.leasesByAccountID[accountID] else {
            return
        }
        if let sessionID, existing.sessionID != sessionID {
            return
        }
        envelope.leasesByAccountID.removeValue(forKey: accountID)
        if envelope.leasesByAccountID.isEmpty {
            try await keychain.removeSecret(account: keychainAccount)
            return
        }
        if envelope.activeAccountID == accountID {
            envelope.activeAccountID = envelope.leasesByAccountID.keys.sorted().first
        }
        try await saveEnvelope(envelope)
    }

    /// Returns the raw stored lease record for `accountID` (or the active account when `nil`)
    /// without evaluating expiry or boot-session status.
    public func currentRecord(accountID: String? = nil) async throws -> AutoFillLeaseRecord? {
        guard let envelope = try await loadEnvelope() else {
            return nil
        }
        if let accountID {
            return envelope.leasesByAccountID[accountID]
        }
        if let activeID = envelope.activeAccountID, let record = envelope.leasesByAccountID[activeID] {
            return record
        }
        return envelope.leasesByAccountID.keys.sorted().first.flatMap { envelope.leasesByAccountID[$0] }
    }

    /// Returns all raw stored lease records ordered with `activeAccountID` first, then sorted by `accountID`.
    public func allCurrentRecords() async throws -> [AutoFillLeaseRecord] {
        guard let envelope = try await loadEnvelope() else {
            return []
        }
        var result: [AutoFillLeaseRecord] = []
        result.reserveCapacity(envelope.leasesByAccountID.count)
        if let activeID = envelope.activeAccountID, let active = envelope.leasesByAccountID[activeID] {
            result.append(active)
        }
        for key in envelope.leasesByAccountID.keys.sorted() where key != envelope.activeAccountID {
            if let rec = envelope.leasesByAccountID[key] {
                result.append(rec)
            }
        }
        return result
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
        guard let data = try await keychain.getSecret(account: keychainAccount) else {
            return .missing
        }
        guard let envelope = try? JSONDecoder().decode(AutoFillLeaseEnvelope.self, from: data),
              envelope.version == AutoFillLeaseEnvelope.currentVersion else {
            return .invalid
        }
        guard !envelope.leasesByAccountID.isEmpty else {
            return .missing
        }

        let record: AutoFillLeaseRecord
        if let expectedAccountID {
            guard let target = envelope.leasesByAccountID[expectedAccountID] else {
                return .accountMismatch
            }
            record = target
        } else if let activeID = envelope.activeAccountID {
            guard let active = envelope.leasesByAccountID[activeID] else {
                return .missing
            }
            record = active
        } else if let firstKey = envelope.leasesByAccountID.keys.sorted().first,
                  let first = envelope.leasesByAccountID[firstKey] {
            record = first
        } else {
            return .missing
        }

        guard !record.accountID.isEmpty, !record.bootSessionID.isEmpty else {
            return .invalid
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

    private func loadEnvelope() async throws -> AutoFillLeaseEnvelope? {
        guard let data = try await keychain.getSecret(account: keychainAccount) else {
            return nil
        }
        guard let decoded = try? JSONDecoder().decode(AutoFillLeaseEnvelope.self, from: data),
              decoded.version == AutoFillLeaseEnvelope.currentVersion else {
            return nil
        }
        return decoded
    }

    private func saveEnvelope(_ envelope: AutoFillLeaseEnvelope) async throws {
        let data: Data
        do {
            data = try JSONEncoder().encode(envelope)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        try await keychain.setSecret(data, account: keychainAccount, biometryGated: false)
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
