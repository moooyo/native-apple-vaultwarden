import Darwin
import Foundation
import VaultProtocol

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

/// Lock-free cross-process AutoFill session lease backed exclusively by shared Keychain.
///
/// Replaces `flock`-based App Group gates (which risk iOS `0xdead10cc` termination on suspend)
/// with atomic Keychain JSON records validated against `kern.bootsessionuuid` and monotonic
/// system uptime (`ProcessInfo.processInfo.systemUptime`), making expiry immune to wall-clock
/// rollback and background `Task.sleep` freezing.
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

    /// Publishes or updates the active AutoFill lease in shared Keychain.
    ///
    /// - Parameters:
    ///   - accountID: Account authorized for AutoFill access.
    ///   - sessionID: Incarnation UUID for ABA fencing.
    ///   - mode: `.independentBiometric` or `.activeAppSession`.
    ///   - lifetime: Optional monotonic validity duration in seconds. Typically `nil` for
    ///     `.independentBiometric` (valid until explicit lock/signout) and positive for
    ///     `.activeAppSession` (matching the user's auto-lock timeout).
    @discardableResult
    public func publish(
        accountID: String,
        sessionID: UUID = UUID(),
        mode: AutoFillAccessMode,
        lifetime: TimeInterval? = nil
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

        let data: Data
        do {
            data = try JSONEncoder().encode(record)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        try await keychain.setSecret(data, account: keychainAccount, biometryGated: false)
        return record
    }

    /// Immediately revokes any stored AutoFill lease (called on lock or sign-out).
    public func revoke() async throws {
        try await keychain.removeSecret(account: keychainAccount)
    }

    /// Revokes the stored lease only if it still belongs to `accountID` (and optional `sessionID`),
    /// preventing stale lock teardown from erasing a newer account's active lease.
    public func revokeIfMatching(accountID: String, sessionID: UUID? = nil) async throws {
        guard let existing = try await currentRecord() else { return }
        guard existing.accountID == accountID else { return }
        if let sessionID, existing.sessionID != sessionID { return }
        try await keychain.removeSecret(account: keychainAccount)
    }

    /// Returns the raw stored lease record without evaluating expiry or boot-session status.
    public func currentRecord() async throws -> AutoFillLeaseRecord? {
        guard let data = try await keychain.getSecret(account: keychainAccount) else {
            return nil
        }
        return try? JSONDecoder().decode(AutoFillLeaseRecord.self, from: data)
    }

    /// Evaluates the stored lease against expected account/session identity, kernel boot session,
    /// and monotonic uptime.
    public func validate(
        expectedAccountID: String? = nil,
        expectedSessionID: UUID? = nil
    ) async throws -> ValidationResult {
        guard let data = try await keychain.getSecret(account: keychainAccount) else {
            return .missing
        }
        guard let record = try? JSONDecoder().decode(AutoFillLeaseRecord.self, from: data),
              !record.accountID.isEmpty,
              !record.bootSessionID.isEmpty else {
            return .invalid
        }

        if let expectedAccountID, record.accountID != expectedAccountID {
            return .accountMismatch
        }
        if let expectedSessionID, record.sessionID != expectedSessionID {
            return .sessionMismatch
        }

        let currentBoot = bootSessionID()
        let now = monotonicUptime()

        switch record.mode {
        case .activeAppSession:
            guard !currentBoot.isEmpty, record.bootSessionID == currentBoot else {
                return .bootSessionChanged
            }
            if now < record.issuedAtMonotonicUptime {
                return .expired
            }
            if let expiresAt = record.expiresAtMonotonicUptime, now >= expiresAt {
                return .expired
            }
            return .valid(record)

        case .independentBiometric:
            if let expiresAt = record.expiresAtMonotonicUptime {
                guard !currentBoot.isEmpty, record.bootSessionID == currentBoot else {
                    return .bootSessionChanged
                }
                if now < record.issuedAtMonotonicUptime || now >= expiresAt {
                    return .expired
                }
            }
            return .valid(record)
        }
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
}
