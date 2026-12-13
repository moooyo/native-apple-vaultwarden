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
