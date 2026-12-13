import Foundation
import VaultCrypto
import VaultProtocol

/// Non-secret, short-lived, one-time authorization ticket issued right after a biometric
/// password AutoFill so a subsequent background `SupportsConditionalPasskeyRegistration`
/// callback can silently upgrade that exact login to a passkey without prompting UI.
public struct ConditionalPasskeyUpgradeTicket: Codable, Sendable, Equatable {
    public let id: UUID
    public let accountID: String
    public let sessionID: UUID
    public let bootSessionID: String
    public let cipherID: String
    public let rpID: String
    public let registrableDomain: String
    public let username: String
    public let existingCredentialIDs: [Data]
    public let issuedAtMonotonicUptime: TimeInterval
    public let expiresAtMonotonicUptime: TimeInterval

    public init(
        id: UUID = UUID(),
        accountID: String,
        sessionID: UUID,
        bootSessionID: String,
        cipherID: String,
        rpID: String,
        registrableDomain: String,
        username: String,
        existingCredentialIDs: [Data],
        issuedAtMonotonicUptime: TimeInterval,
        expiresAtMonotonicUptime: TimeInterval
    ) {
        self.id = id
        self.accountID = accountID
        self.sessionID = sessionID
        self.bootSessionID = bootSessionID
        self.cipherID = cipherID
        self.rpID = rpID
        self.registrableDomain = registrableDomain
        self.username = username
        self.existingCredentialIDs = existingCredentialIDs
        self.issuedAtMonotonicUptime = issuedAtMonotonicUptime
        self.expiresAtMonotonicUptime = expiresAtMonotonicUptime
    }
}

/// Result of attempting to consume a `ConditionalPasskeyUpgradeTicket` for an incoming
/// background conditional passkey registration request.
public enum ConditionalPasskeyTicketConsumption: Sendable, Equatable {
    /// Ticket matched every security invariant and was atomically consumed.
    case matched(ConditionalPasskeyUpgradeTicket)
    /// Request's `excludedCredentials` intersected a known credential on this relying party.
    case matchedExcludedCredential
    /// No valid matching ticket existed (missing, expired, rebooted, wrong account/session/RP/user).
    case rejected
}

/// Shared-Keychain store managing the single active `ConditionalPasskeyUpgradeTicket`.
///
/// Enforces monotonic uptime TTL (immune to wall-clock rollback), kernel boot-session
/// binding (`kern.bootsessionuuid`), single-use consumption, and WebAuthn RP ID hierarchy
/// validation. Stores strictly non-secret metadata.
public actor ConditionalPasskeyUpgradeTicketStore {
    public static let defaultLifetime: TimeInterval = 180

    private let keychain: KeychainBridge
    private let keychainAccount: String
    private let monotonicUptime: @Sendable () -> TimeInterval
    private let bootSessionID: @Sendable () -> String

    public init(
        keychain: KeychainBridge,
        keychainAccount: String = OpenVaultConstants.KeychainAccount.conditionalPasskeyUpgradeTicket,
        monotonicUptime: @escaping @Sendable () -> TimeInterval = { SystemMonotonicClock.continuousSeconds() },
        bootSessionID: @escaping @Sendable () -> String = { SystemBootSession.currentID() }
    ) {
        self.keychain = keychain
        self.keychainAccount = keychainAccount
        self.monotonicUptime = monotonicUptime
        self.bootSessionID = bootSessionID
    }

    /// Issues (or replaces) the single active conditional passkey upgrade ticket.
    @discardableResult
    public func issue(
        accountID: String,
        sessionID: UUID,
        cipherID: String,
        domain: String,
        username: String,
        existingCredentialIDs: [Data],
        lifetime: TimeInterval = ConditionalPasskeyUpgradeTicketStore.defaultLifetime
    ) async throws -> ConditionalPasskeyUpgradeTicket {
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !accountID.isEmpty,
              !cipherID.isEmpty,
              !trimmedUser.isEmpty,
              lifetime > 0,
              let normalizedDomain = BlindIndex.normalizeDomain(domain),
              let normalizedRPID = BlindIndex.normalizeRPID(normalizedDomain.host) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let currentBoot = bootSessionID()
        guard !currentBoot.isEmpty else {
            throw SecurityBridgeError.unavailable
        }

        let now = monotonicUptime()
        let ticket = ConditionalPasskeyUpgradeTicket(
            accountID: accountID,
            sessionID: sessionID,
            bootSessionID: currentBoot,
            cipherID: cipherID,
            rpID: normalizedRPID,
            registrableDomain: normalizedDomain.registrableDomain,
            username: trimmedUser,
            existingCredentialIDs: Array(Set(existingCredentialIDs.filter { !$0.isEmpty })),
            issuedAtMonotonicUptime: now,
            expiresAtMonotonicUptime: now + lifetime
        )

        let data = try JSONEncoder().encode(ticket)
        try await keychain.setSecret(data, account: keychainAccount, biometryGated: false)
        return ticket
    }

    /// Clears any stored conditional upgrade ticket (called on global `lockAll()` or full teardown).
    public func clear() async {
        try? await keychain.removeSecret(account: keychainAccount)
    }

    /// Clears the stored conditional upgrade ticket only if its decoded `accountID` matches
    /// `accountID`, leaving another account's pending upgrade ticket untouched.
    public func clear(accountID: String) async {
        guard !accountID.isEmpty,
              let data = try? await keychain.getSecret(account: keychainAccount),
              let ticket = try? JSONDecoder().decode(ConditionalPasskeyUpgradeTicket.self, from: data),
              ticket.accountID == accountID else {
            return
        }
        try? await keychain.removeSecret(account: keychainAccount)
    }

    /// Validates and atomically consumes the stored ticket if it authorizes a conditional
    /// passkey registration for `(accountID, sessionID, rpID, userName)`.
    public func consumeMatching(
        accountID: String,
        sessionID: UUID,
        rpID: String,
        userName: String,
        excludedCredentialIDs: [Data]
    ) async -> ConditionalPasskeyTicketConsumption {
        guard let data = try? await keychain.getSecret(account: keychainAccount),
              let ticket = try? JSONDecoder().decode(ConditionalPasskeyUpgradeTicket.self, from: data) else {
            return .rejected
        }

        let fence = MonotonicSessionFence(
            accountID: ticket.accountID,
            sessionID: ticket.sessionID,
            bootSessionID: ticket.bootSessionID,
            issuedAtMonotonicUptime: ticket.issuedAtMonotonicUptime,
            expiresAtMonotonicUptime: ticket.expiresAtMonotonicUptime
        )

        // Evict expired or reboot-invalidated tickets immediately.
        let status = fence.evaluate(
            expectedAccountID: accountID,
            expectedSessionID: sessionID,
            currentBootSessionID: bootSessionID(),
            nowMonotonicUptime: monotonicUptime(),
            enforceBootAndUptime: true
        )
        switch status {
        case .bootSessionChanged, .expired:
            await clear()
            return .rejected
        case .accountMismatch, .sessionMismatch:
            return .rejected
        case .valid:
            break
        }

        guard let normalizedRequestedRP = BlindIndex.normalizeRPID(rpID),
              Self.isRequestedRPID(normalizedRequestedRP, compatibleWith: ticket) else {
            return .rejected
        }

        let normalizedUser = userName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalizedUser.isEmpty,
              normalizedUser == ticket.username.lowercased() else {
            return .rejected
        }

        // Single-use: remove the ticket before returning whether matched or excluded.
        await clear()

        let existingSet = Set(ticket.existingCredentialIDs)
        let requestedExcluded = Set(excludedCredentialIDs.filter { !$0.isEmpty })
        if !existingSet.isDisjoint(with: requestedExcluded) {
            return .matchedExcludedCredential
        }

        return .matched(ticket)
    }

    /// Verifies that the requested WebAuthn `rpID` is a valid relying party for the host
    /// where the user just filled their password (e.g., filled on `login.example.com`,
    /// site registers passkey for `example.com` or `login.example.com`).
    public static func isRequestedRPID(
        _ requestedRPID: String,
        compatibleWith ticket: ConditionalPasskeyUpgradeTicket
    ) -> Bool {
        let req = requestedRPID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let host = ticket.rpID.lowercased()
        let registrable = ticket.registrableDomain.lowercased()
        guard !req.isEmpty, !host.isEmpty, !registrable.isEmpty else {
            return false
        }

        if req == host || req == registrable {
            return true
        }
        // Allow intermediate parent domains between `host` and `registrable`
        // (e.g., filled `a.corp.example.com`, RP ID `corp.example.com`).
        if host.hasSuffix("." + req) && req.hasSuffix("." + registrable) {
            return true
        }
        return false
    }
}
