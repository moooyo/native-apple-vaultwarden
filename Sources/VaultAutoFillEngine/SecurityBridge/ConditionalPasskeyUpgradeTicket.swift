import Foundation
import VaultPrimitives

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

private struct ConditionalPasskeyTicketEnvelope: Codable, Sendable, Equatable {
    static let currentVersion = 2

    let version: Int
    var tickets: [ConditionalPasskeyUpgradeTicket]
}

/// Shared-Keychain store managing up to `maximumActiveTickets` concurrent
/// `ConditionalPasskeyUpgradeTicket` records keyed by `(accountID, registrableDomain)`.
///
/// Enforces monotonic uptime TTL (immune to wall-clock rollback), kernel boot-session
/// binding (`kern.bootsessionuuid`), single-use consumption (deferred until durable inbox
/// staging succeeds when using `validateMatching` + `consume(ticketID:)`), and WebAuthn
/// RP ID hierarchy validation. Stores strictly non-secret metadata.
public actor ConditionalPasskeyUpgradeTicketStore {
    public static let defaultLifetime: TimeInterval = 180
    public static let maximumActiveTickets: Int = 4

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

    /// Issues (or replaces for the same `(accountID, registrableDomain)`) a conditional passkey
    /// upgrade ticket while retaining up to `maximumActiveTickets` active tickets across
    /// concurrent tabs and accounts.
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

        var active = pruneExpiredTickets(
            await loadTickets(),
            currentBoot: currentBoot,
            now: now
        )
        // Replace any existing ticket for the same (accountID, registrableDomain).
        active.removeAll {
            $0.accountID == ticket.accountID
                && $0.registrableDomain.lowercased() == ticket.registrableDomain.lowercased()
        }
        active.append(ticket)
        if active.count > Self.maximumActiveTickets {
            active.sort { $0.issuedAtMonotonicUptime < $1.issuedAtMonotonicUptime }
            active.removeFirst(active.count - Self.maximumActiveTickets)
        }

        try await saveTickets(active)
        return ticket
    }

    /// Clears all stored conditional upgrade tickets (called on global `lockAll()` or full teardown).
    public func clear() async {
        try? await keychain.removeSecret(account: keychainAccount)
    }

    /// Clears ONLY conditional upgrade tickets belonging to `accountID`, leaving other accounts'
    /// pending upgrade tickets untouched.
    public func clear(accountID: String) async {
        guard !accountID.isEmpty else { return }
        let existing = await loadTickets()
        let remaining = existing.filter { $0.accountID != accountID }
        guard remaining.count != existing.count else { return }
        if remaining.isEmpty {
            try? await keychain.removeSecret(account: keychainAccount)
        } else {
            try? await saveTickets(remaining)
        }
    }

    /// Removes a specific consumed ticket by its `ticketID` (typically invoked only AFTER
    /// `AutoFillEventInbox.append` succeeds so transient staging failures do not burn the ticket).
    public func consume(ticketID: UUID) async {
        let existing = await loadTickets()
        let remaining = existing.filter { $0.id != ticketID }
        guard remaining.count != existing.count else { return }
        if remaining.isEmpty {
            try? await keychain.removeSecret(account: keychainAccount)
        } else {
            try? await saveTickets(remaining)
        }
    }

    /// Validates whether a stored ticket authorizes a conditional passkey registration for
    /// `(accountID, sessionID, rpID, userName)` WITHOUT removing a matched ticket yet.
    /// Evicts expired/reboot-invalidated tickets immediately.
    public func validateMatching(
        accountID: String,
        sessionID: UUID,
        rpID: String,
        userName: String,
        excludedCredentialIDs: [Data]
    ) async -> ConditionalPasskeyTicketConsumption {
        await evaluateMatching(
            accountID: accountID,
            sessionID: sessionID,
            rpID: rpID,
            userName: userName,
            excludedCredentialIDs: excludedCredentialIDs,
            consumeImmediately: false
        )
    }

    /// Validates across all currently active leased accounts so background conditional passkey
    /// upgrades succeed even when the user filled a password from a secondary signed-in account.
    public func validateMatchingAcrossLeases(
        leases: [AutoFillLeaseRecord],
        rpID: String,
        userName: String,
        excludedCredentialIDs: [Data]
    ) async -> (lease: AutoFillLeaseRecord, consumption: ConditionalPasskeyTicketConsumption)? {
        for lease in leases {
            let result = await validateMatching(
                accountID: lease.accountID,
                sessionID: lease.sessionID,
                rpID: rpID,
                userName: userName,
                excludedCredentialIDs: excludedCredentialIDs
            )
            switch result {
            case .matched, .matchedExcludedCredential:
                return (lease, result)
            case .rejected:
                continue
            }
        }
        return nil
    }

    /// Validates and atomically consumes the matching ticket in a single step.
    public func consumeMatching(
        accountID: String,
        sessionID: UUID,
        rpID: String,
        userName: String,
        excludedCredentialIDs: [Data]
    ) async -> ConditionalPasskeyTicketConsumption {
        await evaluateMatching(
            accountID: accountID,
            sessionID: sessionID,
            rpID: rpID,
            userName: userName,
            excludedCredentialIDs: excludedCredentialIDs,
            consumeImmediately: true
        )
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

    // MARK: - Private Helpers

    private func evaluateMatching(
        accountID: String,
        sessionID: UUID,
        rpID: String,
        userName: String,
        excludedCredentialIDs: [Data],
        consumeImmediately: Bool
    ) async -> ConditionalPasskeyTicketConsumption {
        let loaded = await loadTickets()
        guard !loaded.isEmpty else { return .rejected }

        let currentBoot = bootSessionID()
        let now = monotonicUptime()
        var validTickets = pruneExpiredTickets(loaded, currentBoot: currentBoot, now: now)
        let didPrune = validTickets.count != loaded.count

        guard let normalizedRequestedRP = BlindIndex.normalizeRPID(rpID) else {
            if didPrune { await persistPruned(validTickets) }
            return .rejected
        }
        let normalizedUser = userName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalizedUser.isEmpty else {
            if didPrune { await persistPruned(validTickets) }
            return .rejected
        }

        // Prefer the most recently issued matching ticket.
        guard let matchedIndex = validTickets.lastIndex(where: { ticket in
            ticket.accountID == accountID
                && ticket.sessionID == sessionID
                && Self.isRequestedRPID(normalizedRequestedRP, compatibleWith: ticket)
                && ticket.username.lowercased() == normalizedUser
        }) else {
            if didPrune { await persistPruned(validTickets) }
            return .rejected
        }

        let ticket = validTickets[matchedIndex]
        let existingSet = Set(ticket.existingCredentialIDs)
        let requestedExcluded = Set(excludedCredentialIDs.filter { !$0.isEmpty })
        let isExcluded = !existingSet.isDisjoint(with: requestedExcluded)

        if consumeImmediately || isExcluded {
            validTickets.remove(at: matchedIndex)
            await persistPruned(validTickets)
        } else if didPrune {
            await persistPruned(validTickets)
        }

        if isExcluded {
            return .matchedExcludedCredential
        }
        return .matched(ticket)
    }

    private func pruneExpiredTickets(
        _ tickets: [ConditionalPasskeyUpgradeTicket],
        currentBoot: String,
        now: TimeInterval
    ) -> [ConditionalPasskeyUpgradeTicket] {
        tickets.filter { ticket in
            let fence = MonotonicSessionFence(
                accountID: ticket.accountID,
                sessionID: ticket.sessionID,
                bootSessionID: ticket.bootSessionID,
                issuedAtMonotonicUptime: ticket.issuedAtMonotonicUptime,
                expiresAtMonotonicUptime: ticket.expiresAtMonotonicUptime
            )
            return fence.evaluate(
                expectedAccountID: ticket.accountID,
                expectedSessionID: ticket.sessionID,
                currentBootSessionID: currentBoot,
                nowMonotonicUptime: now,
                enforceBootAndUptime: true
            ) == .valid
        }
    }

    private func loadTickets() async -> [ConditionalPasskeyUpgradeTicket] {
        guard let data = try? await keychain.getSecret(account: keychainAccount),
              let envelope = try? JSONDecoder().decode(ConditionalPasskeyTicketEnvelope.self, from: data),
              envelope.version == ConditionalPasskeyTicketEnvelope.currentVersion else {
            return []
        }
        return envelope.tickets
    }

    private func saveTickets(_ tickets: [ConditionalPasskeyUpgradeTicket]) async throws {
        let envelope = ConditionalPasskeyTicketEnvelope(
            version: ConditionalPasskeyTicketEnvelope.currentVersion,
            tickets: tickets
        )
        let data = try JSONEncoder().encode(envelope)
        try await keychain.setSecret(data, account: keychainAccount, biometryGated: false)
    }

    private func persistPruned(_ tickets: [ConditionalPasskeyUpgradeTicket]) async {
        if tickets.isEmpty {
            try? await keychain.removeSecret(account: keychainAccount)
        } else {
            try? await saveTickets(tickets)
        }
    }
}
