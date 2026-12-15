import CryptoKit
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

/// Result of attempting to validate, claim, or consume a `ConditionalPasskeyUpgradeTicket`
/// for an incoming background conditional passkey registration request.
public enum ConditionalPasskeyTicketConsumption: Sendable, Equatable {
    /// Ticket matched every security invariant (and was atomically claimed/consumed).
    case matched(ConditionalPasskeyUpgradeTicket)
    /// Request's `excludedCredentials` intersected a known credential on this relying party.
    case matchedExcludedCredential
    /// No valid unclaimed matching ticket existed (missing, claimed, expired, rebooted, wrong account/session/RP/user).
    case rejected
}

private struct StoredConditionalTicket: Codable, Sendable, Equatable {
    static let currentVersion = 3

    let version: Int
    let ticket: ConditionalPasskeyUpgradeTicket
}

private struct StoredTicketClaim: Codable, Sendable, Equatable {
    static let currentVersion = 3

    let version: Int
    let ticketID: UUID
    let claimedAtMonotonicUptime: TimeInterval
}

/// Race-free shared-Keychain store managing per-`(accountID, registrableDomain)`
/// `ConditionalPasskeyUpgradeTicket` records using isolated Keychain keys
/// (`openvault.autofill.cond-ticket.v3|<accountTag>|<domainTag>`) and an atomic `SecItemAdd`
/// claim key (`openvault.autofill.cond-ticket-claim.v3|<ticketUUID>`) preventing concurrent
/// double-spend across processes or tasks.
///
/// Enforces monotonic uptime TTL (immune to wall-clock rollback), kernel boot-session
/// binding (`kern.bootsessionuuid`), single-use linearizable claim (`claimMatching` ->
/// `finalizeClaim` / `releaseClaim`), and WebAuthn RP ID hierarchy validation.
public actor ConditionalPasskeyUpgradeTicketStore {
    public static let defaultLifetime: TimeInterval = 180
    public static let maximumActiveTickets: Int = 4
    public static let ticketKeyPrefix = "openvault.autofill.cond-ticket.v3|"
    public static let claimKeyPrefix = "openvault.autofill.cond-ticket-claim.v3|"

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

    public static func accountTag(for accountID: String) -> String {
        let digest = SHA256.hash(data: Data("OpenVault.ConditionalTicket.AccountTag.v1:\(accountID)".utf8))
        return digest.prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    public static func domainTag(for registrableDomain: String) -> String {
        let normalized = registrableDomain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let digest = SHA256.hash(data: Data("OpenVault.ConditionalTicket.DomainTag.v1:\(normalized)".utf8))
        return digest.prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    public static func ticketAccountKey(accountID: String, registrableDomain: String) -> String {
        "\(ticketKeyPrefix)\(accountTag(for: accountID))|\(domainTag(for: registrableDomain))"
    }

    public static func claimAccountKey(for ticketID: UUID) -> String {
        "\(claimKeyPrefix)\(ticketID.uuidString.lowercased())"
    }

    private static func accountKeyPrefix(for accountID: String) -> String {
        "\(ticketKeyPrefix)\(accountTag(for: accountID))|"
    }

    /// Issues (or replaces for the same `(accountID, registrableDomain)`) a conditional passkey
    /// upgrade ticket in its isolated Keychain item while retaining up to `maximumActiveTickets`
    /// active tickets per account across concurrent tabs.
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

        let targetKey = Self.ticketAccountKey(
            accountID: accountID,
            registrableDomain: normalizedDomain.registrableDomain
        )
        let priorTicketID: UUID?
        if let existingRaw = try? await keychain.getSecret(account: targetKey),
           let existingTicket = Self.decodeTicket(existingRaw) {
            priorTicketID = existingTicket.id
        } else {
            priorTicketID = nil
        }

        let stored = StoredConditionalTicket(version: StoredConditionalTicket.currentVersion, ticket: ticket)
        let encoded = try JSONEncoder().encode(stored)
        try await keychain.setSecret(encoded, account: targetKey, biometryGated: false)

        if let priorTicketID, priorTicketID != ticket.id {
            try? await keychain.removeSecret(account: Self.claimAccountKey(for: priorTicketID))
        }

        // Best-effort prune expired & excess tickets for this account without touching other accounts.
        await pruneExcessTickets(for: accountID, currentBoot: currentBoot, now: now, keepTicketID: ticket.id)

        return ticket
    }

    /// Clears all stored conditional upgrade tickets and claims across every account.
    public func clear() async {
        if let ticketKeys = try? await keychain.listAccounts(prefix: Self.ticketKeyPrefix) {
            for key in ticketKeys {
                try? await keychain.removeSecret(account: key)
            }
        }
        if let claimKeys = try? await keychain.listAccounts(prefix: Self.claimKeyPrefix) {
            for key in claimKeys {
                try? await keychain.removeSecret(account: key)
            }
        }
    }

    /// Clears ONLY conditional upgrade tickets (and any active claims) belonging to `accountID`,
    /// leaving other accounts' pending upgrade tickets untouched.
    public func clear(accountID: String) async {
        guard !accountID.isEmpty else { return }
        guard let keys = try? await keychain.listAccounts(prefix: Self.accountKeyPrefix(for: accountID)) else {
            return
        }
        for key in keys {
            if let raw = try? await keychain.getSecret(account: key),
               let decoded = Self.decodeTicket(raw) {
                try? await keychain.removeSecret(account: Self.claimAccountKey(for: decoded.id))
            }
            try? await keychain.removeSecret(account: key)
        }
    }

    // MARK: - Atomic Single-Spend Claim Protocol

    /// Atomically claims a matching valid ticket via `SecItemAdd` on
    /// `openvault.autofill.cond-ticket-claim.v3|<ticketUUID>`, guaranteeing at most ONE
    /// concurrent caller can win a given ticket.
    ///
    /// On `.matched(ticket)`, the caller MUST call `finalizeClaim(ticket:)` after durable inbox
    /// staging succeeds, or `releaseClaim(ticketID:)` if staging fails transiently.
    public func claimMatching(
        accountID: String,
        sessionID: UUID,
        rpID: String,
        userName: String,
        excludedCredentialIDs: [Data]
    ) async -> ConditionalPasskeyTicketConsumption {
        guard !accountID.isEmpty,
              let normalizedRequestedRP = BlindIndex.normalizeRPID(rpID) else {
            return .rejected
        }
        let normalizedUser = userName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalizedUser.isEmpty else {
            return .rejected
        }

        let currentBoot = bootSessionID()
        let now = monotonicUptime()
        let candidates = await loadValidTickets(for: accountID, currentBoot: currentBoot, now: now)
        guard !candidates.isEmpty else { return .rejected }

        // Prefer the most recently issued matching ticket.
        let matching = candidates
            .filter { entry in
                entry.ticket.accountID == accountID
                    && entry.ticket.sessionID == sessionID
                    && Self.isRequestedRPID(normalizedRequestedRP, compatibleWith: entry.ticket)
                    && entry.ticket.username.lowercased() == normalizedUser
            }
            .sorted { $0.ticket.issuedAtMonotonicUptime > $1.ticket.issuedAtMonotonicUptime }

        let requestedExcluded = Set(excludedCredentialIDs.filter { !$0.isEmpty })

        for entry in matching {
            let ticket = entry.ticket
            let claimKey = Self.claimAccountKey(for: ticket.id)
            let claimRecord = StoredTicketClaim(
                version: StoredTicketClaim.currentVersion,
                ticketID: ticket.id,
                claimedAtMonotonicUptime: now
            )
            guard let claimData = try? JSONEncoder().encode(claimRecord) else {
                continue
            }

            // Kernel-atomic SecItemAdd (`addSecret`): throws `.duplicate` if any other process or task
            // already claimed this ticket.
            do {
                try await keychain.addSecret(claimData, account: claimKey, biometryGated: false)
            } catch SecurityBridgeError.duplicate {
                continue
            } catch {
                return .rejected
            }

            // Re-verify the ticket key still holds the exact same ticket UUID so a late reader
            // racing with `finalizeClaim` cannot claim a ticket whose deletion already finished.
            let stillPresent: Bool
            if let currentRaw = try? await keychain.getSecret(account: entry.key),
               let currentTicket = Self.decodeTicket(currentRaw),
               currentTicket.id == ticket.id {
                stillPresent = true
            } else {
                stillPresent = false
            }
            guard stillPresent else {
                try? await keychain.removeSecret(account: claimKey)
                continue
            }

            let existingSet = Set(ticket.existingCredentialIDs)
            if !existingSet.isDisjoint(with: requestedExcluded) {
                await finalizeClaim(ticket: ticket)
                return .matchedExcludedCredential
            }
            return .matched(ticket)
        }

        return .rejected
    }

    /// Atomically claims a matching valid ticket across all currently active leased accounts.
    public func claimMatchingAcrossLeases(
        leases: [AutoFillLeaseRecord],
        rpID: String,
        userName: String,
        excludedCredentialIDs: [Data]
    ) async -> (lease: AutoFillLeaseRecord, consumption: ConditionalPasskeyTicketConsumption)? {
        for lease in leases {
            let result = await claimMatching(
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

    /// Completes single-use consumption of a claimed ticket by deleting its ticket Keychain item
    /// first (only if it still matches `ticket.id`) and releasing its claim key ONLY once the
    /// ticket key is confirmed deleted, absent (`.notFound`), or replaced by a different ticket ID.
    public func finalizeClaim(ticket: ConditionalPasskeyUpgradeTicket) async {
        let key = Self.ticketAccountKey(
            accountID: ticket.accountID,
            registrableDomain: ticket.registrableDomain
        )
        let canRemoveClaim: Bool
        do {
            if let raw = try await keychain.getSecret(account: key) {
                if let current = Self.decodeTicket(raw), current.id == ticket.id {
                    do {
                        try await keychain.removeSecret(account: key)
                        canRemoveClaim = true
                    } catch SecurityBridgeError.notFound {
                        canRemoveClaim = true
                    } catch {
                        canRemoveClaim = false
                    }
                } else {
                    canRemoveClaim = true
                }
            } else {
                canRemoveClaim = true
            }
        } catch SecurityBridgeError.notFound {
            canRemoveClaim = true
        } catch {
            // Preserve the claim key across transient Keychain errors so the ticket cannot
            // be re-claimed and double-spent.
            canRemoveClaim = false
        }

        guard canRemoveClaim else { return }
        try? await keychain.removeSecret(account: Self.claimAccountKey(for: ticket.id))
    }

    /// Releases an in-flight claim without deleting the underlying ticket (called when
    /// `AutoFillEventInbox.append` or FIDO2 registration fails transiently before completion).
    public func releaseClaim(ticketID: UUID) async {
        try? await keychain.removeSecret(account: Self.claimAccountKey(for: ticketID))
    }

    // MARK: - Validation & Convenience Consumption

    /// Removes a specific ticket by its `ticketID`.
    public func consume(ticketID: UUID) async {
        if let keys = try? await keychain.listAccounts(prefix: Self.ticketKeyPrefix) {
            for key in keys {
                if let raw = try? await keychain.getSecret(account: key),
                   let decoded = Self.decodeTicket(raw),
                   decoded.id == ticketID {
                    try? await keychain.removeSecret(account: key)
                    break
                }
            }
        }
        try? await keychain.removeSecret(account: Self.claimAccountKey(for: ticketID))
    }

    /// Validates whether an unclaimed valid ticket authorizes a conditional passkey registration
    /// WITHOUT removing a matched ticket yet. Evicts expired/reboot-invalidated tickets immediately.
    public func validateMatching(
        accountID: String,
        sessionID: UUID,
        rpID: String,
        userName: String,
        excludedCredentialIDs: [Data]
    ) async -> ConditionalPasskeyTicketConsumption {
        guard !accountID.isEmpty,
              let normalizedRequestedRP = BlindIndex.normalizeRPID(rpID) else {
            return .rejected
        }
        let normalizedUser = userName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalizedUser.isEmpty else {
            return .rejected
        }

        let currentBoot = bootSessionID()
        let now = monotonicUptime()
        let candidates = await loadValidTickets(for: accountID, currentBoot: currentBoot, now: now)
        let matching = candidates
            .filter { entry in
                entry.ticket.accountID == accountID
                    && entry.ticket.sessionID == sessionID
                    && Self.isRequestedRPID(normalizedRequestedRP, compatibleWith: entry.ticket)
                    && entry.ticket.username.lowercased() == normalizedUser
            }
            .sorted { $0.ticket.issuedAtMonotonicUptime > $1.ticket.issuedAtMonotonicUptime }

        let requestedExcluded = Set(excludedCredentialIDs.filter { !$0.isEmpty })

        for entry in matching {
            let ticket = entry.ticket
            if (try? await keychain.getSecret(account: Self.claimAccountKey(for: ticket.id))) != nil {
                continue
            }
            let existingSet = Set(ticket.existingCredentialIDs)
            if !existingSet.isDisjoint(with: requestedExcluded) {
                return .matchedExcludedCredential
            }
            return .matched(ticket)
        }
        return .rejected
    }

    /// Validates across all currently active leased accounts.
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

    /// Atomically claims and finalizes the matching ticket in a single step.
    public func consumeMatching(
        accountID: String,
        sessionID: UUID,
        rpID: String,
        userName: String,
        excludedCredentialIDs: [Data]
    ) async -> ConditionalPasskeyTicketConsumption {
        let claimed = await claimMatching(
            accountID: accountID,
            sessionID: sessionID,
            rpID: rpID,
            userName: userName,
            excludedCredentialIDs: excludedCredentialIDs
        )
        if case .matched(let ticket) = claimed {
            await finalizeClaim(ticket: ticket)
        }
        return claimed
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

    private func loadValidTickets(
        for accountID: String,
        currentBoot: String,
        now: TimeInterval
    ) async -> [(key: String, ticket: ConditionalPasskeyUpgradeTicket)] {
        guard let keys = try? await keychain.listAccounts(prefix: Self.accountKeyPrefix(for: accountID)) else {
            return []
        }
        var valid: [(key: String, ticket: ConditionalPasskeyUpgradeTicket)] = []
        valid.reserveCapacity(keys.count)

        for key in keys {
            guard let raw = try? await keychain.getSecret(account: key) else {
                continue
            }
            guard let ticket = Self.decodeTicket(raw) else {
                try? await keychain.removeSecret(account: key)
                continue
            }
            let fence = MonotonicSessionFence(
                accountID: ticket.accountID,
                sessionID: ticket.sessionID,
                bootSessionID: ticket.bootSessionID,
                issuedAtMonotonicUptime: ticket.issuedAtMonotonicUptime,
                expiresAtMonotonicUptime: ticket.expiresAtMonotonicUptime
            )
            if fence.evaluate(
                expectedAccountID: ticket.accountID,
                expectedSessionID: ticket.sessionID,
                currentBootSessionID: currentBoot,
                nowMonotonicUptime: now,
                enforceBootAndUptime: true
            ) == .valid {
                valid.append((key: key, ticket: ticket))
            } else {
                try? await keychain.removeSecret(account: key)
                try? await keychain.removeSecret(account: Self.claimAccountKey(for: ticket.id))
            }
        }
        return valid
    }

    private func pruneExcessTickets(
        for accountID: String,
        currentBoot: String,
        now: TimeInterval,
        keepTicketID: UUID
    ) async {
        var valid = await loadValidTickets(for: accountID, currentBoot: currentBoot, now: now)
        guard valid.count > Self.maximumActiveTickets else { return }
        valid.sort { $0.ticket.issuedAtMonotonicUptime < $1.ticket.issuedAtMonotonicUptime }
        let excess = valid.count - Self.maximumActiveTickets
        var removed = 0
        for entry in valid where entry.ticket.id != keepTicketID {
            if removed >= excess { break }
            try? await keychain.removeSecret(account: entry.key)
            try? await keychain.removeSecret(account: Self.claimAccountKey(for: entry.ticket.id))
            removed += 1
        }
    }

    private static func decodeTicket(_ data: Data) -> ConditionalPasskeyUpgradeTicket? {
        guard let stored = try? JSONDecoder().decode(StoredConditionalTicket.self, from: data),
              stored.version == StoredConditionalTicket.currentVersion else {
            return nil
        }
        return stored.ticket
    }
}
