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
        id: UUID = UUID(), accountID: String, sessionID: UUID, bootSessionID: String,
        cipherID: String, rpID: String, registrableDomain: String, username: String,
        existingCredentialIDs: [Data], issuedAtMonotonicUptime: TimeInterval, expiresAtMonotonicUptime: TimeInterval
    ) {
        self.id = id; self.accountID = accountID; self.sessionID = sessionID
        self.bootSessionID = bootSessionID; self.cipherID = cipherID; self.rpID = rpID
        self.registrableDomain = registrableDomain; self.username = username
        self.existingCredentialIDs = existingCredentialIDs
        self.issuedAtMonotonicUptime = issuedAtMonotonicUptime
        self.expiresAtMonotonicUptime = expiresAtMonotonicUptime
    }
}

/// Result of attempting to claim a `ConditionalPasskeyUpgradeTicket`.
public enum ConditionalPasskeyTicketConsumption: Sendable, Equatable {
    case matched(ConditionalPasskeyUpgradeTicket)
    case matchedExcludedCredential
    case rejected
}

private struct StoredConditionalTicket: Codable, Sendable, Equatable {
    static let currentVersion = 3
    let version: Int
    let ticket: ConditionalPasskeyUpgradeTicket
}

/// Shared-Keychain store managing per-`(accountID, registrableDomain)` conditional passkey
/// upgrade tickets (`openvault.autofill.cond-ticket.v3|<accountTag>|<domainTag>`).
public actor ConditionalPasskeyUpgradeTicketStore {
    public static let defaultLifetime: TimeInterval = 180
    public static let maximumActiveTickets: Int = 4
    public static let ticketKeyPrefix = "openvault.autofill.cond-ticket.v3|"
    private static let maximumTrackedConsumedIDs = 64

    private let keychain: KeychainBridge
    private let monotonicUptime: @Sendable () -> TimeInterval
    private let bootSessionID: @Sendable () -> String

    private var inFlightClaims: [UUID: ConditionalPasskeyUpgradeTicket] = [:]
    private var consumedTicketIDs: [UUID] = []

    public init(
        keychain: KeychainBridge,
        monotonicUptime: @escaping @Sendable () -> TimeInterval = { SystemMonotonicClock.continuousSeconds() },
        bootSessionID: @escaping @Sendable () -> String = { SystemBootSession.currentID() }
    ) {
        self.keychain = keychain
        self.monotonicUptime = monotonicUptime
        self.bootSessionID = bootSessionID
    }

    private static func sha256Tag(prefix: String, value: String) -> String {
        SHA256.hash(data: Data("\(prefix)\(value)".utf8)).prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    public static func accountTag(for accountID: String) -> String {
        sha256Tag(prefix: "OpenVault.ConditionalTicket.AccountTag.v1:", value: accountID)
    }

    public static func domainTag(for registrableDomain: String) -> String {
        sha256Tag(
            prefix: "OpenVault.ConditionalTicket.DomainTag.v1:",
            value: registrableDomain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        )
    }

    public static func ticketAccountKey(accountID: String, registrableDomain: String) -> String {
        "\(ticketKeyPrefix)\(accountTag(for: accountID))|\(domainTag(for: registrableDomain))"
    }

    private static func accountKeyPrefix(for accountID: String) -> String {
        "\(ticketKeyPrefix)\(accountTag(for: accountID))|"
    }

    /// Issues (or replaces for the same `(accountID, registrableDomain)`) a conditional passkey
    /// upgrade ticket in Keychain while retaining up to `maximumActiveTickets` per account.
    @discardableResult
    public func issue(
        accountID: String, sessionID: UUID, cipherID: String, domain: String,
        username: String, existingCredentialIDs: [Data],
        lifetime: TimeInterval = ConditionalPasskeyUpgradeTicketStore.defaultLifetime
    ) async throws -> ConditionalPasskeyUpgradeTicket {
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !accountID.isEmpty, !cipherID.isEmpty, !trimmedUser.isEmpty, lifetime > 0,
              let normalizedDomain = BlindIndex.normalizeDomain(domain),
              let normalizedRPID = BlindIndex.normalizeRPID(normalizedDomain.host) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let currentBoot = bootSessionID()
        guard !currentBoot.isEmpty else { throw SecurityBridgeError.unavailable }

        let now = monotonicUptime()
        let ticket = ConditionalPasskeyUpgradeTicket(
            accountID: accountID, sessionID: sessionID, bootSessionID: currentBoot,
            cipherID: cipherID, rpID: normalizedRPID,
            registrableDomain: normalizedDomain.registrableDomain,
            username: trimmedUser,
            existingCredentialIDs: Array(Set(existingCredentialIDs.filter { !$0.isEmpty })),
            issuedAtMonotonicUptime: now, expiresAtMonotonicUptime: now + lifetime
        )

        let targetKey = Self.ticketAccountKey(accountID: accountID, registrableDomain: normalizedDomain.registrableDomain)
        let encoded = try JSONEncoder().encode(StoredConditionalTicket(version: StoredConditionalTicket.currentVersion, ticket: ticket))
        try await keychain.setSecret(encoded, account: targetKey, biometryGated: false)
        await pruneExcessTickets(for: accountID, currentBoot: currentBoot, now: now, keepTicketID: ticket.id)
        return ticket
    }

    /// Clears all stored conditional upgrade tickets across every account.
    public func clear() async {
        inFlightClaims.removeAll()
        consumedTicketIDs.removeAll()
        if let keys = try? await keychain.listAccounts(prefix: Self.ticketKeyPrefix) {
            for key in keys { try? await keychain.removeSecret(account: key) }
        }
    }

    /// Clears only conditional upgrade tickets belonging to `accountID`.
    public func clear(accountID: String) async {
        guard !accountID.isEmpty else { return }
        inFlightClaims = inFlightClaims.filter { $0.value.accountID != accountID }
        if let keys = try? await keychain.listAccounts(prefix: Self.accountKeyPrefix(for: accountID)) {
            for key in keys { try? await keychain.removeSecret(account: key) }
        }
    }

    // MARK: - Single-Use Claim Protocol

    /// Finds a valid matching ticket, immediately removes its Keychain item, and stores it in
    /// `inFlightClaims` until `finalizeClaim(ticket:)` or `releaseClaim(ticketID:)`.
    public func claimMatching(
        accountID: String, sessionID: UUID, rpID: String, userName: String, excludedCredentialIDs: [Data]
    ) async -> ConditionalPasskeyTicketConsumption {
        guard !accountID.isEmpty, let normalizedRequestedRP = BlindIndex.normalizeRPID(rpID) else { return .rejected }
        let normalizedUser = userName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalizedUser.isEmpty else { return .rejected }

        let candidates = await loadValidTickets(for: accountID, currentBoot: bootSessionID(), now: monotonicUptime())
        let matching = candidates
            .filter {
                $0.ticket.accountID == accountID && $0.ticket.sessionID == sessionID
                    && Self.isRequestedRPID(normalizedRequestedRP, compatibleWith: $0.ticket)
                    && $0.ticket.username.lowercased() == normalizedUser
            }
            .sorted { $0.ticket.issuedAtMonotonicUptime > $1.ticket.issuedAtMonotonicUptime }

        let requestedExcluded = Set(excludedCredentialIDs.filter { !$0.isEmpty })

        for entry in matching {
            let ticket = entry.ticket
            guard inFlightClaims[ticket.id] == nil, !consumedTicketIDs.contains(ticket.id) else { continue }

            // Reserve synchronously before awaiting Keychain deletion to prevent actor-reentrancy double-claims.
            inFlightClaims[ticket.id] = ticket
            do {
                try await keychain.removeSecret(account: entry.key)
            } catch {
                inFlightClaims.removeValue(forKey: ticket.id)
                return .rejected
            }

            if !Set(ticket.existingCredentialIDs).isDisjoint(with: requestedExcluded) {
                inFlightClaims.removeValue(forKey: ticket.id)
                recordConsumed(ticket.id)
                return .matchedExcludedCredential
            }
            return .matched(ticket)
        }
        return .rejected
    }

    /// Claims a matching valid ticket across all currently active leased accounts.
    public func claimMatchingAcrossLeases(
        leases: [AutoFillLeaseRecord], rpID: String, userName: String, excludedCredentialIDs: [Data]
    ) async -> (lease: AutoFillLeaseRecord, consumption: ConditionalPasskeyTicketConsumption)? {
        for lease in leases {
            let result = await claimMatching(
                accountID: lease.accountID, sessionID: lease.sessionID,
                rpID: rpID, userName: userName, excludedCredentialIDs: excludedCredentialIDs
            )
            if case .rejected = result { continue }
            return (lease, result)
        }
        return nil
    }

    /// Completes single-use consumption of a claimed ticket (Keychain item is already deleted).
    public func finalizeClaim(ticket: ConditionalPasskeyUpgradeTicket) async {
        inFlightClaims.removeValue(forKey: ticket.id)
        recordConsumed(ticket.id)
    }

    /// Releases an in-flight claim after a transient failure, writing the ticket back to Keychain
    /// if it is still valid and has not been superseded for the same domain.
    public func releaseClaim(ticketID: UUID) async {
        guard let ticket = inFlightClaims.removeValue(forKey: ticketID),
              Self.isValid(ticket, currentBoot: bootSessionID(), now: monotonicUptime()),
              let encoded = try? JSONEncoder().encode(StoredConditionalTicket(version: StoredConditionalTicket.currentVersion, ticket: ticket)) else {
            return
        }
        let targetKey = Self.ticketAccountKey(accountID: ticket.accountID, registrableDomain: ticket.registrableDomain)
        try? await keychain.addSecret(encoded, account: targetKey, biometryGated: false)
    }

    /// Verifies that the requested WebAuthn `rpID` is a valid relying party for the host
    /// where the user just filled their password.
    public static func isRequestedRPID(_ requestedRPID: String, compatibleWith ticket: ConditionalPasskeyUpgradeTicket) -> Bool {
        let req = requestedRPID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let host = ticket.rpID.lowercased()
        let registrable = ticket.registrableDomain.lowercased()
        guard !req.isEmpty, !host.isEmpty, !registrable.isEmpty else { return false }
        return req == host || req == registrable || (host.hasSuffix("." + req) && req.hasSuffix("." + registrable))
    }

    // MARK: - Private Helpers

    private func recordConsumed(_ ticketID: UUID) {
        consumedTicketIDs.append(ticketID)
        if consumedTicketIDs.count > Self.maximumTrackedConsumedIDs {
            consumedTicketIDs.removeFirst(consumedTicketIDs.count - Self.maximumTrackedConsumedIDs)
        }
    }

    private static func isValid(_ ticket: ConditionalPasskeyUpgradeTicket, currentBoot: String, now: TimeInterval) -> Bool {
        MonotonicSessionFence(
            accountID: ticket.accountID, sessionID: ticket.sessionID, bootSessionID: ticket.bootSessionID,
            issuedAtMonotonicUptime: ticket.issuedAtMonotonicUptime, expiresAtMonotonicUptime: ticket.expiresAtMonotonicUptime
        ).evaluate(
            expectedAccountID: ticket.accountID, expectedSessionID: ticket.sessionID,
            currentBootSessionID: currentBoot, nowMonotonicUptime: now, enforceBootAndUptime: true
        ) == .valid
    }

    private func loadValidTickets(for accountID: String, currentBoot: String, now: TimeInterval) async -> [(key: String, ticket: ConditionalPasskeyUpgradeTicket)] {
        guard let keys = try? await keychain.listAccounts(prefix: Self.accountKeyPrefix(for: accountID)) else { return [] }
        var valid: [(key: String, ticket: ConditionalPasskeyUpgradeTicket)] = []
        valid.reserveCapacity(keys.count)
        for key in keys {
            guard let raw = try? await keychain.getSecret(account: key) else { continue }
            guard let ticket = Self.decodeTicket(raw), Self.isValid(ticket, currentBoot: currentBoot, now: now) else {
                try? await keychain.removeSecret(account: key)
                continue
            }
            valid.append((key: key, ticket: ticket))
        }
        return valid
    }

    private func pruneExcessTickets(for accountID: String, currentBoot: String, now: TimeInterval, keepTicketID: UUID) async {
        var valid = await loadValidTickets(for: accountID, currentBoot: currentBoot, now: now)
        guard valid.count > Self.maximumActiveTickets else { return }
        valid.sort { $0.ticket.issuedAtMonotonicUptime < $1.ticket.issuedAtMonotonicUptime }
        var removed = 0
        for entry in valid where entry.ticket.id != keepTicketID {
            if removed >= valid.count - Self.maximumActiveTickets { break }
            try? await keychain.removeSecret(account: entry.key)
            removed += 1
        }
    }

    private static func decodeTicket(_ data: Data) -> ConditionalPasskeyUpgradeTicket? {
        guard let stored = try? JSONDecoder().decode(StoredConditionalTicket.self, from: data),
              stored.version == StoredConditionalTicket.currentVersion else { return nil }
        return stored.ticket
    }
}
