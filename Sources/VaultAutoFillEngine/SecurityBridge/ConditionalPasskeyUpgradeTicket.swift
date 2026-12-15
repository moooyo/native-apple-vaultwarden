import Foundation
import VaultPrimitives

/// Short-lived, one-time authorization ticket issued right after a biometric password AutoFill
/// so a subsequent background `SupportsConditionalPasskeyRegistration` callback can silently
/// upgrade that exact login to a passkey without prompting UI.
public struct ConditionalPasskeyUpgradeTicket: Codable, Sendable, Equatable {
    public let id: UUID
    public let accountID: String
    public let cipherID: String
    public let rpID: String
    public let registrableDomain: String
    public let username: String
    public let existingCredentialIDs: [Data]
    public let expiresAt: Date

    public init(
        id: UUID = UUID(),
        accountID: String,
        cipherID: String,
        rpID: String,
        registrableDomain: String,
        username: String,
        existingCredentialIDs: [Data],
        expiresAt: Date
    ) {
        self.id = id
        self.accountID = accountID
        self.cipherID = cipherID
        self.rpID = rpID
        self.registrableDomain = registrableDomain
        self.username = username
        self.existingCredentialIDs = existingCredentialIDs
        self.expiresAt = expiresAt
    }
}

/// Result of attempting to claim a `ConditionalPasskeyUpgradeTicket`.
public enum ConditionalPasskeyTicketConsumption: Sendable, Equatable {
    case matched(ConditionalPasskeyUpgradeTicket)
    case matchedExcludedCredential
    case rejected
}

/// Lightweight single-item shared Keychain store for conditional passkey upgrade tickets.
public actor ConditionalPasskeyUpgradeTicketStore {
    public static let defaultLifetime: TimeInterval = 180
    public static let ticketKey = "ov.af.cond-ticket"

    private let keychain: KeychainBridge
    private let now: @Sendable () -> Date

    public init(
        keychain: KeychainBridge,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.keychain = keychain
        self.now = now
    }

    /// Issues (or replaces) the single active conditional passkey upgrade ticket.
    @discardableResult
    public func issue(
        accountID: String,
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
              let normalized = BlindIndex.normalizeDomain(domain),
              let rpID = BlindIndex.normalizeRPID(normalized.host),
              let registrable = BlindIndex.normalizeRPID(normalized.registrableDomain) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let ticket = ConditionalPasskeyUpgradeTicket(
            accountID: accountID,
            cipherID: cipherID,
            rpID: rpID,
            registrableDomain: registrable,
            username: trimmedUser,
            existingCredentialIDs: existingCredentialIDs,
            expiresAt: now().addingTimeInterval(lifetime)
        )
        let data = try JSONEncoder().encode(ticket)
        try await keychain.setSecret(data, account: Self.ticketKey, biometryGated: false)
        return ticket
    }

    /// Atomically reads, validates, and deletes the ticket on match (single-use).
    public func claimMatching(
        accountID: String,
        rpID: String,
        userName: String,
        excludedCredentialIDs: [Data]
    ) async -> ConditionalPasskeyTicketConsumption {
        guard !accountID.isEmpty,
              let normalizedRP = BlindIndex.normalizeRPID(rpID) else {
            return .rejected
        }
        let trimmedUser = userName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedUser.isEmpty else { return .rejected }

        guard let raw = try? await keychain.getSecret(account: Self.ticketKey),
              let ticket = try? JSONDecoder().decode(ConditionalPasskeyUpgradeTicket.self, from: raw) else {
            return .rejected
        }

        if now() >= ticket.expiresAt {
            try? await keychain.removeSecret(account: Self.ticketKey)
            return .rejected
        }

        guard ticket.accountID == accountID,
              ticket.username == trimmedUser,
              Self.rpMatchesTicket(requestedRPID: normalizedRP, ticket: ticket) else {
            return .rejected
        }

        // Consume immediately (single-use).
        try? await keychain.removeSecret(account: Self.ticketKey)

        if !excludedCredentialIDs.isEmpty {
            let existingSet = Set(ticket.existingCredentialIDs)
            if excludedCredentialIDs.contains(where: { existingSet.contains($0) }) {
                return .matchedExcludedCredential
            }
        }
        return .matched(ticket)
    }

    /// Restores a previously claimed ticket when registration fails before staging completes.
    public func restore(_ ticket: ConditionalPasskeyUpgradeTicket) async {
        guard now() < ticket.expiresAt,
              let data = try? JSONEncoder().encode(ticket) else {
            return
        }
        try? await keychain.setSecret(data, account: Self.ticketKey, biometryGated: false)
    }

    /// Clears the ticket (if `accountID` is provided, only clears when owned by that account).
    public func clear(accountID: String? = nil) async {
        if let accountID {
            guard !accountID.isEmpty,
                  let raw = try? await keychain.getSecret(account: Self.ticketKey),
                  let ticket = try? JSONDecoder().decode(ConditionalPasskeyUpgradeTicket.self, from: raw),
                  ticket.accountID == accountID else {
                return
            }
        }
        try? await keychain.removeSecret(account: Self.ticketKey)
    }

    private static func rpMatchesTicket(
        requestedRPID: String,
        ticket: ConditionalPasskeyUpgradeTicket
    ) -> Bool {
        guard requestedRPID == ticket.registrableDomain
                || requestedRPID.hasSuffix(".\(ticket.registrableDomain)") else {
            return false
        }
        return ticket.rpID == requestedRPID || ticket.rpID.hasSuffix(".\(requestedRPID)")
    }
}
