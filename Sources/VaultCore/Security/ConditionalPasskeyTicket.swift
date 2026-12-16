import Foundation
import VaultBase

/// Short-lived, single-use authorization ticket issued right after a biometric password AutoFill
/// so Safari's headless `SupportsConditionalPasskeyRegistration` callback can silently upgrade
/// that exact login to a passkey without prompting UI.
public struct ConditionalPasskeyUpgradeTicket: Codable, Sendable, Equatable {
    public let id: UUID
    public let cipherID: String
    public let rpID: String
    public let registrableDomain: String
    public let username: String
    public let existingCredentialIDs: [Data]
    public let expiresAt: Date

    public init(
        id: UUID = UUID(),
        cipherID: String,
        rpID: String,
        registrableDomain: String,
        username: String,
        existingCredentialIDs: [Data],
        expiresAt: Date
    ) {
        self.id = id
        self.cipherID = cipherID
        self.rpID = rpID
        self.registrableDomain = registrableDomain
        self.username = username
        self.existingCredentialIDs = existingCredentialIDs
        self.expiresAt = expiresAt
    }
}

public enum ConditionalPasskeyTicketConsumption: Sendable, Equatable {
    case matched(ConditionalPasskeyUpgradeTicket)
    case matchedExcludedCredential
    case rejected
}

/// Single-slot shared Keychain store for conditional passkey upgrade tickets.
public actor ConditionalPasskeyTicketStore {
    public static let defaultLifetime: TimeInterval = 180

    private let keychain: KeychainStore
    private let now: @Sendable () -> Date

    public init(
        keychain: KeychainStore,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.keychain = keychain
        self.now = now
    }

    @discardableResult
    public func issue(
        cipherID: String,
        domain: String,
        username: String,
        existingCredentialIDs: [Data],
        lifetime: TimeInterval = ConditionalPasskeyTicketStore.defaultLifetime
    ) async throws -> ConditionalPasskeyUpgradeTicket {
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cipherID.isEmpty,
              !trimmedUser.isEmpty,
              lifetime > 0,
              let normalized = DomainNormalizer.normalizeDomain(domain),
              let rpID = DomainNormalizer.normalizeRPID(normalized.host),
              let registrable = DomainNormalizer.normalizeRPID(normalized.registrableDomain) else {
            throw SecurityBridgeError.invalidEnvelope
        }

        let ticket = ConditionalPasskeyUpgradeTicket(
            cipherID: cipherID,
            rpID: rpID,
            registrableDomain: registrable,
            username: trimmedUser,
            existingCredentialIDs: existingCredentialIDs,
            expiresAt: now().addingTimeInterval(lifetime)
        )
        let data = try JSONEncoder().encode(ticket)
        try await keychain.setSecret(data, item: OpenVaultConstants.KeychainItem.conditionalPasskeyTicket)
        return ticket
    }

    /// Reads, validates (case-insensitive username + RP domain match), and deletes the ticket.
    public func claimMatching(
        rpID: String,
        userName: String,
        excludedCredentialIDs: [Data]
    ) async -> ConditionalPasskeyTicketConsumption {
        guard let normalizedRP = DomainNormalizer.normalizeRPID(rpID) else {
            return .rejected
        }
        let trimmedUser = userName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedUser.isEmpty else { return .rejected }

        guard let raw = try? await keychain.getSecret(item: OpenVaultConstants.KeychainItem.conditionalPasskeyTicket),
              let ticket = try? JSONDecoder().decode(ConditionalPasskeyUpgradeTicket.self, from: raw) else {
            return .rejected
        }

        if now() >= ticket.expiresAt {
            try? await keychain.removeSecret(item: OpenVaultConstants.KeychainItem.conditionalPasskeyTicket)
            return .rejected
        }

        guard ticket.username.lowercased() == trimmedUser.lowercased(),
              Self.rpMatchesTicket(requestedRPID: normalizedRP, ticket: ticket) else {
            return .rejected
        }

        try? await keychain.removeSecret(item: OpenVaultConstants.KeychainItem.conditionalPasskeyTicket)

        if !excludedCredentialIDs.isEmpty {
            let existingSet = Set(ticket.existingCredentialIDs)
            if excludedCredentialIDs.contains(where: { existingSet.contains($0) }) {
                return .matchedExcludedCredential
            }
        }
        return .matched(ticket)
    }

    public func restore(_ ticket: ConditionalPasskeyUpgradeTicket) async {
        guard now() < ticket.expiresAt,
              let data = try? JSONEncoder().encode(ticket) else {
            return
        }
        try? await keychain.setSecret(data, item: OpenVaultConstants.KeychainItem.conditionalPasskeyTicket)
    }

    public func clear() async {
        try? await keychain.removeSecret(item: OpenVaultConstants.KeychainItem.conditionalPasskeyTicket)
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
