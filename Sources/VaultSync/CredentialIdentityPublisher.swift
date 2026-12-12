import AuthenticationServices
import Foundation
import os
import VaultProtocol

/// Value-type representation of a credential identity published to the system AutoFill store.
public struct PublishedCredentialIdentity: Sendable, Equatable, Hashable {
    /// Opaque v4 account-bound record identifier produced by `CredentialRecordIdentifier.encode`.
    public let recordIdentifier: String
    /// Credential kind (`.password`, `.oneTimeCode`, or `.passkey`).
    public let kind: CredentialRecordIdentifier.Kind
    /// Normalized service domain or WebAuthn RP ID.
    public let serviceIdentifier: String
    /// Display user identifier (username, TOTP label, or passkey userName).
    public let user: String
    /// Normalized WebAuthn Relying Party ID (non-nil for `.passkey`).
    public let rpID: String?
    /// Raw WebAuthn credential identifier bytes (non-nil for `.passkey`).
    public let credentialID: Data?
    /// Raw WebAuthn user handle bytes (non-nil for `.passkey`).
    public let userHandle: Data?
    /// Suggestion ordering priority (higher values rank first in QuickType / AutoFill).
    public let rank: Int

    public init(
        recordIdentifier: String,
        kind: CredentialRecordIdentifier.Kind,
        serviceIdentifier: String,
        user: String,
        rpID: String? = nil,
        credentialID: Data? = nil,
        userHandle: Data? = nil,
        rank: Int = 0
    ) {
        self.recordIdentifier = recordIdentifier
        self.kind = kind
        self.serviceIdentifier = serviceIdentifier
        self.user = user
        self.rpID = rpID
        self.credentialID = credentialID
        self.userHandle = userHandle
        self.rank = rank
    }
}

/// Abstraction for publishing AutoFill credential identities to the OS credential store.
public protocol CredentialIdentityPublishing: Sendable {
    func replaceAll(_ identities: [PublishedCredentialIdentity]) async
    func applyIncremental(
        add: [PublishedCredentialIdentity],
        remove: [PublishedCredentialIdentity]
    ) async
    func removeAll() async
}

/// No-op publisher used by unsigned/local macOS builds and tests without OS AutoFill entitlements.
public struct NoopCredentialIdentityPublisher: CredentialIdentityPublishing {
    public init() {}

    public func replaceAll(_ identities: [PublishedCredentialIdentity]) async {}

    public func applyIncremental(
        add: [PublishedCredentialIdentity],
        remove: [PublishedCredentialIdentity]
    ) async {}

    public func removeAll() async {}
}

/// Coordinates AutoFill credential identity publishing across multiple accounts sharing
/// one underlying `CredentialIdentityPublishing` store (such as `ASCredentialIdentityStore`).
///
/// Ensures one account's first sync (`replaceAll`) or `signOut` (`removeAll`) never wipes
/// another signed-in account's published identities.
public actor MultiAccountIdentityCoordinator {
    private let underlying: any CredentialIdentityPublishing
    private var identitiesByAccount: [String: Set<PublishedCredentialIdentity>] = [:]
    private var hasInitializedStore: Bool = false

    public init(underlying: any CredentialIdentityPublishing) {
        self.underlying = underlying
    }

    /// Returns a `CredentialIdentityPublishing` view scoped strictly to `accountID`.
    public nonisolated func publisher(for accountID: String) -> any CredentialIdentityPublishing {
        AccountScopedIdentityPublisher(accountID: accountID, coordinator: self)
    }

    func replaceAccount(_ accountID: String, with identities: [PublishedCredentialIdentity]) async {
        let newSet = Set(identities)
        let oldSet = identitiesByAccount[accountID] ?? []
        identitiesByAccount[accountID] = newSet

        if !hasInitializedStore {
            hasInitializedStore = true
            let all = Self.sortedUnion(of: identitiesByAccount)
            await underlying.replaceAll(all)
            return
        }

        let otherUnion = Self.unionExcluding(accountID, from: identitiesByAccount)
        let added = newSet.subtracting(oldSet).subtracting(otherUnion)
        let removed = oldSet.subtracting(newSet).subtracting(otherUnion)
        guard !added.isEmpty || !removed.isEmpty else { return }
        await underlying.applyIncremental(
            add: Self.sorted(added),
            remove: Self.sorted(removed)
        )
    }

    func applyAccountIncremental(
        _ accountID: String,
        add: [PublishedCredentialIdentity],
        remove: [PublishedCredentialIdentity]
    ) async {
        guard !add.isEmpty || !remove.isEmpty else { return }
        var current = identitiesByAccount[accountID] ?? []
        let oldSet = current
        current.subtract(remove)
        current.formUnion(add)
        identitiesByAccount[accountID] = current

        if !hasInitializedStore {
            hasInitializedStore = true
            await underlying.replaceAll(Self.sortedUnion(of: identitiesByAccount))
            return
        }

        let otherUnion = Self.unionExcluding(accountID, from: identitiesByAccount)
        let effectiveAdded = current.subtracting(oldSet).subtracting(otherUnion)
        let effectiveRemoved = oldSet.subtracting(current).subtracting(otherUnion)
        guard !effectiveAdded.isEmpty || !effectiveRemoved.isEmpty else { return }
        await underlying.applyIncremental(
            add: Self.sorted(effectiveAdded),
            remove: Self.sorted(effectiveRemoved)
        )
    }

    /// Removes only `accountID`'s published identities, calling `removeAll()` only when no
    /// other accounts retain identities in the shared store.
    public func clearAccount(_ accountID: String) async {
        let removedForAccount = identitiesByAccount.removeValue(forKey: accountID) ?? []
        if identitiesByAccount.isEmpty {
            hasInitializedStore = false
            await underlying.removeAll()
            return
        }

        let remainingUnion = Self.unionExcluding(accountID, from: identitiesByAccount)
        let effectiveRemoved = removedForAccount.subtracting(remainingUnion)
        guard !effectiveRemoved.isEmpty else { return }
        await underlying.applyIncremental(
            add: [],
            remove: Self.sorted(effectiveRemoved)
        )
    }

    private static func unionExcluding(
        _ excludedAccountID: String,
        from map: [String: Set<PublishedCredentialIdentity>]
    ) -> Set<PublishedCredentialIdentity> {
        var result = Set<PublishedCredentialIdentity>()
        for (id, items) in map where id != excludedAccountID {
            result.formUnion(items)
        }
        return result
    }

    private static func sortedUnion(
        of map: [String: Set<PublishedCredentialIdentity>]
    ) -> [PublishedCredentialIdentity] {
        var result = Set<PublishedCredentialIdentity>()
        for items in map.values {
            result.formUnion(items)
        }
        return sorted(result)
    }

    private static func sorted(
        _ set: Set<PublishedCredentialIdentity>
    ) -> [PublishedCredentialIdentity] {
        set.sorted { lhs, rhs in
            if lhs.rank != rhs.rank { return lhs.rank > rhs.rank }
            if lhs.serviceIdentifier != rhs.serviceIdentifier { return lhs.serviceIdentifier < rhs.serviceIdentifier }
            if lhs.user != rhs.user { return lhs.user < rhs.user }
            return lhs.recordIdentifier < rhs.recordIdentifier
        }
    }
}

private struct AccountScopedIdentityPublisher: CredentialIdentityPublishing {
    let accountID: String
    let coordinator: MultiAccountIdentityCoordinator

    func replaceAll(_ identities: [PublishedCredentialIdentity]) async {
        await coordinator.replaceAccount(accountID, with: identities)
    }

    func applyIncremental(
        add: [PublishedCredentialIdentity],
        remove: [PublishedCredentialIdentity]
    ) async {
        await coordinator.applyAccountIncremental(accountID, add: add, remove: remove)
    }

    func removeAll() async {
        await coordinator.clearAccount(accountID)
    }
}

/// Real `AuthenticationServices.ASCredentialIdentityStore` publisher supporting passwords,
/// one-time codes, and FIDO2 passkeys with automatic incremental-update fallback.
public final class ASCredentialIdentityPublisher: CredentialIdentityPublishing, Sendable {
    private let cachedIdentities = OSAllocatedUnfairLock(
        initialState: Set<PublishedCredentialIdentity>()
    )
    private let logger = Logger(
        subsystem: Bundle.main.bundleIdentifier ?? "dev.moooyo.openvault",
        category: "ASCredentialIdentityPublisher"
    )

    public init() {}

    public func replaceAll(_ identities: [PublishedCredentialIdentity]) async {
        cachedIdentities.withLock { state in
            state = Set(identities)
        }

        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else {
            logger.notice("Skipping AutoFill replaceAll (\(identities.count, privacy: .public) identities): credential store is disabled.")
            return
        }

        let converted = identities.compactMap(Self.makeASIdentity)
        do {
            try await store.replaceCredentialIdentities(converted)
            logger.notice("Published \(converted.count, privacy: .public) credential identities to ASCredentialIdentityStore.")
        } catch {
            logger.error("Failed to replace AutoFill credential identities: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
        }
    }

    public func applyIncremental(
        add: [PublishedCredentialIdentity],
        remove: [PublishedCredentialIdentity]
    ) async {
        guard !add.isEmpty || !remove.isEmpty else { return }

        let snapshotAfterUpdate = cachedIdentities.withLock { state -> [PublishedCredentialIdentity] in
            state.subtract(remove)
            state.formUnion(add)
            return Array(state)
        }

        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else {
            logger.notice("Skipping AutoFill incremental update: credential store is disabled.")
            return
        }

        do {
            if state.supportsIncrementalUpdates {
                let toRemove = remove.compactMap(Self.makeASIdentity)
                if !toRemove.isEmpty {
                    try await store.removeCredentialIdentities(toRemove)
                }
                let toAdd = add.compactMap(Self.makeASIdentity)
                if !toAdd.isEmpty {
                    try await store.saveCredentialIdentities(toAdd)
                }
                logger.notice("Applied incremental AutoFill update (+\(toAdd.count, privacy: .public), -\(toRemove.count, privacy: .public)).")
            } else {
                let converted = snapshotAfterUpdate.compactMap(Self.makeASIdentity)
                try await store.replaceCredentialIdentities(converted)
                logger.notice("Replaced \(converted.count, privacy: .public) AutoFill identities (incremental unsupported).")
            }
        } catch {
            logger.error("Failed to update AutoFill credential identities: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
        }
    }

    public func removeAll() async {
        cachedIdentities.withLock { state in
            state.removeAll(keepingCapacity: false)
        }

        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else { return }

        do {
            try await store.removeAllCredentialIdentities()
            logger.notice("Cleared all AutoFill credential identities from ASCredentialIdentityStore.")
        } catch {
            logger.error("Failed to clear AutoFill credential identities: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
        }
    }

    private static func makeASIdentity(_ identity: PublishedCredentialIdentity) -> (any ASCredentialIdentity)? {
        switch identity.kind {
        case .password:
            let serviceType: ASCredentialServiceIdentifier.IdentifierType =
                identity.serviceIdentifier.contains("://") ? .URL : .domain
            let serviceID = ASCredentialServiceIdentifier(
                identifier: identity.serviceIdentifier,
                type: serviceType
            )
            let passwordIdentity = ASPasswordCredentialIdentity(
                serviceIdentifier: serviceID,
                user: identity.user,
                recordIdentifier: identity.recordIdentifier
            )
            passwordIdentity.rank = identity.rank
            return passwordIdentity

        case .oneTimeCode:
            let serviceType: ASCredentialServiceIdentifier.IdentifierType =
                identity.serviceIdentifier.contains("://") ? .URL : .domain
            let serviceID = ASCredentialServiceIdentifier(
                identifier: identity.serviceIdentifier,
                type: serviceType
            )
            let otpIdentity = ASOneTimeCodeCredentialIdentity(
                serviceIdentifier: serviceID,
                label: identity.user,
                recordIdentifier: identity.recordIdentifier
            )
            otpIdentity.rank = identity.rank
            return otpIdentity

        case .passkey:
            guard let rpID = identity.rpID,
                  !rpID.isEmpty,
                  let credentialID = identity.credentialID,
                  !credentialID.isEmpty,
                  let userHandle = identity.userHandle else {
                return nil
            }
            let passkeyIdentity = ASPasskeyCredentialIdentity(
                relyingPartyIdentifier: rpID,
                userName: identity.user,
                credentialID: credentialID,
                userHandle: userHandle,
                recordIdentifier: identity.recordIdentifier
            )
            passkeyIdentity.rank = identity.rank
            return passkeyIdentity
        }
    }
}
