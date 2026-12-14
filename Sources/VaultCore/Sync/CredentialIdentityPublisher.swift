import AuthenticationServices
import Foundation
import os
import VaultPrimitives

/// Value-type representation of a credential identity published to the system AutoFill store.
public struct PublishedCredentialIdentity: Sendable, Equatable, Hashable, Codable {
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

    /// Outcome-reporting variants returning `true` only when the underlying store accepted the write.
    func replaceAllReturningSuccess(_ identities: [PublishedCredentialIdentity]) async -> Bool
    func applyIncrementalReturningSuccess(
        add: [PublishedCredentialIdentity],
        remove: [PublishedCredentialIdentity]
    ) async -> Bool
    func removeAllReturningSuccess() async -> Bool
}

public extension CredentialIdentityPublishing {
    func replaceAllReturningSuccess(_ identities: [PublishedCredentialIdentity]) async -> Bool {
        await replaceAll(identities)
        return true
    }

    func applyIncrementalReturningSuccess(
        add: [PublishedCredentialIdentity],
        remove: [PublishedCredentialIdentity]
    ) async -> Bool {
        await applyIncremental(add: add, remove: remove)
        return true
    }

    func removeAllReturningSuccess() async -> Bool {
        await removeAll()
        return true
    }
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

/// Propagate the initiating host session through the system publisher's
/// account-only callback. A missing value never authorizes host persistence.
enum IdentityPublicationContext {
    @TaskLocal static var lease: AccountSessionLease?
}

/// Coordinates AutoFill credential identity publishing across multiple accounts sharing
/// one underlying `CredentialIdentityPublishing` store (such as `ASCredentialIdentityStore`).
///
/// Ensures one account's first sync (`replaceAll`) or `signOut` (`removeAll`) never wipes
/// another signed-in account's published identities, and never wipes existing OS AutoFill
/// identities during cold-launch incremental edits before the first full sync completes.
public actor MultiAccountIdentityCoordinator {
    private let publicationGate = VaultMutationCoordinator()
    private let underlying: any CredentialIdentityPublishing
    private let coldLaunchSeedProvider: (@Sendable () async throws -> [String: Set<PublishedCredentialIdentity>])?
    private let onAccountIdentitiesCommitted: (@Sendable (String, Set<PublishedCredentialIdentity>) async throws -> Void)?
    private let onAccountIdentitiesCleared: (@Sendable (String) async throws -> Void)?
    private var identitiesByAccount: [String: Set<PublishedCredentialIdentity>] = [:]
    private var hasInitializedStore: Bool = false
    private var hasHydratedColdLaunchSeed: Bool = false

    public init(
        underlying: any CredentialIdentityPublishing,
        coldLaunchSeedProvider: (@Sendable () async throws -> [String: Set<PublishedCredentialIdentity>])? = nil,
        onAccountIdentitiesCommitted: (@Sendable (String, Set<PublishedCredentialIdentity>) async throws -> Void)? = nil,
        onAccountIdentitiesCleared: (@Sendable (String) async throws -> Void)? = nil
    ) {
        self.underlying = underlying
        self.coldLaunchSeedProvider = coldLaunchSeedProvider
        self.onAccountIdentitiesCommitted = onAccountIdentitiesCommitted
        self.onAccountIdentitiesCleared = onAccountIdentitiesCleared
    }

    private func hydrateColdLaunchSeedIfNeeded() async throws {
        guard !hasHydratedColdLaunchSeed, let provider = coldLaunchSeedProvider else {
            return
        }
        let persisted = try await provider()
        hasHydratedColdLaunchSeed = true
        for (accountID, items) in persisted where identitiesByAccount[accountID] == nil {
            identitiesByAccount[accountID] = items
        }
    }

    var isStoreInitializedForTesting: Bool {
        hasInitializedStore
    }

    func trackedIdentitiesForTesting(accountID: String) -> Set<PublishedCredentialIdentity> {
        identitiesByAccount[accountID] ?? []
    }

    /// Returns a `CredentialIdentityPublishing` view scoped strictly to `accountID`.
    public nonisolated func publisher(for accountID: String) -> any CredentialIdentityPublishing {
        AccountScopedIdentityPublisher(accountID: accountID, coordinator: self)
    }

    @discardableResult
    func replaceAccount(_ accountID: String, with identities: [PublishedCredentialIdentity]) async -> Bool {
        (try? await publicationGate.run { [self] in
            try await performReplaceAccount(accountID, with: identities)
        }) ?? false
    }

    private func performReplaceAccount(_ accountID: String, with identities: [PublishedCredentialIdentity]) async throws -> Bool {
        try await hydrateColdLaunchSeedIfNeeded()
        let newSet = Set(identities)
        let oldSet = identitiesByAccount[accountID] ?? []

        if !hasInitializedStore {
            var candidateMap = identitiesByAccount
            candidateMap[accountID] = newSet
            let all = Self.sortedUnion(of: candidateMap)
            let succeeded = await underlying.replaceAllReturningSuccess(all)
            guard succeeded else { return false }
            identitiesByAccount[accountID] = newSet
            hasInitializedStore = true
            try await onAccountIdentitiesCommitted?(accountID, newSet)
            return true
        }

        let otherUnion = Self.unionExcluding(accountID, from: identitiesByAccount)
        let added = newSet.subtracting(oldSet).subtracting(otherUnion)
        let removed = oldSet.subtracting(newSet).subtracting(otherUnion)
        if added.isEmpty && removed.isEmpty {
            identitiesByAccount[accountID] = newSet
            try await onAccountIdentitiesCommitted?(accountID, newSet)
            return true
        }
        let succeeded = await underlying.applyIncrementalReturningSuccess(
            add: Self.sorted(added),
            remove: Self.sorted(removed)
        )
        guard succeeded else { return false }
        identitiesByAccount[accountID] = newSet
        try await onAccountIdentitiesCommitted?(accountID, newSet)
        return true
    }

    @discardableResult
    func applyAccountIncremental(
        _ accountID: String,
        add: [PublishedCredentialIdentity],
        remove: [PublishedCredentialIdentity]
    ) async -> Bool {
        (try? await publicationGate.run { [self] in
            try await performApplyAccountIncremental(accountID, add: add, remove: remove)
        }) ?? false
    }

    private func performApplyAccountIncremental(
        _ accountID: String,
        add: [PublishedCredentialIdentity],
        remove: [PublishedCredentialIdentity]
    ) async throws -> Bool {
        guard !add.isEmpty || !remove.isEmpty else { return true }
        try await hydrateColdLaunchSeedIfNeeded()

        // On cold launch before the first full sync (`!hasInitializedStore`), NEVER call
        // `replaceAll` with just a single mutated cipher — apply the incremental diff directly
        // so existing OS AutoFill identities remain intact until a full sync reconciles them.
        if !hasInitializedStore {
            let otherUnion = Self.unionExcluding(accountID, from: identitiesByAccount)
            let addSet = Set(add)
            let removeSet = Set(remove).subtracting(addSet).subtracting(otherUnion)
            guard !addSet.isEmpty || !removeSet.isEmpty else { return true }
            let succeeded = await underlying.applyIncrementalReturningSuccess(
                add: Self.sorted(addSet),
                remove: Self.sorted(removeSet)
            )
            guard succeeded else { return false }
            var updated = identitiesByAccount[accountID] ?? []
            updated.subtract(remove)
            updated.formUnion(add)
            identitiesByAccount[accountID] = updated
            try await onAccountIdentitiesCommitted?(accountID, updated)
            return true
        }

        let oldSet = identitiesByAccount[accountID] ?? []
        var nextSet = oldSet
        nextSet.subtract(remove)
        nextSet.formUnion(add)

        let otherUnion = Self.unionExcluding(accountID, from: identitiesByAccount)
        let effectiveAdded = nextSet.subtracting(oldSet).subtracting(otherUnion)
        let effectiveRemoved = oldSet.subtracting(nextSet).subtracting(otherUnion)
        if effectiveAdded.isEmpty && effectiveRemoved.isEmpty {
            identitiesByAccount[accountID] = nextSet
            try await onAccountIdentitiesCommitted?(accountID, nextSet)
            return true
        }
        let succeeded = await underlying.applyIncrementalReturningSuccess(
            add: Self.sorted(effectiveAdded),
            remove: Self.sorted(effectiveRemoved)
        )
        guard succeeded else { return false }
        var updated = identitiesByAccount[accountID] ?? []
        updated.subtract(remove)
        updated.formUnion(add)
        identitiesByAccount[accountID] = updated
        try await onAccountIdentitiesCommitted?(accountID, updated)
        return true
    }

    /// Removes only `accountID`'s published identities, calling `removeAll()` only when no
    /// other accounts retain identities in the shared store.
    public func clearAccount(_ accountID: String) async {
        _ = await clearAccountReturningSuccess(accountID)
    }

    @discardableResult
    func clearAccountReturningSuccess(_ accountID: String) async -> Bool {
        (try? await publicationGate.run { [self] in
            try await performClearAccountReturningSuccess(accountID)
        }) ?? false
    }

    private func performClearAccountReturningSuccess(_ accountID: String) async throws -> Bool {
        try await hydrateColdLaunchSeedIfNeeded()
        let removedForAccount = identitiesByAccount[accountID] ?? []
        let hasOtherAccounts = identitiesByAccount.keys.contains { $0 != accountID }

        if !hasOtherAccounts {
            let succeeded = await underlying.removeAllReturningSuccess()
            guard succeeded else { return false }
            identitiesByAccount.removeValue(forKey: accountID)
            hasInitializedStore = false
            try await onAccountIdentitiesCleared?(accountID)
            return true
        }

        let remainingUnion = Self.unionExcluding(accountID, from: identitiesByAccount)
        let effectiveRemoved = removedForAccount.subtracting(remainingUnion)
        if effectiveRemoved.isEmpty {
            identitiesByAccount.removeValue(forKey: accountID)
            try await onAccountIdentitiesCleared?(accountID)
            return true
        }
        let succeeded = await underlying.applyIncrementalReturningSuccess(
            add: [],
            remove: Self.sorted(effectiveRemoved)
        )
        guard succeeded else { return false }
        identitiesByAccount.removeValue(forKey: accountID)
        try await onAccountIdentitiesCleared?(accountID)
        return true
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
        _ = await coordinator.replaceAccount(accountID, with: identities)
    }

    func applyIncremental(
        add: [PublishedCredentialIdentity],
        remove: [PublishedCredentialIdentity]
    ) async {
        _ = await coordinator.applyAccountIncremental(accountID, add: add, remove: remove)
    }

    func removeAll() async {
        _ = await coordinator.clearAccountReturningSuccess(accountID)
    }

    func replaceAllReturningSuccess(_ identities: [PublishedCredentialIdentity]) async -> Bool {
        await coordinator.replaceAccount(accountID, with: identities)
    }

    func applyIncrementalReturningSuccess(
        add: [PublishedCredentialIdentity],
        remove: [PublishedCredentialIdentity]
    ) async -> Bool {
        await coordinator.applyAccountIncremental(accountID, add: add, remove: remove)
    }

    func removeAllReturningSuccess() async -> Bool {
        await coordinator.clearAccountReturningSuccess(accountID)
    }
}

struct ASCredentialStoreState: Sendable {
    let isEnabled: Bool
    let supportsIncrementalUpdates: Bool
}

protocol ASCredentialStoreClient: Sendable {
    func state() async -> ASCredentialStoreState
    func replaceCredentialIdentities(_ identities: [PublishedCredentialIdentity]) async throws -> Int
    func saveCredentialIdentities(_ identities: [PublishedCredentialIdentity]) async throws -> Int
    func removeCredentialIdentities(_ identities: [PublishedCredentialIdentity]) async throws -> Int
    func removeAllCredentialIdentities() async throws
}

private struct SystemASCredentialStoreClient: ASCredentialStoreClient {
    func state() async -> ASCredentialStoreState {
        let storeState = await ASCredentialIdentityStore.shared.state()
        return ASCredentialStoreState(
            isEnabled: storeState.isEnabled,
            supportsIncrementalUpdates: storeState.supportsIncrementalUpdates
        )
    }

    func replaceCredentialIdentities(_ identities: [PublishedCredentialIdentity]) async throws -> Int {
        let converted = identities.compactMap(ASCredentialIdentityPublisher.makeASIdentity)
        try await ASCredentialIdentityStore.shared.replaceCredentialIdentities(converted)
        return converted.count
    }

    func saveCredentialIdentities(_ identities: [PublishedCredentialIdentity]) async throws -> Int {
        let converted = identities.compactMap(ASCredentialIdentityPublisher.makeASIdentity)
        if !converted.isEmpty {
            try await ASCredentialIdentityStore.shared.saveCredentialIdentities(converted)
        }
        return converted.count
    }

    func removeCredentialIdentities(_ identities: [PublishedCredentialIdentity]) async throws -> Int {
        let converted = identities.compactMap(ASCredentialIdentityPublisher.makeASIdentity)
        if !converted.isEmpty {
            try await ASCredentialIdentityStore.shared.removeCredentialIdentities(converted)
        }
        return converted.count
    }

    func removeAllCredentialIdentities() async throws {
        try await ASCredentialIdentityStore.shared.removeAllCredentialIdentities()
    }
}

/// Real `AuthenticationServices.ASCredentialIdentityStore` publisher supporting passwords,
/// one-time codes, and FIDO2 passkeys with automatic incremental-update fallback.
public final class ASCredentialIdentityPublisher: CredentialIdentityPublishing, Sendable {
    private let storeClient: any ASCredentialStoreClient
    private let cachedIdentities = OSAllocatedUnfairLock(
        initialState: Set<PublishedCredentialIdentity>()
    )
    private let logger = Logger(
        subsystem: Bundle.main.bundleIdentifier ?? "dev.moooyo.openvault",
        category: "ASCredentialIdentityPublisher"
    )

    public convenience init() {
        self.init(storeClient: SystemASCredentialStoreClient())
    }

    init(storeClient: any ASCredentialStoreClient) {
        self.storeClient = storeClient
    }

    var cachedPublishedIdentitiesForTesting: Set<PublishedCredentialIdentity> {
        cachedIdentities.withLock { $0 }
    }

    public func replaceAll(_ identities: [PublishedCredentialIdentity]) async {
        _ = await replaceAllReturningSuccess(identities)
    }

    @discardableResult
    public func replaceAllReturningSuccess(_ identities: [PublishedCredentialIdentity]) async -> Bool {
        let state = await storeClient.state()
        guard state.isEnabled else {
            logger.notice("Skipping AutoFill replaceAll (\(identities.count, privacy: .public) identities): credential store is disabled.")
            return false
        }

        do {
            let publishedCount = try await storeClient.replaceCredentialIdentities(identities)
            guard publishedCount == identities.count else { return false }
            cachedIdentities.withLock { cached in
                cached = Set(identities)
            }
            logger.notice("Published \(publishedCount, privacy: .public) credential identities to ASCredentialIdentityStore.")
            return true
        } catch {
            logger.error("Failed to replace AutoFill credential identities: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
            return false
        }
    }

    public func applyIncremental(
        add: [PublishedCredentialIdentity],
        remove: [PublishedCredentialIdentity]
    ) async {
        _ = await applyIncrementalReturningSuccess(add: add, remove: remove)
    }

    @discardableResult
    public func applyIncrementalReturningSuccess(
        add: [PublishedCredentialIdentity],
        remove: [PublishedCredentialIdentity]
    ) async -> Bool {
        guard !add.isEmpty || !remove.isEmpty else { return true }

        let state = await storeClient.state()
        guard state.isEnabled else {
            logger.notice("Skipping AutoFill incremental update: credential store is disabled.")
            return false
        }

        let candidateSnapshot = cachedIdentities.withLock { current -> Set<PublishedCredentialIdentity> in
            var next = current
            next.subtract(remove)
            next.formUnion(add)
            return next
        }

        do {
            if state.supportsIncrementalUpdates {
                let removedCount = try await storeClient.removeCredentialIdentities(remove)
                let addedCount = try await storeClient.saveCredentialIdentities(add)
                guard addedCount == add.count, removedCount == remove.count else { return false }
                cachedIdentities.withLock { current in
                    current.subtract(remove)
                    current.formUnion(add)
                }
                logger.notice("Applied incremental AutoFill update (+\(addedCount, privacy: .public), -\(removedCount, privacy: .public)).")
            } else {
                let publishedCount = try await storeClient.replaceCredentialIdentities(Array(candidateSnapshot))
                guard publishedCount == candidateSnapshot.count else { return false }
                cachedIdentities.withLock { current in
                    current = candidateSnapshot
                }
                logger.notice("Replaced \(publishedCount, privacy: .public) AutoFill identities (incremental unsupported).")
            }
            return true
        } catch {
            logger.error("Failed to update AutoFill credential identities: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
            return false
        }
    }

    public func removeAll() async {
        _ = await removeAllReturningSuccess()
    }

    @discardableResult
    public func removeAllReturningSuccess() async -> Bool {
        let state = await storeClient.state()
        guard state.isEnabled else { return false }

        do {
            try await storeClient.removeAllCredentialIdentities()
            cachedIdentities.withLock { current in
                current.removeAll(keepingCapacity: false)
            }
            logger.notice("Cleared all AutoFill credential identities from ASCredentialIdentityStore.")
            return true
        } catch {
            logger.error("Failed to clear AutoFill credential identities: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
            return false
        }
    }

    fileprivate static func makeASIdentity(_ identity: PublishedCredentialIdentity) -> (any ASCredentialIdentity)? {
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
