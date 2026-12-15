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

/// Coordinates AutoFill credential identity publishing across multiple accounts sharing
/// one underlying `CredentialIdentityPublishing` store (such as `ASCredentialIdentityStore`).
///
/// Single owner of per-account published identity state, epoch fencing, cold-launch seeding,
/// and multi-account union diffing so one account's first sync (`replaceAll`) or sign-out
/// (`removeAll`) never wipes another signed-in account's published identities.
///
/// Consistency invariants:
/// - Explicit `lease` propagation (never implicit `@TaskLocal`).
/// - Per-account `expectedEpoch` re-checked after every async suspension (cold-launch hydration,
///   SQLite persistence, and OS store writes).
/// - SQLite persistence commits BEFORE mutating the OS credential store and in-memory map, so
///   a DB or lease error never creates split-brain between SQLite and `ASCredentialIdentityStore`.
/// - OS store write failures reset `hasInitializedStore = false` so the next retry performs a
///   full reconciling `replaceAll`.
/// - `removeAll()` clears persisted rows across every account in addition to the OS store.
public actor MultiAccountIdentityCoordinator {
    private let publicationGate = VaultMutationCoordinator()
    private let underlying: any CredentialIdentityPublishing
    private let coldLaunchSeedProvider: (@Sendable () async throws -> [String: Set<PublishedCredentialIdentity>])?
    private let onAccountIdentitiesCommitted: (@Sendable (String, Set<PublishedCredentialIdentity>, AccountSessionLease?) async throws -> Void)?
    private let onAccountIdentitiesCleared: (@Sendable (String) async throws -> Void)?
    private let onAllIdentitiesCleared: (@Sendable () async throws -> Void)?
    private var identitiesByAccount: [String: Set<PublishedCredentialIdentity>] = [:]
    private var accountEpochs: [String: UInt64] = [:]
    private var hasInitializedStore: Bool = false
    private var hasHydratedColdLaunchSeed: Bool = false

    public init(
        underlying: any CredentialIdentityPublishing,
        coldLaunchSeedProvider: (@Sendable () async throws -> [String: Set<PublishedCredentialIdentity>])? = nil,
        onAccountIdentitiesCommitted: (@Sendable (String, Set<PublishedCredentialIdentity>, AccountSessionLease?) async throws -> Void)? = nil,
        onAccountIdentitiesCleared: (@Sendable (String) async throws -> Void)? = nil,
        onAllIdentitiesCleared: (@Sendable () async throws -> Void)? = nil
    ) {
        self.underlying = underlying
        self.coldLaunchSeedProvider = coldLaunchSeedProvider
        self.onAccountIdentitiesCommitted = onAccountIdentitiesCommitted
        self.onAccountIdentitiesCleared = onAccountIdentitiesCleared
        self.onAllIdentitiesCleared = onAllIdentitiesCleared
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

    /// Returns the currently tracked published identities for `accountID`.
    public func publishedIdentities(for accountID: String) -> Set<PublishedCredentialIdentity> {
        identitiesByAccount[accountID] ?? []
    }

    /// Advances and returns the per-account fencing epoch before an asynchronous identity extraction.
    package func beginPublishEpoch(for accountID: String) -> UInt64 {
        let next = (accountEpochs[accountID] ?? 0) &+ 1
        accountEpochs[accountID] = next
        return next
    }

    /// Publishes `identities` for `accountID`, fenced by `expectedEpoch`, explicit `lease`, and
    /// `isStillAllowed` so stale async extractions never resurrect cleared or locked accounts.
    @discardableResult
    package func publishAccount(
        _ accountID: String,
        identities: Set<PublishedCredentialIdentity>,
        expectedEpoch: UInt64,
        lease: AccountSessionLease? = nil,
        isStillAllowed: @escaping @Sendable () async -> Bool
    ) async -> Bool {
        (try? await publicationGate.run { [self] in
            try await self.performPublishAccount(
                accountID,
                identities: identities,
                expectedEpoch: expectedEpoch,
                lease: lease,
                isStillAllowed: isStillAllowed
            )
        }) ?? false
    }

    private func performPublishAccount(
        _ accountID: String,
        identities newSet: Set<PublishedCredentialIdentity>,
        expectedEpoch: UInt64,
        lease: AccountSessionLease?,
        isStillAllowed: @escaping @Sendable () async -> Bool
    ) async throws -> Bool {
        guard (accountEpochs[accountID] ?? 0) == expectedEpoch,
              await isStillAllowed() else {
            return false
        }

        // 1. Hydrate cold-launch seed if needed, then re-verify epoch and allowance.
        try await hydrateColdLaunchSeedIfNeeded()
        guard (accountEpochs[accountID] ?? 0) == expectedEpoch,
              await isStillAllowed() else {
            return false
        }

        // 2. Persist SQLite BEFORE mutating the OS credential store or in-memory map.
        // Any SQLite or lease error throws here, leaving both OS store and in-memory state untouched.
        try await onAccountIdentitiesCommitted?(accountID, newSet, lease)
        guard (accountEpochs[accountID] ?? 0) == expectedEpoch,
              await isStillAllowed() else {
            return false
        }

        let oldSet = identitiesByAccount[accountID] ?? []

        if !hasInitializedStore {
            var candidateMap = identitiesByAccount
            candidateMap[accountID] = newSet
            let all = Self.sortedUnion(of: candidateMap)
            let succeeded = await underlying.replaceAllReturningSuccess(all)
            guard succeeded else {
                hasInitializedStore = false
                return false
            }
            guard (accountEpochs[accountID] ?? 0) == expectedEpoch else {
                hasInitializedStore = false
                return false
            }
            identitiesByAccount[accountID] = newSet
            hasInitializedStore = true
            return true
        }

        let otherUnion = Self.unionExcluding(accountID, from: identitiesByAccount)
        let added = newSet.subtracting(oldSet).subtracting(otherUnion)
        let removed = oldSet.subtracting(newSet).subtracting(otherUnion)
        if added.isEmpty && removed.isEmpty {
            identitiesByAccount[accountID] = newSet
            return true
        }

        let succeeded = await underlying.applyIncrementalReturningSuccess(
            add: Self.sorted(added),
            remove: Self.sorted(removed)
        )
        guard succeeded else {
            // Force a full reconciling replaceAll on the next retry.
            hasInitializedStore = false
            return false
        }
        guard (accountEpochs[accountID] ?? 0) == expectedEpoch else {
            hasInitializedStore = false
            return false
        }
        identitiesByAccount[accountID] = newSet
        return true
    }

    /// Replaces `accountID`'s published identity set directly (for tests and immediate callers).
    @discardableResult
    public func replaceAccount(
        _ accountID: String,
        with identities: [PublishedCredentialIdentity],
        lease: AccountSessionLease? = nil
    ) async -> Bool {
        let epoch = beginPublishEpoch(for: accountID)
        return await publishAccount(
            accountID,
            identities: Set(identities),
            expectedEpoch: epoch,
            lease: lease,
            isStillAllowed: { true }
        )
    }

    /// Removes temporary extension-staged credential identities (e.g., provisional passkey or
    /// password-save identities written prior to host drain) through the single-owner publication
    /// gate without touching identities currently tracked for any signed-in account.
    public func removeTemporaryIdentities(_ identities: [PublishedCredentialIdentity]) async {
        guard !identities.isEmpty else { return }
        try? await publicationGate.run { [self] in
            await self.performRemoveTemporaryIdentities(identities)
        }
    }

    private func performRemoveTemporaryIdentities(_ identities: [PublishedCredentialIdentity]) async {
        do {
            try await hydrateColdLaunchSeedIfNeeded()
        } catch {
            // Abort if cold-launch hydration failed so sibling accounts are never wiped.
            return
        }
        let allTracked = Set(Self.sortedUnion(of: identitiesByAccount))
        let removable = Set(identities).subtracting(allTracked)
        guard !removable.isEmpty else { return }
        if !hasInitializedStore {
            let succeeded = await underlying.replaceAllReturningSuccess(
                Self.sortedUnion(of: identitiesByAccount)
            )
            if succeeded {
                hasInitializedStore = true
            }
            return
        }
        let succeeded = await underlying.applyIncrementalReturningSuccess(
            add: [],
            remove: Self.sorted(removable)
        )
        if !succeeded {
            hasInitializedStore = false
        }
    }

    /// Removes only `accountID`'s published identities, calling `removeAll()` only when no
    /// other accounts retain identities in the shared store.
    public func clearAccount(_ accountID: String) async {
        _ = await clearAccountReturningSuccess(accountID)
    }

    @discardableResult
    func clearAccountReturningSuccess(_ accountID: String) async -> Bool {
        let capturedEpoch = beginPublishEpoch(for: accountID)
        return (try? await publicationGate.run { [self] in
            try await self.performClearAccountIfCurrent(accountID, expectedEpoch: capturedEpoch)
        }) ?? false
    }

    private func performClearAccountIfCurrent(
        _ accountID: String,
        expectedEpoch: UInt64
    ) async throws -> Bool {
        guard (accountEpochs[accountID] ?? 0) == expectedEpoch else {
            return false
        }
        try await hydrateColdLaunchSeedIfNeeded()
        guard (accountEpochs[accountID] ?? 0) == expectedEpoch else {
            return false
        }

        // Persist clear in SQLite BEFORE mutating the OS store or in-memory map.
        try await onAccountIdentitiesCleared?(accountID)

        // SQLite has committed the removal of `accountID`: unconditionally drop it from the
        // in-memory map so subsequent sibling publishes can NEVER resurrect a signed-out account,
        // even if the OS credential store is disabled or transiently fails.
        let removedForAccount = identitiesByAccount.removeValue(forKey: accountID) ?? []
        guard (accountEpochs[accountID] ?? 0) == expectedEpoch else {
            hasInitializedStore = false
            return false
        }

        let hasOtherAccounts = !identitiesByAccount.isEmpty

        if !hasOtherAccounts {
            let succeeded = await underlying.removeAllReturningSuccess()
            hasInitializedStore = false
            guard (accountEpochs[accountID] ?? 0) == expectedEpoch else {
                return false
            }
            return succeeded
        }

        let remainingUnion = Self.unionExcluding(accountID, from: identitiesByAccount)
        let effectiveRemoved = removedForAccount.subtracting(remainingUnion)
        if effectiveRemoved.isEmpty {
            return true
        }
        let succeeded: Bool
        if !hasInitializedStore {
            succeeded = await underlying.replaceAllReturningSuccess(
                Self.sortedUnion(of: identitiesByAccount)
            )
            if succeeded && (accountEpochs[accountID] ?? 0) == expectedEpoch {
                hasInitializedStore = true
            } else {
                hasInitializedStore = false
            }
            return succeeded && (accountEpochs[accountID] ?? 0) == expectedEpoch
        } else {
            succeeded = await underlying.applyIncrementalReturningSuccess(
                add: [],
                remove: Self.sorted(effectiveRemoved)
            )
        }
        guard succeeded else {
            hasInitializedStore = false
            return false
        }
        guard (accountEpochs[accountID] ?? 0) == expectedEpoch else {
            hasInitializedStore = false
            return false
        }
        return true
    }

    /// Removes all published identities across every account (including persisted SQLite rows)
    /// and fences all in-flight publishes.
    public func removeAll() async {
        for accountID in Set(identitiesByAccount.keys).union(accountEpochs.keys) {
            _ = beginPublishEpoch(for: accountID)
        }
        try? await publicationGate.run { [self] in
            await self.performRemoveAll()
        }
    }

    private func performRemoveAll() async {
        if let onAllIdentitiesCleared {
            try? await onAllIdentitiesCleared()
        } else {
            try? await hydrateColdLaunchSeedIfNeeded()
            for accountID in Array(identitiesByAccount.keys) {
                try? await onAccountIdentitiesCleared?(accountID)
            }
        }
        hasHydratedColdLaunchSeed = true
        identitiesByAccount.removeAll()
        hasInitializedStore = false
        await underlying.removeAll()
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

        let publishable = identities.filter(Self.isConvertible)
        if publishable.count < identities.count {
            logger.warning("Skipping \(identities.count - publishable.count, privacy: .public) unconvertible AutoFill credential identity record(s).")
        }

        do {
            let publishedCount = try await storeClient.replaceCredentialIdentities(publishable)
            guard publishedCount == publishable.count else { return false }
            cachedIdentities.withLock { cached in
                cached = Set(publishable)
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
        let publishableAdd = add.filter(Self.isConvertible)
        let publishableRemove = remove.filter(Self.isConvertible)
        if publishableAdd.count < add.count || publishableRemove.count < remove.count {
            let skipped = (add.count - publishableAdd.count) + (remove.count - publishableRemove.count)
            logger.warning("Skipping \(skipped, privacy: .public) unconvertible AutoFill credential identity record(s) during incremental update.")
        }
        guard !publishableAdd.isEmpty || !publishableRemove.isEmpty else { return true }

        let state = await storeClient.state()
        guard state.isEnabled else {
            logger.notice("Skipping AutoFill incremental update: credential store is disabled.")
            return false
        }

        let candidateSnapshot = cachedIdentities.withLock { current -> Set<PublishedCredentialIdentity> in
            var next = current
            next.subtract(publishableRemove)
            next.formUnion(publishableAdd)
            return next
        }

        do {
            if state.supportsIncrementalUpdates {
                let removedCount = try await storeClient.removeCredentialIdentities(publishableRemove)
                let addedCount = try await storeClient.saveCredentialIdentities(publishableAdd)
                guard addedCount == publishableAdd.count, removedCount == publishableRemove.count else { return false }
                cachedIdentities.withLock { current in
                    current.subtract(publishableRemove)
                    current.formUnion(publishableAdd)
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

    private static func isConvertible(_ identity: PublishedCredentialIdentity) -> Bool {
        switch identity.kind {
        case .password, .oneTimeCode:
            return true
        case .passkey:
            guard let rpID = identity.rpID,
                  !rpID.isEmpty,
                  let credentialID = identity.credentialID,
                  !credentialID.isEmpty,
                  identity.userHandle != nil else {
                return false
            }
            return true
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
