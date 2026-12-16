import Foundation
import VaultAutoFillEngine

/// Duration policy chosen by the user when approving an SSH signing request.
public enum SSHApprovalDuration: Sendable, Equatable {
    case once
    case minutes(Int)
    case untilLock
}

/// Metadata describing an incoming SSH agent signing request presented to an approval prompter.
public struct SSHApprovalRequest: Sendable {
    public let requestID: UUID
    public let accountID: String
    public let cipherID: String
    public let itemName: String
    public let publicKeyFingerprint: String
    public let peer: SSHPeerIdentity
    public let verifiedHostKeyFingerprint: String?
    public let verifiedHostName: String?
    public let isVaultLocked: Bool
    public let deadline: ContinuousClock.Instant

    public init(
        requestID: UUID = UUID(),
        accountID: String,
        cipherID: String,
        itemName: String,
        publicKeyFingerprint: String,
        peer: SSHPeerIdentity,
        verifiedHostKeyFingerprint: String? = nil,
        verifiedHostName: String? = nil,
        isVaultLocked: Bool,
        deadline: ContinuousClock.Instant
    ) {
        self.requestID = requestID
        self.accountID = accountID
        self.cipherID = cipherID
        self.itemName = itemName
        self.publicKeyFingerprint = publicKeyFingerprint
        self.peer = peer
        self.verifiedHostKeyFingerprint = verifiedHostKeyFingerprint
        self.verifiedHostName = verifiedHostName
        self.isVaultLocked = isVaultLocked
        self.deadline = deadline
    }
}

/// User decision returned by an `SSHApprovalPrompter`.
public enum SSHApprovalDecision: Sendable, Equatable {
    case approved(duration: SSHApprovalDuration)
    case denied
}

/// Presentation-agnostic approval prompter invoked by `SSHAgentServer` for uncached sign requests.
public protocol SSHApprovalPrompter: Sendable {
    func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision
}

/// In-memory cache of approved SSH signing authorizations, strictly scoped to
/// `(accountID, cipherID, verifiedHostKeyFingerprint, peerIdentityKey)` and automatically
/// cleared whenever `VaultKeyring` emits a lock event.
public actor SSHApprovalCache {
    private struct CacheKey: Hashable, Sendable {
        let accountID: String
        let cipherID: String
        let verifiedHostKeyFingerprint: String
        let peerIdentityKey: String
    }

    private struct CacheEntry: Sendable {
        /// `nil` represents `.untilLock`; non-nil represents an explicit expiration instant.
        let expiresAt: ContinuousClock.Instant?
    }

    private var entries: [CacheKey: CacheEntry] = [:]
    private var keyringObserverTask: Task<Void, Never>?

    public init() {}

    deinit {
        keyringObserverTask?.cancel()
    }

    /// Subscribes to `keyring.events()` so cached approvals are immediately cleared
    /// when the corresponding account (or all accounts) lock.
    ///
    /// Awaits stream registration before returning so lock events emitted immediately
    /// after this call are guaranteed to be observed.
    public func subscribe(to keyring: VaultKeyring) async {
        keyringObserverTask?.cancel()
        let stream = await keyring.events()
        keyringObserverTask = Task { [weak self] in
            for await event in stream {
                guard !Task.isCancelled else { break }
                guard let self else { break }
                await self.handleLockEvent(event)
            }
        }
    }

    /// Cancels any active `VaultKeyring` lock-event observer task.
    public func stopObserving() {
        keyringObserverTask?.cancel()
        keyringObserverTask = nil
    }

    /// Returns `true` when an unexpired cached approval matches the exact
    /// `(accountID, cipherID, verifiedHostKeyFingerprint, peer.peerIdentityKey)` tuple.
    ///
    /// Unbound sessions (`verifiedHostKeyFingerprint == nil`) are never cached.
    public func isApproved(
        accountID: String,
        cipherID: String,
        verifiedHostKeyFingerprint: String?,
        peer: SSHPeerIdentity,
        now: ContinuousClock.Instant = .now
    ) -> Bool {
        guard let hostFP = verifiedHostKeyFingerprint, !hostFP.isEmpty else {
            return false
        }
        let key = CacheKey(
            accountID: accountID,
            cipherID: cipherID,
            verifiedHostKeyFingerprint: hostFP,
            peerIdentityKey: peer.peerIdentityKey
        )
        guard let entry = entries[key] else {
            return false
        }
        if let expiresAt = entry.expiresAt, expiresAt <= now {
            entries.removeValue(forKey: key)
            return false
        }
        return true
    }

    /// Records an approved duration for `(accountID, cipherID, verifiedHostKeyFingerprint, peer)`.
    ///
    /// `.once` approvals and unbound sessions (`verifiedHostKeyFingerprint == nil`) are never cached.
    public func recordApproval(
        accountID: String,
        cipherID: String,
        verifiedHostKeyFingerprint: String?,
        peer: SSHPeerIdentity,
        duration: SSHApprovalDuration,
        now: ContinuousClock.Instant = .now
    ) {
        guard let hostFP = verifiedHostKeyFingerprint, !hostFP.isEmpty else {
            return
        }
        let key = CacheKey(
            accountID: accountID,
            cipherID: cipherID,
            verifiedHostKeyFingerprint: hostFP,
            peerIdentityKey: peer.peerIdentityKey
        )

        switch duration {
        case .once:
            return
        case .minutes(let minutes):
            guard minutes > 0 else { return }
            let expiresAt = now.advanced(by: .seconds(minutes * 60))
            entries[key] = CacheEntry(expiresAt: expiresAt)
        case .untilLock:
            entries[key] = CacheEntry(expiresAt: nil)
        }
    }

    /// Removes all cached approvals belonging to `accountID`.
    public func clear(accountID: String) {
        entries = entries.filter { $0.key.accountID != accountID }
    }

    /// Removes all cached approvals across all accounts.
    public func clearAll() {
        entries.removeAll(keepingCapacity: false)
    }

    /// Returns the number of currently active (unexpired) cached approvals.
    public func activeCount(now: ContinuousClock.Instant = .now) -> Int {
        entries = entries.filter { _, entry in
            guard let expiresAt = entry.expiresAt else { return true }
            return expiresAt > now
        }
        return entries.count
    }

    private func handleLockEvent(_ event: VaultLockEvent) {
        switch event {
        case .locked(let accountID, _):
            clear(accountID: accountID)
        case .lockedAll:
            clearAll()
        case .unlocked:
            break
        }
    }
}

/// Fail-closed default prompter used on iOS and headless test configurations.
public struct DenyAllSSHApprovalPrompter: SSHApprovalPrompter {
    public init() {}
    public func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
        .denied
    }
}
