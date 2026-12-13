import Foundation

/// Lifecycle events broadcast by `VaultKeyring` whenever an account is unlocked or locked.
public enum VaultLockEvent: Sendable, Equatable {
    case unlocked(accountID: String, generation: UInt64)
    case locked(accountID: String, generation: UInt64)
    case lockedAll(generation: UInt64)
}
