import Foundation
import Observation
import VaultCore
import VaultPrimitives

/// High-level UI lifecycle phase derived from `VaultStore`.
public enum SessionPhase: Equatable, Sendable {
    case loading
    case signedOut
    case locked(AccountInfo)
    case unlocked(AccountInfo)

    public var isUnlocked: Bool {
        if case .unlocked = self { return true }
        return false
    }

    public var account: AccountInfo? {
        switch self {
        case .locked(let account), .unlocked(let account):
            return account
        case .loading, .signedOut:
            return nil
        }
    }
}

/// Thin session facade over `VaultStore` keeping macOS/iOS App shell bindings ergonomic.
@MainActor
@Observable
public final class AppSessionViewModel {
    public let store: VaultStore
    public var session: VaultSession { store.session }

    public var contentGeneration: UUID { store.contentGeneration }

    public var accounts: [AccountInfo] { store.accounts }
    public var activeAccount: AccountInfo? { store.activeAccount }
    public var isUnlocked: Bool { store.isUnlocked }
    public var hasAccounts: Bool { store.hasAccounts }
    public var isBootstrapping: Bool { store.isBootstrapping }
    public var errorMessage: String? {
        get { store.errorMessage }
        set { store.errorMessage = newValue }
    }

    public var phase: SessionPhase {
        if store.isBootstrapping && store.accounts.isEmpty {
            return .loading
        }
        guard let account = store.activeAccount else {
            return .signedOut
        }
        return account.isUnlocked ? .unlocked(account) : .locked(account)
    }

    public init(store: VaultStore) {
        self.store = store
    }

    public convenience init(session: VaultSession) {
        self.init(store: VaultStore(session: session))
    }

    public func start() async {
        await bootstrap()
    }

    public func bootstrap() async {
        await store.bootstrap()
    }

    public func refresh() async {
        await store.refreshAll()
    }

    public func refreshAccounts() async {
        await refresh()
    }

    public func switchAccount(to accountID: String) async {
        await store.switchAccount(to: accountID)
    }

    public func lock() async {
        await store.lock()
    }

    public func lockAll() async {
        await store.lock()
    }

    public func signOut(accountID: String) async {
        await store.signOut(accountID: accountID)
    }

    public func handleSignInSuccess(_ account: AccountInfo) async {
        _ = account
        await refresh()
    }

    public func handleUnlockSuccess(_ account: AccountInfo) async {
        _ = account
        await refresh()
    }
}
