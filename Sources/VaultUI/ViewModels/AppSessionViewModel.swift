import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// High-level authentication and lock lifecycle phase of the active session.
public enum SessionPhase: Equatable, Sendable {
    case loading
    case signedOut
    case locked(AccountInfo)
    case unlocked(AccountInfo)

    public var account: AccountInfo? {
        switch self {
        case .loading, .signedOut:
            return nil
        case .locked(let account), .unlocked(let account):
            return account
        }
    }

    public var isUnlocked: Bool {
        if case .unlocked = self {
            return true
        }
        return false
    }
}

/// Root session coordinator driven strictly by `VaultCoreServicing.events()`.
///
/// Never polls `VaultCore`: all session, account-switch, lock, unlock, and sign-out
/// transitions are applied reactively from the multicast `AsyncStream<VaultSessionEvent>`.
@MainActor
@Observable
public final class AppSessionViewModel {
    public private(set) var accounts: [AccountInfo] = []
    public private(set) var activeAccount: AccountInfo?
    public private(set) var phase: SessionPhase = .loading
    /// Rotated on lock, sign-out, and account switches so presentation trees
    /// discard any decrypted views and ephemeral secrets immediately.
    public private(set) var contentGeneration: UUID = UUID()
    public var lastError: String?
    public private(set) var vaultChangeRevision: UInt64 = 0
    public private(set) var deviceApprovalRevision: UInt64 = 0

    /// Optional hook invoked synchronously whenever `contentGeneration` rotates, allowing
    /// app-lifetime coordinators (e.g. macOS when the main window is closed) to clear
    /// decrypted ViewModels and clipboard state reliably.
    @ObservationIgnored public var onContentGenerationRotated: (@MainActor () -> Void)?

    /// Optional hook invoked synchronously whenever `phase` changes, allowing app-lifetime
    /// coordinators to react to lock/unlock/sign-out transitions even when no main scene is mounted.
    @ObservationIgnored public var onPhaseChanged: (@MainActor (_ oldPhase: SessionPhase, _ newPhase: SessionPhase) -> Void)?

    /// Optional hook invoked synchronously whenever `vaultChangeRevision` increments.
    @ObservationIgnored public var onVaultChanged: (@MainActor () -> Void)?

    private let core: any VaultSessionServicing
    private let removalService: (any AccountRemovalServicing)?
    private let relocationService: (any ServerRelocationServicing)?
    private var eventTask: Task<Void, Never>?

    public init(
        core: any VaultSessionServicing,
        removalService: (any AccountRemovalServicing)? = nil,
        relocationService: (any ServerRelocationServicing)? = nil
    ) {
        self.core = core
        self.removalService = removalService ?? (core as? any AccountRemovalServicing)
        self.relocationService = relocationService ?? (core as? any ServerRelocationServicing)
    }

    isolated deinit {
        eventTask?.cancel()
    }

    /// Subscribes to `core.events()` and performs the initial account snapshot load.
    public func start() async {
        if eventTask == nil {
            let stream = await core.events()
            eventTask = Task { [weak self] in
                for await event in stream {
                    guard !Task.isCancelled else { break }
                    guard let self else { break }
                    await self.handleEvent(event)
                }
            }
        }
        await refreshAccounts()
    }

    /// Cancels the active event stream subscription.
    public func stop() {
        eventTask?.cancel()
        eventTask = nil
    }

    /// Refreshes all accounts and recomputes the active account and `phase`.
    public func refreshAccounts() async {
        do {
            let fetchedAccounts = try await core.accounts()
            let fetchedActive = try await core.activeAccount()
            applyAccountState(accounts: fetchedAccounts, activeAccount: fetchedActive)
        } catch {
            lastError = error.localizedDescription
        }
    }

    /// Switches the active account, rotates `contentGeneration`, and refreshes state.
    public func switchAccount(_ id: String) async {
        lastError = nil
        do {
            let switched = try await core.switchActiveAccount(accountID: id)
            rotateContentGeneration()
            let fetchedAccounts = try await core.accounts()
            applyAccountState(accounts: fetchedAccounts, activeAccount: switched)
        } catch {
            lastError = error.localizedDescription
        }
    }

    /// Locks the currently active account and applies the returned `LockResult` snapshot
    /// directly without issuing follow-up `accounts()` RPCs (avoiding macOS XPC respawn).
    public func lock() async {
        guard let current = activeAccount else { return }
        lastError = nil
        let result = await core.lock(accountID: current.id)
        applyLockResult(result)
    }

    /// Locks every signed-in account and applies the returned `LockResult` snapshot directly.
    public func lockAll() async {
        lastError = nil
        let result = await core.lockAll()
        applyLockResult(result)
    }

    private func applyLockResult(_ result: LockResult) {
        if !result.accounts.isEmpty {
            let resolvedActive = result.activeAccountID.flatMap { id in
                result.accounts.first(where: { $0.id == id })
            } ?? result.accounts.first(where: \.isActive) ?? result.accounts.first
            applyAccountState(accounts: result.accounts, activeAccount: resolvedActive)
            // Ensure contentGeneration rotates even if already in `.locked`.
            rotateContentGeneration()
        } else {
            rotateContentGeneration()
            for account in accounts where account.isUnlocked {
                updateUnlockedFlag(for: account.id, isUnlocked: false)
            }
        }
    }

    /// Signs out the specified account (or the currently active account when omitted)
    /// and rotates `contentGeneration`.
    public func signOut(accountID: String? = nil) async {
        guard let targetID = accountID ?? activeAccount?.id else { return }
        lastError = nil
        do {
            try await core.signOut(accountID: targetID)
            rotateContentGeneration()
            await refreshAccounts()
        } catch {
            lastError = error.localizedDescription
        }
    }

    var canRemoveFromDevice: Bool { removalService != nil }

    /// `true` when the underlying core supports per-account server relocation.
    public var canRelocateServer: Bool { relocationService != nil }

    /// Creates a fresh pre-login `LoginViewModel` bound strictly to relocating `account`
    /// (`defaults: nil`, `initialServerURL: ""`, no old credentials, headers, or defaults).
    public func makeServerRelocationLoginViewModel(for account: AccountInfo) -> LoginViewModel {
        LoginViewModel.forServerRelocation(
            core: core,
            relocationService: relocationService,
            accountID: account.id,
            email: account.email
        )
    }

    func assessRemoval(accountID: String) async -> RemovalAssessment? {
        guard let service = removalService else { return nil }
        lastError = nil
        do { return try await service.assessRemoval(accountID: accountID) }
        catch { lastError = error.localizedDescription; return nil }
    }

    func removeFromDevice(_ assessment: RemovalAssessment) async {
        guard let service = removalService,
              activeAccount?.id == assessment.accountID else { return }
        do {
            try await service.removeFromDevice(assessment)
            await refreshAccounts()
        } catch { lastError = error.localizedDescription }
    }

    // MARK: - Event Handling

    private func handleEvent(_ event: VaultSessionEvent) async {
        switch event {
        case .signedIn(let account):
            upsertAccount(account)
            if activeAccount?.id != account.id {
                rotateContentGeneration()
            }
            await refreshAccounts()

        case .unlocked(let accountID):
            updateUnlockedFlag(for: accountID, isUnlocked: true)
            await refreshAccounts()

        case .locked(let accountID):
            if activeAccount?.id == accountID {
                rotateContentGeneration()
            }
            updateUnlockedFlag(for: accountID, isUnlocked: false)

        case .signedOut(let accountID):
            rotateContentGeneration()
            accounts.removeAll { $0.id == accountID }
            if activeAccount?.id == accountID {
                activeAccount = nil
            }
            await refreshAccounts()

        case .activeAccountChanged:
            rotateContentGeneration()
            await refreshAccounts()

        case .syncCompleted(let accountID, _):
            if activeAccount?.id == accountID {
                vaultChangeRevision &+= 1
                onVaultChanged?()
            }
            await refreshAccounts()

        case .vaultChanged(let accountID):
            if activeAccount?.id == accountID {
                vaultChangeRevision &+= 1
                onVaultChanged?()
            }

        case .deviceApprovalRequested(let accountID, _):
            if activeAccount?.id == accountID {
                deviceApprovalRevision &+= 1
            }
        }
    }

    private func applyAccountState(accounts: [AccountInfo], activeAccount: AccountInfo?) {
        let previousPhase = phase
        let resolvedActive = activeAccount ?? accounts.first(where: \.isActive) ?? accounts.first

        self.accounts = accounts
        self.activeAccount = resolvedActive

        let nextPhase: SessionPhase
        if let resolvedActive {
            nextPhase = resolvedActive.isUnlocked ? .unlocked(resolvedActive) : .locked(resolvedActive)
        } else {
            nextPhase = .signedOut
        }

        if shouldRotateGeneration(from: previousPhase, to: nextPhase) {
            rotateContentGeneration()
        }

        self.phase = nextPhase
        if nextPhase != previousPhase {
            onPhaseChanged?(previousPhase, nextPhase)
        }
    }

    private func shouldRotateGeneration(from oldPhase: SessionPhase, to newPhase: SessionPhase) -> Bool {
        switch (oldPhase, newPhase) {
        case (.unlocked(let oldAccount), .locked):
            _ = oldAccount
            return true
        case (.unlocked, .signedOut):
            return true
        case (.unlocked(let oldAccount), .unlocked(let newAccount)):
            return oldAccount.id != newAccount.id
        case (.locked(let oldAccount), .locked(let newAccount)):
            return oldAccount.id != newAccount.id
        case (.locked, .signedOut):
            return true
        default:
            return false
        }
    }

    private func rotateContentGeneration() {
        contentGeneration = UUID()
        onContentGenerationRotated?()
    }

    private func upsertAccount(_ account: AccountInfo) {
        if let index = accounts.firstIndex(where: { $0.id == account.id }) {
            accounts[index] = account
        } else {
            accounts.append(account)
        }
    }

    private func updateUnlockedFlag(for accountID: String, isUnlocked: Bool) {
        guard let index = accounts.firstIndex(where: { $0.id == accountID }) else { return }
        let existing = accounts[index]
        let updated = AccountInfo(
            id: existing.id,
            email: existing.email,
            serverURL: existing.serverURL,
            kdfType: existing.kdfType,
            kdfIterations: existing.kdfIterations,
            kdfMemory: existing.kdfMemory,
            kdfParallelism: existing.kdfParallelism,
            isActive: existing.isActive,
            isUnlocked: isUnlocked,
            biometricEnabled: existing.biometricEnabled,
            isKdfBelowRecommendation: existing.isKdfBelowRecommendation,
            lastSyncedAt: existing.lastSyncedAt
        )
        accounts[index] = updated
        if activeAccount?.id == accountID {
            activeAccount = updated
            phase = isUnlocked ? .unlocked(updated) : .locked(updated)
        }
    }
}
