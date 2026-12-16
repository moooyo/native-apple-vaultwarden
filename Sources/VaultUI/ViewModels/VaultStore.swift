import Foundation
import Observation
import VaultCore
import VaultPrimitives

/// Central `@MainActor @Observable` state store backed directly by the single-active `VaultSession`.
///
/// Replaces both `VaultEventDispatcher` and `VaultOverviewStore` with a single event-driven
/// source of truth for accounts, unlock state, policy, personal vault summaries, folders,
/// sync diagnostics, and macOS SSH agent status.
@MainActor
@Observable
public final class VaultStore {
    public let session: VaultSession

    public private(set) var accounts: [AccountInfo] = []
    public private(set) var activeAccount: AccountInfo?
    public private(set) var policy: CorePolicySnapshot = CorePolicySnapshot()
    public private(set) var allSummaries: [CipherSummary] = []
    public private(set) var folders: [FolderSummary] = []
    public private(set) var sshAgentStatus: SSHAgentStatus = SSHAgentStatus()
    public private(set) var syncStatus: SyncStatusReport = SyncStatusReport(accountID: "")
    public private(set) var isBootstrapping: Bool = false
    public private(set) var isSyncing: Bool = false
    public private(set) var vaultRevision: UInt64 = 0
    public private(set) var contentGeneration: UUID = UUID()
    public var errorMessage: String?

    @ObservationIgnored
    private var eventTask: Task<Void, Never>?
    @ObservationIgnored
    private var lastUnlockedAccountID: String?

    public var isUnlocked: Bool {
        activeAccount?.isUnlocked == true
    }

    public var hasAccounts: Bool {
        !accounts.isEmpty
    }

    public var activeAccountID: String? {
        activeAccount?.id
    }

    // MARK: - Derived Personal Vault Counts (Zero-Cost In-Memory)

    public var activeSummaries: [CipherSummary] {
        allSummaries.filter(\.isActive)
    }

    public var activeCount: Int {
        allSummaries.reduce(0) { $0 + ($1.isActive ? 1 : 0) }
    }

    public var favoritesCount: Int {
        allSummaries.reduce(0) { $0 + (($1.isActive && $1.favorite) ? 1 : 0) }
    }

    public var totpCount: Int {
        allSummaries.reduce(0) { $0 + (($1.isActive && $1.hasTOTP) ? 1 : 0) }
    }

    public var passkeysCount: Int {
        allSummaries.reduce(0) { $0 + (($1.isActive && $1.hasPasskey) ? 1 : 0) }
    }

    public var archivedCount: Int {
        allSummaries.reduce(0) { $0 + ($1.isArchived ? 1 : 0) }
    }

    public var trashedCount: Int {
        allSummaries.reduce(0) { $0 + ($1.isTrashed ? 1 : 0) }
    }

    public var unfiledCount: Int {
        allSummaries.reduce(0) { $0 + (($1.isActive && $1.folderID == nil) ? 1 : 0) }
    }

    public var recentActiveSummaries: [CipherSummary] {
        activeSummaries.sorted { $0.revisionDate > $1.revisionDate }
    }

    public func count(for type: CipherType) -> Int {
        allSummaries.reduce(0) { $0 + (($1.isActive && $1.type == type) ? 1 : 0) }
    }

    public init(session: VaultSession) {
        self.session = session
    }

    deinit {
        eventTask?.cancel()
    }

    // MARK: - Lifecycle

    public func startObserving() {
        guard eventTask == nil else { return }
        eventTask = Task { [weak self] in
            guard let self else { return }
            let stream = await self.session.events()
            for await event in stream {
                guard !Task.isCancelled else { break }
                await self.handleEvent(event)
            }
        }
    }

    public func stopObserving() {
        eventTask?.cancel()
        eventTask = nil
    }

    public func bootstrap() async {
        isBootstrapping = true
        defer { isBootstrapping = false }
        startObserving()
        await refreshAll()
    }

    public func refreshAll() async {
        do {
            accounts = try await session.loadInitialState()
            activeAccount = accounts.first(where: \.isActive) ?? accounts.first
            reconcileContentGeneration()
            policy = await session.policy()
            sshAgentStatus = await session.sshAgentStatus()
            syncStatus = await session.syncStatus()
            await refreshVaultProjections()
            vaultRevision &+= 1
            errorMessage = nil
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    public func refreshVaultProjections() async {
        guard isUnlocked else {
            allSummaries = []
            folders = []
            return
        }
        do {
            allSummaries = try await session.allSummaries()
            folders = try await session.folders()
        } catch {
            allSummaries = []
            folders = []
        }
    }

    // MARK: - Actions

    public func switchAccount(to accountID: String) async {
        do {
            _ = try await session.switchActiveAccount(to: accountID)
            await refreshAll()
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    public func lock() async {
        await session.lockAll()
        await refreshAll()
    }

    public func signOut(accountID: String) async {
        do {
            try await session.signOut(accountID: accountID)
            await refreshAll()
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    @discardableResult
    public func sync(forceFullSync: Bool = false) async throws -> SyncOutcome {
        isSyncing = true
        defer { isSyncing = false }
        let outcome = try await session.sync(forceFullSync: forceFullSync)
        await refreshAll()
        return outcome
    }

    private func handleEvent(_ event: VaultEvent) async {
        switch event {
        case .sessionChanged:
            accounts = (try? await session.accounts()) ?? []
            activeAccount = accounts.first(where: \.isActive) ?? accounts.first
            reconcileContentGeneration()
            await refreshVaultProjections()
            syncStatus = await session.syncStatus()
            vaultRevision &+= 1
        case .vaultChanged:
            await refreshVaultProjections()
            syncStatus = await session.syncStatus()
            vaultRevision &+= 1
        case .syncCompleted:
            accounts = (try? await session.accounts()) ?? []
            activeAccount = accounts.first(where: \.isActive) ?? accounts.first
            reconcileContentGeneration()
            await refreshVaultProjections()
            syncStatus = await session.syncStatus()
            vaultRevision &+= 1
        case .policyChanged(let updated):
            policy = updated
        case .sshAgentChanged(let status):
            sshAgentStatus = status
        }
    }

    private func reconcileContentGeneration() {
        let currentUnlocked = isUnlocked ? activeAccount?.id : nil
        if lastUnlockedAccountID != currentUnlocked {
            lastUnlockedAccountID = currentUnlocked
            contentGeneration = UUID()
        }
    }
}
