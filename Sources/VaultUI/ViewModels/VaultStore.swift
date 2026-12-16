import Foundation
import Observation
import VaultCore
import VaultPrimitives

/// Feedback surfaced after manually draining staged AutoFill handoff events.
public enum AutoFillHandoffFeedback: Sendable, Equatable {
    case imported(count: Int)
    case nonePending
    case failed(String)
}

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

/// Central `@MainActor @Observable` state store backed directly by the single-active `VaultSession`.
///
/// Single event-driven source of truth for accounts, lifecycle phase, unlock state, policy,
/// personal vault summaries, folders, synchronous in-memory search/filter projections,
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
    public private(set) var pendingOutboxCount: Int = 0
    public private(set) var isBootstrapping: Bool = false
    public private(set) var isSyncing: Bool = false
    public private(set) var isDrainingAutoFill: Bool = false
    public private(set) var lastSyncOutcome: SyncOutcome?
    public private(set) var lastHandoffOutcome: AutoFillHandoffFeedback?
    public var syncErrorMessage: String?
    public private(set) var vaultRevision: UInt64 = 0
    public private(set) var contentGeneration: UUID = UUID()
    public var errorMessage: String?

    public var pendingAutoFillStatus: PendingAutoFillHandoffStatus { syncStatus.pendingHandoffs }
    public var hasPendingAutoFillHandoffs: Bool { pendingAutoFillStatus.hasPendingEvents }
    public var pendingAutoFillSaveCount: Int { pendingAutoFillStatus.totalPendingCount }

    @ObservationIgnored
    private var searchDocuments: [String: SearchDocumentCipher] = [:]
    @ObservationIgnored
    private var recentUse: [String: Date] = [:]
    @ObservationIgnored
    private var lastProjectionRevision: UInt64?
    @ObservationIgnored
    private var eventTask: Task<Void, Never>?
    @ObservationIgnored
    private var lastUnlockedAccountID: String?

    public var phase: SessionPhase {
        if isBootstrapping && accounts.isEmpty {
            return .loading
        }
        guard let account = activeAccount else {
            return .signedOut
        }
        return account.isUnlocked ? .unlocked(account) : .locked(account)
    }

    public var isUnlocked: Bool {
        activeAccount?.isUnlocked == true
    }

    public var hasAccounts: Bool {
        !accounts.isEmpty
    }

    public var activeAccountID: String? {
        activeAccount?.id
    }

    // MARK: - Derived Personal Vault Counts & Synchronous In-Memory Queries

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

    public func summary(for id: String) -> CipherSummary? {
        allSummaries.first { $0.id == id }
    }

    /// Synchronously filters, scores, and sorts the unlocked vault in memory on `@MainActor`.
    public func queryCiphers(
        filter: VaultFilter = VaultFilter(),
        sort: VaultSortOrder = .nameAscending
    ) -> [CipherSummary] {
        guard isUnlocked else { return [] }
        return VaultSession.filterAndSort(
            summaries: allSummaries,
            searchDocs: searchDocuments,
            recentUse: recentUse,
            filter: filter,
            sort: sort
        )
    }

    public init(session: VaultSession) {
        self.session = session
    }

    deinit {
        eventTask?.cancel()
    }

    // MARK: - Lifecycle

    public func startObserving() {
        OpenVaultIntentsBridge.shared.attach(store: self)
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
            pendingOutboxCount = await session.pendingOutboxCount()
            await refreshVaultProjections()
            errorMessage = nil
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    public func refreshVaultProjections() async {
        guard isUnlocked else {
            clearVaultProjections()
            return
        }
        do {
            let snapshot = try await session.projectionSnapshot()
            if lastProjectionRevision == snapshot.revision {
                return
            }
            lastProjectionRevision = snapshot.revision
            searchDocuments = snapshot.searchDocuments
            recentUse = snapshot.recentUse
            allSummaries = snapshot.summaries
            folders = snapshot.folders
            vaultRevision &+= 1
        } catch {
            clearVaultProjections()
        }
    }

    /// Optimistically applies a policy patch in memory before asynchronous disk persistence completes.
    public func applyOptimisticPolicyPatch(_ patch: CorePolicyPatch) {
        var updated = policy
        if let v = patch.autoLockPolicy {
            updated.autoLockPolicy = v
            updated.autoLockMinutes = CorePolicySnapshot.minutes(for: v)
        } else if let v = patch.autoLockMinutes {
            let clamped = max(0, v)
            updated.autoLockMinutes = clamped
            updated.autoLockPolicy = clamped == 0 ? .never : .minutes(clamped)
        }
        if let v = patch.lockOnSleep { updated.lockOnSleep = v }
        if let v = patch.lockOnScreenLock { updated.lockOnScreenLock = v }
        if let v = patch.clipboardClearSeconds { updated.clipboardClearSeconds = max(0, v) }
        if let v = patch.appearanceMode { updated.appearanceMode = v }
        if let v = patch.syncIntervalSeconds { updated.syncIntervalSeconds = max(30, v) }
        if let v = patch.sshAgentEnabled { updated.sshAgentEnabled = v }
        if let v = patch.sshApprovalPolicy { updated.sshApprovalPolicy = v }
        policy = updated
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
        do {
            let outcome = try await session.sync(forceFullSync: forceFullSync)
            lastSyncOutcome = outcome
            syncErrorMessage = nil
            await refreshAll()
            return outcome
        } catch {
            let mapped = VaultCoreError.map(error)
            syncErrorMessage = mapped.localizedDescription
            throw mapped
        }
    }

    @discardableResult
    public func syncIfNeeded(forceFullSync: Bool = false) async -> SyncOutcome? {
        guard !isSyncing, isUnlocked else { return nil }
        return try? await sync(forceFullSync: forceFullSync)
    }

    @discardableResult
    public func drainAutoFillHandoffs() async -> Int {
        guard !isDrainingAutoFill, isUnlocked else { return 0 }
        isDrainingAutoFill = true
        defer { isDrainingAutoFill = false }
        do {
            let count = try await session.drainAutoFillInbox()
            lastHandoffOutcome = count > 0 ? .imported(count: count) : .nonePending
            await refreshAll()
            return count
        } catch {
            let mapped = VaultCoreError.map(error)
            lastHandoffOutcome = .failed(mapped.localizedDescription)
            return 0
        }
    }

    @discardableResult
    public func drainOfflineOutbox() async -> Int {
        guard !isSyncing, isUnlocked else { return 0 }
        isSyncing = true
        defer { isSyncing = false }
        do {
            let count = try await session.drainOutbox()
            syncErrorMessage = nil
            await refreshAll()
            return count
        } catch {
            syncErrorMessage = VaultCoreError.map(error).localizedDescription
            return 0
        }
    }

    public func clearSyncFeedback() {
        lastSyncOutcome = nil
        lastHandoffOutcome = nil
        syncErrorMessage = nil
    }

    private func clearVaultProjections() {
        let hadData = !allSummaries.isEmpty || !folders.isEmpty || lastProjectionRevision != nil
        lastProjectionRevision = nil
        searchDocuments = [:]
        recentUse = [:]
        allSummaries = []
        folders = []
        if hadData {
            vaultRevision &+= 1
        }
    }

    private func handleEvent(_ event: VaultEvent) async {
        switch event {
        case .sessionChanged:
            accounts = (try? await session.accounts()) ?? []
            activeAccount = accounts.first(where: \.isActive) ?? accounts.first
            reconcileContentGeneration()
            await refreshVaultProjections()
            syncStatus = await session.syncStatus()
            pendingOutboxCount = await session.pendingOutboxCount()
        case .vaultChanged:
            await refreshVaultProjections()
            syncStatus = await session.syncStatus()
            pendingOutboxCount = await session.pendingOutboxCount()
        case .syncCompleted:
            accounts = (try? await session.accounts()) ?? []
            activeAccount = accounts.first(where: \.isActive) ?? accounts.first
            reconcileContentGeneration()
            await refreshVaultProjections()
            syncStatus = await session.syncStatus()
            pendingOutboxCount = await session.pendingOutboxCount()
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
