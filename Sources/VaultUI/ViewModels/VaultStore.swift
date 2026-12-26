import Foundation
import Observation
import SwiftUI
import VaultBase
import VaultCore

public enum VaultSortOrder: String, Sendable, Equatable, Hashable, CaseIterable, Identifiable {
    case nameAscending
    case modifiedDescending
    case type

    public var id: String { rawValue }

    public var titleKey: LocalizedStringKey {
        switch self {
        case .nameAscending: return "Name"
        case .modifiedDescending: return "Modified Date"
        case .type: return "Type"
        }
    }

    public var headerLabelKey: LocalizedStringKey {
        switch self {
        case .nameAscending: return "By Name"
        case .modifiedDescending: return "By Modified Date"
        case .type: return "By Type"
        }
    }
}

public enum VaultFolderFilter: Hashable, Sendable {
    case all
    case unfiled
    case folder(String)
}

/// Pure value query passed to `VaultStore.items(matching:)` so each surface (sidebar, search tab,
/// folder detail, menu bar) owns its own filter dimensions without mutating shared global store state.
public struct VaultQuery: Sendable, Equatable, Hashable {
    public var scope: VaultScope
    public var type: CipherType?
    public var folder: VaultFolderFilter
    public var favoritesOnly: Bool
    public var totpOnly: Bool
    public var pinnedFirst: Bool
    public var searchQuery: String
    public var sortOrder: VaultSortOrder

    public init(
        scope: VaultScope = .active,
        type: CipherType? = nil,
        folder: VaultFolderFilter = .all,
        favoritesOnly: Bool = false,
        totpOnly: Bool = false,
        pinnedFirst: Bool = false,
        searchQuery: String = "",
        sortOrder: VaultSortOrder = .nameAscending
    ) {
        self.scope = scope
        self.type = type
        self.folder = folder
        self.favoritesOnly = favoritesOnly
        self.totpOnly = totpOnly
        self.pinnedFirst = pinnedFirst
        self.searchQuery = searchQuery
        self.sortOrder = sortOrder
    }
}

public struct PendingReprompt: Identifiable, @unchecked Sendable {
    public let id = UUID()
    public let reason: String
    public let action: @MainActor (String) async throws -> Void

    public init(reason: String, action: @escaping @MainActor (String) async throws -> Void) {
        self.reason = reason
        self.action = action
    }
}

public enum VaultWorkspaceDialog: Identifiable, Equatable {
    case createFolder
    case renameFolder(FolderSummary)
    case deleteFolder(FolderSummary)
    case permanentDelete(VaultItemIndex)
    case bulkPermanentDelete([VaultItemIndex])
    case emptyTrash(count: Int)

    public var id: String {
        switch self {
        case .createFolder: return "createFolder"
        case .renameFolder(let f): return "renameFolder-\(f.id)"
        case .deleteFolder(let f): return "deleteFolder-\(f.id)"
        case .permanentDelete(let item): return "permDel-\(item.id)"
        case .bulkPermanentDelete(let items): return "bulkDel-\(items.count)"
        case .emptyTrash(let c): return "emptyTrash-\(c)"
        }
    }
}

/// Authoritative `@MainActor @Observable` store for OpenVault driven by `VaultEngine`'s single event stream.
@MainActor
@Observable
public final class VaultStore {
    public enum Phase: Equatable, Sendable {
        case signedOut
        case locked(AccountInfo)
        case unlocked(AccountInfo)
    }

    public let engine: VaultEngine
    public let toastCoordinator = VaultToastCoordinator()

    public private(set) var phase: Phase = .signedOut
    public private(set) var contentGeneration: UInt64 = 0
    public private(set) var policy: CorePolicySnapshot = CorePolicySnapshot()
    public private(set) var syncStatus: SyncStatus = SyncStatus()
    public private(set) var sshAgentStatus: SSHAgentStatus = SSHAgentStatus()
    public private(set) var biometricAvailable: Bool = false
    public private(set) var isSyncing: Bool = false
    private var activeMutationCount: Int = 0
    public var isMutating: Bool { activeMutationCount > 0 }

    public private(set) var allItems: [VaultItemIndex] = []
    public private(set) var itemsByID: [String: VaultItemIndex] = [:]
    public private(set) var folders: [FolderSummary] = []
    public private(set) var folderNamesByID: [String: String] = [:]
    public private(set) var sends: [SendSummary] = []
    public private(set) var recentServers: [RecentServerRecord] = []
    public private(set) var vaultRevision: UInt64 = 0

    /// True once the host platform's foreground resume sequence (including SQLite reopen on iOS)
    /// has completed and vault queries may safely run.
    public var isForegroundReady: Bool = true

    /// True on macOS when the user enabled Global Lock Shortcut (⇧⌘L) but Carbon registration failed
    /// because another application already owns the hotkey.
    public var globalLockHotKeyConflict: Bool = false

    /// Shared user-preferred list sort order across vault lists.
    public var sortOrder: VaultSortOrder = .nameAscending

    public var selectedCipherIDs: Set<String> = []
    public var selectedCipherID: String? {
        get { selectedCipherIDs.count == 1 ? selectedCipherIDs.first : nil }
        set { selectedCipherIDs = newValue.map { [$0] } ?? [] }
    }

    public var activeDialog: VaultWorkspaceDialog? {
        didSet {
            if activeDialog == nil { dialogPresentationOwnerID = nil }
        }
    }
    public var folderNameDraft: String = ""
    public var pendingReprompt: PendingReprompt? {
        didSet {
            if pendingReprompt == nil { repromptPresentationOwnerID = nil }
        }
    }
    public var errorMessage: String? {
        didSet {
            if errorMessage == nil { errorPresentationOwnerID = nil }
        }
    }

    internal var dialogPresentationOwnerID: UUID?
    internal var errorPresentationOwnerID: UUID?
    internal var repromptPresentationOwnerID: UUID?

    @ObservationIgnored private var eventTask: Task<Void, Never>?
    @ObservationIgnored private var deferredRepromptTask: Task<Void, Never>?
    @ObservationIgnored private var activeRefreshTask: Task<Void, Never>?
    @ObservationIgnored private var eventsSuspendedForBackground = false
    @ObservationIgnored private var suppressedSessionChangedEvents = 0
    @ObservationIgnored private var refreshGeneration: UInt64 = 0
    @ObservationIgnored private var completedRefreshGeneration: UInt64 = 0
    @ObservationIgnored private var isBulkMutating = false
    @ObservationIgnored private var deferredVaultChangedDuringBulk = false
    @ObservationIgnored private var cachedQueryRevision: UInt64 = .max
    @ObservationIgnored private var cachedQueryItemCount: Int = -1
    @ObservationIgnored private var cachedBaseQueryResults: [VaultQuery: [VaultItemIndex]] = [:]
    @ObservationIgnored private var cachedSearchQueryResults: [VaultQuery: [VaultItemIndex]] = [:]

    private struct SidebarCounts {
        var activeTotal: Int = 0
        var favorites: Int = 0
        var activeByType: [CipherType: Int] = [:]
        var trashed: Int = 0
        var archived: Int = 0
        var unfiled: Int = 0
        var totp: Int = 0
    }
    @ObservationIgnored private var sidebarCounts = SidebarCounts()

    public init(engine: VaultEngine) {
        self.engine = engine
    }

    isolated deinit {
        eventTask?.cancel()
        deferredRepromptTask?.cancel()
        activeRefreshTask?.cancel()
    }

    // MARK: - Computed Helpers

    public var isUnlocked: Bool {
        if case .unlocked = phase { return true }
        return false
    }

    public var activeAccount: AccountInfo? {
        switch phase {
        case .signedOut: return nil
        case .locked(let acct), .unlocked(let acct): return acct
        }
    }

    public var clipboardLifetime: TimeInterval? {
        policy.clipboardClearSeconds > 0 ? TimeInterval(policy.clipboardClearSeconds) : nil
    }

    public func clearSelection() { selectedCipherIDs.removeAll() }

    public func item(for id: String) -> VaultItemIndex? {
        itemsByID[id]
    }

    /// Canonical tokenized multi-word search matcher shared across all UI surfaces.
    public static func searchTokens(from rawQuery: String) -> [String] {
        let trimmed = rawQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return [] }
        return trimmed.split(whereSeparator: \.isWhitespace).map(String.init)
    }

    public static func matchesSearch(_ item: VaultItemIndex, tokens: [String]) -> Bool {
        guard !tokens.isEmpty else { return true }
        return tokens.allSatisfy { tok in item.searchTerms.contains(where: { $0.contains(tok) }) }
    }

    public static func matchesText(_ fields: [String?], tokens: [String]) -> Bool {
        guard !tokens.isEmpty else { return true }
        let lowered = fields.compactMap { $0?.lowercased() }
        return tokens.allSatisfy { tok in lowered.contains(where: { $0.contains(tok) }) }
    }

    private static func compareNameAscending(_ a: VaultItemIndex, _ b: VaultItemIndex) -> Bool {
        let ord = a.name.localizedCaseInsensitiveCompare(b.name)
        if ord != .orderedSame { return ord == .orderedAscending }
        return a.id < b.id
    }

    private static func sortByNameAscending(_ items: [VaultItemIndex]) -> [VaultItemIndex] {
        items.sorted(by: compareNameAscending)
    }

    /// Evaluates a pure `VaultQuery` against the current in-memory projections with O(1) per-revision caching.
    public func items(matching query: VaultQuery) -> [VaultItemIndex] {
        // Touch `vaultRevision` and `allItems.count` so Observation tracks vault mutations without re-sorting on selection changes.
        let rev = vaultRevision
        let count = allItems.count
        let tokens = Self.searchTokens(from: query.searchQuery)
        let normalizedSearch = tokens.joined(separator: " ")
        var cacheKey = query
        cacheKey.searchQuery = normalizedSearch
        let isSearchQuery = !normalizedSearch.isEmpty
        if cachedQueryRevision == rev, cachedQueryItemCount == count {
            if let cached = isSearchQuery ? cachedSearchQueryResults[cacheKey] : cachedBaseQueryResults[cacheKey] {
                return cached
            }
        }
        if cachedQueryRevision != rev || cachedQueryItemCount != count {
            cachedBaseQueryResults.removeAll(keepingCapacity: true)
            cachedSearchQueryResults.removeAll(keepingCapacity: true)
            cachedQueryRevision = rev
            cachedQueryItemCount = count
        }

        // `allItems` is pre-sorted by `.nameAscending` with deterministic `id` tie-breaking on every projection refresh.
        let matched = allItems.filter { item in
            switch query.scope {
            case .active: guard item.isActive else { return false }
            case .archived: guard item.isArchived else { return false }
            case .trashed: guard item.isTrashed else { return false }
            case .all: break
            }
            if let type = query.type, item.type != type { return false }
            if query.favoritesOnly && !item.favorite { return false }
            if query.totpOnly && !(item.type == .login && item.hasValidTOTP) { return false }
            switch query.folder {
            case .all: break
            case .unfiled: guard item.folderID == nil else { return false }
            case .folder(let fid): guard item.folderID == fid else { return false }
            }
            return Self.matchesSearch(item, tokens: tokens)
        }

        let sorted: [VaultItemIndex]
        switch query.sortOrder {
        case .nameAscending:
            if query.pinnedFirst {
                var favorites: [VaultItemIndex] = []
                var nonFavorites: [VaultItemIndex] = []
                nonFavorites.reserveCapacity(matched.count)
                for item in matched {
                    if item.favorite {
                        favorites.append(item)
                    } else {
                        nonFavorites.append(item)
                    }
                }
                favorites.append(contentsOf: nonFavorites)
                sorted = favorites
            } else {
                sorted = matched
            }
        case .modifiedDescending:
            sorted = matched.sorted { a, b in
                if query.pinnedFirst && a.favorite != b.favorite {
                    return a.favorite
                }
                if a.revisionDate != b.revisionDate { return a.revisionDate > b.revisionDate }
                return Self.compareNameAscending(a, b)
            }
        case .type:
            sorted = matched.sorted { a, b in
                if query.pinnedFirst && a.favorite != b.favorite {
                    return a.favorite
                }
                if a.type.rawValue != b.type.rawValue { return a.type.rawValue < b.type.rawValue }
                return Self.compareNameAscending(a, b)
            }
        }
        if isSearchQuery {
            if cachedSearchQueryResults.count >= 16 {
                cachedSearchQueryResults.removeAll(keepingCapacity: true)
            }
            cachedSearchQueryResults[cacheKey] = sorted
        } else {
            if cachedBaseQueryResults.count >= 32 {
                cachedBaseQueryResults.removeAll(keepingCapacity: true)
            }
            cachedBaseQueryResults[cacheKey] = sorted
        }
        return sorted
    }

    private func rebuildDerivedCaches(for items: [VaultItemIndex]) {
        cachedBaseQueryResults.removeAll(keepingCapacity: true)
        cachedSearchQueryResults.removeAll(keepingCapacity: true)
        cachedQueryRevision = .max
        cachedQueryItemCount = -1
        var counts = SidebarCounts()
        for item in items {
            if item.isTrashed {
                counts.trashed += 1
            } else if item.isArchived {
                counts.archived += 1
            } else if item.isActive {
                counts.activeTotal += 1
                counts.activeByType[item.type, default: 0] += 1
                if item.favorite { counts.favorites += 1 }
                if item.folderID == nil { counts.unfiled += 1 }
                if item.type == .login && item.hasValidTOTP { counts.totp += 1 }
            }
        }
        sidebarCounts = counts
    }

    public func activeCount(for type: CipherType? = nil, favoritesOnly: Bool = false) -> Int {
        _ = vaultRevision
        if !favoritesOnly {
            if let type { return sidebarCounts.activeByType[type] ?? 0 }
            return sidebarCounts.activeTotal
        }
        if type == nil { return sidebarCounts.favorites }
        return allItems.count { $0.isActive && $0.type == type && $0.favorite }
    }

    public var trashedCount: Int { _ = vaultRevision; return sidebarCounts.trashed }
    public var archivedCount: Int { _ = vaultRevision; return sidebarCounts.archived }
    public var unfiledCount: Int { _ = vaultRevision; return sidebarCounts.unfiled }
    public var totpItemCount: Int { _ = vaultRevision; return sidebarCounts.totp }

    // MARK: - Lifecycle (iOS 0xdead10cc Safe & Cross-Process Freshness)

    public func bootstrap() async {
        eventsSuspendedForBackground = false
        await refreshAll()
        startEventStreamIfNeeded()
    }

    public func suspendForBackground() {
        eventsSuspendedForBackground = true
        suppressedSessionChangedEvents = 0
        eventTask?.cancel()
        eventTask = nil
        activeRefreshTask?.cancel()
        activeRefreshTask = nil
    }

    public func resumeFromBackground() async {
        eventsSuspendedForBackground = false
        _ = await engine.reloadFromDatabaseIfStale()
        await refreshAll()
        startEventStreamIfNeeded()
    }

    private func startEventStreamIfNeeded() {
        guard eventTask == nil, !eventsSuspendedForBackground else { return }
        eventTask = Task { [weak self] in
            guard let self else { return }
            let stream = await self.engine.events()
            for await event in stream {
                guard !Task.isCancelled, !self.eventsSuspendedForBackground else { break }
                await self.handleEvent(event)
            }
        }
    }

    private func handleEvent(_ event: VaultEvent) async {
        guard !eventsSuspendedForBackground else { return }
        switch event {
        case .sessionChanged:
            if suppressedSessionChangedEvents > 0 {
                suppressedSessionChangedEvents -= 1
                return
            }
            await refreshAll()
        case .vaultChanged:
            if isBulkMutating {
                deferredVaultChangedDuringBulk = true
                return
            }
            await refreshProjections()
            sshAgentStatus = await engine.sshAgentStatus()
        case .policyChanged(let updated):
            policy = updated
            sshAgentStatus = await engine.sshAgentStatus()
        case .syncCompleted:
            syncStatus = await engine.syncStatus()
            isSyncing = syncStatus.isSyncing
            sshAgentStatus = await engine.sshAgentStatus()
        }
    }

    public func refreshAll() async {
        refreshGeneration &+= 1
        if let existing = activeRefreshTask {
            await existing.value
            return
        }
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.activeRefreshTask = nil }
            while !Task.isCancelled, self.completedRefreshGeneration != self.refreshGeneration {
                let targetGeneration = self.refreshGeneration
                let latestPolicy = await self.engine.policy()
                let latestBiometric = await self.engine.isBiometricUnlockAvailable()
                let latestRecentServers = await self.engine.recentServers()
                let latestSyncStatus = await self.engine.syncStatus()
                let latestSSHAgentStatus = await self.engine.sshAgentStatus()
                let acct = await self.engine.accountInfo()
                let unlockedSnapshot = await self.engine.isUnlocked
                let latestSnapshot: VaultSnapshot? = unlockedSnapshot ? await self.engine.snapshot() : nil
                let unlocked = unlockedSnapshot ? await self.engine.isUnlocked : false
                guard !Task.isCancelled else { break }
                if self.refreshGeneration != targetGeneration {
                    continue
                }

                let wasUnlocked = self.isUnlocked
                self.policy = latestPolicy
                self.biometricAvailable = latestBiometric
                self.recentServers = latestRecentServers
                self.syncStatus = latestSyncStatus
                self.isSyncing = latestSyncStatus.isSyncing
                self.sshAgentStatus = latestSSHAgentStatus
                self.phase = acct.map { unlocked ? .unlocked($0) : .locked($0) } ?? .signedOut

                if unlocked, let latestSnapshot {
                    self.applySnapshot(latestSnapshot)
                } else if !unlocked {
                    self.deferredRepromptTask?.cancel()
                    self.deferredRepromptTask = nil
                    self.rebuildDerivedCaches(for: [])
                    self.vaultRevision = 0
                    self.allItems = []
                    self.itemsByID = [:]
                    self.folders = []
                    self.folderNamesByID = [:]
                    self.sends = []
                    self.selectedCipherIDs.removeAll()
                    self.pendingReprompt = nil
                    self.activeDialog = nil
                    self.folderNameDraft = ""
                    self.errorMessage = nil
                    self.toastCoordinator.dismiss()
                }

                if wasUnlocked != unlocked {
                    self.contentGeneration &+= 1
                }
                self.completedRefreshGeneration = targetGeneration
            }
        }
        activeRefreshTask = task
        await task.value
    }

    public func refreshProjections() async {
        guard isUnlocked else { return }
        let startGeneration = refreshGeneration
        let snap = await engine.snapshot()
        guard isUnlocked, refreshGeneration == startGeneration else { return }
        applySnapshot(snap)
    }

    private func applySnapshot(_ snap: VaultSnapshot) {
        guard snap.revision >= vaultRevision else { return }
        guard snap.revision != vaultRevision || allItems.count != snap.items.count || sends.count != snap.sends.count else { return }
        let sortedItems = Self.sortByNameAscending(snap.items)
        rebuildDerivedCaches(for: sortedItems)
        vaultRevision = snap.revision
        allItems = sortedItems
        itemsByID = Dictionary(uniqueKeysWithValues: sortedItems.map { ($0.id, $0) })
        folders = snap.folders
        folderNamesByID = Dictionary(uniqueKeysWithValues: snap.folders.map { ($0.id, $0.name) })
        sends = snap.sends
        if !selectedCipherIDs.isEmpty {
            selectedCipherIDs = selectedCipherIDs.filter { itemsByID[$0] != nil }
        }
    }

    private func withCoalescedBulkRefresh(_ work: () async throws -> Void) async rethrows {
        isBulkMutating = true
        deferredVaultChangedDuringBulk = false
        do {
            try await work()
            isBulkMutating = false
            if deferredVaultChangedDuringBulk || eventTask == nil {
                deferredVaultChangedDuringBulk = false
                await refreshProjections()
                sshAgentStatus = await engine.sshAgentStatus()
            }
        } catch {
            isBulkMutating = false
            if deferredVaultChangedDuringBulk || eventTask == nil {
                deferredVaultChangedDuringBulk = false
                await refreshProjections()
                sshAgentStatus = await engine.sshAgentStatus()
            }
            throw error
        }
    }

    private func ensureSyncedIfNotStreaming(full: Bool = false) async {
        guard eventTask == nil else { return }
        if full { await refreshAll() } else { await refreshProjections() }
    }

    // MARK: - Auth Actions

    public func unlockWithPassword(_ password: String) async throws {
        let didSuppress = eventTask != nil
        if didSuppress { suppressedSessionChangedEvents += 1 }
        do {
            _ = try await engine.unlockWithPassword(password)
        } catch {
            if didSuppress && suppressedSessionChangedEvents > 0 {
                suppressedSessionChangedEvents -= 1
            }
            throw error
        }
        await refreshAll()
    }

    public func unlockWithBiometrics(reason: String? = nil, context: BiometricContextBox? = nil) async throws {
        let didSuppress = eventTask != nil
        let suppressedBefore = suppressedSessionChangedEvents
        if didSuppress { suppressedSessionChangedEvents += 1 }
        do {
            _ = try await engine.unlockWithBiometrics(
                reason: reason ?? String(localized: "Unlock OpenVault", bundle: .module),
                fallbackTitle: String(localized: "Use Master Password", bundle: .module),
                context: context
            )
        } catch {
            let wasConsumed = didSuppress && suppressedSessionChangedEvents <= suppressedBefore
            if didSuppress && !wasConsumed && suppressedSessionChangedEvents > 0 {
                suppressedSessionChangedEvents -= 1
            }
            if case VaultCoreError.securityBridge(.biometricInvalidated) = error {
                await refreshAll()
            } else if wasConsumed {
                await refreshAll()
            }
            throw error
        }
        await refreshAll()
    }

    public func loadRecentServers() async {
        recentServers = await engine.recentServers()
    }

    public func recordRecentServer(url: String) async {
        recentServers = await engine.recordRecentServer(url: url)
    }

    public func lock() async {
        refreshGeneration &+= 1
        if eventTask != nil { suppressedSessionChangedEvents += 1 }
        await engine.lock()
        await refreshAll()
    }

    public func signOut() async {
        refreshGeneration &+= 1
        // signOut() emits .sessionChanged twice (once inside lock() and once at end of signOut()).
        if eventTask != nil { suppressedSessionChangedEvents += 2 }
        await engine.signOut()
        await refreshAll()
    }

    @discardableResult
    public func sync(forceFullSync: Bool = false, isUserInitiated: Bool = true) async -> SyncOutcome? {
        guard isUnlocked else { return nil }
        isSyncing = true
        defer { isSyncing = false }
        do {
            let outcome = try await engine.sync(forceFullSync: forceFullSync)
            await ensureSyncedIfNotStreaming(full: true)
            return outcome
        } catch let err as VaultCoreError where err == .cancelled {
            return nil
        } catch {
            if isUserInitiated {
                errorMessage = VaultCoreError.map(error).localizedDescription
            }
            syncStatus = await engine.syncStatus()
            return nil
        }
    }

    // MARK: - Unified Master Password Reprompt Pipeline

    public func runWithRepromptIfNeeded(
        reprompt: Int,
        reason: String,
        deferPresentation: Bool = false,
        operation: @escaping @MainActor (String?) async throws -> Void
    ) {
        if reprompt == 0 {
            Task {
                do { try await operation(nil) }
                catch { self.errorMessage = VaultCoreError.map(error).localizedDescription }
            }
        } else {
            deferredRepromptTask?.cancel()
            deferredRepromptTask = nil
            let pending = PendingReprompt(reason: reason) { password in
                try await operation(password)
            }
            if deferPresentation {
                let startContentGeneration = contentGeneration
                deferredRepromptTask = Task { @MainActor [weak self] in
                    #if os(iOS)
                    try? await Task.sleep(for: .milliseconds(350))
                    #else
                    await Task.yield()
                    #endif
                    guard let self,
                          !Task.isCancelled,
                          self.isUnlocked,
                          self.contentGeneration == startContentGeneration else { return }
                    self.deferredRepromptTask = nil
                    self.pendingReprompt = pending
                }
            } else {
                pendingReprompt = pending
            }
        }
    }

    public func confirmReprompt(password: String) async throws {
        guard let pending = pendingReprompt else { return }
        guard !password.isEmpty else { throw VaultCoreError.invalidCredentials }
        let pendingID = pending.id
        guard !Task.isCancelled else { return }
        try await pending.action(password)
        guard !Task.isCancelled else { return }
        if pendingReprompt?.id == pendingID {
            pendingReprompt = nil
        }
    }

    // MARK: - Unified Copy + Toast

    public func copyPlaintext(
        _ value: String,
        label: String,
        cipherID: String? = nil,
        isSensitive: Bool = true,
        showToast: Bool = true
    ) {
        guard !value.isEmpty else { return }
        if isSensitive {
            VaultClipboard.shared.copySecret(value, lifetime: clipboardLifetime)
        } else {
            VaultClipboard.shared.copyPlaintext(value)
        }
        if let cipherID {
            Task { await engine.recordItemUse(cipherID: cipherID) }
        }
        let message = String(localized: "Copied \(label)", bundle: .module)
        if showToast {
            toastCoordinator.show(message: message)
        } else {
            VaultAccessibility.announce(message)
        }
    }

    public func copyPassword(for item: VaultItemIndex, showToast: Bool = true) {
        runWithRepromptIfNeeded(reprompt: item.reprompt, reason: String(localized: "Confirm master password to copy password", bundle: .module)) { pw in
            let detail = try await self.engine.cipherDetail(id: item.id, repromptPassword: pw)
            guard self.isUnlocked, let pass = detail.login?.password, !pass.isEmpty else { return }
            self.copyPlaintext(pass, label: String(localized: "Password", bundle: .module), cipherID: item.id, isSensitive: true, showToast: showToast)
        }
    }

    public func copyTOTP(for item: VaultItemIndex, showToast: Bool = true) {
        runWithRepromptIfNeeded(reprompt: item.reprompt, reason: String(localized: "Confirm master password to copy verification code", bundle: .module)) { pw in
            guard let snap = try await self.engine.totpCode(cipherID: item.id, repromptPassword: pw),
                  let code = snap.code,
                  self.isUnlocked else { return }
            self.copyPlaintext(code, label: String(localized: "Verification Code", bundle: .module), cipherID: item.id, isSensitive: true, showToast: showToast)
        }
    }

    // MARK: - Unified Vault, Passkey, Attachment & Folder CRUD

    public func toggleFavorite(id: String) async {
        await performMutation { _ = try await self.engine.toggleFavorite(id: id) }
    }

    public func softDelete(item: VaultItemIndex, onDeleted: (@MainActor () -> Void)? = nil) {
        runWithRepromptIfNeeded(reprompt: item.reprompt, reason: String(localized: "Confirm master password to move item to Trash", bundle: .module)) { pw in
            try await self.engine.softDeleteCipher(id: item.id, repromptPassword: pw)
            await self.ensureSyncedIfNotStreaming()
            onDeleted?()
            self.toastCoordinator.show(
                message: String(localized: "Moved to Trash", bundle: .module),
                undoTitle: String(localized: "Undo", bundle: .module),
                onUndo: { Task { @MainActor in await self.restore(id: item.id) } }
            )
        }
    }

    public func restore(id: String) async {
        await performMutation(toast: String(localized: "Item restored", bundle: .module)) {
            try await self.engine.restoreCipher(id: id)
        }
    }

    public func archive(id: String) async {
        await performMutation {
            try await self.engine.archiveCipher(id: id)
            self.toastCoordinator.show(
                message: String(localized: "Archived", bundle: .module),
                undoTitle: String(localized: "Undo", bundle: .module),
                onUndo: { Task { @MainActor in await self.unarchive(id: id) } }
            )
        }
    }

    public func unarchive(id: String) async {
        await performMutation(toast: String(localized: "Unarchived", bundle: .module)) {
            try await self.engine.unarchiveCipher(id: id)
        }
    }

    public func clone(item: VaultItemIndex, onCloned: (@MainActor (String) -> Void)? = nil) {
        runWithRepromptIfNeeded(reprompt: item.reprompt, reason: String(localized: "Confirm master password to clone item", bundle: .module)) { pw in
            let cloned = try await self.engine.cloneCipher(id: item.id, repromptPassword: pw)
            await self.ensureSyncedIfNotStreaming()
            if let newID = cloned.id {
                self.selectedCipherID = newID
                onCloned?(newID)
            }
            self.toastCoordinator.show(message: String(localized: "Item cloned", bundle: .module))
        }
    }

    @discardableResult
    public func deletePasskey(cipherID: String, credentialID: String, repromptPassword: String?) async throws -> PlaintextCipher {
        let updated = try await engine.deletePasskey(cipherID: cipherID, credentialID: credentialID, repromptPassword: repromptPassword)
        await ensureSyncedIfNotStreaming()
        return updated
    }

    @discardableResult
    public func uploadAttachment(cipherID: String, fileURL: URL, repromptPassword: String?) async throws -> PlaintextCipher {
        let updated = try await engine.uploadAttachment(cipherID: cipherID, fileURL: fileURL, repromptPassword: repromptPassword)
        await ensureSyncedIfNotStreaming()
        return updated
    }

    @discardableResult
    public func deleteAttachment(cipherID: String, attachmentID: String, repromptPassword: String?) async throws -> PlaintextCipher {
        let updated = try await engine.deleteAttachment(cipherID: cipherID, attachmentID: attachmentID, repromptPassword: repromptPassword)
        await ensureSyncedIfNotStreaming()
        return updated
    }

    public func downloadAttachmentToTempFile(
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> (fileName: String, fileURL: URL) {
        let stagingDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-export-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let stagingFile = stagingDir.appendingPathComponent("payload.bin", isDirectory: false)
        do {
            let fileName = try await engine.downloadAttachmentToFile(
                cipherID: cipherID,
                attachmentID: attachmentID,
                destinationURL: stagingFile,
                repromptPassword: repromptPassword
            )
            return (fileName, stagingFile)
        } catch {
            try? FileManager.default.removeItem(at: stagingDir)
            throw error
        }
    }

    public func confirmPermanentDelete(_ item: VaultItemIndex, deferReprompt: Bool = true) {
        let shouldDefer = deferReprompt || activeDialog != nil
        activeDialog = nil
        runWithRepromptIfNeeded(
            reprompt: item.reprompt,
            reason: String(localized: "Confirm master password to permanently delete item", bundle: .module),
            deferPresentation: shouldDefer
        ) { pw in
            try await self.engine.deleteCipherPermanently(id: item.id, repromptPassword: pw)
            await self.ensureSyncedIfNotStreaming()
            self.toastCoordinator.show(
                message: String(localized: "Deleted permanently", bundle: .module),
                style: .destructive
            )
        }
    }

    public func confirmBulkPermanentDelete(_ items: [VaultItemIndex], deferReprompt: Bool = true) {
        let shouldDefer = deferReprompt || activeDialog != nil
        activeDialog = nil
        performBulkPermanentDelete(items, deferReprompt: shouldDefer)
    }

    public func confirmEmptyTrash(deferReprompt: Bool = true) {
        let shouldDefer = deferReprompt || activeDialog != nil
        activeDialog = nil
        let trashed = allItems.filter(\.isTrashed)
        guard !trashed.isEmpty else { return }
        performBulkPermanentDelete(trashed, deferReprompt: shouldDefer)
    }

    private func performBulkPermanentDelete(_ items: [VaultItemIndex], deferReprompt: Bool) {
        let needsReprompt = items.contains { $0.reprompt != 0 } ? 1 : 0
        runWithRepromptIfNeeded(
            reprompt: needsReprompt,
            reason: String(localized: "Confirm master password to permanently delete selected items", bundle: .module),
            deferPresentation: deferReprompt
        ) { pw in
            try await self.withCoalescedBulkRefresh {
                try await self.engine.bulkDeleteCiphersPermanently(ids: items.map(\.id), repromptPassword: pw)
                self.selectedCipherIDs.removeAll()
            }
            let message = items.count == 1
                ? String(localized: "Deleted 1 item", bundle: .module)
                : String(localized: "Deleted \(items.count) items", bundle: .module)
            self.toastCoordinator.show(message: message, style: .destructive)
        }
    }

    public func refreshSyncStatus() async {
        syncStatus = await engine.syncStatus()
        isSyncing = syncStatus.isSyncing
    }

    public func bulkMove(ids: Set<String>, toFolderID: String?) async {
        let targets = Array(ids)
        guard !targets.isEmpty else { return }
        let msg = targets.count == 1
            ? String(localized: "Moved 1 item", bundle: .module)
            : String(localized: "Moved \(targets.count) items", bundle: .module)
        await performMutation(toast: msg) {
            try await self.withCoalescedBulkRefresh {
                for id in targets { _ = try await self.engine.moveCipher(id: id, toFolderID: toFolderID) }
                self.selectedCipherIDs.removeAll()
            }
        }
    }

    public func bulkArchive(ids: Set<String>, archived: Bool) async {
        let targets = Array(ids)
        guard !targets.isEmpty else { return }
        let msg: String = if archived {
            targets.count == 1
                ? String(localized: "Archived 1 item", bundle: .module)
                : String(localized: "Archived \(targets.count) items", bundle: .module)
        } else {
            targets.count == 1
                ? String(localized: "Unarchived 1 item", bundle: .module)
                : String(localized: "Unarchived \(targets.count) items", bundle: .module)
        }
        await performMutation {
            try await self.withCoalescedBulkRefresh {
                for id in targets {
                    if archived { try await self.engine.archiveCipher(id: id) }
                    else { try await self.engine.unarchiveCipher(id: id) }
                }
                self.selectedCipherIDs.removeAll()
            }
            if archived {
                self.toastCoordinator.show(
                    message: msg,
                    undoTitle: String(localized: "Undo", bundle: .module),
                    onUndo: { Task { @MainActor in await self.bulkArchive(ids: ids, archived: false) } }
                )
            } else {
                self.toastCoordinator.show(message: msg)
            }
        }
    }

    public func bulkTrash(ids: Set<String>) async {
        let items = ids.compactMap { item(for: $0) }
        guard !items.isEmpty else { return }
        let needsReprompt = items.contains { $0.reprompt != 0 } ? 1 : 0
        runWithRepromptIfNeeded(reprompt: needsReprompt, reason: String(localized: "Confirm master password to move selected items to Trash", bundle: .module)) { pw in
            try await self.withCoalescedBulkRefresh {
                try await self.engine.bulkSoftDeleteCiphers(ids: items.map(\.id), repromptPassword: pw)
                self.selectedCipherIDs.removeAll()
            }
            let msg = items.count == 1
                ? String(localized: "Moved 1 item to Trash", bundle: .module)
                : String(localized: "Moved \(items.count) items to Trash", bundle: .module)
            self.toastCoordinator.show(
                message: msg,
                undoTitle: String(localized: "Undo", bundle: .module),
                onUndo: { Task { @MainActor in await self.bulkRestore(ids: ids) } }
            )
        }
    }

    public func bulkRestore(ids: Set<String>) async {
        let targets = Array(ids)
        guard !targets.isEmpty else { return }
        let msg = targets.count == 1
            ? String(localized: "Restored 1 item", bundle: .module)
            : String(localized: "Restored \(targets.count) items", bundle: .module)
        await performMutation(toast: msg) {
            try await self.withCoalescedBulkRefresh {
                for id in targets { try await self.engine.restoreCipher(id: id) }
                self.selectedCipherIDs.removeAll()
            }
        }
    }

    // MARK: - Folder Dialogs & CRUD

    public func beginCreateFolder() { folderNameDraft = ""; activeDialog = .createFolder }
    public func beginRenameFolder(_ folder: FolderSummary) { folderNameDraft = folder.name; activeDialog = .renameFolder(folder) }
    public func beginDeleteFolder(_ folder: FolderSummary) { activeDialog = .deleteFolder(folder) }

    public func confirmCreateFolder(name: String) async {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        activeDialog = nil
        await performMutation(toast: String(localized: "Folder created", bundle: .module)) {
            _ = try await self.engine.createFolder(name: name)
        }
    }

    public func confirmRenameFolder(_ folder: FolderSummary, name: String) async {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        activeDialog = nil
        await performMutation(toast: String(localized: "Folder renamed", bundle: .module)) {
            _ = try await self.engine.renameFolder(id: folder.id, name: name)
        }
    }

    public func confirmDeleteFolder(_ folder: FolderSummary, onDeleted: (@MainActor () -> Void)? = nil) async {
        activeDialog = nil
        await performMutation(toast: String(localized: "Folder deleted", bundle: .module)) {
            try await self.engine.deleteFolder(id: folder.id)
            onDeleted?()
        }
    }

    // MARK: - Send CRUD

    @discardableResult
    public func createTextSend(_ draft: SendDraft) async throws -> SendSummary {
        try await withMutation {
            let created = try await engine.createTextSend(draft)
            await ensureSyncedIfNotStreaming()
            VaultClipboard.shared.copySecret(created.shareURL, lifetime: clipboardLifetime)
            toastCoordinator.show(message: String(localized: "Created and link copied", bundle: .module))
            return created
        }
    }

    @discardableResult
    public func createFileSend(_ draft: SendDraft, fileURL: URL) async throws -> SendSummary {
        try await withMutation {
            let created = try await engine.createFileSend(draft, fileURL: fileURL)
            await ensureSyncedIfNotStreaming()
            VaultClipboard.shared.copySecret(created.shareURL, lifetime: clipboardLifetime)
            toastCoordinator.show(message: String(localized: "Created and link copied", bundle: .module))
            return created
        }
    }

    @discardableResult
    public func updateSend(id: String, draft: SendDraft) async throws -> SendSummary {
        try await withMutation {
            let updated = try await engine.updateSend(id: id, draft: draft)
            await ensureSyncedIfNotStreaming()
            toastCoordinator.show(message: String(localized: "Saved", bundle: .module))
            return updated
        }
    }

    public func toggleSendDisabled(_ send: SendSummary) async {
        let draft = SendDraft(
            id: send.id,
            type: send.type,
            name: send.name,
            text: send.text ?? "",
            textHidden: send.textHidden,
            fileName: send.fileName,
            notes: send.notes ?? "",
            deletionDate: send.deletionDate,
            expirationDate: send.expirationDate,
            maxAccessCount: send.maxAccessCount,
            password: nil,
            disabled: !send.disabled,
            hideEmail: send.hideEmail
        )
        let msg = send.disabled
            ? String(localized: "Re-enabled", bundle: .module)
            : String(localized: "Disabled; link temporarily unavailable", bundle: .module)
        await performMutation(toast: msg) {
            _ = try await self.engine.updateSend(id: send.id, draft: draft)
        }
    }

    public func removeSendPassword(_ send: SendSummary) async {
        await performMutation(toast: String(localized: "Access password removed", bundle: .module)) {
            _ = try await self.engine.removeSendPassword(id: send.id)
        }
    }

    public func deleteSend(_ send: SendSummary) async {
        await performMutation(toast: String(localized: "Deleted \"\(send.name)\"", bundle: .module)) {
            try await self.engine.deleteSend(id: send.id)
        }
    }

    // MARK: - Import & Export

    public func importVault(
        from data: Data,
        source: VaultImportSource,
        targetFolder: ImportTargetFolder
    ) async throws -> ImportOutcome {
        try await withMutation {
            let outcome = try await engine.importVault(from: data, source: source, targetFolder: targetFolder)
            await ensureSyncedIfNotStreaming(full: true)
            toastCoordinator.show(message: String(localized: "Imported \(outcome.importedCount) items", bundle: .module))
            return outcome
        }
    }

    public func exportVault(
        format: VaultExportFormat,
        masterPassword: String,
        filePassword: String?
    ) async throws -> ExportArtifact {
        try await withMutation {
            try await engine.exportVault(format: format, masterPassword: masterPassword, filePassword: filePassword)
        }
    }

    // MARK: - Settings & Policy Updates

    public func updatePolicy(_ transform: @Sendable (inout CorePolicySnapshot) -> Void) async {
        do { policy = try await engine.updatePolicy(transform) }
        catch { errorMessage = VaultCoreError.map(error).localizedDescription }
    }

    public func setBiometricUnlock(_ enabled: Bool) async {
        do {
            if enabled { try await engine.enableBiometricUnlock() }
            else { await engine.disableBiometricUnlock() }
            await ensureSyncedIfNotStreaming(full: true)
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    public func setSSHAgentEnabled(_ enabled: Bool) async {
        do {
            sshAgentStatus = try await engine.setSSHAgentEnabled(enabled)
            if eventTask == nil {
                policy = await engine.policy()
            }
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
            policy = await engine.policy()
            sshAgentStatus = await engine.sshAgentStatus()
        }
    }

    public func setSSHAgentBitwardenCompatEnabled(_ enabled: Bool) async {
        do {
            sshAgentStatus = try await engine.setSSHAgentBitwardenCompatEnabled(enabled)
            if eventTask == nil {
                policy = await engine.policy()
            }
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
            policy = await engine.policy()
            sshAgentStatus = await engine.sshAgentStatus()
        }
    }

    public func setSSHApprovalPolicy(_ preference: SSHApprovalPolicyPreference) async {
        do {
            try await engine.updateSSHApprovalPolicy(preference)
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    private func withMutation<T>(_ work: () async throws -> T) async rethrows -> T {
        activeMutationCount += 1
        defer { activeMutationCount -= 1 }
        return try await work()
    }

    private func performMutation(
        toast: String? = nil,
        _ work: @escaping @MainActor () async throws -> Void
    ) async {
        await withMutation {
            do {
                try await work()
                await ensureSyncedIfNotStreaming()
                if let toast { toastCoordinator.show(message: toast) }
            } catch {
                errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
    }
}
