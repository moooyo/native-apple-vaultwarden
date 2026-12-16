import Foundation
import Observation
import SwiftUI
import VaultBase
import VaultCore

// MARK: - Vault Filter, Sort & Alert Models

public enum VaultSortOrder: String, Sendable, Equatable, Hashable, CaseIterable, Identifiable {
    case nameAscending
    case nameDescending
    case modifiedDescending
    case createdDescending

    public var id: String { rawValue }

    public var titleKey: LocalizedStringKey {
        switch self {
        case .nameAscending: return "Name (A–Z)"
        case .nameDescending: return "Name (Z–A)"
        case .modifiedDescending: return "Recently Modified"
        case .createdDescending: return "Recently Created"
        }
    }
}

public enum VaultFolderFilter: Hashable, Sendable {
    case all
    case unfiled
    case folder(String)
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

// MARK: - True Store-First Single Source of Truth

/// Authoritative `@MainActor @Observable` store for OpenVault V9.
///
/// Owns session phase, vault projections, search/filter/sort/selection, ALL vault & folder CRUD,
/// settings/policy, unified Copy+Toast, unified Error reporting, and the single Master Password
/// Reprompt pipeline across macOS and iOS.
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

    // MARK: - Session & Policy State

    public private(set) var phase: Phase = .signedOut
    public private(set) var contentGeneration: UInt64 = 0
    public private(set) var policy: CorePolicySnapshot = CorePolicySnapshot()
    public private(set) var syncStatus: SyncStatus = SyncStatus()
    public private(set) var sshAgentStatus: SSHAgentStatus = SSHAgentStatus()
    public private(set) var biometricAvailable: Bool = false
    public private(set) var isSyncing: Bool = false
    public private(set) var isMutating: Bool = false
    public var localeOverride: String {
        didSet {
            OpenVaultConstants.Preference.defaults.set(localeOverride, forKey: OpenVaultConstants.Preference.localeOverride)
        }
    }

    // MARK: - Vault Projections

    public private(set) var allItems: [VaultItemIndex] = []
    public private(set) var folders: [FolderSummary] = []
    public private(set) var vaultRevision: UInt64 = 0

    // MARK: - Unified Filter, Sort & Single-Invariant Selection

    public var scope: VaultScope = .active
    public var typeFilter: CipherType? = nil
    public var folderFilter: VaultFolderFilter = .all
    public var favoritesOnly: Bool = false
    public var searchQuery: String = ""
    public var sortOrder: VaultSortOrder = .nameAscending

    /// Single source of truth for selection (eliminates single vs multi-select drift).
    public var selectedCipherIDs: Set<String> = []
    public var selectedCipherID: String? {
        get { selectedCipherIDs.count == 1 ? selectedCipherIDs.first : nil }
        set {
            if let id = newValue {
                selectedCipherIDs = [id]
            } else {
                selectedCipherIDs.removeAll()
            }
        }
    }

    // MARK: - Unified Dialogs, Reprompt & Error Presentation

    public var activeDialog: VaultWorkspaceDialog?
    public var folderNameDraft: String = ""
    public var pendingReprompt: PendingReprompt?
    public var errorMessage: String?

    @ObservationIgnored private var eventTask: Task<Void, Never>?
    @ObservationIgnored private var eventsSuspendedForBackground = false

    public init(engine: VaultEngine) {
        self.engine = engine
        self.localeOverride = OpenVaultConstants.Preference.defaults.string(
            forKey: OpenVaultConstants.Preference.localeOverride
        ) ?? ""
    }

    isolated deinit {
        eventTask?.cancel()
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

    public var effectiveLocale: Locale {
        localeOverride.isEmpty ? .autoupdatingCurrent : Locale(identifier: localeOverride)
    }

    public var optionalLocaleOverride: Locale? {
        localeOverride.isEmpty ? nil : Locale(identifier: localeOverride)
    }

    public var clipboardLifetime: TimeInterval? {
        policy.clipboardClearSeconds > 0 ? TimeInterval(policy.clipboardClearSeconds) : nil
    }

    public var colorSchemeOverride: ColorScheme? {
        switch policy.appearanceMode {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }

    public func clearSelection() {
        selectedCipherIDs.removeAll()
    }

    public func resetFilters() {
        scope = .active
        typeFilter = nil
        folderFilter = .all
        favoritesOnly = false
        searchQuery = ""
    }

    public func item(for id: String) -> VaultItemIndex? {
        allItems.first { $0.id == id }
    }

    public func filteredItems(
        scope overrideScope: VaultScope? = nil,
        typeFilter overrideType: CipherType?? = nil,
        folderFilter overrideFolder: VaultFolderFilter? = nil,
        favoritesOnly overrideFavorites: Bool? = nil,
        searchQuery overrideQuery: String? = nil,
        sortOrder overrideSort: VaultSortOrder? = nil
    ) -> [VaultItemIndex] {
        let effectiveScope = overrideScope ?? scope
        let effectiveType = overrideType ?? typeFilter
        let effectiveFolder = overrideFolder ?? folderFilter
        let effectiveFavorites = overrideFavorites ?? favoritesOnly
        let effectiveQuery = (overrideQuery ?? searchQuery).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let effectiveSort = overrideSort ?? sortOrder
        let tokens = effectiveQuery.isEmpty ? [] : effectiveQuery.split(whereSeparator: \.isWhitespace).map(String.init)

        let matched = allItems.filter { item in
            switch effectiveScope {
            case .active: guard item.isActive else { return false }
            case .archived: guard item.isArchived else { return false }
            case .trashed: guard item.isTrashed else { return false }
            case .all: break
            }
            if let effectiveType, item.type != effectiveType { return false }
            if effectiveFavorites && !item.favorite { return false }
            switch effectiveFolder {
            case .all: break
            case .unfiled: guard item.folderID == nil else { return false }
            case .folder(let fid): guard item.folderID == fid else { return false }
            }
            if !tokens.isEmpty {
                for tok in tokens {
                    if !item.searchTerms.contains(where: { $0.contains(tok) }) {
                        return false
                    }
                }
            }
            return true
        }

        return matched.sorted { a, b in
            switch effectiveSort {
            case .nameAscending:
                return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedAscending
            case .nameDescending:
                return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedDescending
            case .modifiedDescending:
                return a.revisionDate > b.revisionDate
            case .createdDescending:
                return (a.creationDate ?? a.revisionDate) > (b.creationDate ?? b.revisionDate)
            }
        }
    }

    public func activeCount(for type: CipherType? = nil, favoritesOnly: Bool = false) -> Int {
        allItems.count { item in
            item.isActive
                && (type == nil || item.type == type)
                && (!favoritesOnly || item.favorite)
        }
    }

    public var trashedCount: Int { allItems.count(where: \.isTrashed) }
    public var archivedCount: Int { allItems.count(where: \.isArchived) }
    public var unfiledCount: Int { allItems.count { $0.isActive && $0.folderID == nil } }
    public var totpItemCount: Int { allItems.count { $0.isActive && $0.type == .login && $0.hasValidTOTP } }

    // MARK: - Lifecycle & Background Event Suspension (iOS 0xdead10cc Safe)

    public func bootstrap() async {
        eventsSuspendedForBackground = false
        await refreshAll()
        startEventStreamIfNeeded()
    }

    /// Suspends async event observation before iOS background SQLite close so `.sessionChanged`
    /// can never asynchronously re-open the shared App Group database after suspension begins.
    public func suspendForBackground() {
        eventsSuspendedForBackground = true
        eventTask?.cancel()
        eventTask = nil
    }

    public func resumeFromBackground() async {
        eventsSuspendedForBackground = false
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
            await refreshAll()
        case .vaultChanged:
            await refreshProjections()
        case .policyChanged(let updated):
            policy = updated
            sshAgentStatus = await engine.sshAgentStatus()
        case .syncCompleted:
            syncStatus = await engine.syncStatus()
            isSyncing = syncStatus.isSyncing
        }
    }

    public func refreshAll() async {
        let wasUnlocked = isUnlocked
        policy = await engine.policy()
        let acct = await engine.accountInfo()
        let unlocked = await engine.isUnlocked
        biometricAvailable = await engine.isBiometricUnlockAvailable()
        syncStatus = await engine.syncStatus()
        isSyncing = syncStatus.isSyncing
        sshAgentStatus = await engine.sshAgentStatus()

        let nextPhase: Phase
        if let acct {
            nextPhase = unlocked ? .unlocked(acct) : .locked(acct)
        } else {
            nextPhase = .signedOut
        }
        phase = nextPhase

        if unlocked {
            await refreshProjections()
        } else {
            allItems = []
            folders = []
            selectedCipherIDs.removeAll()
            pendingReprompt = nil
            activeDialog = nil
        }

        if wasUnlocked != unlocked {
            contentGeneration &+= 1
        }
    }

    public func refreshProjections() async {
        let snap = await engine.snapshot()
        guard snap.revision != vaultRevision || allItems.count != snap.items.count else { return }
        vaultRevision = snap.revision
        allItems = snap.items
        folders = snap.folders
        let liveIDs = Set(snap.items.map(\.id))
        selectedCipherIDs = selectedCipherIDs.intersection(liveIDs)
    }

    // MARK: - Auth Actions

    public func unlockWithPassword(_ password: String) async throws {
        _ = try await engine.unlockWithPassword(password)
        await refreshAll()
    }

    public func unlockWithBiometrics(reason: String = String(localized: "Unlock OpenVault")) async throws {
        _ = try await engine.unlockWithBiometrics(reason: reason)
        await refreshAll()
    }

    public func lock() async {
        await engine.lock()
        await refreshAll()
    }

    public func signOut() async {
        await engine.signOut()
        await refreshAll()
    }

    @discardableResult
    public func sync(forceFullSync: Bool = false) async -> SyncOutcome? {
        guard isUnlocked else { return nil }
        isSyncing = true
        defer { isSyncing = false }
        do {
            let outcome = try await engine.sync(forceFullSync: forceFullSync)
            await refreshAll()
            return outcome
        } catch let err as VaultCoreError where err == .cancelled {
            return nil
        } catch {
            errorMessage = VaultFeedbackFormatter.message(for: error)
            syncStatus = await engine.syncStatus()
            return nil
        }
    }

    // MARK: - Single Unified Master Password Reprompt Pipeline

    /// Runs `operation` immediately when `reprompt == 0`; otherwise presents the single unified
    /// `RepromptPasswordSheet` and verifies the master password before executing.
    public func runWithRepromptIfNeeded(
        reprompt: Int,
        reason: String,
        operation: @escaping @MainActor (String?) async throws -> Void
    ) {
        if reprompt == 0 {
            Task {
                do {
                    try await operation(nil)
                } catch {
                    self.errorMessage = VaultFeedbackFormatter.message(for: error)
                }
            }
        } else {
            pendingReprompt = PendingReprompt(reason: reason) { password in
                try await operation(password)
            }
        }
    }

    /// Called by `RepromptPasswordSheet` to verify the password BEFORE dismissing the sheet.
    public func confirmReprompt(password: String) async throws {
        guard let pending = pendingReprompt else { return }
        let ok = try await engine.verifyMasterPassword(password)
        guard ok else {
            throw VaultCoreError.invalidCredentials
        }
        try await pending.action(password)
        pendingReprompt = nil
    }

    // MARK: - Unified Copy + Toast + Recent Use

    public func copyPlaintext(
        _ value: String,
        label: String,
        cipherID: String? = nil,
        isSensitive: Bool = true,
        platform: any PlatformBridge
    ) {
        guard !value.isEmpty else { return }
        if isSensitive {
            let clearSec = policy.clipboardClearSeconds
            platform.copySecret(value, lifetime: clearSec > 0 ? TimeInterval(clearSec) : nil)
        } else {
            platform.copyPlaintext(value)
        }
        if let cipherID {
            Task { await engine.recordItemUse(cipherID: cipherID) }
        }
        toastCoordinator.show(message: String(localized: "Copied \(label)"))
    }

    public func copyUsername(for item: VaultItemIndex, platform: any PlatformBridge) {
        guard let user = item.username, !user.isEmpty else { return }
        copyPlaintext(user, label: String(localized: "Username"), cipherID: item.id, isSensitive: false, platform: platform)
    }

    public func copyPassword(for item: VaultItemIndex, platform: any PlatformBridge) {
        runWithRepromptIfNeeded(reprompt: item.reprompt, reason: String(localized: "Confirm master password to copy password")) { pw in
            let detail = try await self.engine.cipherDetail(id: item.id, repromptPassword: pw)
            guard let pass = detail.login?.password, !pass.isEmpty else { return }
            self.copyPlaintext(pass, label: String(localized: "Password"), cipherID: item.id, isSensitive: true, platform: platform)
        }
    }

    public func copyTOTP(for item: VaultItemIndex, platform: any PlatformBridge) {
        runWithRepromptIfNeeded(reprompt: item.reprompt, reason: String(localized: "Confirm master password to copy verification code")) { pw in
            guard let snap = try await self.engine.totpCode(cipherID: item.id, repromptPassword: pw),
                  let code = snap.code else { return }
            self.copyPlaintext(code, label: String(localized: "Verification Code"), cipherID: item.id, isSensitive: true, platform: platform)
        }
    }

    // MARK: - Unified Vault & Folder CRUD (Zero Duplication, Never Silently Swallows Errors!)

    public func toggleFavorite(id: String) async {
        await performMutation {
            _ = try await self.engine.toggleFavorite(id: id)
        }
    }

    public func softDelete(item: VaultItemIndex) {
        runWithRepromptIfNeeded(reprompt: item.reprompt, reason: String(localized: "Confirm master password to move item to Trash")) { pw in
            try await self.engine.softDeleteCipher(id: item.id, repromptPassword: pw)
            await self.refreshProjections()
            self.toastCoordinator.show(
                message: String(localized: "Moved to Trash"),
                undoTitle: String(localized: "Undo"),
                onUndo: {
                    Task { @MainActor in
                        await self.restore(id: item.id)
                    }
                }
            )
        }
    }

    public func restore(id: String) async {
        await performMutation(toast: String(localized: "Item restored")) {
            try await self.engine.restoreCipher(id: id)
        }
    }

    public func archive(id: String) async {
        await performMutation(toast: String(localized: "Archived")) {
            try await self.engine.archiveCipher(id: id)
        }
    }

    public func unarchive(id: String) async {
        await performMutation(toast: String(localized: "Unarchived")) {
            try await self.engine.unarchiveCipher(id: id)
        }
    }

    public func clone(item: VaultItemIndex, onCloned: (@MainActor (String) -> Void)? = nil) {
        runWithRepromptIfNeeded(reprompt: item.reprompt, reason: String(localized: "Confirm master password to clone item")) { pw in
            let cloned = try await self.engine.cloneCipher(id: item.id, repromptPassword: pw)
            await self.refreshProjections()
            if let newID = cloned.id {
                self.selectedCipherID = newID
                onCloned?(newID)
            }
            self.toastCoordinator.show(message: String(localized: "Item cloned"))
        }
    }

    public func confirmPermanentDelete(_ item: VaultItemIndex) {
        activeDialog = nil
        runWithRepromptIfNeeded(reprompt: item.reprompt, reason: String(localized: "Confirm master password to permanently delete item")) { pw in
            try await self.engine.deleteCipherPermanently(id: item.id, repromptPassword: pw)
            await self.refreshProjections()
            self.toastCoordinator.show(message: String(localized: "Deleted permanently"))
        }
    }

    public func confirmBulkPermanentDelete(_ items: [VaultItemIndex]) {
        activeDialog = nil
        let needsReprompt = items.contains { $0.reprompt != 0 } ? 1 : 0
        runWithRepromptIfNeeded(reprompt: needsReprompt, reason: String(localized: "Confirm master password to permanently delete selected items")) { pw in
            for item in items {
                try await self.engine.deleteCipherPermanently(id: item.id, repromptPassword: pw)
            }
            self.selectedCipherIDs.removeAll()
            await self.refreshProjections()
            self.toastCoordinator.show(message: String(localized: "Deleted \(items.count) items"))
        }
    }

    public func confirmEmptyTrash() {
        activeDialog = nil
        let trashed = allItems.filter(\.isTrashed)
        guard !trashed.isEmpty else { return }
        confirmBulkPermanentDelete(trashed)
    }

    public func refreshSyncStatus() async {
        syncStatus = await engine.syncStatus()
        isSyncing = syncStatus.isSyncing
    }

    @discardableResult
    public func drainHeadlessEvents() async -> Int {
        guard isUnlocked else {
            await refreshSyncStatus()
            return 0
        }
        let drained = (try? await engine.drainHeadlessEvents()) ?? 0
        await refreshProjections()
        await refreshSyncStatus()
        return drained
    }

    // MARK: - Bulk Mutations

    public func bulkMove(ids: Set<String>, toFolderID: String?) async {
        let targets = Array(ids)
        guard !targets.isEmpty else { return }
        await performMutation(toast: String(localized: "Moved \(targets.count) items")) {
            for id in targets {
                _ = try await self.engine.moveCipher(id: id, toFolderID: toFolderID)
            }
            self.selectedCipherIDs.removeAll()
        }
    }

    public func bulkArchive(ids: Set<String>, archived: Bool) async {
        let targets = Array(ids)
        guard !targets.isEmpty else { return }
        let msg = archived ? String(localized: "Archived \(targets.count) items") : String(localized: "Unarchived \(targets.count) items")
        await performMutation(toast: msg) {
            for id in targets {
                if archived {
                    try await self.engine.archiveCipher(id: id)
                } else {
                    try await self.engine.unarchiveCipher(id: id)
                }
            }
            self.selectedCipherIDs.removeAll()
        }
    }

    public func bulkTrash(ids: Set<String>) async {
        let items = ids.compactMap { item(for: $0) }
        guard !items.isEmpty else { return }
        let needsReprompt = items.contains { $0.reprompt != 0 } ? 1 : 0
        runWithRepromptIfNeeded(reprompt: needsReprompt, reason: String(localized: "Confirm master password to move selected items to Trash")) { pw in
            for item in items {
                try await self.engine.softDeleteCipher(id: item.id, repromptPassword: pw)
            }
            self.selectedCipherIDs.removeAll()
            await self.refreshProjections()
            self.toastCoordinator.show(message: String(localized: "Moved \(items.count) items to Trash"))
        }
    }

    public func bulkRestore(ids: Set<String>) async {
        let targets = Array(ids)
        guard !targets.isEmpty else { return }
        await performMutation(toast: String(localized: "Restored \(targets.count) items")) {
            for id in targets {
                try await self.engine.restoreCipher(id: id)
            }
            self.selectedCipherIDs.removeAll()
        }
    }

    // MARK: - Folder Dialogs & CRUD

    public func beginCreateFolder() {
        folderNameDraft = ""
        activeDialog = .createFolder
    }

    public func beginRenameFolder(_ folder: FolderSummary) {
        folderNameDraft = folder.name
        activeDialog = .renameFolder(folder)
    }

    public func beginDeleteFolder(_ folder: FolderSummary) {
        activeDialog = .deleteFolder(folder)
    }

    public func confirmCreateFolder() async {
        let name = folderNameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        activeDialog = nil
        await performMutation(toast: String(localized: "Folder created")) {
            _ = try await self.engine.createFolder(name: name)
        }
    }

    public func confirmRenameFolder(_ folder: FolderSummary) async {
        let name = folderNameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        activeDialog = nil
        await performMutation(toast: String(localized: "Folder renamed")) {
            _ = try await self.engine.renameFolder(id: folder.id, name: name)
        }
    }

    public func confirmDeleteFolder(_ folder: FolderSummary, onDeleted: (@MainActor () -> Void)? = nil) async {
        activeDialog = nil
        await performMutation(toast: String(localized: "Folder deleted")) {
            try await self.engine.deleteFolder(id: folder.id)
            if case .folder(let current) = self.folderFilter, current == folder.id {
                self.folderFilter = .all
            }
            onDeleted?()
        }
    }

    // MARK: - Settings & Policy Updates

    public func updatePolicy(_ transform: @Sendable (inout CorePolicySnapshot) -> Void) async {
        do {
            policy = try await engine.updatePolicy(transform)
        } catch {
            errorMessage = VaultFeedbackFormatter.message(for: error)
        }
    }

    public func setBiometricUnlock(_ enabled: Bool) async {
        do {
            if enabled {
                try await engine.enableBiometricUnlock()
            } else {
                await engine.disableBiometricUnlock()
            }
            await refreshAll()
        } catch {
            errorMessage = VaultFeedbackFormatter.message(for: error)
        }
    }

    public func setSSHAgentEnabled(_ enabled: Bool) async {
        do {
            sshAgentStatus = try await engine.setSSHAgentEnabled(enabled)
            policy = await engine.policy()
        } catch {
            errorMessage = VaultFeedbackFormatter.message(for: error)
            sshAgentStatus = await engine.sshAgentStatus()
        }
    }

    public func setSSHApprovalPolicy(_ preference: SSHApprovalPolicyPreference) async {
        do {
            try await engine.updateSSHApprovalPolicy(preference)
            policy = await engine.policy()
            sshAgentStatus = await engine.sshAgentStatus()
        } catch {
            errorMessage = VaultFeedbackFormatter.message(for: error)
        }
    }

    private func performMutation(
        toast: String? = nil,
        _ work: @escaping @MainActor () async throws -> Void
    ) async {
        isMutating = true
        defer { isMutating = false }
        do {
            try await work()
            await refreshProjections()
            if let toast {
                toastCoordinator.show(message: toast)
            }
        } catch {
            errorMessage = VaultFeedbackFormatter.message(for: error)
        }
    }
}
