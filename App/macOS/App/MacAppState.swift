import AppKit
import Observation
import SwiftUI
import VaultCoreAPI
import VaultUI
import VaultPrimitives

// MARK: - Sidebar Navigation Model

enum MacSidebarDestination: Hashable {
    case allItems
    case favorites
    case codes
    case type(CipherType)
    case folder(String)
    case unfiled
    case organization(String)
    case collection(String)
    case send
    case generator
    case audit
    case sync
    case archive
    case trash

    var isWorkspaceOnly: Bool {
        switch self {
        case .codes, .send, .generator, .audit, .sync:
            return true
        case .allItems, .favorites, .type, .folder, .unfiled, .organization, .collection, .archive, .trash:
            return false
        }
    }

    var title: LocalizedStringKey {
        switch self {
        case .allItems:
            return "All Items"
        case .favorites:
            return "Pinned"
        case .codes:
            return "Codes"
        case .type(let cipherType):
            return cipherType.macDisplayTitle
        case .folder:
            return "Folder"
        case .unfiled:
            return "Unfiled"
        case .organization:
            return "Organization"
        case .collection:
            return "Collection"
        case .send:
            return "Send"
        case .generator:
            return "Generator"
        case .audit:
            return "Audit"
        case .sync:
            return "Sync Status"
        case .archive:
            return "Archive"
        case .trash:
            return "Trash"
        }
    }
}

extension CipherType {
    var macDisplayTitle: LocalizedStringKey { pluralLocalizationKey }
    var macSystemImage: String { symbolName }
}

extension VaultSortOrder {
    var macDisplayTitle: LocalizedStringKey {
        switch self {
        case .name:
            return "Name"
        case .modifiedDate:
            return "Modified Date"
        case .type:
            return "Type"
        }
    }
}

// MARK: - Transfer Sheet Mode

enum MacTransferSheetMode: String, Identifiable {
    case importVault
    case exportVault

    var id: String { rawValue }
}

enum MacPendingRepromptAction: Identifiable {
    case copy(
        id: UUID = UUID(),
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        context: String,
        toastMessage: String
    )
    case edit(
        id: UUID = UUID(),
        accountID: String,
        cipherID: String
    )
    case clone(
        id: UUID = UUID(),
        accountID: String,
        cipherID: String
    )

    var id: UUID {
        switch self {
        case .copy(let id, _, _, _, _, _),
             .edit(let id, _, _),
             .clone(let id, _, _):
            return id
        }
    }
}

// MARK: - Shared App Composition Root

@MainActor
@Observable
final class MacAppState {
    let compositionRoot: MacCompositionRoot
    let core: any VaultCoreServicing
    let clipboard: MacClipboard
    let platformBridge: MacPlatformBridge
    let sshApprovalPresenter: MacSSHApprovalPresenter

    let sessionModel: AppSessionViewModel
    let loginModel: LoginViewModel
    let vaultListModel: VaultListViewModel
    let itemDetailModel: ItemDetailViewModel
    let codesModel: CodesViewModel
    let generatorModel: GeneratorViewModel
    let sendModel: SendWorkspaceViewModel
    let transferModel: TransferViewModel
    let auditModel: AuditViewModel
    let syncModel: SyncStatusViewModel
    let settingsModel: SettingsViewModel
    let websiteIconCache: WebsiteIconCache
    let timeoutMonitor: MacSessionTimeoutMonitor
    let globalHotKeyManager = MacGlobalHotKeyManager()
    let inboxWatcher: MacInboxDirectoryWatcher
    let toastCoordinator = VaultToastCoordinator()
    var pendingRepromptAction: MacPendingRepromptAction?

    private var cachedUnlockModel: UnlockViewModel?
    private var hasStarted: Bool = false
    private var autoSyncTask: Task<Void, Never>?
    private var lastAutoSyncedGeneration: UUID?
    private var lastActiveAccountID: String?
    private var phaseTransitionTask: Task<Void, Never>?
    private var vaultChangeTask: Task<Void, Never>?

    // Shared UI command & sheet state driven from menu bar shortcuts and main workspace.
    var sidebarSelection: MacSidebarDestination? = .allItems
    var isSearchPresented: Bool = false
    var activeEditModel: ItemEditViewModel?
    var transferSheetMode: MacTransferSheetMode?
    var isPresentingAddAccountSheet: Bool = false
    var isPresentingNewFolderAlert: Bool = false
    var newFolderName: String = ""
    var renamingFolder: FolderSummary?
    var renameFolderName: String = ""
    var deletingFolder: FolderSummary?
    var archivedCount: Int { vaultListModel.archivedCount }
    var trashedCount: Int { vaultListModel.trashedCount }
    var pendingAutoFillSaveCount: Int { syncModel.pendingAutoFillStatus.pendingEventCount }
    var pendingAutoFillPromptMessage: String? {
        if syncModel.isAutoFillStatusIndeterminate {
            return localized("Unable to verify staged AutoFill saves. Open and unlock to review.")
        }
        if syncModel.pendingAutoFillStatus.hasPendingEvents {
            if case .unlocked = sessionModel.phase {
                return localized("Saved by AutoFill on this device. Importing into your vault.")
            }
            return localized("Open and unlock to finish saving.")
        }
        if syncModel.pendingAutoFillStatus.hasQuarantinedEvents {
            return localized("Staged AutoFill data needs attention.")
        }
        return nil
    }
    var resultToastMessage: String?
    var editCommandTrigger: Int = 0
    var infoCommandTrigger: Int = 0
    var createSendTrigger: Int = 0
    var recentActiveSummaries: [CipherSummary] = []

    private var resultToastTask: Task<Void, Never>?
    private var activeObserver: (any NSObjectProtocol)?

    init(
        compositionRoot: MacCompositionRoot,
        sshPresenter: MacSSHApprovalPresenter
    ) {
        let clipboard = MacClipboard()
        let core: any VaultCoreServicing = compositionRoot.container
        sshPresenter.onUnlockWithMasterPassword = { accountID, password in
            _ = try await core.unlockWithMasterPassword(accountID: accountID, password: password)
        }
        sshPresenter.onUnlockWithBiometrics = { accountID, reason in
            _ = try await core.unlockWithBiometrics(accountID: accountID, reason: reason)
        }
        let bridge = MacPlatformBridge(clipboard: clipboard)

        let sessionModel = AppSessionViewModel(core: core)
        let settingsModel = SettingsViewModel(core: core)

        self.compositionRoot = compositionRoot
        self.core = core
        self.clipboard = clipboard
        self.platformBridge = bridge
        self.sshApprovalPresenter = sshPresenter
        self.inboxWatcher = MacInboxDirectoryWatcher(inboxDirectoryURL: compositionRoot.inboxDirectoryURL)

        self.sessionModel = sessionModel
        self.loginModel = LoginViewModel(core: core)
        self.vaultListModel = VaultListViewModel(core: core)
        self.itemDetailModel = ItemDetailViewModel(core: core)
        self.codesModel = CodesViewModel(core: core)
        self.generatorModel = GeneratorViewModel(core: core)
        self.sendModel = SendWorkspaceViewModel(core: core)
        self.transferModel = TransferViewModel(core: core)
        self.auditModel = AuditViewModel(core: core)
        self.syncModel = SyncStatusViewModel(core: core)
        self.settingsModel = settingsModel
        self.websiteIconCache = WebsiteIconCache(
            core: core,
            isEnabled: settingsModel.showWebsiteIcons
        )

        self.timeoutMonitor = MacSessionTimeoutMonitor(
            sessionModel: sessionModel,
            settingsModel: settingsModel,
            onBeforeTimeoutAction: {
                clipboard.clearIfOwned()
                NSApp.keyWindow?.makeFirstResponder(nil)
            }
        )
        sshPresenter.localeProvider = { [weak self] in self?.localeOverride }
        bridge.localeProvider = { [weak self] in self?.localeOverride }
        bridge.contentGenerationProvider = { [weak self] in
            self?.sessionModel.contentGeneration ?? UUID()
        }
        sessionModel.onContentGenerationRotated = { [weak self] in
            self?.handleContentGenerationChanged()
        }
        sessionModel.onPhaseChanged = { [weak self] oldPhase, newPhase in
            guard let self else { return }
            // Skip metadata-only refreshes (e.g. `lastSyncedAt` updates) for the same unlocked account.
            if case (.unlocked(let oldAccount), .unlocked(let newAccount)) = (oldPhase, newPhase),
               oldAccount.id == newAccount.id {
                return
            }
            self.phaseTransitionTask?.cancel()
            self.phaseTransitionTask = Task { @MainActor [weak self] in
                await self?.handlePhaseChanged()
            }
        }
        sessionModel.onVaultChanged = { [weak self] in
            guard let self, case .unlocked(let account) = self.sessionModel.phase else { return }
            self.vaultChangeTask?.cancel()
            self.vaultChangeTask = Task { @MainActor [weak self] in
                guard let self else { return }
                await self.vaultListModel.load(accountID: account.id)
                self.reconcileSidebarSelectionAfterVaultReload()
                await self.refreshRecentActiveSummaries(accountID: account.id)
                if self.sidebarSelection == .codes {
                    await self.codesModel.load(accountID: account.id)
                }
                await self.syncModel.loadOutbox(accountID: account.id)
            }
        }
        settingsModel.onAutoLockPolicyChanged = { [weak self] _ in
            self?.timeoutMonitor.notePolicyChanged()
        }
        settingsModel.onShowWebsiteIconsChanged = { [weak self] enabled in
            guard let self else { return }
            let unlockedID: String? = if case .unlocked(let acct) = self.sessionModel.phase { acct.id } else { nil }
            self.websiteIconCache.configure(accountID: unlockedID, enabled: enabled)
        }
        self.activeObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.drainAutoFillHandoffsOnForeground()
            }
        }
    }

    private func reconcileSidebarSelectionAfterVaultReload() {
        let enabledOrgIDs = Set(vaultListModel.organizations.filter(\.enabled).map(\.id))
        switch sidebarSelection {
        case .organization(let orgID) where !enabledOrgIDs.contains(orgID):
            sidebarSelection = .allItems
        case .collection(let colID):
            let stillValid = vaultListModel.collections.contains {
                $0.id == colID && enabledOrgIDs.contains($0.organizationID)
            }
            if !stillValid {
                sidebarSelection = .allItems
            }
        case .folder(let folderID) where !vaultListModel.folders.contains(where: { $0.id == folderID }):
            sidebarSelection = .allItems
        default:
            break
        }
    }

    private func drainAutoFillHandoffsOnForeground() async {
        switch sessionModel.phase {
        case .unlocked(let account):
            await drainAutoFillHandoffsIfUnlocked(
                accountID: account.id,
                queueSyncAfterImport: true,
                showToast: true
            )
        case .locked(let account):
            _ = await syncModel.refreshPendingAutoFillHandoffs(
                accountID: account.id,
                isAccountLocked: true
            )
        case .signedOut, .loading:
            break
        }
    }

    private func drainAutoFillHandoffsIfUnlocked(
        accountID: String,
        queueSyncAfterImport: Bool,
        showToast: Bool
    ) async {
        guard case .unlocked(let account) = sessionModel.phase,
              account.id == accountID else {
            return
        }
        let drained = (try? await syncModel.drainPasskeyHandoffs(
            accountID: accountID,
            queueSyncAfterImport: queueSyncAfterImport
        )) ?? 0
        guard drained > 0,
              case .unlocked(let current) = sessionModel.phase,
              current.id == accountID else {
            return
        }

        await applySidebarSelection(
            sidebarSelection ?? .allItems,
            accountID: accountID,
            forceReload: true
        )
        await refreshRecentActiveSummaries(accountID: accountID)

        guard showToast else { return }
        switch syncModel.lastHandoffOutcome {
        case .importedAndSynced(let count):
            showResultToast(localized("Imported \(count) AutoFill item(s) and synced."))
        case .importedPendingSync(let count, _):
            showResultToast(localized("Saved \(count) AutoFill item(s) on this device. Waiting for server confirmation."))
        case .stagedRemaining(let imported, let pending, _):
            showResultToast(localized("Saved \(imported) AutoFill item(s) on this device. \(pending) staged item(s) remaining."))
        case .needsAttention:
            showResultToast(localized("AutoFill handoff needs attention."))
        case .waitingForUnlock, .none:
            showResultToast(localized("Saved \(drained) AutoFill item(s) on this device."))
        }
    }

    var localeOverride: Locale? {
        switch settingsModel.language {
        case .system:
            return nil
        case .english:
            return Locale(identifier: "en")
        case .simplifiedChinese:
            return Locale(identifier: "zh-Hans")
        }
    }

    func localized(_ key: String.LocalizationValue) -> String {
        if let localeOverride {
            var resource = LocalizedStringResource(key, bundle: .main)
            resource.locale = localeOverride
            return String(localized: resource)
        }
        return String(localized: key, bundle: .main)
    }

    func undoBannerMessage(_ kind: UndoActionKind) -> String {
        switch kind {
        case .archived(_, let name):
            return localized("Archived \"\(name)\"")
        case .unarchived(_, let name):
            return localized("Unarchived \"\(name)\"")
        case .trashed(_, let name):
            return localized("Moved \"\(name)\" to Trash")
        case .restored(_, let name):
            return localized("Restored \"\(name)\"")
        }
    }

    func startIfNeeded(appDelegate: OpenVaultAppDelegate) async {
        appDelegate.clipboard = clipboard
        appDelegate.timeoutMonitor = timeoutMonitor
        appDelegate.globalHotKeyManager = globalHotKeyManager
        appDelegate.compositionRoot = compositionRoot

        guard !hasStarted else { return }
        hasStarted = true

        timeoutMonitor.start()
        await sessionModel.start()
        await settingsModel.loadStatus(for: sessionModel.activeAccount)
    }

    func unlockViewModel(for account: AccountInfo) -> UnlockViewModel {
        if let existing = cachedUnlockModel {
            if existing.didUnlock
                || existing.account.id != account.id
                || existing.account.biometricEnabled != account.biometricEnabled {
                existing.reset(for: account)
            } else {
                existing.account = account
            }
            return existing
        }
        let created = UnlockViewModel(core: core, account: account)
        cachedUnlockModel = created
        return created
    }

    /// Tears down transient decrypted state immediately whenever `contentGeneration` rotates
    /// on lock, sign-out, or account switch.
    func handleContentGenerationChanged() {
        NSApp.keyWindow?.makeFirstResponder(nil)
        clipboard.clearIfOwned()
        platformBridge.cancelActiveFilePanel()
        websiteIconCache.clear()
        sshApprovalPresenter.cancelAll()
        globalHotKeyManager.unregister()
        inboxWatcher.stop()

        cachedUnlockModel = nil
        autoSyncTask?.cancel()
        autoSyncTask = nil
        vaultChangeTask?.cancel()
        vaultChangeTask = nil
        lastAutoSyncedGeneration = nil
        activeEditModel?.clear()
        activeEditModel = nil
        transferSheetMode = nil
        isPresentingAddAccountSheet = false
        isPresentingNewFolderAlert = false
        newFolderName = ""
        renamingFolder = nil
        renameFolderName = ""
        deletingFolder = nil
        isSearchPresented = false
        pendingRepromptAction = nil
        toastCoordinator.dismiss()
        resultToastTask?.cancel()
        resultToastMessage = nil
        recentActiveSummaries = []

        vaultListModel.searchQuery = ""
        vaultListModel.clear()
        itemDetailModel.clear()
        codesModel.clear()
        generatorModel.clear()
        sendModel.clear()
        transferModel.clear()
        auditModel.clear()
        syncModel.clear()
        settingsModel.clearTransientSessionState()
    }

    func handlePhaseChanged() async {
        switch sessionModel.phase {
        case .unlocked(let account):
            websiteIconCache.configure(
                accountID: account.id,
                enabled: settingsModel.showWebsiteIcons
            )
            if lastActiveAccountID != nil && lastActiveAccountID != account.id {
                sidebarSelection = .allItems
            }
            lastActiveAccountID = account.id
            timeoutMonitor.noteUnlocked(accountID: account.id)
            globalHotKeyManager.registerLockVaultHotKey { [weak self] in
                guard let self, self.sessionModel.phase.isUnlocked else { return }
                self.lockVault()
            }
            await settingsModel.loadStatus(for: account)
            // Drain staged AutoFill saves into SQLCipher + outbox before loading the list and
            // kicking off initial auto-sync so newly imported saves appear and flush immediately.
            let initialDrained = (try? await syncModel.drainPasskeyHandoffs(
                accountID: account.id,
                queueSyncAfterImport: false
            )) ?? 0
            guard case .unlocked(let current) = sessionModel.phase,
                  current.id == account.id else {
                return
            }
            await applySidebarSelection(
                sidebarSelection ?? .allItems,
                accountID: account.id,
                forceReload: initialDrained > 0
            )
            await refreshRecentActiveSummaries(accountID: account.id)
            await syncModel.loadOutbox(accountID: account.id)
            guard case .unlocked(let stillCurrent) = sessionModel.phase,
                  stillCurrent.id == account.id else {
                return
            }
            inboxWatcher.watch(accountID: account.id) { [weak self] _ in
                await self?.drainAutoFillHandoffsOnForeground()
            }
            scheduleAutoSyncIfNeeded(for: account)

        case .locked(let account):
            inboxWatcher.stop()
            websiteIconCache.configure(accountID: nil, enabled: settingsModel.showWebsiteIcons)
            if lastActiveAccountID != nil && lastActiveAccountID != account.id {
                sidebarSelection = .allItems
            }
            lastActiveAccountID = account.id
            globalHotKeyManager.unregister()
            autoSyncTask?.cancel()
            autoSyncTask = nil
            lastAutoSyncedGeneration = nil
            _ = unlockViewModel(for: account)
            await settingsModel.loadStatus(for: account)
            _ = await syncModel.refreshPendingAutoFillHandoffs(
                accountID: account.id,
                isAccountLocked: true
            )

        case .signedOut, .loading:
            inboxWatcher.stop()
            websiteIconCache.configure(accountID: nil, enabled: settingsModel.showWebsiteIcons)
            if case .signedOut = sessionModel.phase {
                lastActiveAccountID = nil
                sidebarSelection = .allItems
            }
            globalHotKeyManager.unregister()
            autoSyncTask?.cancel()
            autoSyncTask = nil
            lastAutoSyncedGeneration = nil
            cachedUnlockModel = nil
            await settingsModel.loadStatus(for: nil)
        }
    }

    private func scheduleAutoSyncIfNeeded(for account: AccountInfo) {
        let generation = sessionModel.contentGeneration
        guard lastAutoSyncedGeneration != generation else { return }
        lastAutoSyncedGeneration = generation
        autoSyncTask?.cancel()

        let forceFullSync = (account.lastSyncedAt == nil)
        let accountID = account.id
        autoSyncTask = Task { [weak self] in
            guard let self else { return }
            let outcome = await self.syncModel.syncIfNeeded(
                accountID: accountID,
                forceFullSync: forceFullSync
            )
            guard !Task.isCancelled,
                  outcome != nil,
                  case .unlocked(let current) = self.sessionModel.phase,
                  current.id == accountID else {
                return
            }
            await self.applySidebarSelection(
                self.sidebarSelection ?? .allItems,
                accountID: accountID,
                forceReload: true
            )
            await self.refreshRecentActiveSummaries(accountID: accountID)
            await self.drainAutoFillHandoffsIfUnlocked(
                accountID: accountID,
                queueSyncAfterImport: true,
                showToast: false
            )
        }
    }

    func applySidebarSelection(
        _ destination: MacSidebarDestination,
        accountID: String,
        forceReload: Bool = false
    ) async {
        func syncList(
            scope: VaultScope,
            typeFilter: CipherType? = nil,
            folderFilter: String? = nil,
            unfiledOnly: Bool = false,
            favoritesOnly: Bool = false,
            organizationFilter: String? = nil,
            collectionFilter: String? = nil
        ) async {
            vaultListModel.applyFilters(
                scope: scope,
                typeFilter: typeFilter,
                folderFilter: folderFilter,
                unfiledOnly: unfiledOnly,
                favoritesOnly: favoritesOnly,
                organizationFilter: organizationFilter,
                collectionFilter: collectionFilter
            )
            let hasSearchQuery = !vaultListModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            if forceReload || !vaultListModel.hasLoadedSnapshot(accountID: accountID, scope: scope) {
                await vaultListModel.load(accountID: accountID)
            } else if hasSearchQuery {
                await vaultListModel.search(accountID: accountID)
            } else {
                await vaultListModel.restoreCachedSnapshotIfAvailable(accountID: accountID)
            }
        }

        switch destination {
        case .allItems:
            await syncList(scope: .active)

        case .favorites:
            await syncList(scope: .active, favoritesOnly: true)

        case .type(let cipherType):
            await syncList(scope: .active, typeFilter: cipherType)

        case .folder(let folderID):
            await syncList(scope: .active, folderFilter: folderID)

        case .unfiled:
            await syncList(scope: .active, unfiledOnly: true)

        case .organization(let organizationID):
            await syncList(scope: .active, organizationFilter: organizationID)
            reconcileSidebarSelectionAfterVaultReload()

        case .collection(let collectionID):
            await syncList(scope: .active, collectionFilter: collectionID)
            reconcileSidebarSelectionAfterVaultReload()

        case .archive:
            await syncList(scope: .archived)

        case .trash:
            await syncList(scope: .trashed)

        case .codes:
            vaultListModel.selectedCipherID = nil
            vaultListModel.exitMultiSelectMode()
            if forceReload || !vaultListModel.hasLoadedSnapshot(accountID: accountID, scope: .active) {
                await vaultListModel.load(accountID: accountID)
            }
            await codesModel.load(accountID: accountID)

        case .send:
            vaultListModel.selectedCipherID = nil
            vaultListModel.exitMultiSelectMode()
            await sendModel.load(accountID: accountID)

        case .generator:
            vaultListModel.selectedCipherID = nil
            vaultListModel.exitMultiSelectMode()
            await generatorModel.loadHistory(accountID: accountID)

        case .audit:
            vaultListModel.selectedCipherID = nil
            vaultListModel.exitMultiSelectMode()

        case .sync:
            vaultListModel.selectedCipherID = nil
            vaultListModel.exitMultiSelectMode()
            await syncModel.loadOutbox(accountID: accountID)
        }
    }

    // MARK: - Command Actions (§7.13)

    func beginCreatingNewItem() {
        guard case .unlocked = sessionModel.phase else { return }
        let defaultType: CipherType
        let defaultFolderID: String?
        let defaultOrgID: String?
        let defaultCollectionIDs: [String]

        switch sidebarSelection {
        case .type(let type):
            defaultType = type
            defaultFolderID = nil
            defaultOrgID = nil
            defaultCollectionIDs = []
        case .folder(let folderID):
            defaultType = .login
            defaultFolderID = folderID
            defaultOrgID = nil
            defaultCollectionIDs = []
        case .organization(let orgID):
            defaultType = .login
            defaultFolderID = nil
            defaultOrgID = orgID
            defaultCollectionIDs = vaultListModel.writableCollections(for: orgID).first.map { [$0.id] } ?? []
        case .collection(let collectionID):
            defaultType = .login
            defaultFolderID = nil
            if let col = vaultListModel.collections.first(where: { $0.id == collectionID }), !col.readOnly {
                defaultOrgID = col.organizationID
                defaultCollectionIDs = [col.id]
            } else {
                defaultOrgID = nil
                defaultCollectionIDs = []
            }
        default:
            defaultType = .login
            defaultFolderID = nil
            defaultOrgID = nil
            defaultCollectionIDs = []
        }

        activeEditModel?.clear()
        activeEditModel = ItemEditViewModel(
            core: core,
            type: defaultType,
            folderID: defaultFolderID,
            organizationID: defaultOrgID,
            collectionIDs: defaultCollectionIDs
        )
    }

    func beginEditing(cipher: CipherEditDraft, repromptPassword: String? = nil) {
        activeEditModel?.clear()
        activeEditModel = ItemEditViewModel(
            core: core,
            existing: cipher,
            repromptPassword: repromptPassword
        )
    }

    /// Loads and opens the edit sheet directly for `summary` (avoiding races with async detail
    /// selection loads when invoked from a list row context menu).
    func beginEditingCipher(accountID: String, summary: CipherSummary) {
        guard !summary.isTrashed else { return }
        if itemDetailModel.cipher?.id == summary.id && itemDetailModel.cipher?.edit == false {
            return
        }
        vaultListModel.selectedCipherID = summary.id
        vaultListModel.selectedCipherIDs = [summary.id]
        if summary.reprompt != 0 {
            pendingRepromptAction = .edit(accountID: accountID, cipherID: summary.id)
            return
        }
        Task {
            do {
                let detail = try await core.cipherDetail(accountID: accountID, cipherID: summary.id)
                guard detail.edit, detail.deletedDate == nil else { return }
                let draft = try await core.cipherEditDraft(
                    accountID: accountID,
                    cipherID: summary.id,
                    repromptPassword: nil
                )
                guard case .unlocked(let current) = sessionModel.phase, current.id == accountID else { return }
                beginEditing(cipher: draft, repromptPassword: nil)
            } catch {
                showResultToast(error.localizedDescription)
            }
        }
    }

    func beginCloningCipher(accountID: String, summary: CipherSummary) {
        guard !summary.isTrashed else { return }
        if itemDetailModel.cipher?.id == summary.id && itemDetailModel.cipher?.viewPassword == false {
            return
        }
        if summary.reprompt != 0 {
            pendingRepromptAction = .clone(accountID: accountID, cipherID: summary.id)
            return
        }
        Task {
            await performClone(accountID: accountID, cipherID: summary.id, repromptPassword: nil)
        }
    }

    func performClone(accountID: String, cipherID: String, repromptPassword: String?) async {
        do {
            let cloned = try await vaultListModel.cloneCipher(
                accountID: accountID,
                cipherID: cipherID,
                repromptPassword: repromptPassword
            )
            if sidebarSelection == .archive || sidebarSelection == .favorites {
                sidebarSelection = .allItems
            } else if case .organization = sidebarSelection {
                sidebarSelection = .allItems
            } else if case .collection = sidebarSelection {
                sidebarSelection = .allItems
            }
            await refreshRecentActiveSummaries(accountID: accountID)
            showResultToast(localized("Cloned \"\(cloned.name)\""))
        } catch {
            showResultToast(error.localizedDescription)
        }
    }

    func dismissEditSheet() {
        activeEditModel?.clear()
        activeEditModel = nil
    }

    func navigateToCipher(id cipherID: String) {
        guard case .unlocked(let account) = sessionModel.phase else { return }
        vaultListModel.searchQuery = ""
        isSearchPresented = false
        vaultListModel.exitMultiSelectMode()
        sidebarSelection = .allItems
        vaultListModel.applyFilters(scope: .active, typeFilter: nil, folderFilter: nil)
        vaultListModel.selectedCipherID = cipherID
        vaultListModel.selectedCipherIDs = [cipherID]
        Task {
            if !vaultListModel.hasLoadedSnapshot(accountID: account.id, scope: .active) {
                await vaultListModel.load(accountID: account.id)
            } else {
                await vaultListModel.restoreCachedSnapshotIfAvailable(accountID: account.id)
            }
            vaultListModel.selectedCipherID = cipherID
            vaultListModel.selectedCipherIDs = [cipherID]
        }
    }

    func focusSearch() {
        guard case .unlocked = sessionModel.phase else { return }
        if sidebarSelection?.isWorkspaceOnly == true {
            sidebarSelection = .allItems
            Task { @MainActor [weak self] in
                await Task.yield()
                self?.isSearchPresented = true
            }
        } else {
            isSearchPresented = true
        }
    }

    func deleteFolder(accountID: String, folderID: String) async {
        do {
            try await vaultListModel.deleteFolder(accountID: accountID, folderID: folderID)
            if sidebarSelection == .folder(folderID) {
                sidebarSelection = .allItems
            }
        } catch {
            showResultToast(error.localizedDescription)
        }
    }

    /// Generates and copies a password without mutating the Generator screen's active mode.
    @discardableResult
    func generateAndCopyPassword(accountID: String, showToast: Bool = true) -> Bool {
        let generated = generatorModel.generatePasswordWithoutMutatingMode()
        guard !generated.isEmpty else { return false }
        platformBridge.copySecret(
            generated,
            lifetime: settingsModel.clipboardLifetime.timeInterval
        )
        if showToast {
            showResultToast(localized("Copied generated password"))
        }
        Task {
            await generatorModel.recordSecret(generated, accountID: accountID)
        }
        return true
    }

    var selectedSummary: CipherSummary? {
        guard let selectedID = vaultListModel.selectedCipherID else { return nil }
        return vaultListModel.summaries.first(where: { $0.id == selectedID })
    }

    func toggleSelectedFavorite() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        Task {
            do {
                try await vaultListModel.toggleFavorite(accountID: account.id, cipherID: cipherID)
                await refreshRecentActiveSummaries(accountID: account.id)
            } catch {
                showResultToast(error.localizedDescription)
            }
        }
    }

    func lockVault() {
        Task {
            clipboard.clearIfOwned()
            NSApp.keyWindow?.makeFirstResponder(nil)
            await sessionModel.lockAll()
        }
    }

    func triggerSync() {
        guard case .unlocked(let account) = sessionModel.phase else { return }
        Task {
            do {
                _ = try? await syncModel.drainPasskeyHandoffs(
                    accountID: account.id,
                    queueSyncAfterImport: false
                )
                _ = try await syncModel.sync(accountID: account.id, forceFullSync: false)
                await vaultListModel.load(accountID: account.id)
                await refreshRecentActiveSummaries(accountID: account.id)
                if sidebarSelection == .codes {
                    await codesModel.load(accountID: account.id)
                }
                if syncModel.hasOutboxIssues {
                    showResultToast(localized("Sync needs attention"))
                } else if syncModel.hasPendingServerDelivery {
                    showResultToast(localized("Saved on this device. Waiting for server confirmation."))
                } else {
                    showResultToast(localized("Synced"))
                }
            } catch {
                showResultToast(error.localizedDescription)
            }
        }
    }

    func copySelectedUsername() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        Task {
            if let detail = try? await core.cipherDetail(accountID: account.id, cipherID: cipherID),
               let username = detail.login?.username, !username.isEmpty {
                platformBridge.copySecret(username, lifetime: settingsModel.clipboardLifetime.timeInterval)
                try? await core.recordUse(accountID: account.id, cipherID: cipherID, context: "command.username")
                showResultToast(localized("Copied username"))
            }
        }
    }

    func copySelectedPassword() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        copySecretWithRepromptSupport(
            accountID: account.id,
            cipherID: cipherID,
            reprompt: selectedSummary?.reprompt ?? 0,
            field: .password,
            context: "command.password",
            toastMessage: localized("Copied password")
        )
    }

    func copySecretWithRepromptSupport(
        accountID: String,
        cipherID: String,
        reprompt: Int,
        field: SecretFieldKind,
        context: String,
        toastMessage: String
    ) {
        if reprompt != 0 {
            pendingRepromptAction = .copy(
                accountID: accountID,
                cipherID: cipherID,
                field: field,
                context: context,
                toastMessage: toastMessage
            )
            return
        }
        Task {
            do {
                let secret = try await core.revealSecret(
                    accountID: accountID,
                    cipherID: cipherID,
                    field: field
                )
                platformBridge.copySecret(secret, lifetime: settingsModel.clipboardLifetime.timeInterval)
                try? await core.recordUse(accountID: accountID, cipherID: cipherID, context: context)
                showResultToast(toastMessage)
            } catch {
                showResultToast(error.localizedDescription)
            }
        }
    }

    func performPendingRepromptAction(
        _ action: MacPendingRepromptAction,
        password: String
    ) async throws {
        switch action {
        case .copy(_, let accountID, let cipherID, let field, let context, let toastMessage):
            let secret = try await core.revealSecret(
                accountID: accountID,
                cipherID: cipherID,
                field: field,
                repromptPassword: password
            )
            platformBridge.copySecret(secret, lifetime: settingsModel.clipboardLifetime.timeInterval)
            try? await core.recordUse(accountID: accountID, cipherID: cipherID, context: context)
            pendingRepromptAction = nil
            showResultToast(toastMessage)

        case .edit(_, let accountID, let cipherID):
            let draft = try await core.cipherEditDraft(
                accountID: accountID,
                cipherID: cipherID,
                repromptPassword: password
            )
            pendingRepromptAction = nil
            beginEditing(cipher: draft, repromptPassword: draft.reprompt != 0 ? password : nil)

        case .clone(_, let accountID, let cipherID):
            let cloned = try await vaultListModel.cloneCipher(
                accountID: accountID,
                cipherID: cipherID,
                repromptPassword: password
            )
            pendingRepromptAction = nil
            if sidebarSelection == .archive || sidebarSelection == .favorites {
                sidebarSelection = .allItems
            } else if case .organization = sidebarSelection {
                sidebarSelection = .allItems
            } else if case .collection = sidebarSelection {
                sidebarSelection = .allItems
            }
            await refreshRecentActiveSummaries(accountID: accountID)
            showResultToast(localized("Cloned \"\(cloned.name)\""))
        }
    }

    func copySelectedTOTP() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        Task {
            if let snapshot = try? await core.totpCode(accountID: account.id, cipherID: cipherID, at: Date()) {
                platformBridge.copySecret(snapshot.code, lifetime: settingsModel.clipboardLifetime.timeInterval)
                try? await core.recordUse(accountID: account.id, cipherID: cipherID, context: "command.totp")
                showResultToast(localized("Copied verification code"))
            }
        }
    }

    func trashSelectedItem() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        Task {
            do {
                try await vaultListModel.trashCipher(accountID: account.id, cipherID: cipherID)
                await refreshRecentActiveSummaries(accountID: account.id)
                itemDetailModel.clear()
            } catch {
                showResultToast(error.localizedDescription)
            }
        }
    }

    func refreshRecentActiveSummaries(accountID: String) async {
        if vaultListModel.hasLoadedSnapshot(accountID: accountID, scope: .active) {
            recentActiveSummaries = vaultListModel.recentActiveSummaries
            return
        }
        let overview: VaultOverview?
        if let recovery = core as? any SearchRecoveryServicing {
            overview = try? await recovery.interactiveVaultOverview(accountID: accountID)
        } else {
            overview = try? await core.vaultOverview(accountID: accountID)
        }
        if let overview {
            vaultListModel.applyOverview(overview)
            recentActiveSummaries = overview.recentActiveSummaries
        }
    }

    func archiveSelectedItem() {
        guard case .unlocked(let account) = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        let selectedSummary = vaultListModel.summaries.first { $0.id == cipherID }
        Task {
            do {
                if selectedSummary?.isArchived == true {
                    try await vaultListModel.unarchiveCipher(accountID: account.id, cipherID: cipherID)
                } else {
                    try await vaultListModel.archiveCipher(accountID: account.id, cipherID: cipherID)
                }
                await refreshRecentActiveSummaries(accountID: account.id)
                itemDetailModel.clear()
            } catch {
                showResultToast(error.localizedDescription)
            }
        }
    }

    func showResultToast(_ message: String) {
        resultToastTask?.cancel()
        vaultListModel.dismissUndoBanner()
        resultToastMessage = nil
        toastCoordinator.show(message: message, duration: VaultMotion.resultToastDuration)
    }
}
