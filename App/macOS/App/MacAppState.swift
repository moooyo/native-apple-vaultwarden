import AppKit
import Observation
import SwiftUI
import VaultCore
import VaultPrimitives
import VaultUI

// MARK: - Sidebar Navigation Model

enum MacSidebarDestination: Hashable {
    case allItems
    case favorites
    case codes
    case type(CipherType)
    case folder(String)
    case unfiled
    case send
    case generator
    case sync
    case archive
    case trash

    var isWorkspaceOnly: Bool {
        switch self {
        case .codes, .send, .generator, .sync:
            return true
        case .allItems, .favorites, .type, .folder, .unfiled, .archive, .trash:
            return false
        }
    }

    var title: LocalizedStringKey {
        switch self {
        case .allItems: return "All Items"
        case .favorites: return "Pinned"
        case .codes: return "Codes"
        case .type(let cipherType): return cipherType.macDisplayTitle
        case .folder: return "Folder"
        case .unfiled: return "Unfiled"
        case .send: return "Send"
        case .generator: return "Generator"
        case .sync: return "Sync Status"
        case .archive: return "Archive"
        case .trash: return "Trash"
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
        case .nameAscending: return "Name (A–Z)"
        case .nameDescending: return "Name (Z–A)"
        case .recentlyUsed: return "Recently Used"
        case .recentlyModified: return "Modified Date"
        case .recentlyCreated: return "Created Date"
        }
    }
}

// MARK: - Shared App Composition Root

@MainActor
@Observable
final class MacAppState {
    let compositionRoot: MacCompositionRoot
    let session: VaultSession
    let store: VaultStore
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
    let syncModel: SyncStatusViewModel
    let settingsModel: SettingsViewModel
    let timeoutCoordinator: SessionTimeoutCoordinator
    let activityAdapter: MacSystemActivityAdapter
    let commandCoordinator: WorkspaceCommandCoordinator
    let globalHotKeyManager = MacGlobalHotKeyManager()
    let inboxWatcher = MacInboxDirectoryWatcher()
    let toastCoordinator = VaultToastCoordinator()

    @ObservationIgnored private var cachedUnlockModel: UnlockViewModel?
    @ObservationIgnored private var hasStarted: Bool = false
    @ObservationIgnored private var lastActiveAccountID: String?
    @ObservationIgnored private var activeObserver: (any NSObjectProtocol)?

    // Shared UI command & sheet state driven from menu bar shortcuts and main workspace.
    var sidebarSelection: MacSidebarDestination? = .allItems
    var isSearchPresented: Bool = false
    var activeEditModel: ItemEditViewModel?
    var isPresentingAddAccountSheet: Bool = false
    var archivedCount: Int { store.archivedCount }
    var trashedCount: Int { store.trashedCount }
    var pendingAutoFillSaveCount: Int { syncModel.pendingAutoFillSaveCount }
    var pendingAutoFillPromptMessage: String? {
        let count = syncModel.pendingAutoFillSaveCount
        guard count > 0 else { return nil }
        return localized("Unlock to upload \(count) staged AutoFill item(s) to Vaultwarden.")
    }
    var editCommandTrigger: Int = 0
    var infoCommandTrigger: Int = 0
    var createSendTrigger: Int = 0

    init(
        compositionRoot: MacCompositionRoot,
        sshPresenter: MacSSHApprovalPresenter
    ) {
        let clipboard = MacClipboard()
        let session = compositionRoot.session
        let store = VaultStore(session: session)

        sshPresenter.onUnlockWithMasterPassword = { accountID, password in
            _ = try await session.unlockWithPassword(password, accountID: accountID)
        }
        sshPresenter.onUnlockWithBiometrics = { accountID, reason in
            _ = try await session.unlockWithBiometrics(accountID: accountID, reason: reason)
        }

        let bridge = MacPlatformBridge(clipboard: clipboard)
        let sessionModel = AppSessionViewModel(store: store)
        let settingsModel = SettingsViewModel(store: store)
        let vaultListModel = VaultListViewModel(store: store)
        let syncModel = SyncStatusViewModel(store: store)
        let commandCoordinator = WorkspaceCommandCoordinator(store: store)

        self.compositionRoot = compositionRoot
        self.session = session
        self.store = store
        self.clipboard = clipboard
        self.platformBridge = bridge
        self.sshApprovalPresenter = sshPresenter
        self.sessionModel = sessionModel
        self.loginModel = LoginViewModel(session: session)
        self.vaultListModel = vaultListModel
        self.itemDetailModel = ItemDetailViewModel(session: session)
        self.codesModel = CodesViewModel(session: session)
        self.generatorModel = GeneratorViewModel(session: session)
        self.sendModel = SendWorkspaceViewModel(session: session)
        self.syncModel = syncModel
        self.settingsModel = settingsModel
        self.timeoutCoordinator = SessionTimeoutCoordinator(
            store: store,
            settingsModel: settingsModel,
            systemIdleSeconds: { MacSystemActivityAdapter.systemIdleSeconds() }
        )
        self.activityAdapter = MacSystemActivityAdapter(coordinator: self.timeoutCoordinator)
        self.commandCoordinator = commandCoordinator

        commandCoordinator.onCopySecret = { [weak self] secret, toast in
            guard let self else { return }
            self.platformBridge.copySecret(secret, lifetime: self.settingsModel.clipboardLifetime.timeInterval)
            self.showResultToast(toast)
        }
        commandCoordinator.onOpenEditDraft = { [weak self] draft in
            self?.beginEditing(cipher: draft)
        }
        commandCoordinator.onItemCloned = { [weak self] cloned in
            guard let self else { return }
            if self.sidebarSelection == .archive || self.sidebarSelection == .favorites {
                self.sidebarSelection = .allItems
            }
            self.vaultListModel.selectedCipherID = cloned.id
            self.vaultListModel.selectedCipherIDs = [cloned.id]
        }
        commandCoordinator.onItemsMutated = { [weak self] in
            guard let self else { return }
            await self.vaultListModel.reload()
            self.reconcileSidebarSelectionAfterVaultReload()
            if let activeID = self.itemDetailModel.cipherID,
               !self.store.allSummaries.contains(where: { $0.id == activeID }) {
                self.itemDetailModel.clear()
            }
        }

        sshPresenter.localeProvider = { [weak self] in self?.localeOverride }
        bridge.localeProvider = { [weak self] in self?.localeOverride }
        bridge.contentGenerationProvider = { [weak self] in
            self?.sessionModel.contentGeneration ?? UUID()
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

    isolated deinit {
        if let activeObserver {
            NotificationCenter.default.removeObserver(activeObserver)
        }
    }

    var localeOverride: Locale? {
        settingsModel.language.localeOverride
    }

    func localized(_ key: String.LocalizationValue) -> String {
        if let localeOverride {
            var resource = LocalizedStringResource(key, bundle: .main)
            resource.locale = localeOverride
            return String(localized: resource)
        }
        return String(localized: key, bundle: .main)
    }

    func startIfNeeded(appDelegate: OpenVaultAppDelegate) async {
        appDelegate.clipboard = clipboard
        appDelegate.activityAdapter = activityAdapter
        appDelegate.globalHotKeyManager = globalHotKeyManager
        appDelegate.compositionRoot = compositionRoot

        guard !hasStarted else { return }
        hasStarted = true

        activityAdapter.start()
        await sessionModel.start()
        if let active = sessionModel.activeAccount {
            await settingsModel.loadStatus(for: active)
        } else {
            await settingsModel.loadFromCore()
        }
        await handlePhaseChanged()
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
        let created = UnlockViewModel(session: session, account: account)
        cachedUnlockModel = created
        return created
    }

    func reconcileSidebarSelectionAfterVaultReload() {
        if case .folder(let folderID) = sidebarSelection,
           !vaultListModel.folders.contains(where: { $0.id == folderID }) {
            sidebarSelection = .allItems
        }
    }

    /// Tears down transient decrypted state immediately whenever `contentGeneration` rotates
    /// on lock, sign-out, or account switch.
    func handleContentGenerationChanged() {
        NSApp.keyWindow?.makeFirstResponder(nil)
        clipboard.clearIfOwned()
        platformBridge.cancelActiveFilePanel()
        sshApprovalPresenter.cancelAll()
        globalHotKeyManager.unregister()
        inboxWatcher.stop()

        cachedUnlockModel = nil
        activeEditModel?.clear()
        activeEditModel = nil
        isPresentingAddAccountSheet = false
        isSearchPresented = false
        commandCoordinator.clear()
        toastCoordinator.dismiss()

        vaultListModel.searchQuery = ""
        vaultListModel.clear()
        itemDetailModel.clear()
        codesModel.clear()
        generatorModel.clear()
        sendModel.clear()
        syncModel.clear()
        settingsModel.clearTransientSessionState()
    }

    func handlePhaseChanged() async {
        switch sessionModel.phase {
        case .unlocked(let account):
            if lastActiveAccountID != nil && lastActiveAccountID != account.id {
                sidebarSelection = .allItems
            }
            lastActiveAccountID = account.id
            globalHotKeyManager.registerLockVaultHotKey { [weak self] in
                guard let self, self.sessionModel.phase.isUnlocked else { return }
                self.lockVault()
            }
            await settingsModel.loadStatus(for: account)
            _ = await syncModel.drainAutoFillHandoffs()
            guard case .unlocked(let current) = sessionModel.phase,
                  current.id == account.id else {
                return
            }
            await applySidebarSelection(sidebarSelection ?? .allItems, accountID: account.id)
            inboxWatcher.watch(accountID: account.id) { [weak self] _ in
                await self?.drainAutoFillHandoffsOnForeground()
            }
            if account.lastSyncedAt == nil {
                _ = await syncModel.syncIfNeeded(forceFullSync: false)
            }

        case .locked(let account):
            inboxWatcher.stop()
            if lastActiveAccountID != nil && lastActiveAccountID != account.id {
                sidebarSelection = .allItems
            }
            lastActiveAccountID = account.id
            globalHotKeyManager.unregister()
            _ = unlockViewModel(for: account)
            await settingsModel.loadStatus(for: account)

        case .signedOut, .loading:
            inboxWatcher.stop()
            if case .signedOut = sessionModel.phase {
                lastActiveAccountID = nil
                sidebarSelection = .allItems
            }
            globalHotKeyManager.unregister()
            cachedUnlockModel = nil
            await settingsModel.loadFromCore()
        }
    }

    private func drainAutoFillHandoffsOnForeground() async {
        guard case .unlocked = sessionModel.phase else { return }
        let drained = await syncModel.drainAutoFillHandoffs()
        guard drained > 0 else { return }
        await vaultListModel.reload()
        showResultToast(localized("Uploaded \(drained) AutoFill item(s) to Vaultwarden."))
    }

    func applySidebarSelection(
        _ destination: MacSidebarDestination,
        accountID: String
    ) async {
        vaultListModel.typeFilter = nil
        vaultListModel.folderFilter = nil
        vaultListModel.unfiledOnly = false
        vaultListModel.onlyFavorites = false
        vaultListModel.onlyWithTOTP = false
        vaultListModel.onlyWithPasskeys = false

        switch destination {
        case .allItems:
            vaultListModel.scope = .active
            await vaultListModel.reload()

        case .favorites:
            vaultListModel.scope = .active
            vaultListModel.onlyFavorites = true
            await vaultListModel.reload()

        case .type(let cipherType):
            vaultListModel.scope = .active
            vaultListModel.typeFilter = cipherType
            await vaultListModel.reload()

        case .folder(let folderID):
            vaultListModel.scope = .active
            vaultListModel.folderFilter = folderID
            await vaultListModel.reload()

        case .unfiled:
            vaultListModel.scope = .active
            vaultListModel.unfiledOnly = true
            await vaultListModel.reload()

        case .archive:
            vaultListModel.scope = .archived
            await vaultListModel.reload()

        case .trash:
            vaultListModel.scope = .trashed
            await vaultListModel.reload()

        case .codes:
            vaultListModel.selectedCipherID = nil
            vaultListModel.exitMultiSelectMode()
            await codesModel.load(accountID: accountID)

        case .send:
            vaultListModel.selectedCipherID = nil
            vaultListModel.exitMultiSelectMode()
            await sendModel.load()

        case .generator:
            vaultListModel.selectedCipherID = nil
            vaultListModel.exitMultiSelectMode()
            await generatorModel.loadHistory()

        case .sync:
            vaultListModel.selectedCipherID = nil
            vaultListModel.exitMultiSelectMode()
            await syncModel.loadStatus()
        }
    }

    // MARK: - Command Actions (§7.13)

    func beginCreatingNewItem() {
        guard case .unlocked = sessionModel.phase else { return }
        var type: CipherType = .login
        var folderID: String?
        var favorite = false
        switch sidebarSelection {
        case .type(let selectedType):
            type = selectedType
        case .folder(let selectedFolderID):
            folderID = selectedFolderID
        case .favorites:
            favorite = true
        default:
            break
        }
        activeEditModel?.clear()
        activeEditModel = ItemEditViewModel(
            session: session,
            type: type,
            folderID: folderID,
            favorite: favorite
        )
    }

    func beginEditing(cipher: PlaintextCipher, repromptPassword: String? = nil) {
        activeEditModel?.clear()
        activeEditModel = ItemEditViewModel(
            session: session,
            existing: cipher,
            repromptPassword: repromptPassword
        )
    }

    func beginEditingCipher(summary: CipherSummary) {
        guard !summary.isTrashed else { return }
        vaultListModel.selectedCipherID = summary.id
        vaultListModel.selectedCipherIDs = [summary.id]
        if summary.reprompt != 0 {
            commandCoordinator.pendingRepromptAction = .editCipher(cipherID: summary.id)
            return
        }
        Task {
            do {
                let detail = try await session.cipherDetail(id: summary.id)
                beginEditing(cipher: detail)
            } catch {
                showResultToast(VaultCoreError.map(error).localizedDescription)
            }
        }
    }

    func beginCloningCipher(summary: CipherSummary) {
        if summary.reprompt != 0 {
            commandCoordinator.pendingRepromptAction = .cloneCipher(cipherID: summary.id)
            return
        }
        Task {
            do {
                let cloned = try await session.cloneCipher(id: summary.id)
                await store.refreshVaultProjections()
                if sidebarSelection == .archive || sidebarSelection == .favorites {
                    sidebarSelection = .allItems
                }
                await vaultListModel.reload()
                vaultListModel.selectedCipherID = cloned.id
                vaultListModel.selectedCipherIDs = [cloned.id]
                showResultToast(localized("Cloned item"))
            } catch {
                showResultToast(VaultCoreError.map(error).localizedDescription)
            }
        }
    }

    func dismissEditSheet() {
        activeEditModel?.clear()
        activeEditModel = nil
    }

    func navigateToCipher(id cipherID: String) {
        guard case .unlocked = sessionModel.phase else { return }
        vaultListModel.searchQuery = ""
        isSearchPresented = false
        vaultListModel.exitMultiSelectMode()
        sidebarSelection = .allItems
        vaultListModel.resetFilters(keepingScope: false)
        vaultListModel.selectedCipherID = cipherID
        vaultListModel.selectedCipherIDs = [cipherID]
        Task {
            await vaultListModel.reload()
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

    func deleteFolder(folderID: String) async {
        do {
            try await vaultListModel.deleteFolder(id: folderID)
            if sidebarSelection == .folder(folderID) {
                sidebarSelection = .allItems
            }
        } catch {
            showResultToast(VaultCoreError.map(error).localizedDescription)
        }
    }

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
            await generatorModel.recordSecret(generated)
        }
        return true
    }

    var selectedSummary: CipherSummary? {
        guard let selectedID = vaultListModel.selectedCipherID else { return nil }
        return vaultListModel.items.first(where: { $0.id == selectedID })
    }

    func toggleSelectedFavorite() {
        guard case .unlocked = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        Task {
            do {
                _ = try await vaultListModel.toggleFavorite(cipherID: cipherID)
            } catch {
                showResultToast(VaultCoreError.map(error).localizedDescription)
            }
        }
    }

    func lockVault() {
        NSApp.keyWindow?.makeFirstResponder(nil)
        clipboard.clearIfOwned()
        Task {
            await sessionModel.lock()
        }
    }

    func triggerSync() {
        guard case .unlocked = sessionModel.phase else { return }
        Task {
            do {
                _ = try await syncModel.sync(forceFullSync: false)
                showResultToast(localized("Vault synced"))
            } catch {
                showResultToast(VaultCoreError.map(error).localizedDescription)
            }
        }
    }

    func copySelectedUsername() {
        guard case .unlocked = sessionModel.phase,
              let summary = selectedSummary,
              let username = summary.subtitle,
              !username.isEmpty else { return }
        platformBridge.copySecret(username, lifetime: settingsModel.clipboardLifetime.timeInterval)
        showResultToast(localized("Copied username"))
        Task {
            await session.recordItemUse(id: summary.id)
        }
    }

    func copySelectedPassword() {
        guard case .unlocked = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        copySecretWithRepromptSupport(
            cipherID: cipherID,
            reprompt: selectedSummary?.reprompt ?? 0,
            field: .password,
            toastMessage: localized("Copied password")
        )
    }

    func copySecretWithRepromptSupport(
        cipherID: String,
        reprompt: Int,
        field: SecretFieldKind,
        toastMessage: String
    ) {
        if reprompt != 0 {
            commandCoordinator.pendingRepromptAction = .copySecret(
                cipherID: cipherID,
                field: field,
                toastMessage: toastMessage
            )
            return
        }
        Task {
            do {
                let detail = try await session.cipherDetail(id: cipherID)
                let secret: String? = switch field {
                case .password: detail.login?.password
                case .totp: detail.login?.totp
                case .cardNumber: detail.card?.number
                case .cardCode: detail.card?.code
                case .identitySSN: detail.identity?.ssn
                case .identityPassportNumber: detail.identity?.passportNumber
                case .identityLicenseNumber: detail.identity?.licenseNumber
                case .sshPrivateKey: detail.sshKey?.privateKey
                case .notes: detail.notes
                case .customField(let idx): detail.fields.indices.contains(idx) ? detail.fields[idx].value : nil
                case .passwordHistory(let idx): detail.passwordHistory.indices.contains(idx) ? detail.passwordHistory[idx].password : nil
                }
                if let secret, !secret.isEmpty {
                    platformBridge.copySecret(secret, lifetime: settingsModel.clipboardLifetime.timeInterval)
                    await session.recordItemUse(id: cipherID)
                    showResultToast(toastMessage)
                }
            } catch {
                showResultToast(VaultCoreError.map(error).localizedDescription)
            }
        }
    }

    func copySelectedTOTP() {
        guard case .unlocked = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        Task {
            if let snapshot = try? await session.totpCode(cipherID: cipherID, at: Date()) {
                platformBridge.copySecret(snapshot.code, lifetime: settingsModel.clipboardLifetime.timeInterval)
                await session.recordItemUse(id: cipherID)
                showResultToast(localized("Copied verification code"))
            }
        }
    }

    func trashSelectedItem() {
        guard case .unlocked = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        Task {
            do {
                try await vaultListModel.softDeleteCipher(cipherID: cipherID)
                itemDetailModel.clear()
            } catch {
                showResultToast(VaultCoreError.map(error).localizedDescription)
            }
        }
    }

    func archiveSelectedItem() {
        guard case .unlocked = sessionModel.phase,
              let cipherID = vaultListModel.selectedCipherID else { return }
        let isArchived = selectedSummary?.isArchived == true
        Task {
            do {
                if isArchived {
                    _ = try await vaultListModel.unarchiveCipher(cipherID: cipherID)
                } else {
                    _ = try await vaultListModel.archiveCipher(cipherID: cipherID)
                }
                itemDetailModel.clear()
            } catch {
                showResultToast(VaultCoreError.map(error).localizedDescription)
            }
        }
    }

    func showResultToast(_ message: String) {
        toastCoordinator.show(message: message)
    }
}
