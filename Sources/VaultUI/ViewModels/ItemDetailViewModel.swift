import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// Single-item just-in-time (JIT) redacted detail ViewModel.
///
/// Loads a zero-secret `CipherDetailView` on demand and fetches individual secret fields
/// strictly upon explicit reveal or copy, purging all revealed values on backgrounding,
/// lock, or item switch.
@MainActor
@Observable
public final class ItemDetailViewModel {
    public private(set) var accountID: String?
    public private(set) var cipherID: String?
    public private(set) var cipher: CipherDetailView?
    public private(set) var isLoading: Bool = false
    public var errorMessage: String?
    public var statusMessage: String?
    public private(set) var revealedFields: Set<SecretFieldKind> = []
    public private(set) var revealedValues: [SecretFieldKind: String] = [:]
    public private(set) var currentTOTP: TOTPCodeSnapshot?
    public private(set) var isUploadingAttachment: Bool = false
    public private(set) var activeAttachmentID: String?
    public private(set) var isDeletingPasskey: Bool = false
    public private(set) var isCloning: Bool = false

    /// Whether the currently loaded cipher requires master-password reprompt verification
    /// before revealing secrets or opening the item editor.
    public var requiresReprompt: Bool {
        (cipher?.reprompt ?? 0) != 0
    }

    @ObservationIgnored private let core: any VaultItemServicing
    @ObservationIgnored private var loadRequestID: UInt64 = 0
    @ObservationIgnored private var lastTOTPRefreshedAt: Date?
    @ObservationIgnored private var lastTOTPRefreshedCipherID: String?
    @ObservationIgnored private var pendingEditRepromptPassword: String?
    @ObservationIgnored private var eventSubscription: VaultEventSubscription?
    @ObservationIgnored private var silentRefreshTask: Task<Void, Never>?

    public init(core: any VaultItemServicing) {
        self.core = core
    }

    isolated deinit {
        eventSubscription?.cancel()
        silentRefreshTask?.cancel()
    }

    /// Subscribes to `dispatcher` for `accountID` so open detail panes silently refresh on
    /// `.vaultContentInvalidated`, hide revealed secrets if `revisionDate` changed, and clear
    /// when the cipher is deleted remotely or the session locks/signs out.
    public func observe(accountID: String, via dispatcher: VaultEventDispatcher) {
        eventSubscription?.cancel()
        silentRefreshTask?.cancel()
        silentRefreshTask = nil
        eventSubscription = dispatcher.subscribe(accountID: accountID) { [weak self] event in
            guard let self else { return }
            switch event {
            case .vaultContentInvalidated(let id, _) where id == accountID:
                self.scheduleSilentRefresh(accountID: id)
            case .session(.locked(let id)) where id == accountID,
                 .session(.signedOut(let id)) where id == accountID:
                self.clear()
            default:
                break
            }
        }
    }

    /// Cancels the active `VaultEventDispatcher` subscription and any in-flight silent refresh.
    public func stopObserving() {
        eventSubscription?.cancel()
        eventSubscription = nil
        silentRefreshTask?.cancel()
        silentRefreshTask = nil
    }

    private func scheduleSilentRefresh(accountID: String) {
        guard self.accountID == accountID, let activeCipherID = self.cipherID else { return }
        silentRefreshTask?.cancel()
        silentRefreshTask = Task { @MainActor [weak self] in
            await self?.performSilentRefresh(accountID: accountID, cipherID: activeCipherID)
        }
    }

    private func performSilentRefresh(accountID: String, cipherID: String) async {
        let capturedRequestID = loadRequestID
        let previousRevisionDate = cipher?.revisionDate

        do {
            let detail = try await core.cipherDetail(accountID: accountID, cipherID: cipherID)
            guard !Task.isCancelled,
                  capturedRequestID == loadRequestID,
                  self.accountID == accountID,
                  self.cipherID == cipherID else {
                return
            }

            let revisionChanged = detail.revisionDate != previousRevisionDate
            if revisionChanged {
                hideAllSecrets()
            }

            let hasTOTP = detail.type == .login && (detail.login?.hasTOTP ?? false)
            if hasTOTP {
                if revisionChanged || currentTOTP == nil {
                    let now = Date()
                    let totpSnapshot = try? await core.totpCode(accountID: accountID, cipherID: cipherID, at: now)
                    guard !Task.isCancelled,
                          capturedRequestID == loadRequestID,
                          self.accountID == accountID,
                          self.cipherID == cipherID else {
                        return
                    }
                    self.currentTOTP = totpSnapshot
                    self.lastTOTPRefreshedAt = totpSnapshot != nil ? now : nil
                    self.lastTOTPRefreshedCipherID = totpSnapshot != nil ? cipherID : nil
                }
            } else if currentTOTP != nil {
                self.currentTOTP = nil
                self.lastTOTPRefreshedAt = nil
                self.lastTOTPRefreshedCipherID = nil
            }

            if self.cipher != detail {
                self.cipher = detail
            }
        } catch {
            if error is CancellationError || Task.isCancelled {
                return
            }
            guard capturedRequestID == loadRequestID,
                  self.accountID == accountID,
                  self.cipherID == cipherID else {
                return
            }
            // Cipher was deleted remotely or vault locked — purge the stale detail immediately.
            clear()
        }
    }

    /// Loads a single redacted `CipherDetailView` JIT, immediately hiding any previously revealed secrets.
    @discardableResult
    public func load(
        accountID: String,
        cipherID: String,
        at date: Date = Date()
    ) async -> CipherDetailView? {
        silentRefreshTask?.cancel()
        silentRefreshTask = nil
        hideAllSecrets()
        loadRequestID &+= 1
        let currentRequestID = loadRequestID

        let isAccountSwitch = self.accountID != nil && self.accountID != accountID
        self.accountID = accountID
        self.cipherID = cipherID
        if isAccountSwitch {
            self.cipher = nil
            self.currentTOTP = nil
            self.lastTOTPRefreshedAt = nil
            self.lastTOTPRefreshedCipherID = nil
        }
        self.isLoading = true
        self.errorMessage = nil
        self.statusMessage = nil
        self.isUploadingAttachment = false
        self.activeAttachmentID = nil
        self.isDeletingPasskey = false
        self.isCloning = false

        do {
            let detail = try await core.cipherDetail(accountID: accountID, cipherID: cipherID)
            guard currentRequestID == loadRequestID else { return nil }

            let hasTOTP = detail.type == .login && (detail.login?.hasTOTP ?? false)

            let totpSnapshot: TOTPCodeSnapshot?
            if hasTOTP {
                totpSnapshot = try? await core.totpCode(accountID: accountID, cipherID: cipherID, at: date)
                guard currentRequestID == loadRequestID else { return nil }
            } else {
                totpSnapshot = nil
            }

            self.cipher = detail
            self.currentTOTP = totpSnapshot
            self.lastTOTPRefreshedAt = totpSnapshot != nil ? date : nil
            self.lastTOTPRefreshedCipherID = totpSnapshot != nil ? cipherID : nil
            self.isLoading = false
            return detail
        } catch {
            guard currentRequestID == loadRequestID else { return nil }
            if self.cipher?.id != cipherID {
                self.cipher = nil
                self.currentTOTP = nil
                self.lastTOTPRefreshedAt = nil
                self.lastTOTPRefreshedCipherID = nil
            }
            self.isLoading = false
            self.errorMessage = error.localizedDescription
            return nil
        }
    }

    /// Returns whether `field` is currently marked revealed in the detail view.
    public func isRevealed(_ field: SecretFieldKind) -> Bool {
        revealedFields.contains(field)
    }

    /// Toggles the revealed state for `field`. Hiding discards any cached revealed value.
    public func toggleReveal(_ field: SecretFieldKind) {
        if revealedFields.contains(field) {
            hideSecret(field)
        } else {
            revealedFields.insert(field)
        }
    }

    /// Explicitly hides a single secret field and purges its cached revealed plaintext,
    /// invalidating any in-flight asynchronous reveal for the same field.
    public func hideSecret(_ field: SecretFieldKind) {
        fieldHideGenerations[field, default: 0] &+= 1
        revealedFields.remove(field)
        revealedValues.removeValue(forKey: field)
    }

    /// Hides all currently revealed fields and purges cached revealed values.
    /// Call on app backgrounding, lock, and item switches.
    public func hideAllSecrets() {
        hideAllGeneration &+= 1
        fieldHideGenerations.removeAll()
        revealedFields.removeAll()
        revealedValues.removeAll()
        pendingEditRepromptPassword = nil
    }

    @ObservationIgnored private var hideAllGeneration: UInt64 = 0
    @ObservationIgnored private var fieldHideGenerations: [SecretFieldKind: UInt64] = [:]

    /// Fetches a single secret field JIT via `core.revealSecret(...)`, marking it revealed.
    /// Throws `VaultCoreError.locked` if the view model was cleared, hidden, or switched while in flight.
    @discardableResult
    public func revealSecret(
        _ field: SecretFieldKind,
        repromptPassword: String? = nil
    ) async throws -> String {
        guard let accountID, let cipherID else {
            let error = VaultCoreError.invalidInput("No cipher is currently loaded.")
            errorMessage = error.localizedDescription
            throw error
        }

        let currentRequestID = loadRequestID
        let capturedHideAll = hideAllGeneration
        let capturedFieldHide = fieldHideGenerations[field, default: 0]
        errorMessage = nil

        do {
            let secret = try await core.revealSecret(
                accountID: accountID,
                cipherID: cipherID,
                field: field,
                repromptPassword: repromptPassword
            )
            guard currentRequestID == loadRequestID,
                  capturedHideAll == hideAllGeneration,
                  capturedFieldHide == fieldHideGenerations[field, default: 0] else {
                throw VaultCoreError.locked
            }
            revealedFields.insert(field)
            revealedValues[field] = secret
            return secret
        } catch {
            if currentRequestID == loadRequestID,
               capturedHideAll == hideAllGeneration,
               capturedFieldHide == fieldHideGenerations[field, default: 0] {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Fetches a single secret field JIT for clipboard copy without storing it in `revealedValues`.
    public func fetchSecretForCopy(
        _ field: SecretFieldKind,
        repromptPassword: String? = nil
    ) async throws -> String {
        if let cached = revealedValues[field] {
            return cached
        }
        guard let accountID, let cipherID else {
            throw VaultCoreError.invalidInput("No cipher is currently loaded.")
        }
        let currentRequestID = loadRequestID
        let secret = try await core.revealSecret(
            accountID: accountID,
            cipherID: cipherID,
            field: field,
            repromptPassword: repromptPassword
        )
        guard currentRequestID == loadRequestID else {
            throw VaultCoreError.locked
        }
        return secret
    }

    /// Fetches an editable `CipherEditDraft` JIT when the user explicitly initiates editing.
    public func loadEditDraft(repromptPassword: String? = nil) async throws -> CipherEditDraft {
        guard let accountID, let cipherID else {
            throw VaultCoreError.invalidInput("No cipher is currently loaded.")
        }
        let currentRequestID = loadRequestID
        let draft = try await core.cipherEditDraft(
            accountID: accountID,
            cipherID: cipherID,
            repromptPassword: repromptPassword
        )
        guard currentRequestID == loadRequestID else {
            throw VaultCoreError.locked
        }
        pendingEditRepromptPassword = draft.reprompt != 0 ? repromptPassword : nil
        return draft
    }

    /// Consumes and clears the verified reprompt password captured when opening the edit draft.
    public func consumePendingEditRepromptPassword() -> String? {
        defer { pendingEditRepromptPassword = nil }
        return pendingEditRepromptPassword
    }

    /// Refreshes the live TOTP snapshot for the currently loaded login cipher at `date`.
    public func refreshTOTP(at date: Date = Date()) async {
        guard let accountID,
              let cipherID,
              let cipher,
              cipher.type == .login,
              cipher.login?.hasTOTP == true else {
            currentTOTP = nil
            lastTOTPRefreshedAt = nil
            lastTOTPRefreshedCipherID = nil
            return
        }

        let currentRequestID = loadRequestID
        do {
            let snapshot = try await core.totpCode(accountID: accountID, cipherID: cipherID, at: date)
            guard currentRequestID == loadRequestID else { return }
            currentTOTP = snapshot
            lastTOTPRefreshedAt = date
            lastTOTPRefreshedCipherID = cipherID
        } catch {
            guard currentRequestID == loadRequestID else { return }
            currentTOTP = nil
            lastTOTPRefreshedAt = nil
            lastTOTPRefreshedCipherID = nil
        }
    }

    /// Refreshes the live TOTP snapshot only if none is cached for the active cipher or the
    /// RFC 6238 time step boundary has changed since the last refresh.
    public func refreshTOTPIfNeeded(at date: Date = Date()) async {
        guard let cipherID,
              let cipher,
              cipher.type == .login,
              cipher.login?.hasTOTP == true else {
            return
        }

        if let currentTOTP,
           lastTOTPRefreshedCipherID == cipherID,
           let lastTOTPRefreshedAt {
            let period = Int64(max(1, currentTOTP.period))
            let lastStep = Int64(floor(lastTOTPRefreshedAt.timeIntervalSince1970)) / period
            let currentStep = Int64(floor(date.timeIntervalSince1970)) / period
            if currentStep == lastStep {
                return
            }
        }

        await refreshTOTP(at: date)
    }

    /// Best-effort audit/recency usage recording when the user copies or uses a field.
    public func recordUse(context: String = "detail") async {
        guard let accountID, let cipherID else { return }
        try? await core.recordUse(accountID: accountID, cipherID: cipherID, context: context)
    }

    // MARK: - Attachments

    /// Encrypts and uploads a local file as an attachment to the currently loaded cipher,
    /// refreshing `cipher` with the updated redacted detail view.
    @discardableResult
    public func uploadAttachment(
        fileURL: URL,
        fileName: String? = nil,
        repromptPassword: String? = nil
    ) async throws -> CipherDetailView {
        guard let accountID, let cipherID else {
            throw VaultCoreError.invalidInput("No cipher is currently loaded.")
        }
        let currentRequestID = loadRequestID
        isUploadingAttachment = true
        errorMessage = nil
        statusMessage = nil
        defer {
            if currentRequestID == loadRequestID {
                isUploadingAttachment = false
            }
        }

        do {
            let updated = try await core.uploadAttachment(
                accountID: accountID,
                cipherID: cipherID,
                fileURL: fileURL,
                fileName: fileName,
                repromptPassword: repromptPassword
            )
            guard currentRequestID == loadRequestID else {
                throw VaultCoreError.locked
            }
            self.cipher = updated
            return updated
        } catch {
            if currentRequestID == loadRequestID {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Downloads and decrypts an attachment belonging to the currently loaded cipher.
    public func downloadAttachment(
        id attachmentID: String,
        repromptPassword: String? = nil
    ) async throws -> DownloadedAttachment {
        guard let accountID, let cipherID else {
            throw VaultCoreError.invalidInput("No cipher is currently loaded.")
        }
        let currentRequestID = loadRequestID
        activeAttachmentID = attachmentID
        errorMessage = nil
        defer {
            if currentRequestID == loadRequestID, activeAttachmentID == attachmentID {
                activeAttachmentID = nil
            }
        }

        let downloaded = try await core.downloadAttachment(
            accountID: accountID,
            cipherID: cipherID,
            attachmentID: attachmentID,
            repromptPassword: repromptPassword
        )
        guard currentRequestID == loadRequestID else {
            throw VaultCoreError.locked
        }
        return downloaded
    }

    /// Deletes an attachment from the currently loaded cipher and refreshes `cipher`.
    @discardableResult
    public func deleteAttachment(
        id attachmentID: String,
        repromptPassword: String? = nil
    ) async throws -> CipherDetailView {
        guard let accountID, let cipherID else {
            throw VaultCoreError.invalidInput("No cipher is currently loaded.")
        }
        let currentRequestID = loadRequestID
        activeAttachmentID = attachmentID
        errorMessage = nil
        defer {
            if currentRequestID == loadRequestID, activeAttachmentID == attachmentID {
                activeAttachmentID = nil
            }
        }

        let updated = try await core.deleteAttachment(
            accountID: accountID,
            cipherID: cipherID,
            attachmentID: attachmentID,
            repromptPassword: repromptPassword
        )
        guard currentRequestID == loadRequestID else {
            throw VaultCoreError.locked
        }
        self.cipher = updated
        return updated
    }

    // MARK: - Passkey Deletion & Clone

    /// Removes a single passkey (`credentialID`) from the currently loaded login cipher.
    @discardableResult
    public func deletePasskey(
        credentialID: String,
        repromptPassword: String? = nil
    ) async throws -> CipherDetailView {
        guard let accountID, let cipherID else {
            throw VaultCoreError.invalidInput("No cipher is currently loaded.")
        }
        let currentRequestID = loadRequestID
        isDeletingPasskey = true
        errorMessage = nil
        defer {
            if currentRequestID == loadRequestID {
                isDeletingPasskey = false
            }
        }

        let updated = try await core.deletePasskey(
            accountID: accountID,
            cipherID: cipherID,
            credentialID: credentialID,
            repromptPassword: repromptPassword
        )
        guard currentRequestID == loadRequestID else {
            throw VaultCoreError.locked
        }
        self.cipher = updated
        return updated
    }

    /// Creates a personal duplicate of the currently loaded cipher.
    @discardableResult
    public func cloneCurrentCipher(
        repromptPassword: String? = nil
    ) async throws -> CipherSummary {
        guard let accountID, let cipherID else {
            throw VaultCoreError.invalidInput("No cipher is currently loaded.")
        }
        let currentRequestID = loadRequestID
        isCloning = true
        errorMessage = nil
        defer {
            if currentRequestID == loadRequestID {
                isCloning = false
            }
        }

        let cloned = try await core.cloneCipher(
            accountID: accountID,
            cipherID: cipherID,
            repromptPassword: repromptPassword
        )
        guard currentRequestID == loadRequestID else {
            throw VaultCoreError.locked
        }
        return cloned
    }

    /// Purges the loaded cipher, TOTP snapshot, and all revealed secrets.
    public func clear() {
        silentRefreshTask?.cancel()
        silentRefreshTask = nil
        loadRequestID &+= 1
        hideAllSecrets()
        accountID = nil
        cipherID = nil
        cipher = nil
        currentTOTP = nil
        lastTOTPRefreshedAt = nil
        lastTOTPRefreshedCipherID = nil
        isLoading = false
        isUploadingAttachment = false
        activeAttachmentID = nil
        isDeletingPasskey = false
        isCloning = false
        errorMessage = nil
        statusMessage = nil
    }
}
