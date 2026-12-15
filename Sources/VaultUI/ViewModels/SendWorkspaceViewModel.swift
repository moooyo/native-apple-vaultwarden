import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// Filter category for the Bitwarden Send workspace.
public enum SendFilter: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case all
    case text
    case file
}

/// Bitwarden Send workspace ViewModel backed by zero-secret `SendSummary` / `SendDetailView`
/// projections and just-in-time secret reveal/copy and edit-draft loading.
@MainActor
@Observable
public final class SendWorkspaceViewModel {
    public private(set) var sends: [SendSummary] = []
    public private(set) var selectedDetail: SendDetailView?
    public private(set) var revealedSecrets: [SendSecretFieldKind: String] = [:]
    public var filter: SendFilter = .all
    public var searchQuery: String = ""
    public private(set) var isLoading: Bool = false
    public private(set) var isLoadingDetail: Bool = false
    public private(set) var isSubmitting: Bool = false
    public var errorMessage: String?
    public var statusMessage: String?

    public var filteredSends: [SendSummary] {
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        return sends.filter { send in
            switch filter {
            case .all:
                break
            case .text:
                guard send.type == .text else { return false }
            case .file:
                guard send.type == .file else { return false }
            }

            guard !query.isEmpty else { return true }
            return send.name.localizedCaseInsensitiveContains(query)
                || (send.fileName?.localizedCaseInsensitiveContains(query) ?? false)
        }
    }

    @ObservationIgnored private let core: any VaultSendServicing
    @ObservationIgnored private var requestID: UInt64 = 0
    @ObservationIgnored private var detailRequestID: UInt64 = 0
    @ObservationIgnored private var revealEpoch: UInt64 = 0
    @ObservationIgnored private var eventSubscription: VaultEventSubscription?
    @ObservationIgnored private var eventRefreshTask: Task<Void, Never>?

    public init(core: any VaultSendServicing) {
        self.core = core
    }

    isolated deinit {
        eventSubscription?.cancel()
        eventRefreshTask?.cancel()
    }

    /// Subscribes to `dispatcher` for `accountID` so Sends refresh strictly on
    /// `.sendsInvalidated` or remote sync `.vaultContentInvalidated(accountID, syncOutcome: .some(_))`,
    /// ignoring local cipher edits (`syncOutcome == nil`) and clearing on lock/sign-out.
    public func observe(accountID: String, via dispatcher: VaultEventDispatcher) {
        eventSubscription?.cancel()
        eventRefreshTask?.cancel()
        eventRefreshTask = nil
        eventSubscription = dispatcher.subscribe(accountID: accountID) { [weak self] event in
            guard let self else { return }
            switch event {
            case .sendsInvalidated(let id) where id == accountID:
                guard !self.isSubmitting else { return }
                self.scheduleEventRefresh(accountID: id)
            case .vaultContentInvalidated(let id, let syncOutcome) where id == accountID:
                guard let syncOutcome, !syncOutcome.isIncremental, !self.isSubmitting else { return }
                self.scheduleEventRefresh(accountID: id)
            case .session(.locked(let id)) where id == accountID,
                 .session(.signedOut(let id)) where id == accountID:
                self.clear()
            default:
                break
            }
        }
    }

    /// Detaches the active `VaultEventDispatcher` subscription and cancels pending refreshes.
    public func stopObserving() {
        eventSubscription?.cancel()
        eventSubscription = nil
        eventRefreshTask?.cancel()
        eventRefreshTask = nil
    }

    private func scheduleEventRefresh(accountID: String) {
        eventRefreshTask?.cancel()
        eventRefreshTask = Task { @MainActor [weak self] in
            await self?.load(accountID: accountID)
        }
    }

    /// Loads redacted Send summaries for `accountID`.
    public func load(accountID: String) async {
        requestID &+= 1
        let currentRequestID = requestID
        isLoading = true
        errorMessage = nil

        do {
            let loaded = try await core.listSendSummaries(accountID: accountID)
            guard currentRequestID == requestID else { return }
            sends = loaded.sorted { $0.revisionDate > $1.revisionDate }
            reconcileSelectedDetailWithSummaries()
            statusMessage = nil
            isLoading = false
        } catch {
            guard currentRequestID == requestID else { return }
            isLoading = false
            errorMessage = error.localizedDescription
        }
    }

    /// Loads the redacted `SendDetailView` for a single Send and clears previously revealed secrets
    /// when switching selection.
    public func loadDetail(accountID: String, sendID: String) async {
        detailRequestID &+= 1
        let currentDetailID = detailRequestID
        if selectedDetail?.id != sendID {
            hideAllSecrets()
            selectedDetail = sends.first(where: { $0.id == sendID }).map { SendDetailView(summary: $0) }
        }
        isLoadingDetail = true

        do {
            let detail = try await core.sendDetail(accountID: accountID, sendID: sendID)
            guard currentDetailID == detailRequestID else { return }
            if let existing = selectedDetail, existing.id == detail.id,
               existing.summary.revisionDate != detail.summary.revisionDate {
                hideAllSecrets()
            }
            selectedDetail = detail
            isLoadingDetail = false
        } catch {
            guard currentDetailID == detailRequestID else { return }
            isLoadingDetail = false
            if !(error is CancellationError) {
                errorMessage = error.localizedDescription
            }
        }
    }

    /// Just-in-time decrypts and stores a single Send secret field in `revealedSecrets`.
    @discardableResult
    public func revealSecret(
        accountID: String,
        sendID: String,
        field: SendSecretFieldKind
    ) async throws -> String {
        let capturedDetailID = detailRequestID
        let capturedRevealEpoch = revealEpoch
        do {
            let value = try await core.revealSendSecret(
                accountID: accountID,
                sendID: sendID,
                field: field
            )
            guard capturedDetailID == detailRequestID,
                  capturedRevealEpoch == revealEpoch else {
                return value
            }
            if selectedDetail == nil || selectedDetail?.id == sendID {
                revealedSecrets[field] = value
            }
            return value
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Just-in-time decrypts a single Send secret strictly for immediate clipboard copy without
    /// retaining it in `revealedSecrets`.
    public func fetchSecretForCopy(
        accountID: String,
        sendID: String,
        field: SendSecretFieldKind
    ) async throws -> String {
        do {
            return try await core.revealSendSecret(
                accountID: accountID,
                sendID: sendID,
                field: field
            )
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Just-in-time loads an ephemeral `SendEditDraft` strictly for opening `SendEditorSheet`.
    public func loadEditDraft(accountID: String, sendID: String) async throws -> SendEditDraft {
        do {
            return try await core.sendEditDraft(accountID: accountID, sendID: sendID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Hides a single revealed Send secret field.
    public func hideSecret(field: SendSecretFieldKind) {
        revealEpoch &+= 1
        revealedSecrets.removeValue(forKey: field)
    }

    /// Purges all revealed Send secrets from UI memory and fences any in-flight reveal calls.
    public func hideAllSecrets() {
        revealEpoch &+= 1
        revealedSecrets.removeAll(keepingCapacity: false)
    }

    /// Creates a text or file Send and merges the returned `SendSummary` into `sends`.
    @discardableResult
    public func createSend(
        accountID: String,
        draft: SendDraftInput,
        fileURL: URL? = nil
    ) async throws -> SendSummary {
        guard !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            let error = VaultCoreError.invalidInput("Send name is required.")
            errorMessage = error.localizedDescription
            throw error
        }
        if draft.type == .file && fileURL == nil {
            let error = VaultCoreError.invalidInput("A file URL is required for file Sends.")
            errorMessage = error.localizedDescription
            throw error
        }

        requestID &+= 1
        let currentRequestID = requestID
        isSubmitting = true
        errorMessage = nil
        statusMessage = nil
        defer {
            if currentRequestID == requestID {
                isSubmitting = false
            }
        }

        do {
            let created = try await core.createSend(
                accountID: accountID,
                draft: draft,
                fileURL: fileURL
            )
            guard currentRequestID == requestID else { return created }
            upsertSend(created)
            statusMessage = Self.statusNotice(for: created)
            return created
        } catch {
            if currentRequestID == requestID {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Updates an existing Send and refreshes its `SendSummary` in `sends`.
    @discardableResult
    public func updateSend(
        accountID: String,
        sendID: String,
        draft: SendDraftInput
    ) async throws -> SendSummary {
        guard !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            let error = VaultCoreError.invalidInput("Send name is required.")
            errorMessage = error.localizedDescription
            throw error
        }

        requestID &+= 1
        let currentRequestID = requestID
        isSubmitting = true
        errorMessage = nil
        defer {
            if currentRequestID == requestID {
                isSubmitting = false
            }
        }

        do {
            let updated = try await core.updateSend(
                accountID: accountID,
                sendID: sendID,
                draft: draft
            )
            guard currentRequestID == requestID else { return updated }
            upsertSend(updated)
            if selectedDetail?.id == updated.id {
                hideAllSecrets()
                selectedDetail = SendDetailView(
                    summary: updated,
                    fileSize: selectedDetail?.fileSize,
                    textLength: updated.hasText ? selectedDetail?.textLength : nil
                )
            }
            statusMessage = Self.statusNotice(for: updated)
            return updated
        } catch {
            if currentRequestID == requestID {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Removes the access password from a Send and updates its local `SendSummary`.
    @discardableResult
    public func removePassword(accountID: String, sendID: String) async throws -> SendSummary {
        requestID &+= 1
        let currentRequestID = requestID
        isSubmitting = true
        errorMessage = nil
        defer {
            if currentRequestID == requestID {
                isSubmitting = false
            }
        }

        do {
            let updated = try await core.removeSendPassword(accountID: accountID, sendID: sendID)
            guard currentRequestID == requestID else { return updated }
            upsertSend(updated)
            if selectedDetail?.id == updated.id {
                selectedDetail = SendDetailView(
                    summary: updated,
                    fileSize: selectedDetail?.fileSize,
                    textLength: selectedDetail?.textLength
                )
            }
            statusMessage = Self.statusNotice(for: updated)
            return updated
        } catch {
            if currentRequestID == requestID {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Permanently deletes a Send and removes it from `sends`.
    public func deleteSend(accountID: String, sendID: String) async throws {
        requestID &+= 1
        let currentRequestID = requestID
        isSubmitting = true
        errorMessage = nil
        defer {
            if currentRequestID == requestID {
                isSubmitting = false
            }
        }

        do {
            try await core.deleteSend(accountID: accountID, sendID: sendID)
            guard currentRequestID == requestID else { return }
            if selectedDetail?.id == sendID {
                hideAllSecrets()
                selectedDetail = nil
            }
            if let refreshed = try? await core.listSendSummaries(accountID: accountID) {
                guard currentRequestID == requestID else { return }
                sends = refreshed.sorted { $0.revisionDate > $1.revisionDate }
                reconcileSelectedDetailWithSummaries()
                if let surviving = sends.first(where: { $0.id == sendID }) {
                    statusMessage = Self.statusNotice(for: surviving)
                } else {
                    statusMessage = nil
                }
            } else {
                sends.removeAll { $0.id == sendID }
                statusMessage = nil
            }
        } catch {
            if currentRequestID == requestID {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Clears cached Send summaries, selected detail, and revealed secrets, invalidating in-flight loads.
    public func clear() {
        eventRefreshTask?.cancel()
        eventRefreshTask = nil
        requestID &+= 1
        detailRequestID &+= 1
        hideAllSecrets()
        sends = []
        selectedDetail = nil
        isLoading = false
        isLoadingDetail = false
        isSubmitting = false
        errorMessage = nil
        statusMessage = nil
    }

    // MARK: - Share Eligibility & URL Helpers

    /// Constructs a canonical Bitwarden Send share URL of the form
    /// `<serverBase>/#/send/<accessID>/<base64urlKey>` from raw 16-byte key material.
    public static func shareURL(
        serverBaseURL: String,
        accessID: String,
        key: Data
    ) -> String? {
        guard !key.isEmpty else { return nil }
        let base64urlKey = base64URL(key)
        return shareURL(serverBaseURL: serverBaseURL, accessID: accessID, base64urlKey: base64urlKey)
    }

    /// Constructs a canonical Bitwarden Send share URL of the form
    /// `<serverBase>/#/send/<accessID>/<base64urlKey>`.
    public static func shareURL(
        serverBaseURL: String,
        accessID: String,
        base64urlKey: String
    ) -> String? {
        let trimmedBase = serverBaseURL
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let trimmedAccessID = accessID.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedKey = base64urlKey.trimmingCharacters(in: .whitespacesAndNewlines)

        guard !trimmedBase.isEmpty, !trimmedAccessID.isEmpty, !trimmedKey.isEmpty else {
            return nil
        }
        return "\(trimmedBase)/#/send/\(trimmedAccessID)/\(trimmedKey)"
    }

    /// Returns `true` strictly when `send` has a server-confirmed, active share link that may
    /// be copied or shared with recipients.
    public func canShare(
        _ send: SendSummary,
        now: Date = Date()
    ) -> Bool {
        guard send.publicationState.allowsSharing,
              send.hasConfirmedShareLink,
              !send.disabled else {
            return false
        }
        if let expiration = send.expirationDate, expiration <= now {
            return false
        }
        return true
    }

    /// Returns a truthful user-facing status notice for non-confirmed Send states, or `nil` when
    /// the Send is fully synced with the server.
    public static func statusNotice(for send: SendSummary) -> String? {
        switch send.publicationState {
        case .published:
            return nil
        case .publishUncertain:
            return "Waiting for server confirmation. Sync to verify publication status before sharing."
        }
    }

    // MARK: - Private Helpers

    private func upsertSend(_ send: SendSummary) {
        if let index = sends.firstIndex(where: { $0.id == send.id }) {
            sends[index] = send
        } else {
            sends.append(send)
        }
        sends.sort { $0.revisionDate > $1.revisionDate }
    }

    private func reconcileSelectedDetailWithSummaries() {
        guard let current = selectedDetail else { return }
        guard let matching = sends.first(where: { $0.id == current.id }) else {
            hideAllSecrets()
            selectedDetail = nil
            return
        }
        if matching.revisionDate != current.summary.revisionDate {
            hideAllSecrets()
        }
        selectedDetail = SendDetailView(
            summary: matching,
            fileSize: current.fileSize,
            textLength: matching.hasText ? current.textLength : nil
        )
    }

    private static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
