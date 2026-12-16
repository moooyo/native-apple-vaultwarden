import Foundation
import Observation
import VaultCore
import VaultPrimitives

public enum SendFilter: String, Sendable, Equatable, CaseIterable, Hashable {
    case all
    case text
    case file
}

public enum SendSecretFieldKind: Hashable, Sendable {
    case shareURL
    case text
    case notes
}

/// Bitwarden Send workspace ViewModel backed directly by `VaultSession` and `PlaintextSend`.
@MainActor
@Observable
public final class SendWorkspaceViewModel {
    public let session: VaultSession

    public var searchQuery: String = ""
    public var filter: SendFilter = .all

    public private(set) var sends: [SendSummary] = []
    public private(set) var selectedDetail: PlaintextSend?
    public private(set) var revealedFields: Set<SendSecretFieldKind> = []
    public private(set) var isLoading: Bool = false
    public private(set) var isSubmitting: Bool = false
    public var errorMessage: String?
    public var statusMessage: String?

    public var filteredSends: [SendSummary] {
        let trimmed = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return sends.filter { send in
            switch filter {
            case .all: break
            case .text: if send.type != .text { return false }
            case .file: if send.type != .file { return false }
            }
            if trimmed.isEmpty { return true }
            if send.name.lowercased().contains(trimmed) { return true }
            if let fn = send.fileName?.lowercased(), fn.contains(trimmed) { return true }
            return false
        }
    }

    public var revealedSecrets: [SendSecretFieldKind: String] {
        guard let detail = selectedDetail else { return [:] }
        var map: [SendSecretFieldKind: String] = [:]
        for field in revealedFields {
            if let value = secretValue(for: field, in: detail) {
                map[field] = value
            }
        }
        return map
    }

    public init(session: VaultSession) {
        self.session = session
    }

    public func canShare(_ send: SendSummary) -> Bool {
        send.hasShareLink && !send.disabled
    }

    public func load() async {
        isLoading = true
        defer { isLoading = false }
        do {
            sends = try await session.listSends()
            errorMessage = nil
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    public func loadDetail(sendID: String) async {
        if selectedDetail?.id != sendID {
            revealedFields.removeAll()
        }
        do {
            selectedDetail = try await session.sendDetail(id: sendID)
            errorMessage = nil
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    public func revealSecret(sendID: String, field: SendSecretFieldKind) async throws -> String? {
        if selectedDetail?.id != sendID {
            selectedDetail = try await session.sendDetail(id: sendID)
        }
        revealedFields.insert(field)
        return selectedDetail.flatMap { secretValue(for: field, in: $0) }
    }

    public func hideSecret(field: SendSecretFieldKind) {
        revealedFields.remove(field)
    }

    public func hideAllSecrets() {
        revealedFields.removeAll()
    }

    public func fetchSecretForCopy(sendID: String, field: SendSecretFieldKind) async throws -> String? {
        let detail: PlaintextSend
        if let existing = selectedDetail, existing.id == sendID {
            detail = existing
        } else {
            detail = try await session.sendDetail(id: sendID)
        }
        return secretValue(for: field, in: detail)
    }

    public func loadEditDraft(sendID: String) async throws -> PlaintextSend {
        let detail = try await session.sendDetail(id: sendID)
        selectedDetail = detail
        return detail
    }

    @discardableResult
    public func createSend(draft: SendDraftInput, fileURL: URL? = nil) async throws -> SendSummary {
        isSubmitting = true
        defer { isSubmitting = false }
        do {
            let created = try await session.createSend(draft: draft, fileURL: fileURL)
            sends.insert(created, at: 0)
            statusMessage = "Send created."
            errorMessage = nil
            return created
        } catch {
            let mapped = VaultCoreError.map(error)
            errorMessage = mapped.localizedDescription
            throw mapped
        }
    }

    @discardableResult
    public func updateSend(sendID: String, draft: SendDraftInput) async throws -> SendSummary {
        isSubmitting = true
        defer { isSubmitting = false }
        do {
            let updated = try await session.updateSend(id: sendID, draft: draft)
            if let idx = sends.firstIndex(where: { $0.id == sendID }) {
                sends[idx] = updated
            }
            if selectedDetail?.id == sendID {
                selectedDetail = try? await session.sendDetail(id: sendID)
            }
            statusMessage = "Send updated."
            errorMessage = nil
            return updated
        } catch {
            let mapped = VaultCoreError.map(error)
            errorMessage = mapped.localizedDescription
            throw mapped
        }
    }

    @discardableResult
    public func removePassword(sendID: String) async throws -> SendSummary {
        isSubmitting = true
        defer { isSubmitting = false }
        do {
            let updated = try await session.removeSendPassword(id: sendID)
            if let idx = sends.firstIndex(where: { $0.id == sendID }) {
                sends[idx] = updated
            }
            if selectedDetail?.id == sendID {
                selectedDetail = try? await session.sendDetail(id: sendID)
            }
            statusMessage = "Password removed."
            errorMessage = nil
            return updated
        } catch {
            let mapped = VaultCoreError.map(error)
            errorMessage = mapped.localizedDescription
            throw mapped
        }
    }

    public func deleteSend(sendID: String) async throws {
        isSubmitting = true
        defer { isSubmitting = false }
        do {
            try await session.deleteSend(id: sendID)
            sends.removeAll { $0.id == sendID }
            if selectedDetail?.id == sendID {
                selectedDetail = nil
                revealedFields.removeAll()
            }
            statusMessage = "Send deleted."
            errorMessage = nil
        } catch {
            let mapped = VaultCoreError.map(error)
            errorMessage = mapped.localizedDescription
            throw mapped
        }
    }

    public func clear() {
        sends = []
        selectedDetail = nil
        revealedFields.removeAll()
        errorMessage = nil
        statusMessage = nil
    }

    private func secretValue(for field: SendSecretFieldKind, in detail: PlaintextSend) -> String? {
        switch field {
        case .shareURL: return detail.shareURL
        case .text: return detail.text
        case .notes: return detail.notes
        }
    }
}
