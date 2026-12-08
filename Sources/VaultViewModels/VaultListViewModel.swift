import Foundation
import Observation
import VaultCoreAPI
import VaultProtocol

/// Sort order for the summary-first vault list.
public enum VaultSortOrder: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case name
    case modifiedDate
    case type
}

/// Reversible list action tracked by `UndoBannerState`.
public enum UndoActionKind: Equatable, Sendable {
    case trashed(cipherID: String, cipherName: String)
    case restored(cipherID: String, cipherName: String)
    case archived(cipherID: String, cipherName: String)
    case unarchived(cipherID: String, cipherName: String)

    public var cipherID: String {
        switch self {
        case .trashed(let id, _),
             .restored(let id, _),
             .archived(let id, _),
             .unarchived(let id, _):
            return id
        }
    }
}

/// Transient undo banner descriptor presented after reversible item lifecycle changes.
public struct UndoBannerState: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let kind: UndoActionKind
    public let message: String

    public init(id: UUID = UUID(), kind: UndoActionKind, message: String) {
        self.id = id
        self.kind = kind
        self.message = message
    }
}

/// Summary-first vault list ViewModel shared across iOS and macOS.
///
/// Architectural invariant: holds ONLY `[CipherSummary]`, `[FolderSummary]`,
/// `[OrganizationSummary]`, and `[CollectionSummary]` — NEVER `[PlaintextCipher]`.
/// Search is delegated to `core.searchSummaries(...)` so iOS and macOS have identical semantics.
@MainActor
@Observable
public final class VaultListViewModel {
    public private(set) var summaries: [CipherSummary] = []
    public private(set) var folders: [FolderSummary] = []
    public private(set) var organizations: [OrganizationSummary] = []
    public private(set) var collections: [CollectionSummary] = []
    public private(set) var pendingOutboxCount: Int = 0
    public private(set) var outboxIssuesCount: Int = 0

    public var scope: VaultScope = .active
    public var typeFilter: CipherType? {
        didSet {
            if oldValue != typeFilter {
                recomputeDisplayedSummaries()
            }
        }
    }
    public var folderFilter: String? {
        didSet {
            if oldValue != folderFilter {
                recomputeDisplayedSummaries()
            }
        }
    }
    public var favoritesOnly: Bool = false {
        didSet {
            if oldValue != favoritesOnly {
                recomputeDisplayedSummaries()
            }
        }
    }
    public var sortOrder: VaultSortOrder = .name {
        didSet {
            if oldValue != sortOrder {
                recomputeDisplayedSummaries()
            }
        }
    }
    public var searchQuery: String = ""
    public var selectedCipherID: String?
    public private(set) var isLoading: Bool = false
    public var errorMessage: String?
    public private(set) var undoBanner: UndoBannerState?

    private let core: any VaultCoreServicing
    private var rawSummaries: [CipherSummary] = []
    private var isSearchResult: Bool = false
    private var requestID: UInt64 = 0

    public init(core: any VaultCoreServicing) {
        self.core = core
    }

    /// Loads the vault snapshot for `scope` and applies unified `core.searchSummaries(...)`
    /// whenever a non-empty `searchQuery` is active.
    public func load(accountID: String) async {
        requestID &+= 1
        let currentRequestID = requestID
        isLoading = true
        errorMessage = nil

        do {
            let snapshot = try await core.vaultSnapshot(accountID: accountID, scope: scope)
            let trimmedQuery = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            let loadedSummaries: [CipherSummary]
            let fromSearch: Bool

            if !trimmedQuery.isEmpty {
                loadedSummaries = try await core.searchSummaries(
                    accountID: accountID,
                    query: trimmedQuery,
                    scope: scope,
                    typeFilter: typeFilter,
                    folderID: folderFilter
                )
                fromSearch = true
            } else {
                loadedSummaries = snapshot.summaries
                fromSearch = false
            }

            guard currentRequestID == requestID else { return }

            folders = snapshot.folders
            organizations = snapshot.organizations
            collections = snapshot.collections
            pendingOutboxCount = snapshot.pendingOutboxCount
            outboxIssuesCount = snapshot.outboxIssuesCount
            rawSummaries = loadedSummaries
            isSearchResult = fromSearch
            recomputeDisplayedSummaries()
            isLoading = false
        } catch {
            guard currentRequestID == requestID else { return }
            isLoading = false
            errorMessage = error.localizedDescription
        }
    }

    /// Delegates search directly to `core.searchSummaries(...)` with monotonic `requestID` fencing.
    public func search(accountID: String) async {
        requestID &+= 1
        let currentRequestID = requestID
        isLoading = true
        errorMessage = nil

        let trimmedQuery = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            let results = try await core.searchSummaries(
                accountID: accountID,
                query: trimmedQuery,
                scope: scope,
                typeFilter: typeFilter,
                folderID: folderFilter
            )
            guard currentRequestID == requestID else { return }

            rawSummaries = results
            isSearchResult = true
            recomputeDisplayedSummaries()
            isLoading = false
        } catch {
            guard currentRequestID == requestID else { return }
            isLoading = false
            errorMessage = error.localizedDescription
        }
    }

    /// Immediately empties all cached summaries and invalidates any in-flight load/search requests.
    /// Must be called on lock, sign-out, and account switches.
    public func clear() {
        requestID &+= 1
        rawSummaries = []
        summaries = []
        folders = []
        organizations = []
        collections = []
        pendingOutboxCount = 0
        outboxIssuesCount = 0
        selectedCipherID = nil
        undoBanner = nil
        errorMessage = nil
        isLoading = false
        isSearchResult = false
    }

    // MARK: - Folder Mutations

    @discardableResult
    public func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            let error = VaultCoreError.invalidInput("Folder name is required.")
            errorMessage = error.localizedDescription
            throw error
        }
        errorMessage = nil
        do {
            let created = try await core.createFolder(accountID: accountID, name: trimmed)
            await load(accountID: accountID)
            return created
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    @discardableResult
    public func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            let error = VaultCoreError.invalidInput("Folder name is required.")
            errorMessage = error.localizedDescription
            throw error
        }
        errorMessage = nil
        do {
            let renamed = try await core.renameFolder(accountID: accountID, folderID: folderID, name: trimmed)
            await load(accountID: accountID)
            return renamed
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func deleteFolder(accountID: String, folderID: String) async throws {
        errorMessage = nil
        do {
            try await core.deleteFolder(accountID: accountID, folderID: folderID)
            if folderFilter == folderID {
                folderFilter = nil
            }
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    // MARK: - Item Lifecycle Mutations & Undo

    public func archiveCipher(accountID: String, cipherID: String) async throws {
        let name = cipherName(for: cipherID)
        errorMessage = nil
        do {
            try await core.archiveCipher(accountID: accountID, cipherID: cipherID)
            if selectedCipherID == cipherID && scope == .active {
                selectedCipherID = nil
            }
            undoBanner = UndoBannerState(
                kind: .archived(cipherID: cipherID, cipherName: name),
                message: "Archived \"\(name)\""
            )
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func unarchiveCipher(accountID: String, cipherID: String) async throws {
        let name = cipherName(for: cipherID)
        errorMessage = nil
        do {
            try await core.unarchiveCipher(accountID: accountID, cipherID: cipherID)
            if selectedCipherID == cipherID && scope == .archived {
                selectedCipherID = nil
            }
            undoBanner = UndoBannerState(
                kind: .unarchived(cipherID: cipherID, cipherName: name),
                message: "Unarchived \"\(name)\""
            )
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func trashCipher(accountID: String, cipherID: String) async throws {
        let name = cipherName(for: cipherID)
        errorMessage = nil
        do {
            try await core.trashCipher(accountID: accountID, cipherID: cipherID)
            if selectedCipherID == cipherID && scope != .trashed {
                selectedCipherID = nil
            }
            undoBanner = UndoBannerState(
                kind: .trashed(cipherID: cipherID, cipherName: name),
                message: "Moved \"\(name)\" to Trash"
            )
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func restoreCipher(accountID: String, cipherID: String) async throws {
        let name = cipherName(for: cipherID)
        errorMessage = nil
        do {
            try await core.restoreCipher(accountID: accountID, cipherID: cipherID)
            if selectedCipherID == cipherID && scope == .trashed {
                selectedCipherID = nil
            }
            undoBanner = UndoBannerState(
                kind: .restored(cipherID: cipherID, cipherName: name),
                message: "Restored \"\(name)\""
            )
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        errorMessage = nil
        do {
            try await core.permanentlyDeleteCipher(accountID: accountID, cipherID: cipherID)
            if selectedCipherID == cipherID {
                selectedCipherID = nil
            }
            if undoBanner?.kind.cipherID == cipherID {
                undoBanner = nil
            }
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    @discardableResult
    public func emptyTrash(accountID: String) async throws -> Int {
        errorMessage = nil
        do {
            let deletedCount = try await core.emptyTrash(accountID: accountID)
            if scope == .trashed {
                selectedCipherID = nil
            }
            undoBanner = nil
            await load(accountID: accountID)
            return deletedCount
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Reverses the action described by the active `undoBanner`.
    public func performUndo(accountID: String) async throws {
        guard let banner = undoBanner else { return }
        undoBanner = nil
        errorMessage = nil

        do {
            switch banner.kind {
            case .trashed(let cipherID, _):
                try await core.restoreCipher(accountID: accountID, cipherID: cipherID)
            case .restored(let cipherID, _):
                try await core.trashCipher(accountID: accountID, cipherID: cipherID)
            case .archived(let cipherID, _):
                try await core.unarchiveCipher(accountID: accountID, cipherID: cipherID)
            case .unarchived(let cipherID, _):
                try await core.archiveCipher(accountID: accountID, cipherID: cipherID)
            }
            await load(accountID: accountID)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func dismissUndoBanner() {
        undoBanner = nil
    }

    // MARK: - Private Helpers

    private func cipherName(for cipherID: String) -> String {
        summaries.first(where: { $0.id == cipherID })?.name
            ?? rawSummaries.first(where: { $0.id == cipherID })?.name
            ?? "Item"
    }

    private func recomputeDisplayedSummaries() {
        var filtered = rawSummaries

        if !isSearchResult {
            if let typeFilter {
                filtered = filtered.filter { $0.type == typeFilter }
            }
            if let folderFilter {
                filtered = filtered.filter { $0.folderID == folderFilter }
            }
        }

        if favoritesOnly {
            filtered = filtered.filter(\.favorite)
        }

        switch sortOrder {
        case .name:
            filtered.sort { lhs, rhs in
                let cmp = lhs.name.localizedCaseInsensitiveCompare(rhs.name)
                if cmp != .orderedSame {
                    return cmp == .orderedAscending
                }
                return lhs.id < rhs.id
            }
        case .modifiedDate:
            filtered.sort { lhs, rhs in
                if lhs.revisionDate != rhs.revisionDate {
                    return lhs.revisionDate > rhs.revisionDate
                }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
        case .type:
            filtered.sort { lhs, rhs in
                if lhs.type.rawValue != rhs.type.rawValue {
                    return lhs.type.rawValue < rhs.type.rawValue
                }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
        }

        summaries = filtered
    }
}
