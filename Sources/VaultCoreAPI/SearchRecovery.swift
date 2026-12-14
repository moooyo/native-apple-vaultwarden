import Foundation

/// Availability of the derived index, independent of network sync and delivery.
public enum SearchIndexStatus: Sendable, Equatable {
    case ready
    /// Rows examined or materialized in this pass. Zero total means preparing.
    case rebuilding(completed: Int, total: Int)
    /// Direct browse is still available. Retry starts a new local rebuild.
    case unavailable
}

public struct InteractiveSummaryPage: Sendable, Equatable {
    public let page: SummaryPageResponse
    public let status: SearchIndexStatus

    public init(page: SummaryPageResponse, status: SearchIndexStatus) {
        self.page = page
        self.status = status
    }
}

/// Foreground vault list only. Other consumers must not mistake a degraded
/// browse page or a deferred search for complete indexed results.
public protocol SearchRecoveryServicing: Sendable {
    func interactiveVaultOverview(accountID: String) async throws -> VaultOverview
    /// While not ready, browse is ordered by newest modification then ID. A
    /// nonblank query returns no rows and must be presented as deferred, not empty.
    func interactiveSummaries(accountID: String, request: SummaryQueryRequest) async throws -> InteractiveSummaryPage
    func searchIndexStatus(accountID: String) async throws -> SearchIndexStatus
    func retrySearchIndex(accountID: String) async throws
}
