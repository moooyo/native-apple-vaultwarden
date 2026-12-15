import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// Paired UI-safe cipher summary and live TOTP snapshot for the Authenticator Codes screen.
public struct TOTPEntry: Identifiable, Sendable, Equatable, Hashable {
    public var id: String { summary.id }
    public let summary: CipherSummary
    public let snapshot: TOTPCodeSnapshot

    public init(summary: CipherSummary, snapshot: TOTPCodeSnapshot) {
        self.summary = summary
        self.snapshot = snapshot
    }
}

/// Live TOTP codes ViewModel supporting search filtering and deterministic `tick(at:)` updates.
@MainActor
@Observable
public final class CodesViewModel {
    public private(set) var entries: [TOTPEntry] = [] {
        didSet {
            recomputeFilteredEntries()
        }
    }
    public var searchQuery: String = "" {
        didSet {
            if oldValue != searchQuery {
                recomputeFilteredEntries()
            }
        }
    }
    public private(set) var filteredEntries: [TOTPEntry] = []
    public private(set) var isLoading: Bool = false
    public var errorMessage: String?
    public private(set) var lastUpdatedAt: Date?

    private func recomputeFilteredEntries() {
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        let next: [TOTPEntry]
        if query.isEmpty {
            next = entries
        } else {
            next = entries.filter { entry in
                entry.summary.name.localizedCaseInsensitiveContains(query)
                    || (entry.summary.subtitle?.localizedCaseInsensitiveContains(query) ?? false)
                    || entry.summary.domains.contains { $0.localizedCaseInsensitiveContains(query) }
            }
        }
        if filteredEntries != next {
            filteredEntries = next
        }
    }

    @ObservationIgnored private let service: any VaultItemServicing
    @ObservationIgnored private var activeAccountID: String?
    @ObservationIgnored private var summariesByID: [String: CipherSummary] = [:]
    @ObservationIgnored private var requestID: UInt64 = 0
    @ObservationIgnored private var eventSubscription: VaultEventSubscription?
    @ObservationIgnored private var eventRefreshTask: Task<Void, Never>?

    public init(core: any VaultItemServicing) {
        self.service = core
    }

    isolated deinit {
        eventSubscription?.cancel()
        eventRefreshTask?.cancel()
    }

    /// Subscribes to `dispatcher` for `accountID` so TOTP codes refresh reactively on
    /// `.vaultContentInvalidated` and clear immediately on lock or sign-out.
    public func observe(accountID: String, via dispatcher: VaultEventDispatcher) {
        eventSubscription?.cancel()
        eventRefreshTask?.cancel()
        eventRefreshTask = nil
        eventSubscription = dispatcher.subscribe(accountID: accountID) { [weak self] event in
            guard let self else { return }
            switch event {
            case .vaultContentInvalidated(let id, _) where id == accountID:
                self.eventRefreshTask?.cancel()
                self.eventRefreshTask = Task { @MainActor [weak self] in
                    await self?.load(accountID: id, at: Date())
                }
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

    /// Loads active TOTP-enabled cipher summaries and generates their live TOTP snapshots at `date`.
    public func load(accountID: String, at date: Date = Date()) async {
        requestID &+= 1
        let currentRequestID = requestID
        activeAccountID = accountID
        isLoading = true
        errorMessage = nil

        do {
            var summaryMap: [String: CipherSummary] = [:]
            var cursor: SummaryPageCursor?
            repeat {
                let page = try await service.querySummaries(
                    accountID: accountID,
                    request: SummaryQueryRequest(
                        scope: .active,
                        codesOnly: true,
                        sortOrder: .name,
                        cursor: cursor,
                        limit: SummaryQueryRequest.maximumPageSize
                    )
                )
                for summary in page.items where summary.hasTOTP {
                    summaryMap[summary.id] = summary
                }
                cursor = page.nextCursor
            } while cursor != nil

            let codes = try await service.activeTOTPCodes(accountID: accountID, at: date)
            guard currentRequestID == requestID else { return }

            summariesByID = summaryMap
            let nextEntries = buildEntries(codes: codes, summariesByID: summaryMap)
            if entries != nextEntries {
                entries = nextEntries
            }
            lastUpdatedAt = date
            isLoading = false
        } catch {
            guard currentRequestID == requestID else { return }
            isLoading = false
            errorMessage = error.localizedDescription
        }
    }

    /// Returns `true` when at least one active entry has crossed a TOTP period boundary since `lastUpdatedAt`.
    public func needsRefresh(at date: Date) -> Bool {
        guard let lastUpdatedAt, !entries.isEmpty else { return true }
        let lastSecond = Int64(floor(lastUpdatedAt.timeIntervalSince1970))
        let currentSecond = Int64(floor(date.timeIntervalSince1970))
        return entries.contains { entry in
            let period = Int64(max(1, entry.snapshot.period))
            return (currentSecond / period) != (lastSecond / period)
        }
    }

    /// Computes the earliest upcoming RFC 6238 period boundary across all loaded entries after `date`.
    public func nextBoundaryDate(after date: Date) -> Date {
        let periods = Set(entries.map { max(1, $0.snapshot.period) })
        let activePeriods = periods.isEmpty ? [30] : Array(periods)
        let nowSeconds = floor(date.timeIntervalSince1970)
        var earliest = Double.greatestFiniteMagnitude
        for period in activePeriods {
            let p = Double(period)
            let nextStep = (floor(nowSeconds / p) + 1) * p
            if nextStep < earliest {
                earliest = nextStep
            }
        }
        return Date(timeIntervalSince1970: earliest)
    }

    /// Deterministically refreshes all TOTP codes for the loaded account at `date`
    /// whenever a TOTP period boundary has been crossed (or an earlier refresh errored).
    public func tick(at date: Date) async {
        guard let accountID = activeAccountID else { return }
        await tick(accountID: accountID, at: date)
    }

    /// Deterministically refreshes all TOTP codes for `accountID` at `date`
    /// whenever a TOTP period boundary has been crossed (or an earlier refresh errored).
    public func tick(accountID: String, at date: Date) async {
        if summariesByID.isEmpty || activeAccountID != accountID {
            await load(accountID: accountID, at: date)
            return
        }

        guard errorMessage != nil || needsRefresh(at: date) else { return }

        requestID &+= 1
        let currentRequestID = requestID
        errorMessage = nil

        do {
            let codes = try await service.activeTOTPCodes(accountID: accountID, at: date)
            guard currentRequestID == requestID else { return }

            let nextEntries = buildEntries(codes: codes, summariesByID: summariesByID)
            if entries != nextEntries {
                entries = nextEntries
            }
            lastUpdatedAt = date
        } catch {
            guard currentRequestID == requestID else { return }
            errorMessage = error.localizedDescription
        }
    }

    /// Clears all cached TOTP entries and invalidates any in-flight refresh.
    public func clear() {
        eventRefreshTask?.cancel()
        eventRefreshTask = nil
        requestID &+= 1
        activeAccountID = nil
        summariesByID = [:]
        entries = []
        lastUpdatedAt = nil
        isLoading = false
        errorMessage = nil
    }

    private func buildEntries(
        codes: [TOTPCodeSnapshot],
        summariesByID: [String: CipherSummary]
    ) -> [TOTPEntry] {
        codes.compactMap { codeSnapshot in
            guard let summary = summariesByID[codeSnapshot.cipherID] else { return nil }
            return TOTPEntry(summary: summary, snapshot: codeSnapshot)
        }
        .sorted { lhs, rhs in
            let cmp = lhs.summary.name.localizedStandardCompare(rhs.summary.name)
            if cmp != .orderedSame {
                return cmp == .orderedAscending
            }
            return lhs.id < rhs.id
        }
    }
}
