import Foundation
import Observation
import VaultCore
import VaultPrimitives

/// Live TOTP entry pairing its `CipherSummary` with its current generated `TOTPCodeSnapshot`.
public struct TOTPEntry: Identifiable, Sendable, Equatable, Hashable {
    public var id: String { summary.id }
    public let summary: CipherSummary
    public let snapshot: TOTPCodeSnapshot

    public init(summary: CipherSummary, snapshot: TOTPCodeSnapshot) {
        self.summary = summary
        self.snapshot = snapshot
    }
}

/// Live TOTP Codes workspace ViewModel backed directly by `VaultSession`.
@MainActor
@Observable
public final class CodesViewModel {
    public let session: VaultSession

    public var searchQuery: String = ""
    public private(set) var entries: [TOTPEntry] = []
    public private(set) var isLoading: Bool = false
    public var errorMessage: String?

    public var filteredEntries: [TOTPEntry] {
        let trimmed = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return entries }
        return entries.filter { entry in
            entry.summary.name.lowercased().contains(trimmed)
                || (entry.summary.subtitle?.lowercased().contains(trimmed) ?? false)
                || entry.summary.domains.contains { $0.lowercased().contains(trimmed) }
        }
    }

    public init(session: VaultSession) {
        self.session = session
    }

    public func load(accountID: String = "", at date: Date = Date()) async {
        _ = accountID
        isLoading = true
        defer { isLoading = false }
        do {
            let summaries = try await session.allSummaries()
            let byID = Dictionary(uniqueKeysWithValues: summaries.map { ($0.id, $0) })
            let snapshots = try await session.totpCodes(at: date)
            entries = snapshots.compactMap { snap in
                guard let summary = byID[snap.cipherID] else { return nil }
                return TOTPEntry(summary: summary, snapshot: snap)
            }
            errorMessage = nil
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    public func tick(accountID: String = "", at date: Date = Date()) async {
        _ = accountID
        guard !entries.isEmpty else { return }
        if let summaries = try? await session.allSummaries(),
           let snapshots = try? await session.totpCodes(at: date) {
            let byID = Dictionary(uniqueKeysWithValues: summaries.map { ($0.id, $0) })
            entries = snapshots.compactMap { snap in
                guard let summary = byID[snap.cipherID] else { return nil }
                return TOTPEntry(summary: summary, snapshot: snap)
            }
        }
    }

    public func nextBoundaryDate(after date: Date) -> Date {
        let minPeriod = entries.map(\.snapshot.period).min() ?? 30
        let period = max(1, minPeriod)
        let epoch = Int(date.timeIntervalSince1970)
        let nextEpoch = ((epoch / period) + 1) * period
        return Date(timeIntervalSince1970: TimeInterval(nextEpoch))
    }

    public func clear() {
        entries = []
        errorMessage = nil
    }
}
