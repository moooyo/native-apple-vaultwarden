import Foundation
import Observation
import VaultCoreAPI
import VaultProtocol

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
    public private(set) var entries: [TOTPEntry] = []
    public var searchQuery: String = ""
    public private(set) var isLoading: Bool = false
    public var errorMessage: String?
    public private(set) var lastUpdatedAt: Date?

    public var filteredEntries: [TOTPEntry] {
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return entries }
        return entries.filter { entry in
            entry.summary.name.localizedCaseInsensitiveContains(query)
                || (entry.summary.subtitle?.localizedCaseInsensitiveContains(query) ?? false)
                || entry.summary.domains.contains { $0.localizedCaseInsensitiveContains(query) }
        }
    }

    private let core: any VaultCoreServicing
    private var activeAccountID: String?
    private var summariesByID: [String: CipherSummary] = [:]
    private var requestID: UInt64 = 0

    public init(core: any VaultCoreServicing) {
        self.core = core
    }

    /// Loads active TOTP-enabled cipher summaries and generates their live TOTP snapshots at `date`.
    public func load(accountID: String, at date: Date = Date()) async {
        requestID &+= 1
        let currentRequestID = requestID
        activeAccountID = accountID
        isLoading = true
        errorMessage = nil

        do {
            let snapshot = try await core.vaultSnapshot(accountID: accountID, scope: .active)
            let codes = try await core.activeTOTPCodes(accountID: accountID, at: date)
            guard currentRequestID == requestID else { return }

            let summaryMap = Dictionary(
                uniqueKeysWithValues: snapshot.summaries
                    .filter(\.hasTOTP)
                    .map { ($0.id, $0) }
            )
            summariesByID = summaryMap
            entries = buildEntries(codes: codes, summariesByID: summaryMap)
            lastUpdatedAt = date
            isLoading = false
        } catch {
            guard currentRequestID == requestID else { return }
            isLoading = false
            errorMessage = error.localizedDescription
        }
    }

    /// Deterministically refreshes all TOTP codes for the loaded account at `date`.
    public func tick(at date: Date) async {
        guard let accountID = activeAccountID else { return }
        await tick(accountID: accountID, at: date)
    }

    /// Deterministically refreshes all TOTP codes for `accountID` at `date`.
    public func tick(accountID: String, at date: Date) async {
        if summariesByID.isEmpty || activeAccountID != accountID {
            await load(accountID: accountID, at: date)
            return
        }

        requestID &+= 1
        let currentRequestID = requestID
        errorMessage = nil

        do {
            let codes = try await core.activeTOTPCodes(accountID: accountID, at: date)
            guard currentRequestID == requestID else { return }

            entries = buildEntries(codes: codes, summariesByID: summariesByID)
            lastUpdatedAt = date
        } catch {
            guard currentRequestID == requestID else { return }
            errorMessage = error.localizedDescription
        }
    }

    /// Clears all cached TOTP entries and invalidates any in-flight refresh.
    public func clear() {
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
            let cmp = lhs.summary.name.localizedCaseInsensitiveCompare(rhs.summary.name)
            if cmp != .orderedSame {
                return cmp == .orderedAscending
            }
            return lhs.id < rhs.id
        }
    }
}
