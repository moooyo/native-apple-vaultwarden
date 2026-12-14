import Foundation

/// One-time, non-sensitive confirmation tied to the assessed login and work revision.
public struct RemovalAssessment: Sendable, Equatable, Identifiable {
    public let id: UUID
    public let accountID: String
    public let queued: Int
    public let staged: Int
    public let unfinishedImports: Int
    public var hasPendingWork: Bool { queued > 0 || staged > 0 || unfinishedImports > 0 }

    public init(accountID: String, queued: Int, staged: Int, unfinishedImports: Int) {
        id = UUID()
        self.accountID = accountID
        self.queued = queued
        self.staged = staged
        self.unfinishedImports = unfinishedImports
    }
}

public protocol AccountRemovalServicing: Sendable {
    func assessRemoval(accountID: String) async throws -> RemovalAssessment
    func removeFromDevice(_ assessment: RemovalAssessment) async throws
}
