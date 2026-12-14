import Foundation
import VaultPrimitives

/// Only counts and opaque job references cross the review boundary.
public struct ImportReview: Sendable, Equatable {
    public let items: Int
    public let folders: Int
    public let skipped: Int
    public let organizationBindingsRemoved: Int
    public let previouslyCommitted: Int

    public init(items: Int, folders: Int, skipped: Int, organizationBindingsRemoved: Int, previouslyCommitted: Int) {
        self.items = items
        self.folders = folders
        self.skipped = skipped
        self.organizationBindingsRemoved = organizationBindingsRemoved
        self.previouslyCommitted = previouslyCommitted
    }
}

public struct UnfinishedImport: Sendable, Equatable, Identifiable {
    public let id: String
    public let format: TransferImportFormat
    public let remaining: Int
    public let updatedAt: Date

    public init(id: String, format: TransferImportFormat, remaining: Int, updatedAt: Date) {
        self.id = id
        self.format = format
        self.remaining = remaining
        self.updatedAt = updatedAt
    }
}

public protocol ImportReviewServicing: Sendable {
    func reviewImport(accountID: String, data: Data, format: TransferImportFormat, password: String?, destination: String?) async throws -> ImportReview
    func unfinishedImports(accountID: String) async throws -> [UnfinishedImport]
    func forgetImport(accountID: String, jobID: String) async throws
    func importWithProgress(
        accountID: String, data: Data, format: TransferImportFormat, password: String?, destination: String?,
        progress: @escaping @Sendable (Int, Int) async -> Void
    ) async throws -> TransferImportSummary
}
