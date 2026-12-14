import Foundation

/// Deliberately excludes filenames, remote URLs, encrypted requests and local paths.
public struct PendingFileUpload: Identifiable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable { case attachment, fileSend }
    public enum State: String, Codable, Sendable {
        case ready, reserved, verifying, needsReview, unavailable
    }

    public let id: UUID
    public let kind: Kind
    public let state: State
    public let createdAt: Date
    public let byteCount: Int
    public let isActive: Bool
    public let requiresReprompt: Bool

    public init(id: UUID, kind: Kind, state: State, createdAt: Date, byteCount: Int, isActive: Bool, requiresReprompt: Bool = false) {
        self.requiresReprompt = requiresReprompt
        self.id = id
        self.kind = kind
        self.state = state
        self.createdAt = createdAt
        self.byteCount = byteCount
        self.isActive = isActive
    }
}

public protocol FileUploadRecoveryServicing: Sendable {
    func pendingFileUploads(accountID: String) async throws -> [PendingFileUpload]
    /// Retry known-safe work or check the server. Never repeats an ambiguous POST.
    func resumeFileUpload(accountID: String, jobID: UUID, repromptPassword: String?) async throws
    /// Explicit local discard only. Never deletes a remote file or revokes a Send.
    func discardFileUpload(accountID: String, jobID: UUID) async throws
}

/// The encrypted source and job are durable. Direct callers to Sync Status rather
/// than asking them to select the original file and start a duplicate upload.
public struct FileUploadPendingError: LocalizedError, Sendable, Equatable {
    public let jobID: UUID
    public init(jobID: UUID) { self.jobID = jobID }
    public var errorDescription: String? {
        "File saved on this device. Open Sync Status to continue or check the server."
    }
}
