import Foundation

/// A short-lived preview for one account. Contains no authentication material.
public struct ServerRelocationPreview: Sendable, Equatable, Identifiable {
    public let id: UUID
    public let accountID: String
    public let sourceURL: String
    public let destinationURL: String
    public let identityURL: String
    public let apiURL: String
    public let otherAccountsOnSource: Int
    public let queuedChanges: Int
    public let blockedChanges: Int
    public let stagedEvents: Int
    public let unfinishedImports: Int
    public let pendingUploads: Int

    public var canRelocate: Bool {
        blockedChanges == 0 && stagedEvents == 0 && unfinishedImports == 0 && pendingUploads == 0
    }

    public init(id: UUID = UUID(), accountID: String, sourceURL: String, destinationURL: String,
                identityURL: String, apiURL: String, otherAccountsOnSource: Int, queuedChanges: Int,
                blockedChanges: Int, stagedEvents: Int, unfinishedImports: Int, pendingUploads: Int) {
        self.id = id
        self.accountID = accountID
        self.sourceURL = sourceURL
        self.destinationURL = destinationURL
        self.identityURL = identityURL
        self.apiURL = apiURL
        self.otherAccountsOnSource = otherAccountsOnSource
        self.queuedChanges = queuedChanges
        self.blockedChanges = blockedChanges
        self.stagedEvents = stagedEvents
        self.unfinishedImports = unfinishedImports
        self.pendingUploads = pendingUploads
    }
}

public protocol ServerRelocationServicing: Sendable {
    /// Purely local. No request is made to either server.
    func previewServerRelocation(accountID: String, serverURL: String, identityURL: String?, apiURL: String?) async throws -> ServerRelocationPreview
    /// Explicit approval and a new sign-in to the reviewed destination, including 2FA if required.
    func confirmServerRelocation(_ preview: ServerRelocationPreview, request: LoginRequest) async throws -> LoginOutcome
    func cancelServerRelocation(_ preview: ServerRelocationPreview) async
}
