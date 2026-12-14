import Foundation

/// Kind of pending outbound mutation stored in the local outbox.
public enum OutboxOpType: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case create
    case update
    case delete
    case trash
    case restore
    case archive
    case unarchive
    case updateCollections
    case removePassword
}

/// Entity kind targeted by an outbox mutation.
public enum OutboxEntityType: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case cipher
    case folder
    case send
}

/// Non-secret payload stored in `outbox.payload_json` for `.updateCollections` commands.
public struct OutboxCollectionsPayload: Codable, Sendable, Equatable {
    public let collectionIDs: [String]

    public init(collectionIDs: [String]) {
        self.collectionIDs = collectionIDs
    }

    public func encodedJSON() throws -> String {
        let data = try BitwardenJSON.encoder().encode(self)
        return String(decoding: data, as: UTF8.self)
    }

    public static func decode(from json: String) throws -> OutboxCollectionsPayload {
        try BitwardenJSON.decoder().decode(OutboxCollectionsPayload.self, from: Data(json.utf8))
    }
}

/// Authoritative publication and remote delivery state for a `PlaintextSend`.
public enum SendPublicationState: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    /// Confirmed by the server with a usable server-issued `accessID` and no pending local mutation.
    case published
    /// Saved as a local draft; queued to publish when online. No share link exists yet.
    case draftPendingPublish
    /// Publication was attempted but the server outcome could not be confirmed.
    /// Must be reconciled against a clean server listing before another creation attempt.
    case publishUncertain
    /// Publication failed or was rejected by the server and requires user attention.
    case publishFailed
    /// Confirmed on the server, with local edits or password removal queued for server confirmation.
    /// Remote recipients may still see the previously confirmed version until synced.
    case updatePending
    /// Confirmed on the server, but a queued modification or password removal failed or conflicted.
    case updateFailed
    /// Confirmed on the server, with revocation (deletion) queued for server confirmation.
    /// The existing link may still work until the server confirms deletion.
    case revocationPending
    /// Confirmed on the server, but revocation failed or conflicted and requires user attention.
    /// The existing link may still work.
    case revocationFailed

    /// Whether the Send has a server-confirmed `accessID` (it was published on the server).
    public var isServerConfirmed: Bool {
        switch self {
        case .published, .updatePending, .updateFailed, .revocationPending, .revocationFailed:
            return true
        case .draftPendingPublish, .publishUncertain, .publishFailed:
            return false
        }
    }

    /// Whether sharing / copying the link is permitted for this publication state.
    /// Drafts, uncertain/failed creates, and Sends pending or failed revocation never expose a share link.
    public var allowsSharing: Bool {
        switch self {
        case .published, .updatePending, .updateFailed:
            return true
        case .draftPendingPublish, .publishUncertain, .publishFailed, .revocationPending, .revocationFailed:
            return false
        }
    }

    /// Whether any local delivery intent is still unresolved on the server.
    public var hasPendingDelivery: Bool {
        self != .published
    }

    /// Whether this Send requires user attention due to uncertainty, conflict, or rejection.
    public var needsAttention: Bool {
        switch self {
        case .publishUncertain, .publishFailed, .updateFailed, .revocationFailed:
            return true
        case .published, .draftPendingPublish, .updatePending, .revocationPending:
            return false
        }
    }
}

/// Durable receipt returned strictly after a single-transaction Send local commit succeeds.
/// Binds the committed Send cache generation, entity ID, outbox row ID (when queued),
/// and resulting publication state so callers can verify and reload committed state.
public struct SendLocalCommitReceipt: Codable, Sendable, Equatable, Hashable {
    public let accountID: String
    public let sendID: String
    public let cacheGeneration: Int64
    public let outboxRowID: Int64?
    public let publicationState: SendPublicationState
    public let pendingIssue: OutboxIssue?

    public init(
        accountID: String,
        sendID: String,
        cacheGeneration: Int64,
        outboxRowID: Int64? = nil,
        publicationState: SendPublicationState,
        pendingIssue: OutboxIssue? = nil
    ) {
        self.accountID = accountID
        self.sendID = sendID
        self.cacheGeneration = cacheGeneration
        self.outboxRowID = outboxRowID
        self.publicationState = publicationState
        self.pendingIssue = pendingIssue
    }
}

/// Result of uniquely matching a parked `.send` `.unconfirmedCreate` outbox row against
/// a clean remote Send listing.
public struct SendUnconfirmedCreateReconciliation: Sendable, Equatable {
    public let expectedOutboxRow: OutboxRow
    public let serverSend: SendResponse

    public init(expectedOutboxRow: OutboxRow, serverSend: SendResponse) {
        self.expectedOutboxRow = expectedOutboxRow
        self.serverSend = serverSend
    }
}

/// Encrypted payload stored in `outbox.payload_json` for offline text Send `.create`/`.update` commands.
/// Carries strictly ciphertext `SendRequest` fields (never plaintext).
public struct OutboxSendPayload: Codable, Sendable, Equatable {
    public let request: SendRequest

    public init(request: SendRequest) {
        self.request = request
    }

    public func encodedJSON() throws -> String {
        let data = try BitwardenJSON.encoder(sortedKeys: true).encode(self)
        return String(decoding: data, as: UTF8.self)
    }

    public static func decode(from json: String) throws -> OutboxSendPayload {
        try BitwardenJSON.decoder().decode(OutboxSendPayload.self, from: Data(json.utf8))
    }

    /// Returns `true` when `candidate` is an authoritative server echo of this `.create` request
    /// based on exact ciphertext equality and non-secret Send metadata.
    /// Password strings are compared by presence only because servers re-hash password verifiers.
    public func matchesForCreateReconciliation(_ candidate: SendResponse) -> Bool {
        let trimmedAccessID = candidate.accessId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedAccessID.isEmpty else { return false }

        let requestHasPassword = !(request.password?.isEmpty ?? true)
        let candidateHasPassword = !(candidate.password?.isEmpty ?? true)

        return candidate.type == request.type
            && candidate.key == request.key
            && candidate.name == request.name
            && candidate.notes == request.notes
            && candidate.text == request.text
            && candidateHasPassword == requestHasPassword
            && candidate.disabled == request.disabled
            && (candidate.hideEmail ?? false) == request.hideEmail
            && candidate.maxAccessCount == request.maxAccessCount
    }
}

/// Diagnostic issue state attached to a paused or conflicted outbox mutation.
public enum OutboxIssue: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case updateConflict
    case deleteConflict
    case unconfirmedCreate
    case accountKeyChanged
    case validationRejected
}

/// Unsaved outbound mutation queued for persistence in the `outbox` table.
public struct OutboxDraft: Codable, Sendable, Equatable {
    public let accountID: String
    public let opType: OutboxOpType
    public let entityType: OutboxEntityType
    public let entityID: String
    public let payloadJSON: String
    public let lastKnownRevisionDate: String?
    /// Encrypted `OutboxCipherPayload` JSON of the last synced server revision captured before
    /// the first offline update, enabling deterministic field-level 3-way merge on sync conflict.
    public let basePayloadJSON: String?
    public let issue: OutboxIssue?

    public init(
        accountID: String,
        opType: OutboxOpType,
        entityType: OutboxEntityType,
        entityID: String,
        payloadJSON: String,
        lastKnownRevisionDate: String? = nil,
        basePayloadJSON: String? = nil,
        issue: OutboxIssue? = nil
    ) {
        self.accountID = accountID
        self.opType = opType
        self.entityType = entityType
        self.entityID = entityID
        self.payloadJSON = payloadJSON
        self.lastKnownRevisionDate = lastKnownRevisionDate
        self.basePayloadJSON = basePayloadJSON
        self.issue = issue
    }
}

/// Persisted row in the `outbox` table.
public struct OutboxRow: Identifiable, Codable, Sendable, Equatable {
    public let id: Int64
    public let accountID: String
    public let opType: OutboxOpType
    public let entityType: OutboxEntityType
    public let entityID: String
    public let payloadJSON: String
    public let lastKnownRevisionDate: String?
    /// Encrypted `OutboxCipherPayload` JSON of the common-ancestor server revision, when captured.
    public let basePayloadJSON: String?
    public let issue: OutboxIssue?
    public let createdAt: Date?

    public init(
        id: Int64,
        accountID: String,
        opType: OutboxOpType,
        entityType: OutboxEntityType,
        entityID: String,
        payloadJSON: String,
        lastKnownRevisionDate: String? = nil,
        basePayloadJSON: String? = nil,
        issue: OutboxIssue? = nil,
        createdAt: Date? = nil
    ) {
        self.id = id
        self.accountID = accountID
        self.opType = opType
        self.entityType = entityType
        self.entityID = entityID
        self.payloadJSON = payloadJSON
        self.lastKnownRevisionDate = lastKnownRevisionDate
        self.basePayloadJSON = basePayloadJSON
        self.issue = issue
        self.createdAt = createdAt
    }
}

/// Structured cipher outbox payload wrapping the canonical `CipherPayload` plus
/// top-level encrypted metadata — zero duplicated cipher field structs.
public struct OutboxCipherPayload: Codable, Sendable, Equatable {
    public var type: CipherType
    public var name: EncString
    public var notes: EncString?
    public var folderId: String?
    public var organizationId: String?
    public var favorite: Bool
    public var reprompt: Int
    public var key: EncString?
    public var payload: CipherPayload
    /// Lifecycle axes captured on the pre-head ancestor (`base_payload_json`) so later local
    /// trash/archive commands do not trigger false conflicts against the remote item (R17).
    public var deletedDate: String?
    public var archivedDate: String?

    public init(
        type: CipherType,
        name: EncString,
        notes: EncString? = nil,
        folderId: String? = nil,
        organizationId: String? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        key: EncString? = nil,
        payload: CipherPayload = CipherPayload(),
        deletedDate: String? = nil,
        archivedDate: String? = nil
    ) {
        self.type = type
        self.name = name
        self.notes = notes
        self.folderId = folderId
        self.organizationId = organizationId
        self.favorite = favorite
        self.reprompt = reprompt
        self.key = key
        self.payload = payload
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
    }

    /// Encodes the outbox cipher payload as deterministic canonical JSON.
    public func encodedJSON() throws -> String {
        let data = try BitwardenJSON.encoder(sortedKeys: true).encode(self)
        guard let json = String(data: data, encoding: .utf8) else {
            throw EncodingError.invalidValue(
                self,
                EncodingError.Context(codingPath: [], debugDescription: "Encoded OutboxCipherPayload is not valid UTF-8")
            )
        }
        return json
    }

    /// Decodes an `OutboxCipherPayload` from persisted `payloadJSON`.
    public static func decode(from json: String) throws -> OutboxCipherPayload {
        try BitwardenJSON.decoder().decode(OutboxCipherPayload.self, from: Data(json.utf8))
    }

    /// Builds a wire `CipherRequest` directly from this outbox payload.
    public func toCipherRequest(
        lastKnownRevision: RevisionTimestamp? = nil,
        encryptedFor: String? = nil
    ) -> CipherRequest {
        CipherRequest(
            type: type,
            name: name,
            notes: notes,
            folderId: folderId,
            organizationId: organizationId,
            favorite: favorite,
            reprompt: reprompt,
            key: key,
            payload: payload,
            lastKnownRevision: lastKnownRevision,
            encryptedFor: encryptedFor
        )
    }

    /// Returns a copy whose nested `CipherPayload` is normalized for non-idempotent create reconciliation.
    public func normalizedForCreateConfirmation() -> OutboxCipherPayload {
        OutboxCipherPayload(
            type: type,
            name: name,
            notes: notes,
            folderId: folderId,
            organizationId: organizationId,
            favorite: favorite,
            reprompt: reprompt,
            key: key,
            payload: payload.normalizedForCreateConfirmation()
        )
    }
}

/// Structured folder outbox payload.
public struct OutboxFolderPayload: Codable, Sendable, Equatable {
    public var name: EncString

    public init(name: EncString) {
        self.name = name
    }

    public func encodedJSON() throws -> String {
        let data = try BitwardenJSON.encoder(sortedKeys: true).encode(self)
        guard let json = String(data: data, encoding: .utf8) else {
            throw EncodingError.invalidValue(
                self,
                EncodingError.Context(codingPath: [], debugDescription: "Encoded OutboxFolderPayload is not valid UTF-8")
            )
        }
        return json
    }

    public static func decode(from json: String) throws -> OutboxFolderPayload {
        try BitwardenJSON.decoder().decode(OutboxFolderPayload.self, from: Data(json.utf8))
    }

    public func toFolderRequest() -> FolderRequest {
        FolderRequest(name: name)
    }
}
