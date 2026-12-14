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

/// Encrypted payload stored in `outbox.payload_json` for offline text Send `.create`/`.update` commands.
/// Carries strictly ciphertext `SendRequest` fields (never plaintext).
public struct OutboxSendPayload: Codable, Sendable, Equatable {
    public let request: SendRequest

    public init(request: SendRequest) {
        self.request = request
    }

    public func encodedJSON() throws -> String {
        let data = try BitwardenJSON.encoder().encode(self)
        return String(decoding: data, as: UTF8.self)
    }

    public static func decode(from json: String) throws -> OutboxSendPayload {
        try BitwardenJSON.decoder().decode(OutboxSendPayload.self, from: Data(json.utf8))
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

    public init(
        type: CipherType,
        name: EncString,
        notes: EncString? = nil,
        folderId: String? = nil,
        organizationId: String? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        key: EncString? = nil,
        payload: CipherPayload = CipherPayload()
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
        lastKnownRevisionDate: Date? = nil,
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
            lastKnownRevisionDate: lastKnownRevisionDate,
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
