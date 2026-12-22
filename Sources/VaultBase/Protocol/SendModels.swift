import Foundation

/// Bitwarden Send kind (`0` = text, `1` = file).
public enum SendType: Int, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case text = 0
    case file = 1
}

/// Encrypted text body of a Bitwarden Send.
public struct SendTextModel: Codable, Sendable, Equatable {
    public var text: EncString?
    public var hidden: Bool

    public init(text: EncString? = nil, hidden: Bool = false) {
        self.text = text
        self.hidden = hidden
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.text = try container.decodeIfPresent(EncString.self, forKey: .text)
        self.hidden = try container.decodeIfPresent(Bool.self, forKey: .hidden) ?? false
    }
}

/// Encrypted file metadata of a Bitwarden Send.
public struct SendFileModel: Codable, Sendable, Equatable {
    public var id: String?
    public var fileName: EncString?
    public var size: String?
    public var sizeName: String?

    public init(
        id: String? = nil,
        fileName: EncString? = nil,
        size: String? = nil,
        sizeName: String? = nil
    ) {
        self.id = id
        self.fileName = fileName
        self.size = size
        self.sizeName = sizeName
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decodeIfPresent(String.self, forKey: .id)
        self.fileName = try container.decodeIfPresent(EncString.self, forKey: .fileName)
        self.size = try container.decodeLossyString(forKey: .size)
        self.sizeName = try container.decodeIfPresent(String.self, forKey: .sizeName)
    }
}

/// Wire representation of a Bitwarden Send returned by `/api/sync` and `/api/sends`.
public struct SendResponse: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var accessId: String
    public var type: SendType
    public var name: EncString
    public var notes: EncString?
    public var key: EncString
    public var text: SendTextModel?
    public var file: SendFileModel?
    public var maxAccessCount: Int?
    public var accessCount: Int
    public var hasPassword: Bool
    public var disabled: Bool
    public var hideEmail: Bool
    public var revision: RevisionTimestamp
    public var expiration: RevisionTimestamp?
    public var deletion: RevisionTimestamp

    public var revisionDate: Date { revision.date }
    public var expirationDate: Date? { expiration?.date }
    public var deletionDate: Date { deletion.date }

    public init(
        id: String,
        accessId: String,
        type: SendType,
        name: EncString,
        notes: EncString? = nil,
        key: EncString,
        text: SendTextModel? = nil,
        file: SendFileModel? = nil,
        maxAccessCount: Int? = nil,
        accessCount: Int = 0,
        hasPassword: Bool = false,
        disabled: Bool = false,
        hideEmail: Bool = false,
        revisionDate: Date = Date(),
        expirationDate: Date? = nil,
        deletionDate: Date
    ) {
        self.id = id
        self.accessId = accessId
        self.type = type
        self.name = name
        self.notes = notes
        self.key = key
        self.text = text
        self.file = file
        self.maxAccessCount = maxAccessCount
        self.accessCount = accessCount
        self.hasPassword = hasPassword
        self.disabled = disabled
        self.hideEmail = hideEmail
        self.revision = RevisionTimestamp(date: revisionDate)
        self.expiration = expirationDate.map(RevisionTimestamp.init(date:))
        self.deletion = RevisionTimestamp(date: deletionDate)
    }

    enum CodingKeys: String, CodingKey {
        case id
        case accessId
        case type
        case name
        case notes
        case key
        case text
        case file
        case maxAccessCount
        case accessCount
        case password
        case hasPassword
        case disabled
        case hideEmail
        case revision = "revisionDate"
        case expiration = "expirationDate"
        case deletion = "deletionDate"
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(String.self, forKey: .id)
        self.accessId = try c.decode(String.self, forKey: .accessId)
        self.type = try c.decode(SendType.self, forKey: .type)
        self.name = try c.decode(EncString.self, forKey: .name)
        self.notes = try c.decodeIfPresent(EncString.self, forKey: .notes)
        self.key = try c.decode(EncString.self, forKey: .key)
        self.text = try c.decodeIfPresent(SendTextModel.self, forKey: .text)
        self.file = try c.decodeIfPresent(SendFileModel.self, forKey: .file)
        self.maxAccessCount = try c.decodeIfPresent(Int.self, forKey: .maxAccessCount)
        self.accessCount = try c.decodeIfPresent(Int.self, forKey: .accessCount) ?? 0
        let rawHasPassword = try c.decodeIfPresent(Bool.self, forKey: .hasPassword)
        let passwordString = try c.decodeIfPresent(String.self, forKey: .password)
        self.hasPassword = rawHasPassword ?? (passwordString != nil && !(passwordString?.isEmpty ?? true))
        self.disabled = try c.decodeIfPresent(Bool.self, forKey: .disabled) ?? false
        self.hideEmail = try c.decodeIfPresent(Bool.self, forKey: .hideEmail) ?? false
        self.revision = try c.decodeIfPresent(RevisionTimestamp.self, forKey: .revision) ?? RevisionTimestamp(date: Date())
        self.expiration = try c.decodeIfPresent(RevisionTimestamp.self, forKey: .expiration)
        self.deletion = try c.decode(RevisionTimestamp.self, forKey: .deletion)
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(accessId, forKey: .accessId)
        try c.encode(type, forKey: .type)
        try c.encode(name, forKey: .name)
        try c.encodeIfPresent(notes, forKey: .notes)
        try c.encode(key, forKey: .key)
        try c.encodeIfPresent(text, forKey: .text)
        try c.encodeIfPresent(file, forKey: .file)
        try c.encodeIfPresent(maxAccessCount, forKey: .maxAccessCount)
        try c.encode(accessCount, forKey: .accessCount)
        try c.encode(hasPassword, forKey: .hasPassword)
        try c.encode(disabled, forKey: .disabled)
        try c.encode(hideEmail, forKey: .hideEmail)
        try c.encode(revision, forKey: .revision)
        try c.encodeIfPresent(expiration, forKey: .expiration)
        try c.encode(deletion, forKey: .deletion)
    }
}

/// Wire request body for `POST /api/sends`, `PUT /api/sends/{id}`, and `POST /api/sends/file/v2`.
public struct SendRequest: Encodable, Sendable, Equatable {
    public var type: SendType
    public var fileLength: Int?
    public var name: EncString
    public var notes: EncString?
    public var key: EncString
    public var text: SendTextModel?
    public var file: SendFileModel?
    public var maxAccessCount: Int?
    public var expirationDate: RevisionTimestamp?
    public var deletionDate: RevisionTimestamp
    public var password: String?
    public var disabled: Bool
    public var hideEmail: Bool

    public init(
        type: SendType,
        fileLength: Int? = nil,
        name: EncString,
        notes: EncString? = nil,
        key: EncString,
        text: SendTextModel? = nil,
        file: SendFileModel? = nil,
        maxAccessCount: Int? = nil,
        expirationDate: Date? = nil,
        deletionDate: Date,
        password: String? = nil,
        disabled: Bool = false,
        hideEmail: Bool = false
    ) {
        self.type = type
        self.fileLength = fileLength
        self.name = name
        self.notes = notes
        self.key = key
        self.text = text
        self.file = file
        self.maxAccessCount = maxAccessCount
        self.expirationDate = expirationDate.map(RevisionTimestamp.init(date:))
        self.deletionDate = RevisionTimestamp(date: deletionDate)
        self.password = password
        self.disabled = disabled
        self.hideEmail = hideEmail
    }
}

/// Step-1 response from `POST /api/sends/file/v2`.
public struct SendFileUploadResponse: Codable, Sendable, Equatable {
    public let url: URL?
    public let fileUploadType: Int
    public let sendResponse: SendResponse

    public init(url: URL? = nil, fileUploadType: Int, sendResponse: SendResponse) {
        self.url = url
        self.fileUploadType = fileUploadType
        self.sendResponse = sendResponse
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.fileUploadType = try container.decode(Int.self, forKey: .fileUploadType)
        self.sendResponse = try container.decode(SendResponse.self, forKey: .sendResponse)
        if let rawURL = try container.decodeIfPresent(String.self, forKey: .url) {
            let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
            self.url = trimmed.isEmpty ? nil : URL(string: trimmed)
        } else {
            self.url = nil
        }
    }
}

/// Decrypted UI projection of a Bitwarden Send.
public struct SendSummary: Identifiable, Sendable, Equatable, Hashable {
    public let id: String
    public let accessID: String
    public let type: SendType
    public let name: String
    public let notes: String?
    public let text: String?
    public let textHidden: Bool
    public let fileName: String?
    public let fileSizeName: String?
    public let shareURL: String
    public let maxAccessCount: Int?
    public let accessCount: Int
    public let hasPassword: Bool
    public let disabled: Bool
    public let hideEmail: Bool
    public let revisionDate: Date
    public let expirationDate: Date?
    public let deletionDate: Date

    public var isExpired: Bool {
        if let expirationDate, expirationDate <= Date() { return true }
        if deletionDate <= Date() { return true }
        if let maxAccessCount, accessCount >= maxAccessCount { return true }
        return false
    }

    public init(
        id: String,
        accessID: String,
        type: SendType,
        name: String,
        notes: String? = nil,
        text: String? = nil,
        textHidden: Bool = false,
        fileName: String? = nil,
        fileSizeName: String? = nil,
        shareURL: String,
        maxAccessCount: Int? = nil,
        accessCount: Int = 0,
        hasPassword: Bool = false,
        disabled: Bool = false,
        hideEmail: Bool = false,
        revisionDate: Date = Date(),
        expirationDate: Date? = nil,
        deletionDate: Date
    ) {
        self.id = id
        self.accessID = accessID
        self.type = type
        self.name = name
        self.notes = notes
        self.text = text
        self.textHidden = textHidden
        self.fileName = fileName
        self.fileSizeName = fileSizeName
        self.shareURL = shareURL
        self.maxAccessCount = maxAccessCount
        self.accessCount = accessCount
        self.hasPassword = hasPassword
        self.disabled = disabled
        self.hideEmail = hideEmail
        self.revisionDate = revisionDate
        self.expirationDate = expirationDate
        self.deletionDate = deletionDate
    }
}

/// Editable draft used when creating or updating a Bitwarden Send.
public struct SendDraft: Sendable, Equatable {
    public var id: String?
    public var type: SendType
    public var name: String
    public var text: String
    public var textHidden: Bool
    public var fileName: String?
    public var notes: String
    public var deletionDate: Date
    public var expirationDate: Date?
    public var maxAccessCount: Int?
    public var password: String?
    public var disabled: Bool
    public var hideEmail: Bool

    public init(
        id: String? = nil,
        type: SendType = .text,
        name: String = "",
        text: String = "",
        textHidden: Bool = false,
        fileName: String? = nil,
        notes: String = "",
        deletionDate: Date = Date().addingTimeInterval(7 * 86_400),
        expirationDate: Date? = nil,
        maxAccessCount: Int? = nil,
        password: String? = nil,
        disabled: Bool = false,
        hideEmail: Bool = false
    ) {
        self.id = id
        self.type = type
        self.name = name
        self.text = text
        self.textHidden = textHidden
        self.fileName = fileName
        self.notes = notes
        self.deletionDate = deletionDate
        self.expirationDate = expirationDate
        self.maxAccessCount = maxAccessCount
        self.password = password
        self.disabled = disabled
        self.hideEmail = hideEmail
    }
}

// MARK: - Secret-Redacted Descriptions & Mirrors

extension SendRequest: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "SendRequest(type: \(type), hasPassword: \(password != nil), disabled: \(disabled))"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "type": type,
            "key": "<redacted>",
            "password": password == nil ? "nil" : "<redacted>",
            "disabled": disabled,
        ])
    }
}

extension SendSummary: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "SendSummary(id: \(id), type: \(type), hasPassword: \(hasPassword), disabled: \(disabled), shareURL: <redacted>)"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "id": id,
            "type": type,
            "hasPassword": hasPassword,
            "disabled": disabled,
            "text": text == nil ? "nil" : "<redacted>",
            "notes": notes == nil ? "nil" : "<redacted>",
            "shareURL": "<redacted>",
        ])
    }
}

extension SendDraft: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "SendDraft(id: \(id ?? "nil"), type: \(type), hasPassword: \(password != nil), disabled: \(disabled))"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "id": id ?? "nil",
            "type": type,
            "text": "<redacted>",
            "notes": "<redacted>",
            "password": password == nil ? "nil" : "<redacted>",
            "disabled": disabled,
        ])
    }
}
