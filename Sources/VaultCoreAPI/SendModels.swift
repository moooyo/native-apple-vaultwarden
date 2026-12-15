import Foundation
import VaultPrimitives

/// Redacted summary projection of a Bitwarden Send safe to hold in long-lived UI memory.
///
/// Never carries decrypted `text`, `notes`, `accessID`, or `shareURL` secret material.
public struct SendSummary: Identifiable, Codable, Sendable, Equatable, Hashable {
    public let id: String
    public let type: SendType
    public let name: String
    public let fileName: String?
    public let fileSizeName: String?
    public let hasText: Bool
    public let hasNotes: Bool
    public let textHidden: Bool
    public let hasPassword: Bool
    public let maxAccessCount: Int?
    public let accessCount: Int
    public let disabled: Bool
    public let hideEmail: Bool
    public let revisionDate: Date
    public let expirationDate: Date?
    public let deletionDate: Date
    public let publicationState: SendPublicationState
    public let hasConfirmedShareLink: Bool

    public init(
        id: String,
        type: SendType,
        name: String,
        fileName: String? = nil,
        fileSizeName: String? = nil,
        hasText: Bool = false,
        hasNotes: Bool = false,
        textHidden: Bool = false,
        hasPassword: Bool = false,
        maxAccessCount: Int? = nil,
        accessCount: Int = 0,
        disabled: Bool = false,
        hideEmail: Bool = false,
        revisionDate: Date,
        expirationDate: Date? = nil,
        deletionDate: Date,
        publicationState: SendPublicationState = .published,
        hasConfirmedShareLink: Bool = false
    ) {
        self.id = id
        self.type = type
        self.name = name
        self.fileName = fileName
        self.fileSizeName = fileSizeName
        self.hasText = hasText
        self.hasNotes = hasNotes
        self.textHidden = textHidden
        self.hasPassword = hasPassword
        self.maxAccessCount = maxAccessCount
        self.accessCount = accessCount
        self.disabled = disabled
        self.hideEmail = hideEmail
        self.revisionDate = revisionDate
        self.expirationDate = expirationDate
        self.deletionDate = deletionDate
        self.publicationState = publicationState
        self.hasConfirmedShareLink = publicationState.allowsSharing && hasConfirmedShareLink
    }

    /// Projects an internal `PlaintextSend` into a zero-secret `SendSummary`.
    public init(redacting send: PlaintextSend) {
        self.init(
            id: send.id,
            type: send.type,
            name: send.name,
            fileName: send.fileName,
            fileSizeName: send.fileSizeName,
            hasText: !(send.text?.isEmpty ?? true),
            hasNotes: !(send.notes?.isEmpty ?? true),
            textHidden: send.textHidden,
            hasPassword: send.hasPassword,
            maxAccessCount: send.maxAccessCount,
            accessCount: send.accessCount,
            disabled: send.disabled,
            hideEmail: send.hideEmail,
            revisionDate: send.revisionDate,
            expirationDate: send.expirationDate,
            deletionDate: send.deletionDate,
            publicationState: send.publicationState,
            hasConfirmedShareLink: send.hasConfirmedShareLink
        )
    }

    enum CodingKeys: String, CodingKey {
        case id
        case type
        case name
        case fileName
        case fileSizeName
        case hasText
        case hasNotes
        case textHidden
        case hasPassword
        case maxAccessCount
        case accessCount
        case disabled
        case hideEmail
        case revisionDate
        case expirationDate
        case deletionDate
        case publicationState
        case hasConfirmedShareLink
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let id = try container.decode(String.self, forKey: .id)
        let type = try container.decode(SendType.self, forKey: .type)
        let name = try container.decode(String.self, forKey: .name)
        let fileName = try container.decodeIfPresent(String.self, forKey: .fileName)
        let fileSizeName = try container.decodeIfPresent(String.self, forKey: .fileSizeName)
        let hasText = try container.decodeIfPresent(Bool.self, forKey: .hasText) ?? false
        let hasNotes = try container.decodeIfPresent(Bool.self, forKey: .hasNotes) ?? false
        let textHidden = try container.decodeIfPresent(Bool.self, forKey: .textHidden) ?? false
        let hasPassword = try container.decodeIfPresent(Bool.self, forKey: .hasPassword) ?? false
        let maxAccessCount = try container.decodeIfPresent(Int.self, forKey: .maxAccessCount)
        let accessCount = try container.decodeIfPresent(Int.self, forKey: .accessCount) ?? 0
        let disabled = try container.decodeIfPresent(Bool.self, forKey: .disabled) ?? false
        let hideEmail = try container.decodeIfPresent(Bool.self, forKey: .hideEmail) ?? false
        let revisionDate = try container.decode(Date.self, forKey: .revisionDate)
        let expirationDate = try container.decodeIfPresent(Date.self, forKey: .expirationDate)
        let deletionDate = try container.decode(Date.self, forKey: .deletionDate)
        let publicationState = try container.decodeIfPresent(SendPublicationState.self, forKey: .publicationState)
            ?? .published
        let hasConfirmedShareLink = try container.decodeIfPresent(Bool.self, forKey: .hasConfirmedShareLink) ?? false

        self.init(
            id: id,
            type: type,
            name: name,
            fileName: fileName,
            fileSizeName: fileSizeName,
            hasText: hasText,
            hasNotes: hasNotes,
            textHidden: textHidden,
            hasPassword: hasPassword,
            maxAccessCount: maxAccessCount,
            accessCount: accessCount,
            disabled: disabled,
            hideEmail: hideEmail,
            revisionDate: revisionDate,
            expirationDate: expirationDate,
            deletionDate: deletionDate,
            publicationState: publicationState,
            hasConfirmedShareLink: hasConfirmedShareLink
        )
    }
}

/// Secret field identifier for just-in-time Send secret reveal/copy operations.
public enum SendSecretFieldKind: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case shareURL
    case text
    case notes
}

/// Redacted read-only detail projection of a single Bitwarden Send safe for UI state.
public struct SendDetailView: Identifiable, Codable, Sendable, Equatable {
    public let summary: SendSummary
    public let fileSize: String?
    public let textLength: Int?

    public var id: String { summary.id }

    public init(
        summary: SendSummary,
        fileSize: String? = nil,
        textLength: Int? = nil
    ) {
        self.summary = summary
        self.fileSize = fileSize
        self.textLength = textLength
    }

    /// Projects an internal `PlaintextSend` into a zero-secret `SendDetailView`.
    public init(redacting send: PlaintextSend) {
        let summary = SendSummary(redacting: send)
        let resolvedTextLength = (send.text?.isEmpty == false) ? send.text?.count : nil
        self.init(
            summary: summary,
            fileSize: send.fileSize,
            textLength: resolvedTextLength
        )
    }
}

/// Ephemeral just-in-time editable draft loaded strictly while `SendEditorSheet` is open.
public struct SendEditDraft: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let type: SendType
    public var name: String
    public var text: String?
    public var textHidden: Bool
    public var notes: String?
    public let fileName: String?
    public let hasPassword: Bool
    public var deletionDate: Date
    public var expirationDate: Date?
    public var maxAccessCount: Int?
    public var disabled: Bool
    public var hideEmail: Bool

    public init(
        id: String,
        type: SendType,
        name: String,
        text: String? = nil,
        textHidden: Bool = false,
        notes: String? = nil,
        fileName: String? = nil,
        hasPassword: Bool = false,
        deletionDate: Date,
        expirationDate: Date? = nil,
        maxAccessCount: Int? = nil,
        disabled: Bool = false,
        hideEmail: Bool = false
    ) {
        self.id = id
        self.type = type
        self.name = name
        self.text = text
        self.textHidden = textHidden
        self.notes = notes
        self.fileName = fileName
        self.hasPassword = hasPassword
        self.deletionDate = deletionDate
        self.expirationDate = expirationDate
        self.maxAccessCount = maxAccessCount
        self.disabled = disabled
        self.hideEmail = hideEmail
    }

    public init(from send: PlaintextSend) {
        self.init(
            id: send.id,
            type: send.type,
            name: send.name,
            text: send.text,
            textHidden: send.textHidden,
            notes: send.notes,
            fileName: send.fileName,
            hasPassword: send.hasPassword,
            deletionDate: send.deletionDate,
            expirationDate: send.expirationDate,
            maxAccessCount: send.maxAccessCount,
            disabled: send.disabled,
            hideEmail: send.hideEmail
        )
    }
}
