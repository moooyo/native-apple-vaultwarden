import Foundation
import Observation
import VaultCore
import VaultPrimitives

/// Identifies a revealable/copyable secret field inside `ItemDetailScreen`.
public enum SecretFieldKind: Hashable, Sendable {
    case password
    case totp
    case cardNumber
    case cardCode
    case identitySSN
    case identityPassportNumber
    case identityLicenseNumber
    case sshPrivateKey
    case notes
    case customField(index: Int)
    case passwordHistory(index: Int)

    /// Extracts the underlying secret value from a decrypted `PlaintextCipher`.
    public func extract(from cipher: PlaintextCipher, liveTOTPCode: String? = nil) -> String? {
        switch self {
        case .password:
            return cipher.login?.password
        case .totp:
            return liveTOTPCode ?? cipher.login?.totp
        case .cardNumber:
            return cipher.card?.number
        case .cardCode:
            return cipher.card?.code
        case .identitySSN:
            return cipher.identity?.ssn
        case .identityPassportNumber:
            return cipher.identity?.passportNumber
        case .identityLicenseNumber:
            return cipher.identity?.licenseNumber
        case .sshPrivateKey:
            return cipher.sshKey?.privateKey
        case .notes:
            return cipher.notes
        case .customField(let index):
            guard cipher.fields.indices.contains(index) else { return nil }
            return cipher.fields[index].value
        case .passwordHistory(let index):
            guard cipher.passwordHistory.indices.contains(index) else { return nil }
            return cipher.passwordHistory[index].password
        }
    }
}

/// Single-item JIT detail ViewModel backed directly by `PlaintextCipher` and `VaultStore`.
@MainActor
@Observable
public final class ItemDetailViewModel {
    public let session: VaultSession
    @ObservationIgnored private let store: VaultStore?

    public private(set) var cipherID: String?
    public private(set) var cipher: PlaintextCipher?
    public private(set) var summaryFallback: CipherSummary?
    public private(set) var revealedFields: Set<SecretFieldKind> = []
    public private(set) var currentTOTP: TOTPCodeSnapshot?
    public private(set) var isLoading: Bool = false
    public private(set) var isCloning: Bool = false
    public private(set) var isUploadingAttachment: Bool = false
    public private(set) var isDeletingPasskey: Bool = false
    public private(set) var activeAttachmentID: String?
    public var errorMessage: String?
    public var statusMessage: String?

    @ObservationIgnored
    private var verifiedRepromptPassword: String?

    public var requiresReprompt: Bool {
        (cipher?.reprompt ?? summaryFallback?.reprompt ?? 0) != 0 && verifiedRepromptPassword == nil
    }

    public func consumePendingEditRepromptPassword() -> String? {
        verifiedRepromptPassword
    }

    public init(store: VaultStore) {
        self.store = store
        self.session = store.session
    }

    public init(session: VaultSession) {
        self.store = nil
        self.session = session
    }

    public func load(cipherID: String, repromptPassword: String? = nil) async {
        let switchedItem = (self.cipherID != cipherID)
        if switchedItem {
            self.cipherID = cipherID
            self.cipher = nil
            self.revealedFields.removeAll()
            self.currentTOTP = nil
            self.verifiedRepromptPassword = nil
            self.errorMessage = nil
            self.statusMessage = nil
        }

        isLoading = true
        defer { isLoading = false }

        let effectivePassword = repromptPassword ?? verifiedRepromptPassword
        if let store {
            summaryFallback = store.summary(for: cipherID)
        } else {
            let summaries = (try? await session.allSummaries()) ?? []
            summaryFallback = summaries.first { $0.id == cipherID }
        }

        do {
            let detail = try await session.cipherDetail(id: cipherID, repromptPassword: effectivePassword)
            guard self.cipherID == cipherID else { return }
            if let repromptPassword, !repromptPassword.isEmpty {
                verifiedRepromptPassword = repromptPassword
            }
            self.cipher = detail
            self.errorMessage = nil
            await refreshTOTPIfNeeded()
        } catch VaultCoreError.repromptRequired {
            guard self.cipherID == cipherID else { return }
            self.cipher = nil
            self.errorMessage = nil
        } catch {
            guard self.cipherID == cipherID else { return }
            self.errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    public func clear() {
        cipherID = nil
        cipher = nil
        summaryFallback = nil
        revealedFields.removeAll()
        currentTOTP = nil
        verifiedRepromptPassword = nil
        errorMessage = nil
        statusMessage = nil
    }

    public var revealedValues: [SecretFieldKind: String] {
        var result: [SecretFieldKind: String] = [:]
        for field in revealedFields {
            if let value = secretValue(for: field) {
                result[field] = value
            }
        }
        return result
    }

    public func isRevealed(_ field: SecretFieldKind) -> Bool {
        revealedFields.contains(field)
    }

    public func secretValue(for field: SecretFieldKind) -> String? {
        guard let cipher else { return nil }
        return field.extract(from: cipher, liveTOTPCode: currentTOTP?.code)
    }

    public func revealSecret(_ field: SecretFieldKind, repromptPassword: String? = nil) async throws -> String? {
        if let repromptPassword, !repromptPassword.isEmpty {
            let valid = try await session.verifyMasterPassword(repromptPassword)
            guard valid else { throw VaultCoreError.invalidMasterPassword }
            verifiedRepromptPassword = repromptPassword
            if cipher == nil, let cipherID {
                await load(cipherID: cipherID, repromptPassword: repromptPassword)
            }
        }
        revealedFields.insert(field)
        return secretValue(for: field)
    }

    public func toggleReveal(_ field: SecretFieldKind) {
        if revealedFields.contains(field) {
            revealedFields.remove(field)
        } else {
            revealedFields.insert(field)
        }
    }

    public func hideSecret(_ field: SecretFieldKind) {
        revealedFields.remove(field)
    }

    public func hideAllSecrets() {
        revealedFields.removeAll()
    }

    public func fetchSecretForCopy(_ field: SecretFieldKind, repromptPassword: String? = nil) async throws -> String? {
        if let repromptPassword, !repromptPassword.isEmpty {
            let valid = try await session.verifyMasterPassword(repromptPassword)
            guard valid else { throw VaultCoreError.invalidMasterPassword }
            verifiedRepromptPassword = repromptPassword
            if cipher == nil, let cipherID {
                await load(cipherID: cipherID, repromptPassword: repromptPassword)
            }
        }
        return secretValue(for: field)
    }

    public func loadEditDraft(repromptPassword: String? = nil) async throws -> PlaintextCipher {
        guard let cipherID else { throw VaultCoreError.itemNotFound }
        let password = repromptPassword ?? verifiedRepromptPassword
        let detail = try await session.cipherDetail(id: cipherID, repromptPassword: password)
        if let repromptPassword, !repromptPassword.isEmpty {
            verifiedRepromptPassword = repromptPassword
        }
        self.cipher = detail
        return detail
    }

    public func refreshTOTPIfNeeded(at date: Date = Date()) async {
        guard let cipherID,
              cipher?.type == .login,
              !(cipher?.login?.totp?.isEmpty ?? true) else {
            currentTOTP = nil
            return
        }
        currentTOTP = try? await session.totpCode(cipherID: cipherID, at: date)
    }

    public func recordUse() async {
        guard let cipherID else { return }
        await session.recordItemUse(id: cipherID)
    }

    @discardableResult
    public func cloneCurrentCipher(repromptPassword: String? = nil) async throws -> CipherSummary {
        guard let cipherID else { throw VaultCoreError.itemNotFound }
        isCloning = true
        defer { isCloning = false }
        let cloned = try await session.cloneCipher(
            id: cipherID,
            repromptPassword: repromptPassword ?? verifiedRepromptPassword
        )
        statusMessage = "Item cloned."
        return cloned
    }

    public func uploadAttachment(
        fileURL: URL,
        fileName: String? = nil,
        repromptPassword: String? = nil
    ) async throws {
        guard let cipherID else { throw VaultCoreError.itemNotFound }
        isUploadingAttachment = true
        defer { isUploadingAttachment = false }
        cipher = try await session.uploadAttachment(
            cipherID: cipherID,
            fileURL: fileURL,
            fileName: fileName,
            repromptPassword: repromptPassword ?? verifiedRepromptPassword
        )
        statusMessage = "Attachment uploaded."
    }

    public func downloadAttachment(
        id attachmentID: String,
        repromptPassword: String? = nil
    ) async throws -> DownloadedAttachment {
        guard let cipherID else { throw VaultCoreError.itemNotFound }
        activeAttachmentID = attachmentID
        defer { activeAttachmentID = nil }
        return try await session.downloadAttachment(
            cipherID: cipherID,
            attachmentID: attachmentID,
            repromptPassword: repromptPassword ?? verifiedRepromptPassword
        )
    }

    public func deleteAttachment(
        id attachmentID: String,
        repromptPassword: String? = nil
    ) async throws {
        guard let cipherID else { throw VaultCoreError.itemNotFound }
        activeAttachmentID = attachmentID
        defer { activeAttachmentID = nil }
        cipher = try await session.deleteAttachment(
            cipherID: cipherID,
            attachmentID: attachmentID,
            repromptPassword: repromptPassword ?? verifiedRepromptPassword
        )
        statusMessage = "Attachment deleted."
    }

    public func deletePasskey(
        credentialID: String,
        repromptPassword: String? = nil
    ) async throws {
        guard let cipherID else { throw VaultCoreError.itemNotFound }
        isDeletingPasskey = true
        defer { isDeletingPasskey = false }
        cipher = try await session.deletePasskey(
            cipherID: cipherID,
            credentialID: credentialID,
            repromptPassword: repromptPassword ?? verifiedRepromptPassword
        )
        statusMessage = "Passkey removed."
    }

    /// Masks a card number as `•••• 1234` for unrevealed display.
    public static func maskedCardNumber(_ number: String?) -> String? {
        guard let number, !number.isEmpty else { return nil }
        let digits = number.filter(\.isNumber)
        if digits.count >= 4 {
            return "•••• \(digits.suffix(4))"
        }
        return "••••"
    }
}
