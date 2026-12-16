import Foundation
import Observation
import VaultBase
import VaultCore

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

    public func extract(from cipher: PlaintextCipher, liveTOTPCode: String? = nil) -> String? {
        switch self {
        case .password: return cipher.login?.password
        case .totp: return liveTOTPCode ?? cipher.login?.totp
        case .cardNumber: return cipher.card?.number
        case .cardCode: return cipher.card?.code
        case .identitySSN: return cipher.identity?.ssn
        case .identityPassportNumber: return cipher.identity?.passportNumber
        case .identityLicenseNumber: return cipher.identity?.licenseNumber
        case .sshPrivateKey: return cipher.sshKey?.privateKey
        case .notes: return cipher.notes
        case .customField(let index):
            guard cipher.fields.indices.contains(index) else { return nil }
            return cipher.fields[index].value
        case .passwordHistory(let index):
            guard cipher.passwordHistory.indices.contains(index) else { return nil }
            return cipher.passwordHistory[index].password
        }
    }
}

/// Single-item JIT detail ViewModel backed directly by `VaultStore` and `VaultEngine`.
///
/// Security invariant: `clearSecretsOnBackground()` wipes `cipher`, `verifiedRepromptPassword`,
/// `revealedFields`, and `currentTOTP` immediately when the scene leaves `.active`.
@MainActor
@Observable
public final class ItemDetailViewModel {
    public let store: VaultStore
    public var engine: VaultEngine { store.engine }

    public private(set) var cipherID: String?
    public private(set) var cipher: PlaintextCipher?
    public private(set) var itemIndex: VaultItemIndex?
    public private(set) var revealedFields: Set<SecretFieldKind> = []
    public private(set) var currentTOTP: TOTPCodeSnapshot?
    public private(set) var isLoading: Bool = false
    public private(set) var isUploadingAttachment: Bool = false
    public private(set) var isDeletingPasskey: Bool = false
    public private(set) var activeAttachmentID: String?
    public var errorMessage: String?

    @ObservationIgnored
    private var verifiedRepromptPassword: String?

    public var requiresReprompt: Bool {
        (cipher?.reprompt ?? itemIndex?.reprompt ?? 0) != 0 && verifiedRepromptPassword == nil
    }

    public func currentVerifiedRepromptPassword() -> String? {
        verifiedRepromptPassword
    }

    public init(store: VaultStore) {
        self.store = store
    }

    public func load(cipherID: String, repromptPassword: String? = nil) async {
        let switched = (self.cipherID != cipherID)
        if switched {
            self.cipherID = cipherID
            self.cipher = nil
            self.revealedFields.removeAll()
            self.currentTOTP = nil
            self.verifiedRepromptPassword = nil
            self.errorMessage = nil
        }

        isLoading = true
        defer { isLoading = false }

        let effectivePassword = repromptPassword ?? verifiedRepromptPassword
        itemIndex = store.item(for: cipherID)

        do {
            let detail = try await engine.cipherDetail(id: cipherID, repromptPassword: effectivePassword)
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
            self.errorMessage = VaultFeedbackFormatter.message(for: error)
        }
    }

    /// Wipes all decrypted plaintext secrets & verified master password from RAM when backgrounded.
    public func clearSecretsOnBackground() {
        cipher = nil
        revealedFields.removeAll()
        currentTOTP = nil
        verifiedRepromptPassword = nil
    }

    public func clear() {
        cipherID = nil
        itemIndex = nil
        clearSecretsOnBackground()
        errorMessage = nil
    }

    public func isRevealed(_ field: SecretFieldKind) -> Bool {
        revealedFields.contains(field)
    }

    public func toggleReveal(_ field: SecretFieldKind) {
        if revealedFields.contains(field) {
            revealedFields.remove(field)
        } else {
            revealedFields.insert(field)
        }
    }

    public func reveal(_ field: SecretFieldKind) {
        revealedFields.insert(field)
    }

    public func hideSecret(_ field: SecretFieldKind) {
        revealedFields.remove(field)
    }

    public func hideAllSecrets() {
        revealedFields.removeAll()
    }

    public func recordUse() async {
        guard let cipherID else { return }
        await engine.recordItemUse(cipherID: cipherID)
    }

    public func cloneCurrentCipher(repromptPassword: String? = nil) async throws -> PlaintextCipher {
        guard let cipherID else { throw VaultCoreError.itemNotFound }
        let cloned = try await engine.cloneCipher(
            id: cipherID,
            repromptPassword: repromptPassword ?? verifiedRepromptPassword
        )
        await store.refreshProjections()
        return cloned
    }

    public func secretValue(for field: SecretFieldKind) -> String? {
        guard let cipher else { return nil }
        return field.extract(from: cipher, liveTOTPCode: currentTOTP?.code)
    }

    public func refreshTOTPIfNeeded(at date: Date = Date()) async {
        guard let cipherID,
              cipher?.type == .login,
              !(cipher?.login?.totp?.isEmpty ?? true) else {
            currentTOTP = nil
            return
        }
        currentTOTP = try? await engine.totpCode(
            cipherID: cipherID,
            at: date,
            repromptPassword: verifiedRepromptPassword
        )
    }

    public func uploadAttachment(fileURL: URL, fileName: String? = nil, repromptPassword: String? = nil) async throws {
        guard let cipherID else { throw VaultCoreError.itemNotFound }
        isUploadingAttachment = true
        defer { isUploadingAttachment = false }
        cipher = try await engine.uploadAttachment(
            cipherID: cipherID,
            fileURL: fileURL,
            fileName: fileName,
            repromptPassword: repromptPassword ?? verifiedRepromptPassword
        )
        await store.refreshProjections()
        store.toastCoordinator.show(message: String(localized: "Attachment uploaded"))
    }

    public func downloadAttachment(id attachmentID: String, repromptPassword: String? = nil) async throws -> DownloadedAttachment {
        guard let cipherID else { throw VaultCoreError.itemNotFound }
        activeAttachmentID = attachmentID
        defer { activeAttachmentID = nil }
        return try await engine.downloadAttachment(
            cipherID: cipherID,
            attachmentID: attachmentID,
            repromptPassword: repromptPassword ?? verifiedRepromptPassword
        )
    }

    public func deleteAttachment(id attachmentID: String, repromptPassword: String? = nil) async throws {
        guard let cipherID else { throw VaultCoreError.itemNotFound }
        activeAttachmentID = attachmentID
        defer { activeAttachmentID = nil }
        cipher = try await engine.deleteAttachment(
            cipherID: cipherID,
            attachmentID: attachmentID,
            repromptPassword: repromptPassword ?? verifiedRepromptPassword
        )
        await store.refreshProjections()
        store.toastCoordinator.show(message: String(localized: "Attachment deleted"))
    }

    public func deletePasskey(credentialID: String, repromptPassword: String? = nil) async throws {
        guard let cipherID else { throw VaultCoreError.itemNotFound }
        isDeletingPasskey = true
        defer { isDeletingPasskey = false }
        cipher = try await engine.deletePasskey(
            cipherID: cipherID,
            credentialID: credentialID,
            repromptPassword: repromptPassword ?? verifiedRepromptPassword
        )
        await store.refreshProjections()
        store.toastCoordinator.show(message: String(localized: "Passkey removed"))
    }

    public static func maskedCardNumber(_ number: String?) -> String? {
        guard let number, !number.isEmpty else { return nil }
        let digits = number.filter(\.isNumber)
        return digits.count >= 4 ? "•••• \(digits.suffix(4))" : "••••"
    }
}
