import Foundation
import VaultAutoFillEngine
import VaultPrimitives

/// Plaintext input for creating or updating a Bitwarden Send via `VaultKeyring.encryptSend`.
public struct SendDraft: Sendable, Equatable {
    public var type: SendType
    public var name: String
    public var notes: String?
    public var text: String?
    public var textHidden: Bool
    public var fileName: String?
    public var fileLength: Int?
    public var password: String?
    public var authType: Int?
    public var emails: String?
    public var maxAccessCount: Int?
    public var expirationDate: Date?
    public var deletionDate: Date
    public var hideEmail: Bool
    public var disabled: Bool

    public init(
        type: SendType,
        name: String,
        notes: String? = nil,
        text: String? = nil,
        textHidden: Bool = false,
        fileName: String? = nil,
        fileLength: Int? = nil,
        password: String? = nil,
        authType: Int? = nil,
        emails: String? = nil,
        maxAccessCount: Int? = nil,
        expirationDate: Date? = nil,
        deletionDate: Date,
        hideEmail: Bool = false,
        disabled: Bool = false
    ) {
        self.type = type
        self.name = name
        self.notes = notes
        self.text = text
        self.textHidden = textHidden
        self.fileName = fileName
        self.fileLength = fileLength
        self.password = password
        self.authType = authType
        self.emails = emails
        self.maxAccessCount = maxAccessCount
        self.expirationDate = expirationDate
        self.deletionDate = deletionDate
        self.hideEmail = hideEmail
        self.disabled = disabled
    }
}

/// Encrypted Bitwarden Send request paired with its derived content key (for streaming file uploads)
/// and URL-safe share secret fragment.
public struct EncryptedSendResult: Sendable, Equatable {
    public let request: SendRequest
    public let contentKey: SymmetricCryptoKey
    public let shareKeyBase64URL: String

    public init(
        request: SendRequest,
        contentKey: SymmetricCryptoKey,
        shareKeyBase64URL: String
    ) {
        self.request = request
        self.contentKey = contentKey
        self.shareKeyBase64URL = shareKeyBase64URL
    }
}

extension VaultKeyring {
    // MARK: - Bitwarden Send Cryptography

    public func decryptSend(
        accountID: String,
        send: SendResponse,
        vaultBaseURL: URL? = nil
    ) throws -> PlaintextSend {
        let context = try requireContext(for: accountID)

        var secret = try Self.decryptData(send.key, using: context.userKey)
        defer { secret.withUnsafeMutableBytes(SecureBytes.erase) }

        let contentKey: SymmetricCryptoKey
        do {
            contentKey = try SendCryptography.contentKey(secret: secret)
        } catch {
            throw VaultKeyringError.decryptionFailed
        }
        defer { contentKey.erase() }

        let name = try Self.decryptText(send.name, using: contentKey)
        let notes = try send.notes.map { try Self.decryptText($0, using: contentKey) }
        let text = try send.text?.text.map { try Self.decryptText($0, using: contentKey) }
        let fileName = try send.file.map { try Self.decryptText($0.fileName, using: contentKey) }

        let shareURL: String? = vaultBaseURL.map { base in
            let trimmedBase = base.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            return "\(trimmedBase)/#/send/\(send.accessId)/\(Base64URL.encode(secret))"
        }

        return PlaintextSend(
            id: send.id,
            accessID: send.accessId,
            type: send.type,
            name: name,
            notes: notes,
            text: text,
            textHidden: send.text?.hidden ?? false,
            fileID: send.file?.id,
            fileName: fileName,
            fileSize: send.file?.size,
            fileSizeName: send.file?.sizeName,
            hasPassword: !(send.password?.isEmpty ?? true),
            maxAccessCount: send.maxAccessCount,
            accessCount: send.accessCount,
            disabled: send.disabled,
            hideEmail: send.hideEmail ?? false,
            revisionDate: send.revisionDate,
            expirationDate: send.expirationDate,
            deletionDate: send.deletionDate,
            shareURL: shareURL
        )
    }

    public func encryptSend(
        accountID: String,
        draft: SendDraft,
        existingEncryptedKey: EncString? = nil
    ) throws -> EncryptedSendResult {
        let context = try requireContext(for: accountID)

        var secret: Data
        let encryptedKey: EncString
        if let existingEncryptedKey {
            secret = try Self.decryptData(existingEncryptedKey, using: context.userKey)
            guard secret.count == 16 else {
                secret.withUnsafeMutableBytes(SecureBytes.erase)
                throw VaultKeyringError.decryptionFailed
            }
            encryptedKey = existingEncryptedKey
        } else {
            do {
                secret = try SecureRandom.bytes(16)
            } catch {
                throw VaultKeyringError.encryptionFailed
            }
            encryptedKey = try Self.encryptData(secret, using: context.userKey)
        }
        defer { secret.withUnsafeMutableBytes(SecureBytes.erase) }

        let contentKey: SymmetricCryptoKey
        do {
            contentKey = try SendCryptography.contentKey(secret: secret)
        } catch {
            throw VaultKeyringError.encryptionFailed
        }

        do {
            let encName = try Self.encryptText(draft.name, using: contentKey)
            let encNotes = try draft.notes.map { try Self.encryptText($0, using: contentKey) }

            let textModel: SendTextModel?
            let fileModel: SendFileRequest?
            switch draft.type {
            case .text:
                let encText = try draft.text.map { try Self.encryptText($0, using: contentKey) }
                textModel = SendTextModel(text: encText, hidden: draft.textHidden)
                fileModel = nil
            case .file:
                guard let fileName = draft.fileName, !fileName.isEmpty else {
                    throw VaultKeyringError.encryptionFailed
                }
                textModel = nil
                fileModel = SendFileRequest(fileName: try Self.encryptText(fileName, using: contentKey))
            }

            let passwordHash: String?
            if let password = draft.password, !password.isEmpty {
                do {
                    passwordHash = try SendCryptography.passwordVerifier(password, secret: secret)
                } catch {
                    throw VaultKeyringError.encryptionFailed
                }
            } else {
                passwordHash = nil
            }

            let request = SendRequest(
                type: draft.type,
                key: encryptedKey,
                name: encName,
                notes: encNotes,
                text: textModel,
                file: fileModel,
                fileLength: draft.fileLength,
                password: passwordHash,
                authType: draft.authType,
                emails: draft.emails,
                maxAccessCount: draft.maxAccessCount,
                expirationDate: draft.expirationDate,
                deletionDate: draft.deletionDate,
                hideEmail: draft.hideEmail,
                disabled: draft.disabled
            )

            return EncryptedSendResult(
                request: request,
                contentKey: contentKey,
                shareKeyBase64URL: Base64URL.encode(secret)
            )
        } catch {
            contentKey.erase()
            throw error
        }
    }

    // MARK: - Cipher Attachments

    public struct PreparedAttachmentUpload: Sendable {
        public let contentKey: SymmetricCryptoKey
        public let wrappedKey: EncString
        public let encryptedFileName: EncString

        public init(
            contentKey: SymmetricCryptoKey,
            wrappedKey: EncString,
            encryptedFileName: EncString
        ) {
            self.contentKey = contentKey
            self.wrappedKey = wrappedKey
            self.encryptedFileName = encryptedFileName
        }
    }

    public struct ResolvedAttachmentDecryption: Sendable {
        public let contentKey: SymmetricCryptoKey
        public let fileName: String?

        public init(contentKey: SymmetricCryptoKey, fileName: String?) {
            self.contentKey = contentKey
            self.fileName = fileName
        }
    }

    public func prepareAttachmentUpload(
        accountID: String,
        fileName: String,
        encCipherKey: EncString? = nil,
        organizationID: String? = nil
    ) throws -> PreparedAttachmentUpload {
        let context = try requireContext(for: accountID)
        let baseKey = try resolveBaseKey(in: context, organizationID: organizationID)
        let itemKey = try encCipherKey.map { try Self.unwrapSymmetricKey($0, using: baseKey) }
        defer { itemKey?.erase() }
        let effectiveKey = itemKey ?? baseKey

        let attachmentKey: SymmetricCryptoKey
        do {
            attachmentKey = try SymmetricCryptoKey.random()
        } catch {
            throw VaultKeyringError.encryptionFailed
        }

        do {
            let wrappedKey = try Self.wrapSymmetricKey(attachmentKey, using: effectiveKey)
            let encryptedFileName = try Self.encryptText(fileName, using: effectiveKey)
            return PreparedAttachmentUpload(
                contentKey: attachmentKey,
                wrappedKey: wrappedKey,
                encryptedFileName: encryptedFileName
            )
        } catch {
            attachmentKey.erase()
            throw error
        }
    }

    public func resolveAttachmentDecryption(
        accountID: String,
        encAttachmentKey: EncString?,
        encFileName: EncString?,
        encCipherKey: EncString? = nil,
        organizationID: String? = nil
    ) throws -> ResolvedAttachmentDecryption {
        let context = try requireContext(for: accountID)
        let baseKey = try resolveBaseKey(in: context, organizationID: organizationID)
        let itemKey = try encCipherKey.map { try Self.unwrapSymmetricKey($0, using: baseKey) }
        defer { itemKey?.erase() }
        let effectiveKey = itemKey ?? baseKey

        let contentKey: SymmetricCryptoKey
        if let encAttachmentKey {
            contentKey = try Self.unwrapSymmetricKey(encAttachmentKey, using: effectiveKey)
        } else {
            contentKey = effectiveKey.isolatedCopy()
        }

        do {
            let decryptedName = try encFileName.map { try Self.decryptText($0, using: effectiveKey) }
            return ResolvedAttachmentDecryption(contentKey: contentKey, fileName: decryptedName)
        } catch {
            contentKey.erase()
            throw error
        }
    }

    // MARK: - User Key Wrapping (Password/KDF Changes & Device Approval)

    public func wrapUserKey(
        accountID: String,
        using stretchedMasterKey: SymmetricCryptoKey
    ) throws -> EncString {
        let context = try requireContext(for: accountID)
        var rawUserKey: Data
        do {
            rawUserKey = try context.userKey.withLiveCombinedBytes { Data($0) }
        } catch CryptoError.keyErased {
            throw VaultKeyringError.locked
        } catch {
            throw VaultKeyringError.encryptionFailed
        }
        defer { rawUserKey.withUnsafeMutableBytes(SecureBytes.erase) }

        do {
            return try SymmetricCrypto.encrypt(rawUserKey, using: stretchedMasterKey)
        } catch {
            throw VaultKeyringError.encryptionFailed
        }
    }

    public func wrapUserKeyForDeviceApproval(
        accountID: String,
        recipientPublicKeySPKI: Data
    ) throws -> EncString {
        let context = try requireContext(for: accountID)
        var rawUserKey: Data
        do {
            rawUserKey = try context.userKey.withLiveCombinedBytes { Data($0) }
        } catch CryptoError.keyErased {
            throw VaultKeyringError.locked
        } catch {
            throw VaultKeyringError.encryptionFailed
        }
        defer { rawUserKey.withUnsafeMutableBytes(SecureBytes.erase) }

        do {
            return try RSACrypto.encrypt(
                rawUserKey,
                publicKeySPKI: recipientPublicKeySPKI,
                type: .rsa2048_OaepSha1_B64
            )
        } catch {
            throw VaultKeyringError.encryptionFailed
        }
    }
}
