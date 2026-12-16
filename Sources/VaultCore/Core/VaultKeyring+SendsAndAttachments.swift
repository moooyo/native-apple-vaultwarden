import Foundation
import VaultAutoFillEngine
import VaultPrimitives

extension VaultKeyring {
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
        encCipherKey: EncString? = nil
    ) throws -> PreparedAttachmentUpload {
        let context = try requireContext(for: accountID)
        let baseKey = context.userKey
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
        encCipherKey: EncString? = nil
    ) throws -> ResolvedAttachmentDecryption {
        let context = try requireContext(for: accountID)
        let baseKey = context.userKey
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
}
