import CommonCrypto
import CryptoKit
import Foundation

/// Zero-I/O Bitwarden Send key derivation, password hashing, and payload encryption/decryption.
public enum SendCrypto {
    public static let rawKeyByteCount = 16
    public static let passwordPBKDF2Iterations = 100_000

    /// Generates a fresh 16-byte Send secret key inside an erasable `SecretBox`.
    public static func randomSendKey() throws -> SecretBox {
        try SecureRandom.secretBox(rawKeyByteCount)
    }

    /// Derives the 64-byte AES-256-CBC + HMAC-SHA256 key from a 16-byte Send key via HKDF-SHA256
    /// (`salt = "bitwarden-send"`, `info = "send"`).
    public static func deriveSymmetricKey(from sendKey: SecretBox) throws -> SymmetricCryptoKey {
        try sendKey.withLiveBytes { bytes in
            guard bytes.count == rawKeyByteCount else { throw CryptoError.invalidKeyLength }
            let derived = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: bytes),
                salt: Data("bitwarden-send".utf8),
                info: Data("send".utf8),
                outputByteCount: 64
            )
            var raw = Data(count: 64)
            defer { raw.withUnsafeMutableBytes(SecureBytes.erase) }
            derived.withUnsafeBytes { src in
                raw.withUnsafeMutableBytes { dst in
                    if let s = src.baseAddress, let d = dst.baseAddress {
                        d.copyMemory(from: s, byteCount: 64)
                    }
                }
            }
            return try SymmetricCryptoKey(combined: raw)
        }
    }

    /// Computes Bitwarden's Send access password hash (`PBKDF2-SHA256(password, salt: sendKey, 100_000, 32)` in Base64).
    public static func hashAccessPassword(_ password: String, sendKey: SecretBox) throws -> String {
        let passwordBytes = Array(password.utf8)
        return try sendKey.withLiveBytes { saltBytes in
            guard saltBytes.count == rawKeyByteCount else { throw CryptoError.invalidKeyLength }
            var output = Data(count: 32)
            let status: Int32 = output.withUnsafeMutableBytes { outPtr in
                saltBytes.withUnsafeBytes { saltPtr in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBytes,
                        passwordBytes.count,
                        saltPtr.bindMemory(to: UInt8.self).baseAddress,
                        saltBytes.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        UInt32(passwordPBKDF2Iterations),
                        outPtr.bindMemory(to: UInt8.self).baseAddress,
                        32
                    )
                }
            }
            guard status == kCCSuccess else { throw CryptoError.kdfFailed }
            return output.base64EncodedString()
        }
    }

    /// Formats the canonical Bitwarden Send share URL (`<origin>/#/send/<accessID>/<b64urlKey>`).
    public static func shareURL(serverBaseURL: String, accessID: String, sendKey: SecretBox) throws -> String {
        let encodedKey = try sendKey.withLiveBytes { bytes in
            Base64URL.encode(Data(bytes))
        }
        let trimmedBase = serverBaseURL.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        return "\(trimmedBase)/#/send/\(accessID)/\(encodedKey)"
    }

    /// Unwraps the 16-byte raw Send key from `SendResponse.key` using `userKey`.
    public static func unwrapSendKey(from encryptedKey: EncString, using userKey: SymmetricCryptoKey) throws -> SecretBox {
        let raw = try SymmetricCrypto.decryptToSecretBox(encryptedKey, using: userKey)
        guard raw.count == rawKeyByteCount else {
            raw.erase()
            throw CryptoError.invalidKeyLength
        }
        return raw
    }

    /// Encrypts a `SendDraft` into a wire `SendRequest` along with the Send symmetric key (for optional file encryption).
    public static func encrypt(
        draft: SendDraft,
        existingSendKey: SecretBox? = nil,
        fileLength: Int? = nil,
        using userKey: SymmetricCryptoKey
    ) throws -> (request: SendRequest, sendKey: SecretBox, symmetricKey: SymmetricCryptoKey) {
        let sendKey = try existingSendKey?.isolatedCopy() ?? randomSendKey()
        let symKey = try deriveSymmetricKey(from: sendKey)
        let wrappedKey = try sendKey.withLiveBytes { bytes in
            try SymmetricCrypto.encrypt(bytes, using: userKey)
        }
        let encName = try SymmetricCrypto.encrypt(draft.name, using: symKey)
        let trimmedNotes = draft.notes.trimmingCharacters(in: .whitespacesAndNewlines)
        let encNotes = trimmedNotes.isEmpty ? nil : try SymmetricCrypto.encrypt(trimmedNotes, using: symKey)

        let textModel: SendTextModel?
        let fileModel: SendFileModel?
        switch draft.type {
        case .text:
            textModel = SendTextModel(
                text: try SymmetricCrypto.encrypt(draft.text, using: symKey),
                hidden: draft.textHidden
            )
            fileModel = nil
        case .file:
            textModel = nil
            let name = (draft.fileName?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 } ?? "file"
            fileModel = SendFileModel(fileName: try SymmetricCrypto.encrypt(name, using: symKey))
        }

        let passwordHash: String?
        if let pw = draft.password, !pw.isEmpty {
            passwordHash = try hashAccessPassword(pw, sendKey: sendKey)
        } else {
            passwordHash = nil
        }

        let request = SendRequest(
            type: draft.type,
            fileLength: fileLength,
            name: encName,
            notes: encNotes,
            key: wrappedKey,
            text: textModel,
            file: fileModel,
            maxAccessCount: draft.maxAccessCount,
            expirationDate: draft.expirationDate,
            deletionDate: draft.deletionDate,
            password: passwordHash,
            disabled: draft.disabled,
            hideEmail: draft.hideEmail
        )
        return (request, sendKey, symKey)
    }

    /// Decrypts a wire `SendResponse` into a UI-ready `SendSummary`.
    public static func decrypt(
        _ response: SendResponse,
        serverBaseURL: String,
        using userKey: SymmetricCryptoKey
    ) throws -> SendSummary {
        let sendKey = try unwrapSendKey(from: response.key, using: userKey)
        defer { sendKey.erase() }
        let symKey = try deriveSymmetricKey(from: sendKey)
        defer { symKey.erase() }

        let name = try SymmetricCrypto.decryptString(response.name, using: symKey)
        let notes = try response.notes.map { try SymmetricCrypto.decryptString($0, using: symKey) }
        let text = try response.text?.text.map { try SymmetricCrypto.decryptString($0, using: symKey) }
        let fileName = try response.file?.fileName.map { try SymmetricCrypto.decryptString($0, using: symKey) }
        let url = try shareURL(serverBaseURL: serverBaseURL, accessID: response.accessId, sendKey: sendKey)

        return SendSummary(
            id: response.id,
            accessID: response.accessId,
            type: response.type,
            name: name,
            notes: notes,
            text: text,
            textHidden: response.text?.hidden ?? false,
            fileName: fileName,
            fileSizeName: response.file?.sizeName,
            shareURL: url,
            maxAccessCount: response.maxAccessCount,
            accessCount: response.accessCount,
            hasPassword: response.hasPassword,
            disabled: response.disabled,
            hideEmail: response.hideEmail,
            revisionDate: response.revisionDate,
            expirationDate: response.expirationDate,
            deletionDate: response.deletionDate
        )
    }
}
