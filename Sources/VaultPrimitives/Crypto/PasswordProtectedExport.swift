import Foundation

public enum PasswordProtectedExportError: Error, Equatable, Sendable {
    case emptyPassword
    case unsupportedFormat
    case unsupportedKDF
    case unsupportedIterations
    case exceedsSizeLimit
    case invalidEnvelope
    case authenticationFailed
}

/// Bitwarden password-protected encrypted JSON export supporting both
/// PBKDF2-SHA256 (`kdfType == 0`) and Argon2id (`kdfType == 1`).
public enum PasswordProtectedExport {
    private static let fileSizeLimit = 32 * 1_024 * 1_024

    public static func encrypt(
        _ data: Data,
        password: String,
        kdf: KdfParameters = .pbkdf2(iterations: KDF.recommendedPBKDF2Iterations)
    ) throws -> Data {
        try validatePassword(password)
        try validateExportKdf(kdf)
        guard data.count <= fileSizeLimit / 4 * 3 else {
            throw PasswordProtectedExportError.exceedsSizeLimit
        }

        let salt = try SecureRandom.bytes(16).base64EncodedString()
        let key = try deriveExportKey(password: password, salt: salt, kdf: kdf)
        defer { key.erase() }

        var validation = Data(UUID().uuidString.lowercased().utf8)
        defer { validation.withUnsafeMutableBytes(SecureBytes.erase) }
        let encryptedValidation = try SymmetricCrypto.encrypt(validation, using: key).stringValue
        let encryptedData = try SymmetricCrypto.encrypt(data, using: key).stringValue

        let envelope: Envelope
        switch kdf {
        case .pbkdf2(let iterations):
            envelope = Envelope(
                encrypted: true,
                passwordProtected: true,
                salt: salt,
                kdfType: 0,
                kdfIterations: iterations,
                kdfMemory: nil,
                kdfParallelism: nil,
                validation: encryptedValidation,
                data: encryptedData
            )
        case .argon2id(let iterations, let memoryMiB, let parallelism):
            envelope = Envelope(
                encrypted: true,
                passwordProtected: true,
                salt: salt,
                kdfType: 1,
                kdfIterations: iterations,
                kdfMemory: memoryMiB,
                kdfParallelism: parallelism,
                validation: encryptedValidation,
                data: encryptedData
            )
        }

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        let encoded = try encoder.encode(envelope)
        guard encoded.count <= fileSizeLimit else {
            throw PasswordProtectedExportError.exceedsSizeLimit
        }
        return encoded
    }

    public static func decrypt(_ data: Data, password: String) throws -> Data {
        try validatePassword(password)
        guard data.count <= fileSizeLimit else {
            throw PasswordProtectedExportError.exceedsSizeLimit
        }

        guard let envelope = try? JSONDecoder().decode(Envelope.self, from: data) else {
            throw PasswordProtectedExportError.invalidEnvelope
        }
        guard envelope.encrypted, envelope.passwordProtected == true else {
            throw PasswordProtectedExportError.unsupportedFormat
        }
        guard let kdfType = envelope.kdfType,
              let iterations = envelope.kdfIterations,
              let salt = envelope.salt,
              (16...128).contains(salt.utf8.count),
              let validation = envelope.validation,
              validation.utf8.count <= 256,
              let payload = envelope.data else {
            throw PasswordProtectedExportError.invalidEnvelope
        }

        let kdf: KdfParameters
        switch kdfType {
        case 0:
            guard KDF.pbkdf2IterationBounds.contains(iterations) else {
                throw PasswordProtectedExportError.unsupportedIterations
            }
            kdf = .pbkdf2(iterations: iterations)

        case 1:
            guard let memory = envelope.kdfMemory,
                  let parallelism = envelope.kdfParallelism else {
                throw PasswordProtectedExportError.invalidEnvelope
            }
            guard KDF.argon2IterationsBounds.contains(iterations),
                  KDF.argon2MemoryMiBBounds.contains(memory),
                  KDF.argon2ParallelismBounds.contains(parallelism),
                  iterations * memory <= KDF.maximumArgon2WorkMiBPasses else {
                throw PasswordProtectedExportError.unsupportedIterations
            }
            kdf = .argon2id(iterations: iterations, memoryMiB: memory, parallelism: parallelism)

        default:
            throw PasswordProtectedExportError.unsupportedKDF
        }

        let encryptedValidation = try authenticatedField(validation)
        let encryptedPayload = try authenticatedField(payload)

        // Prevent field-substitution replay where the payload EncString is copied into encKeyValidation_DO_NOT_EDIT.
        guard encryptedValidation != encryptedPayload else {
            throw PasswordProtectedExportError.authenticationFailed
        }

        let key = try deriveExportKey(password: password, salt: salt, kdf: kdf)
        defer { key.erase() }

        guard var check = try? SymmetricCrypto.decrypt(encryptedValidation, using: key) else {
            throw PasswordProtectedExportError.authenticationFailed
        }
        defer { check.withUnsafeMutableBytes(SecureBytes.erase) }

        guard !check.isEmpty,
              let result = try? SymmetricCrypto.decrypt(encryptedPayload, using: key) else {
            throw PasswordProtectedExportError.authenticationFailed
        }
        return result
    }

    // MARK: - Account-Encrypted Bitwarden JSON Helpers (`encrypted: true, passwordProtected: false`)

    /// Returns `true` when `data` decodes as a Bitwarden account-encrypted JSON export
    /// (`encrypted == true` and `passwordProtected != true`).
    public static func isAccountEncryptedExport(_ data: Data) -> Bool {
        guard data.count <= fileSizeLimit,
              let envelope = try? JSONDecoder().decode(Envelope.self, from: data) else {
            return false
        }
        return envelope.encrypted && envelope.passwordProtected != true
    }

    /// Validates a Bitwarden account-encrypted JSON export's `encKeyValidation_DO_NOT_EDIT`
    /// token against the unlocked account's `UserKey`.
    public static func validateAccountEncryptedExport(
        _ data: Data,
        accountKey: SymmetricCryptoKey
    ) throws {
        guard data.count <= fileSizeLimit else {
            throw PasswordProtectedExportError.exceedsSizeLimit
        }
        guard let envelope = try? JSONDecoder().decode(Envelope.self, from: data) else {
            throw PasswordProtectedExportError.invalidEnvelope
        }
        guard envelope.encrypted, envelope.passwordProtected != true else {
            throw PasswordProtectedExportError.unsupportedFormat
        }
        guard let validation = envelope.validation,
              validation.utf8.count <= 256 else {
            throw PasswordProtectedExportError.invalidEnvelope
        }

        let encryptedValidation = try authenticatedField(validation)
        guard var check = try? SymmetricCrypto.decrypt(encryptedValidation, using: accountKey) else {
            throw PasswordProtectedExportError.authenticationFailed
        }
        defer { check.withUnsafeMutableBytes(SecureBytes.erase) }

        guard !check.isEmpty else {
            throw PasswordProtectedExportError.authenticationFailed
        }
    }

    /// Decrypts a single authenticated `EncString` field from an account-encrypted export.
    public static func decryptAccountField(
        _ encStringValue: String,
        using key: SymmetricCryptoKey
    ) throws -> String {
        let field = try authenticatedField(encStringValue)
        guard var plaintextBytes = try? SymmetricCrypto.decrypt(field, using: key) else {
            throw PasswordProtectedExportError.authenticationFailed
        }
        defer { plaintextBytes.withUnsafeMutableBytes(SecureBytes.erase) }

        guard let text = String(data: plaintextBytes, encoding: .utf8) else {
            throw PasswordProtectedExportError.authenticationFailed
        }
        return text
    }

    /// Unwraps a per-item cipher key (`item.key`) encrypted with the account's `UserKey`.
    public static func unwrapAccountCipherKey(
        _ encKeyValue: String,
        using accountKey: SymmetricCryptoKey
    ) throws -> SymmetricCryptoKey {
        let field = try authenticatedField(encKeyValue)
        guard var keyBytes = try? SymmetricCrypto.decrypt(field, using: accountKey) else {
            throw PasswordProtectedExportError.authenticationFailed
        }
        defer { keyBytes.withUnsafeMutableBytes(SecureBytes.erase) }

        guard keyBytes.count == 64,
              let unwrapped = try? SymmetricCryptoKey(combined: keyBytes) else {
            throw PasswordProtectedExportError.authenticationFailed
        }
        return unwrapped
    }

    private static func validatePassword(_ password: String) throws {
        guard !password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw PasswordProtectedExportError.emptyPassword
        }
    }

    private static func validateExportKdf(_ kdf: KdfParameters) throws {
        do {
            try KDF.validate(kdf)
        } catch CryptoError.insufficientKdfParameters, CryptoError.excessiveKdfParameters {
            throw PasswordProtectedExportError.unsupportedIterations
        }
    }

    private static func deriveExportKey(
        password: String,
        salt: String,
        kdf: KdfParameters
    ) throws -> SymmetricCryptoKey {
        let masterKey = try KDF.deriveKey(
            password: password,
            rawSalt: Data(salt.utf8),
            parameters: kdf
        )
        return KeyStretch.stretchMasterKey(masterKey)
    }

    private static func authenticatedField(_ text: String) throws -> EncString {
        guard text.hasPrefix("2."),
              let field = try? EncString(parsing: text),
              field.iv?.count == 16,
              field.mac?.count == 32,
              field.ciphertext.count.isMultiple(of: 16) else {
            throw PasswordProtectedExportError.invalidEnvelope
        }
        return field
    }

    private struct Envelope: Codable {
        let encrypted: Bool
        let passwordProtected: Bool?
        let salt: String?
        let kdfType: Int?
        let kdfIterations: Int?
        let kdfMemory: Int?
        let kdfParallelism: Int?
        let validation: String?
        let data: String?

        enum CodingKeys: String, CodingKey {
            case encrypted, passwordProtected, salt, kdfType, kdfIterations
            case kdfMemory, kdfParallelism, data
            case validation = "encKeyValidation_DO_NOT_EDIT"
        }
    }
}
