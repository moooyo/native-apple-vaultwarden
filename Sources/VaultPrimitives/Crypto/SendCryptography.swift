import CryptoKit
import Foundation

/// Pure zero-I/O Bitwarden Send key derivation and password-verifier primitives.
public enum SendCryptography {
    /// Derives a 64-byte Bitwarden Send content key via HKDF-SHA256 from a 16-byte Send secret.
    public static func contentKey(secret: Data) throws -> SymmetricCryptoKey {
        guard secret.count == 16 else { throw CryptoError.invalidKeyLength }
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: secret),
            salt: Data("bitwarden-send".utf8),
            info: Data("send".utf8),
            outputByteCount: 64
        )
        var box = SecretBox(count: 64)
        derived.withUnsafeBytes { source in
            box.withUnsafeMutableBytes { destination in
                destination.copyMemory(from: source)
            }
        }
        return try SymmetricCryptoKey(combined: box)
    }

    /// Computes Bitwarden's Send password verifier:
    /// `base64(PBKDF2-HMAC-SHA256(password, salt = secret, iterations = 100_000, length = 32))`.
    public static func passwordVerifier(_ password: String, secret: Data) throws -> String {
        guard secret.count == 16 else { throw CryptoError.invalidKeyLength }
        var passwordBytes = Array(password.utf8)
        defer { passwordBytes.withUnsafeMutableBytes(SecureBytes.erase) }

        var verifier = SecretBox(count: 32)
        try passwordBytes.withUnsafeBytes { pwBuf in
            try secret.withUnsafeBytes { saltBuf in
                try PBKDF2.deriveSHA256(
                    password: pwBuf,
                    salt: saltBuf,
                    iterations: 100_000,
                    into: &verifier
                )
            }
        }
        return verifier.withUnsafeBytes { EncString.encodeBase64String($0) }
    }
}
