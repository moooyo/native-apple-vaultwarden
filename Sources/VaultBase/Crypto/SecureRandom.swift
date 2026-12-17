import Foundation
import Security

public enum SecureRandom {
    /// Fills `buffer` in place with cryptographically secure random bytes.
    public static func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard !buffer.isEmpty else { return }
        guard let base = buffer.baseAddress else { throw CryptoError.randomGenerationFailed }
        guard SecRandomCopyBytes(kSecRandomDefault, buffer.count, base) == errSecSuccess else {
            throw CryptoError.randomGenerationFailed
        }
    }

    /// Generates `count` cryptographically secure random bytes as `Data`.
    public static func bytes(_ count: Int) throws -> Data {
        guard count >= 0 else { throw CryptoError.randomGenerationFailed }
        guard count > 0 else { return Data() }
        var out = Data(count: count)
        try out.withUnsafeMutableBytes(fill)
        return out
    }

    /// Generates `count` cryptographically secure random bytes directly into a `SecretBox`.
    public static func secretBox(_ count: Int) throws -> SecretBox {
        guard count >= 0 else { throw CryptoError.randomGenerationFailed }
        let box = SecretBox(count: count)
        guard count > 0 else { return box }
        try box.withUnsafeMutableBytes(fill)
        return box
    }
}
