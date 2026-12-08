import Foundation
import Security

public enum SecureRandom {
    /// Generates `count` cryptographically secure random bytes as `Data`.
    public static func bytes(_ count: Int) throws -> Data {
        guard count >= 0 else { throw CryptoError.randomGenerationFailed }
        guard count > 0 else { return Data() }
        var out = Data(count: count)
        let status: OSStatus = out.withUnsafeMutableBytes { ptr in
            guard let base = ptr.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        guard status == errSecSuccess else { throw CryptoError.randomGenerationFailed }
        return out
    }

    /// Generates `count` cryptographically secure random bytes directly into a `SecretBox`.
    public static func secretBox(_ count: Int) throws -> SecretBox {
        guard count >= 0 else { throw CryptoError.randomGenerationFailed }
        var box = SecretBox(count: count)
        guard count > 0 else { return box }
        let status: OSStatus = box.withUnsafeMutableBytes { ptr in
            guard let base = ptr.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        guard status == errSecSuccess else { throw CryptoError.randomGenerationFailed }
        return box
    }
}
