import Foundation
import Security

public enum SecureRandom {
    /// Fills `span` in place with cryptographically secure random bytes.
    public static func fill(_ span: inout MutableSpan<UInt8>) throws {
        guard !span.isEmpty else { return }
        let status: OSStatus = span.withUnsafeMutableBytes { ptr in
            guard let base = ptr.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, ptr.count, base)
        }
        guard status == errSecSuccess else { throw CryptoError.randomGenerationFailed }
    }

    /// Generates `count` cryptographically secure random bytes into a stack-allocated `InlineArray`.
    public static func inlineBytes<let count: Int>() throws -> InlineArray<count, UInt8> {
        var out = InlineArray<count, UInt8>(repeating: 0)
        var span = out.mutableSpan
        try fill(&span)
        return out
    }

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
        try box.withMutableSpan { span in
            try fill(&span)
        }
        return box
    }
}
