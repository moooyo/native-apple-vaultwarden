import Foundation

/// Bitwarden cipher string encryption types (`<type>.<payload>`).
public enum EncryptionType: Int, Sendable, CaseIterable, Codable {
    /// Legacy AES-256-CBC without HMAC (32-byte key).
    case aesCbc256_B64 = 0
    /// Legacy AES-128-CBC with HMAC-SHA256 (16-byte enc key + 16-byte MAC key).
    case aesCbc128_HmacSha256_B64 = 1
    /// Standard AES-256-CBC with HMAC-SHA256 (32-byte enc key + 32-byte MAC key).
    case aesCbc256_HmacSha256_B64 = 2
    /// RSA-2048 OAEP-SHA256.
    case rsa2048_OaepSha256_B64 = 3
    /// RSA-2048 OAEP-SHA1.
    case rsa2048_OaepSha1_B64 = 4
    /// RSA-2048 OAEP-SHA256 with HMAC-SHA256 over ciphertext.
    case rsa2048_OaepSha256_HmacSha256_B64 = 5
    /// RSA-2048 OAEP-SHA1 with HMAC-SHA256 over ciphertext.
    case rsa2048_OaepSha1_HmacSha256_B64 = 6
    /// Bitwarden v2/v3 COSE_Encrypt0 envelope.
    case coseEncrypt0_B64 = 7

    public var isSymmetric: Bool {
        switch self {
        case .aesCbc256_B64, .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64:
            return true
        case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64,
             .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64,
             .coseEncrypt0_B64:
            return false
        }
    }

    public var isRSA: Bool {
        switch self {
        case .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64,
             .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
            return true
        case .aesCbc256_B64, .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64,
             .coseEncrypt0_B64:
            return false
        }
    }

    public var hasHMAC: Bool {
        switch self {
        case .aesCbc128_HmacSha256_B64, .aesCbc256_HmacSha256_B64,
             .rsa2048_OaepSha256_HmacSha256_B64, .rsa2048_OaepSha1_HmacSha256_B64:
            return true
        case .aesCbc256_B64, .rsa2048_OaepSha256_B64, .rsa2048_OaepSha1_B64,
             .coseEncrypt0_B64:
            return false
        }
    }
}
