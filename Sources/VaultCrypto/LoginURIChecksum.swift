import CryptoKit
import Foundation

/// Bitwarden's login URI checksum is the Base64-encoded SHA-256 digest of the UTF-8 URI,
/// which callers then encrypt as a separate item field.
public enum LoginURIChecksum {
    public static func encoded(_ uri: String) -> String {
        Data(SHA256.hash(data: Data(uri.utf8))).base64EncodedString()
    }
}
