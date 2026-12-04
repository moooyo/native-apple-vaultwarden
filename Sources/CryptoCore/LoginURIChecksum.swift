import CryptoKit
import Foundation

/// Bitwarden's login URL checksum is the Base64-encoded SHA-256 digest of the UTF-8 URI,
/// which the caller then encrypts as a separate item field.
package enum LoginURIChecksum {
    package static func encoded(_ uri: String) -> String {
        Data(SHA256.hash(data: Data(uri.utf8))).base64EncodedString()
    }
}
