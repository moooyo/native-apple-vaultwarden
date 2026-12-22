import CryptoKit
import Foundation

/// A WebAuthn credential private key supporting CryptoKit-native ES256 (P-256)
/// and EdDSA (Ed25519) with standard v0 PKCS#8 DER import/export.
public struct CredentialKey: Sendable {
    private enum Storage: Sendable {
        case es256(P256.Signing.PrivateKey)
        case edDSA(Curve25519.Signing.PrivateKey)
    }

    /// Fixed 16-byte RFC 8410 v1 (version=0) PKCS#8 prefix for a 32-byte Ed25519 private seed.
    private static let ed25519PKCS8v1Prefix: [UInt8] = [
        0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
        0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ]
    /// Fixed 16-byte RFC 8410 v2 (version=1) PKCS#8 prefix when followed by `[1] IMPLICIT BIT STRING` (35B).
    private static let ed25519PKCS8v2Prefix: [UInt8] = [
        0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06,
        0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ]
    private static let ed25519PKCS8v2PubHeader: [UInt8] = [0x81, 0x21, 0x00]

    private let storage: Storage

    public var algorithm: COSEAlgorithm {
        switch storage {
        case .es256: return .es256
        case .edDSA: return .edDSA
        }
    }

    /// The PKCS#8 `PrivateKeyInfo` DER encoding of the private key.
    public var pkcs8Representation: Data {
        switch storage {
        case .es256(let key):
            return key.derRepresentation
        case .edDSA(let key):
            var out = Data(capacity: Self.ed25519PKCS8v1Prefix.count + 32)
            out.append(contentsOf: Self.ed25519PKCS8v1Prefix)
            // Note: CryptoKit's `rawRepresentation` is backed by the key's internal erasable buffer,
            // so it must be read-only (never mutated/erased in place, which would zero the live key).
            key.rawRepresentation.withUnsafeBytes { out.append(contentsOf: $0) }
            return out
        }
    }

    public var cosePublicKey: COSEKey {
        switch storage {
        case .es256(let key): return .es256(publicKey: key.publicKey)
        case .edDSA(let key): return .edDSA(publicKey: key.publicKey)
        }
    }

    public static func generate(algorithm: COSEAlgorithm = .es256) throws -> CredentialKey {
        switch algorithm {
        case .es256: return CredentialKey(storage: .es256(P256.Signing.PrivateKey()))
        case .edDSA: return CredentialKey(storage: .edDSA(Curve25519.Signing.PrivateKey()))
        }
    }

    public init(algorithm: COSEAlgorithm = .es256) throws {
        self = try Self.generate(algorithm: algorithm)
    }

    /// Imports an ES256 (P-256) or EdDSA (Ed25519) credential key from standard PKCS#8 DER bytes.
    public init(pkcs8Representation der: Data) throws {
        if der.count == Self.ed25519PKCS8v1Prefix.count + 32,
           der.prefix(Self.ed25519PKCS8v1Prefix.count).elementsEqual(Self.ed25519PKCS8v1Prefix) {
            var seed = Data(der.dropFirst(Self.ed25519PKCS8v1Prefix.count))
            defer { seed.withUnsafeMutableBytes(SecureBytes.erase) }
            guard let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed) else {
                throw Fido2Error.invalidKey
            }
            self.storage = .edDSA(key)
            return
        }

        if der.count == Self.ed25519PKCS8v2Prefix.count + 32 + Self.ed25519PKCS8v2PubHeader.count + 32,
           der.prefix(Self.ed25519PKCS8v2Prefix.count).elementsEqual(Self.ed25519PKCS8v2Prefix),
           der.dropFirst(48).prefix(3).elementsEqual(Self.ed25519PKCS8v2PubHeader) {
            var seed = Data(der.dropFirst(16).prefix(32))
            defer { seed.withUnsafeMutableBytes(SecureBytes.erase) }
            let embeddedPub = der.suffix(32)
            guard let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed),
                  key.publicKey.rawRepresentation.elementsEqual(embeddedPub) else {
                throw Fido2Error.invalidKey
            }
            self.storage = .edDSA(key)
            return
        }

        // Standard v0 PKCS#8 P-256 keys begin with SEQUENCE + version INTEGER 0
        // followed by AlgorithmIdentifier containing id-ecPublicKey + prime256v1.
        // Reject raw SEC1 ECPrivateKey (version INTEGER 1) or non-P256 DER inputs.
        guard Self.hasPKCS8v0ECP256Header(der),
              let key = try? P256.Signing.PrivateKey(derRepresentation: der) else {
            throw Fido2Error.invalidKey
        }
        self.storage = .es256(key)
    }

    /// Exact DER encoding of `AlgorithmIdentifier SEQUENCE { id-ecPublicKey, prime256v1 }`.
    private static let ecP256AlgorithmIdentifierDER: [UInt8] = [
        0x30, 0x13,
        0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,       // id-ecPublicKey (1.2.840.10045.2.1)
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, // prime256v1 (1.2.840.10045.3.1.7)
    ]

    private static func hasPKCS8v0ECP256Header(_ der: Data) -> Bool {
        guard der.count >= 60 else { return false }
        let base = der.startIndex
        guard der[base] == 0x30 else { return false } // outer SEQUENCE
        let lenByte = der[base + 1]
        let versionOffset: Int
        if lenByte < 0x80 {
            versionOffset = 2
        } else if lenByte == 0x81 {
            versionOffset = 3
        } else if lenByte == 0x82 {
            versionOffset = 4
        } else {
            return false
        }
        let algStart = versionOffset + 3
        let algEnd = algStart + Self.ecP256AlgorithmIdentifierDER.count
        guard der.count > algEnd else { return false }
        // Version INTEGER 0 immediately followed by AlgorithmIdentifier SEQUENCE and privateKey OCTET STRING
        guard der[base + versionOffset] == 0x02,
              der[base + versionOffset + 1] == 0x01,
              der[base + versionOffset + 2] == 0x00,
              der[(base + algStart)..<(base + algEnd)].elementsEqual(Self.ecP256AlgorithmIdentifierDER),
              der[base + algEnd] == 0x04 else {
            return false
        }
        return true
    }

    private init(storage: Storage) {
        self.storage = storage
    }

    public func sign(_ payload: Data) throws -> Data {
        switch storage {
        case .es256(let key):
            do { return try key.signature(for: payload).derRepresentation }
            catch { throw Fido2Error.signingFailed }
        case .edDSA(let key):
            do { return try key.signature(for: payload) }
            catch { throw Fido2Error.signingFailed }
        }
    }
}
