import CryptoKit
import Foundation

/// A 64-byte symmetric key split into a 32-byte AES-256 encryption key and
/// a 32-byte HMAC-SHA256 authentication key, stored in an erasable heap buffer.
public struct SymmetricCryptoKey: Sendable, Equatable {
    private let storage: SecretBox

    public init(encKey: Data, macKey: Data) throws {
        guard encKey.count == 32, macKey.count == 32 else {
            throw CryptoError.invalidKeyLength
        }
        storage = SecretBox(count: 64)
        storage.withUnsafeMutableBytes { bytes in
            encKey.copyBytes(to: UnsafeMutableRawBufferPointer(rebasing: bytes[..<32]))
            macKey.copyBytes(to: UnsafeMutableRawBufferPointer(rebasing: bytes[32...]))
        }
    }

    public init(combined: Data) throws {
        guard combined.count == 64 else {
            throw CryptoError.invalidKeyLength
        }
        storage = SecretBox(copying: combined)
    }

    public init(combined: SecretBox) throws {
        let copy = SecretBox(count: 64)
        try combined.withLiveBytes { bytes in
            guard bytes.count == 64 else {
                throw CryptoError.invalidKeyLength
            }
            copy.withUnsafeMutableBytes { dst in
                dst.copyMemory(from: bytes)
            }
        }
        storage = copy
    }

    /// Takes ownership of a live 64-byte `SecretBox` without allocating an extra copy.
    public init(taking box: SecretBox) throws {
        try box.withLiveBytes { bytes in
            guard bytes.count == 64 else {
                throw CryptoError.invalidKeyLength
            }
        }
        self.storage = box
    }

    fileprivate init(encryptionKey: SymmetricKey, authenticationKey: SymmetricKey) {
        precondition(encryptionKey.bitCount == 256 && authenticationKey.bitCount == 256)
        storage = SecretBox(count: 64)
        storage.withUnsafeMutableBytes { bytes in
            encryptionKey.withUnsafeBytes {
                UnsafeMutableRawBufferPointer(rebasing: bytes[..<32]).copyMemory(from: $0)
            }
            authenticationKey.withUnsafeBytes {
                UnsafeMutableRawBufferPointer(rebasing: bytes[32...]).copyMemory(from: $0)
            }
        }
    }

    private init(storage: SecretBox) {
        self.storage = storage
    }

    public static func random() throws -> SymmetricCryptoKey {
        SymmetricCryptoKey(storage: try SecureRandom.secretBox(64))
    }

    package func isZeroizedForTesting() -> Bool {
        storage.withUnsafeBytes { bytes in
            bytes.allSatisfy { $0 == 0 }
        }
    }

    public func withLiveCombinedBytes<R: ~Copyable>(
        _ body: (UnsafeRawBufferPointer) throws -> R
    ) throws -> R {
        try storage.withLiveBytes(body)
    }

    public func isolatedCopy() -> SymmetricCryptoKey {
        SymmetricCryptoKey(storage: storage.isolatedCopy())
    }

    public var isErased: Bool {
        storage.isErased
    }

    public func erase() {
        storage.erase()
    }

    public static func == (lhs: SymmetricCryptoKey, rhs: SymmetricCryptoKey) -> Bool {
        lhs.storage.constantTimeEquals(rhs.storage)
    }
}

public enum KeyStretch {
    /// Bitwarden stretched master key: HKDF-Expand("enc", 32) || HKDF-Expand("mac", 32).
    public static func stretchMasterKey(_ masterKey: SecretBox) throws -> SymmetricCryptoKey {
        try masterKey.withLiveBytes { bytes in
            guard bytes.count == 32 else {
                throw CryptoError.invalidKeyLength
            }
            let prk = SymmetricKey(data: bytes)
            let enc = HKDF<SHA256>.expand(
                pseudoRandomKey: prk,
                info: Data("enc".utf8),
                outputByteCount: 32
            )
            let mac = HKDF<SHA256>.expand(
                pseudoRandomKey: prk,
                info: Data("mac".utf8),
                outputByteCount: 32
            )
            return SymmetricCryptoKey(encryptionKey: enc, authenticationKey: mac)
        }
    }
}
