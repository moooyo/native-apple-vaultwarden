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
        guard combined.count == 64 else {
            throw CryptoError.invalidKeyLength
        }
        storage = combined.isolatedCopy()
    }

    public init(combined: Span<UInt8>) throws {
        guard combined.count == 64 else {
            throw CryptoError.invalidKeyLength
        }
        storage = SecretBox(copying: combined)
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
        let buffer = SecretBox(count: 64)
        try buffer.withMutableSpan { span in
            try SecureRandom.fill(&span)
        }
        return SymmetricCryptoKey(storage: buffer)
    }

    package func isZeroizedForTesting() -> Bool {
        storage.withUnsafeBytes { bytes in
            bytes.allSatisfy { $0 == 0 }
        }
    }

    public func withLiveEncryptionBytes<R: ~Copyable>(
        _ body: (UnsafeRawBufferPointer) throws -> R
    ) throws -> R {
        try storage.withLiveBytes { bytes in
            try body(UnsafeRawBufferPointer(rebasing: bytes[..<32]))
        }
    }

    public func withLiveAuthenticationBytes<R: ~Copyable>(
        _ body: (UnsafeRawBufferPointer) throws -> R
    ) throws -> R {
        try storage.withLiveBytes { bytes in
            try body(UnsafeRawBufferPointer(rebasing: bytes[32...]))
        }
    }

    public func withLiveCombinedBytes<R: ~Copyable>(
        _ body: (UnsafeRawBufferPointer) throws -> R
    ) throws -> R {
        try storage.withLiveBytes(body)
    }

    public func withLiveCombinedSpan<R: ~Copyable>(
        _ body: (Span<UInt8>) throws -> R
    ) throws -> R {
        try storage.withLiveSpan(body)
    }

    public func withLiveEncryptionSpan<R: ~Copyable>(
        _ body: (Span<UInt8>) throws -> R
    ) throws -> R {
        try storage.withLiveSpan { bytes in
            try body(bytes.extracting(0..<32))
        }
    }

    public func withLiveAuthenticationSpan<R: ~Copyable>(
        _ body: (Span<UInt8>) throws -> R
    ) throws -> R {
        try storage.withLiveSpan { bytes in
            try body(bytes.extracting(32..<64))
        }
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

    public func deriveScopedKey(info: String) throws -> SymmetricCryptoKey {
        try withLiveCombinedBytes { bytes in
            let derived = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: bytes),
                info: Data(info.utf8),
                outputByteCount: 64
            )
            let buffer = SecretBox(count: 64)
            derived.withUnsafeBytes { source in
                buffer.withUnsafeMutableBytes { destination in
                    destination.copyMemory(from: source)
                }
            }
            return SymmetricCryptoKey(storage: buffer)
        }
    }

    public static func == (lhs: SymmetricCryptoKey, rhs: SymmetricCryptoKey) -> Bool {
        lhs.storage.constantTimeEquals(rhs.storage)
    }
}

public enum KeyStretch {
    /// Bitwarden stretched master key: HKDF-Expand("enc", 32) || HKDF-Expand("mac", 32).
    public static func stretchMasterKey(_ masterKey: SecretBox) throws -> SymmetricCryptoKey {
        try masterKey.withLiveBytes { bytes in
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
