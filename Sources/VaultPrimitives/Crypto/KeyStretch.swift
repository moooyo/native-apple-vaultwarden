import CryptoKit
import Foundation

/// A 64-byte symmetric key split into a 32-byte AES-256 encryption key and
/// a 32-byte HMAC-SHA256 authentication key, stored in an erasable heap buffer.
public struct SymmetricCryptoKey: Sendable, Equatable {
    private let storage: ErasableBuffer

    public init(encKey: Data, macKey: Data) throws {
        guard encKey.count == 32, macKey.count == 32 else {
            throw CryptoError.invalidKeyLength
        }
        storage = ErasableBuffer(count: 64)
        storage.withUnsafeMutableBytes { bytes in
            encKey.copyBytes(to: UnsafeMutableRawBufferPointer(rebasing: bytes[..<32]))
            macKey.copyBytes(to: UnsafeMutableRawBufferPointer(rebasing: bytes[32...]))
        }
    }

    public init(combined: Data) throws {
        guard combined.count == 64 else {
            throw CryptoError.invalidKeyLength
        }
        storage = ErasableBuffer(copying: combined)
    }

    public init(combined: borrowing SecretBox) throws {
        guard combined.count == 64 else {
            throw CryptoError.invalidKeyLength
        }
        storage = ErasableBuffer(copying: combined)
    }

    public init(combined: Span<UInt8>) throws {
        guard combined.count == 64 else {
            throw CryptoError.invalidKeyLength
        }
        storage = ErasableBuffer(copying: combined)
    }

    fileprivate init(encryptionKey: SymmetricKey, authenticationKey: SymmetricKey) {
        precondition(encryptionKey.bitCount == 256 && authenticationKey.bitCount == 256)
        storage = ErasableBuffer(count: 64)
        storage.withUnsafeMutableBytes { bytes in
            encryptionKey.withUnsafeBytes {
                UnsafeMutableRawBufferPointer(rebasing: bytes[..<32]).copyMemory(from: $0)
            }
            authenticationKey.withUnsafeBytes {
                UnsafeMutableRawBufferPointer(rebasing: bytes[32...]).copyMemory(from: $0)
            }
        }
    }

    private init(storage: ErasableBuffer) {
        self.storage = storage
    }

    public static func random() throws -> SymmetricCryptoKey {
        let box = try SecureRandom.secretBox(64)
        return try SymmetricCryptoKey(combined: box)
    }

    @available(*, deprecated, message: "Use withLiveCombinedBytes or withLiveCombinedSpan so erased keys fail closed instead of returning zeroes.")
    public func withCombinedBytes<R: ~Copyable>(
        _ body: (UnsafeRawBufferPointer) throws -> R
    ) rethrows -> R {
        try storage.withUnsafeBytes(body)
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
            let buffer = ErasableBuffer(count: 64)
            derived.withUnsafeBytes { source in
                buffer.withUnsafeMutableBytes { destination in
                    destination.copyMemory(from: source)
                }
            }
            return SymmetricCryptoKey(storage: buffer)
        }
    }

    public static func == (lhs: SymmetricCryptoKey, rhs: SymmetricCryptoKey) -> Bool {
        if lhs.storage === rhs.storage {
            return !lhs.storage.isErased
        }
        // Copy lhs into a stack-allocated InlineArray before locking rhs to avoid
        // heap allocation and lock-ordering cycles, erasing the stack copy on exit.
        var lhsCopy = InlineArray<64, UInt8>(repeating: 0)
        defer {
            var mutableSpan = lhsCopy.mutableSpan
            SecureBytes.erase(&mutableSpan)
        }
        let lhsCount: Int
        do {
            lhsCount = try lhs.storage.withLiveSpan { lhsSpan -> Int in
                let copyCount = min(64, lhsSpan.count)
                for i in 0..<copyCount {
                    lhsCopy[i] = lhsSpan[unchecked: i]
                }
                return copyCount
            }
        } catch {
            return false
        }
        guard lhsCount == 64 else { return false }
        do {
            return try rhs.storage.withLiveSpan { rhsSpan in
                SecureBytes.constantTimeEqual(lhsCopy.span, rhsSpan)
            }
        } catch {
            return false
        }
    }
}

public enum KeyStretch {
    /// HKDF-Expand (RFC 5869, expand-only, no extract step) using SHA-256.
    public static func hkdfExpand(
        prk: borrowing SecretBox,
        info: String,
        length: Int
    ) -> SecretBox {
        precondition(length >= 0)
        var result = SecretBox(count: length)
        if length == 0 { return result }
        prk.withUnsafeBytes { prkBytes in
            let expanded = HKDF<SHA256>.expand(
                pseudoRandomKey: SymmetricKey(data: prkBytes),
                info: Data(info.utf8),
                outputByteCount: length
            )
            expanded.withUnsafeBytes { source in
                result.withUnsafeMutableBytes { destination in
                    destination.copyMemory(from: source)
                }
            }
        }
        return result
    }

    /// Bitwarden stretched master key: HKDF-Expand("enc", 32) || HKDF-Expand("mac", 32).
    public static func stretchMasterKey(_ masterKey: borrowing SecretBox) -> SymmetricCryptoKey {
        masterKey.withUnsafeBytes { bytes in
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
