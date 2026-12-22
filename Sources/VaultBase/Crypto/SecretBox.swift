#if canImport(Darwin)
import Darwin
#endif
import Foundation
import Synchronization

/// Low-level secure memory erasure and constant-time comparison helpers.
public enum SecureBytes {
    /// Wipes `bytes` in place with `memset_s` to prevent dead-store elimination.
    public static func erase(_ bytes: UnsafeMutableRawBufferPointer) {
        guard let base = bytes.baseAddress, !bytes.isEmpty else { return }
        _ = memset_s(base, bytes.count, 0, bytes.count)
    }

    /// Constant-time equality comparison for equal-length buffers.
    public static func constantTimeEqual(
        _ lhs: UnsafeRawBufferPointer,
        _ rhs: UnsafeRawBufferPointer
    ) -> Bool {
        guard lhs.count == rhs.count else { return false }
        guard !lhs.isEmpty else { return true }
        #if canImport(Darwin)
        guard let lhsPtr = lhs.baseAddress, let rhsPtr = rhs.baseAddress else {
            return false
        }
        return timingsafe_bcmp(lhsPtr, rhsPtr, lhs.count) == 0
        #else
        var diff: UInt8 = 0
        for i in 0..<lhs.count {
            diff |= lhs[i] ^ rhs[i]
        }
        return diff == 0
        #endif
    }

    /// Invokes `body` with a guaranteed non-nil pointer even when `data` is empty,
    /// avoiding undefined behavior in C APIs such as CommonCrypto.
    internal static func withNonNilBytes<R>(
        _ data: UnsafeRawBufferPointer,
        _ body: (UnsafeRawPointer, Int) -> R
    ) -> R {
        if let base = data.baseAddress, !data.isEmpty {
            return body(base, data.count)
        }
        var scratch: UInt8 = 0
        return withUnsafePointer(to: &scratch) { body(UnsafeRawPointer($0), 0) }
    }

    private static let base64Alphabet: [UInt8] = Array(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8
    )

    /// Encodes `raw` as standard padded RFC 4648 Base64 directly into a `String`
    /// without allocating an intermediate `Data` or `[UInt8]` copy of the secret bytes.
    internal static func base64Encode(_ raw: UnsafeRawBufferPointer) -> String {
        let count = raw.count
        guard count > 0 else { return "" }
        let outLen = ((count + 2) / 3) * 4
        return base64Alphabet.withUnsafeBufferPointer { alphabet in
            String(unsafeUninitializedCapacity: outLen) { dst in
                var i = 0
                var o = 0
                while i + 2 < count {
                    let b0 = raw[i]
                    let b1 = raw[i + 1]
                    let b2 = raw[i + 2]
                    dst[o] = alphabet[Int(b0 >> 2)]
                    dst[o + 1] = alphabet[Int(((b0 & 0x03) << 4) | (b1 >> 4))]
                    dst[o + 2] = alphabet[Int(((b1 & 0x0F) << 2) | (b2 >> 6))]
                    dst[o + 3] = alphabet[Int(b2 & 0x3F)]
                    i += 3
                    o += 4
                }
                let rem = count - i
                if rem == 1 {
                    let b0 = raw[i]
                    dst[o] = alphabet[Int(b0 >> 2)]
                    dst[o + 1] = alphabet[Int((b0 & 0x03) << 4)]
                    dst[o + 2] = 0x3D // '='
                    dst[o + 3] = 0x3D // '='
                } else if rem == 2 {
                    let b0 = raw[i]
                    let b1 = raw[i + 1]
                    dst[o] = alphabet[Int(b0 >> 2)]
                    dst[o + 1] = alphabet[Int(((b0 & 0x03) << 4) | (b1 >> 4))]
                    dst[o + 2] = alphabet[Int((b1 & 0x0F) << 2)]
                    dst[o + 3] = 0x3D // '='
                }
                return outLen
            }
        }
    }
}

/// Lock-protected, erasable heap buffer for sensitive material (master keys,
/// symmetric keys, private keys, raw KDF outputs) that wipes its memory with
/// `memset_s` on `erase()` and `deinit`.
public final class SecretBox: @unchecked Sendable {
    private struct State: @unchecked Sendable {
        let storage: UnsafeMutableRawPointer
        var erased: Bool
    }

    private let state: Mutex<State>
    public let count: Int
    public var isEmpty: Bool { count == 0 }

    public var isErased: Bool {
        state.withLock { $0.erased }
    }

    public init(count: Int) {
        precondition(count >= 0, "SecretBox count must be non-negative")
        self.count = count
        let allocSize = max(1, count)
        let raw = UnsafeMutableRawPointer.allocate(
            byteCount: allocSize,
            alignment: MemoryLayout<UInt64>.alignment
        )
        raw.initializeMemory(as: UInt8.self, repeating: 0, count: allocSize)
        self.state = Mutex(State(storage: raw, erased: false))
    }

    public convenience init(copying data: Data) {
        self.init(count: data.count)
        if !data.isEmpty {
            data.withUnsafeBytes { source in
                withUnsafeMutableBytes { $0.copyMemory(from: source) }
            }
        }
    }

    public func withUnsafeBytes<R: ~Copyable>(
        _ body: (UnsafeRawBufferPointer) throws -> R
    ) rethrows -> R {
        let byteCount = count
        return try state.withLock { locked in
            try body(UnsafeRawBufferPointer(start: locked.storage, count: byteCount))
        }
    }

    /// Atomically verifies the buffer has not been erased and invokes `body` while
    /// holding the internal mutex, eliminating concurrent erase TOCTOU races.
    public func withLiveBytes<R: ~Copyable>(
        _ body: (UnsafeRawBufferPointer) throws -> R
    ) throws -> R {
        let byteCount = count
        return try state.withLock { locked in
            guard !locked.erased else {
                throw CryptoError.keyErased
            }
            return try body(UnsafeRawBufferPointer(start: locked.storage, count: byteCount))
        }
    }

    public func withUnsafeMutableBytes<R: ~Copyable>(
        _ body: (UnsafeMutableRawBufferPointer) throws -> R
    ) rethrows -> R {
        let byteCount = count
        return try state.withLock { locked in
            try body(UnsafeMutableRawBufferPointer(start: locked.storage, count: byteCount))
        }
    }

    public func erase() {
        let byteCount = count
        state.withLock { locked in
            locked.erased = true
            SecureBytes.erase(UnsafeMutableRawBufferPointer(start: locked.storage, count: byteCount))
        }
    }

    public func isolatedCopy() -> SecretBox {
        let byteCount = count
        let copy = SecretBox(count: byteCount)
        let wasErased = state.withLock { locked -> Bool in
            if locked.erased { return true }
            copy.withUnsafeMutableBytes { destination in
                if byteCount > 0 {
                    destination.copyMemory(
                        from: UnsafeRawBufferPointer(start: locked.storage, count: byteCount)
                    )
                }
            }
            return false
        }
        if wasErased {
            copy.erase()
        }
        return copy
    }

    public func constantTimeEquals(_ other: SecretBox) -> Bool {
        guard count == other.count else { return false }
        if self === other {
            return !isErased
        }
        let byteCount = count
        let (first, second) = ObjectIdentifier(self) < ObjectIdentifier(other)
            ? (self, other)
            : (other, self)
        return first.state.withLock { firstState in
            second.state.withLock { secondState in
                guard !firstState.erased, !secondState.erased else { return false }
                let lhs = UnsafeRawBufferPointer(start: firstState.storage, count: byteCount)
                let rhs = UnsafeRawBufferPointer(start: secondState.storage, count: byteCount)
                return SecureBytes.constantTimeEqual(lhs, rhs)
            }
        }
    }

    /// Encodes the live secret bytes directly as standard Base64 without intermediate `Data` copies.
    internal func base64EncodedString() throws -> String {
        try withLiveBytes { SecureBytes.base64Encode($0) }
    }

    deinit {
        let byteCount = count
        state.withLock { locked in
            locked.erased = true
            SecureBytes.erase(UnsafeMutableRawBufferPointer(start: locked.storage, count: byteCount))
            locked.storage.deallocate()
        }
    }
}
