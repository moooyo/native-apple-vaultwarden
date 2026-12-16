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

    /// Wipes `span` in place with `memset_s` to prevent dead-store elimination.
    public static func erase(_ span: inout MutableRawSpan) {
        span.withUnsafeMutableBytes { ptr in
            erase(ptr)
        }
    }

    /// Wipes `span` in place with `memset_s` to prevent dead-store elimination.
    public static func erase(_ span: inout MutableSpan<UInt8>) {
        span.withUnsafeMutableBytes { ptr in
            erase(ptr)
        }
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

    /// Constant-time equality comparison for equal-length `RawSpan`s.
    public static func constantTimeEqual(
        _ lhs: RawSpan,
        _ rhs: RawSpan
    ) -> Bool {
        lhs.withUnsafeBytes { lhsBuf in
            rhs.withUnsafeBytes { rhsBuf in
                constantTimeEqual(lhsBuf, rhsBuf)
            }
        }
    }

    /// Constant-time equality comparison for equal-length byte `Span`s.
    public static func constantTimeEqual(
        _ lhs: Span<UInt8>,
        _ rhs: Span<UInt8>
    ) -> Bool {
        lhs.withUnsafeBytes { lhsBuf in
            rhs.withUnsafeBytes { rhsBuf in
                constantTimeEqual(lhsBuf, rhsBuf)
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

    public convenience init(copying bytes: [UInt8]) {
        self.init(count: bytes.count)
        if !bytes.isEmpty {
            bytes.withUnsafeBytes { source in
                withUnsafeMutableBytes { $0.copyMemory(from: source) }
            }
        }
    }

    public convenience init(copying bytes: Span<UInt8>) {
        self.init(count: bytes.count)
        if !bytes.isEmpty {
            bytes.withUnsafeBytes { source in
                withUnsafeMutableBytes { $0.copyMemory(from: source) }
            }
        }
    }

    public convenience init(copying bytes: RawSpan) {
        self.init(count: bytes.byteCount)
        if !bytes.isEmpty {
            bytes.withUnsafeBytes { source in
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

    public func withSpan<R: ~Copyable>(
        _ body: (Span<UInt8>) throws -> R
    ) rethrows -> R {
        let byteCount = count
        return try state.withLock { locked in
            let typed = UnsafeBufferPointer(
                start: locked.storage.assumingMemoryBound(to: UInt8.self),
                count: byteCount
            )
            return try body(typed.span)
        }
    }

    /// Atomically verifies the buffer has not been erased and invokes `body` with a
    /// safe `Span<UInt8>` while holding the internal mutex.
    public func withLiveSpan<R: ~Copyable>(
        _ body: (Span<UInt8>) throws -> R
    ) throws -> R {
        let byteCount = count
        return try state.withLock { locked in
            guard !locked.erased else {
                throw CryptoError.keyErased
            }
            let typed = UnsafeBufferPointer(
                start: locked.storage.assumingMemoryBound(to: UInt8.self),
                count: byteCount
            )
            return try body(typed.span)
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

    /// Atomically verifies the buffer has not been erased before allowing mutable byte access.
    public func withLiveMutableBytes<R: ~Copyable>(
        _ body: (UnsafeMutableRawBufferPointer) throws -> R
    ) throws -> R {
        let byteCount = count
        return try state.withLock { locked in
            guard !locked.erased else {
                throw CryptoError.keyErased
            }
            return try body(UnsafeMutableRawBufferPointer(start: locked.storage, count: byteCount))
        }
    }

    public func withMutableSpan<R: ~Copyable>(
        _ body: (inout MutableSpan<UInt8>) throws -> R
    ) rethrows -> R {
        let byteCount = count
        return try state.withLock { locked in
            let typed = UnsafeMutableBufferPointer(
                start: locked.storage.assumingMemoryBound(to: UInt8.self),
                count: byteCount
            )
            var span = typed.mutableSpan
            return try body(&span)
        }
    }

    /// Atomically verifies the buffer has not been erased before allowing mutable span access.
    public func withLiveMutableSpan<R: ~Copyable>(
        _ body: (inout MutableSpan<UInt8>) throws -> R
    ) throws -> R {
        let byteCount = count
        return try state.withLock { locked in
            guard !locked.erased else {
                throw CryptoError.keyErased
            }
            let typed = UnsafeMutableBufferPointer(
                start: locked.storage.assumingMemoryBound(to: UInt8.self),
                count: byteCount
            )
            var span = typed.mutableSpan
            return try body(&span)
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
        // Acquire mutexes in canonical object-identity order to prevent lock-ordering deadlocks.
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

    deinit {
        let byteCount = count
        state.withLock { locked in
            locked.erased = true
            SecureBytes.erase(UnsafeMutableRawBufferPointer(start: locked.storage, count: byteCount))
            locked.storage.deallocate()
        }
    }
}
