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

/// A non-copyable, heap-allocated buffer for sensitive material (master keys,
/// private keys, raw KDF outputs) that wipes its memory with `memset_s` on `deinit`.
public struct SecretBox: ~Copyable, @unchecked Sendable {
    private var storage: UnsafeMutableRawBufferPointer

    public var count: Int { storage.count }
    public var isEmpty: Bool { storage.isEmpty }

    public init(count: Int) {
        precondition(count >= 0, "SecretBox count must be non-negative")
        let raw = UnsafeMutableRawPointer.allocate(
            byteCount: max(1, count),
            alignment: MemoryLayout<UInt64>.alignment
        )
        raw.initializeMemory(as: UInt8.self, repeating: 0, count: max(1, count))
        self.storage = UnsafeMutableRawBufferPointer(start: raw, count: count)
    }

    public init(copying data: Data) {
        self.init(count: data.count)
        if !data.isEmpty {
            data.withUnsafeBytes { source in
                storage.copyMemory(from: source)
            }
        }
    }

    public init(copying bytes: [UInt8]) {
        self.init(count: bytes.count)
        if !bytes.isEmpty {
            bytes.withUnsafeBytes { source in
                storage.copyMemory(from: source)
            }
        }
    }

    public init(copying bytes: Span<UInt8>) {
        self.init(count: bytes.count)
        if !bytes.isEmpty {
            bytes.withUnsafeBytes { source in
                storage.copyMemory(from: source)
            }
        }
    }

    public init(copying bytes: RawSpan) {
        self.init(count: bytes.byteCount)
        if !bytes.isEmpty {
            bytes.withUnsafeBytes { source in
                storage.copyMemory(from: source)
            }
        }
    }

    public borrowing func withUnsafeBytes<R: ~Copyable>(
        _ body: (UnsafeRawBufferPointer) throws -> R
    ) rethrows -> R {
        try body(UnsafeRawBufferPointer(storage))
    }

    public mutating func withUnsafeMutableBytes<R: ~Copyable>(
        _ body: (UnsafeMutableRawBufferPointer) throws -> R
    ) rethrows -> R {
        try body(storage)
    }

    public borrowing func withSpan<R: ~Copyable>(
        _ body: (Span<UInt8>) throws -> R
    ) rethrows -> R {
        let typed = UnsafeBufferPointer(
            start: storage.baseAddress?.assumingMemoryBound(to: UInt8.self),
            count: storage.count
        )
        return try body(typed.span)
    }

    public mutating func withMutableSpan<R: ~Copyable>(
        _ body: (inout MutableSpan<UInt8>) throws -> R
    ) rethrows -> R {
        let typed = UnsafeMutableBufferPointer(
            start: storage.baseAddress?.assumingMemoryBound(to: UInt8.self),
            count: storage.count
        )
        var span = typed.mutableSpan
        return try body(&span)
    }

    public mutating func erase() {
        SecureBytes.erase(storage)
    }

    public borrowing func isolatedCopy() -> SecretBox {
        var copy = SecretBox(count: count)
        if !storage.isEmpty {
            let source = UnsafeRawBufferPointer(storage)
            copy.withUnsafeMutableBytes { destination in
                destination.copyMemory(from: source)
            }
        }
        return copy
    }

    public borrowing func constantTimeEquals(_ other: borrowing SecretBox) -> Bool {
        withSpan { lhs in
            other.withSpan { rhs in
                SecureBytes.constantTimeEqual(lhs, rhs)
            }
        }
    }

    deinit {
        SecureBytes.erase(storage)
        storage.baseAddress?.deallocate()
    }
}

/// Lock-protected, erasable heap buffer for copyable/shared value wrappers
/// such as `SymmetricCryptoKey`.
public final class ErasableBuffer: @unchecked Sendable {
    private struct State: @unchecked Sendable {
        let storage: UnsafeMutableRawPointer
        var erased: Bool
    }

    private let state: Mutex<State>
    public let count: Int

    public var isErased: Bool {
        state.withLock { $0.erased }
    }

    public init(count: Int) {
        precondition(count >= 0, "ErasableBuffer count must be non-negative")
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

    public convenience init(copying box: borrowing SecretBox) {
        self.init(count: box.count)
        if !box.isEmpty {
            box.withUnsafeBytes { source in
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
            precondition(!locked.erased, "Cannot mutate an already-erased ErasableBuffer")
            return try body(UnsafeMutableRawBufferPointer(start: locked.storage, count: byteCount))
        }
    }

    public func withMutableSpan<R: ~Copyable>(
        _ body: (inout MutableSpan<UInt8>) throws -> R
    ) rethrows -> R {
        let byteCount = count
        return try state.withLock { locked in
            precondition(!locked.erased, "Cannot mutate an already-erased ErasableBuffer")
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

    public func isolatedCopy() -> ErasableBuffer {
        let byteCount = count
        let copy = ErasableBuffer(count: byteCount)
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

    deinit {
        let byteCount = count
        state.withLock { locked in
            locked.erased = true
            SecureBytes.erase(UnsafeMutableRawBufferPointer(start: locked.storage, count: byteCount))
            locked.storage.deallocate()
        }
    }
}
