import Foundation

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
        var diff: UInt8 = 0
        for i in 0..<lhs.count {
            diff |= lhs[i] ^ rhs[i]
        }
        return diff == 0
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
        withUnsafeBytes { lhs in
            other.withUnsafeBytes { rhs in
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
/// such as `SymmetricCryptoKey` and `BlindIndexKey`.
public final class ErasableBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private let storage: UnsafeMutableRawPointer
    private var erased: Bool = false
    public let count: Int

    public var isErased: Bool {
        lock.withLock { erased }
    }

    public init(count: Int) {
        precondition(count >= 0, "ErasableBuffer count must be non-negative")
        self.count = count
        let allocSize = max(1, count)
        self.storage = UnsafeMutableRawPointer.allocate(
            byteCount: allocSize,
            alignment: MemoryLayout<UInt64>.alignment
        )
        self.storage.initializeMemory(as: UInt8.self, repeating: 0, count: allocSize)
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
        lock.lock()
        defer { lock.unlock() }
        return try body(UnsafeRawBufferPointer(start: storage, count: count))
    }

    /// Atomically verifies the buffer has not been erased and invokes `body` while
    /// holding the internal lock, eliminating concurrent erase TOCTOU races.
    public func withLiveBytes<R: ~Copyable>(
        _ body: (UnsafeRawBufferPointer) throws -> R
    ) throws -> R {
        lock.lock()
        defer { lock.unlock() }
        guard !erased else {
            throw CryptoError.keyErased
        }
        return try body(UnsafeRawBufferPointer(start: storage, count: count))
    }

    public func withUnsafeMutableBytes<R: ~Copyable>(
        _ body: (UnsafeMutableRawBufferPointer) throws -> R
    ) rethrows -> R {
        lock.lock()
        defer { lock.unlock() }
        return try body(UnsafeMutableRawBufferPointer(start: storage, count: count))
    }

    public func erase() {
        lock.withLock {
            erased = true
            SecureBytes.erase(UnsafeMutableRawBufferPointer(start: storage, count: count))
        }
    }

    public func isolatedCopy() -> ErasableBuffer {
        let copy = ErasableBuffer(count: count)
        let wasErased = lock.withLock { () -> Bool in
            if erased { return true }
            copy.withUnsafeMutableBytes { destination in
                if count > 0 {
                    destination.copyMemory(from: UnsafeRawBufferPointer(start: storage, count: count))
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
        erase()
        storage.deallocate()
    }
}
