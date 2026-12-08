import Foundation
import Security

/// Errors thrown by random byte and integer generation.
public enum RandomSourceError: Error, Equatable, Sendable {
    case invalidCount(Int)
    case invalidUpperBound(Int)
    case systemRandomFailure(Int32)
    case insufficientEntropy
}

/// Cryptographic or deterministic source of random bytes.
public protocol RandomSource: Sendable {
    /// Returns exactly `count` random bytes.
    func bytes(count: Int) throws -> Data
}

extension RandomSource {
    /// Returns a big-endian 64-bit unsigned integer read from 8 random bytes.
    public func nextUInt64() throws -> UInt64 {
        let data = try bytes(count: 8)
        guard data.count == 8 else {
            throw RandomSourceError.insufficientEntropy
        }
        var value: UInt64 = 0
        for byte in data {
            value = (value << 8) | UInt64(byte)
        }
        return value
    }

    /// Returns a uniformly distributed integer in `0..<upperBound` using rejection sampling
    /// to eliminate modulo bias.
    public func nextInt(upperBound: Int) throws -> Int {
        guard upperBound > 0 else {
            throw RandomSourceError.invalidUpperBound(upperBound)
        }
        if upperBound == 1 {
            return 0
        }

        let bound = UInt64(upperBound)
        // Number of values in 0...UInt64.max is 2^64.
        // remainder = 2^64 mod bound = (2^64 - bound) mod bound.
        // Accepting values in 0...maxAccepted yields an exact multiple of `bound`.
        let remainder = (0 &- bound) % bound
        let maxAccepted = UInt64.max - remainder

        while true {
            let candidate = try nextUInt64()
            if candidate <= maxAccepted {
                return Int(candidate % bound)
            }
        }
    }

    /// Performs an in-place unbiased Fisher-Yates shuffle.
    public func shuffle<T>(_ elements: inout [T]) throws {
        guard elements.count > 1 else { return }
        for index in stride(from: elements.count - 1, through: 1, by: -1) {
            let swapIndex = try nextInt(upperBound: index + 1)
            if swapIndex != index {
                elements.swapAt(index, swapIndex)
            }
        }
    }
}

/// System CSPRNG backed by `SecRandomCopyBytes`.
public struct SystemRandomSource: RandomSource, Sendable {
    public init() {}

    public func bytes(count: Int) throws -> Data {
        guard count >= 0 else {
            throw RandomSourceError.invalidCount(count)
        }
        if count == 0 {
            return Data()
        }

        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { buffer -> OSStatus in
            guard let baseAddress = buffer.baseAddress else {
                return errSecParam
            }
            return SecRandomCopyBytes(kSecRandomDefault, count, baseAddress)
        }
        guard status == errSecSuccess else {
            throw RandomSourceError.systemRandomFailure(status)
        }
        return data
    }
}
