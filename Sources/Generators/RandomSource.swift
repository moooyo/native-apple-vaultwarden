import Foundation

/// A source of uniform random integers, injectable so generators are deterministic
/// in tests (via a mock) and CSPRNG-backed in production.
public protocol RandomSource: Sendable {
    /// Uniform random `Int` in `0..<upperBound` (`upperBound` must be > 0).
    func int(upperBound: Int) -> Int
}

/// Production `RandomSource` backed by Swift's system CSPRNG.
public struct SystemRandomSource: RandomSource {
    public init() {}

    public func int(upperBound: Int) -> Int {
        precondition(upperBound > 0, "upperBound must be positive")
        return Int.random(in: 0..<upperBound)
    }
}
