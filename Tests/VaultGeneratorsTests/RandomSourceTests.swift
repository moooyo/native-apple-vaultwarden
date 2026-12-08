import Foundation
import Testing
@testable import VaultGenerators

@Suite("RandomSource")
struct RandomSourceTests {
    @Test("SystemRandomSource returns requested byte lengths")
    func systemRandomByteCounts() throws {
        let source = SystemRandomSource()
        let empty = try source.bytes(count: 0)
        #expect(empty.isEmpty)

        let bytes = try source.bytes(count: 32)
        #expect(bytes.count == 32)

        #expect(throws: RandomSourceError.invalidCount(-1)) {
            _ = try source.bytes(count: -1)
        }
    }

    @Test("nextInt rejects non-positive bounds and returns 0 for upperBound == 1")
    func nextIntBoundsValidation() throws {
        let mock = MockRandomSource(uint64Values: [])
        #expect(throws: RandomSourceError.invalidUpperBound(0)) {
            _ = try mock.nextInt(upperBound: 0)
        }
        #expect(throws: RandomSourceError.invalidUpperBound(-5)) {
            _ = try mock.nextInt(upperBound: -5)
        }
        #expect(try mock.nextInt(upperBound: 1) == 0)
        #expect(mock.remainingByteCount == 0)
    }

    @Test("nextInt uses rejection sampling to eliminate modulo bias")
    func nextIntRejectionSampling() throws {
        // For bound = 3: 2^64 mod 3 = 1, so UInt64.max is rejected and UInt64.max - 1 is accepted.
        let mock = MockRandomSource(uint64Values: [
            UInt64.max,      // rejected
            UInt64.max,      // rejected
            5,               // accepted -> 5 % 3 == 2
            UInt64.max - 1,  // boundary accepted -> (2^64 - 2) % 3 == 2
        ])

        let first = try mock.nextInt(upperBound: 3)
        #expect(first == 2)

        let second = try mock.nextInt(upperBound: 3)
        #expect(second == 2)
        #expect(mock.remainingByteCount == 0)
    }

    @Test("nextInt throws insufficientEntropy when source is exhausted")
    func nextIntExhausted() {
        let mock = MockRandomSource(bytes: Data([0x01, 0x02, 0x03]))
        #expect(throws: RandomSourceError.insufficientEntropy) {
            _ = try mock.nextInt(upperBound: 10)
        }
    }

    @Test("shuffle performs deterministic Fisher-Yates permutation")
    func deterministicShuffle() throws {
        // Elements: [0, 1, 2, 3]
        // i = 3 -> bound 4, swapIndex = 0 -> [3, 1, 2, 0]
        // i = 2 -> bound 3, swapIndex = 1 -> [3, 2, 1, 0]
        // i = 1 -> bound 2, swapIndex = 1 -> [3, 2, 1, 0]
        let mock = MockRandomSource(uint64Values: [0, 1, 1])
        var array = [0, 1, 2, 3]
        try mock.shuffle(&array)
        #expect(array == [3, 2, 1, 0])
        #expect(mock.remainingByteCount == 0)
    }
}
