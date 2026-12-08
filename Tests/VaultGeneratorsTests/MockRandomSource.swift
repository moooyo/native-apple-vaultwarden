import Foundation
import Synchronization
import VaultGenerators

/// Deterministic, thread-safe `RandomSource` for unit tests.
final class MockRandomSource: RandomSource, Sendable {
    private struct State {
        var buffer: Data
        var offset: Int = 0
    }

    private let state: Mutex<State>

    init(bytes: Data) {
        self.state = Mutex(State(buffer: bytes))
    }

    convenience init(uint64Values: [UInt64]) {
        var data = Data()
        data.reserveCapacity(uint64Values.count * 8)
        for value in uint64Values {
            var bigEndian = value.bigEndian
            withUnsafeBytes(of: &bigEndian) { data.append(contentsOf: $0) }
        }
        self.init(bytes: data)
    }

    var remainingByteCount: Int {
        state.withLock { $0.buffer.count - $0.offset }
    }

    func bytes(count: Int) throws -> Data {
        guard count >= 0 else {
            throw RandomSourceError.invalidCount(count)
        }
        if count == 0 {
            return Data()
        }
        return try state.withLock { state in
            guard state.offset + count <= state.buffer.count else {
                throw RandomSourceError.insufficientEntropy
            }
            let slice = state.buffer.subdata(in: state.offset..<(state.offset + count))
            state.offset += count
            return slice
        }
    }
}
