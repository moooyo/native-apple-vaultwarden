import Darwin
import Foundation
import os
import VaultPrimitives

// MARK: - @CoreRPC & @RPCMethod Macro Declarations

/// Generates compile-time RPC request/response enums, a deterministic method descriptor table
/// (`schemaVersion`, `schemaDigest`, O(1) header inspector), a strongly typed `<Protocol>RPCClient`,
/// and a single-pass `<Protocol>RPCDispatcher` for the annotated protocol.
@attached(
    peer,
    names:
        suffixed(Request),
        suffixed(Response),
        suffixed(MethodDescriptor),
        suffixed(RPCClient),
        suffixed(RPCDispatcher)
)
public macro CoreRPC(
    name: String,
    schemaVersion: UInt16 = 1
) = #externalMacro(module: "VaultCoreAPIMacros", type: "CoreRPCMacro")

/// Attaches compile-time transport and security metadata to a method inside a `@CoreRPC` protocol.
@attached(peer)
public macro RPCMethod(
    idempotent: Bool = false,
    cancellableBiometric: Bool = false,
    rateLimit: CoreRPCRateLimit = .none,
    stagedInputLimit: Int = 0
) = #externalMacro(module: "VaultCoreAPIMacros", type: "RPCMethodMacro")

// MARK: - Method Metadata & Inspection

/// Rate-limiting policy class attached to an `@RPCMethod`.
public enum CoreRPCRateLimit: String, Codable, Sendable, Equatable, Hashable {
    case none
    case secretReveal
}

/// Compile-time metadata emitted for every method in a `@CoreRPC` protocol.
public struct CoreRPCMethodMetadata: Sendable, Equatable, Hashable {
    public let opcode: UInt16
    public let name: String
    public let isIdempotent: Bool
    public let isCancellableBiometric: Bool
    public let rateLimit: CoreRPCRateLimit
    public let stagedInputLimit: Int

    public init(
        opcode: UInt16,
        name: String,
        isIdempotent: Bool = false,
        isCancellableBiometric: Bool = false,
        rateLimit: CoreRPCRateLimit = .none,
        stagedInputLimit: Int = 0
    ) {
        self.opcode = opcode
        self.name = name
        self.isIdempotent = isIdempotent
        self.isCancellableBiometric = isCancellableBiometric
        self.rateLimit = rateLimit
        self.stagedInputLimit = stagedInputLimit
    }
}

/// Result of O(1) `"OVRP"` frame header inspection performed without decoding the binary plist payload.
public struct CoreRPCHeaderInspection: Sendable, Equatable {
    public let metadata: CoreRPCMethodMetadata
    public let schemaVersion: UInt16
    public let schemaDigest: UInt64
    public let biometricRequestID: UUID?

    public init(
        metadata: CoreRPCMethodMetadata,
        schemaVersion: UInt16,
        schemaDigest: UInt64,
        biometricRequestID: UUID?
    ) {
        self.metadata = metadata
        self.schemaVersion = schemaVersion
        self.schemaDigest = schemaDigest
        self.biometricRequestID = biometricRequestID
    }
}

// MARK: - Rate Limiting

/// Server-side rate limiter consulted by generated `<Protocol>RPCDispatcher` before executing
/// methods annotated with `@RPCMethod(rateLimit:)`.
public protocol CoreRPCRateLimiting: Sendable {
    /// Returns `nil` when the invocation is permitted, or the suggested retry delay in seconds.
    func checkRateLimit(for metadata: CoreRPCMethodMetadata) async -> TimeInterval?
}

/// Thread-safe sliding-window rate limiter protecting rate-limited RPC classes (such as `.secretReveal`).
public final class CoreRPCSlidingWindowRateLimiter: CoreRPCRateLimiting, Sendable {
    private let maxRequests: Int
    private let window: Duration
    private let timestamps = OSAllocatedUnfairLock<[CoreRPCRateLimit: [ContinuousClock.Instant]]>(initialState: [:])

    public init(
        maxRequests: Int = 30,
        window: Duration = .seconds(10)
    ) {
        self.maxRequests = max(1, maxRequests)
        self.window = window
    }

    public func checkRateLimit(for metadata: CoreRPCMethodMetadata) async -> TimeInterval? {
        guard metadata.rateLimit != .none else { return nil }
        let now = ContinuousClock.now
        return timestamps.withLock { buckets -> TimeInterval? in
            var entries = buckets[metadata.rateLimit, default: []]
            entries.removeAll { entry in
                entry.duration(to: now) >= window
            }
            if entries.count >= maxRequests, let oldest = entries.first {
                buckets[metadata.rateLimit] = entries
                let elapsed = oldest.duration(to: now)
                let remaining = window - elapsed
                let (seconds, attoseconds) = remaining.components
                let retryAfter = max(0.05, TimeInterval(seconds) + TimeInterval(attoseconds) / 1e18)
                return retryAfter
            }
            entries.append(now)
            buckets[metadata.rateLimit] = entries
            return nil
        }
    }
}

// MARK: - Transport & Task-Local Staging Contexts

/// Concurrency-safe wrapper transferring a `FileHandle` across async client/transport boundaries.
public struct CoreRPCSendableFileHandle: @unchecked Sendable {
    public let handle: FileHandle

    public init(_ handle: FileHandle) {
        self.handle = handle
    }
}

/// Thread-safe one-shot box carrying an out-of-band `FileHandle` back from server RPC dispatch
/// (for large responses such as `exportVault` or attachment downloads that exceed the 4 MiB frame cap).
public final class CoreRPCFileHandleBox: Sendable {
    private let storage = OSAllocatedUnfairLock<CoreRPCSendableFileHandle?>(initialState: nil)

    public init() {}

    public func store(_ handle: CoreRPCSendableFileHandle?) {
        let displaced = storage.withLock { current -> CoreRPCSendableFileHandle? in
            let old = current
            current = handle
            return old
        }
        if let displaced {
            try? displaced.handle.close()
        }
    }

    public func take() -> CoreRPCSendableFileHandle? {
        storage.withLock { current in
            defer { current = nil }
            return current
        }
    }

    deinit {
        if let remaining = take() {
            try? remaining.handle.close()
        }
    }
}

/// Helper creating immediately-unlinked `0o600` regular file descriptors for zero-residue XPC
/// streaming of large payloads (`importVault`, `exportVault`, file Sends, and attachments).
///
/// Unlinking the path immediately after `open(O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC)` ensures
/// the kernel reclaims all bytes automatically when the descriptor closes — even on `SIGKILL`.
public enum CoreRPCAnonymousFileHandle {
    public static let defaultMaximumStreamBytes = 256 * 1024 * 1024

    public static func make(
        containing data: Data,
        prefix: String = "openvault-xpc-stream"
    ) throws -> FileHandle {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString.lowercased()).tmp", isDirectory: false)
        let fd = Darwin.open(url.path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            throw VaultCoreError.storage("Unable to allocate anonymous XPC stream file (errno=\(errno)).")
        }
        _ = Darwin.unlink(url.path)
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        do {
            if !data.isEmpty {
                try handle.write(contentsOf: data)
                try handle.seek(toOffset: 0)
            }
            return handle
        } catch {
            try? handle.close()
            throw VaultCoreError.storage(
                "Unable to write anonymous XPC stream file: \(LogRedaction.redact(error.localizedDescription))"
            )
        }
    }

    public static func readAll(
        from handle: FileHandle,
        maximumBytes: Int = defaultMaximumStreamBytes
    ) throws -> Data {
        defer { try? handle.close() }

        var st = stat()
        guard Darwin.fstat(handle.fileDescriptor, &st) == 0 else {
            throw VaultCoreError.storage("Unable to inspect streamed XPC response descriptor (errno=\(errno)).")
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw VaultCoreError.invalidInput("Streamed XPC response FileHandle must reference a regular file.")
        }
        if st.st_size > Int64(maximumBytes) {
            throw VaultCoreError.invalidInput("Streamed XPC response exceeds the \(maximumBytes)-byte limit.")
        }

        try? handle.seek(toOffset: 0)
        var result = Data()
        if st.st_size > 0, st.st_size <= Int64(maximumBytes) {
            result.reserveCapacity(Int(st.st_size))
        }
        while true {
            guard let chunk = try handle.read(upToCount: 64 * 1024), !chunk.isEmpty else {
                break
            }
            if result.count + chunk.count > maximumBytes {
                throw VaultCoreError.invalidInput("Streamed XPC response exceeds the \(maximumBytes)-byte limit.")
            }
            result.append(chunk)
        }
        return result
    }
}

/// Client-side byte transport used by generated `<Protocol>RPCClient` types.
public protocol CoreRPCClientTransport: Sendable {
    func send(
        requestData: Data,
        metadata: CoreRPCMethodMetadata,
        schemaVersion: UInt16,
        schemaDigest: UInt64,
        biometricRequestID: UUID?
    ) async throws -> Data

    /// Sends an out-of-band cancellation request for an in-flight biometric RPC.
    func cancelBiometricAuth(requestID: UUID)
}

extension CoreRPCClientTransport {
    public func cancelBiometricAuth(requestID: UUID) {
        _ = requestID
    }
}

/// Server-side `@TaskLocal` context bound by generated `<Protocol>RPCDispatcher.dispatch`.
public enum CoreRPCServerContext {
    /// Verified, sandbox-staged `0o600` regular file URL produced from a transferred `FileHandle`.
    /// Always `nil` when no `FileHandle` was transferred over XPC.
    @TaskLocal public static var stagedFileURL: URL?

    /// Optional one-shot box allowing server RPC implementations to stream large response payloads
    /// (e.g. `exportVault` > 4 MiB or attachment downloads) out-of-band via an anonymous `FileHandle`.
    @TaskLocal public static var outgoingFileHandleBox: CoreRPCFileHandleBox?
}

/// Client-side `@TaskLocal` context carrying optional out-of-band `FileHandle` transfer slots
/// for streaming RPC methods (`createSend`, `importVault`, `exportVault`).
public enum CoreRPCClientContext {
    @TaskLocal public static var outgoingFileHandle: CoreRPCSendableFileHandle?
    @TaskLocal public static var incomingFileHandleBox: CoreRPCFileHandleBox?
}

// MARK: - Fail-Closed Transport Fallbacks for Non-Throwing RPC Methods

/// Supplies a fail-closed fallback value when a non-throwing `@CoreRPC` method encounters a transport error.
public protocol CoreRPCFallbackProducing {
    static var rpcTransportFallback: Self { get }
}

public enum CoreRPCFallback {
    public static func value<T: CoreRPCFallbackProducing>(for type: T.Type) -> T {
        _ = type
        return T.rpcTransportFallback
    }
}

extension Bool: CoreRPCFallbackProducing {
    public static var rpcTransportFallback: Bool { false }
}

extension Int: CoreRPCFallbackProducing {
    public static var rpcTransportFallback: Int { 0 }
}

extension String: CoreRPCFallbackProducing {
    public static var rpcTransportFallback: String { "" }
}

extension Optional: CoreRPCFallbackProducing {
    public static var rpcTransportFallback: Optional<Wrapped> { nil }
}

extension Array: CoreRPCFallbackProducing {
    public static var rpcTransportFallback: [Element] { [] }
}

extension LockResult: CoreRPCFallbackProducing {
    public static var rpcTransportFallback: LockResult { LockResult() }
}

extension SSHAgentStatus: CoreRPCFallbackProducing {
    public static var rpcTransportFallback: SSHAgentStatus {
        SSHAgentStatus(
            isEnabled: false,
            isRunning: false,
            socketPath: "",
            useBitwardenCompatPath: false,
            indexedKeyCount: 0
        )
    }
}

extension SSHBridgeSignResponse: CoreRPCFallbackProducing {
    public static var rpcTransportFallback: SSHBridgeSignResponse {
        .denied("SSH signing transport unavailable.")
    }
}

// MARK: - Wire Errors

/// Structured error envelope transmitted in `"OVRP"` error response frames.
public enum CoreRPCWireError: Error, Codable, Sendable, Equatable {
    case coreError(VaultCoreError)
    case schemaMismatch(
        expectedVersion: UInt16,
        actualVersion: UInt16,
        expectedDigest: UInt64,
        actualDigest: UInt64
    )
    case unknownOpcode(UInt16)
    case rateLimited(method: String, retryAfterSeconds: Double)
    case frameTooLarge(actualBytes: Int, maxBytes: Int)
    case invalidFrame(String)
    case transport(String)

    /// Converts any wire-level error to a structured `VaultCoreError` for client callers.
    public var asVaultCoreError: VaultCoreError {
        switch self {
        case .coreError(let error):
            return error
        case .schemaMismatch(let expectedVersion, let actualVersion, _, _):
            return .storage(
                "Core RPC schema mismatch (expected v\(expectedVersion), got v\(actualVersion)); reconnect required."
            )
        case .unknownOpcode(let opcode):
            return .invalidInput("Unknown Core RPC opcode \(opcode).")
        case .rateLimited(let method, _):
            return .invalidInput("Rate limit exceeded for \(method).")
        case .frameTooLarge(_, let maxBytes):
            return .invalidInput("XPC request exceeds the \(maxBytes)-byte limit.")
        case .invalidFrame(let message):
            return .invalidInput(LogRedaction.redact(message))
        case .transport(let message):
            return .storage(LogRedaction.redact(message))
        }
    }
}

// MARK: - "OVRP" Fixed Header + Binary Property List Wire Codec

/// Canonical `"OVRP"` wire codec pairing a fixed little-endian binary header (for O(1) routing,
/// schema verification, and biometric cancellation lookup) with Apple's native binary Property List
/// (`PropertyListEncoder(outputFormat: .binary)`) payload encoding.
///
/// Header layout:
/// - Bytes `0..<4`:   Magic `"OVRP"` (`0x4F, 0x56, 0x52, 0x50`)
/// - Bytes `4..<6`:   `schemaVersion: UInt16` (little-endian)
/// - Bytes `6..<8`:   `opcode: UInt16` (little-endian)
/// - Bytes `8..<16`:  `schemaDigest: UInt64` (little-endian)
/// - Byte  `16`:      `flags: UInt8` (`bit 0 = hasBiometricRequestID`, `bit 1 = isResponse`, `bit 2 = isError`)
/// - Bytes `17..<33`: Optional 16-byte raw `UUID` when `flags.contains(.hasBiometricRequestID)`
/// - Remaining bytes: Binary plist (`bplist00`) payload
public enum CoreRPCWireCodec {
    public static let magic: [UInt8] = [0x4F, 0x56, 0x52, 0x50] // "OVRP"
    private static let binaryPlistPrefix: [UInt8] = [0x62, 0x70, 0x6C, 0x69, 0x73, 0x74] // "bplist"
    public static let baseHeaderSize = 17
    public static let biometricUUIDSize = 16
    public static let maximumFrameBytes = XPCTransportLimits.maximumRequestBytes
    public static let maximumResponseBytes = 32 * 1_024 * 1_024

    public struct FrameFlags: OptionSet, Sendable, Equatable {
        public let rawValue: UInt8

        public init(rawValue: UInt8) {
            self.rawValue = rawValue
        }

        public static let hasBiometricRequestID = FrameFlags(rawValue: 1 << 0)
        public static let isResponse = FrameFlags(rawValue: 1 << 1)
        public static let isError = FrameFlags(rawValue: 1 << 2)
    }

    public struct FrameHeader: Sendable, Equatable {
        public let schemaVersion: UInt16
        public let opcode: UInt16
        public let schemaDigest: UInt64
        public let flags: FrameFlags
        public let biometricRequestID: UUID?
        public let payloadOffset: Int

        public init(
            schemaVersion: UInt16,
            opcode: UInt16,
            schemaDigest: UInt64,
            flags: FrameFlags,
            biometricRequestID: UUID?,
            payloadOffset: Int
        ) {
            self.schemaVersion = schemaVersion
            self.opcode = opcode
            self.schemaDigest = schemaDigest
            self.flags = flags
            self.biometricRequestID = biometricRequestID
            self.payloadOffset = payloadOffset
        }
    }

    private struct PlistEncodeBox<T: Encodable>: Encodable {
        let v: T
    }

    private struct PlistDecodeBox<T: Decodable>: Decodable {
        let v: T
    }

    // MARK: - Binary Plist Payload Helpers

    /// Encodes any `Encodable` value into Apple binary Property List bytes (`bplist00`).
    public static func encodePayload<T: Encodable>(
        _ value: T,
        maximumBytes: Int = maximumResponseBytes
    ) throws -> Data {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        let data = try encoder.encode(PlistEncodeBox(v: value))
        guard data.count <= maximumBytes else {
            throw CoreRPCWireError.frameTooLarge(actualBytes: data.count, maxBytes: maximumBytes)
        }
        return data
    }

    /// Decodes a binary Property List (`bplist00`) payload, enforcing `maximumBytes` BEFORE decoding.
    public static func decodePayload<T: Decodable>(
        _ type: T.Type,
        from data: Data,
        maximumBytes: Int = maximumFrameBytes
    ) throws -> T {
        guard data.count <= maximumBytes else {
            throw CoreRPCWireError.frameTooLarge(actualBytes: data.count, maxBytes: maximumBytes)
        }
        guard data.count >= binaryPlistPrefix.count else {
            throw CoreRPCWireError.invalidFrame("Payload shorter than binary plist header.")
        }
        let start = data.startIndex
        for i in 0..<binaryPlistPrefix.count {
            if data[data.index(start, offsetBy: i)] != binaryPlistPrefix[i] {
                throw CoreRPCWireError.invalidFrame("Payload is not a binary property list.")
            }
        }
        let decoder = PropertyListDecoder()
        return try decoder.decode(PlistDecodeBox<T>.self, from: data).v
    }

    // MARK: - O(1) "OVRP" Header Inspection

    /// Parses only the fixed `"OVRP"` binary header in O(1) without decoding any plist bytes.
    public static func inspectRawHeader(
        _ data: Data,
        maximumBytes: Int = maximumFrameBytes
    ) throws -> FrameHeader {
        guard data.count <= maximumBytes else {
            throw CoreRPCWireError.frameTooLarge(actualBytes: data.count, maxBytes: maximumBytes)
        }
        guard data.count >= baseHeaderSize else {
            throw CoreRPCWireError.invalidFrame("Frame shorter than \(baseHeaderSize)-byte OVRP header.")
        }

        let start = data.startIndex
        func byte(_ offset: Int) -> UInt8 {
            data[data.index(start, offsetBy: offset)]
        }

        for i in 0..<4 where byte(i) != magic[i] {
            throw CoreRPCWireError.invalidFrame("Invalid OVRP magic header.")
        }

        let schemaVersion = UInt16(byte(4)) | (UInt16(byte(5)) << 8)
        let opcode = UInt16(byte(6)) | (UInt16(byte(7)) << 8)
        var schemaDigest: UInt64 = 0
        for i in 0..<8 {
            schemaDigest |= UInt64(byte(8 + i)) << UInt64(i * 8)
        }
        let flags = FrameFlags(rawValue: byte(16))

        let biometricRequestID: UUID?
        let payloadOffset: Int
        if flags.contains(.hasBiometricRequestID) {
            guard data.count >= baseHeaderSize + biometricUUIDSize else {
                throw CoreRPCWireError.invalidFrame("Truncated biometric UUID in OVRP header.")
            }
            let uuidBytes: uuid_t = (
                byte(17), byte(18), byte(19), byte(20),
                byte(21), byte(22), byte(23), byte(24),
                byte(25), byte(26), byte(27), byte(28),
                byte(29), byte(30), byte(31), byte(32)
            )
            biometricRequestID = UUID(uuid: uuidBytes)
            payloadOffset = baseHeaderSize + biometricUUIDSize
        } else {
            biometricRequestID = nil
            payloadOffset = baseHeaderSize
        }

        return FrameHeader(
            schemaVersion: schemaVersion,
            opcode: opcode,
            schemaDigest: schemaDigest,
            flags: flags,
            biometricRequestID: biometricRequestID,
            payloadOffset: payloadOffset
        )
    }

    /// Returns the binary plist payload bytes following `header` safely regardless of `frameData.startIndex`.
    public static func extractPayload(from frameData: Data, header: FrameHeader) -> Data {
        let payloadStart = frameData.index(frameData.startIndex, offsetBy: header.payloadOffset)
        return Data(frameData[payloadStart..<frameData.endIndex])
    }

    // MARK: - Frame Encoding & Decoding

    /// Encodes a request payload into an `"OVRP"` request frame bounded to `maximumFrameBytes` (4 MiB).
    public static func encodeRequestFrame<Request: Encodable>(
        _ request: Request,
        opcode: UInt16,
        schemaVersion: UInt16,
        schemaDigest: UInt64,
        biometricRequestID: UUID? = nil
    ) throws -> Data {
        var flags: FrameFlags = []
        if biometricRequestID != nil {
            flags.insert(.hasBiometricRequestID)
        }
        let headerSize = baseHeaderSize + (biometricRequestID != nil ? biometricUUIDSize : 0)
        let payload = try encodePayload(request, maximumBytes: maximumFrameBytes - headerSize)
        let frame = assembleFrame(
            schemaVersion: schemaVersion,
            opcode: opcode,
            schemaDigest: schemaDigest,
            flags: flags,
            biometricRequestID: biometricRequestID,
            payload: payload
        )
        guard frame.count <= maximumFrameBytes else {
            throw CoreRPCWireError.frameTooLarge(actualBytes: frame.count, maxBytes: maximumFrameBytes)
        }
        return frame
    }

    /// Encodes a successful response payload into an `"OVRP"` response frame.
    public static func encodeResponseFrame<Response: Encodable>(
        _ response: Response,
        opcode: UInt16,
        schemaVersion: UInt16,
        schemaDigest: UInt64
    ) throws -> Data {
        let payload = try encodePayload(response, maximumBytes: maximumResponseBytes - baseHeaderSize)
        return assembleFrame(
            schemaVersion: schemaVersion,
            opcode: opcode,
            schemaDigest: schemaDigest,
            flags: [.isResponse],
            biometricRequestID: nil,
            payload: payload
        )
    }

    /// Encodes a structured `CoreRPCWireError` into an `"OVRP"` error response frame.
    public static func encodeErrorResponseFrame(
        _ error: CoreRPCWireError,
        opcode: UInt16,
        schemaVersion: UInt16,
        schemaDigest: UInt64
    ) -> Data {
        let payload = (try? encodePayload(error, maximumBytes: maximumFrameBytes - baseHeaderSize))
            ?? (try? encodePayload(CoreRPCWireError.transport("Failed to encode RPC error frame.")))
            ?? Data()
        return assembleFrame(
            schemaVersion: schemaVersion,
            opcode: opcode,
            schemaDigest: schemaDigest,
            flags: [.isResponse, .isError],
            biometricRequestID: nil,
            payload: payload
        )
    }

    /// Decodes an `"OVRP"` response frame into either the typed `Response` or structured `CoreRPCWireError`.
    public static func decodeResponseFrame<Response: Decodable>(
        _ responseType: Response.Type,
        from data: Data,
        maximumBytes: Int = maximumResponseBytes
    ) throws -> Result<Response, CoreRPCWireError> {
        let header = try inspectRawHeader(data, maximumBytes: maximumBytes)
        guard header.flags.contains(.isResponse) else {
            throw CoreRPCWireError.invalidFrame("Expected OVRP response frame flag.")
        }
        let payload = extractPayload(from: data, header: header)
        if header.flags.contains(.isError) {
            let wireError = try decodePayload(
                CoreRPCWireError.self,
                from: payload,
                maximumBytes: maximumBytes
            )
            return .failure(wireError)
        }
        let response = try decodePayload(
            responseType,
            from: payload,
            maximumBytes: maximumBytes
        )
        return .success(response)
    }

    private static func assembleFrame(
        schemaVersion: UInt16,
        opcode: UInt16,
        schemaDigest: UInt64,
        flags: FrameFlags,
        biometricRequestID: UUID?,
        payload: Data
    ) -> Data {
        let headerSize = baseHeaderSize + (biometricRequestID != nil ? biometricUUIDSize : 0)
        var frame = Data()
        frame.reserveCapacity(headerSize + payload.count)
        frame.append(contentsOf: magic)
        var leVersion = schemaVersion.littleEndian
        withUnsafeBytes(of: &leVersion) { frame.append(contentsOf: $0) }
        var leOpcode = opcode.littleEndian
        withUnsafeBytes(of: &leOpcode) { frame.append(contentsOf: $0) }
        var leDigest = schemaDigest.littleEndian
        withUnsafeBytes(of: &leDigest) { frame.append(contentsOf: $0) }
        frame.append(flags.rawValue)
        if let biometricRequestID {
            var uuid = biometricRequestID.uuid
            withUnsafeBytes(of: &uuid) { frame.append(contentsOf: $0) }
        }
        frame.append(payload)
        return frame
    }
}
