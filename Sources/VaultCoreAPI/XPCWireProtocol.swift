import Foundation

/// Shared transport framing limits enforced on the XPC boundary.
public enum XPCTransportLimits {
    /// Maximum binary invocation frame size accepted by `OpenVaultCore.xpc` before decoding (4 MiB).
    /// Large file uploads and vault imports transfer via `FileHandle` streaming.
    public static let maximumRequestBytes = 4 * 1_024 * 1_024
    /// Maximum streamed `FileHandle` size accepted by `OpenVaultCore.xpc` (100 MiB).
    public static let maximumStagedFileBytes = 100 * 1_024 * 1_024
}

/// Canonical compact binary wire codec (`XPCBinaryCodec`) shared by distributed actor frames,
/// push session events, SSH approval callbacks, AutoFill identity commands, and SSH bridge signing.
public enum XPCWireCodec {
    public static func encode<T: Encodable>(_ value: T) throws -> Data {
        try XPCBinaryCodec.encode(value)
    }

    public static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        try XPCBinaryCodec.decode(type, from: data)
    }
}
