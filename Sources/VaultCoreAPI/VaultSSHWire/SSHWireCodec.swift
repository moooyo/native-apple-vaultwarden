import CryptoKit
import Foundation

/// Errors emitted while parsing, validating, or framing OpenSSH agent wire messages.
public enum SSHWireError: Error, Sendable, Equatable {
    case truncated
    case malformed
    case invalidUTF8
    case invalidMPInt
    case packetTooLarge(Int)
    case trailingBytes(Int)
    case unsupportedAlgorithm(String)
    case unsupportedSignatureFlags(UInt32)
    case forwardingRejected
    case invalidSignature
    case invalidUserAuthRequest
}

/// OpenSSH agent wire protocol message type identifiers (`PROTOCOL.agent`).
public enum SSHWireMessageType {
    public static let failure: UInt8 = 5
    public static let success: UInt8 = 6
    public static let requestIdentities: UInt8 = 11
    public static let identitiesAnswer: UInt8 = 12
    public static let signRequest: UInt8 = 13
    public static let signResponse: UInt8 = 14
    public static let extensionMessage: UInt8 = 27
    public static let extensionFailure: UInt8 = 28
}

/// OpenSSH agent signature request flags (`PROTOCOL.agent`).
public enum SSHWireSignFlags {
    public static let rsaSHA256: UInt32 = 0x02
    public static let rsaSHA512: UInt32 = 0x04
}

/// Public identity entry returned in `SSH_AGENT_IDENTITIES_ANSWER`.
public struct SSHWireIdentity: Sendable, Equatable, Hashable {
    public let publicKeyBlob: Data
    public let comment: String

    public init(publicKeyBlob: Data, comment: String) {
        self.publicKeyBlob = publicKeyBlob
        self.comment = comment
    }
}

/// Decoded `SSH_AGENTC_SIGN_REQUEST` payload.
public struct SSHWireSignRequest: Sendable, Equatable {
    public let publicKeyBlob: Data
    public let dataToSign: Data
    public let flags: UInt32

    public init(publicKeyBlob: Data, dataToSign: Data, flags: UInt32) {
        self.publicKeyBlob = publicKeyBlob
        self.dataToSign = dataToSign
        self.flags = flags
    }

    /// Parses an unframed `SSH_AGENTC_SIGN_REQUEST` payload and rejects trailing bytes.
    public static func parse(payload: Data) throws(SSHWireError) -> SSHWireSignRequest {
        var reader = SSHWireReader(payload)
        let messageType = try reader.readByte()
        guard messageType == SSHWireMessageType.signRequest else {
            throw .malformed
        }
        let keyBlob = try reader.readData()
        let dataToSign = try reader.readData()
        let flags = try reader.readUInt32()
        try reader.expectEnd()
        return SSHWireSignRequest(
            publicKeyBlob: keyBlob,
            dataToSign: dataToSign,
            flags: flags
        )
    }

    /// Encodes this request as an unframed `SSH_AGENTC_SIGN_REQUEST` payload.
    public func encodePayload() -> Data {
        var writer = SSHWireWriter()
        writer.writeByte(SSHWireMessageType.signRequest)
        writer.writeData(publicKeyBlob)
        writer.writeData(dataToSign)
        writer.writeUInt32(flags)
        return writer.data
    }
}

/// Bounds-checked reader for RFC 4251 SSH binary wire payloads.
public struct SSHWireReader: Sendable {
    private let data: Data
    private var offset: Int

    public init(_ data: Data) {
        self.data = data
        self.offset = data.startIndex
    }

    public var remainingCount: Int {
        data.endIndex - offset
    }

    public var isAtEnd: Bool {
        offset == data.endIndex
    }

    public mutating func readByte() throws(SSHWireError) -> UInt8 {
        guard offset < data.endIndex else {
            throw .truncated
        }
        let value = data[offset]
        offset = data.index(after: offset)
        return value
    }

    public mutating func readUInt8() throws(SSHWireError) -> UInt8 {
        try readByte()
    }

    public mutating func readBool() throws(SSHWireError) -> Bool {
        try readByte() != 0
    }

    public mutating func readUInt32() throws(SSHWireError) -> UInt32 {
        guard remainingCount >= 4 else {
            throw .truncated
        }
        let b0 = UInt32(data[offset])
        let b1 = UInt32(data[offset + 1])
        let b2 = UInt32(data[offset + 2])
        let b3 = UInt32(data[offset + 3])
        offset += 4
        return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    }

    public mutating func readBytes(_ count: Int) throws(SSHWireError) -> Data {
        guard count >= 0, count <= remainingCount else {
            throw .truncated
        }
        let end = offset + count
        let slice = Data(data[offset..<end])
        offset = end
        return slice
    }

    /// Reads an RFC 4251 length-prefixed binary `string` as raw `Data`.
    public mutating func readData() throws(SSHWireError) -> Data {
        let rawLength = try readUInt32()
        guard let length = Int(exactly: rawLength), length <= remainingCount else {
            throw .truncated
        }
        return try readBytes(length)
    }

    /// Alias for `readData()`.
    public mutating func readStringData() throws(SSHWireError) -> Data {
        try readData()
    }

    /// Reads an RFC 4251 length-prefixed UTF-8 `string`.
    public mutating func readString() throws(SSHWireError) -> String {
        let raw = try readData()
        guard let string = String(data: raw, encoding: .utf8) else {
            throw .invalidUTF8
        }
        return string
    }

    /// Reads a canonical non-negative RFC 4251 `mpint` and returns its minimal
    /// unsigned big-endian magnitude (empty `Data` represents zero).
    public mutating func readMPIntPositive() throws(SSHWireError) -> Data {
        let raw = try readData()
        if raw.isEmpty {
            return Data()
        }
        // Reject negative two's complement integers (high bit set).
        if (raw[raw.startIndex] & 0x80) != 0 {
            throw .invalidMPInt
        }
        if raw[raw.startIndex] == 0x00 {
            // Leading zero byte is canonical ONLY when the following byte has its high bit set.
            guard raw.count >= 2, (raw[raw.startIndex + 1] & 0x80) != 0 else {
                throw .invalidMPInt
            }
            return Data(raw[(raw.startIndex + 1)...])
        }
        return raw
    }

    /// Throws `SSHWireError.trailingBytes` if any unconsumed bytes remain.
    public mutating func expectEnd() throws(SSHWireError) {
        if !isAtEnd {
            throw .trailingBytes(remainingCount)
        }
    }

    public mutating func readRemaining() -> Data {
        let slice = Data(data[offset..<data.endIndex])
        offset = data.endIndex
        return slice
    }
}

/// Builder for RFC 4251 SSH binary wire payloads.
public struct SSHWireWriter: Sendable {
    public private(set) var data: Data

    public init(capacity: Int = 0) {
        self.data = Data(capacity: capacity)
    }

    public mutating func writeByte(_ value: UInt8) {
        data.append(value)
    }

    public mutating func writeUInt8(_ value: UInt8) {
        writeByte(value)
    }

    public mutating func writeBool(_ value: Bool) {
        data.append(value ? 1 : 0)
    }

    public mutating func writeUInt32(_ value: UInt32) {
        var bigEndian = value.bigEndian
        withUnsafeBytes(of: &bigEndian) { data.append(contentsOf: $0) }
    }

    public mutating func writeRawBytes(_ bytes: Data) {
        data.append(bytes)
    }

    /// Writes an RFC 4251 length-prefixed binary `string`.
    public mutating func writeData(_ bytes: Data) {
        writeUInt32(UInt32(bytes.count))
        data.append(bytes)
    }

    /// Alias for `writeData(_:)`.
    public mutating func writeString(_ bytes: Data) {
        writeData(bytes)
    }

    /// Writes an RFC 4251 length-prefixed UTF-8 `string`.
    public mutating func writeString(_ string: String) {
        writeData(Data(string.utf8))
    }

    /// Writes a canonical RFC 4251 `mpint` for an unsigned big-endian magnitude.
    public mutating func writeMPInt(unsignedBigEndian bytes: Data) {
        var start = bytes.startIndex
        while start < bytes.endIndex, bytes[start] == 0x00 {
            start = bytes.index(after: start)
        }
        if start == bytes.endIndex {
            writeUInt32(0)
            return
        }
        let trimmed = bytes[start..<bytes.endIndex]
        if (trimmed[trimmed.startIndex] & 0x80) != 0 {
            writeUInt32(UInt32(trimmed.count + 1))
            data.append(0x00)
            data.append(trimmed)
        } else {
            writeUInt32(UInt32(trimmed.count))
            data.append(trimmed)
        }
    }
}

/// OpenSSH agent wire frame and response builders.
public enum SSHWireCodec {
    /// Maximum permitted OpenSSH agent packet payload size (256 KiB).
    public static let maxPacketBytes: Int = 256 * 1_024

    /// Maximum identity entries permitted when decoding `SSH_AGENT_IDENTITIES_ANSWER`.
    public static let maxIdentityCount: Int = 4_096

    /// Wraps an unframed payload in a 4-byte big-endian length prefix.
    public static func frame(
        payload: Data,
        maxPacketBytes: Int = SSHWireCodec.maxPacketBytes
    ) throws(SSHWireError) -> Data {
        guard !payload.isEmpty else {
            throw .malformed
        }
        guard payload.count <= maxPacketBytes else {
            throw .packetTooLarge(payload.count)
        }
        var writer = SSHWireWriter(capacity: 4 + payload.count)
        writer.writeUInt32(UInt32(payload.count))
        writer.writeRawBytes(payload)
        return writer.data
    }

    /// Decodes a 4-byte big-endian OpenSSH agent frame header and enforces `1...maxPacketBytes`.
    public static func decodeFrameLength(
        from header: Data,
        maxPacketBytes: Int = SSHWireCodec.maxPacketBytes
    ) throws(SSHWireError) -> Int {
        guard header.count == 4 else {
            throw .truncated
        }
        var reader = SSHWireReader(header)
        let rawLength = try reader.readUInt32()
        guard let length = Int(exactly: rawLength), length > 0 else {
            throw .malformed
        }
        guard length <= maxPacketBytes else {
            throw .packetTooLarge(length)
        }
        return length
    }

    /// Builds an unframed `SSH_AGENT_IDENTITIES_ANSWER` payload.
    public static func buildIdentitiesAnswer(_ identities: [SSHWireIdentity]) -> Data {
        var writer = SSHWireWriter()
        writer.writeByte(SSHWireMessageType.identitiesAnswer)
        writer.writeUInt32(UInt32(identities.count))
        for identity in identities {
            writer.writeData(identity.publicKeyBlob)
            writer.writeString(identity.comment)
        }
        return writer.data
    }

    /// Parses an unframed `SSH_AGENT_IDENTITIES_ANSWER` payload.
    public static func parseIdentitiesAnswer(payload: Data) throws(SSHWireError) -> [SSHWireIdentity] {
        var reader = SSHWireReader(payload)
        let messageType = try reader.readByte()
        guard messageType == SSHWireMessageType.identitiesAnswer else {
            throw .malformed
        }
        let rawCount = try reader.readUInt32()
        guard let count = Int(exactly: rawCount), count <= maxIdentityCount else {
            throw .malformed
        }
        var identities: [SSHWireIdentity] = []
        identities.reserveCapacity(count)
        for _ in 0..<count {
            let blob = try reader.readData()
            let comment = try reader.readString()
            identities.append(SSHWireIdentity(publicKeyBlob: blob, comment: comment))
        }
        try reader.expectEnd()
        return identities
    }

    /// Builds an unframed `SSH_AGENT_SIGN_RESPONSE` payload.
    public static func buildSignResponse(_ signatureBlob: Data) -> Data {
        var writer = SSHWireWriter(capacity: 5 + signatureBlob.count)
        writer.writeByte(SSHWireMessageType.signResponse)
        writer.writeData(signatureBlob)
        return writer.data
    }

    /// Builds an unframed `SSH_AGENT_FAILURE` payload.
    public static func buildFailure() -> Data {
        Data([SSHWireMessageType.failure])
    }

    /// Builds an unframed `SSH_AGENT_SUCCESS` payload.
    public static func buildSuccess() -> Data {
        Data([SSHWireMessageType.success])
    }

    /// Builds an unframed `SSH_AGENT_EXTENSION_FAILURE` payload.
    public static func buildExtensionFailure() -> Data {
        Data([SSHWireMessageType.extensionFailure])
    }
}

/// Computes OpenSSH-formatted `SHA256:<base64-without-padding>` public key fingerprints.
public enum SSHWirePublicKeyFingerprint {
    public static func sha256(_ blob: Data) -> String {
        let digest = SHA256.hash(data: blob)
        return "SHA256:" + Data(digest)
            .base64EncodedString()
            .trimmingCharacters(in: CharacterSet(charactersIn: "="))
    }
}
