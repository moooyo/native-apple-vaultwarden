import CryptoKit
import Foundation
import VaultPrimitives

/// OpenSSH agent signature request flags (`PROTOCOL.agent`).
public enum SSHSignatureFlags {
    public static let rsaSHA2_256: UInt32 = 0x02
    public static let rsaSHA2_512: UInt32 = 0x04
}

/// Supported SSH key algorithms for signing and host-key verification.
public enum SSHKeyAlgorithm: String, Sendable, Equatable, Hashable, CaseIterable {
    case ed25519 = "ssh-ed25519"
    case ecdsaP256 = "ecdsa-sha2-nistp256"
    case ecdsaP384 = "ecdsa-sha2-nistp384"
    case ecdsaP521 = "ecdsa-sha2-nistp521"
    case rsa = "ssh-rsa"

    /// Curve identifier used inside SSH wire ECDSA public/private key encodings.
    public var ecdsaCurveName: String? {
        switch self {
        case .ecdsaP256: return "nistp256"
        case .ecdsaP384: return "nistp384"
        case .ecdsaP521: return "nistp521"
        case .ed25519, .rsa: return nil
        }
    }

    /// Fixed-width scalar/coordinate byte length for ECDSA curves.
    public var ecdsaFieldByteCount: Int? {
        switch self {
        case .ecdsaP256: return 32
        case .ecdsaP384: return 48
        case .ecdsaP521: return 66
        case .ed25519, .rsa: return nil
        }
    }

    /// Uncompressed SEC1 point (`0x04 || x || y`) byte length for ECDSA curves.
    public var ecdsaUncompressedPointByteCount: Int? {
        ecdsaFieldByteCount.map { 1 + ($0 * 2) }
    }

    /// Resolves the signature algorithm name that will be emitted for the given agent flags.
    public func resolvedSignatureAlgorithm(flags: UInt32) throws -> String {
        switch self {
        case .ed25519, .ecdsaP256, .ecdsaP384, .ecdsaP521:
            return rawValue
        case .rsa:
            // Prefer rsa-sha2-512 when both SHA-256 and SHA-512 bits are set (flags == 6).
            if (flags & SSHSignatureFlags.rsaSHA2_512) != 0 {
                return "rsa-sha2-512"
            }
            if (flags & SSHSignatureFlags.rsaSHA2_256) != 0 {
                return "rsa-sha2-256"
            }
            // Strictly reject legacy SHA-1 (flags == 0 or SSH_AGENT_OLD_SIGNATURE).
            throw SSHAgentError.unsupportedSignatureFlags(flags)
        }
    }
}

// MARK: - SSH Binary Wire Reader & Writer (RFC 4251)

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

    public mutating func readUInt8() throws -> UInt8 {
        guard offset < data.endIndex else {
            throw SSHAgentError.truncatedPacket
        }
        let value = data[offset]
        offset = data.index(after: offset)
        return value
    }

    public mutating func readBool() throws -> Bool {
        let raw = try readUInt8()
        return raw != 0
    }

    public mutating func readUInt32() throws -> UInt32 {
        guard remainingCount >= 4 else {
            throw SSHAgentError.truncatedPacket
        }
        let b0 = UInt32(data[offset])
        let b1 = UInt32(data[offset + 1])
        let b2 = UInt32(data[offset + 2])
        let b3 = UInt32(data[offset + 3])
        offset += 4
        return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    }

    public mutating func readBytes(_ count: Int) throws -> Data {
        guard count >= 0, count <= remainingCount else {
            throw SSHAgentError.truncatedPacket
        }
        let end = offset + count
        let slice = Data(data[offset..<end])
        offset = end
        return slice
    }

    public mutating func readStringData() throws -> Data {
        let length = Int(try readUInt32())
        guard length <= remainingCount else {
            throw SSHAgentError.truncatedPacket
        }
        return try readBytes(length)
    }

    public mutating func readString() throws -> String {
        let raw = try readStringData()
        guard let string = String(data: raw, encoding: .utf8) else {
            throw SSHAgentError.malformedPacket
        }
        return string
    }

    /// Reads a canonical non-negative RFC 4251 `mpint` and returns its minimal
    /// unsigned big-endian magnitude (empty `Data` represents zero).
    public mutating func readMPIntPositive() throws -> Data {
        let raw = try readStringData()
        if raw.isEmpty {
            return Data()
        }
        // Reject negative two's complement integers (high bit set).
        if (raw[raw.startIndex] & 0x80) != 0 {
            throw SSHAgentError.invalidKeyFormat
        }
        if raw[raw.startIndex] == 0x00 {
            // Canonical mpint has leading 0x00 ONLY when next byte has high bit set.
            guard raw.count >= 2, (raw[raw.startIndex + 1] & 0x80) != 0 else {
                throw SSHAgentError.invalidKeyFormat
            }
            return Data(raw[(raw.startIndex + 1)...])
        }
        return raw
    }

    public mutating func readRemaining() -> Data {
        let slice = Data(data[offset..<data.endIndex])
        offset = data.endIndex
        return slice
    }
}

/// Zero-copy SSH wire reader operating directly on an `UnsafeRawBufferPointer`
/// so private key material is never copied into unmanaged Swift `Data` buffers.
struct SecureWireReader {
    let bytes: UnsafeRawBufferPointer
    var offset: Int = 0

    init(_ bytes: UnsafeRawBufferPointer) {
        self.bytes = bytes
    }

    var remainingCount: Int {
        bytes.count - offset
    }

    var isAtEnd: Bool {
        offset == bytes.count
    }

    mutating func readUInt8() throws -> UInt8 {
        guard offset < bytes.count else {
            throw SSHAgentError.invalidKeyFormat
        }
        let value = bytes[offset]
        offset += 1
        return value
    }

    mutating func readUInt32() throws -> UInt32 {
        guard remainingCount >= 4 else {
            throw SSHAgentError.invalidKeyFormat
        }
        let b0 = UInt32(bytes[offset])
        let b1 = UInt32(bytes[offset + 1])
        let b2 = UInt32(bytes[offset + 2])
        let b3 = UInt32(bytes[offset + 3])
        offset += 4
        return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    }

    mutating func readBytesRange(_ count: Int) throws -> Range<Int> {
        guard count >= 0, count <= remainingCount else {
            throw SSHAgentError.invalidKeyFormat
        }
        let range = offset..<(offset + count)
        offset += count
        return range
    }

    mutating func readStringRange() throws -> Range<Int> {
        let length = Int(try readUInt32())
        return try readBytesRange(length)
    }

    mutating func readASCIIString() throws -> String {
        let range = try readStringRange()
        let slice = UnsafeRawBufferPointer(rebasing: bytes[range])
        guard let string = String(bytes: slice, encoding: .utf8) else {
            throw SSHAgentError.invalidKeyFormat
        }
        return string
    }

    /// Reads a canonical non-negative RFC 4251 `mpint` and returns the byte range
    /// of its minimal unsigned big-endian magnitude inside `bytes`.
    mutating func readMPIntPositiveRange() throws -> Range<Int> {
        let range = try readStringRange()
        if range.isEmpty {
            return range
        }
        if (bytes[range.lowerBound] & 0x80) != 0 {
            throw SSHAgentError.invalidKeyFormat
        }
        if bytes[range.lowerBound] == 0x00 {
            guard range.count >= 2, (bytes[range.lowerBound + 1] & 0x80) != 0 else {
                throw SSHAgentError.invalidKeyFormat
            }
            return (range.lowerBound + 1)..<range.upperBound
        }
        return range
    }

    mutating func readRemainingRange() -> Range<Int> {
        let range = offset..<bytes.count
        offset = bytes.count
        return range
    }
}

/// Builder for RFC 4251 SSH binary wire payloads.
public struct SSHWireWriter: Sendable {
    public private(set) var data: Data

    public init(capacity: Int = 0) {
        self.data = Data(capacity: capacity)
    }

    public mutating func writeUInt8(_ value: UInt8) {
        data.append(value)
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

    public mutating func writeString(_ bytes: Data) {
        writeUInt32(UInt32(bytes.count))
        data.append(bytes)
    }

    public mutating func writeString(_ string: String) {
        let utf8 = Data(string.utf8)
        writeString(utf8)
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

// MARK: - Strict Canonical ASN.1 DER Reader & Writer

struct DERReader {
    let bytes: UnsafeRawBufferPointer
    var offset: Int

    init(_ bytes: UnsafeRawBufferPointer, offset: Int = 0) {
        self.bytes = bytes
        self.offset = offset
    }

    var isAtEnd: Bool {
        offset == bytes.count
    }

    func peekTag() -> UInt8? {
        guard offset < bytes.count else { return nil }
        return bytes[offset]
    }

    mutating func readElement(expectedTag: UInt8) throws -> Range<Int> {
        guard offset < bytes.count, bytes[offset] == expectedTag else {
            throw SSHAgentError.invalidKeyFormat
        }
        offset += 1
        let length = try readLength()
        guard offset + length <= bytes.count else {
            throw SSHAgentError.invalidKeyFormat
        }
        let range = offset..<(offset + length)
        offset += length
        return range
    }

    mutating func readOptionalElement(tag: UInt8) throws -> Range<Int>? {
        guard offset < bytes.count, bytes[offset] == tag else {
            return nil
        }
        return try readElement(expectedTag: tag)
    }

    mutating func readOID() throws -> [UInt8] {
        let range = try readElement(expectedTag: 0x06)
        guard !range.isEmpty else {
            throw SSHAgentError.invalidKeyFormat
        }
        return Array(bytes[range])
    }

    /// Reads a canonical non-negative DER `INTEGER` and returns the byte range of its
    /// minimal unsigned big-endian magnitude (empty range represents zero).
    mutating func readUnsignedIntegerRange() throws -> Range<Int> {
        let range = try readElement(expectedTag: 0x02)
        guard !range.isEmpty else {
            throw SSHAgentError.invalidKeyFormat
        }
        let first = bytes[range.lowerBound]
        // Reject negative integers.
        if (first & 0x80) != 0 {
            throw SSHAgentError.invalidKeyFormat
        }
        if first == 0x00 {
            if range.count == 1 {
                // Canonical encoding of zero: 0x02 0x01 0x00.
                return range.upperBound..<range.upperBound
            }
            // Leading zero byte is canonical ONLY when the next byte has high bit set.
            guard (bytes[range.lowerBound + 1] & 0x80) != 0 else {
                throw SSHAgentError.invalidKeyFormat
            }
            return (range.lowerBound + 1)..<range.upperBound
        }
        return range
    }

    mutating func readSmallInteger() throws -> Int {
        let range = try readUnsignedIntegerRange()
        if range.isEmpty { return 0 }
        guard range.count <= 4 else {
            throw SSHAgentError.invalidKeyFormat
        }
        var value = 0
        for i in range {
            value = (value << 8) | Int(bytes[i])
        }
        return value
    }

    private mutating func readLength() throws -> Int {
        guard offset < bytes.count else {
            throw SSHAgentError.invalidKeyFormat
        }
        let first = bytes[offset]
        offset += 1
        if first < 0x80 {
            return Int(first)
        }
        let byteCount = Int(first & 0x7F)
        guard byteCount >= 1, byteCount <= 4, offset + byteCount <= bytes.count else {
            throw SSHAgentError.invalidKeyFormat
        }
        // Canonical DER forbids leading 0x00 length bytes.
        guard bytes[offset] != 0x00 else {
            throw SSHAgentError.invalidKeyFormat
        }
        var length = 0
        for _ in 0..<byteCount {
            length = (length << 8) | Int(bytes[offset])
            offset += 1
        }
        // Canonical DER requires long-form length to be >= 0x80.
        guard length >= 0x80 else {
            throw SSHAgentError.invalidKeyFormat
        }
        return length
    }
}

enum DERWriter {
    static func lengthBytes(_ length: Int) -> [UInt8] {
        if length < 0x80 {
            return [UInt8(length)]
        } else if length <= 0xFF {
            return [0x81, UInt8(length)]
        } else if length <= 0xFFFF {
            return [0x82, UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
        } else if length <= 0xFF_FFFF {
            return [
                0x83,
                UInt8((length >> 16) & 0xFF),
                UInt8((length >> 8) & 0xFF),
                UInt8(length & 0xFF),
            ]
        } else {
            return [
                0x84,
                UInt8((length >> 24) & 0xFF),
                UInt8((length >> 16) & 0xFF),
                UInt8((length >> 8) & 0xFF),
                UInt8(length & 0xFF),
            ]
        }
    }

    /// Computes exact encoded DER `INTEGER` byte count for an unsigned big-endian magnitude.
    static func unsignedIntegerEncodedLength(_ magnitude: [UInt8]) -> Int {
        let trimmed = stripLeadingZeros(magnitude)
        if trimmed.isEmpty {
            return 3 // 02 01 00
        }
        let needsSignPad = (trimmed[trimmed.startIndex] & 0x80) != 0
        let payloadLen = trimmed.count + (needsSignPad ? 1 : 0)
        return 1 + lengthBytes(payloadLen).count + payloadLen
    }

    /// Writes a canonical DER `INTEGER` for an unsigned big-endian magnitude directly into `dest`.
    static func writeUnsignedInteger(
        _ magnitude: [UInt8],
        into dest: UnsafeMutableRawBufferPointer,
        at offset: inout Int
    ) {
        let trimmed = stripLeadingZeros(magnitude)
        if trimmed.isEmpty {
            dest[offset] = 0x02
            dest[offset + 1] = 0x01
            dest[offset + 2] = 0x00
            offset += 3
            return
        }
        let needsSignPad = (trimmed[trimmed.startIndex] & 0x80) != 0
        let payloadLen = trimmed.count + (needsSignPad ? 1 : 0)
        let lenBytes = lengthBytes(payloadLen)
        dest[offset] = 0x02
        offset += 1
        for b in lenBytes {
            dest[offset] = b
            offset += 1
        }
        if needsSignPad {
            dest[offset] = 0x00
            offset += 1
        }
        for b in trimmed {
            dest[offset] = b
            offset += 1
        }
    }

    static func encodeUnsignedInteger(_ magnitude: Data) -> Data {
        var bytes = Array(magnitude)
        defer { bytes.withUnsafeMutableBytes(SecureBytes.erase) }
        let total = unsignedIntegerEncodedLength(bytes)
        var out = Data(count: total)
        out.withUnsafeMutableBytes { dest in
            var offset = 0
            writeUnsignedInteger(bytes, into: dest, at: &offset)
        }
        return out
    }

    static func encodeSequence(_ content: Data) -> Data {
        let lenBytes = lengthBytes(content.count)
        var out = Data(capacity: 1 + lenBytes.count + content.count)
        out.append(0x30)
        out.append(contentsOf: lenBytes)
        out.append(content)
        return out
    }

    private static func stripLeadingZeros(_ bytes: [UInt8]) -> ArraySlice<UInt8> {
        var idx = bytes.startIndex
        while idx < bytes.endIndex, bytes[idx] == 0x00 {
            idx += 1
        }
        return bytes[idx..<bytes.endIndex]
    }
}

// MARK: - PEM Armor Decoding into SecretBox

struct PEMDocument: ~Copyable {
    let label: String
    let body: SecretBox

    static func decode(from rawBytes: UnsafeRawBufferPointer) throws -> PEMDocument {
        // Reject oversized inputs (256 KiB cap covers up to 8192-bit keys comfortably).
        guard !rawBytes.isEmpty, rawBytes.count <= 262_144 else {
            throw SSHAgentError.invalidKeyFormat
        }

        // Convert UTF-8 ASCII lines into a mutable byte buffer that we wipe on exit.
        var working = [UInt8](rawBytes)
        defer { working.withUnsafeMutableBytes(SecureBytes.erase) }

        let lines = splitLines(working)
        guard !lines.isEmpty else {
            throw SSHAgentError.invalidKeyFormat
        }

        var beginIndex: Int?
        var label: String?
        for i in 0..<lines.count {
            let trimmed = trimASCIIWhitespace(lines[i])
            if trimmed.isEmpty { continue }
            if let extracted = extractPEMHeader(trimmed, prefix: "-----BEGIN ", suffix: "-----") {
                beginIndex = i
                label = extracted
                break
            } else {
                // Reject garbage before PEM header.
                throw SSHAgentError.invalidKeyFormat
            }
        }

        guard let startLine = beginIndex, let headerLabel = label, !headerLabel.isEmpty else {
            throw SSHAgentError.invalidKeyFormat
        }

        if headerLabel == "ENCRYPTED PRIVATE KEY" {
            throw SSHAgentError.encryptedKeyUnsupported
        }

        let expectedEndMarker = Array("-----END \(headerLabel)-----".utf8)
        var endIndex: Int?
        var base64Bytes: [UInt8] = []
        base64Bytes.reserveCapacity(working.count)
        defer { base64Bytes.withUnsafeMutableBytes(SecureBytes.erase) }

        for i in (startLine + 1)..<lines.count {
            let trimmed = trimASCIIWhitespace(lines[i])
            if trimmed.isEmpty { continue }
            if trimmed.elementsEqual(expectedEndMarker) {
                endIndex = i
                break
            }
            // Detect legacy PEM encryption headers (Proc-Type / DEK-Info).
            if hasCaseInsensitivePrefix(trimmed, "proc-type:") || hasCaseInsensitivePrefix(trimmed, "dek-info:") {
                throw SSHAgentError.encryptedKeyUnsupported
            }
            // Reject any other colon-delimited headers inside PEM body.
            if trimmed.contains(UInt8(ascii: ":")) {
                throw SSHAgentError.invalidKeyFormat
            }
            base64Bytes.append(contentsOf: trimmed)
        }

        guard let stopLine = endIndex else {
            throw SSHAgentError.invalidKeyFormat
        }

        // Reject trailing non-whitespace content after END marker.
        for i in (stopLine + 1)..<lines.count {
            if !trimASCIIWhitespace(lines[i]).isEmpty {
                throw SSHAgentError.invalidKeyFormat
            }
        }

        guard !base64Bytes.isEmpty else {
            throw SSHAgentError.invalidKeyFormat
        }

        let decodedBox = try decodeStrictBase64IntoSecretBox(base64Bytes)
        return PEMDocument(label: headerLabel, body: decodedBox)
    }

    private static func splitLines(_ bytes: [UInt8]) -> [ArraySlice<UInt8>] {
        var result: [ArraySlice<UInt8>] = []
        var lineStart = 0
        for i in 0..<bytes.count {
            if bytes[i] == 0x0A { // '\n'
                var lineEnd = i
                if lineEnd > lineStart, bytes[lineEnd - 1] == 0x0D { // '\r'
                    lineEnd -= 1
                }
                result.append(bytes[lineStart..<lineEnd])
                lineStart = i + 1
            }
        }
        if lineStart <= bytes.count {
            var lineEnd = bytes.count
            if lineEnd > lineStart, bytes[lineEnd - 1] == 0x0D {
                lineEnd -= 1
            }
            result.append(bytes[lineStart..<lineEnd])
        }
        return result
    }

    private static func trimASCIIWhitespace(_ slice: ArraySlice<UInt8>) -> ArraySlice<UInt8> {
        var start = slice.startIndex
        var end = slice.endIndex
        while start < end, isASCIIWhitespace(slice[start]) { start += 1 }
        while end > start, isASCIIWhitespace(slice[end - 1]) { end -= 1 }
        return slice[start..<end]
    }

    private static func isASCIIWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09 || byte == 0x0D || byte == 0x0A
    }

    private static func extractPEMHeader(_ line: ArraySlice<UInt8>, prefix: String, suffix: String) -> String? {
        let prefixBytes = Array(prefix.utf8)
        let suffixBytes = Array(suffix.utf8)
        guard line.count > prefixBytes.count + suffixBytes.count,
              line.starts(with: prefixBytes),
              line.suffix(suffixBytes.count).elementsEqual(suffixBytes) else {
            return nil
        }
        let middle = line.dropFirst(prefixBytes.count).dropLast(suffixBytes.count)
        return String(bytes: middle, encoding: .ascii)
    }

    private static func hasCaseInsensitivePrefix(_ line: ArraySlice<UInt8>, _ lowercasePrefix: String) -> Bool {
        let prefixBytes = Array(lowercasePrefix.utf8)
        guard line.count >= prefixBytes.count else { return false }
        var idx = line.startIndex
        for expected in prefixBytes {
            let b = line[idx]
            let lower = (b >= 65 && b <= 90) ? (b + 32) : b
            if lower != expected { return false }
            idx = line.index(after: idx)
        }
        return true
    }

    private static func decodeStrictBase64IntoSecretBox(_ encoded: [UInt8]) throws -> SecretBox {
        guard encoded.count % 4 == 0, !encoded.isEmpty else {
            throw SSHAgentError.invalidKeyFormat
        }
        var padCount = 0
        if encoded[encoded.count - 1] == UInt8(ascii: "=") {
            padCount += 1
            if encoded[encoded.count - 2] == UInt8(ascii: "=") {
                padCount += 1
            }
        }

        let outLength = (encoded.count / 4) * 3 - padCount
        var box = SecretBox(count: outLength)
        try box.withUnsafeMutableBytes { dest in
            var outIdx = 0
            var i = 0
            while i < encoded.count {
                let c0 = encoded[i]
                let c1 = encoded[i + 1]
                let c2 = encoded[i + 2]
                let c3 = encoded[i + 3]
                let isLastBlock = (i + 4 == encoded.count)

                guard let v0 = base64Value(c0), let v1 = base64Value(c1) else {
                    throw SSHAgentError.invalidKeyFormat
                }

                if isLastBlock && padCount == 2 {
                    guard c2 == UInt8(ascii: "="), c3 == UInt8(ascii: "=") else {
                        throw SSHAgentError.invalidKeyFormat
                    }
                    // Canonical padding bits must be zero.
                    guard (v1 & 0x0F) == 0 else {
                        throw SSHAgentError.invalidKeyFormat
                    }
                    dest[outIdx] = (v0 << 2) | (v1 >> 4)
                    outIdx += 1
                } else if isLastBlock && padCount == 1 {
                    guard let v2 = base64Value(c2), c3 == UInt8(ascii: "=") else {
                        throw SSHAgentError.invalidKeyFormat
                    }
                    guard (v2 & 0x03) == 0 else {
                        throw SSHAgentError.invalidKeyFormat
                    }
                    dest[outIdx] = (v0 << 2) | (v1 >> 4)
                    dest[outIdx + 1] = ((v1 & 0x0F) << 4) | (v2 >> 2)
                    outIdx += 2
                } else {
                    guard let v2 = base64Value(c2), let v3 = base64Value(c3) else {
                        throw SSHAgentError.invalidKeyFormat
                    }
                    dest[outIdx] = (v0 << 2) | (v1 >> 4)
                    dest[outIdx + 1] = ((v1 & 0x0F) << 4) | (v2 >> 2)
                    dest[outIdx + 2] = ((v2 & 0x03) << 6) | v3
                    outIdx += 3
                }
                i += 4
            }
        }
        return box
    }

    private static func base64Value(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 65...90: return byte - 65        // 'A'...'Z'
        case 97...122: return byte - 71       // 'a'...'z'
        case 48...57: return byte + 4         // '0'...'9'
        case 43: return 62                    // '+'
        case 47: return 63                    // '/'
        default: return nil
        }
    }
}

// MARK: - Public Key Encoding & Fingerprinting

/// SSH wire public key encoding, authorized_keys parsing, and SHA-256 fingerprinting.
public enum SSHKeyEncoding {
    /// Computes the canonical OpenSSH SHA-256 fingerprint (`SHA256:<unpadded-base64>`).
    public static func fingerprint(forPublicKeyBlob blob: Data) -> String {
        let digest = SHA256.hash(data: blob)
        let encoded = Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
        return "SHA256:\(encoded)"
    }

    /// Extracts the SSH algorithm name prefix from a wire-encoded public key blob.
    public static func algorithmName(fromPublicKeyBlob blob: Data) throws -> String {
        var reader = SSHWireReader(blob)
        let name = try reader.readString()
        guard !name.isEmpty else {
            throw SSHAgentError.invalidPublicKey
        }
        return name
    }

    /// Encodes a 32-byte raw Ed25519 public key into its SSH wire blob.
    public static func encodeEd25519PublicKey(_ rawPublicKey: Data) throws -> Data {
        guard rawPublicKey.count == 32 else {
            throw SSHAgentError.invalidPublicKey
        }
        var writer = SSHWireWriter(capacity: 51)
        writer.writeString(SSHKeyAlgorithm.ed25519.rawValue)
        writer.writeString(rawPublicKey)
        return writer.data
    }

    /// Encodes an uncompressed SEC1 ECDSA public key (`0x04 || x || y`) into its SSH wire blob.
    public static func encodeECDSAPublicKey(
        algorithm: SSHKeyAlgorithm,
        x963PublicKey: Data
    ) throws -> Data {
        guard let curveName = algorithm.ecdsaCurveName,
              let expectedPointCount = algorithm.ecdsaUncompressedPointByteCount,
              x963PublicKey.count == expectedPointCount,
              x963PublicKey.first == 0x04 else {
            throw SSHAgentError.invalidPublicKey
        }
        var writer = SSHWireWriter()
        writer.writeString(algorithm.rawValue)
        writer.writeString(curveName)
        writer.writeString(x963PublicKey)
        return writer.data
    }

    /// Encodes an RSA public key `(e, n)` (unsigned big-endian magnitudes) into its SSH wire blob.
    public static func encodeRSAPublicKey(e: Data, n: Data) throws -> Data {
        guard !e.isEmpty, !n.isEmpty else {
            throw SSHAgentError.invalidPublicKey
        }
        var writer = SSHWireWriter()
        writer.writeString(SSHKeyAlgorithm.rsa.rawValue)
        writer.writeMPInt(unsignedBigEndian: e)
        writer.writeMPInt(unsignedBigEndian: n)
        return writer.data
    }

    /// Parses an OpenSSH public key line (`<algorithm> <base64-blob> [comment]`).
    public static func parseAuthorizedPublicKey(
        _ line: String
    ) throws -> (algorithm: String, blob: Data, comment: String) {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw SSHAgentError.invalidPublicKey
        }

        let parts = trimmed.split(maxSplits: 2, omittingEmptySubsequences: true) {
            $0 == " " || $0 == "\t"
        }
        guard parts.count >= 2 else {
            throw SSHAgentError.invalidPublicKey
        }

        let algorithm = String(parts[0])
        let base64Blob = String(parts[1])
        let comment = parts.count == 3 ? String(parts[2]).trimmingCharacters(in: .whitespaces) : ""

        guard let blob = Data(base64Encoded: base64Blob), !blob.isEmpty else {
            throw SSHAgentError.invalidPublicKey
        }

        let embeddedAlgorithm = try algorithmName(fromPublicKeyBlob: blob)
        guard embeddedAlgorithm == algorithm else {
            throw SSHAgentError.invalidPublicKey
        }

        // Validate key structure by algorithm if it is one of our supported algorithms.
        try validatePublicKeyBlob(blob)
        return (algorithm: algorithm, blob: blob, comment: comment)
    }

    /// Formats a wire public key blob into an OpenSSH authorized_keys line.
    public static func formatAuthorizedPublicKey(blob: Data, comment: String = "") throws -> String {
        let algorithm = try algorithmName(fromPublicKeyBlob: blob)
        let encoded = blob.base64EncodedString()
        let cleanedComment = comment.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleanedComment.isEmpty {
            return "\(algorithm) \(encoded)"
        }
        return "\(algorithm) \(encoded) \(cleanedComment)"
    }

    /// Performs structural validation of a supported SSH wire public key blob.
    public static func validatePublicKeyBlob(_ blob: Data) throws {
        var reader = SSHWireReader(blob)
        let algorithmName = try reader.readString()
        guard let algorithm = SSHKeyAlgorithm(rawValue: algorithmName) else {
            throw SSHAgentError.unsupportedKeyAlgorithm(algorithmName)
        }
        switch algorithm {
        case .ed25519:
            let pk = try reader.readStringData()
            guard reader.isAtEnd, pk.count == 32 else {
                throw SSHAgentError.invalidPublicKey
            }
            _ = try Curve25519.Signing.PublicKey(rawRepresentation: pk)

        case .ecdsaP256:
            let curve = try reader.readString()
            let point = try reader.readStringData()
            guard reader.isAtEnd, curve == "nistp256", point.count == 65, point.first == 0x04 else {
                throw SSHAgentError.invalidPublicKey
            }
            _ = try P256.Signing.PublicKey(x963Representation: point)

        case .ecdsaP384:
            let curve = try reader.readString()
            let point = try reader.readStringData()
            guard reader.isAtEnd, curve == "nistp384", point.count == 97, point.first == 0x04 else {
                throw SSHAgentError.invalidPublicKey
            }
            _ = try P384.Signing.PublicKey(x963Representation: point)

        case .ecdsaP521:
            let curve = try reader.readString()
            let point = try reader.readStringData()
            guard reader.isAtEnd, curve == "nistp521", point.count == 133, point.first == 0x04 else {
                throw SSHAgentError.invalidPublicKey
            }
            _ = try P521.Signing.PublicKey(x963Representation: point)

        case .rsa:
            let e = try reader.readMPIntPositive()
            let n = try reader.readMPIntPositive()
            guard reader.isAtEnd else {
                throw SSHAgentError.invalidPublicKey
            }
            try SSHRSAKey.validatePublicComponents(e: e, n: n)
        }
    }
}
