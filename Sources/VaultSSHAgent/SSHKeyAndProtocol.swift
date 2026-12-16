import CryptoKit
import Foundation
import VaultPrimitives

// MARK: - Errors

public enum SSHAgentError: Error, Sendable, Equatable, LocalizedError {
    case unsupportedKeyFormat(String)
    case encryptedPrivateKeyNotSupported
    case malformedKey(String)
    case signingFailed(String)
    case malformedWireFrame(String)
    case frameTooLarge(Int)
    case socketPathTooLong(Int)
    case socketSetupFailed(String)
    case peerAuthenticationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .unsupportedKeyFormat(let detail):
            return "Unsupported SSH key format: \(detail)"
        case .encryptedPrivateKeyNotSupported:
            return "Passphrase-encrypted SSH private keys are not supported."
        case .malformedKey(let detail):
            return "Malformed SSH key: \(detail)"
        case .signingFailed(let detail):
            return "SSH signing failed: \(detail)"
        case .malformedWireFrame(let detail):
            return "Malformed SSH agent frame: \(detail)"
        case .frameTooLarge(let size):
            return "SSH agent frame exceeds maximum size (\(size) bytes)."
        case .socketPathTooLong(let length):
            return "SSH agent socket path exceeds Unix domain limit (\(length) bytes)."
        case .socketSetupFailed(let detail):
            return "SSH agent socket setup failed: \(detail)"
        case .peerAuthenticationFailed(let detail):
            return "SSH agent peer authentication failed: \(detail)"
        }
    }
}

// MARK: - RFC 4251 Wire Codec

public struct SSHWireReader {
    private let bytes: [UInt8]
    private var offset: Int = 0

    public init(data: Data) {
        self.bytes = Array(data)
    }

    public init(bytes: [UInt8]) {
        self.bytes = bytes
    }

    public var remainingCount: Int { bytes.count - offset }
    public var isAtEnd: Bool { offset == bytes.count }

    public mutating func readByte() throws -> UInt8 {
        guard offset < bytes.count else {
            throw SSHAgentError.malformedWireFrame("Unexpected EOF reading byte")
        }
        defer { offset += 1 }
        return bytes[offset]
    }

    public mutating func readUInt32() throws -> UInt32 {
        guard offset + 4 <= bytes.count else {
            throw SSHAgentError.malformedWireFrame("Unexpected EOF reading uint32")
        }
        let v = (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
        offset += 4
        return v
    }

    public mutating func readRawBytes(count: Int) throws -> Data {
        guard count >= 0, offset + count <= bytes.count else {
            throw SSHAgentError.malformedWireFrame("Unexpected EOF reading \(count) bytes")
        }
        let slice = Data(bytes[offset..<(offset + count)])
        offset += count
        return slice
    }

    public mutating func readLengthPrefixedData(maxLength: Int = 256 * 1024) throws -> Data {
        let len = Int(try readUInt32())
        guard len <= maxLength else {
            throw SSHAgentError.frameTooLarge(len)
        }
        return try readRawBytes(count: len)
    }

    public mutating func readString(maxLength: Int = 64 * 1024) throws -> String {
        let raw = try readLengthPrefixedData(maxLength: maxLength)
        guard let str = String(data: raw, encoding: .utf8) else {
            throw SSHAgentError.malformedWireFrame("Invalid UTF-8 string")
        }
        return str
    }

    public mutating func readMPIntUnsignedBytes(maxLength: Int = 1024) throws -> Data {
        let raw = try readLengthPrefixedData(maxLength: maxLength)
        if let first = raw.first, (first & 0x80) != 0 {
            throw SSHAgentError.malformedKey("Negative mpint")
        }
        var trimmed = raw
        while trimmed.first == 0x00 && trimmed.count > 1 {
            trimmed.removeFirst()
        }
        return trimmed
    }

    public mutating func remainingBytes() -> Data {
        let slice = Data(bytes[offset...])
        offset = bytes.count
        return slice
    }
}

public struct SSHWireWriter {
    public private(set) var data = Data()

    public init() {}

    public mutating func writeByte(_ value: UInt8) {
        data.append(value)
    }

    public mutating func writeUInt32(_ value: UInt32) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }

    public mutating func writeLengthPrefixed(_ bytes: Data) {
        writeUInt32(UInt32(bytes.count))
        data.append(bytes)
    }

    public mutating func writeString(_ string: String) {
        writeLengthPrefixed(Data(string.utf8))
    }

    public mutating func writeMPIntUnsigned(_ raw: Data) {
        var bytes = Data(raw)
        while bytes.first == 0x00 && bytes.count > 1 {
            bytes.removeFirst()
        }
        guard let first = bytes.first else {
            writeUInt32(0)
            return
        }
        if bytes.count == 1 && first == 0x00 {
            writeUInt32(0)
            return
        }
        if (first & 0x80) != 0 {
            var prefixed = Data([0x00])
            prefixed.append(bytes)
            writeLengthPrefixed(prefixed)
        } else {
            writeLengthPrefixed(bytes)
        }
    }
}

// MARK: - Public Key Encoding

public struct SSHPublicKey: Sendable, Equatable, Hashable {
    public let keyType: String
    public let wireBlob: Data
    public let comment: String

    public init(keyType: String, wireBlob: Data, comment: String = "") {
        self.keyType = keyType
        self.wireBlob = wireBlob
        self.comment = comment
    }

    public var sha256Fingerprint: String {
        let digest = SHA256.hash(data: wireBlob)
        let b64 = Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
        return "SHA256:\(b64)"
    }

    public var authorizedKeysLine: String {
        let b64 = wireBlob.base64EncodedString()
        return comment.isEmpty ? "\(keyType) \(b64)" : "\(keyType) \(b64) \(comment)"
    }
}

public enum SSHKeyEncoding {
    public static func parseAuthorizedPublicKey(_ line: String) throws -> SSHPublicKey {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: \.isWhitespace)
        guard parts.count >= 2 else {
            throw SSHAgentError.malformedKey("Expected '<type> <base64> [comment]'")
        }
        let declaredType = String(parts[0])
        guard let blob = Data(base64Encoded: String(parts[1])), !blob.isEmpty else {
            throw SSHAgentError.malformedKey("Invalid base64 public key blob")
        }
        var reader = SSHWireReader(data: blob)
        let blobType = try reader.readString()
        guard blobType == declaredType else {
            throw SSHAgentError.malformedKey("Key type mismatch: \(declaredType) vs \(blobType)")
        }
        let comment = parts.count == 3 ? String(parts[2]) : ""
        return SSHPublicKey(keyType: blobType, wireBlob: blob, comment: comment)
    }

    public static func extractPEMBlock(_ pem: String, expectedLabel: String) throws -> Data {
        let beginMarker = "-----BEGIN \(expectedLabel)-----"
        let endMarker = "-----END \(expectedLabel)-----"
        guard let beginRange = pem.range(of: beginMarker),
              let endRange = pem.range(of: endMarker, range: beginRange.upperBound..<pem.endIndex) else {
            throw SSHAgentError.unsupportedKeyFormat("Expected \(beginMarker)")
        }
        let body = pem[beginRange.upperBound..<endRange.lowerBound]
            .filter { !$0.isWhitespace }
        guard !body.isEmpty, let decoded = Data(base64Encoded: String(body)) else {
            throw SSHAgentError.malformedKey("Invalid base64 in PEM body")
        }
        return decoded
    }
}

// MARK: - OpenSSH Signing Key (Ed25519 + ECDSA P-256/P-384/P-521)

public struct SSHSigningKey: ~Copyable, @unchecked Sendable {
    private enum Storage {
        case ed25519(Curve25519.Signing.PrivateKey)
        case p256(P256.Signing.PrivateKey)
        case p384(P384.Signing.PrivateKey)
        case p521(P521.Signing.PrivateKey)
    }

    private let storage: Storage
    public let publicKey: SSHPublicKey

    private init(storage: Storage, publicKey: SSHPublicKey) {
        self.storage = storage
        self.publicKey = publicKey
    }

    /// Parses an unencrypted OpenSSH private key (`openssh-key-v1`).
    public static func parse(privateKeyPEM: String) throws -> SSHSigningKey {
        if privateKeyPEM.contains("BEGIN ENCRYPTED PRIVATE KEY") {
            throw SSHAgentError.encryptedPrivateKeyNotSupported
        }
        var raw = try SSHKeyEncoding.extractPEMBlock(privateKeyPEM, expectedLabel: "OPENSSH PRIVATE KEY")
        defer { raw.withUnsafeMutableBytes(SecureBytes.erase) }

        let magic = Data("openssh-key-v1\0".utf8)
        guard raw.starts(with: magic) else {
            throw SSHAgentError.malformedKey("Missing openssh-key-v1 magic header")
        }

        var reader = SSHWireReader(data: raw.dropFirst(magic.count))
        let cipherName = try reader.readString()
        let kdfName = try reader.readString()
        _ = try reader.readLengthPrefixedData() // kdfOptions
        guard cipherName == "none" && kdfName == "none" else {
            throw SSHAgentError.encryptedPrivateKeyNotSupported
        }

        let keyCount = try reader.readUInt32()
        guard keyCount == 1 else {
            throw SSHAgentError.unsupportedKeyFormat("Expected 1 key, found \(keyCount)")
        }

        let pubBlob = try reader.readLengthPrefixedData()
        var privBlock = try reader.readLengthPrefixedData()
        defer { privBlock.withUnsafeMutableBytes(SecureBytes.erase) }

        var priv = SSHWireReader(data: privBlock)
        let check1 = try priv.readUInt32()
        let check2 = try priv.readUInt32()
        guard check1 == check2 else {
            throw SSHAgentError.malformedKey("OpenSSH checkint mismatch")
        }

        let keyType = try priv.readString()
        let storage: Storage
        let derivedPubBlob: Data

        switch keyType {
        case "ssh-ed25519":
            let pk = try priv.readLengthPrefixedData()
            var sk = try priv.readLengthPrefixedData()
            defer { sk.withUnsafeMutableBytes(SecureBytes.erase) }
            guard pk.count == 32, sk.count == 64 else {
                throw SSHAgentError.malformedKey("Invalid Ed25519 key lengths")
            }
            let seed = Data(sk.prefix(32))
            let skPub = Data(sk.suffix(32))
            let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
            let pubMatches = pk.withUnsafeBytes { pkBuf in
                skPub.withUnsafeBytes { skPubBuf in
                    SecureBytes.constantTimeEqual(pkBuf, skPubBuf)
                }
            }
            guard pubMatches else {
                throw SSHAgentError.malformedKey("Ed25519 public key mismatch")
            }
            let actualPub = key.publicKey.rawRepresentation
            guard actualPub == pk else {
                throw SSHAgentError.malformedKey("Ed25519 derived public key mismatch")
            }
            var w = SSHWireWriter()
            w.writeString("ssh-ed25519")
            w.writeLengthPrefixed(actualPub)
            derivedPubBlob = w.data
            storage = .ed25519(key)

        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            let curveName = try priv.readString()
            let pubPoint = try priv.readLengthPrefixedData()
            var scalar = try priv.readMPIntUnsignedBytes()
            defer { scalar.withUnsafeMutableBytes(SecureBytes.erase) }

            let expectedCurve: String
            let scalarSize: Int
            switch keyType {
            case "ecdsa-sha2-nistp256": (expectedCurve, scalarSize) = ("nistp256", 32)
            case "ecdsa-sha2-nistp384": (expectedCurve, scalarSize) = ("nistp384", 48)
            default: (expectedCurve, scalarSize) = ("nistp521", 66)
            }
            guard curveName == expectedCurve, scalar.count <= scalarSize else {
                throw SSHAgentError.malformedKey("Invalid ECDSA curve or scalar length")
            }
            var padded = Data(repeating: 0, count: scalarSize - scalar.count)
            padded.append(scalar)
            defer { padded.withUnsafeMutableBytes(SecureBytes.erase) }

            let derivedPoint: Data
            switch keyType {
            case "ecdsa-sha2-nistp256":
                let k = try P256.Signing.PrivateKey(rawRepresentation: padded)
                derivedPoint = k.publicKey.x963Representation
                storage = .p256(k)
            case "ecdsa-sha2-nistp384":
                let k = try P384.Signing.PrivateKey(rawRepresentation: padded)
                derivedPoint = k.publicKey.x963Representation
                storage = .p384(k)
            default:
                let k = try P521.Signing.PrivateKey(rawRepresentation: padded)
                derivedPoint = k.publicKey.x963Representation
                storage = .p521(k)
            }
            guard derivedPoint == pubPoint else {
                throw SSHAgentError.malformedKey("ECDSA public key point mismatch")
            }
            var w = SSHWireWriter()
            w.writeString(keyType)
            w.writeString(curveName)
            w.writeLengthPrefixed(derivedPoint)
            derivedPubBlob = w.data

        default:
            throw SSHAgentError.unsupportedKeyFormat(keyType)
        }

        let comment = try priv.readString()
        let padding = priv.remainingBytes()
        for (i, byte) in padding.enumerated() where byte != UInt8((i + 1) & 0xFF) {
            throw SSHAgentError.malformedKey("Invalid OpenSSH private key padding")
        }
        guard derivedPubBlob == pubBlob else {
            throw SSHAgentError.malformedKey("Outer and inner public key blobs do not match")
        }

        return SSHSigningKey(
            storage: storage,
            publicKey: SSHPublicKey(keyType: keyType, wireBlob: derivedPubBlob, comment: comment)
        )
    }

    /// Parses an OpenSSH private key from a `SecretBox` UTF-8 PEM buffer.
    public static func parse(privateKeyPEMBytes: borrowing SecretBox) throws -> SSHSigningKey {
        var utf8 = privateKeyPEMBytes.withUnsafeBytes { Data($0) }
        defer { utf8.withUnsafeMutableBytes(SecureBytes.erase) }
        guard let pem = String(data: utf8, encoding: .utf8) else {
            throw SSHAgentError.malformedKey("Invalid UTF-8 in private key")
        }
        return try parse(privateKeyPEM: pem)
    }

    /// Signs `payload` and returns an RFC 4253 / OpenSSH wire-encoded signature blob.
    public borrowing func sign(_ payload: Data, flags: UInt32 = 0) throws -> Data {
        _ = flags
        var outer = SSHWireWriter()
        switch storage {
        case .ed25519(let key):
            let sig = try key.signature(for: payload)
            outer.writeString("ssh-ed25519")
            outer.writeLengthPrefixed(sig)
        case .p256(let key):
            let raw = try key.signature(for: payload).rawRepresentation
            outer.writeString("ecdsa-sha2-nistp256")
            outer.writeLengthPrefixed(Self.encodeECDSASig(raw, half: 32))
        case .p384(let key):
            let raw = try key.signature(for: payload).rawRepresentation
            outer.writeString("ecdsa-sha2-nistp384")
            outer.writeLengthPrefixed(Self.encodeECDSASig(raw, half: 48))
        case .p521(let key):
            let raw = try key.signature(for: payload).rawRepresentation
            outer.writeString("ecdsa-sha2-nistp521")
            outer.writeLengthPrefixed(Self.encodeECDSASig(raw, half: 66))
        }
        return outer.data
    }

    /// Verifies an OpenSSH wire signature blob against a wire public key blob and payload.
    public static func verify(
        signatureBlob: Data,
        over payload: Data,
        publicKeyBlob: Data
    ) throws -> Bool {
        var pubReader = SSHWireReader(data: publicKeyBlob)
        let pubType = try pubReader.readString()
        var sigReader = SSHWireReader(data: signatureBlob)
        let sigType = try sigReader.readString()
        let sigBytes = try sigReader.readLengthPrefixedData()
        guard sigType == pubType else { return false }

        switch pubType {
        case "ssh-ed25519":
            let rawPub = try pubReader.readLengthPrefixedData()
            let key = try Curve25519.Signing.PublicKey(rawRepresentation: rawPub)
            return key.isValidSignature(sigBytes, for: payload)
        case "ecdsa-sha2-nistp256":
            _ = try pubReader.readString()
            let point = try pubReader.readLengthPrefixedData()
            let key = try P256.Signing.PublicKey(x963Representation: point)
            let sig = try P256.Signing.ECDSASignature(rawRepresentation: decodeECDSASig(sigBytes, half: 32))
            return key.isValidSignature(sig, for: payload)
        case "ecdsa-sha2-nistp384":
            _ = try pubReader.readString()
            let point = try pubReader.readLengthPrefixedData()
            let key = try P384.Signing.PublicKey(x963Representation: point)
            let sig = try P384.Signing.ECDSASignature(rawRepresentation: decodeECDSASig(sigBytes, half: 48))
            return key.isValidSignature(sig, for: payload)
        case "ecdsa-sha2-nistp521":
            _ = try pubReader.readString()
            let point = try pubReader.readLengthPrefixedData()
            let key = try P521.Signing.PublicKey(x963Representation: point)
            let sig = try P521.Signing.ECDSASignature(rawRepresentation: decodeECDSASig(sigBytes, half: 66))
            return key.isValidSignature(sig, for: payload)
        default:
            return false
        }
    }

    private static func encodeECDSASig(_ raw: Data, half: Int) -> Data {
        var inner = SSHWireWriter()
        inner.writeMPIntUnsigned(raw.prefix(half))
        inner.writeMPIntUnsigned(raw.suffix(half))
        return inner.data
    }

    private static func decodeECDSASig(_ blob: Data, half: Int) throws -> Data {
        var r = SSHWireReader(data: blob)
        let rBytes = try r.readMPIntUnsignedBytes()
        let sBytes = try r.readMPIntUnsignedBytes()
        guard rBytes.count <= half, sBytes.count <= half else {
            throw SSHAgentError.malformedWireFrame("ECDSA signature component overflow")
        }
        var out = Data(repeating: 0, count: half - rBytes.count)
        out.append(rBytes)
        out.append(Data(repeating: 0, count: half - sBytes.count))
        out.append(sBytes)
        return out
    }
}

// MARK: - OpenSSH Agent Wire Protocol

public enum SSHAgentMessageType {
    public static let failure: UInt8 = 5
    public static let requestIdentities: UInt8 = 11
    public static let identitiesAnswer: UInt8 = 12
    public static let signRequest: UInt8 = 13
    public static let signResponse: UInt8 = 14
}

public struct SSHAgentIdentity: Sendable, Equatable {
    public let keyBlob: Data
    public let comment: String

    public init(keyBlob: Data, comment: String) {
        self.keyBlob = keyBlob
        self.comment = comment
    }
}

public enum SSHAgentRequest: Sendable, Equatable {
    case requestIdentities
    case signRequest(keyBlob: Data, data: Data, flags: UInt32)
    case unsupported(type: UInt8)
}

public enum SSHAgentResponse: Sendable, Equatable {
    case failure
    case identitiesAnswer([SSHAgentIdentity])
    case signResponse(signature: Data)
}

public enum SSHAgentProtocol {
    public static let maxFrameBytes = 256 * 1024

    public static func decodeFrameHeader(_ header: Data) throws -> Int {
        guard header.count == 4 else {
            throw SSHAgentError.malformedWireFrame("Frame header must be 4 bytes")
        }
        var reader = SSHWireReader(data: header)
        let length = Int(try reader.readUInt32())
        guard length > 0 else {
            throw SSHAgentError.malformedWireFrame("Empty SSH agent frame")
        }
        guard length <= maxFrameBytes else {
            throw SSHAgentError.frameTooLarge(length)
        }
        return length
    }

    public static func encodeFrame(payload: Data) throws -> Data {
        guard !payload.isEmpty, payload.count <= maxFrameBytes else {
            throw SSHAgentError.frameTooLarge(payload.count)
        }
        var writer = SSHWireWriter()
        writer.writeLengthPrefixed(payload)
        return writer.data
    }

    public static func decodeRequestPayload(_ payload: Data) throws -> SSHAgentRequest {
        var reader = SSHWireReader(data: payload)
        let type = try reader.readByte()
        switch type {
        case SSHAgentMessageType.requestIdentities:
            guard reader.isAtEnd else {
                throw SSHAgentError.malformedWireFrame("Unexpected trailing bytes on REQUEST_IDENTITIES")
            }
            return .requestIdentities
        case SSHAgentMessageType.signRequest:
            let keyBlob = try reader.readLengthPrefixedData()
            let data = try reader.readLengthPrefixedData()
            let flags = try reader.readUInt32()
            guard reader.isAtEnd else {
                throw SSHAgentError.malformedWireFrame("Unexpected trailing bytes on SIGN_REQUEST")
            }
            return .signRequest(keyBlob: keyBlob, data: data, flags: flags)
        default:
            return .unsupported(type: type)
        }
    }

    public static func encodeRequest(_ request: SSHAgentRequest) throws -> Data {
        var writer = SSHWireWriter()
        switch request {
        case .requestIdentities:
            writer.writeByte(SSHAgentMessageType.requestIdentities)
        case .signRequest(let keyBlob, let data, let flags):
            writer.writeByte(SSHAgentMessageType.signRequest)
            writer.writeLengthPrefixed(keyBlob)
            writer.writeLengthPrefixed(data)
            writer.writeUInt32(flags)
        case .unsupported(let type):
            writer.writeByte(type)
        }
        return try encodeFrame(payload: writer.data)
    }

    public static func encodeResponse(_ response: SSHAgentResponse) throws -> Data {
        var writer = SSHWireWriter()
        switch response {
        case .failure:
            writer.writeByte(SSHAgentMessageType.failure)
        case .identitiesAnswer(let identities):
            writer.writeByte(SSHAgentMessageType.identitiesAnswer)
            writer.writeUInt32(UInt32(identities.count))
            for identity in identities {
                writer.writeLengthPrefixed(identity.keyBlob)
                writer.writeString(identity.comment)
            }
        case .signResponse(let signature):
            writer.writeByte(SSHAgentMessageType.signResponse)
            writer.writeLengthPrefixed(signature)
        }
        return try encodeFrame(payload: writer.data)
    }

    public static func decodeResponsePayload(_ payload: Data) throws -> SSHAgentResponse {
        var reader = SSHWireReader(data: payload)
        let type = try reader.readByte()
        switch type {
        case SSHAgentMessageType.failure:
            return .failure
        case SSHAgentMessageType.identitiesAnswer:
            let count = Int(try reader.readUInt32())
            guard count <= 1024 else {
                throw SSHAgentError.malformedWireFrame("Too many identities: \(count)")
            }
            var items: [SSHAgentIdentity] = []
            items.reserveCapacity(count)
            for _ in 0..<count {
                let blob = try reader.readLengthPrefixedData()
                let comment = try reader.readString()
                items.append(SSHAgentIdentity(keyBlob: blob, comment: comment))
            }
            return .identitiesAnswer(items)
        case SSHAgentMessageType.signResponse:
            let sig = try reader.readLengthPrefixedData()
            return .signResponse(signature: sig)
        default:
            throw SSHAgentError.malformedWireFrame("Unexpected response type \(type)")
        }
    }
}
