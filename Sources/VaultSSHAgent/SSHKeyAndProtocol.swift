import CryptoKit
import Foundation
import VaultBase

// MARK: - Errors

public enum SSHAgentError: Error, Sendable, Equatable, LocalizedError {
    case unsupportedKeyFormat(String)
    case encryptedPrivateKeyNotSupported
    case malformedKey(String)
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
    private var bytes: [UInt8]
    private var offset: Int = 0

    public init(data: Data) {
        self.bytes = Array(data)
    }

    /// Wipes the internal byte copy in place via `memset_s` (required when parsing private keys).
    public mutating func erase() {
        bytes.withUnsafeMutableBytes(SecureBytes.erase)
        offset = bytes.count
    }

    public var isAtEnd: Bool { offset == bytes.count }

    public mutating func readByte() throws -> UInt8 {
        guard offset < bytes.count else {
            throw SSHAgentError.malformedWireFrame("Unexpected EOF reading byte")
        }
        defer { offset += 1 }
        return bytes[offset]
    }

    public mutating func readUInt32() throws -> UInt32 {
        guard bytes.count - offset >= 4 else {
            throw SSHAgentError.malformedWireFrame("Unexpected EOF reading uint32")
        }
        let v = (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
        offset += 4
        return v
    }

    public mutating func readUInt64() throws -> UInt64 {
        guard bytes.count - offset >= 8 else {
            throw SSHAgentError.malformedWireFrame("Unexpected EOF reading uint64")
        }
        var v: UInt64 = 0
        for i in 0..<8 {
            v = (v << 8) | UInt64(bytes[offset + i])
        }
        offset += 8
        return v
    }

    public mutating func readRawBytes(count: Int) throws -> Data {
        guard count >= 0, count <= bytes.count - offset else {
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
        let len = Int(try readUInt32())
        guard len <= maxLength else {
            throw SSHAgentError.frameTooLarge(len)
        }
        guard len <= bytes.count - offset else {
            throw SSHAgentError.malformedWireFrame("Unexpected EOF reading \(len) bytes")
        }
        let start = offset
        let end = offset + len
        offset = end
        if start < end, (bytes[start] & 0x80) != 0 {
            throw SSHAgentError.malformedKey("Negative mpint")
        }
        var firstNonZero = start
        while firstNonZero < end - 1 && bytes[firstNonZero] == 0x00 {
            firstNonZero += 1
        }
        return Data(bytes[firstNonZero..<end])
    }

    /// Reads a non-negative RFC 4251 `mpint` directly from the internal byte buffer into a single
    /// pre-allocated fixed-width big-endian `Data` (left-padded with zeros), avoiding intermediate
    /// unzeroed `Data` copies or CoW reallocations when parsing private ECDSA scalars.
    mutating func readMPIntUnsignedFixedWidth(_ fixedWidth: Int, maxLength: Int = 1024) throws -> Data {
        let len = Int(try readUInt32())
        guard len <= maxLength else {
            throw SSHAgentError.frameTooLarge(len)
        }
        guard len <= bytes.count - offset else {
            throw SSHAgentError.malformedWireFrame("Unexpected EOF reading \(len) bytes")
        }
        let start = offset
        let end = offset + len
        offset = end
        if start < end, (bytes[start] & 0x80) != 0 {
            throw SSHAgentError.malformedKey("Negative mpint")
        }
        var firstNonZero = start
        while firstNonZero < end - 1 && bytes[firstNonZero] == 0x00 {
            firstNonZero += 1
        }
        let sigLen = end - firstNonZero
        guard sigLen <= fixedWidth else {
            throw SSHAgentError.malformedKey("Invalid ECDSA scalar length")
        }
        var out = Data(count: fixedWidth)
        if sigLen > 0 {
            let destOffset = fixedWidth - sigLen
            out.withUnsafeMutableBytes { dst in
                bytes.withUnsafeBytes { src in
                    guard let dstBase = dst.baseAddress, let srcBase = src.baseAddress else { return }
                    dstBase.advanced(by: destOffset).copyMemory(from: srcBase.advanced(by: firstNonZero), byteCount: sigLen)
                }
            }
        }
        return out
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
        Self.sha256Fingerprint(for: wireBlob)
    }

    public static func sha256Fingerprint(for wireBlob: Data) -> String {
        let digest = SHA256.hash(data: wireBlob)
        let b64 = Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
        return "SHA256:\(b64)"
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

    public static func extractPEMBlock(_ pemBytes: UnsafeRawBufferPointer, expectedLabel: String) throws -> Data {
        let beginMarker = Array("-----BEGIN \(expectedLabel)-----".utf8)
        let endMarker = Array("-----END \(expectedLabel)-----".utf8)
        guard let beginIdx = indexOfSubsequence(beginMarker, in: pemBytes, from: 0) else {
            throw SSHAgentError.unsupportedKeyFormat("Expected -----BEGIN \(expectedLabel)-----")
        }
        let bodyStart = beginIdx + beginMarker.count
        guard let endIdx = indexOfSubsequence(endMarker, in: pemBytes, from: bodyStart) else {
            throw SSHAgentError.unsupportedKeyFormat("Expected -----END \(expectedLabel)-----")
        }
        var filtered = Data()
        filtered.reserveCapacity(endIdx - bodyStart)
        defer { filtered.withUnsafeMutableBytes(SecureBytes.erase) }
        for i in bodyStart..<endIdx {
            let b = pemBytes[i]
            if b != 0x20 && b != 0x09 && b != 0x0A && b != 0x0D {
                filtered.append(b)
            }
        }
        guard !filtered.isEmpty, let decoded = Data(base64Encoded: filtered) else {
            throw SSHAgentError.malformedKey("Invalid base64 in PEM body")
        }
        return decoded
    }

    static func containsASCII(_ needle: [UInt8], in haystack: UnsafeRawBufferPointer) -> Bool {
        indexOfSubsequence(needle, in: haystack, from: 0) != nil
    }

    private static func indexOfSubsequence(_ needle: [UInt8], in haystack: UnsafeRawBufferPointer, from start: Int) -> Int? {
        guard !needle.isEmpty, haystack.count >= start + needle.count else { return nil }
        let last = haystack.count - needle.count
        for i in start...last {
            var matched = true
            for j in 0..<needle.count {
                if haystack[i + j] != needle[j] {
                    matched = false
                    break
                }
            }
            if matched { return i }
        }
        return nil
    }
}

// MARK: - Pure CryptoKit OpenSSH Signing Key (Ed25519 + ECDSA P-256/P-384/P-521)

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

    /// Parses an unencrypted OpenSSH private key (`openssh-key-v1`) directly from raw bytes (e.g. `SecretBox`)
    /// without materializing an ARC-managed `String`.
    public static func parse(privateKeyPEMBytes pemBytes: UnsafeRawBufferPointer) throws -> SSHSigningKey {
        if SSHKeyEncoding.containsASCII(Array("BEGIN ENCRYPTED PRIVATE KEY".utf8), in: pemBytes)
            || SSHKeyEncoding.containsASCII(Array("Proc-Type: 4,ENCRYPTED".utf8), in: pemBytes) {
            throw SSHAgentError.encryptedPrivateKeyNotSupported
        }
        var raw = try SSHKeyEncoding.extractPEMBlock(pemBytes, expectedLabel: "OPENSSH PRIVATE KEY")
        defer { raw.withUnsafeMutableBytes(SecureBytes.erase) }
        return try parseDecodedOpenSSHKey(&raw)
    }

    /// Parses an unencrypted OpenSSH private key (`openssh-key-v1`) for Ed25519 or ECDSA.
    public static func parse(privateKeyPEM: String) throws -> SSHSigningKey {
        var copy = Data(privateKeyPEM.utf8)
        defer { copy.withUnsafeMutableBytes(SecureBytes.erase) }
        return try copy.withUnsafeBytes { try parse(privateKeyPEMBytes: $0) }
    }

    private static func parseDecodedOpenSSHKey(_ raw: inout Data) throws -> SSHSigningKey {
        let magic = Data("openssh-key-v1\0".utf8)
        guard raw.starts(with: magic) else {
            throw SSHAgentError.malformedKey("Missing openssh-key-v1 magic header")
        }

        var reader = SSHWireReader(data: raw.dropFirst(magic.count))
        defer { reader.erase() }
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
        defer { priv.erase() }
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
            var seed = Data(sk.prefix(32))
            defer { seed.withUnsafeMutableBytes(SecureBytes.erase) }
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

            let expectedCurve: String
            let scalarSize: Int
            switch keyType {
            case "ecdsa-sha2-nistp256": (expectedCurve, scalarSize) = ("nistp256", 32)
            case "ecdsa-sha2-nistp384": (expectedCurve, scalarSize) = ("nistp384", 48)
            default: (expectedCurve, scalarSize) = ("nistp521", 66)
            }
            guard curveName == expectedCurve else {
                throw SSHAgentError.malformedKey("Invalid ECDSA curve")
            }
            var padded = try priv.readMPIntUnsignedFixedWidth(scalarSize)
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

    /// Signs `payload` and returns an RFC 4253 OpenSSH wire-encoded signature blob (Ed25519 / ECDSA).
    public borrowing func sign(_ payload: Data) throws -> Data {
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

    private static func encodeECDSASig(_ raw: Data, half: Int) -> Data {
        var inner = SSHWireWriter()
        inner.writeMPIntUnsigned(raw.prefix(half))
        inner.writeMPIntUnsigned(raw.suffix(half))
        return inner.data
    }
}

// MARK: - OpenSSH Agent Wire Protocol

public enum SSHAgentMessageType {
    public static let failure: UInt8 = 5
    public static let success: UInt8 = 6
    public static let requestIdentities: UInt8 = 11
    public static let identitiesAnswer: UInt8 = 12
    public static let signRequest: UInt8 = 13
    public static let signResponse: UInt8 = 14
    public static let extensionRequest: UInt8 = 27
    public static let extensionFailure: UInt8 = 28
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
    case extensionRequest(name: String, contents: Data)
    case unsupported(type: UInt8)
}

public enum SSHAgentResponse: Sendable, Equatable {
    case failure
    case success
    case identitiesAnswer([SSHAgentIdentity])
    case signResponse(signature: Data)
    case extensionFailure
}

/// Structured, validated summary extracted from an OpenSSH `SIGN_REQUEST` payload for approval prompts and cache scoping.
public enum SSHSignSummary {
    public enum Kind: Sendable, Equatable {
        case userauth(user: String, sessionID: Data, hostKeyBlob: Data?)
        case sshsig(namespace: String)
        case generic
    }

    public struct Parsed: Sendable, Equatable {
        public let label: String
        public let cacheKey: String
        public let kind: Kind

        public var sessionID: Data? {
            if case .userauth(_, let sid, _) = kind {
                return sid
            }
            return nil
        }

        public var hostKeyBlob: Data? {
            if case .userauth(_, _, let hostKeyBlob) = kind {
                return hostKeyBlob
            }
            return nil
        }

        public var isCacheable: Bool {
            switch kind {
            case .userauth, .sshsig:
                return true
            case .generic:
                return false
            }
        }
    }

    public static func describe(_ signData: Data) -> (label: String, cacheKey: String) {
        let parsed = parse(signData, expectedKeyBlob: nil)
        return (parsed.label, parsed.cacheKey)
    }

    public static func parse(_ signData: Data, expectedKeyBlob: Data? = nil) -> Parsed {
        // 1. OpenSSH PROTOCOL.sshsig: "SSHSIG" || string(namespace) || string(reserved) || string(hash_alg) || string(H(message))
        let sshsigMagic = Data("SSHSIG".utf8)
        if signData.starts(with: sshsigMagic) {
            var r = SSHWireReader(data: Data(signData.dropFirst(sshsigMagic.count)))
            if let ns = try? r.readString(maxLength: 256),
               !ns.isEmpty,
               (try? r.readLengthPrefixedData(maxLength: 256)) != nil, // reserved
               let hashAlg = try? r.readString(maxLength: 64),
               !hashAlg.isEmpty,
               let messageHash = try? r.readLengthPrefixedData(maxLength: 128),
               !messageHash.isEmpty,
               r.isAtEnd {
                let displayNS = sanitizeForDisplay(ns)
                if !displayNS.isEmpty {
                    return Parsed(
                        label: "\(displayNS) signature",
                        cacheKey: "sshsig:\(ns)",
                        kind: .sshsig(namespace: ns)
                    )
                }
            }
            return Parsed(label: "SSH request", cacheKey: "generic", kind: .generic)
        }

        // 2. RFC 4252 §7 SSH_MSG_USERAUTH_REQUEST (and OpenSSH publickey-hostbound-v00@openssh.com)
        var r = SSHWireReader(data: signData)
        if let sessionID = try? r.readLengthPrefixedData(maxLength: 1024),
           !sessionID.isEmpty,
           (try? r.readByte()) == 50,
           let user = try? r.readString(maxLength: 256),
           !user.isEmpty,
           let service = try? r.readString(maxLength: 64),
           service == "ssh-connection",
           let method = try? r.readString(maxLength: 64),
           method == "publickey" || method == "publickey-hostbound-v00@openssh.com",
           (try? r.readByte()) == 1,
           let alg = try? r.readString(maxLength: 128),
           !alg.isEmpty,
           let embeddedKeyBlob = try? r.readLengthPrefixedData(maxLength: 16_384),
           !embeddedKeyBlob.isEmpty {
            let isHostBound = (method == "publickey-hostbound-v00@openssh.com")
            let embeddedHostKeyBlob: Data?
            let hostKeyOK: Bool
            if isHostBound {
                if let hostKey = try? r.readLengthPrefixedData(maxLength: 16_384), !hostKey.isEmpty {
                    embeddedHostKeyBlob = hostKey
                    hostKeyOK = true
                } else {
                    embeddedHostKeyBlob = nil
                    hostKeyOK = false
                }
            } else {
                embeddedHostKeyBlob = nil
                hostKeyOK = true
            }
            let keyMatches = expectedKeyBlob.map { embeddedKeyBlob == $0 } ?? true
            if hostKeyOK, keyMatches, r.isAtEnd {
                let displayUser = sanitizeForDisplay(user)
                if !displayUser.isEmpty {
                    return Parsed(
                        label: "SSH login as \"\(displayUser)\"",
                        cacheKey: "userauth:\(user)",
                        kind: .userauth(user: user, sessionID: sessionID, hostKeyBlob: embeddedHostKeyBlob)
                    )
                }
            }
        }

        return Parsed(label: "SSH request", cacheKey: "generic", kind: .generic)
    }

    private static func sanitizeForDisplay(_ input: String) -> String {
        String(input.unicodeScalars.filter { scalar in
            let v = scalar.value
            if v < 0x20 || v == 0x7F || (v >= 0x80 && v <= 0x9F) {
                return false
            }
            if v == 0x061C || v == 0x200E || v == 0x200F
                || (v >= 0x202A && v <= 0x202E)
                || (v >= 0x2066 && v <= 0x2069) {
                return false
            }
            return true
        })
    }
}

public enum SSHAgentProtocol {
    public static let maxFrameBytes = 256 * 1024

    public static func decodeFrameHeader(_ header: Data) throws -> Int {
        guard header.count == 4 else { throw SSHAgentError.malformedWireFrame("Frame header must be 4 bytes") }
        var reader = SSHWireReader(data: header)
        let length = Int(try reader.readUInt32())
        guard length > 0 else { throw SSHAgentError.malformedWireFrame("Empty SSH agent frame") }
        guard length <= maxFrameBytes else { throw SSHAgentError.frameTooLarge(length) }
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
            guard reader.isAtEnd else { throw SSHAgentError.malformedWireFrame("Trailing bytes on REQUEST_IDENTITIES") }
            return .requestIdentities
        case SSHAgentMessageType.signRequest:
            let keyBlob = try reader.readLengthPrefixedData()
            let data = try reader.readLengthPrefixedData()
            let flags = try reader.readUInt32()
            guard reader.isAtEnd else { throw SSHAgentError.malformedWireFrame("Trailing bytes on SIGN_REQUEST") }
            return .signRequest(keyBlob: keyBlob, data: data, flags: flags)
        case SSHAgentMessageType.extensionRequest:
            let name = try reader.readString(maxLength: 256)
            return .extensionRequest(name: name, contents: reader.remainingBytes())
        default:
            return .unsupported(type: type)
        }
    }

    public static func encodeResponse(_ response: SSHAgentResponse) throws -> Data {
        var writer = SSHWireWriter()
        switch response {
        case .failure: writer.writeByte(SSHAgentMessageType.failure)
        case .success: writer.writeByte(SSHAgentMessageType.success)
        case .extensionFailure: writer.writeByte(SSHAgentMessageType.extensionFailure)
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
}
