import CryptoKit
import Foundation
import Security

/// Cryptographically verified OpenSSH per-connection session binding established
/// via the `session-bind@openssh.com` agent extension.
public struct SSHWireVerifiedSessionBinding: Sendable, Equatable {
    public let hostKeyBlob: Data
    public let hostKeyFingerprint: String
    public let sessionID: Data

    public init(hostKeyBlob: Data, hostKeyFingerprint: String, sessionID: Data) {
        self.hostKeyBlob = hostKeyBlob
        self.hostKeyFingerprint = hostKeyFingerprint
        self.sessionID = sessionID
    }
}

/// Parser and cryptographic verifier for OpenSSH `session-bind@openssh.com`
/// agent extension messages (`PROTOCOL.agent`).
///
/// Enforces:
/// - Strict RFC 4251 wire decoding with zero trailing bytes.
/// - Immediate rejection of forwarded agent sessions (`isForwarding != 0`).
/// - Cryptographic verification of host-key signatures over `sessionID` for:
///   - `ssh-ed25519` (CryptoKit `Curve25519.Signing.PublicKey`)
///   - `ecdsa-sha2-nistp256` / `ecdsa-sha2-nistp384` / `ecdsa-sha2-nistp521` (CryptoKit P256/P384/P521)
///   - `ssh-rsa` strictly with `rsa-sha2-256` or `rsa-sha2-512` via `SecKeyVerifySignature`
///     (legacy `ssh-rsa` SHA-1 is strictly rejected).
public struct SSHWireSessionBind: Sendable, Equatable {
    public static let extensionName = "session-bind@openssh.com"

    static let rsaMinimumBitLength = 1_024
    static let rsaMaximumBitLength = 8_192

    public let hostKeyBlob: Data
    public let sessionID: Data
    public let signatureBlob: Data
    public let isForwarding: Bool

    public var hostKeyFingerprint: String {
        SSHWirePublicKeyFingerprint.sha256(hostKeyBlob)
    }

    public init(
        hostKeyBlob: Data,
        sessionID: Data,
        signatureBlob: Data,
        isForwarding: Bool
    ) {
        self.hostKeyBlob = hostKeyBlob
        self.sessionID = sessionID
        self.signatureBlob = signatureBlob
        self.isForwarding = isForwarding
    }

    /// Parses a `session-bind@openssh.com` body from a reader positioned immediately
    /// after the extension name string, rejecting trailing bytes and forwarded sessions.
    public static func parse(reader: inout SSHWireReader) throws(SSHWireError) -> SSHWireSessionBind {
        let hostKeyBlob = try reader.readData()
        let sessionID = try reader.readData()
        let signatureBlob = try reader.readData()
        let forwardingByte = try reader.readByte()
        try reader.expectEnd()

        if forwardingByte != 0 {
            throw .forwardingRejected
        }
        guard !hostKeyBlob.isEmpty, !sessionID.isEmpty, !signatureBlob.isEmpty else {
            throw .malformed
        }

        return SSHWireSessionBind(
            hostKeyBlob: hostKeyBlob,
            sessionID: sessionID,
            signatureBlob: signatureBlob,
            isForwarding: false
        )
    }

    /// Parses a `session-bind@openssh.com` payload body (fields after extension name).
    public static func parse(body: Data) throws(SSHWireError) -> SSHWireSessionBind {
        var reader = SSHWireReader(body)
        return try parse(reader: &reader)
    }

    /// Parses a complete unframed `SSH_AGENTC_EXTENSION` payload whose extension name is
    /// `session-bind@openssh.com`, rejecting unknown extension names, trailing bytes, and forwarding.
    public static func parseExtensionMessage(_ payload: Data) throws(SSHWireError) -> SSHWireSessionBind {
        var reader = SSHWireReader(payload)
        let messageType = try reader.readByte()
        guard messageType == SSHWireMessageType.extensionMessage else {
            throw .malformed
        }
        let extensionName = try reader.readString()
        guard extensionName == Self.extensionName else {
            throw .malformed
        }
        return try parse(reader: &reader)
    }

    /// Encodes this session bind payload as an unframed `SSH_AGENTC_EXTENSION` message.
    public func encodeExtensionMessage() -> Data {
        var writer = SSHWireWriter()
        writer.writeByte(SSHWireMessageType.extensionMessage)
        writer.writeString(Self.extensionName)
        writer.writeData(hostKeyBlob)
        writer.writeData(sessionID)
        writer.writeData(signatureBlob)
        writer.writeBool(isForwarding)
        return writer.data
    }

    /// Verifies that forwarding is disabled and that `signatureBlob` is a valid host-key
    /// signature by `hostKeyBlob` over `sessionID`.
    public func verify() throws(SSHWireError) -> SSHWireVerifiedSessionBinding {
        guard !isForwarding else {
            throw .forwardingRejected
        }
        guard !hostKeyBlob.isEmpty, !sessionID.isEmpty, !signatureBlob.isEmpty else {
            throw .malformed
        }
        guard Self.verifyHostKeySignature(
            signatureBlob: signatureBlob,
            for: sessionID,
            publicKeyBlob: hostKeyBlob
        ) else {
            throw .invalidSignature
        }
        return SSHWireVerifiedSessionBinding(
            hostKeyBlob: hostKeyBlob,
            hostKeyFingerprint: hostKeyFingerprint,
            sessionID: sessionID
        )
    }

    /// Cryptographically verifies an OpenSSH wire signature blob against `publicKeyBlob` over `data`.
    public static func verifyHostKeySignature(
        signatureBlob: Data,
        for data: Data,
        publicKeyBlob: Data
    ) -> Bool {
        var pubReader = SSHWireReader(publicKeyBlob)
        guard let algo = try? pubReader.readString() else {
            return false
        }

        switch algo {
        case "ssh-ed25519":
            guard let pkData = try? pubReader.readData(),
                  pubReader.isAtEnd,
                  pkData.count == 32,
                  let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: pkData) else {
                return false
            }

            var sigReader = SSHWireReader(signatureBlob)
            guard let sigAlgo = try? sigReader.readString(),
                  let rawSig = try? sigReader.readData(),
                  sigReader.isAtEnd,
                  sigAlgo == "ssh-ed25519",
                  rawSig.count == 64 else {
                return false
            }
            return publicKey.isValidSignature(rawSig, for: data)

        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            guard let (expectedCurve, fieldSize, expectedPointSize) = ecdsaCurveParameters(for: algo),
                  let curveName = try? pubReader.readString(),
                  let point = try? pubReader.readData(),
                  pubReader.isAtEnd,
                  curveName == expectedCurve,
                  point.count == expectedPointSize,
                  point.first == 0x04 else {
                return false
            }

            var sigReader = SSHWireReader(signatureBlob)
            guard let sigAlgo = try? sigReader.readString(),
                  let innerBlob = try? sigReader.readData(),
                  sigReader.isAtEnd,
                  sigAlgo == algo else {
                return false
            }

            var innerReader = SSHWireReader(innerBlob)
            guard let r = try? innerReader.readMPIntPositive(),
                  let s = try? innerReader.readMPIntPositive(),
                  innerReader.isAtEnd,
                  !r.isEmpty, !s.isEmpty,
                  r.count <= fieldSize, s.count <= fieldSize else {
                return false
            }

            var rawRS = Data(capacity: fieldSize * 2)
            if r.count < fieldSize {
                rawRS.append(contentsOf: repeatElement(UInt8(0), count: fieldSize - r.count))
            }
            rawRS.append(r)
            if s.count < fieldSize {
                rawRS.append(contentsOf: repeatElement(UInt8(0), count: fieldSize - s.count))
            }
            rawRS.append(s)

            switch algo {
            case "ecdsa-sha2-nistp256":
                guard let pubKey = try? P256.Signing.PublicKey(x963Representation: point),
                      let sig = try? P256.Signing.ECDSASignature(rawRepresentation: rawRS) else {
                    return false
                }
                return pubKey.isValidSignature(sig, for: data)
            case "ecdsa-sha2-nistp384":
                guard let pubKey = try? P384.Signing.PublicKey(x963Representation: point),
                      let sig = try? P384.Signing.ECDSASignature(rawRepresentation: rawRS) else {
                    return false
                }
                return pubKey.isValidSignature(sig, for: data)
            case "ecdsa-sha2-nistp521":
                guard let pubKey = try? P521.Signing.PublicKey(x963Representation: point),
                      let sig = try? P521.Signing.ECDSASignature(rawRepresentation: rawRS) else {
                    return false
                }
                return pubKey.isValidSignature(sig, for: data)
            default:
                return false
            }

        case "ssh-rsa":
            guard let e = try? pubReader.readMPIntPositive(),
                  let n = try? pubReader.readMPIntPositive(),
                  pubReader.isAtEnd,
                  let modulusBits = validatedRSAModulusBitLength(e: e, n: n) else {
                return false
            }

            var sigReader = SSHWireReader(signatureBlob)
            guard let sigAlgo = try? sigReader.readString(),
                  let rawSig = try? sigReader.readData(),
                  sigReader.isAtEnd else {
                return false
            }

            let secAlgorithm: SecKeyAlgorithm
            switch sigAlgo {
            case "rsa-sha2-512":
                secAlgorithm = .rsaSignatureMessagePKCS1v15SHA512
            case "rsa-sha2-256":
                secAlgorithm = .rsaSignatureMessagePKCS1v15SHA256
            default:
                // Strictly reject legacy "ssh-rsa" (SHA-1) and unknown signature algorithms.
                return false
            }

            let blockSize = (modulusBits + 7) / 8
            guard !rawSig.isEmpty, rawSig.count <= blockSize else {
                return false
            }
            let paddedSig: Data = rawSig.count < blockSize
                ? Data(repeating: 0, count: blockSize - rawSig.count) + rawSig
                : rawSig

            let pkcs1Public = encodePKCS1RSAPublicKey(n: n, e: e)
            let attributes: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
                kSecAttrKeySizeInBits as String: modulusBits,
            ]
            var error: Unmanaged<CFError>?
            guard let publicKey = SecKeyCreateWithData(
                pkcs1Public as CFData,
                attributes as CFDictionary,
                &error
            ),
                  SecKeyIsAlgorithmSupported(publicKey, .verify, secAlgorithm) else {
                return false
            }
            return SecKeyVerifySignature(
                publicKey,
                secAlgorithm,
                data as CFData,
                paddedSig as CFData,
                &error
            )

        default:
            return false
        }
    }

    // MARK: - Internal Key Structure Helpers

    static func ecdsaCurveParameters(
        for algorithm: String
    ) -> (curveName: String, fieldSize: Int, pointSize: Int)? {
        switch algorithm {
        case "ecdsa-sha2-nistp256": return ("nistp256", 32, 65)
        case "ecdsa-sha2-nistp384": return ("nistp384", 48, 97)
        case "ecdsa-sha2-nistp521": return ("nistp521", 66, 133)
        default: return nil
        }
    }

    static func validatedRSAModulusBitLength(e: Data, n: Data) -> Int? {
        guard !n.isEmpty, !e.isEmpty else { return nil }
        let topByte = n[n.startIndex]
        guard topByte != 0 else { return nil }
        let modulusBits = (n.count - 1) * 8 + (8 - topByte.leadingZeroBitCount)
        guard modulusBits >= rsaMinimumBitLength, modulusBits <= rsaMaximumBitLength else {
            return nil
        }
        // Modulus n must be odd.
        guard (n[n.index(before: n.endIndex)] & 1) == 1 else {
            return nil
        }
        // Exponent e must be odd, >= 3, and strictly less than n.
        guard (e[e.index(before: e.endIndex)] & 1) == 1,
              e.count > 1 || e[e.startIndex] >= 3 else {
            return nil
        }
        let eLessThanN = e.count < n.count || (e.count == n.count && e.lexicographicallyPrecedes(n))
        guard eLessThanN else {
            return nil
        }
        return modulusBits
    }

    private static func encodePKCS1RSAPublicKey(n: Data, e: Data) -> Data {
        var content = Data()
        content.append(derEncodeUnsignedInteger(n))
        content.append(derEncodeUnsignedInteger(e))
        return derEncodeSequence(content)
    }

    private static func derEncodeUnsignedInteger(_ bytes: Data) -> Data {
        var start = bytes.startIndex
        while start < bytes.endIndex, bytes[start] == 0 {
            start = bytes.index(after: start)
        }
        var payload = Data()
        if start == bytes.endIndex {
            payload.append(0x00)
        } else {
            if (bytes[start] & 0x80) != 0 {
                payload.append(0x00)
            }
            payload.append(contentsOf: bytes[start..<bytes.endIndex])
        }
        var out = Data([0x02])
        out.append(contentsOf: derEncodeLength(payload.count))
        out.append(payload)
        return out
    }

    private static func derEncodeSequence(_ content: Data) -> Data {
        var out = Data([0x30])
        out.append(contentsOf: derEncodeLength(content.count))
        out.append(content)
        return out
    }

    private static func derEncodeLength(_ length: Int) -> [UInt8] {
        if length < 0x80 {
            return [UInt8(length)]
        } else if length <= 0xFF {
            return [0x81, UInt8(length)]
        } else if length <= 0xFFFF {
            return [0x82, UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
        } else {
            return [
                0x83,
                UInt8((length >> 16) & 0xFF),
                UInt8((length >> 8) & 0xFF),
                UInt8(length & 0xFF),
            ]
        }
    }
}

/// Parser and validator for OpenSSH `SSH_MSG_USERAUTH_REQUEST` signing payloads
/// (RFC 4252 and `publickey-hostbound-v00@openssh.com`).
public struct SSHWireUserAuthRequest: Sendable, Equatable {
    public static let messageType: UInt8 = 50
    public static let sshConnectionServiceName = "ssh-connection"
    public static let publicKeyMethodName = "publickey"
    public static let hostBoundMethodName = "publickey-hostbound-v00@openssh.com"

    public let sessionID: Data
    public let userName: String
    public let serviceName: String
    public let methodName: String
    public let hasSignature: Bool
    public let algorithmName: String
    public let publicKeyBlob: Data
    public let hostKeyBlob: Data?

    public init(
        sessionID: Data,
        userName: String,
        serviceName: String,
        methodName: String,
        hasSignature: Bool,
        algorithmName: String,
        publicKeyBlob: Data,
        hostKeyBlob: Data?
    ) {
        self.sessionID = sessionID
        self.userName = userName
        self.serviceName = serviceName
        self.methodName = methodName
        self.hasSignature = hasSignature
        self.algorithmName = algorithmName
        self.publicKeyBlob = publicKeyBlob
        self.hostKeyBlob = hostKeyBlob
    }

    /// Parses a binary `SSH_MSG_USERAUTH_REQUEST` signing payload and rejects trailing bytes.
    public static func parse(from data: Data) throws(SSHWireError) -> SSHWireUserAuthRequest {
        var reader = SSHWireReader(data)
        let sessionID = try reader.readData()
        let msgType = try reader.readByte()
        guard msgType == Self.messageType else {
            throw .invalidUserAuthRequest
        }

        let userName = try reader.readString()
        let serviceName = try reader.readString()
        let methodName = try reader.readString()
        let hasSignature = try reader.readBool()
        let algorithmName = try reader.readString()
        let publicKeyBlob = try reader.readData()

        let hostKeyBlob: Data?
        if methodName == Self.hostBoundMethodName {
            hostKeyBlob = try reader.readData()
        } else if methodName == Self.publicKeyMethodName {
            hostKeyBlob = nil
        } else {
            throw .invalidUserAuthRequest
        }

        try reader.expectEnd()

        return SSHWireUserAuthRequest(
            sessionID: sessionID,
            userName: userName,
            serviceName: serviceName,
            methodName: methodName,
            hasSignature: hasSignature,
            algorithmName: algorithmName,
            publicKeyBlob: publicKeyBlob,
            hostKeyBlob: hostKeyBlob
        )
    }

    /// Encodes this userauth payload in exact RFC 4252 / host-bound wire format.
    public func encode() -> Data {
        var writer = SSHWireWriter()
        writer.writeData(sessionID)
        writer.writeByte(Self.messageType)
        writer.writeString(userName)
        writer.writeString(serviceName)
        writer.writeString(methodName)
        writer.writeBool(hasSignature)
        writer.writeString(algorithmName)
        writer.writeData(publicKeyBlob)
        if let hostKeyBlob {
            writer.writeData(hostKeyBlob)
        }
        return writer.data
    }

    /// Validates OpenSSH signing flags for the given public key algorithm name and returns
    /// the resolved signature algorithm identifier.
    ///
    /// For `ssh-rsa`, strictly requires `SSHWireSignFlags.rsaSHA256` or `SSHWireSignFlags.rsaSHA512`
    /// (preferring `rsa-sha2-512` when both are set) and rejects legacy SHA-1 (`flags == 0`).
    public static func validateSignFlags(
        keyType: String,
        flags: UInt32
    ) throws(SSHWireError) -> String {
        switch keyType {
        case "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            return keyType

        case "ssh-rsa":
            if (flags & SSHWireSignFlags.rsaSHA512) != 0 {
                return "rsa-sha2-512"
            }
            if (flags & SSHWireSignFlags.rsaSHA256) != 0 {
                return "rsa-sha2-256"
            }
            throw .unsupportedSignatureFlags(flags)

        default:
            throw .unsupportedAlgorithm(keyType)
        }
    }

    /// Validates the structural integrity of an OpenSSH public key blob and resolves the
    /// expected signature algorithm name for `flags` (rejecting RSA SHA-1 downgrade early).
    public static func resolvedSignatureAlgorithm(
        forPublicKeyBlob publicKeyBlob: Data,
        flags: UInt32
    ) throws(SSHWireError) -> String {
        var reader = SSHWireReader(publicKeyBlob)
        let algo = try reader.readString()

        switch algo {
        case "ssh-ed25519":
            let pk = try reader.readData()
            try reader.expectEnd()
            guard pk.count == 32 else {
                throw .malformed
            }

        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            guard let (expectedCurve, _, expectedPointSize) = SSHWireSessionBind.ecdsaCurveParameters(for: algo) else {
                throw .unsupportedAlgorithm(algo)
            }
            let curveName = try reader.readString()
            let point = try reader.readData()
            try reader.expectEnd()
            guard curveName == expectedCurve,
                  point.count == expectedPointSize,
                  point.first == 0x04 else {
                throw .malformed
            }

        case "ssh-rsa":
            let e = try reader.readMPIntPositive()
            let n = try reader.readMPIntPositive()
            try reader.expectEnd()
            guard SSHWireSessionBind.validatedRSAModulusBitLength(e: e, n: n) != nil else {
                throw .malformed
            }

        default:
            throw .unsupportedAlgorithm(algo)
        }

        return try validateSignFlags(keyType: algo, flags: flags)
    }

    /// Validates a `SSH_MSG_USERAUTH_REQUEST` signing payload against a verified session binding,
    /// the requested user public key blob, and signature `flags`.
    public static func validate(
        dataToSign: Data,
        binding: SSHWireVerifiedSessionBinding,
        userKeyBlob: Data,
        flags: UInt32
    ) throws(SSHWireError) -> SSHWireUserAuthRequest {
        let expectedSignatureAlgorithm = try resolvedSignatureAlgorithm(
            forPublicKeyBlob: userKeyBlob,
            flags: flags
        )
        let parsed = try parse(from: dataToSign)

        guard parsed.sessionID == binding.sessionID,
              parsed.serviceName == Self.sshConnectionServiceName,
              parsed.hasSignature,
              parsed.publicKeyBlob == userKeyBlob,
              parsed.algorithmName == expectedSignatureAlgorithm else {
            throw .invalidUserAuthRequest
        }
        if let hostKeyBlob = parsed.hostKeyBlob, hostKeyBlob != binding.hostKeyBlob {
            throw .invalidUserAuthRequest
        }
        return parsed
    }
}
