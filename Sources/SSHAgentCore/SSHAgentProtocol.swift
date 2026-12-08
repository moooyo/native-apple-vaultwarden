import Foundation

/// OpenSSH agent wire protocol message type identifiers (`PROTOCOL.agent`).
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

/// Public identity entry returned in `SSH_AGENT_IDENTITIES_ANSWER`.
public struct SSHAgentIdentity: Sendable, Equatable {
    public let publicKeyBlob: Data
    public let comment: String

    public init(publicKeyBlob: Data, comment: String) {
        self.publicKeyBlob = publicKeyBlob
        self.comment = comment
    }
}

/// Decoded `SSH_AGENTC_SIGN_REQUEST` payload.
public struct SSHSignRequest: Sendable, Equatable {
    public let keyBlob: Data
    public let data: Data
    public let flags: UInt32

    public init(keyBlob: Data, data: Data, flags: UInt32) {
        self.keyBlob = keyBlob
        self.data = data
        self.flags = flags
    }
}

/// Decoded `session-bind@openssh.com` extension payload.
public struct SSHSessionBindRequest: Sendable, Equatable {
    public let hostKeyBlob: Data
    public let sessionID: Data
    public let signatureBlob: Data
    public let forwardingFlag: UInt8

    public var isForwarding: Bool { forwardingFlag != 0 }

    public init(
        hostKeyBlob: Data,
        sessionID: Data,
        signatureBlob: Data,
        forwardingFlag: UInt8
    ) {
        self.hostKeyBlob = hostKeyBlob
        self.sessionID = sessionID
        self.signatureBlob = signatureBlob
        self.forwardingFlag = forwardingFlag
    }
}

/// Verified per-connection OpenSSH session binding established by `session-bind@openssh.com`.
public struct SSHSessionBinding: Sendable, Equatable {
    public let hostKeyBlob: Data
    public let hostKeyFingerprint: String
    public let sessionID: Data

    public init(hostKeyBlob: Data, hostKeyFingerprint: String, sessionID: Data) {
        self.hostKeyBlob = hostKeyBlob
        self.hostKeyFingerprint = hostKeyFingerprint
        self.sessionID = sessionID
    }
}

/// Decoded read-only OpenSSH agent client request.
public enum SSHAgentRequest: Sendable, Equatable {
    case requestIdentities
    case signRequest(SSHSignRequest)
    case sessionBind(SSHSessionBindRequest)
    case unsupportedExtension(String)
    case unsupported(UInt8)
}

/// OpenSSH agent server response.
public enum SSHAgentResponse: Sendable, Equatable {
    case failure
    case success
    case identitiesAnswer([SSHAgentIdentity])
    case signResponse(Data)
    case extensionFailure
}

/// Parsed `SSH_MSG_USERAUTH_REQUEST` signed payload (RFC 4252 + `publickey-hostbound-v00@openssh.com`).
public struct SSHUserAuthRequest: Sendable, Equatable {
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

    /// Parses a binary `SSH_MSG_USERAUTH_REQUEST` signing payload.
    public static func parse(from data: Data) throws -> SSHUserAuthRequest {
        var reader = SSHWireReader(data)
        let sessionID = try reader.readStringData()
        let messageType = try reader.readUInt8()
        guard messageType == SSHAgentProtocol.userAuthMessageType else {
            throw SSHAgentError.userAuthValidationFailed
        }

        let userName = try reader.readString()
        let serviceName = try reader.readString()
        let methodName = try reader.readString()
        let hasSignature = try reader.readBool()
        let algorithmName = try reader.readString()
        let publicKeyBlob = try reader.readStringData()

        let hostKeyBlob: Data?
        if methodName == SSHAgentProtocol.hostBoundMethodName {
            hostKeyBlob = try reader.readStringData()
        } else if methodName == SSHAgentProtocol.publicKeyMethodName {
            hostKeyBlob = nil
        } else {
            throw SSHAgentError.userAuthValidationFailed
        }

        guard reader.isAtEnd else {
            throw SSHAgentError.userAuthValidationFailed
        }

        return SSHUserAuthRequest(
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
        writer.writeString(sessionID)
        writer.writeUInt8(SSHAgentProtocol.userAuthMessageType)
        writer.writeString(userName)
        writer.writeString(serviceName)
        writer.writeString(methodName)
        writer.writeBool(hasSignature)
        writer.writeString(algorithmName)
        writer.writeString(publicKeyBlob)
        if let hostKeyBlob {
            writer.writeString(hostKeyBlob)
        }
        return writer.data
    }

    /// Validates a `SSH_MSG_USERAUTH_REQUEST` signing payload against a verified
    /// `SSHSessionBinding`, the requested user public key blob, and signature `flags`.
    public static func validate(
        data: Data,
        binding: SSHSessionBinding,
        userKeyBlob: Data,
        flags: UInt32
    ) throws -> SSHUserAuthRequest {
        let parsed = try parse(from: data)
        guard parsed.sessionID == binding.sessionID,
              parsed.serviceName == SSHAgentProtocol.sshConnectionServiceName,
              parsed.hasSignature,
              parsed.publicKeyBlob == userKeyBlob else {
            throw SSHAgentError.userAuthValidationFailed
        }

        let keyAlgoName = try SSHKeyEncoding.algorithmName(fromPublicKeyBlob: userKeyBlob)
        guard let keyAlgo = SSHKeyAlgorithm(rawValue: keyAlgoName) else {
            throw SSHAgentError.unsupportedKeyAlgorithm(keyAlgoName)
        }
        let expectedSignatureAlgorithm = try keyAlgo.resolvedSignatureAlgorithm(flags: flags)
        guard parsed.algorithmName == expectedSignatureAlgorithm else {
            throw SSHAgentError.userAuthValidationFailed
        }

        if parsed.methodName == SSHAgentProtocol.hostBoundMethodName {
            guard parsed.hostKeyBlob == binding.hostKeyBlob else {
                throw SSHAgentError.userAuthValidationFailed
            }
        }

        return parsed
    }
}

/// Binary OpenSSH agent wire frame encoder/decoder and `session-bind@openssh.com` verifier.
public enum SSHAgentProtocol {
    /// Maximum allowed SSH agent packet payload size (256 KiB).
    public static let maxPacketSize: Int = 262_144

    public static let sessionBindExtensionName = "session-bind@openssh.com"
    public static let userAuthMessageType: UInt8 = 50
    public static let sshConnectionServiceName = "ssh-connection"
    public static let publicKeyMethodName = "publickey"
    public static let hostBoundMethodName = "publickey-hostbound-v00@openssh.com"

    /// Wraps a raw packet payload in a 4-byte big-endian length prefix.
    public static func encodeFrame(payload: Data) throws -> Data {
        guard !payload.isEmpty else {
            throw SSHAgentError.malformedPacket
        }
        guard payload.count <= maxPacketSize else {
            throw SSHAgentError.packetTooLarge(payload.count)
        }
        var writer = SSHWireWriter(capacity: 4 + payload.count)
        writer.writeUInt32(UInt32(payload.count))
        writer.writeRawBytes(payload)
        return writer.data
    }

    /// Decodes a 4-byte big-endian frame header and validates `1...maxPacketSize`.
    public static func decodeFrameHeader(_ header: Data) throws -> Int {
        guard header.count == 4 else {
            throw SSHAgentError.truncatedPacket
        }
        var reader = SSHWireReader(header)
        let length = Int(try reader.readUInt32())
        guard length > 0 else {
            throw SSHAgentError.malformedPacket
        }
        guard length <= maxPacketSize else {
            throw SSHAgentError.packetTooLarge(length)
        }
        return length
    }

    /// Decodes a single unframed request payload (after stripping the 4-byte length prefix).
    public static func decodeRequestPayload(_ payload: Data) throws -> SSHAgentRequest {
        guard !payload.isEmpty else {
            throw SSHAgentError.malformedPacket
        }
        guard payload.count <= maxPacketSize else {
            throw SSHAgentError.packetTooLarge(payload.count)
        }

        var reader = SSHWireReader(payload)
        let messageType = try reader.readUInt8()

        switch messageType {
        case SSHAgentMessageType.requestIdentities:
            guard reader.isAtEnd else {
                throw SSHAgentError.malformedPacket
            }
            return .requestIdentities

        case SSHAgentMessageType.signRequest:
            let keyBlob = try reader.readStringData()
            let data = try reader.readStringData()
            let flags = try reader.readUInt32()
            guard reader.isAtEnd else {
                throw SSHAgentError.malformedPacket
            }
            return .signRequest(SSHSignRequest(keyBlob: keyBlob, data: data, flags: flags))

        case SSHAgentMessageType.extensionRequest:
            let extensionName = try reader.readString()
            if extensionName == sessionBindExtensionName {
                let hostKeyBlob = try reader.readStringData()
                let sessionID = try reader.readStringData()
                let signatureBlob = try reader.readStringData()
                let forwardingFlag = try reader.readUInt8()
                guard reader.isAtEnd else {
                    throw SSHAgentError.malformedPacket
                }
                return .sessionBind(
                    SSHSessionBindRequest(
                        hostKeyBlob: hostKeyBlob,
                        sessionID: sessionID,
                        signatureBlob: signatureBlob,
                        forwardingFlag: forwardingFlag
                    )
                )
            }
            return .unsupportedExtension(extensionName)

        default:
            return .unsupported(messageType)
        }
    }

    /// Encodes a client request into a complete length-prefixed wire frame.
    public static func encodeRequest(_ request: SSHAgentRequest) throws -> Data {
        var writer = SSHWireWriter()
        switch request {
        case .requestIdentities:
            writer.writeUInt8(SSHAgentMessageType.requestIdentities)

        case .signRequest(let req):
            writer.writeUInt8(SSHAgentMessageType.signRequest)
            writer.writeString(req.keyBlob)
            writer.writeString(req.data)
            writer.writeUInt32(req.flags)

        case .sessionBind(let bind):
            writer.writeUInt8(SSHAgentMessageType.extensionRequest)
            writer.writeString(sessionBindExtensionName)
            writer.writeString(bind.hostKeyBlob)
            writer.writeString(bind.sessionID)
            writer.writeString(bind.signatureBlob)
            writer.writeUInt8(bind.forwardingFlag)

        case .unsupportedExtension(let name):
            writer.writeUInt8(SSHAgentMessageType.extensionRequest)
            writer.writeString(name)

        case .unsupported(let messageType):
            writer.writeUInt8(messageType)
        }
        return try encodeFrame(payload: writer.data)
    }

    /// Encodes a server response into a complete length-prefixed wire frame.
    public static func encodeResponse(_ response: SSHAgentResponse) throws -> Data {
        var writer = SSHWireWriter()
        switch response {
        case .failure:
            writer.writeUInt8(SSHAgentMessageType.failure)

        case .success:
            writer.writeUInt8(SSHAgentMessageType.success)

        case .identitiesAnswer(let identities):
            writer.writeUInt8(SSHAgentMessageType.identitiesAnswer)
            writer.writeUInt32(UInt32(identities.count))
            for identity in identities {
                writer.writeString(identity.publicKeyBlob)
                writer.writeString(identity.comment)
            }

        case .signResponse(let signatureBlob):
            writer.writeUInt8(SSHAgentMessageType.signResponse)
            writer.writeString(signatureBlob)

        case .extensionFailure:
            writer.writeUInt8(SSHAgentMessageType.extensionFailure)
        }
        return try encodeFrame(payload: writer.data)
    }

    /// Decodes an unframed server response payload (after stripping the 4-byte length prefix).
    public static func decodeResponsePayload(_ payload: Data) throws -> SSHAgentResponse {
        guard !payload.isEmpty else {
            throw SSHAgentError.malformedPacket
        }
        guard payload.count <= maxPacketSize else {
            throw SSHAgentError.packetTooLarge(payload.count)
        }

        var reader = SSHWireReader(payload)
        let messageType = try reader.readUInt8()

        switch messageType {
        case SSHAgentMessageType.failure:
            guard reader.isAtEnd else { throw SSHAgentError.malformedPacket }
            return .failure

        case SSHAgentMessageType.success:
            guard reader.isAtEnd else { throw SSHAgentError.malformedPacket }
            return .success

        case SSHAgentMessageType.identitiesAnswer:
            let count = Int(try reader.readUInt32())
            // Guard against absurd counts even inside a 256 KiB packet.
            guard count <= 4_096 else {
                throw SSHAgentError.malformedPacket
            }
            var identities: [SSHAgentIdentity] = []
            identities.reserveCapacity(count)
            for _ in 0..<count {
                let blob = try reader.readStringData()
                let comment = try reader.readString()
                identities.append(SSHAgentIdentity(publicKeyBlob: blob, comment: comment))
            }
            guard reader.isAtEnd else {
                throw SSHAgentError.malformedPacket
            }
            return .identitiesAnswer(identities)

        case SSHAgentMessageType.signResponse:
            let signature = try reader.readStringData()
            guard reader.isAtEnd else {
                throw SSHAgentError.malformedPacket
            }
            return .signResponse(signature)

        case SSHAgentMessageType.extensionFailure:
            guard reader.isAtEnd else { throw SSHAgentError.malformedPacket }
            return .extensionFailure

        default:
            throw SSHAgentError.unsupportedMessageType(messageType)
        }
    }

    /// Verifies an OpenSSH `session-bind@openssh.com` request:
    /// - Rejects forwarded agent sessions (`forwardingFlag != 0`) with `.forwardingRejected`.
    /// - Cryptographically verifies the remote host key signature over `sessionID`.
    public static func verifySessionBind(_ request: SSHSessionBindRequest) throws -> SSHSessionBinding {
        guard !request.isForwarding else {
            throw SSHAgentError.forwardingRejected
        }
        guard !request.hostKeyBlob.isEmpty, !request.sessionID.isEmpty, !request.signatureBlob.isEmpty else {
            throw SSHAgentError.sessionBindingFailed
        }

        let isValid: Bool
        do {
            isValid = try SSHSigningKey.verifySignature(
                request.signatureBlob,
                for: request.sessionID,
                publicKeyBlob: request.hostKeyBlob
            )
        } catch {
            throw SSHAgentError.sessionBindingFailed
        }

        guard isValid else {
            throw SSHAgentError.sessionBindingFailed
        }

        let fingerprint = SSHKeyEncoding.fingerprint(forPublicKeyBlob: request.hostKeyBlob)
        return SSHSessionBinding(
            hostKeyBlob: request.hostKeyBlob,
            hostKeyFingerprint: fingerprint,
            sessionID: request.sessionID
        )
    }
}
