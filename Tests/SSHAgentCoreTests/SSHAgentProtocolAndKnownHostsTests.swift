import Foundation
import Testing
@testable import SSHAgentCore

@Suite("SSHAgentProtocol, Session Binding & SSHKnownHosts")
struct SSHAgentProtocolAndKnownHostsTests {
    @Test("Wire framing round-trips requests/responses and enforces 256 KiB cap")
    func wireFramingAndPacketLimits() throws {
        // Max packet size check
        let validHeader = Data([0x00, 0x04, 0x00, 0x00]) // 262,144
        #expect(try SSHAgentProtocol.decodeFrameHeader(validHeader) == 262_144)

        let oversizedHeader = Data([0x00, 0x04, 0x00, 0x01]) // 262,145
        #expect(throws: SSHAgentError.packetTooLarge(262_145)) {
            _ = try SSHAgentProtocol.decodeFrameHeader(oversizedHeader)
        }

        let zeroHeader = Data([0x00, 0x00, 0x00, 0x00])
        #expect(throws: SSHAgentError.malformedPacket) {
            _ = try SSHAgentProtocol.decodeFrameHeader(zeroHeader)
        }

        // Request round-trips
        let reqIdentFrame = try SSHAgentProtocol.encodeRequest(.requestIdentities)
        let reqIdentLen = try SSHAgentProtocol.decodeFrameHeader(Data(reqIdentFrame.prefix(4)))
        #expect(reqIdentLen == reqIdentFrame.count - 4)
        #expect(try SSHAgentProtocol.decodeRequestPayload(Data(reqIdentFrame.dropFirst(4))) == .requestIdentities)

        let signReq = SSHSignRequest(
            keyBlob: Data([1, 2, 3, 4]),
            data: Data("sign me".utf8),
            flags: SSHSignatureFlags.rsaSHA2_512
        )
        let signFrame = try SSHAgentProtocol.encodeRequest(.signRequest(signReq))
        #expect(try SSHAgentProtocol.decodeRequestPayload(Data(signFrame.dropFirst(4))) == .signRequest(signReq))

        // Unsupported mutating request (SSH_AGENTC_ADD_IDENTITY = 17)
        let addFrame = try SSHAgentProtocol.encodeRequest(.unsupported(17))
        #expect(try SSHAgentProtocol.decodeRequestPayload(Data(addFrame.dropFirst(4))) == .unsupported(17))

        // Response round-trips
        let identities = [
            SSHAgentIdentity(publicKeyBlob: Data([0xAA, 0xBB]), comment: "Key 1"),
            SSHAgentIdentity(publicKeyBlob: Data([0xCC, 0xDD]), comment: ""),
        ]
        let ansFrame = try SSHAgentProtocol.encodeResponse(.identitiesAnswer(identities))
        #expect(try SSHAgentProtocol.decodeResponsePayload(Data(ansFrame.dropFirst(4))) == .identitiesAnswer(identities))

        let sigRespFrame = try SSHAgentProtocol.encodeResponse(.signResponse(Data([0x01, 0x02])))
        #expect(try SSHAgentProtocol.decodeResponsePayload(Data(sigRespFrame.dropFirst(4))) == .signResponse(Data([0x01, 0x02])))
    }

    @Test("session-bind@openssh.com verifies Ed25519, ECDSA, and RSA-SHA2 host keys and rejects forwarding")
    func sessionBindVerificationAndForwardingRejection() throws {
        let sessionID = Data((0..<32).map { UInt8($0) })

        let edHost = try SSHTestKeyFixtures.generateEd25519(comment: "host-ed25519")
        let ecdsaHost = try SSHTestKeyFixtures.generateECDSA(algorithm: .ecdsaP256, comment: "host-ecdsa")
        let rsaHost = try SSHTestKeyFixtures.generateRSA(bits: 2048, comment: "host-rsa")

        let hostCases: [(SSHTestKeyFixtures.GeneratedKey, UInt32)] = [
            (edHost, 0),
            (ecdsaHost, 0),
            (rsaHost, SSHSignatureFlags.rsaSHA2_512),
        ]

        for (hostFixture, flags) in hostCases {
            let hostKey = try SSHSigningKey.parse(privateKeyPEM: hostFixture.openSSHPEM)
            let sig = try hostKey.sign(data: sessionID, flags: flags)

            let bindReq = SSHSessionBindRequest(
                hostKeyBlob: hostFixture.publicKeyBlob,
                sessionID: sessionID,
                signatureBlob: sig,
                forwardingFlag: 0
            )
            // Frame round-trip
            let frame = try SSHAgentProtocol.encodeRequest(.sessionBind(bindReq))
            let decoded = try SSHAgentProtocol.decodeRequestPayload(Data(frame.dropFirst(4)))
            #expect(decoded == .sessionBind(bindReq))

            let binding = try SSHAgentProtocol.verifySessionBind(bindReq)
            #expect(binding.hostKeyBlob == hostFixture.publicKeyBlob)
            #expect(binding.hostKeyFingerprint == hostFixture.fingerprint)
            #expect(binding.sessionID == sessionID)

            // Reject forwarded session (forwardingFlag != 0) even with valid signature.
            let forwardedReq = SSHSessionBindRequest(
                hostKeyBlob: hostFixture.publicKeyBlob,
                sessionID: sessionID,
                signatureBlob: sig,
                forwardingFlag: 1
            )
            #expect(throws: SSHAgentError.forwardingRejected) {
                _ = try SSHAgentProtocol.verifySessionBind(forwardedReq)
            }

            // Reject tampered session ID signature.
            let tamperedReq = SSHSessionBindRequest(
                hostKeyBlob: hostFixture.publicKeyBlob,
                sessionID: Data("different-session-id".utf8),
                signatureBlob: sig,
                forwardingFlag: 0
            )
            #expect(throws: SSHAgentError.sessionBindingFailed) {
                _ = try SSHAgentProtocol.verifySessionBind(tamperedReq)
            }
        }
    }

    @Test("SSH_MSG_USERAUTH_REQUEST validates sessionID, userKey, hostKey, and RSA flags")
    func userAuthRequestValidation() throws {
        let hostFixture = try SSHTestKeyFixtures.generateEd25519()
        let userFixture = try SSHTestKeyFixtures.generateRSA(bits: 2048)
        let sessionID = Data("session-exchange-hash-32-bytes!!".utf8)
        let binding = SSHSessionBinding(
            hostKeyBlob: hostFixture.publicKeyBlob,
            hostKeyFingerprint: hostFixture.fingerprint,
            sessionID: sessionID
        )

        // Valid host-bound RSA-SHA2-512 userauth request
        let validAuth = SSHUserAuthRequest(
            sessionID: sessionID,
            userName: "alice",
            serviceName: "ssh-connection",
            methodName: SSHAgentProtocol.hostBoundMethodName,
            hasSignature: true,
            algorithmName: "rsa-sha2-512",
            publicKeyBlob: userFixture.publicKeyBlob,
            hostKeyBlob: hostFixture.publicKeyBlob
        )
        let parsed = try SSHUserAuthRequest.validate(
            data: validAuth.encode(),
            binding: binding,
            userKeyBlob: userFixture.publicKeyBlob,
            flags: SSHSignatureFlags.rsaSHA2_512
        )
        #expect(parsed == validAuth)

        // flags == 6 prefers rsa-sha2-512, so rsa-sha2-512 passes and rsa-sha2-256 fails.
        _ = try SSHUserAuthRequest.validate(
            data: validAuth.encode(),
            binding: binding,
            userKeyBlob: userFixture.publicKeyBlob,
            flags: SSHSignatureFlags.rsaSHA2_256 | SSHSignatureFlags.rsaSHA2_512
        )

        let wrongAlgoAuth = SSHUserAuthRequest(
            sessionID: sessionID,
            userName: "alice",
            serviceName: "ssh-connection",
            methodName: SSHAgentProtocol.hostBoundMethodName,
            hasSignature: true,
            algorithmName: "rsa-sha2-256",
            publicKeyBlob: userFixture.publicKeyBlob,
            hostKeyBlob: hostFixture.publicKeyBlob
        )
        #expect(throws: SSHAgentError.userAuthValidationFailed) {
            _ = try SSHUserAuthRequest.validate(
                data: wrongAlgoAuth.encode(),
                binding: binding,
                userKeyBlob: userFixture.publicKeyBlob,
                flags: SSHSignatureFlags.rsaSHA2_512
            )
        }

        // Wrong host key in host-bound userauth fails
        let otherHost = try SSHTestKeyFixtures.generateEd25519()
        let wrongHostAuth = SSHUserAuthRequest(
            sessionID: sessionID,
            userName: "alice",
            serviceName: "ssh-connection",
            methodName: SSHAgentProtocol.hostBoundMethodName,
            hasSignature: true,
            algorithmName: "rsa-sha2-512",
            publicKeyBlob: userFixture.publicKeyBlob,
            hostKeyBlob: otherHost.publicKeyBlob
        )
        #expect(throws: SSHAgentError.userAuthValidationFailed) {
            _ = try SSHUserAuthRequest.validate(
                data: wrongHostAuth.encode(),
                binding: binding,
                userKeyBlob: userFixture.publicKeyBlob,
                flags: SSHSignatureFlags.rsaSHA2_512
            )
        }

        // Wrong sessionID fails
        let wrongSessionAuth = SSHUserAuthRequest(
            sessionID: Data("wrong-session".utf8),
            userName: "alice",
            serviceName: "ssh-connection",
            methodName: SSHAgentProtocol.publicKeyMethodName,
            hasSignature: true,
            algorithmName: "rsa-sha2-512",
            publicKeyBlob: userFixture.publicKeyBlob,
            hostKeyBlob: nil
        )
        #expect(throws: SSHAgentError.userAuthValidationFailed) {
            _ = try SSHUserAuthRequest.validate(
                data: wrongSessionAuth.encode(),
                binding: binding,
                userKeyBlob: userFixture.publicKeyBlob,
                flags: SSHSignatureFlags.rsaSHA2_512
            )
        }
    }

    @Test("SSHKnownHosts parses plain, hashed |1| HMAC-SHA1, wildcard/negated, and @revoked entries")
    func knownHostsParsingAndVerification() throws {
        let githubKey = try SSHTestKeyFixtures.generateEd25519()
        let hashedHostKey = try SSHTestKeyFixtures.generateECDSA(algorithm: .ecdsaP256)
        let revokedKey = try SSHTestKeyFixtures.generateEd25519()

        let salt = Data((0..<20).map { UInt8($0 + 1) })
        let hashedPattern = SSHKnownHosts.hashHostName("bastion.internal", salt: salt)

        let lines = [
            "# Comment line",
            "github.com,140.82.121.3 ssh-ed25519 \(githubKey.publicKeyBlob.base64EncodedString())",
            "*.corp.example,!blocked.corp.example ssh-ed25519 \(githubKey.publicKeyBlob.base64EncodedString())",
            "\(hashedPattern) ecdsa-sha2-nistp256 \(hashedHostKey.publicKeyBlob.base64EncodedString())",
            "compromised.example ssh-ed25519 \(revokedKey.publicKeyBlob.base64EncodedString())",
            "@revoked * ssh-ed25519 \(revokedKey.publicKeyBlob.base64EncodedString())",
        ]

        let knownHosts = SSHKnownHosts(lines: lines, candidateHostNames: ["bastion.internal"])

        // Unambiguous plain names (wildcards excluded from display list)
        #expect(knownHosts.hostNames(forPublicKeyBlob: githubKey.publicKeyBlob) == ["github.com", "140.82.121.3"])
        #expect(knownHosts.verifiedHostName(forPublicKeyBlob: githubKey.publicKeyBlob) == "github.com, 140.82.121.3")
        #expect(knownHosts.verifyHostName("github.com", forPublicKeyBlob: githubKey.publicKeyBlob))
        #expect(knownHosts.verifyHostName("app.corp.example", forPublicKeyBlob: githubKey.publicKeyBlob))
        #expect(knownHosts.verifyHostName("blocked.corp.example", forPublicKeyBlob: githubKey.publicKeyBlob) == false)

        // Hashed |1| HMAC-SHA1 host matching & candidate resolution
        #expect(knownHosts.verifyHostName("bastion.internal", forPublicKeyBlob: hashedHostKey.publicKeyBlob))
        #expect(knownHosts.verifyHostName("other.internal", forPublicKeyBlob: hashedHostKey.publicKeyBlob) == false)
        #expect(knownHosts.verifiedHostName(forPublicKeyBlob: hashedHostKey.publicKeyBlob) == "bastion.internal")

        // @revoked key is never reported as verified
        #expect(knownHosts.isRevoked(publicKeyBlob: revokedKey.publicKeyBlob))
        #expect(knownHosts.verifiedHostName(forPublicKeyBlob: revokedKey.publicKeyBlob) == nil)
        #expect(knownHosts.verifyHostName("compromised.example", forPublicKeyBlob: revokedKey.publicKeyBlob) == false)
    }
}
