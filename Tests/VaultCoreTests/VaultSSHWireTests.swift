import CryptoKit
import Foundation
import Security
import Testing
import VaultCoreAPI
#if os(macOS)
import Darwin
import Dispatch
#endif

// MARK: - Cryptographic Fixture Builders (Test-Only)

private enum VaultSSHWireTestFixtures {
    static func makeEd25519KeyAndSignature(
        over data: Data
    ) throws -> (publicKeyBlob: Data, signatureBlob: Data) {
        let privateKey = Curve25519.Signing.PrivateKey()
        var pubWriter = SSHWireWriter()
        pubWriter.writeString("ssh-ed25519")
        pubWriter.writeData(privateKey.publicKey.rawRepresentation)

        let rawSig = try privateKey.signature(for: data)
        var sigWriter = SSHWireWriter()
        sigWriter.writeString("ssh-ed25519")
        sigWriter.writeData(rawSig)

        return (pubWriter.data, sigWriter.data)
    }

    static func makeECDSAP256KeyAndSignature(
        over data: Data
    ) throws -> (publicKeyBlob: Data, signatureBlob: Data) {
        let privateKey = P256.Signing.PrivateKey()
        let rawSig = try privateKey.signature(for: data).rawRepresentation
        return encodeECDSA(
            algorithm: "ecdsa-sha2-nistp256",
            curveName: "nistp256",
            fieldSize: 32,
            x963Point: privateKey.publicKey.x963Representation,
            rawRS: rawSig
        )
    }

    static func makeECDSAP384KeyAndSignature(
        over data: Data
    ) throws -> (publicKeyBlob: Data, signatureBlob: Data) {
        let privateKey = P384.Signing.PrivateKey()
        let rawSig = try privateKey.signature(for: data).rawRepresentation
        return encodeECDSA(
            algorithm: "ecdsa-sha2-nistp384",
            curveName: "nistp384",
            fieldSize: 48,
            x963Point: privateKey.publicKey.x963Representation,
            rawRS: rawSig
        )
    }

    static func makeECDSAP521KeyAndSignature(
        over data: Data
    ) throws -> (publicKeyBlob: Data, signatureBlob: Data) {
        let privateKey = P521.Signing.PrivateKey()
        let rawSig = try privateKey.signature(for: data).rawRepresentation
        return encodeECDSA(
            algorithm: "ecdsa-sha2-nistp521",
            curveName: "nistp521",
            fieldSize: 66,
            x963Point: privateKey.publicKey.x963Representation,
            rawRS: rawSig
        )
    }

    private static func encodeECDSA(
        algorithm: String,
        curveName: String,
        fieldSize: Int,
        x963Point: Data,
        rawRS: Data
    ) -> (publicKeyBlob: Data, signatureBlob: Data) {
        var pubWriter = SSHWireWriter()
        pubWriter.writeString(algorithm)
        pubWriter.writeString(curveName)
        pubWriter.writeData(x963Point)

        let r = rawRS.prefix(fieldSize)
        let s = rawRS.suffix(fieldSize)
        var inner = SSHWireWriter()
        inner.writeMPInt(unsignedBigEndian: Data(r))
        inner.writeMPInt(unsignedBigEndian: Data(s))

        var sigWriter = SSHWireWriter()
        sigWriter.writeString(algorithm)
        sigWriter.writeData(inner.data)

        return (pubWriter.data, sigWriter.data)
    }

    struct RSAKeyPair {
        let privateKey: SecKey
        let publicKeyBlob: Data

        func sign(_ data: Data, sshAlgorithm: String, secAlgorithm: SecKeyAlgorithm) throws -> Data {
            var cfError: Unmanaged<CFError>?
            guard let sigCF = SecKeyCreateSignature(
                privateKey,
                secAlgorithm,
                data as CFData,
                &cfError
            ) else {
                throw cfError?.takeRetainedValue() ?? SSHWireError.invalidSignature
            }
            var writer = SSHWireWriter()
            writer.writeString(sshAlgorithm)
            writer.writeData(sigCF as Data)
            return writer.data
        }
    }

    static func makeRSA2048KeyPair() throws -> RSAKeyPair {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2_048,
            kSecAttrIsPermanent as String: false,
        ]
        var cfError: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attrs as CFDictionary, &cfError),
              let publicKey = SecKeyCopyPublicKey(privateKey),
              let pkcs1CF = SecKeyCopyExternalRepresentation(publicKey, &cfError) else {
            throw cfError?.takeRetainedValue() ?? SSHWireError.malformed
        }

        let (n, e) = try parsePKCS1RSAPublicKey(pkcs1CF as Data)
        var pubWriter = SSHWireWriter()
        pubWriter.writeString("ssh-rsa")
        pubWriter.writeMPInt(unsignedBigEndian: e)
        pubWriter.writeMPInt(unsignedBigEndian: n)
        return RSAKeyPair(privateKey: privateKey, publicKeyBlob: pubWriter.data)
    }

    private static func parsePKCS1RSAPublicKey(_ der: Data) throws -> (n: Data, e: Data) {
        var idx = der.startIndex
        let seqContent = try readDERElement(der, expectedTag: 0x30, index: &idx)
        var innerIdx = seqContent.startIndex
        let rawN = try readDERElement(seqContent, expectedTag: 0x02, index: &innerIdx)
        let rawE = try readDERElement(seqContent, expectedTag: 0x02, index: &innerIdx)
        return (stripLeadingZeros(rawN), stripLeadingZeros(rawE))
    }

    private static func readDERElement(
        _ data: Data,
        expectedTag: UInt8,
        index: inout Data.Index
    ) throws -> Data {
        guard index < data.endIndex, data[index] == expectedTag else {
            throw SSHWireError.malformed
        }
        index = data.index(after: index)
        guard index < data.endIndex else { throw SSHWireError.truncated }

        let firstLen = data[index]
        index = data.index(after: index)
        let length: Int
        if (firstLen & 0x80) == 0 {
            length = Int(firstLen)
        } else {
            let count = Int(firstLen & 0x7F)
            guard count > 0, count <= 3, data.distance(from: index, to: data.endIndex) >= count else {
                throw SSHWireError.malformed
            }
            var acc = 0
            for _ in 0..<count {
                acc = (acc << 8) | Int(data[index])
                index = data.index(after: index)
            }
            length = acc
        }
        guard data.distance(from: index, to: data.endIndex) >= length else {
            throw SSHWireError.truncated
        }
        let end = data.index(index, offsetBy: length)
        let slice = Data(data[index..<end])
        index = end
        return slice
    }

    private static func stripLeadingZeros(_ data: Data) -> Data {
        var start = data.startIndex
        while start < data.endIndex, data[start] == 0 {
            start = data.index(after: start)
        }
        return Data(data[start..<data.endIndex])
    }

    static func flipLastByte(_ data: Data) -> Data {
        var copy = data
        guard !copy.isEmpty else { return copy }
        copy[copy.index(before: copy.endIndex)] ^= 0xFF
        return copy
    }
}

// MARK: - VaultSSHWire Tests

@Suite("VaultSSHWire: Shared OpenSSH Agent Wire Layer")
struct VaultSSHWireTests {

    // MARK: - SSHWireCodec

    @Test("SSHWireReader and SSHWireWriter roundtrip primitives and canonical mpint")
    func codecPrimitivesAndMPIntRoundtrip() throws {
        var writer = SSHWireWriter()
        writer.writeByte(0xAB)
        writer.writeBool(true)
        writer.writeBool(false)
        writer.writeUInt32(0x1234_5678)
        writer.writeString("hello-ssh")
        writer.writeData(Data([0xDE, 0xAD, 0xBE, 0xEF]))
        writer.writeMPInt(unsignedBigEndian: Data()) // zero
        writer.writeMPInt(unsignedBigEndian: Data([0x00, 0x00, 0x7F, 0x01])) // < 0x80 MSB
        writer.writeMPInt(unsignedBigEndian: Data([0x80, 0x02])) // >= 0x80 MSB requires leading 0x00

        var reader = SSHWireReader(writer.data)
        #expect(try reader.readByte() == 0xAB)
        #expect(try reader.readBool() == true)
        #expect(try reader.readBool() == false)
        #expect(try reader.readUInt32() == 0x1234_5678)
        #expect(try reader.readString() == "hello-ssh")
        #expect(try reader.readData() == Data([0xDE, 0xAD, 0xBE, 0xEF]))
        #expect(try reader.readMPIntPositive() == Data())
        #expect(try reader.readMPIntPositive() == Data([0x7F, 0x01]))
        #expect(try reader.readMPIntPositive() == Data([0x80, 0x02]))
        try reader.expectEnd()
        #expect(reader.isAtEnd)
    }

    @Test("SSHWireReader enforces strict bounds, UTF-8, trailing bytes, and canonical mpint rules")
    func codecStrictValidationErrors() {
        // Truncated uint32
        var truncatedReader = SSHWireReader(Data([0x00, 0x01, 0x02]))
        #expect(throws: SSHWireError.truncated) {
            _ = try truncatedReader.readUInt32()
        }

        // Declared string length exceeds remaining bytes
        var overflowWriter = SSHWireWriter()
        overflowWriter.writeUInt32(100)
        overflowWriter.writeRawBytes(Data([0x01, 0x02]))
        var overflowReader = SSHWireReader(overflowWriter.data)
        #expect(throws: SSHWireError.truncated) {
            _ = try overflowReader.readData()
        }

        // Invalid UTF-8
        var badUTF8Writer = SSHWireWriter()
        badUTF8Writer.writeData(Data([0xFF, 0xFE]))
        var badUTF8Reader = SSHWireReader(badUTF8Writer.data)
        #expect(throws: SSHWireError.invalidUTF8) {
            _ = try badUTF8Reader.readString()
        }

        // Negative mpint (high bit set without leading 0x00)
        var negMPIntWriter = SSHWireWriter()
        negMPIntWriter.writeData(Data([0x80, 0x01]))
        var negMPIntReader = SSHWireReader(negMPIntWriter.data)
        #expect(throws: SSHWireError.invalidMPInt) {
            _ = try negMPIntReader.readMPIntPositive()
        }

        // Non-canonical leading zero byte when next byte has MSB == 0
        var nonCanonicalWriter = SSHWireWriter()
        nonCanonicalWriter.writeData(Data([0x00, 0x7F]))
        var nonCanonicalReader = SSHWireReader(nonCanonicalWriter.data)
        #expect(throws: SSHWireError.invalidMPInt) {
            _ = try nonCanonicalReader.readMPIntPositive()
        }

        // Trailing bytes detection
        var trailingReader = SSHWireReader(Data([0x01, 0x02, 0x03]))
        _ = try? trailingReader.readByte()
        #expect(throws: SSHWireError.trailingBytes(2)) {
            try trailingReader.expectEnd()
        }
    }

    @Test("SSHWireCodec builds agent responses, frames packets, and enforces 256 KiB cap")
    func codecResponsesAndFraming() throws {
        let keyA = Data("key-blob-a".utf8)
        let keyB = Data("key-blob-b".utf8)
        let identities = [
            SSHWireIdentity(publicKeyBlob: keyA, comment: "Work Key"),
            SSHWireIdentity(publicKeyBlob: keyB, comment: ""), // Locked vault empty comment
        ]

        let answer = SSHWireCodec.buildIdentitiesAnswer(identities)
        #expect(answer.first == SSHWireMessageType.identitiesAnswer)
        let parsed = try SSHWireCodec.parseIdentitiesAnswer(payload: answer)
        #expect(parsed == identities)

        let sigBlob = Data([0x11, 0x22, 0x33, 0x44])
        let signResp = SSHWireCodec.buildSignResponse(sigBlob)
        var signRespReader = SSHWireReader(signResp)
        #expect(try signRespReader.readByte() == SSHWireMessageType.signResponse)
        #expect(try signRespReader.readData() == sigBlob)
        try signRespReader.expectEnd()

        #expect(SSHWireCodec.buildFailure() == Data([SSHWireMessageType.failure]))
        #expect(SSHWireCodec.buildSuccess() == Data([SSHWireMessageType.success]))
        #expect(SSHWireCodec.buildExtensionFailure() == Data([SSHWireMessageType.extensionFailure]))

        // Framing roundtrip
        let framed = try SSHWireCodec.frame(payload: answer)
        let decodedLen = try SSHWireCodec.decodeFrameLength(from: Data(framed.prefix(4)))
        #expect(decodedLen == answer.count)
        #expect(Data(framed.dropFirst(4)) == answer)

        // Empty and oversized framing rejection
        #expect(throws: SSHWireError.malformed) {
            _ = try SSHWireCodec.frame(payload: Data())
        }
        let oversizedHeader = Data([0x00, 0x04, 0x00, 0x01]) // 262,145 bytes
        #expect(throws: SSHWireError.packetTooLarge(262_145)) {
            _ = try SSHWireCodec.decodeFrameLength(from: oversizedHeader)
        }

        // SHA256 OpenSSH fingerprint formatting (no trailing '=')
        let fp = SSHWirePublicKeyFingerprint.sha256(keyA)
        #expect(fp.hasPrefix("SHA256:"))
        #expect(!fp.hasSuffix("="))
        let expectedDigest = Data(SHA256.hash(data: keyA))
            .base64EncodedString()
            .trimmingCharacters(in: CharacterSet(charactersIn: "="))
        #expect(fp == "SHA256:\(expectedDigest)")
    }

    // MARK: - SSHWireSessionBind Cryptographic Verification

    @Test("SSHWireSessionBind verifies valid and rejects tampered Ed25519 host-key signatures")
    func sessionBindEd25519() throws {
        let sessionID = Data("session-id-ed25519-0123456789abcdef".utf8)
        let (pubBlob, sigBlob) = try VaultSSHWireTestFixtures.makeEd25519KeyAndSignature(over: sessionID)

        let bind = SSHWireSessionBind(
            hostKeyBlob: pubBlob,
            sessionID: sessionID,
            signatureBlob: sigBlob,
            isForwarding: false
        )
        let wire = bind.encodeExtensionMessage()
        let parsed = try SSHWireSessionBind.parseExtensionMessage(wire)
        let verified = try parsed.verify()
        #expect(verified.hostKeyBlob == pubBlob)
        #expect(verified.sessionID == sessionID)
        #expect(verified.hostKeyFingerprint == SSHWirePublicKeyFingerprint.sha256(pubBlob))

        // Tampered signature must fail
        let tamperedBind = SSHWireSessionBind(
            hostKeyBlob: pubBlob,
            sessionID: sessionID,
            signatureBlob: VaultSSHWireTestFixtures.flipLastByte(sigBlob),
            isForwarding: false
        )
        #expect(throws: SSHWireError.invalidSignature) {
            _ = try tamperedBind.verify()
        }

        // Tampered sessionID must fail
        let wrongSessionBind = SSHWireSessionBind(
            hostKeyBlob: pubBlob,
            sessionID: VaultSSHWireTestFixtures.flipLastByte(sessionID),
            signatureBlob: sigBlob,
            isForwarding: false
        )
        #expect(throws: SSHWireError.invalidSignature) {
            _ = try wrongSessionBind.verify()
        }
    }

    @Test("SSHWireSessionBind verifies valid and rejects tampered ECDSA P-256, P-384, and P-521 signatures")
    func sessionBindECDSAAllCurves() throws {
        let sessionID = Data("session-id-ecdsa-all-curves-abcdef".utf8)

        let fixtures: [(String, (Data, Data))] = [
            ("P-256", try VaultSSHWireTestFixtures.makeECDSAP256KeyAndSignature(over: sessionID)),
            ("P-384", try VaultSSHWireTestFixtures.makeECDSAP384KeyAndSignature(over: sessionID)),
            ("P-521", try VaultSSHWireTestFixtures.makeECDSAP521KeyAndSignature(over: sessionID)),
        ]

        for (_, (pubBlob, sigBlob)) in fixtures {
            let bind = SSHWireSessionBind(
                hostKeyBlob: pubBlob,
                sessionID: sessionID,
                signatureBlob: sigBlob,
                isForwarding: false
            )
            let parsed = try SSHWireSessionBind.parseExtensionMessage(bind.encodeExtensionMessage())
            let verified = try parsed.verify()
            #expect(verified.hostKeyBlob == pubBlob)
            #expect(verified.sessionID == sessionID)

            // Tampered sessionID must fail
            let tampered = SSHWireSessionBind(
                hostKeyBlob: pubBlob,
                sessionID: VaultSSHWireTestFixtures.flipLastByte(sessionID),
                signatureBlob: sigBlob,
                isForwarding: false
            )
            #expect(throws: SSHWireError.invalidSignature) {
                _ = try tampered.verify()
            }
        }
    }

    @Test("SSHWireSessionBind verifies RSA SHA-256/SHA-512 and strictly rejects RSA SHA-1")
    func sessionBindRSAAndSHA1Rejection() throws {
        let sessionID = Data("session-id-rsa-sha2-verification-0123".utf8)
        let rsa = try VaultSSHWireTestFixtures.makeRSA2048KeyPair()

        // Valid rsa-sha2-256
        let sig256 = try rsa.sign(
            sessionID,
            sshAlgorithm: "rsa-sha2-256",
            secAlgorithm: .rsaSignatureMessagePKCS1v15SHA256
        )
        let bind256 = SSHWireSessionBind(
            hostKeyBlob: rsa.publicKeyBlob,
            sessionID: sessionID,
            signatureBlob: sig256,
            isForwarding: false
        )
        let verified256 = try bind256.verify()
        #expect(verified256.hostKeyFingerprint == SSHWirePublicKeyFingerprint.sha256(rsa.publicKeyBlob))

        // Valid rsa-sha2-512
        let sig512 = try rsa.sign(
            sessionID,
            sshAlgorithm: "rsa-sha2-512",
            secAlgorithm: .rsaSignatureMessagePKCS1v15SHA512
        )
        let bind512 = SSHWireSessionBind(
            hostKeyBlob: rsa.publicKeyBlob,
            sessionID: sessionID,
            signatureBlob: sig512,
            isForwarding: false
        )
        _ = try bind512.verify()

        // Tampered RSA-SHA2-256 must fail
        let tamperedRSA = SSHWireSessionBind(
            hostKeyBlob: rsa.publicKeyBlob,
            sessionID: sessionID,
            signatureBlob: VaultSSHWireTestFixtures.flipLastByte(sig256),
            isForwarding: false
        )
        #expect(throws: SSHWireError.invalidSignature) {
            _ = try tamperedRSA.verify()
        }

        // Even a cryptographically valid legacy SHA-1 ("ssh-rsa") signature MUST be rejected!
        let validSHA1Sig = try rsa.sign(
            sessionID,
            sshAlgorithm: "ssh-rsa",
            secAlgorithm: .rsaSignatureMessagePKCS1v15SHA1
        )
        let sha1Bind = SSHWireSessionBind(
            hostKeyBlob: rsa.publicKeyBlob,
            sessionID: sessionID,
            signatureBlob: validSHA1Sig,
            isForwarding: false
        )
        #expect(throws: SSHWireError.invalidSignature) {
            _ = try sha1Bind.verify()
        }
    }

    @Test("SSHWireSessionBind rejects forwarding flag and trailing bytes")
    func sessionBindRejectsForwardingAndTrailingBytes() throws {
        let sessionID = Data("session-id-forwarding-check".utf8)
        let (pubBlob, sigBlob) = try VaultSSHWireTestFixtures.makeEd25519KeyAndSignature(over: sessionID)

        let forwarded = SSHWireSessionBind(
            hostKeyBlob: pubBlob,
            sessionID: sessionID,
            signatureBlob: sigBlob,
            isForwarding: true
        )
        // Rejected on parse
        #expect(throws: SSHWireError.forwardingRejected) {
            _ = try SSHWireSessionBind.parseExtensionMessage(forwarded.encodeExtensionMessage())
        }
        // Also rejected on direct verify()
        #expect(throws: SSHWireError.forwardingRejected) {
            _ = try forwarded.verify()
        }

        // Trailing bytes rejected on parse
        let valid = SSHWireSessionBind(
            hostKeyBlob: pubBlob,
            sessionID: sessionID,
            signatureBlob: sigBlob,
            isForwarding: false
        )
        var withTrailing = valid.encodeExtensionMessage()
        withTrailing.append(0x00)
        #expect(throws: SSHWireError.trailingBytes(1)) {
            _ = try SSHWireSessionBind.parseExtensionMessage(withTrailing)
        }
    }

    // MARK: - SSHWireUserAuthRequest & Flag Validation

    @Test("SSHWireUserAuthRequest validates bound userauth payloads and rejects mismatches")
    func userAuthRequestValidationAndMismatches() throws {
        let sessionID = Data("bound-session-id-9876543210".utf8)
        let (hostKeyBlob, hostSigBlob) = try VaultSSHWireTestFixtures.makeEd25519KeyAndSignature(over: sessionID)
        let (userKeyBlob, _) = try VaultSSHWireTestFixtures.makeEd25519KeyAndSignature(over: Data("unused".utf8))
        let (otherKeyBlob, _) = try VaultSSHWireTestFixtures.makeEd25519KeyAndSignature(over: Data("other".utf8))

        let binding = try SSHWireSessionBind(
            hostKeyBlob: hostKeyBlob,
            sessionID: sessionID,
            signatureBlob: hostSigBlob,
            isForwarding: false
        ).verify()

        // Valid host-bound userauth request
        let validHostBound = SSHWireUserAuthRequest(
            sessionID: sessionID,
            userName: "git",
            serviceName: SSHWireUserAuthRequest.sshConnectionServiceName,
            methodName: SSHWireUserAuthRequest.hostBoundMethodName,
            hasSignature: true,
            algorithmName: "ssh-ed25519",
            publicKeyBlob: userKeyBlob,
            hostKeyBlob: hostKeyBlob
        )
        let validatedHostBound = try SSHWireUserAuthRequest.validate(
            dataToSign: validHostBound.encode(),
            binding: binding,
            userKeyBlob: userKeyBlob,
            flags: 0
        )
        #expect(validatedHostBound == validHostBound)

        // Valid standard publickey userauth request
        let validPublicKey = SSHWireUserAuthRequest(
            sessionID: sessionID,
            userName: "alice",
            serviceName: SSHWireUserAuthRequest.sshConnectionServiceName,
            methodName: SSHWireUserAuthRequest.publicKeyMethodName,
            hasSignature: true,
            algorithmName: "ssh-ed25519",
            publicKeyBlob: userKeyBlob,
            hostKeyBlob: nil
        )
        let validatedPublicKey = try SSHWireUserAuthRequest.validate(
            dataToSign: validPublicKey.encode(),
            binding: binding,
            userKeyBlob: userKeyBlob,
            flags: 0
        )
        #expect(validatedPublicKey == validPublicKey)

        // Mismatched sessionID rejected
        let wrongSession = SSHWireUserAuthRequest(
            sessionID: VaultSSHWireTestFixtures.flipLastByte(sessionID),
            userName: "git",
            serviceName: SSHWireUserAuthRequest.sshConnectionServiceName,
            methodName: SSHWireUserAuthRequest.hostBoundMethodName,
            hasSignature: true,
            algorithmName: "ssh-ed25519",
            publicKeyBlob: userKeyBlob,
            hostKeyBlob: hostKeyBlob
        )
        #expect(throws: SSHWireError.invalidUserAuthRequest) {
            _ = try SSHWireUserAuthRequest.validate(
                dataToSign: wrongSession.encode(),
                binding: binding,
                userKeyBlob: userKeyBlob,
                flags: 0
            )
        }

        // Mismatched hostKeyBlob rejected
        let wrongHostKey = SSHWireUserAuthRequest(
            sessionID: sessionID,
            userName: "git",
            serviceName: SSHWireUserAuthRequest.sshConnectionServiceName,
            methodName: SSHWireUserAuthRequest.hostBoundMethodName,
            hasSignature: true,
            algorithmName: "ssh-ed25519",
            publicKeyBlob: userKeyBlob,
            hostKeyBlob: otherKeyBlob
        )
        #expect(throws: SSHWireError.invalidUserAuthRequest) {
            _ = try SSHWireUserAuthRequest.validate(
                dataToSign: wrongHostKey.encode(),
                binding: binding,
                userKeyBlob: userKeyBlob,
                flags: 0
            )
        }

        // Mismatched userKeyBlob rejected
        let wrongUserKey = SSHWireUserAuthRequest(
            sessionID: sessionID,
            userName: "git",
            serviceName: SSHWireUserAuthRequest.sshConnectionServiceName,
            methodName: SSHWireUserAuthRequest.hostBoundMethodName,
            hasSignature: true,
            algorithmName: "ssh-ed25519",
            publicKeyBlob: otherKeyBlob,
            hostKeyBlob: hostKeyBlob
        )
        #expect(throws: SSHWireError.invalidUserAuthRequest) {
            _ = try SSHWireUserAuthRequest.validate(
                dataToSign: wrongUserKey.encode(),
                binding: binding,
                userKeyBlob: userKeyBlob,
                flags: 0
            )
        }

        // Wrong service name or hasSignature == false rejected
        let unsignedReq = SSHWireUserAuthRequest(
            sessionID: sessionID,
            userName: "git",
            serviceName: SSHWireUserAuthRequest.sshConnectionServiceName,
            methodName: SSHWireUserAuthRequest.publicKeyMethodName,
            hasSignature: false,
            algorithmName: "ssh-ed25519",
            publicKeyBlob: userKeyBlob,
            hostKeyBlob: nil
        )
        #expect(throws: SSHWireError.invalidUserAuthRequest) {
            _ = try SSHWireUserAuthRequest.validate(
                dataToSign: unsignedReq.encode(),
                binding: binding,
                userKeyBlob: userKeyBlob,
                flags: 0
            )
        }
    }

    @Test("SSHWireUserAuthRequest.validateSignFlags enforces RSA SHA-2 and rejects SHA-1")
    func signFlagValidation() throws {
        #expect(try SSHWireUserAuthRequest.validateSignFlags(keyType: "ssh-ed25519", flags: 0) == "ssh-ed25519")
        #expect(try SSHWireUserAuthRequest.validateSignFlags(keyType: "ecdsa-sha2-nistp256", flags: 0) == "ecdsa-sha2-nistp256")
        #expect(try SSHWireUserAuthRequest.validateSignFlags(keyType: "ecdsa-sha2-nistp384", flags: 0) == "ecdsa-sha2-nistp384")
        #expect(try SSHWireUserAuthRequest.validateSignFlags(keyType: "ecdsa-sha2-nistp521", flags: 0) == "ecdsa-sha2-nistp521")

        #expect(try SSHWireUserAuthRequest.validateSignFlags(keyType: "ssh-rsa", flags: SSHWireSignFlags.rsaSHA256) == "rsa-sha2-256")
        #expect(try SSHWireUserAuthRequest.validateSignFlags(keyType: "ssh-rsa", flags: SSHWireSignFlags.rsaSHA512) == "rsa-sha2-512")
        #expect(
            try SSHWireUserAuthRequest.validateSignFlags(
                keyType: "ssh-rsa",
                flags: SSHWireSignFlags.rsaSHA256 | SSHWireSignFlags.rsaSHA512
            ) == "rsa-sha2-512"
        )

        // Legacy RSA SHA-1 flags must be rejected
        #expect(throws: SSHWireError.unsupportedSignatureFlags(0)) {
            _ = try SSHWireUserAuthRequest.validateSignFlags(keyType: "ssh-rsa", flags: 0)
        }
        #expect(throws: SSHWireError.unsupportedSignatureFlags(0x01)) {
            _ = try SSHWireUserAuthRequest.validateSignFlags(keyType: "ssh-rsa", flags: 0x01)
        }

        // Unknown algorithm rejected
        #expect(throws: SSHWireError.unsupportedAlgorithm("ssh-dss")) {
            _ = try SSHWireUserAuthRequest.validateSignFlags(keyType: "ssh-dss", flags: 0)
        }

        // End-to-end RSA userauth validation with mismatched SHA-256 vs SHA-512 flags rejected
        let sessionID = Data("rsa-flag-mismatch-session".utf8)
        let (hostKeyBlob, hostSigBlob) = try VaultSSHWireTestFixtures.makeEd25519KeyAndSignature(over: sessionID)
        let rsa = try VaultSSHWireTestFixtures.makeRSA2048KeyPair()
        let binding = try SSHWireSessionBind(
            hostKeyBlob: hostKeyBlob,
            sessionID: sessionID,
            signatureBlob: hostSigBlob,
            isForwarding: false
        ).verify()

        let rsa256UserAuth = SSHWireUserAuthRequest(
            sessionID: sessionID,
            userName: "deploy",
            serviceName: SSHWireUserAuthRequest.sshConnectionServiceName,
            methodName: SSHWireUserAuthRequest.publicKeyMethodName,
            hasSignature: true,
            algorithmName: "rsa-sha2-256",
            publicKeyBlob: rsa.publicKeyBlob,
            hostKeyBlob: nil
        )
        _ = try SSHWireUserAuthRequest.validate(
            dataToSign: rsa256UserAuth.encode(),
            binding: binding,
            userKeyBlob: rsa.publicKeyBlob,
            flags: SSHWireSignFlags.rsaSHA256
        )
        #expect(throws: SSHWireError.invalidUserAuthRequest) {
            _ = try SSHWireUserAuthRequest.validate(
                dataToSign: rsa256UserAuth.encode(),
                binding: binding,
                userKeyBlob: rsa.publicKeyBlob,
                flags: SSHWireSignFlags.rsaSHA512
            )
        }
        #expect(throws: SSHWireError.unsupportedSignatureFlags(0)) {
            _ = try SSHWireUserAuthRequest.validate(
                dataToSign: rsa256UserAuth.encode(),
                binding: binding,
                userKeyBlob: rsa.publicKeyBlob,
                flags: 0
            )
        }
    }

    // MARK: - macOS Unix Socket + Peer Identity Integration

    #if os(macOS)
    @Test("SSHWireAsyncUnixSocket roundtrips frames, detects clean EOF, and enforces timeout")
    func asyncUnixSocketPairRoundtripAndTimeout() async throws {
        var fds: [Int32] = [-1, -1]
        guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }

        try SSHWireSocketLifecycle.configureNonBlockingAndSafeFlags(fds[0])
        try SSHWireSocketLifecycle.configureNonBlockingAndSafeFlags(fds[1])

        let queue = DispatchQueue(label: "dev.moooyo.openvault.test.ssh-wire.socketpair", qos: .userInitiated)
        let client = SSHWireAsyncUnixSocket(fd: fds[0], queue: queue)
        let server = SSHWireAsyncUnixSocket(fd: fds[1], queue: queue)
        defer {
            client.close()
            server.close()
        }

        let requestPayload = Data([SSHWireMessageType.requestIdentities])
        let identities = [SSHWireIdentity(publicKeyBlob: Data("pub-key".utf8), comment: "my-key")]
        let answerPayload = SSHWireCodec.buildIdentitiesAnswer(identities)

        // Roundtrip frame exchange
        async let serverReceived = server.readFrame(idleTimeout: .seconds(2), ioTimeout: .seconds(2))
        try await client.writeFrame(payload: requestPayload, timeout: .seconds(2))
        let receivedReq = try await serverReceived
        #expect(receivedReq == requestPayload)

        async let clientReceived = client.readFrame(idleTimeout: .seconds(2), ioTimeout: .seconds(2))
        try await server.writeFrame(payload: answerPayload, timeout: .seconds(2))
        let receivedAns = try await clientReceived
        #expect(receivedAns == answerPayload)

        // Timeout when peer stays silent (must not block!)
        do {
            _ = try await server.readFrame(idleTimeout: .milliseconds(80), ioTimeout: .milliseconds(80))
            Issue.record("Expected ETIMEDOUT when peer sends no bytes.")
        } catch let error as POSIXError {
            #expect(error.code == .ETIMEDOUT)
        }

        // Clean EOF returns nil
        client.close()
        let eofFrame = try await server.readFrame(idleTimeout: .seconds(1), ioTimeout: .seconds(1))
        #expect(eofFrame == nil)
    }

    @Test("SSHWireSocketLifecycle + SSHWirePeerIdentity.resolveMacOS work over bound Unix socket")
    func boundUnixSocketLifecyclePeerIdentityAndCompatSymlink() async throws {
        // Keep path short so sockaddr_un.sun_path (104 bytes on Darwin) is never exceeded.
        let tempDir = URL(fileURLWithPath: "/tmp", isDirectory: true)
            .appendingPathComponent("ov-wire-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let socketPath = tempDir.appendingPathComponent("agent.sock").path
        let symlinkPath = tempDir.appendingPathComponent("compat.sock").path
        let regularFilePath = tempDir.appendingPathComponent("regular-file").path
        FileManager.default.createFile(atPath: regularFilePath, contents: Data("keep".utf8))

        var listenFD = try SSHWireSocketLifecycle.bindUnixSocket(at: socketPath)
        defer {
            if listenFD >= 0 {
                _ = Darwin.close(listenFD)
                listenFD = -1
            }
            SSHWireSocketLifecycle.unlinkSocketIfOwned(at: socketPath)
        }

        // Verify socket permissions are strictly 0o600 and owned by current user.
        var sockStat = stat()
        #expect(Darwin.lstat(socketPath, &sockStat) == 0)
        #expect((sockStat.st_mode & S_IFMT) == S_IFSOCK)
        #expect((sockStat.st_mode & 0o777) == 0o600)
        #expect(sockStat.st_uid == Darwin.geteuid())

        let identity = SSHWireSocketLifecycle.statOwnedSocketIdentity(at: socketPath)
        #expect(identity != nil)

        // Active socket must NOT be unlinked by removeStaleSocketIfOwned.
        #expect(throws: Error.self) {
            try SSHWireSocketLifecycle.removeStaleSocketIfOwned(at: socketPath)
        }
        // Drain the closed liveness-probe connection queued by removeStaleSocketIfOwned.
        let probeAcceptedFD = Darwin.accept(listenFD, nil, nil)
        if probeAcceptedFD >= 0 {
            _ = Darwin.close(probeAcceptedFD)
        }

        // Reconcile compat symlink creation + verification + refusal to clobber regular file.
        SSHWireSocketLifecycle.reconcileCompatSymlink(
            at: symlinkPath,
            socketPath: socketPath,
            shouldLink: true,
            expectedTargetIdentity: identity
        )
        #expect(
            SSHWireSocketLifecycle.symlinkPointsToSocket(
                at: symlinkPath,
                expectedTargetPath: socketPath,
                expectedTargetIdentity: identity
            )
        )

        SSHWireSocketLifecycle.reconcileCompatSymlink(
            at: regularFilePath,
            socketPath: socketPath,
            shouldLink: true,
            expectedTargetIdentity: identity
        )
        #expect(try Data(contentsOf: URL(fileURLWithPath: regularFilePath)) == Data("keep".utf8))

        // Connect a local client socket and accept it to exercise SSHWirePeerIdentity.resolveMacOS.
        let clientFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(clientFD >= 0)
        var addr = try SSHWireSocketLifecycle.makeSockAddrUn(path: socketPath)
        let connectRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(clientFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        #expect(connectRC == 0)

        let acceptedFD = Darwin.accept(listenFD, nil, nil)
        #expect(acceptedFD >= 0)

        try SSHWireSocketLifecycle.configureNonBlockingAndSafeFlags(clientFD)
        try SSHWireSocketLifecycle.configureNonBlockingAndSafeFlags(acceptedFD)

        let queue = DispatchQueue(label: "dev.moooyo.openvault.test.ssh-wire.accepted", qos: .userInitiated)
        let clientSocket = SSHWireAsyncUnixSocket(fd: clientFD, queue: queue)
        let serverSocket = SSHWireAsyncUnixSocket(fd: acceptedFD, queue: queue)
        defer {
            clientSocket.close()
            serverSocket.close()
        }

        let peer = SSHWirePeerIdentity.resolveMacOS(socketFD: acceptedFD)
        #expect(peer != nil)
        #expect(peer?.uid == Darwin.geteuid())
        #expect(peer?.pid == Darwin.getpid())
        #expect(peer?.displayName.isEmpty == false)
        #expect(peer?.executablePath?.isEmpty == false)

        // Verify frame roundtrip over accepted Unix socket
        let ping = Data([SSHWireMessageType.requestIdentities])
        async let readPing = serverSocket.readFrame(idleTimeout: .seconds(2), ioTimeout: .seconds(2))
        try await clientSocket.writeFrame(payload: ping, timeout: .seconds(2))
        #expect(try await readPing == ping)

        // Remove compat symlink cleanly when shouldLink == false
        SSHWireSocketLifecycle.reconcileCompatSymlink(
            at: symlinkPath,
            socketPath: socketPath,
            shouldLink: false,
            expectedTargetIdentity: identity
        )
        var removedStat = stat()
        #expect(Darwin.lstat(symlinkPath, &removedStat) != 0)
        #expect(errno == ENOENT)

        // Close listener -> socket becomes stale (ECONNREFUSED) -> removeStaleSocketIfOwned unlinks it.
        _ = Darwin.close(listenFD)
        listenFD = -1
        try SSHWireSocketLifecycle.removeStaleSocketIfOwned(at: socketPath)
        var goneStat = stat()
        #expect(Darwin.lstat(socketPath, &goneStat) != 0)
        #expect(errno == ENOENT)
    }
    #endif
}
