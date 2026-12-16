import CryptoKit
import Foundation
import Testing
import VaultPrimitives
@testable import VaultSSHAgent

@Suite("SSHSigningKey & Wire Protocol")
struct SSHSigningKeyTests {
    @Test("Ed25519 parses from OpenSSH format, signs and verifies")
    func ed25519OpenSSH() throws {
        let fixture = SSHTestKeyFixtures.generateEd25519(comment: "deploy@prod")
        let payload = Data("ed25519 test message payload".utf8)

        let key = try SSHSigningKey.parse(privateKeyPEM: fixture.openSSHPEM)
        #expect(key.publicKey.keyType == "ssh-ed25519")
        #expect(key.publicKey.comment == "deploy@prod")
        #expect(key.publicKey.wireBlob == fixture.publicKeyBlob)
        #expect(key.publicKey.sha256Fingerprint == fixture.fingerprint)
        #expect(key.publicKey.sha256Fingerprint.hasPrefix("SHA256:"))

        let sig = try key.sign(payload)
        #expect(try SSHSigningKey.verify(signatureBlob: sig, over: payload, publicKeyBlob: fixture.publicKeyBlob))
        #expect(try SSHSigningKey.verify(signatureBlob: sig, over: Data("tampered".utf8), publicKeyBlob: fixture.publicKeyBlob) == false)

        let parsedPub = try SSHKeyEncoding.parseAuthorizedPublicKey(fixture.authorizedPublicKeyLine)
        #expect(parsedPub.keyType == "ssh-ed25519")
        #expect(parsedPub.wireBlob == fixture.publicKeyBlob)
        #expect(parsedPub.comment == "deploy@prod")
    }

    @Test("ECDSA P-256, P-384, and P-521 parse from OpenSSH format, sign and verify")
    func ecdsaAllCurvesOpenSSH() throws {
        let payload = Data("ecdsa multi-curve signing payload".utf8)
        for keyType in ["ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"] {
            let fixture = SSHTestKeyFixtures.generateECDSA(keyType: keyType, comment: keyType)
            let key = try SSHSigningKey.parse(privateKeyPEM: fixture.openSSHPEM)
            #expect(key.publicKey.keyType == keyType)
            #expect(key.publicKey.wireBlob == fixture.publicKeyBlob)

            let sig = try key.sign(payload)
            #expect(try SSHSigningKey.verify(signatureBlob: sig, over: payload, publicKeyBlob: fixture.publicKeyBlob))
            #expect(try SSHSigningKey.verify(signatureBlob: sig, over: Data("wrong".utf8), publicKeyBlob: fixture.publicKeyBlob) == false)
        }
    }

    @Test("Rejects encrypted, unsupported, and malformed keys")
    func rejectsEncryptedAndMalformedKeys() {
        let fixture = SSHTestKeyFixtures.generateEd25519()
        let encrypted = SSHTestKeyFixtures.wrapOpenSSHPEM(
            publicKeyBlob: fixture.publicKeyBlob,
            privateSection: Data(repeating: 0x42, count: 64),
            cipherName: "aes256-ctr",
            kdfName: "bcrypt",
            kdfOptions: Data([0, 0, 0, 4, 1, 2, 3, 4])
        )
        #expect(throws: SSHAgentError.encryptedPrivateKeyNotSupported) {
            _ = try SSHSigningKey.parse(privateKeyPEM: encrypted)
        }

        let encryptedPKCS8 = SSHTestKeyFixtures.wrapPEM(label: "ENCRYPTED PRIVATE KEY", body: Data([0x30, 0x03, 0x02, 0x01, 0x00]))
        #expect(throws: SSHAgentError.encryptedPrivateKeyNotSupported) {
            _ = try SSHSigningKey.parse(privateKeyPEM: encryptedPKCS8)
        }

        #expect(throws: SSHAgentError.self) {
            _ = try SSHSigningKey.parse(privateKeyPEM: "not a pem key")
        }
    }

    @Test("Wire framing round-trips requests/responses and enforces 256 KiB cap")
    func wireFramingRoundTripAndCap() throws {
        let reqFrame = try SSHAgentProtocol.encodeRequest(.signRequest(keyBlob: Data([1, 2, 3]), data: Data([4, 5]), flags: 0))
        let len = try SSHAgentProtocol.decodeFrameHeader(Data(reqFrame.prefix(4)))
        #expect(len == reqFrame.count - 4)
        let decodedReq = try SSHAgentProtocol.decodeRequestPayload(Data(reqFrame.dropFirst(4)))
        #expect(decodedReq == .signRequest(keyBlob: Data([1, 2, 3]), data: Data([4, 5]), flags: 0))

        let hugeHeader = Data([0x00, 0x10, 0x00, 0x00]) // 1 MiB > 256 KiB
        #expect(throws: SSHAgentError.frameTooLarge(1_048_576)) {
            _ = try SSHAgentProtocol.decodeFrameHeader(hugeHeader)
        }
    }

    #if os(macOS)
    @Test("Interoperates with real OpenSSH ssh-keygen keys (Ed25519, ECDSA P-256, and RSA 2048 RFC 8332 flags)")
    func openSSHKeygenInterop() throws {
        let sshKeygenPath = "/usr/bin/ssh-keygen"
        guard FileManager.default.isExecutableFile(atPath: sshKeygenPath) else { return }

        let tempDir = URL(fileURLWithPath: "/tmp", isDirectory: true)
            .appendingPathComponent("ov-ssh-interop-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        for (typeArg, bitsArg) in [("ed25519", nil as String?), ("ecdsa", "256"), ("rsa", "2048")] {
            let keyFile = tempDir.appendingPathComponent("id_\(typeArg)")
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: sshKeygenPath)
            var args = ["-t", typeArg, "-N", "", "-C", "interop-\(typeArg)", "-f", keyFile.path, "-q"]
            if let bitsArg { args.insert(contentsOf: ["-b", bitsArg], at: 2) }
            proc.arguments = args
            try proc.run()
            proc.waitUntilExit()
            #expect(proc.terminationStatus == 0)

            let pem = try String(contentsOf: keyFile, encoding: .utf8)
            let pubLine = try String(contentsOf: URL(fileURLWithPath: keyFile.path + ".pub"), encoding: .utf8)
            let parsedPub = try SSHKeyEncoding.parseAuthorizedPublicKey(pubLine)
            let signingKey = try SSHSigningKey.parse(privateKeyPEM: pem)
            #expect(signingKey.publicKey.wireBlob == parsedPub.wireBlob)

            let payload = Data("interop-payload-\(typeArg)".utf8)
            if typeArg == "rsa" {
                for (flag, expectedAlg) in [
                    (SSHAgentSignFlags.rsaSHA512, "rsa-sha2-512"),
                    (SSHAgentSignFlags.rsaSHA256, "rsa-sha2-256"),
                    (UInt32(0), "ssh-rsa"),
                ] {
                    let sig = try signingKey.sign(payload, flags: flag)
                    var r = SSHWireReader(data: sig)
                    #expect(try r.readString() == expectedAlg)
                    #expect(try SSHSigningKey.verify(signatureBlob: sig, over: payload, publicKeyBlob: parsedPub.wireBlob))
                    #expect(try SSHSigningKey.verify(signatureBlob: sig, over: Data("tampered".utf8), publicKeyBlob: parsedPub.wireBlob) == false)
                }
            } else {
                let sig = try signingKey.sign(payload)
                #expect(try SSHSigningKey.verify(signatureBlob: sig, over: payload, publicKeyBlob: parsedPub.wireBlob))
            }
        }
    }
    #endif

    @Test("Parses and verifies session-bind@openssh.com and extracts SSH_MSG_USERAUTH_REQUEST & SSHSIG destinations")
    func sessionBindAndSignContextParsing() throws {
        let hostFixture = SSHTestKeyFixtures.generateEd25519(comment: "host")
        let hostKey = try SSHSigningKey.parse(privateKeyPEM: hostFixture.openSSHPEM)
        let sessionID = Data("session-id-bytes-32-bytes-012345".utf8)
        let hostSig = try hostKey.sign(sessionID)

        var extBody = SSHWireWriter()
        extBody.writeLengthPrefixed(hostFixture.publicKeyBlob)
        extBody.writeLengthPrefixed(sessionID)
        extBody.writeLengthPrefixed(hostSig)
        extBody.writeByte(1) // isForwarding = true

        let binding = try SSHSessionBinding.parseAndVerify(contents: extBody.data)
        #expect(binding.hostKeyFingerprint == hostFixture.fingerprint)
        #expect(binding.isForwarding == true)

        // Tampered session-bind signature fails verification
        var badBody = SSHWireWriter()
        badBody.writeLengthPrefixed(hostFixture.publicKeyBlob)
        badBody.writeLengthPrefixed(Data("wrong-session-id".utf8))
        badBody.writeLengthPrefixed(hostSig)
        badBody.writeByte(0)
        #expect(throws: SSHAgentError.self) {
            _ = try SSHSessionBinding.parseAndVerify(contents: badBody.data)
        }

        // RFC 4252 SSH_MSG_USERAUTH_REQUEST parsing
        var authPayload = SSHWireWriter()
        authPayload.writeLengthPrefixed(sessionID)
        authPayload.writeByte(50) // SSH_MSG_USERAUTH_REQUEST
        authPayload.writeString("deploy")
        authPayload.writeString("ssh-connection")
        authPayload.writeString("publickey")
        authPayload.writeByte(1)
        authPayload.writeString("ssh-ed25519")
        authPayload.writeLengthPrefixed(hostFixture.publicKeyBlob)

        let authCtx = SSHSignContext.parse(signData: authPayload.data, sessionBindings: [binding])
        #expect(authCtx.purpose == .sshUserAuth(username: "deploy", service: "ssh-connection"))
        #expect(authCtx.hostKeyFingerprint == hostFixture.fingerprint)
        #expect(authCtx.isForwarded == true)
        #expect(authCtx.displaySummary.contains("deploy"))
        #expect(authCtx.displaySummary.contains("forwarded"))

        // SSHSIG git commit signing payload
        var gitSig = SSHWireWriter()
        gitSig.writeRawBytes(Data("SSHSIG".utf8))
        gitSig.writeString("git")
        let gitCtx = SSHSignContext.parse(signData: gitSig.data)
        #expect(gitCtx.purpose == .sshSig(namespace: "git"))
        #expect(gitCtx.displaySummary.contains("git"))
    }
}
