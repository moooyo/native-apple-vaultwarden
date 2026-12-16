import CryptoKit
import Foundation
import Testing
@testable import VaultCore
import VaultPrimitives

@Suite("SSHSigningKey Parsing, Signing & Verification")
struct SSHSigningKeyTests {
    @Test("Ed25519 parses from OpenSSH format, signs and verifies")
    func ed25519OpenSSH() throws {
        let fixture = try SSHTestKeyFixtures.generateEd25519(comment: "deploy@prod")
        let payload = Data("ed25519 test message payload".utf8)

        let openSSHKey = try SSHSigningKey.parse(privateKeyPEM: fixture.openSSHPEM)
        #expect(openSSHKey.algorithm == .ed25519)
        #expect(openSSHKey.comment == "deploy@prod")
        #expect(openSSHKey.publicKeyBlob == fixture.publicKeyBlob)
        #expect(openSSHKey.fingerprint == fixture.fingerprint)
        #expect(openSSHKey.fingerprint.hasPrefix("SHA256:"))

        let sig = try openSSHKey.sign(data: payload)
        #expect(try SSHSigningKey.verifySignature(sig, for: payload, publicKeyBlob: fixture.publicKeyBlob))
        #expect(try SSHSigningKey.verifySignature(sig, for: Data("tampered".utf8), publicKeyBlob: fixture.publicKeyBlob) == false)

        // Verify authorized_keys round-trip.
        let parsedPub = try SSHKeyEncoding.parseAuthorizedPublicKey(fixture.authorizedPublicKeyLine)
        #expect(parsedPub.algorithm == "ssh-ed25519")
        #expect(parsedPub.blob == fixture.publicKeyBlob)
        #expect(parsedPub.comment == "deploy@prod")

        // PKCS#8 private key format is intentionally unsupported (OpenSSH PROTOCOL.key only).
        #expect(throws: SSHAgentError.invalidKeyFormat) {
            _ = try SSHSigningKey.parse(privateKeyPEM: fixture.pkcs8PEM)
        }
    }

    @Test("ECDSA P-256, P-384, and P-521 parse from OpenSSH format, sign and verify")
    func ecdsaAllCurvesOpenSSH() throws {
        let curves: [SSHKeyAlgorithm] = [.ecdsaP256, .ecdsaP384, .ecdsaP521]
        let payload = Data("ecdsa multi-curve signing payload".utf8)

        for curve in curves {
            let fixture = try SSHTestKeyFixtures.generateECDSA(algorithm: curve, comment: curve.rawValue)
            let openSSHKey = try SSHSigningKey.parse(privateKeyPEM: fixture.openSSHPEM)

            #expect(openSSHKey.algorithm == curve)
            #expect(openSSHKey.publicKeyBlob == fixture.publicKeyBlob)
            #expect(openSSHKey.fingerprint == fixture.fingerprint)

            let sig = try openSSHKey.sign(data: payload)
            #expect(try SSHSigningKey.verifySignature(sig, for: payload, publicKeyBlob: fixture.publicKeyBlob))
            #expect(try SSHSigningKey.verifySignature(sig, for: Data("wrong".utf8), publicKeyBlob: fixture.publicKeyBlob) == false)
        }
    }

    @Test("RSA user private keys are rejected while RSA-SHA2 host-key signature verification works and rejects SHA-1")
    func rsaHostKeyVerificationOnly() throws {
        let fixture = try SSHTestKeyFixtures.generateRSA(bits: 2048, comment: "rsa-user")
        #expect(throws: SSHAgentError.unsupportedKeyAlgorithm("ssh-rsa")) {
            _ = try SSHSigningKey.parse(privateKeyPEM: fixture.openSSHPEM)
        }

        // Host-key verification still supports rsa-sha2-256 and rsa-sha2-512 via SecKey.
        let host = try SSHTestKeyFixtures.generateRSAHostSigner(bits: 2048)
        let payload = Data("rsa-2048 host-key verification payload".utf8)

        let sig256 = try host.sign(payload, "rsa-sha2-256")
        let sig512 = try host.sign(payload, "rsa-sha2-512")
        #expect(try SSHSigningKey.verifySignature(sig256, for: payload, publicKeyBlob: host.publicKeyBlob))
        #expect(try SSHSigningKey.verifySignature(sig512, for: payload, publicKeyBlob: host.publicKeyBlob))
        #expect(try SSHSigningKey.verifySignature(sig512, for: Data("tampered".utf8), publicKeyBlob: host.publicKeyBlob) == false)

        // Legacy SHA-1 "ssh-rsa" algorithm tag is strictly rejected.
        var legacySigWriter = SSHWireWriter()
        legacySigWriter.writeString("ssh-rsa")
        legacySigWriter.writeString(Data(repeating: 0xAA, count: 256))
        #expect(try SSHSigningKey.verifySignature(legacySigWriter.data, for: payload, publicKeyBlob: host.publicKeyBlob) == false)
    }

    @Test("Rejects encrypted OpenSSH, encrypted PKCS#8, and malformed keys")
    func rejectsEncryptedAndMalformedKeys() throws {
        let fixture = try SSHTestKeyFixtures.generateEd25519()

        let encryptedOpenSSH = SSHTestKeyFixtures.wrapOpenSSHPEM(
            publicKeyBlob: fixture.publicKeyBlob,
            privateSection: Data(repeating: 0x42, count: 64),
            cipherName: "aes256-ctr",
            kdfName: "bcrypt",
            kdfOptions: Data([0x00, 0x00, 0x00, 0x04, 1, 2, 3, 4])
        )
        #expect(throws: SSHAgentError.encryptedKeyUnsupported) {
            _ = try SSHSigningKey.parse(privateKeyPEM: encryptedOpenSSH)
        }

        let encryptedPKCS8 = SSHTestKeyFixtures.wrapPEM(
            label: "ENCRYPTED PRIVATE KEY",
            body: Data([0x30, 0x03, 0x02, 0x01, 0x00])
        )
        #expect(throws: SSHAgentError.encryptedKeyUnsupported) {
            _ = try SSHSigningKey.parse(privateKeyPEM: encryptedPKCS8)
        }

        let legacyEncrypted = """
        -----BEGIN PRIVATE KEY-----
        Proc-Type: 4,ENCRYPTED
        DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF

        AAAA
        -----END PRIVATE KEY-----
        """
        #expect(throws: SSHAgentError.encryptedKeyUnsupported) {
            _ = try SSHSigningKey.parse(privateKeyPEM: legacyEncrypted)
        }

        #expect(throws: SSHAgentError.invalidKeyFormat) {
            _ = try SSHSigningKey.parse(privateKeyPEM: "not a pem key")
        }
    }

    @Test("SecretBox input parsing works and erases key material")
    func parseFromSecretBox() throws {
        let fixture = try SSHTestKeyFixtures.generateEd25519()
        let pemBox = SecretBox(copying: Data(fixture.openSSHPEM.utf8))
        var key = try SSHSigningKey.parse(privateKeyPEMBox: pemBox)
        let sig = try key.sign(data: Data("hello".utf8))
        #expect(try SSHSigningKey.verifySignature(sig, for: Data("hello".utf8), publicKeyBlob: fixture.publicKeyBlob))
        key.erase()
    }

    #if os(macOS)
    @Test("Interoperates with real OpenSSH ssh-keygen keys (Ed25519 and ECDSA P-256)")
    func openSSHKeygenInterop() throws {
        let sshKeygenPath = "/usr/bin/ssh-keygen"
        guard FileManager.default.isExecutableFile(atPath: sshKeygenPath) else { return }

        let tempDir = URL(fileURLWithPath: "/tmp", isDirectory: true)
            .appendingPathComponent("ov-ssh-interop-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let specs: [(type: String, bits: String?)] = [
            ("ed25519", nil),
            ("ecdsa", "256"),
        ]

        for spec in specs {
            let keyPath = tempDir.appendingPathComponent("id_\(spec.type)").path
            var args = ["-q", "-t", spec.type, "-N", "", "-C", "interop@test", "-f", keyPath]
            if let bits = spec.bits {
                args.insert(contentsOf: ["-b", bits], at: 3)
            }

            let gen = Process()
            gen.executableURL = URL(fileURLWithPath: sshKeygenPath)
            gen.arguments = args
            try gen.run()
            gen.waitUntilExit()
            #expect(gen.terminationStatus == 0)

            let privPEM = try String(contentsOfFile: keyPath, encoding: .utf8)
            let pubLine = try String(contentsOfFile: keyPath + ".pub", encoding: .utf8)
            let parsedPub = try SSHKeyEncoding.parseAuthorizedPublicKey(pubLine)

            let parsedKey = try SSHSigningKey.parse(privateKeyPEM: privPEM)
            #expect(parsedKey.publicKeyBlob == parsedPub.blob)
            #expect(parsedKey.comment == "interop@test")

            let fpProc = Process()
            let pipe = Pipe()
            fpProc.executableURL = URL(fileURLWithPath: sshKeygenPath)
            fpProc.arguments = ["-lf", keyPath + ".pub"]
            fpProc.standardOutput = pipe
            try fpProc.run()
            fpProc.waitUntilExit()
            let fpOut = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            #expect(fpOut.contains(parsedKey.fingerprint))

            let msg = Data("ssh-keygen interop payload".utf8)
            let sig = try parsedKey.sign(data: msg)
            #expect(try SSHSigningKey.verifySignature(sig, for: msg, publicKeyBlob: parsedPub.blob))
        }
    }
    #endif
}
