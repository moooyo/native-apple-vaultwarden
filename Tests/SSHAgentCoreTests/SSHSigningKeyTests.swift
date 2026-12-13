import CryptoKit
import Foundation
import Testing
@testable import VaultCore
import VaultPrimitives

@Suite("SSHSigningKey Parsing, Signing & Verification")
struct SSHSigningKeyTests {
    @Test("Ed25519 parses from both OpenSSH and PKCS#8, signs and verifies")
    func ed25519OpenSSHAndPKCS8() throws {
        let fixture = try SSHTestKeyFixtures.generateEd25519(comment: "deploy@prod")
        let payload = Data("ed25519 test message payload".utf8)

        let openSSHKey = try SSHSigningKey.parse(privateKeyPEM: fixture.openSSHPEM)
        let pkcs8Key = try SSHSigningKey.parse(privateKeyPEM: fixture.pkcs8PEM)

        #expect(openSSHKey.algorithm == .ed25519)
        #expect(pkcs8Key.algorithm == .ed25519)
        #expect(openSSHKey.comment == "deploy@prod")
        #expect(openSSHKey.publicKeyBlob == fixture.publicKeyBlob)
        #expect(pkcs8Key.publicKeyBlob == fixture.publicKeyBlob)
        #expect(openSSHKey.fingerprint == fixture.fingerprint)
        #expect(pkcs8Key.fingerprint == fixture.fingerprint)
        #expect(openSSHKey.fingerprint.hasPrefix("SHA256:"))

        let sig1 = try openSSHKey.sign(data: payload)
        let sig2 = try pkcs8Key.sign(data: payload)
        // CryptoKit uses hedged Ed25519 nonces, so verify both signatures cryptographically.
        #expect(try SSHSigningKey.verifySignature(sig1, for: payload, publicKeyBlob: fixture.publicKeyBlob))
        #expect(try SSHSigningKey.verifySignature(sig2, for: payload, publicKeyBlob: fixture.publicKeyBlob))
        #expect(try SSHSigningKey.verifySignature(sig1, for: Data("tampered".utf8), publicKeyBlob: fixture.publicKeyBlob) == false)

        // Verify authorized_keys round-trip.
        let parsedPub = try SSHKeyEncoding.parseAuthorizedPublicKey(fixture.authorizedPublicKeyLine)
        #expect(parsedPub.algorithm == "ssh-ed25519")
        #expect(parsedPub.blob == fixture.publicKeyBlob)
        #expect(parsedPub.comment == "deploy@prod")
    }

    @Test("ECDSA P-256, P-384, and P-521 parse from both OpenSSH and PKCS#8, sign and verify")
    func ecdsaAllCurvesOpenSSHAndPKCS8() throws {
        let curves: [SSHKeyAlgorithm] = [.ecdsaP256, .ecdsaP384, .ecdsaP521]
        let payload = Data("ecdsa multi-curve signing payload".utf8)

        for curve in curves {
            let fixture = try SSHTestKeyFixtures.generateECDSA(algorithm: curve, comment: curve.rawValue)

            let openSSHKey = try SSHSigningKey.parse(privateKeyPEM: fixture.openSSHPEM)
            let pkcs8Key = try SSHSigningKey.parse(privateKeyPEM: fixture.pkcs8PEM)

            #expect(openSSHKey.algorithm == curve)
            #expect(pkcs8Key.algorithm == curve)
            #expect(openSSHKey.publicKeyBlob == fixture.publicKeyBlob)
            #expect(pkcs8Key.publicKeyBlob == fixture.publicKeyBlob)
            #expect(openSSHKey.fingerprint == fixture.fingerprint)
            #expect(pkcs8Key.fingerprint == fixture.fingerprint)

            let sig1 = try openSSHKey.sign(data: payload)
            let sig2 = try pkcs8Key.sign(data: payload)

            #expect(try SSHSigningKey.verifySignature(sig1, for: payload, publicKeyBlob: fixture.publicKeyBlob))
            #expect(try SSHSigningKey.verifySignature(sig2, for: payload, publicKeyBlob: fixture.publicKeyBlob))
            #expect(try SSHSigningKey.verifySignature(sig1, for: Data("wrong".utf8), publicKeyBlob: fixture.publicKeyBlob) == false)
        }
    }

    @Test("RSA-2048 parses from OpenSSH and PKCS#8, rejects SHA-1, prefers rsa-sha2-512 on flags == 6")
    func rsa2048FlagsAndVerification() throws {
        let fixture = try SSHTestKeyFixtures.generateRSA(bits: 2048, comment: "rsa-host")
        let payload = Data("rsa-2048 signature verification payload".utf8)

        let openSSHKey = try SSHSigningKey.parse(privateKeyPEM: fixture.openSSHPEM)
        let pkcs8Key = try SSHSigningKey.parse(privateKeyPEM: fixture.pkcs8PEM)

        #expect(openSSHKey.algorithm == .rsa)
        #expect(pkcs8Key.algorithm == .rsa)
        #expect(openSSHKey.publicKeyBlob == fixture.publicKeyBlob)
        #expect(pkcs8Key.publicKeyBlob == fixture.publicKeyBlob)
        #expect(openSSHKey.fingerprint == fixture.fingerprint)

        // Legacy SHA-1 (flags == 0 and SSH_AGENT_OLD_SIGNATURE == 1) MUST be rejected.
        #expect(throws: SSHAgentError.unsupportedSignatureFlags(0)) {
            _ = try openSSHKey.sign(data: payload, flags: 0)
        }
        #expect(throws: SSHAgentError.unsupportedSignatureFlags(1)) {
            _ = try pkcs8Key.sign(data: payload, flags: 1)
        }

        // flags == 2 -> rsa-sha2-256
        let sig256 = try openSSHKey.sign(data: payload, flags: SSHSignatureFlags.rsaSHA2_256)
        var reader256 = SSHWireReader(sig256)
        #expect(try reader256.readString() == "rsa-sha2-256")
        #expect(try SSHSigningKey.verifySignature(sig256, for: payload, publicKeyBlob: fixture.publicKeyBlob))

        // flags == 4 -> rsa-sha2-512
        let sig512 = try pkcs8Key.sign(data: payload, flags: SSHSignatureFlags.rsaSHA2_512)
        var reader512 = SSHWireReader(sig512)
        #expect(try reader512.readString() == "rsa-sha2-512")
        #expect(try SSHSigningKey.verifySignature(sig512, for: payload, publicKeyBlob: fixture.publicKeyBlob))

        // flags == 6 (both bits set) -> MUST prefer rsa-sha2-512 (OpenSSH spec).
        let sigBoth = try openSSHKey.sign(
            data: payload,
            flags: SSHSignatureFlags.rsaSHA2_256 | SSHSignatureFlags.rsaSHA2_512
        )
        var readerBoth = SSHWireReader(sigBoth)
        #expect(try readerBoth.readString() == "rsa-sha2-512")
        #expect(sigBoth == sig512)
        #expect(try SSHSigningKey.verifySignature(sigBoth, for: payload, publicKeyBlob: fixture.publicKeyBlob))

        // Verification rejects tampered message and rejects legacy "ssh-rsa" SHA-1 algorithm tag.
        #expect(try SSHSigningKey.verifySignature(sig512, for: Data("tampered".utf8), publicKeyBlob: fixture.publicKeyBlob) == false)

        var legacySigWriter = SSHWireWriter()
        legacySigWriter.writeString("ssh-rsa")
        legacySigWriter.writeString(Data(repeating: 0xAA, count: 256))
        #expect(try SSHSigningKey.verifySignature(legacySigWriter.data, for: payload, publicKeyBlob: fixture.publicKeyBlob) == false)
    }

    @Test("RSA rejects tampered CRT parameters (p*q != n, bad dp, bad iqmp)")
    func rsaCRTValidationRejectsCorruptParameters() throws {
        let valid = try SSHTestKeyFixtures.generateRSAComponents(bits: 2048)

        // 1. Corrupt q (breaks p * q == n)
        var badQ = valid
        badQ.q[badQ.q.endIndex - 1] ^= 0x02 // keep odd while changing value
        let badQFixture = try SSHTestKeyFixtures.encodeRSA(badQ)
        #expect(throws: SSHAgentError.invalidRSAKeyParameters) {
            _ = try SSHSigningKey.parse(privateKeyPEM: badQFixture.openSSHPEM)
        }

        // 2. Corrupt iqmp (breaks iqmp * q == 1 mod p)
        var badIQMP = valid
        badIQMP.iqmp[badIQMP.iqmp.endIndex - 1] ^= 0x01
        let badIQMPFixture = try SSHTestKeyFixtures.encodeRSA(badIQMP)
        #expect(throws: SSHAgentError.invalidRSAKeyParameters) {
            _ = try SSHSigningKey.parse(privateKeyPEM: badIQMPFixture.openSSHPEM)
        }

        // 3. Corrupt dp in PKCS#8 (breaks dp == d mod (p - 1))
        var badDP = valid
        badDP.dp[badDP.dp.endIndex - 1] ^= 0x01
        let badDPFixture = try SSHTestKeyFixtures.encodeRSA(badDP)
        #expect(throws: SSHAgentError.invalidRSAKeyParameters) {
            _ = try SSHSigningKey.parse(privateKeyPEM: badDPFixture.pkcs8PEM)
        }
    }

    @Test("Rejects encrypted OpenSSH, encrypted PKCS#8, and malformed keys")
    func rejectsEncryptedAndMalformedKeys() throws {
        let fixture = try SSHTestKeyFixtures.generateEd25519()

        // Encrypted OpenSSH header (cipher != none, kdf != none)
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

        // Encrypted PKCS#8 PEM label
        let encryptedPKCS8 = SSHTestKeyFixtures.wrapPEM(
            label: "ENCRYPTED PRIVATE KEY",
            body: Data([0x30, 0x03, 0x02, 0x01, 0x00])
        )
        #expect(throws: SSHAgentError.encryptedKeyUnsupported) {
            _ = try SSHSigningKey.parse(privateKeyPEM: encryptedPKCS8)
        }

        // Legacy encrypted PEM headers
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

        // Malformed PEM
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
    @Test("Interoperates with real OpenSSH ssh-keygen keys (Ed25519, ECDSA P-256, RSA-2048)")
    func openSSHKeygenInterop() throws {
        let sshKeygenPath = "/usr/bin/ssh-keygen"
        guard FileManager.default.isExecutableFile(atPath: sshKeygenPath) else { return }

        let tempDir = URL(fileURLWithPath: "/tmp", isDirectory: true)
            .appendingPathComponent("ov-ssh-interop-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let specs: [(type: String, bits: String?, flags: UInt32)] = [
            ("ed25519", nil, 0),
            ("ecdsa", "256", 0),
            ("rsa", "2048", SSHSignatureFlags.rsaSHA2_512),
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

            // Verify fingerprint matches `ssh-keygen -lf`.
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
            let sig = try parsedKey.sign(data: msg, flags: spec.flags)
            #expect(try SSHSigningKey.verifySignature(sig, for: msg, publicKeyBlob: parsedPub.blob))
        }
    }
    #endif
}
