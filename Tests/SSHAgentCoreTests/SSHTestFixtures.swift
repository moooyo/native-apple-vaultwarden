import CryptoKit
import Foundation
import VaultPrimitives
import VaultSSHAgent

/// Pure in-memory OpenSSH key fixture generator for deterministic headless testing.
enum SSHTestKeyFixtures {
    struct GeneratedKey {
        let openSSHPEM: String
        let publicKeyBlob: Data
        let authorizedPublicKeyLine: String
        let fingerprint: String
    }

    static func generateEd25519(comment: String = "test-ed25519") -> GeneratedKey {
        let priv = Curve25519.Signing.PrivateKey()
        let seed = priv.rawRepresentation
        let pub = priv.publicKey.rawRepresentation

        var pubWriter = SSHWireWriter()
        pubWriter.writeString("ssh-ed25519")
        pubWriter.writeLengthPrefixed(pub)
        let pubBlob = pubWriter.data

        var privSection = SSHWireWriter()
        privSection.writeUInt32(0x1122_3344)
        privSection.writeUInt32(0x1122_3344)
        privSection.writeString("ssh-ed25519")
        privSection.writeLengthPrefixed(pub)
        privSection.writeLengthPrefixed(seed + pub)
        privSection.writeString(comment)
        appendPadding(to: &privSection)

        let openSSHPEM = wrapOpenSSHPEM(publicKeyBlob: pubBlob, privateSection: privSection.data)
        let pubKey = SSHPublicKey(keyType: "ssh-ed25519", wireBlob: pubBlob, comment: comment)
        return GeneratedKey(
            openSSHPEM: openSSHPEM,
            publicKeyBlob: pubBlob,
            authorizedPublicKeyLine: pubKey.authorizedKeysLine,
            fingerprint: pubKey.sha256Fingerprint
        )
    }

    static func generateECDSA(keyType: String, comment: String = "test-ecdsa") -> GeneratedKey {
        let scalar: Data
        let x963Point: Data
        let curveName: String

        switch keyType {
        case "ecdsa-sha2-nistp256":
            let k = P256.Signing.PrivateKey()
            scalar = k.rawRepresentation
            x963Point = k.publicKey.x963Representation
            curveName = "nistp256"
        case "ecdsa-sha2-nistp384":
            let k = P384.Signing.PrivateKey()
            scalar = k.rawRepresentation
            x963Point = k.publicKey.x963Representation
            curveName = "nistp384"
        default:
            let k = P521.Signing.PrivateKey()
            scalar = k.rawRepresentation
            x963Point = k.publicKey.x963Representation
            curveName = "nistp521"
        }

        var pubWriter = SSHWireWriter()
        pubWriter.writeString(keyType)
        pubWriter.writeString(curveName)
        pubWriter.writeLengthPrefixed(x963Point)
        let pubBlob = pubWriter.data

        var privSection = SSHWireWriter()
        privSection.writeUInt32(0x5566_7788)
        privSection.writeUInt32(0x5566_7788)
        privSection.writeString(keyType)
        privSection.writeString(curveName)
        privSection.writeLengthPrefixed(x963Point)
        privSection.writeMPIntUnsigned(scalar)
        privSection.writeString(comment)
        appendPadding(to: &privSection)

        let openSSHPEM = wrapOpenSSHPEM(publicKeyBlob: pubBlob, privateSection: privSection.data)
        let pubKey = SSHPublicKey(keyType: keyType, wireBlob: pubBlob, comment: comment)
        return GeneratedKey(
            openSSHPEM: openSSHPEM,
            publicKeyBlob: pubBlob,
            authorizedPublicKeyLine: pubKey.authorizedKeysLine,
            fingerprint: pubKey.sha256Fingerprint
        )
    }

    static func wrapOpenSSHPEM(
        publicKeyBlob: Data,
        privateSection: Data,
        cipherName: String = "none",
        kdfName: String = "none",
        kdfOptions: Data = Data()
    ) -> String {
        var body = Data("openssh-key-v1\0".utf8)
        var w = SSHWireWriter()
        w.writeString(cipherName)
        w.writeString(kdfName)
        w.writeLengthPrefixed(kdfOptions)
        w.writeUInt32(1)
        w.writeLengthPrefixed(publicKeyBlob)
        w.writeLengthPrefixed(privateSection)
        body.append(w.data)
        return wrapPEM(label: "OPENSSH PRIVATE KEY", body: body)
    }

    static func appendPadding(to writer: inout SSHWireWriter) {
        var pad: UInt8 = 1
        while writer.data.count % 8 != 0 {
            writer.writeByte(pad)
            pad += 1
        }
    }

    static func wrapPEM(label: String, body: Data) -> String {
        let b64 = body.base64EncodedString()
        var lines = ["-----BEGIN \(label)-----"]
        var index = b64.startIndex
        while index < b64.endIndex {
            let next = b64.index(index, offsetBy: 64, limitedBy: b64.endIndex) ?? b64.endIndex
            lines.append(String(b64[index..<next]))
            index = next
        }
        lines.append("-----END \(label)-----")
        return lines.joined(separator: "\n") + "\n"
    }
}
