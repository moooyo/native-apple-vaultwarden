import CryptoKit
import Foundation
import Security
import VaultCore
import VaultPrimitives

/// Pure in-memory SSH private key generators (OpenSSH and PKCS#8 PEM formats)
/// for deterministic, headless testing without relying on external tools.
enum SSHTestKeyFixtures {
    struct GeneratedKey {
        let openSSHPEM: String
        let pkcs8PEM: String
        let publicKeyBlob: Data
        let authorizedPublicKeyLine: String
        let fingerprint: String
    }

    // MARK: - Ed25519

    static func generateEd25519(comment: String = "test-ed25519") throws -> GeneratedKey {
        let priv = Curve25519.Signing.PrivateKey()
        let seed = priv.rawRepresentation
        let pub = priv.publicKey.rawRepresentation
        let pubBlob = try SSHKeyEncoding.encodeEd25519PublicKey(pub)

        var privSection = SSHWireWriter()
        privSection.writeUInt32(0x1122_3344)
        privSection.writeUInt32(0x1122_3344)
        privSection.writeString("ssh-ed25519")
        privSection.writeString(pub)
        privSection.writeString(seed + pub)
        privSection.writeString(comment)
        appendOpenSSHPadding(to: &privSection)

        let openSSHPEM = wrapOpenSSHPEM(publicKeyBlob: pubBlob, privateSection: privSection.data)

        // RFC 8410 PKCS#8 Ed25519
        let innerSeed = derElement(tag: 0x04, content: seed)
        let privKeyOctet = derElement(tag: 0x04, content: innerSeed)
        let algID = derElement(
            tag: 0x30,
            content: derElement(tag: 0x06, content: Data([0x2B, 0x65, 0x70]))
        )
        let version = Data([0x02, 0x01, 0x00])
        let pkcs8DER = derElement(tag: 0x30, content: version + algID + privKeyOctet)
        let pkcs8PEM = wrapPEM(label: "PRIVATE KEY", body: pkcs8DER)

        let authLine = try SSHKeyEncoding.formatAuthorizedPublicKey(blob: pubBlob, comment: comment)
        return GeneratedKey(
            openSSHPEM: openSSHPEM,
            pkcs8PEM: pkcs8PEM,
            publicKeyBlob: pubBlob,
            authorizedPublicKeyLine: authLine,
            fingerprint: SSHKeyEncoding.fingerprint(forPublicKeyBlob: pubBlob)
        )
    }

    // MARK: - ECDSA (P-256 / P-384 / P-521)

    static func generateECDSA(
        algorithm: SSHKeyAlgorithm,
        comment: String = "test-ecdsa"
    ) throws -> GeneratedKey {
        let scalar: Data
        let x963Point: Data
        let curveName: String
        let curveOID: [UInt8]

        switch algorithm {
        case .ecdsaP256:
            let key = P256.Signing.PrivateKey()
            scalar = key.rawRepresentation
            x963Point = key.publicKey.x963Representation
            curveName = "nistp256"
            curveOID = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
        case .ecdsaP384:
            let key = P384.Signing.PrivateKey()
            scalar = key.rawRepresentation
            x963Point = key.publicKey.x963Representation
            curveName = "nistp384"
            curveOID = [0x2B, 0x81, 0x04, 0x00, 0x22]
        case .ecdsaP521:
            let key = P521.Signing.PrivateKey()
            scalar = key.rawRepresentation
            x963Point = key.publicKey.x963Representation
            curveName = "nistp521"
            curveOID = [0x2B, 0x81, 0x04, 0x00, 0x23]
        default:
            throw SSHAgentError.invalidKeyFormat
        }

        let pubBlob = try SSHKeyEncoding.encodeECDSAPublicKey(
            algorithm: algorithm,
            x963PublicKey: x963Point
        )

        var privSection = SSHWireWriter()
        privSection.writeUInt32(0x5566_7788)
        privSection.writeUInt32(0x5566_7788)
        privSection.writeString(algorithm.rawValue)
        privSection.writeString(curveName)
        privSection.writeString(x963Point)
        privSection.writeMPInt(unsignedBigEndian: scalar)
        privSection.writeString(comment)
        appendOpenSSHPadding(to: &privSection)

        let openSSHPEM = wrapOpenSSHPEM(publicKeyBlob: pubBlob, privateSection: privSection.data)

        // RFC 5915 ECPrivateKey wrapped in PKCS#8
        let ecVersion = Data([0x02, 0x01, 0x01])
        let ecScalarOctet = derElement(tag: 0x04, content: scalar)
        let ecPubBitString = derElement(tag: 0x03, content: Data([0x00]) + x963Point)
        let ecPubTagged = derElement(tag: 0xA1, content: ecPubBitString)
        let ecPrivKeyDER = derElement(tag: 0x30, content: ecVersion + ecScalarOctet + ecPubTagged)

        let ecAlgID = derElement(
            tag: 0x30,
            content: derElement(tag: 0x06, content: Data([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]))
                + derElement(tag: 0x06, content: Data(curveOID))
        )
        let pkcs8DER = derElement(
            tag: 0x30,
            content: Data([0x02, 0x01, 0x00]) + ecAlgID + derElement(tag: 0x04, content: ecPrivKeyDER)
        )
        let pkcs8PEM = wrapPEM(label: "PRIVATE KEY", body: pkcs8DER)

        let authLine = try SSHKeyEncoding.formatAuthorizedPublicKey(blob: pubBlob, comment: comment)
        return GeneratedKey(
            openSSHPEM: openSSHPEM,
            pkcs8PEM: pkcs8PEM,
            publicKeyBlob: pubBlob,
            authorizedPublicKeyLine: authLine,
            fingerprint: SSHKeyEncoding.fingerprint(forPublicKeyBlob: pubBlob)
        )
    }

    // MARK: - RSA

    struct RSAComponents {
        var n: Data
        var e: Data
        var d: Data
        var p: Data
        var q: Data
        var dp: Data
        var dq: Data
        var iqmp: Data
    }

    static func generateRSAComponents(bits: Int = 2048) throws -> RSAComponents {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: bits,
            kSecAttrIsPermanent as String: false,
        ]
        var createError: Unmanaged<CFError>?
        defer { createError?.release() }
        var exportError: Unmanaged<CFError>?
        defer { exportError?.release() }
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &createError),
              let pkcs1CF = SecKeyCopyExternalRepresentation(privateKey, &exportError) else {
            throw SSHAgentError.invalidPrivateKey
        }
        let pkcs1 = pkcs1CF as Data
        return try parsePKCS1RSAComponents(pkcs1)
    }

    static func generateRSA(bits: Int = 2048, comment: String = "test-rsa") throws -> GeneratedKey {
        let c = try generateRSAComponents(bits: bits)
        return try encodeRSA(c, comment: comment)
    }

    /// Generates an ephemeral RSA host key via `Security.SecKey` and returns its SSH wire public
    /// key blob + a helper that produces real `rsa-sha2-256` / `rsa-sha2-512` wire signatures
    /// (for testing `session-bind@openssh.com` host-key verification without RSA user-key signing).
    static func generateRSAHostSigner(bits: Int = 2048) throws -> (
        publicKeyBlob: Data,
        fingerprint: String,
        sign: (_ data: Data, _ wireAlgorithm: String) throws -> Data
    ) {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: bits,
            kSecAttrIsPermanent as String: false,
        ]
        var createError: Unmanaged<CFError>?
        defer { createError?.release() }
        var exportError: Unmanaged<CFError>?
        defer { exportError?.release() }
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &createError),
              let pkcs1CF = SecKeyCopyExternalRepresentation(privateKey, &exportError) else {
            throw SSHAgentError.invalidPrivateKey
        }
        let comps = try parsePKCS1RSAComponents(pkcs1CF as Data)
        let pubBlob = try SSHKeyEncoding.encodeRSAPublicKey(e: comps.e, n: comps.n)
        let fp = SSHKeyEncoding.fingerprint(forPublicKeyBlob: pubBlob)

        let signFn: (Data, String) throws -> Data = { data, wireAlgorithm in
            let secAlgo: SecKeyAlgorithm = wireAlgorithm == "rsa-sha2-256"
                ? .rsaSignatureMessagePKCS1v15SHA256
                : .rsaSignatureMessagePKCS1v15SHA512
            var signError: Unmanaged<CFError>?
            defer { signError?.release() }
            guard let rawSig = SecKeyCreateSignature(
                privateKey,
                secAlgo,
                data as CFData,
                &signError
            ) as Data? else {
                throw SSHAgentError.signatureFailed
            }
            var writer = SSHWireWriter()
            writer.writeString(wireAlgorithm)
            writer.writeString(rawSig)
            return writer.data
        }
        return (pubBlob, fp, signFn)
    }

    static func encodeRSA(_ c: RSAComponents, comment: String = "test-rsa") throws -> GeneratedKey {
        let pubBlob = try SSHKeyEncoding.encodeRSAPublicKey(e: c.e, n: c.n)

        var privSection = SSHWireWriter()
        privSection.writeUInt32(0x99AA_BBCC)
        privSection.writeUInt32(0x99AA_BBCC)
        privSection.writeString("ssh-rsa")
        privSection.writeMPInt(unsignedBigEndian: c.n)
        privSection.writeMPInt(unsignedBigEndian: c.e)
        privSection.writeMPInt(unsignedBigEndian: c.d)
        privSection.writeMPInt(unsignedBigEndian: c.iqmp)
        privSection.writeMPInt(unsignedBigEndian: c.p)
        privSection.writeMPInt(unsignedBigEndian: c.q)
        privSection.writeString(comment)
        appendOpenSSHPadding(to: &privSection)

        let openSSHPEM = wrapOpenSSHPEM(publicKeyBlob: pubBlob, privateSection: privSection.data)

        let pkcs1DER = encodePKCS1RSAPrivateKey(c)
        let rsaAlgID = derElement(
            tag: 0x30,
            content: derElement(
                tag: 0x06,
                content: Data([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])
            ) + Data([0x05, 0x00])
        )
        let pkcs8DER = derElement(
            tag: 0x30,
            content: Data([0x02, 0x01, 0x00]) + rsaAlgID + derElement(tag: 0x04, content: pkcs1DER)
        )
        let pkcs8PEM = wrapPEM(label: "PRIVATE KEY", body: pkcs8DER)

        let authLine = try SSHKeyEncoding.formatAuthorizedPublicKey(blob: pubBlob, comment: comment)
        return GeneratedKey(
            openSSHPEM: openSSHPEM,
            pkcs8PEM: pkcs8PEM,
            publicKeyBlob: pubBlob,
            authorizedPublicKeyLine: authLine,
            fingerprint: SSHKeyEncoding.fingerprint(forPublicKeyBlob: pubBlob)
        )
    }

    // MARK: - OpenSSH & DER Encoding Helpers

    static func wrapOpenSSHPEM(
        publicKeyBlob: Data,
        privateSection: Data,
        cipherName: String = "none",
        kdfName: String = "none",
        kdfOptions: Data = Data()
    ) -> String {
        var outer = SSHWireWriter()
        outer.writeRawBytes(Data("openssh-key-v1\0".utf8))
        outer.writeString(cipherName)
        outer.writeString(kdfName)
        outer.writeString(kdfOptions)
        outer.writeUInt32(1)
        outer.writeString(publicKeyBlob)
        outer.writeString(privateSection)
        return wrapPEM(label: "OPENSSH PRIVATE KEY", body: outer.data)
    }

    static func appendOpenSSHPadding(to writer: inout SSHWireWriter) {
        var pad: UInt8 = 1
        while writer.data.count % 8 != 0 {
            writer.writeUInt8(pad)
            pad += 1
        }
    }

    static func wrapPEM(label: String, body: Data) -> String {
        let b64 = body.base64EncodedString()
        var lines: [String] = ["-----BEGIN \(label)-----"]
        var index = b64.startIndex
        while index < b64.endIndex {
            let next = b64.index(index, offsetBy: 64, limitedBy: b64.endIndex) ?? b64.endIndex
            lines.append(String(b64[index..<next]))
            index = next
        }
        lines.append("-----END \(label)-----")
        return lines.joined(separator: "\n") + "\n"
    }

    private static func derLength(_ length: Int) -> Data {
        if length < 0x80 {
            return Data([UInt8(length)])
        } else if length <= 0xFF {
            return Data([0x81, UInt8(length)])
        } else if length <= 0xFFFF {
            return Data([0x82, UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)])
        } else {
            return Data([
                0x83,
                UInt8((length >> 16) & 0xFF),
                UInt8((length >> 8) & 0xFF),
                UInt8(length & 0xFF),
            ])
        }
    }

    private static func derElement(tag: UInt8, content: Data) -> Data {
        var out = Data([tag])
        out.append(derLength(content.count))
        out.append(content)
        return out
    }

    private static func derUnsignedInteger(_ magnitude: Data) -> Data {
        var start = magnitude.startIndex
        while start < magnitude.endIndex, magnitude[start] == 0 {
            start = magnitude.index(after: start)
        }
        let trimmed = magnitude[start..<magnitude.endIndex]
        if trimmed.isEmpty {
            return Data([0x02, 0x01, 0x00])
        }
        var content = Data()
        if (trimmed[trimmed.startIndex] & 0x80) != 0 {
            content.append(0x00)
        }
        content.append(trimmed)
        return derElement(tag: 0x02, content: content)
    }

    private static func encodePKCS1RSAPrivateKey(_ c: RSAComponents) -> Data {
        var body = Data([0x02, 0x01, 0x00])
        body.append(derUnsignedInteger(c.n))
        body.append(derUnsignedInteger(c.e))
        body.append(derUnsignedInteger(c.d))
        body.append(derUnsignedInteger(c.p))
        body.append(derUnsignedInteger(c.q))
        body.append(derUnsignedInteger(c.dp))
        body.append(derUnsignedInteger(c.dq))
        body.append(derUnsignedInteger(c.iqmp))
        return derElement(tag: 0x30, content: body)
    }

    private static func parsePKCS1RSAComponents(_ der: Data) throws -> RSAComponents {
        let bytes = Array(der)
        var offset = 0

        func readTag(_ expected: UInt8) throws -> ArraySlice<UInt8> {
            guard offset < bytes.count, bytes[offset] == expected else {
                throw SSHAgentError.invalidKeyFormat
            }
            offset += 1
            guard offset < bytes.count else { throw SSHAgentError.invalidKeyFormat }
            let first = bytes[offset]
            offset += 1
            let length: Int
            if first < 0x80 {
                length = Int(first)
            } else {
                let count = Int(first & 0x7F)
                var val = 0
                for _ in 0..<count {
                    val = (val << 8) | Int(bytes[offset])
                    offset += 1
                }
                length = val
            }
            let slice = bytes[offset..<(offset + length)]
            offset += length
            return slice
        }

        func readUnsignedInt() throws -> Data {
            var slice = try readTag(0x02)
            while slice.count > 1 && slice.first == 0x00 {
                slice = slice.dropFirst()
            }
            return Data(slice)
        }

        let seqSlice = try readTag(0x30)
        offset = seqSlice.startIndex
        _ = try readUnsignedInt() // version
        let n = try readUnsignedInt()
        let e = try readUnsignedInt()
        let d = try readUnsignedInt()
        let p = try readUnsignedInt()
        let q = try readUnsignedInt()
        let dp = try readUnsignedInt()
        let dq = try readUnsignedInt()
        let iqmp = try readUnsignedInt()
        return RSAComponents(n: n, e: e, d: d, p: p, q: q, dp: dp, dq: dq, iqmp: iqmp)
    }
}
