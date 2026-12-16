import Foundation
import Security
import VaultPrimitives

/// RSA-SHA2 host-key signature verification backed by `Security.SecKey`.
///
/// OpenVault only supports CryptoKit-native Ed25519 and ECDSA user signing keys; this minimal
/// verifier exists solely so `session-bind@openssh.com` can authenticate RSA SSH server host keys
/// using `rsa-sha2-256` / `rsa-sha2-512` (strictly rejecting legacy SHA-1 `ssh-rsa` signatures).
enum SSHRSAKey {
    static let minimumKeyBits = 1024
    static let maximumKeyBits = 8192

    /// Verifies an SSH wire RSA signature (`rsa-sha2-256` or `rsa-sha2-512`; rejects legacy SHA-1)
    /// against an SSH wire `ssh-rsa` public key blob.
    static func verify(
        signatureBlob: Data,
        for data: Data,
        publicKeyBlob: Data
    ) throws -> Bool {
        var pubReader = SSHWireReader(publicKeyBlob)
        let pubAlgo = try pubReader.readString()
        guard pubAlgo == SSHKeyAlgorithm.rsa.rawValue else {
            throw SSHAgentError.invalidPublicKey
        }
        let e = try pubReader.readMPIntPositive()
        let n = try pubReader.readMPIntPositive()
        guard pubReader.isAtEnd else {
            throw SSHAgentError.invalidPublicKey
        }
        let modulusBits = try validatePublicComponents(e: e, n: n)

        var sigReader = SSHWireReader(signatureBlob)
        let sigAlgo = try sigReader.readString()
        let rawSig = try sigReader.readStringData()
        guard sigReader.isAtEnd else {
            return false
        }

        let secAlgorithm: SecKeyAlgorithm
        switch sigAlgo {
        case "rsa-sha2-512":
            secAlgorithm = .rsaSignatureMessagePKCS1v15SHA512
        case "rsa-sha2-256":
            secAlgorithm = .rsaSignatureMessagePKCS1v15SHA256
        default:
            // Reject legacy "ssh-rsa" (SHA-1) and unknown algorithms.
            return false
        }

        let blockSize = (modulusBits + 7) / 8
        guard !rawSig.isEmpty, rawSig.count <= blockSize else {
            return false
        }
        let paddedSig: Data = rawSig.count < blockSize
            ? Data(repeating: 0, count: blockSize - rawSig.count) + rawSig
            : rawSig

        let pkcs1Public = encodePKCS1PublicKey(n: n, e: e)
        return try verifyRawSignature(
            paddedSig,
            for: data,
            algorithm: secAlgorithm,
            pkcs1PublicKey: pkcs1Public,
            modulusBitLength: modulusBits
        )
    }

    static func validatePublicComponents(e: Data, n: Data) throws -> Int {
        guard let firstN = n.first, firstN != 0,
              let lastN = n.last, (lastN & 1) == 1,
              let firstE = e.first, firstE != 0,
              let lastE = e.last, (lastE & 1) == 1 else {
            throw SSHAgentError.invalidPublicKey
        }
        // Reject e < 3 (only odd >= 3 is valid, so e == 1 is invalid).
        guard !(e.count == 1 && firstE < 3) else {
            throw SSHAgentError.invalidPublicKey
        }
        let leadingZeros = firstN.leadingZeroBitCount
        let bits = n.count * 8 - leadingZeros
        guard bits >= minimumKeyBits, bits <= maximumKeyBits else {
            throw SSHAgentError.rsaKeySizeOutOfRange(bits)
        }
        return bits
    }

    private static func encodePKCS1PublicKey(n: Data, e: Data) -> Data {
        var content = Data()
        content.append(ASN1DERWriter.encodeUnsignedInteger(n))
        content.append(ASN1DERWriter.encodeUnsignedInteger(e))
        return ASN1DERWriter.encodeSequence(content)
    }

    private static func verifyRawSignature(
        _ rawSignature: Data,
        for data: Data,
        algorithm: SecKeyAlgorithm,
        pkcs1PublicKey: Data,
        modulusBitLength: Int
    ) throws -> Bool {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: modulusBitLength,
        ]
        var createError: Unmanaged<CFError>?
        defer { createError?.release() }
        guard let publicKey = SecKeyCreateWithData(
            pkcs1PublicKey as CFData,
            attributes as CFDictionary,
            &createError
        ) else {
            throw SSHAgentError.invalidPublicKey
        }
        guard SecKeyIsAlgorithmSupported(publicKey, .verify, algorithm) else {
            return false
        }
        var verifyError: Unmanaged<CFError>?
        defer { verifyError?.release() }
        return SecKeyVerifySignature(
            publicKey,
            algorithm,
            data as CFData,
            rawSignature as CFData,
            &verifyError
        )
    }
}
