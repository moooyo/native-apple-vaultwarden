import CryptoKit
import Foundation
import VaultPrimitives

/// Non-copyable SSH signing key storing all sensitive private key material inside
/// `SecretBox` (`memset_s` wiped on `deinit`).
///
/// Supports unencrypted OpenSSH (`BEGIN OPENSSH PRIVATE KEY`) keys for CryptoKit-native
/// Ed25519 and ECDSA (P-256 / P-384 / P-521). Host-key verification (`verifySignature`) also
/// supports RSA-SHA2 (`rsa-sha2-256` / `rsa-sha2-512`) so `session-bind@openssh.com` works
/// with RSA SSH servers.
public struct SSHSigningKey: ~Copyable, Sendable {
    private enum Storage: ~Copyable, Sendable {
        case ed25519(seed: SecretBox)
        case ecdsaP256(scalar: SecretBox)
        case ecdsaP384(scalar: SecretBox)
        case ecdsaP521(scalar: SecretBox)

        mutating func erase() {
            switch consume self {
            case .ed25519(var seed):
                seed.erase()
                self = .ed25519(seed: seed)
            case .ecdsaP256(var scalar):
                scalar.erase()
                self = .ecdsaP256(scalar: scalar)
            case .ecdsaP384(var scalar):
                scalar.erase()
                self = .ecdsaP384(scalar: scalar)
            case .ecdsaP521(var scalar):
                scalar.erase()
                self = .ecdsaP521(scalar: scalar)
            }
        }
    }

    public let algorithm: SSHKeyAlgorithm
    public let publicKeyBlob: Data
    public let comment: String
    private var storage: Storage

    public var fingerprint: String {
        SSHKeyEncoding.fingerprint(forPublicKeyBlob: publicKeyBlob)
    }

    private init(
        algorithm: SSHKeyAlgorithm,
        publicKeyBlob: Data,
        comment: String,
        storage: consuming Storage
    ) {
        self.algorithm = algorithm
        self.publicKeyBlob = publicKeyBlob
        self.comment = comment
        self.storage = storage
    }

    /// Explicitly erases private key material immediately.
    public mutating func erase() {
        storage.erase()
    }

    // MARK: - Parsing (OpenSSH PROTOCOL.key)

    /// Parses an unencrypted OpenSSH private key from a PEM string.
    public static func parse(privateKeyPEM pem: String) throws -> SSHSigningKey {
        var utf8 = Array(pem.utf8)
        defer { utf8.withUnsafeMutableBytes(SecureBytes.erase) }
        let box = SecretBox(copying: utf8)
        return try parse(privateKeyPEMBox: box)
    }

    /// Parses an unencrypted OpenSSH private key from a `SecretBox` containing PEM UTF-8 bytes.
    public static func parse(privateKeyPEMBox box: borrowing SecretBox) throws -> SSHSigningKey {
        try box.withUnsafeBytes { bytes in
            try parse(privateKeyPEMBytes: bytes)
        }
    }

    /// Parses an unencrypted OpenSSH private key from raw PEM UTF-8 bytes.
    public static func parse(privateKeyPEMBytes rawBytes: UnsafeRawBufferPointer) throws -> SSHSigningKey {
        let pem = try PEMDocument.decode(from: rawBytes)
        switch pem.label {
        case "OPENSSH PRIVATE KEY":
            return try pem.body.withUnsafeBytes { body in
                try parseOpenSSHPrivateKey(body)
            }
        case "ENCRYPTED PRIVATE KEY":
            throw SSHAgentError.encryptedKeyUnsupported
        default:
            throw SSHAgentError.invalidKeyFormat
        }
    }

    // MARK: - Signing

    /// Signs `data` according to the key algorithm, returning an RFC 5656 / RFC 8709 wire signature blob.
    public borrowing func sign(data: Data, flags: UInt32 = 0) throws -> Data {
        _ = flags
        switch storage {
        case .ed25519(let seed):
            let rawSignature: Data = try seed.withUnsafeBytes { seedBytes in
                guard seedBytes.count == 32 else {
                    throw SSHAgentError.invalidPrivateKey
                }
                let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seedBytes)
                let sig = try privateKey.signature(for: data)
                guard privateKey.publicKey.isValidSignature(sig, for: data) else {
                    throw SSHAgentError.signatureVerificationFailed
                }
                return sig
            }
            var writer = SSHWireWriter()
            writer.writeString(SSHKeyAlgorithm.ed25519.rawValue)
            writer.writeString(rawSignature)
            return writer.data

        case .ecdsaP256(let scalar):
            let rawSignature: Data = try scalar.withUnsafeBytes { scalarBytes in
                let privateKey = try P256.Signing.PrivateKey(rawRepresentation: scalarBytes)
                let sig = try privateKey.signature(for: data)
                guard privateKey.publicKey.isValidSignature(sig, for: data) else {
                    throw SSHAgentError.signatureVerificationFailed
                }
                return sig.rawRepresentation
            }
            return encodeECDSAWireSignature(algorithm: .ecdsaP256, rawSignature: rawSignature, fieldSize: 32)

        case .ecdsaP384(let scalar):
            let rawSignature: Data = try scalar.withUnsafeBytes { scalarBytes in
                let privateKey = try P384.Signing.PrivateKey(rawRepresentation: scalarBytes)
                let sig = try privateKey.signature(for: data)
                guard privateKey.publicKey.isValidSignature(sig, for: data) else {
                    throw SSHAgentError.signatureVerificationFailed
                }
                return sig.rawRepresentation
            }
            return encodeECDSAWireSignature(algorithm: .ecdsaP384, rawSignature: rawSignature, fieldSize: 48)

        case .ecdsaP521(let scalar):
            let rawSignature: Data = try scalar.withUnsafeBytes { scalarBytes in
                let privateKey = try P521.Signing.PrivateKey(rawRepresentation: scalarBytes)
                let sig = try privateKey.signature(for: data)
                guard privateKey.publicKey.isValidSignature(sig, for: data) else {
                    throw SSHAgentError.signatureVerificationFailed
                }
                return sig.rawRepresentation
            }
            return encodeECDSAWireSignature(algorithm: .ecdsaP521, rawSignature: rawSignature, fieldSize: 66)
        }
    }

    // MARK: - Host-Key & General Signature Verification

    /// Verifies an SSH wire signature blob against an SSH wire public key blob.
    ///
    /// Supports `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, and `ssh-rsa` (strictly
    /// `rsa-sha2-256` / `rsa-sha2-512`; legacy SHA-1 `ssh-rsa` signatures are rejected).
    public static func verifySignature(
        _ signatureBlob: Data,
        for data: Data,
        publicKeyBlob: Data
    ) throws -> Bool {
        var pubReader = SSHWireReader(publicKeyBlob)
        let algoName = try pubReader.readString()
        guard let algorithm = SSHKeyAlgorithm(rawValue: algoName) else {
            throw SSHAgentError.unsupportedKeyAlgorithm(algoName)
        }

        switch algorithm {
        case .ed25519:
            let pkData = try pubReader.readStringData()
            guard pubReader.isAtEnd, pkData.count == 32 else {
                throw SSHAgentError.invalidPublicKey
            }
            let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: pkData)

            var sigReader = SSHWireReader(signatureBlob)
            let sigAlgo = try sigReader.readString()
            let rawSig = try sigReader.readStringData()
            guard sigReader.isAtEnd, sigAlgo == SSHKeyAlgorithm.ed25519.rawValue, rawSig.count == 64 else {
                return false
            }
            return publicKey.isValidSignature(rawSig, for: data)

        case .ecdsaP256, .ecdsaP384, .ecdsaP521:
            guard let expectedCurve = algorithm.ecdsaCurveName,
                  let fieldSize = algorithm.ecdsaFieldByteCount,
                  let expectedPointSize = algorithm.ecdsaUncompressedPointByteCount else {
                throw SSHAgentError.invalidPublicKey
            }
            let curveName = try pubReader.readString()
            let point = try pubReader.readStringData()
            guard pubReader.isAtEnd,
                  curveName == expectedCurve,
                  point.count == expectedPointSize,
                  point.first == 0x04 else {
                throw SSHAgentError.invalidPublicKey
            }

            var sigReader = SSHWireReader(signatureBlob)
            let sigAlgo = try sigReader.readString()
            let innerBlob = try sigReader.readStringData()
            guard sigReader.isAtEnd, sigAlgo == algorithm.rawValue else {
                return false
            }

            var innerReader = SSHWireReader(innerBlob)
            let r = try innerReader.readMPIntPositive()
            let s = try innerReader.readMPIntPositive()
            guard innerReader.isAtEnd,
                  !r.isEmpty, !s.isEmpty,
                  r.count <= fieldSize, s.count <= fieldSize else {
                return false
            }

            var rawRS = Data(capacity: fieldSize * 2)
            if r.count < fieldSize {
                rawRS.append(contentsOf: repeatElement(0, count: fieldSize - r.count))
            }
            rawRS.append(r)
            if s.count < fieldSize {
                rawRS.append(contentsOf: repeatElement(0, count: fieldSize - s.count))
            }
            rawRS.append(s)

            switch algorithm {
            case .ecdsaP256:
                let pubKey = try P256.Signing.PublicKey(x963Representation: point)
                let sig = try P256.Signing.ECDSASignature(rawRepresentation: rawRS)
                return pubKey.isValidSignature(sig, for: data)
            case .ecdsaP384:
                let pubKey = try P384.Signing.PublicKey(x963Representation: point)
                let sig = try P384.Signing.ECDSASignature(rawRepresentation: rawRS)
                return pubKey.isValidSignature(sig, for: data)
            case .ecdsaP521:
                let pubKey = try P521.Signing.PublicKey(x963Representation: point)
                let sig = try P521.Signing.ECDSASignature(rawRepresentation: rawRS)
                return pubKey.isValidSignature(sig, for: data)
            default:
                return false
            }

        case .rsa:
            return try SSHRSAKey.verify(
                signatureBlob: signatureBlob,
                for: data,
                publicKeyBlob: publicKeyBlob
            )
        }
    }

    // MARK: - OpenSSH Private Key Parser (PROTOCOL.key)

    private static let openSSHMagic: [UInt8] = Array("openssh-key-v1\0".utf8)

    private static func parseOpenSSHPrivateKey(_ body: UnsafeRawBufferPointer) throws -> SSHSigningKey {
        var reader = SecureWireReader(body)
        let magicRange = try reader.readBytesRange(openSSHMagic.count)
        guard body[magicRange].elementsEqual(openSSHMagic) else {
            throw SSHAgentError.invalidKeyFormat
        }

        let cipherName = try reader.readASCIIString()
        let kdfName = try reader.readASCIIString()
        let kdfOptionsRange = try reader.readStringRange()

        if cipherName != "none" || kdfName != "none" || !kdfOptionsRange.isEmpty {
            throw SSHAgentError.encryptedKeyUnsupported
        }

        let keyCount = try reader.readUInt32()
        guard keyCount == 1 else {
            throw SSHAgentError.invalidKeyFormat
        }

        let headerPubKeyRange = try reader.readStringRange()
        let headerPublicKeyBlob = Data(body[headerPubKeyRange])

        let privateSectionRange = try reader.readStringRange()
        guard reader.isAtEnd else {
            throw SSHAgentError.invalidKeyFormat
        }

        let privateSection = UnsafeRawBufferPointer(rebasing: body[privateSectionRange])
        var privReader = SecureWireReader(privateSection)

        let checkInt1 = try privReader.readUInt32()
        let checkInt2 = try privReader.readUInt32()
        guard checkInt1 == checkInt2 else {
            throw SSHAgentError.invalidPrivateKey
        }

        let keyType = try privReader.readASCIIString()
        guard let algorithm = SSHKeyAlgorithm(rawValue: keyType) else {
            throw SSHAgentError.unsupportedKeyAlgorithm(keyType)
        }

        switch algorithm {
        case .ed25519:
            let pkRange = try privReader.readStringRange()
            let skRange = try privReader.readStringRange()
            let comment = try privReader.readASCIIString()
            try validateOpenSSHPadding(privateSection, remaining: privReader.readRemainingRange())

            guard pkRange.count == 32, skRange.count == 64 else {
                throw SSHAgentError.invalidPrivateKey
            }
            let pkSlice = UnsafeRawBufferPointer(rebasing: privateSection[pkRange])
            let seedSlice = UnsafeRawBufferPointer(rebasing: privateSection[skRange.lowerBound..<(skRange.lowerBound + 32)])
            let skPubSlice = UnsafeRawBufferPointer(rebasing: privateSection[(skRange.lowerBound + 32)..<skRange.upperBound])
            guard SecureBytes.constantTimeEqual(pkSlice, skPubSlice) else {
                throw SSHAgentError.invalidPrivateKey
            }

            var seedBox = SecretBox(count: 32)
            seedBox.withUnsafeMutableBytes { $0.copyMemory(from: seedSlice) }

            let derivedPubKey: Data = try seedBox.withUnsafeBytes { bytes in
                try Curve25519.Signing.PrivateKey(rawRepresentation: bytes).publicKey.rawRepresentation
            }
            guard derivedPubKey.withUnsafeBytes({ SecureBytes.constantTimeEqual($0, pkSlice) }) else {
                throw SSHAgentError.invalidPrivateKey
            }

            let encodedPubBlob = try SSHKeyEncoding.encodeEd25519PublicKey(derivedPubKey)
            guard encodedPubBlob == headerPublicKeyBlob else {
                throw SSHAgentError.publicKeyMismatch
            }

            return SSHSigningKey(
                algorithm: .ed25519,
                publicKeyBlob: encodedPubBlob,
                comment: comment,
                storage: .ed25519(seed: seedBox)
            )

        case .ecdsaP256, .ecdsaP384, .ecdsaP521:
            guard let expectedCurve = algorithm.ecdsaCurveName,
                  let fieldSize = algorithm.ecdsaFieldByteCount,
                  let expectedPointSize = algorithm.ecdsaUncompressedPointByteCount else {
                throw SSHAgentError.invalidPrivateKey
            }
            let curveName = try privReader.readASCIIString()
            guard curveName == expectedCurve else {
                throw SSHAgentError.invalidPrivateKey
            }
            let pointRange = try privReader.readStringRange()
            let scalarRange = try privReader.readMPIntPositiveRange()
            let comment = try privReader.readASCIIString()
            try validateOpenSSHPadding(privateSection, remaining: privReader.readRemainingRange())

            guard pointRange.count == expectedPointSize,
                  privateSection[pointRange.lowerBound] == 0x04 else {
                throw SSHAgentError.invalidPublicKey
            }

            let scalarBox = try copyLeftPaddedScalar(
                from: UnsafeRawBufferPointer(rebasing: privateSection[scalarRange]),
                fieldSize: fieldSize
            )
            let expectedPoint = Data(privateSection[pointRange])
            return try makeECDSAKey(
                algorithm: algorithm,
                scalarBox: scalarBox,
                expectedX963PublicKey: expectedPoint,
                expectedPublicKeyBlob: headerPublicKeyBlob,
                comment: comment
            )

        case .rsa:
            throw SSHAgentError.unsupportedKeyAlgorithm(keyType)
        }
    }

    private static func validateOpenSSHPadding(
        _ buffer: UnsafeRawBufferPointer,
        remaining: Range<Int>
    ) throws {
        // For cipher == "none", OpenSSH pads with sequential bytes 1, 2, ..., padLen (padLen < 8).
        guard remaining.count < 8 else {
            throw SSHAgentError.invalidKeyFormat
        }
        for (idx, pos) in remaining.enumerated() {
            guard buffer[pos] == UInt8(idx + 1) else {
                throw SSHAgentError.invalidKeyFormat
            }
        }
    }

    private static func copyLeftPaddedScalar(
        from raw: UnsafeRawBufferPointer,
        fieldSize: Int
    ) throws -> SecretBox {
        guard !raw.isEmpty, raw.count <= fieldSize else {
            throw SSHAgentError.invalidPrivateKey
        }
        var isAllZero = true
        for b in raw where b != 0 {
            isAllZero = false
            break
        }
        guard !isAllZero else {
            throw SSHAgentError.invalidPrivateKey
        }

        var box = SecretBox(count: fieldSize)
        let padCount = fieldSize - raw.count
        box.withUnsafeMutableBytes { dest in
            let target = UnsafeMutableRawBufferPointer(rebasing: dest[padCount..<fieldSize])
            target.copyMemory(from: raw)
        }
        return box
    }

    private static func makeECDSAKey(
        algorithm: SSHKeyAlgorithm,
        scalarBox: consuming SecretBox,
        expectedX963PublicKey: Data?,
        expectedPublicKeyBlob: Data?,
        comment: String
    ) throws -> SSHSigningKey {
        let derivedPoint: Data
        let storage: Storage
        switch algorithm {
        case .ecdsaP256:
            derivedPoint = try scalarBox.withUnsafeBytes { bytes in
                try P256.Signing.PrivateKey(rawRepresentation: bytes).publicKey.x963Representation
            }
            storage = .ecdsaP256(scalar: scalarBox)

        case .ecdsaP384:
            derivedPoint = try scalarBox.withUnsafeBytes { bytes in
                try P384.Signing.PrivateKey(rawRepresentation: bytes).publicKey.x963Representation
            }
            storage = .ecdsaP384(scalar: scalarBox)

        case .ecdsaP521:
            derivedPoint = try scalarBox.withUnsafeBytes { bytes in
                try P521.Signing.PrivateKey(rawRepresentation: bytes).publicKey.x963Representation
            }
            storage = .ecdsaP521(scalar: scalarBox)

        case .ed25519, .rsa:
            throw SSHAgentError.invalidPrivateKey
        }

        if let expectedX963PublicKey, expectedX963PublicKey != derivedPoint {
            throw SSHAgentError.publicKeyMismatch
        }

        let encodedPubBlob = try SSHKeyEncoding.encodeECDSAPublicKey(
            algorithm: algorithm,
            x963PublicKey: derivedPoint
        )
        if let expectedPublicKeyBlob, encodedPubBlob != expectedPublicKeyBlob {
            throw SSHAgentError.publicKeyMismatch
        }

        return SSHSigningKey(
            algorithm: algorithm,
            publicKeyBlob: encodedPubBlob,
            comment: comment,
            storage: storage
        )
    }

    private func encodeECDSAWireSignature(
        algorithm: SSHKeyAlgorithm,
        rawSignature: Data,
        fieldSize: Int
    ) -> Data {
        let r = Data(rawSignature.prefix(fieldSize))
        let s = Data(rawSignature.suffix(fieldSize))

        var inner = SSHWireWriter()
        inner.writeMPInt(unsignedBigEndian: r)
        inner.writeMPInt(unsignedBigEndian: s)

        var outer = SSHWireWriter()
        outer.writeString(algorithm.rawValue)
        outer.writeString(inner.data)
        return outer.data
    }
}
