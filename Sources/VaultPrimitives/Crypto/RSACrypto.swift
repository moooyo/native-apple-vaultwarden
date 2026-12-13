import CryptoKit
import Foundation
import Security

/// An ephemeral RSA-2048 key pair in X.509 SPKI (public) and PKCS#8 DER (private) formats.
public struct RSAKeyPair: ~Copyable, Sendable {
    public let publicKeySPKI: Data
    public let privateKeyPKCS8: SecretBox

    public init(publicKeySPKI: Data, privateKeyPKCS8: consuming SecretBox) {
        self.publicKeySPKI = publicKeySPKI
        self.privateKeyPKCS8 = privateKeyPKCS8
    }
}

public enum RSACrypto {
    private static let keySizeBits = 2048
    private static let blockSizeBytes = 256

    /// ASN.1 DER `AlgorithmIdentifier` for `rsaEncryption` (OID 1.2.840.113549.1.1.1, NULL).
    private static let rsaAlgorithmIdentifier: [UInt8] = [
        0x30, 0x0D,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
        0x05, 0x00,
    ]

    /// Generates an ephemeral in-memory RSA-2048 key pair in X.509 SPKI (public)
    /// and PKCS#8 DER (private, wrapped in `SecretBox`) formats.
    public static func generateKeyPair() throws -> RSAKeyPair {
        var pair: RSAKeyPair?
        try autoreleasepool {
            let attributes: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                kSecAttrKeySizeInBits as String: keySizeBits,
                kSecAttrIsPermanent as String: false,
            ]

            var keyGenError: Unmanaged<CFError>?
            defer { keyGenError?.release() }
            guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &keyGenError),
                  let publicKey = SecKeyCopyPublicKey(privateKey) else {
                throw CryptoError.rsaOperationFailed
            }

            var pubExportError: Unmanaged<CFError>?
            defer { pubExportError?.release() }
            guard let publicPKCS1CF = SecKeyCopyExternalRepresentation(publicKey, &pubExportError) else {
                throw CryptoError.rsaOperationFailed
            }
            let publicPKCS1 = copyMutableData(from: publicPKCS1CF)
            let publicKeySPKI = wrapPKCS1PublicKeyInSPKI(publicPKCS1)

            var privExportError: Unmanaged<CFError>?
            defer { privExportError?.release() }
            guard let privatePKCS1CF = SecKeyCopyExternalRepresentation(privateKey, &privExportError) else {
                throw CryptoError.rsaOperationFailed
            }
            let privateLength = CFDataGetLength(privatePKCS1CF)
            guard let privatePtr = CFDataGetBytePtr(privatePKCS1CF), privateLength > 0 else {
                throw CryptoError.rsaOperationFailed
            }
            let pkcs1Buffer = UnsafeRawBufferPointer(start: privatePtr, count: privateLength)
            let privateKeyPKCS8 = wrapPKCS1PrivateKeyInPKCS8(pkcs1Buffer)

            pair = RSAKeyPair(publicKeySPKI: publicKeySPKI, privateKeyPKCS8: privateKeyPKCS8)
        }
        guard let result = pair else {
            throw CryptoError.rsaOperationFailed
        }
        return result
    }

    /// Encrypts `plaintext` with an RSA-2048 X.509 SPKI public key using OAEP-SHA256 (type 3).
    public static func encryptOAEP256(
        _ plaintext: Data,
        publicKeySPKI: Data
    ) throws -> EncString {
        try encrypt(plaintext, publicKeySPKI: publicKeySPKI, type: .rsa2048_OaepSha256_B64)
    }

    /// Encrypts `plaintext` with an RSA-2048 X.509 SPKI public key using OAEP-SHA1 (type 4)
    /// or OAEP-SHA256 (type 3).
    public static func encrypt(
        _ plaintext: Data,
        publicKeySPKI: Data,
        type: EncryptionType = .rsa2048_OaepSha1_B64
    ) throws -> EncString {
        let algorithm = try secKeyAlgorithm(for: type)
        let pkcs1PublicKey = try unwrapSPKIToPKCS1PublicKey(publicKeySPKI)

        let ciphertext: Data = try autoreleasepool {
            let attributes: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
                kSecAttrKeySizeInBits as String: keySizeBits,
            ]

            var keyError: Unmanaged<CFError>?
            defer { keyError?.release() }
            guard let secKey = SecKeyCreateWithData(pkcs1PublicKey as CFData, attributes as CFDictionary, &keyError),
                  SecKeyGetBlockSize(secKey) == blockSizeBytes else {
                throw CryptoError.invalidRSAKey
            }
            guard SecKeyIsAlgorithmSupported(secKey, .encrypt, algorithm) else {
                throw CryptoError.rsaOperationFailed
            }
            var encError: Unmanaged<CFError>?
            defer { encError?.release() }
            guard let encryptedCF = SecKeyCreateEncryptedData(secKey, algorithm, plaintext as CFData, &encError) else {
                throw CryptoError.rsaOperationFailed
            }
            return copyMutableData(from: encryptedCF)
        }

        return EncString(type: type, iv: nil, ciphertext: ciphertext, mac: nil)
    }

    /// Decrypts a type 3 (`rsa2048_OaepSha256_B64`) or type 4 (`rsa2048_OaepSha1_B64`)
    /// `EncString` with an RSA-2048 PKCS#8 private key.
    public static func decrypt(
        _ encString: EncString,
        privateKeyPKCS8: borrowing SecretBox
    ) throws -> Data {
        let algorithm = try secKeyAlgorithm(for: encString.type)
        guard encString.iv == nil, encString.mac == nil, !encString.ciphertext.isEmpty else {
            throw CryptoError.invalidEncString
        }

        var pkcs1PrivateKey = try privateKeyPKCS8.withUnsafeBytes { bytes in
            try unwrapPKCS8ToPKCS1PrivateKey(bytes)
        }
        defer { pkcs1PrivateKey.erase() }

        return try pkcs1PrivateKey.withUnsafeBytes { keyBytes in
            try autoreleasepool {
                guard let basePtr = keyBytes.baseAddress?.assumingMemoryBound(to: UInt8.self),
                      let cfKeyData = CFDataCreateWithBytesNoCopy(
                          kCFAllocatorDefault,
                          basePtr,
                          keyBytes.count,
                          kCFAllocatorNull
                      ) else {
                    throw CryptoError.invalidRSAKey
                }

                let attributes: [String: Any] = [
                    kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                    kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                    kSecAttrKeySizeInBits as String: keySizeBits,
                ]

                var keyError: Unmanaged<CFError>?
                defer { keyError?.release() }
                guard let secKey = SecKeyCreateWithData(cfKeyData, attributes as CFDictionary, &keyError),
                      SecKeyGetBlockSize(secKey) == blockSizeBytes else {
                    throw CryptoError.invalidRSAKey
                }
                guard SecKeyIsAlgorithmSupported(secKey, .decrypt, algorithm) else {
                    throw CryptoError.rsaOperationFailed
                }
                var decError: Unmanaged<CFError>?
                defer { decError?.release() }
                guard let plaintextCF = SecKeyCreateDecryptedData(secKey, algorithm, encString.ciphertext as CFData, &decError) else {
                    throw CryptoError.rsaOperationFailed
                }
                return copyMutableData(from: plaintextCF)
            }
        }
    }

    /// Copies bytes out of an immutable `CFData` into a freshly allocated mutable `Data`
    /// so callers can erase the returned buffer in place without triggering CoW.
    private static func copyMutableData(from cfData: CFData) -> Data {
        let length = CFDataGetLength(cfData)
        guard length > 0, let ptr = CFDataGetBytePtr(cfData) else {
            return Data()
        }
        var copy = Data(count: length)
        copy.withUnsafeMutableBytes { dest in
            dest.copyMemory(from: UnsafeRawBufferPointer(start: ptr, count: length))
        }
        return copy
    }

    /// Computes Bitwarden's 32-byte public-key fingerprint digest:
    /// `HKDF-Expand(PRK = SHA-256(publicKeySPKI), info = UTF-8(material), length = 32)`.
    public static func fingerprintDigest(publicKeySPKI: Data, material: String) -> Data {
        let keyHash = SHA256.hash(data: publicKeySPKI)
        let derived = HKDF<SHA256>.expand(
            pseudoRandomKey: SymmetricKey(data: keyHash),
            info: Data(material.utf8),
            outputByteCount: 32
        )
        return derived.withUnsafeBytes { Data($0) }
    }

    /// Computes Bitwarden's public-key fingerprint as a 64-character lowercase hex string.
    public static func fingerprintHex(publicKeySPKI: Data, material: String) -> String {
        let digest = fingerprintDigest(publicKeySPKI: publicKeySPKI, material: material)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// Extracts Bitwarden `hashPhrase` word indices from the 32-byte fingerprint digest
    /// using big-endian base-`dictionarySize` division (5 words for the 7,776-word EFF list at 64 bits).
    public static func fingerprintWordIndices(
        publicKeySPKI: Data,
        material: String,
        dictionarySize: Int = 7776,
        minimumEntropy: Double = 64.0
    ) -> [Int] {
        precondition(dictionarySize >= 2, "dictionarySize must be at least 2")
        let digest = fingerprintDigest(publicKeySPKI: publicKeySPKI, material: material)
        let entropyPerWord = log2(Double(dictionarySize))
        let wordCount = max(1, Int(ceil(minimumEntropy / entropyPerWord)))

        var value = Array(digest)
        let base = UInt64(dictionarySize)
        var indices = [Int]()
        indices.reserveCapacity(wordCount)

        for _ in 0..<wordCount {
            var remainder: UInt64 = 0
            for i in value.indices {
                let acc = (remainder << 8) | UInt64(value[i])
                value[i] = UInt8(acc / base)
                remainder = acc % base
            }
            indices.append(Int(remainder))
        }

        return indices
    }

    /// Derives a Bitwarden fingerprint phrase using a caller-supplied wordlist (e.g. EFF large list).
    public static func fingerprintPhrase(
        publicKeySPKI: Data,
        material: String,
        wordlist: [String],
        minimumEntropy: Double = 64.0
    ) -> [String] {
        precondition(wordlist.count >= 2, "wordlist must contain at least 2 words")
        let indices = fingerprintWordIndices(
            publicKeySPKI: publicKeySPKI,
            material: material,
            dictionarySize: wordlist.count,
            minimumEntropy: minimumEntropy
        )
        return indices.map { wordlist[$0] }
    }

    // MARK: - Algorithm Mapping

    private static func secKeyAlgorithm(for type: EncryptionType) throws -> SecKeyAlgorithm {
        switch type {
        case .rsa2048_OaepSha256_B64:
            return .rsaEncryptionOAEPSHA256
        case .rsa2048_OaepSha1_B64:
            return .rsaEncryptionOAEPSHA1
        default:
            throw CryptoError.unsupportedEncStringType(type.rawValue)
        }
    }

    // MARK: - ASN.1 DER SPKI / PKCS#8 Helpers

    private static func derLengthBytes(_ length: Int) -> [UInt8] {
        if length < 0x80 {
            return [UInt8(length)]
        } else if length <= 0xFF {
            return [0x81, UInt8(length)]
        } else if length <= 0xFFFF {
            return [0x82, UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
        } else {
            return [
                0x83,
                UInt8((length >> 16) & 0xFF),
                UInt8((length >> 8) & 0xFF),
                UInt8(length & 0xFF),
            ]
        }
    }

    private static func wrapPKCS1PublicKeyInSPKI(_ pkcs1: Data) -> Data {
        let bitStringLength = 1 + pkcs1.count
        let bitStringHeader = [UInt8(0x03)] + derLengthBytes(bitStringLength) + [UInt8(0x00)]
        let sequenceContentLength = rsaAlgorithmIdentifier.count + bitStringHeader.count + pkcs1.count
        let sequenceHeader = [UInt8(0x30)] + derLengthBytes(sequenceContentLength)

        var out = Data(capacity: sequenceHeader.count + sequenceContentLength)
        out.append(contentsOf: sequenceHeader)
        out.append(contentsOf: rsaAlgorithmIdentifier)
        out.append(contentsOf: bitStringHeader)
        out.append(pkcs1)
        return out
    }

    private static func wrapPKCS1PrivateKeyInPKCS8(_ pkcs1: UnsafeRawBufferPointer) -> SecretBox {
        let version: [UInt8] = [0x02, 0x01, 0x00]
        let octetHeader = [UInt8(0x04)] + derLengthBytes(pkcs1.count)
        let sequenceContentLength = version.count + rsaAlgorithmIdentifier.count + octetHeader.count + pkcs1.count
        let sequenceHeader = [UInt8(0x30)] + derLengthBytes(sequenceContentLength)
        let totalLength = sequenceHeader.count + sequenceContentLength

        var box = SecretBox(count: totalLength)
        box.withUnsafeMutableBytes { dest in
            var offset = 0
            func append(_ bytes: [UInt8]) {
                bytes.withUnsafeBytes { src in
                    UnsafeMutableRawBufferPointer(rebasing: dest[offset..<(offset + bytes.count)])
                        .copyMemory(from: src)
                }
                offset += bytes.count
            }
            append(sequenceHeader)
            append(version)
            append(rsaAlgorithmIdentifier)
            append(octetHeader)
            UnsafeMutableRawBufferPointer(rebasing: dest[offset..<(offset + pkcs1.count)])
                .copyMemory(from: pkcs1)
        }
        return box
    }

    private static func readDERElement(
        in bytes: UnsafeRawBufferPointer,
        at offset: inout Int,
        expectedTag: UInt8
    ) throws -> Range<Int> {
        guard offset < bytes.count, bytes[offset] == expectedTag else {
            throw CryptoError.invalidRSAKey
        }
        offset += 1
        guard offset < bytes.count else { throw CryptoError.invalidRSAKey }

        let firstLen = bytes[offset]
        offset += 1

        let length: Int
        if firstLen < 0x80 {
            length = Int(firstLen)
        } else {
            let countBytes = Int(firstLen & 0x7F)
            guard countBytes >= 1, countBytes <= 3, offset + countBytes <= bytes.count else {
                throw CryptoError.invalidRSAKey
            }
            // Enforce canonical DER: no leading zero length byte.
            guard bytes[offset] != 0x00 else { throw CryptoError.invalidRSAKey }
            var decoded = 0
            for _ in 0..<countBytes {
                decoded = (decoded << 8) | Int(bytes[offset])
                offset += 1
            }
            guard decoded >= 0x80 else { throw CryptoError.invalidRSAKey }
            length = decoded
        }

        guard offset + length <= bytes.count else { throw CryptoError.invalidRSAKey }
        let range = offset..<(offset + length)
        offset += length
        return range
    }

    private static func unwrapSPKIToPKCS1PublicKey(_ spki: Data) throws -> Data {
        try spki.withUnsafeBytes { bytes in
            var offset = 0
            let seqRange = try readDERElement(in: bytes, at: &offset, expectedTag: 0x30)
            guard offset == bytes.count else { throw CryptoError.invalidRSAKey }

            var inner = seqRange.lowerBound
            guard inner + rsaAlgorithmIdentifier.count <= seqRange.upperBound else {
                throw CryptoError.invalidRSAKey
            }
            for i in 0..<rsaAlgorithmIdentifier.count {
                guard bytes[inner + i] == rsaAlgorithmIdentifier[i] else {
                    throw CryptoError.invalidRSAKey
                }
            }
            inner += rsaAlgorithmIdentifier.count

            let bitRange = try readDERElement(in: bytes, at: &inner, expectedTag: 0x03)
            guard inner == seqRange.upperBound,
                  bitRange.count > 1,
                  bytes[bitRange.lowerBound] == 0x00 else {
                throw CryptoError.invalidRSAKey
            }

            let pkcs1Range = (bitRange.lowerBound + 1)..<bitRange.upperBound
            guard bytes[pkcs1Range.lowerBound] == 0x30 else {
                throw CryptoError.invalidRSAKey
            }
            return Data(bytes[pkcs1Range])
        }
    }

    private static func unwrapPKCS8ToPKCS1PrivateKey(_ pkcs8: UnsafeRawBufferPointer) throws -> SecretBox {
        var offset = 0
        let seqRange = try readDERElement(in: pkcs8, at: &offset, expectedTag: 0x30)
        guard offset == pkcs8.count else { throw CryptoError.invalidRSAKey }

        let seqBytes = UnsafeRawBufferPointer(rebasing: pkcs8[seqRange])
        var inner = 0
        let versionRange = try readDERElement(in: seqBytes, at: &inner, expectedTag: 0x02)
        guard versionRange.count == 1 else {
            throw CryptoError.invalidRSAKey
        }
        let version = seqBytes[versionRange.lowerBound]
        // Support RFC 5208 / RFC 5958 v1 (version == 0) and RFC 5958 v2 / OneAsymmetricKey (version == 1).
        guard version == 0x00 || version == 0x01 else {
            throw CryptoError.invalidRSAKey
        }

        guard inner + rsaAlgorithmIdentifier.count <= seqBytes.count else {
            throw CryptoError.invalidRSAKey
        }
        for i in 0..<rsaAlgorithmIdentifier.count {
            guard seqBytes[inner + i] == rsaAlgorithmIdentifier[i] else {
                throw CryptoError.invalidRSAKey
            }
        }
        inner += rsaAlgorithmIdentifier.count

        let octetRange = try readDERElement(in: seqBytes, at: &inner, expectedTag: 0x04)
        guard !octetRange.isEmpty,
              seqBytes[octetRange.lowerBound] == 0x30 else {
            throw CryptoError.invalidRSAKey
        }

        // Gracefully skip optional trailing RFC 5958 fields:
        // [0] IMPLICIT Attributes (tag 0xA0) and [1] PublicKey (tag 0x81 / 0xA1, version == 1 only).
        var sawAttributes = false
        var sawPublicKey = false
        while inner < seqBytes.count {
            let tag = seqBytes[inner]
            if tag == 0xA0 && !sawAttributes && !sawPublicKey {
                _ = try readDERElement(in: seqBytes, at: &inner, expectedTag: 0xA0)
                sawAttributes = true
            } else if (tag == 0x81 || tag == 0xA1) && version == 0x01 && !sawPublicKey {
                _ = try readDERElement(in: seqBytes, at: &inner, expectedTag: tag)
                sawPublicKey = true
            } else {
                throw CryptoError.invalidRSAKey
            }
        }
        guard inner == seqBytes.count else {
            throw CryptoError.invalidRSAKey
        }

        var box = SecretBox(count: octetRange.count)
        let slice = UnsafeRawBufferPointer(rebasing: seqBytes[octetRange])
        box.withUnsafeMutableBytes { dest in
            dest.copyMemory(from: slice)
        }
        return box
    }
}
