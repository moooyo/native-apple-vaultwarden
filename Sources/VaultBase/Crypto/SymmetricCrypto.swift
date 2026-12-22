import CommonCrypto
import Foundation

public enum SymmetricCrypto {
    /// Encrypts `plaintext` with AES-256-CBC (PKCS#7) and authenticates `(iv || ciphertext)`
    /// with HMAC-SHA256 (`EncryptionType.aesCbc256_HmacSha256_B64`, type `2`).
    public static func encrypt(_ plaintext: Data, using key: SymmetricCryptoKey) throws -> EncString {
        try plaintext.withUnsafeBytes { try encrypt($0, using: key) }
    }

    /// Encrypts raw bytes directly without intermediate heap copies (ideal for `SecretBox` contents).
    public static func encrypt(_ plaintext: UnsafeRawBufferPointer, using key: SymmetricCryptoKey) throws -> EncString {
        let iv = try SecureRandom.bytes(kCCBlockSizeAES128)
        let (ciphertext, mac) = try key.withLiveCombinedBytes { bytes -> (Data, Data) in
            guard bytes.count == 64 else { throw CryptoError.invalidKeyLength }
            let encBytes = UnsafeRawBufferPointer(rebasing: bytes[..<32])
            let macBytes = UnsafeRawBufferPointer(rebasing: bytes[32...])
            let ciphertext = try iv.withUnsafeBytes { ivBuf in
                try aesCBCEncrypt(data: plaintext, key: encBytes, iv: ivBuf)
            }
            var mac = Data(count: Int(CC_SHA256_DIGEST_LENGTH))
            iv.withUnsafeBytes { ivBuf in
                ciphertext.withUnsafeBytes { ctBuf in
                    mac.withUnsafeMutableBytes { macBuf in
                        hmacSHA256(key: macBytes, iv: ivBuf, ciphertext: ctBuf, into: macBuf)
                    }
                }
            }
            return (ciphertext, mac)
        }

        return EncString(
            type: .aesCbc256_HmacSha256_B64,
            iv: iv,
            ciphertext: ciphertext,
            mac: mac
        )
    }

    /// Encrypts a UTF-8 string using AES-256-CBC + HMAC-SHA256 (type `2`).
    public static func encrypt(_ plaintext: String, using key: SymmetricCryptoKey) throws -> EncString {
        var copy = plaintext
        return try copy.withUTF8 { utf8 in
            try encrypt(UnsafeRawBufferPointer(utf8), using: key)
        }
    }

    /// Verifies the HMAC-SHA256 tag in constant time before decrypting AES-256-CBC (type `2`).
    public static func decrypt(_ encString: EncString, using key: SymmetricCryptoKey) throws -> Data {
        try decryptWithPlaintextBuffer(encString, using: key) { plainBuf in
            Data(plainBuf)
        }
    }

    /// Decrypts a type `2` `EncString` directly into an erasable `SecretBox` without intermediate `Data` copies.
    public static func decryptToSecretBox(_ encString: EncString, using key: SymmetricCryptoKey) throws -> SecretBox {
        try decryptWithPlaintextBuffer(encString, using: key) { plainBuf in
            let box = SecretBox(count: plainBuf.count)
            if !plainBuf.isEmpty {
                box.withUnsafeMutableBytes { dst in
                    dst.copyMemory(from: plainBuf)
                }
            }
            return box
        }
    }

    /// Decrypts a type `2` `EncString` and decodes it as UTF-8 without an intermediate `Data` copy.
    public static func decryptString(_ encString: EncString, using key: SymmetricCryptoKey) throws -> String {
        try decryptWithPlaintextBuffer(encString, using: key) { plainBuf in
            guard let string = String(bytes: plainBuf, encoding: .utf8) else {
                throw CryptoError.decryptionFailed
            }
            return string
        }
    }

    private static func decryptWithPlaintextBuffer<R>(
        _ encString: EncString,
        using key: SymmetricCryptoKey,
        _ transform: (UnsafeRawBufferPointer) throws -> R
    ) throws -> R {
        guard encString.type == .aesCbc256_HmacSha256_B64 else {
            throw CryptoError.unsupportedEncStringType(encString.type.rawValue)
        }
        guard let iv = encString.iv, iv.count == kCCBlockSizeAES128,
              let mac = encString.mac, mac.count == Int(CC_SHA256_DIGEST_LENGTH) else {
            throw CryptoError.invalidEncString
        }

        return try key.withLiveCombinedBytes { bytes in
            guard bytes.count == 64 else { throw CryptoError.invalidKeyLength }
            let encBytes = UnsafeRawBufferPointer(rebasing: bytes[..<32])
            let macBytes = UnsafeRawBufferPointer(rebasing: bytes[32...])

            var computedStorage = (UInt64(0), UInt64(0), UInt64(0), UInt64(0))
            defer {
                withUnsafeMutableBytes(of: &computedStorage) { SecureBytes.erase($0) }
            }

            let isValid: Bool = iv.withUnsafeBytes { ivBuf in
                encString.ciphertext.withUnsafeBytes { ctBuf in
                    withUnsafeMutableBytes(of: &computedStorage) { computedBuf in
                        hmacSHA256(key: macBytes, iv: ivBuf, ciphertext: ctBuf, into: computedBuf)
                        return mac.withUnsafeBytes { providedRaw in
                            SecureBytes.constantTimeEqual(providedRaw, UnsafeRawBufferPointer(computedBuf))
                        }
                    }
                }
            }
            guard isValid else { throw CryptoError.macMismatch }

            return try encString.ciphertext.withUnsafeBytes { ctBuf in
                try iv.withUnsafeBytes { ivBuf in
                    try aesCBCDecrypt(data: ctBuf, key: encBytes, iv: ivBuf, transform: transform)
                }
            }
        }
    }

    private static func hmacSHA256(
        key: UnsafeRawBufferPointer,
        iv: UnsafeRawBufferPointer,
        ciphertext: UnsafeRawBufferPointer,
        into digest: UnsafeMutableRawBufferPointer
    ) {
        precondition(digest.count == Int(CC_SHA256_DIGEST_LENGTH))
        var ctx = CCHmacContext()
        defer {
            withUnsafeMutableBytes(of: &ctx) { SecureBytes.erase($0) }
        }
        SecureBytes.withNonNilBytes(key) { keyPtr, keyLen in
            CCHmacInit(&ctx, CCHmacAlgorithm(kCCHmacAlgSHA256), keyPtr, keyLen)
        }
        SecureBytes.withNonNilBytes(iv) { ivPtr, ivLen in
            CCHmacUpdate(&ctx, ivPtr, ivLen)
        }
        SecureBytes.withNonNilBytes(ciphertext) { ctPtr, ctLen in
            CCHmacUpdate(&ctx, ctPtr, ctLen)
        }
        CCHmacFinal(&ctx, digest.baseAddress!)
    }

    private static func aesCBCEncrypt(
        data: UnsafeRawBufferPointer,
        key: UnsafeRawBufferPointer,
        iv: UnsafeRawBufferPointer
    ) throws -> Data {
        guard key.count == kCCKeySizeAES256, iv.count == kCCBlockSizeAES128 else {
            throw CryptoError.invalidKeyLength
        }

        // Exact PKCS#7 padded ciphertext length: always a positive multiple of 16 bytes.
        let outCapacity = ((data.count / kCCBlockSizeAES128) + 1) * kCCBlockSizeAES128
        var out = Data(count: outCapacity)
        var moved = 0

        let status: CCCryptorStatus = out.withUnsafeMutableBytes { outPtr in
            SecureBytes.withNonNilBytes(data) { dataPtr, dataLen in
                CCCrypt(
                    CCOperation(kCCEncrypt),
                    CCAlgorithm(kCCAlgorithmAES),
                    CCOptions(kCCOptionPKCS7Padding),
                    key.baseAddress, key.count,
                    iv.baseAddress,
                    dataPtr, dataLen,
                    outPtr.baseAddress, outCapacity,
                    &moved
                )
            }
        }

        guard status == kCCSuccess, moved == outCapacity else {
            throw CryptoError.encryptionFailed
        }
        return out
    }

    private static func aesCBCDecrypt<R>(
        data: UnsafeRawBufferPointer,
        key: UnsafeRawBufferPointer,
        iv: UnsafeRawBufferPointer,
        transform: (UnsafeRawBufferPointer) throws -> R
    ) throws -> R {
        guard key.count == kCCKeySizeAES256, iv.count == kCCBlockSizeAES128 else {
            throw CryptoError.invalidKeyLength
        }
        guard !data.isEmpty, data.count.isMultiple(of: kCCBlockSizeAES128) else {
            throw CryptoError.decryptionFailed
        }

        // Allocate an explicit heap scratch buffer (never Swift `Data` whose `removeSubrange`
        // can downgrade <= 14-byte plaintexts into inline storage and free the heap buffer unwiped).
        let outCapacity = data.count
        let scratch = UnsafeMutableRawBufferPointer.allocate(
            byteCount: outCapacity,
            alignment: MemoryLayout<UInt64>.alignment
        )
        defer {
            SecureBytes.erase(scratch)
            scratch.deallocate()
        }

        var moved = 0
        let status: CCCryptorStatus = SecureBytes.withNonNilBytes(data) { dataPtr, dataLen in
            CCCrypt(
                CCOperation(kCCDecrypt),
                CCAlgorithm(kCCAlgorithmAES),
                CCOptions(kCCOptionPKCS7Padding),
                key.baseAddress, key.count,
                iv.baseAddress,
                dataPtr, dataLen,
                scratch.baseAddress, outCapacity,
                &moved
            )
        }

        guard status == kCCSuccess, moved <= outCapacity else {
            throw CryptoError.decryptionFailed
        }
        return try transform(UnsafeRawBufferPointer(rebasing: scratch[..<moved]))
    }
}
