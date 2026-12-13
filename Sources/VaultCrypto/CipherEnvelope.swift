import CommonCrypto
import CryptoKit
import Foundation

/// Strategy abstraction unifying Bitwarden encryption generations (`EncryptionType` 0...7).
///
/// - Type `0` (`aesCbc256_B64`): Legacy AES-256-CBC without HMAC (32-byte key or first 32 bytes of a 64-byte key).
/// - Type `1` (`aesCbc128_HmacSha256_B64`): Legacy AES-128-CBC + HMAC-SHA256 (16-byte encKey + 16-byte macKey from 32-byte key).
/// - Type `2` (`aesCbc256_HmacSha256_B64`): Standard AES-256-CBC + HMAC-SHA256 (delegating to `SymmetricCrypto`).
/// - Type `3` / `4` (`rsa2048_OaepSha256_B64`, `rsa2048_OaepSha1_B64`): RSA-2048 OAEP unwrap.
/// - Type `5` / `6` (`rsa2048_OaepSha256_HmacSha256_B64`, `rsa2048_OaepSha1_HmacSha256_B64`): RSA-2048 OAEP unwrap with optional HMAC-SHA256 verification.
/// - Type `7` (`coseEncrypt0_B64`): Bitwarden v2/v3 COSE_Encrypt0 seam (currently throws `CryptoError.unsupportedEncStringType(7)`).
public enum CipherEnvelope: Sendable, Equatable, Hashable {
    case aesCbc256
    case aesCbc128HmacSha256
    case aesCbc256HmacSha256
    case rsaOaepSha256
    case rsaOaepSha1
    case rsaOaepSha256HmacSha256
    case rsaOaepSha1HmacSha256
    case coseEncrypt0

    public init(type: EncryptionType) {
        switch type {
        case .aesCbc256_B64:
            self = .aesCbc256
        case .aesCbc128_HmacSha256_B64:
            self = .aesCbc128HmacSha256
        case .aesCbc256_HmacSha256_B64:
            self = .aesCbc256HmacSha256
        case .rsa2048_OaepSha256_B64:
            self = .rsaOaepSha256
        case .rsa2048_OaepSha1_B64:
            self = .rsaOaepSha1
        case .rsa2048_OaepSha256_HmacSha256_B64:
            self = .rsaOaepSha256HmacSha256
        case .rsa2048_OaepSha1_HmacSha256_B64:
            self = .rsaOaepSha1HmacSha256
        case .coseEncrypt0_B64:
            self = .coseEncrypt0
        }
    }

    public var encryptionType: EncryptionType {
        switch self {
        case .aesCbc256:
            return .aesCbc256_B64
        case .aesCbc128HmacSha256:
            return .aesCbc128_HmacSha256_B64
        case .aesCbc256HmacSha256:
            return .aesCbc256_HmacSha256_B64
        case .rsaOaepSha256:
            return .rsa2048_OaepSha256_B64
        case .rsaOaepSha1:
            return .rsa2048_OaepSha1_B64
        case .rsaOaepSha256HmacSha256:
            return .rsa2048_OaepSha256_HmacSha256_B64
        case .rsaOaepSha1HmacSha256:
            return .rsa2048_OaepSha1_HmacSha256_B64
        case .coseEncrypt0:
            return .coseEncrypt0_B64
        }
    }

    // MARK: - Symmetric Decryption

    /// Decrypts a symmetric `EncString` (types `0`, `1`, `2`) using a 64-byte `SymmetricCryptoKey`.
    public static func decrypt(_ encString: EncString, using key: SymmetricCryptoKey) throws -> Data {
        try CipherEnvelope(type: encString.type).decrypt(encString, using: key)
    }

    /// Decrypts a symmetric `EncString` (types `0`, `1`, `2`) using raw key bytes (32-byte legacy key or 64-byte combined key).
    public static func decrypt(_ encString: EncString, usingRawKey keyData: Data) throws -> Data {
        try keyData.withUnsafeBytes { raw in
            try CipherEnvelope(type: encString.type).decrypt(encString, usingRawKey: raw)
        }
    }

    /// Decrypts a symmetric `EncString` (types `0`, `1`, `2`) using a `SecretBox` (32-byte legacy key or 64-byte combined key).
    public static func decrypt(_ encString: EncString, usingRawKey keyBox: borrowing SecretBox) throws -> Data {
        try keyBox.withUnsafeBytes { raw in
            try CipherEnvelope(type: encString.type).decrypt(encString, usingRawKey: raw)
        }
    }

    /// Decrypts a symmetric `EncString` (types `0`, `1`, `2`) and decodes it as UTF-8.
    public static func decryptString(_ encString: EncString, using key: SymmetricCryptoKey) throws -> String {
        var data = try decrypt(encString, using: key)
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        guard let string = String(data: data, encoding: .utf8) else {
            throw CryptoError.decryptionFailed
        }
        return string
    }

    /// Decrypts a symmetric `EncString` (types `0`, `1`, `2`) using raw key bytes and decodes it as UTF-8.
    public static func decryptString(_ encString: EncString, usingRawKey keyData: Data) throws -> String {
        var data = try decrypt(encString, usingRawKey: keyData)
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        guard let string = String(data: data, encoding: .utf8) else {
            throw CryptoError.decryptionFailed
        }
        return string
    }

    /// Decrypts `encString` under this envelope strategy using a 64-byte `SymmetricCryptoKey`.
    public func decrypt(_ encString: EncString, using key: SymmetricCryptoKey) throws -> Data {
        guard encString.type == encryptionType else {
            throw CryptoError.invalidEncString
        }

        switch self {
        case .aesCbc256:
            var encKeyCopy = InlineArray<32, UInt8>(repeating: 0)
            defer {
                var span = encKeyCopy.mutableSpan
                SecureBytes.erase(&span)
            }
            try key.withLiveEncryptionSpan { span in
                guard span.count == 32 else {
                    throw CryptoError.invalidKeyLength
                }
                for i in 0..<32 {
                    encKeyCopy[i] = span[unchecked: i]
                }
            }
            return try encKeyCopy.span.withUnsafeBytes { encBytes in
                try Self.decryptType0(encString, key32: encBytes)
            }

        case .aesCbc128HmacSha256:
            var legacyKeyCopy = InlineArray<32, UInt8>(repeating: 0)
            defer {
                var span = legacyKeyCopy.mutableSpan
                SecureBytes.erase(&span)
            }
            try key.withLiveEncryptionSpan { span in
                guard span.count == 32 else {
                    throw CryptoError.invalidKeyLength
                }
                for i in 0..<32 {
                    legacyKeyCopy[i] = span[unchecked: i]
                }
            }
            return try legacyKeyCopy.span.withUnsafeBytes { keyBytes in
                try Self.decryptType1(encString, key32: keyBytes)
            }

        case .aesCbc256HmacSha256:
            return try SymmetricCrypto.decrypt(encString, using: key)

        case .rsaOaepSha256, .rsaOaepSha1, .rsaOaepSha256HmacSha256, .rsaOaepSha1HmacSha256:
            throw CryptoError.unsupportedEncStringType(encString.type.rawValue)

        case .coseEncrypt0:
            throw CryptoError.unsupportedEncStringType(EncryptionType.coseEncrypt0_B64.rawValue)
        }
    }

    /// Decrypts `encString` under this envelope strategy using raw key bytes (32 bytes for legacy types `0`/`1`, or 64 bytes for `0`/`1`/`2`).
    public func decrypt(_ encString: EncString, usingRawKey keyBytes: UnsafeRawBufferPointer) throws -> Data {
        guard encString.type == encryptionType else {
            throw CryptoError.invalidEncString
        }

        switch self {
        case .aesCbc256:
            guard keyBytes.count == 32 || keyBytes.count == 64 else {
                throw CryptoError.invalidKeyLength
            }
            let key32 = UnsafeRawBufferPointer(rebasing: keyBytes[..<32])
            return try Self.decryptType0(encString, key32: key32)

        case .aesCbc128HmacSha256:
            guard keyBytes.count == 32 || keyBytes.count == 64 else {
                throw CryptoError.invalidKeyLength
            }
            let key32 = UnsafeRawBufferPointer(rebasing: keyBytes[..<32])
            return try Self.decryptType1(encString, key32: key32)

        case .aesCbc256HmacSha256:
            guard keyBytes.count == 64 else {
                throw CryptoError.invalidKeyLength
            }
            var rawCopy = Data(keyBytes)
            defer { rawCopy.withUnsafeMutableBytes(SecureBytes.erase) }
            let combinedKey = try SymmetricCryptoKey(combined: rawCopy)
            defer { combinedKey.erase() }
            return try SymmetricCrypto.decrypt(encString, using: combinedKey)

        case .rsaOaepSha256, .rsaOaepSha1, .rsaOaepSha256HmacSha256, .rsaOaepSha1HmacSha256:
            throw CryptoError.unsupportedEncStringType(encString.type.rawValue)

        case .coseEncrypt0:
            throw CryptoError.unsupportedEncStringType(EncryptionType.coseEncrypt0_B64.rawValue)
        }
    }

    // MARK: - Asymmetric (RSA-OAEP) Decryption

    /// Decrypts an RSA-OAEP `EncString` (types `3`, `4`, `5`, `6`), verifying HMAC-SHA256
    /// over the ciphertext in constant time for types `5`/`6` when `macKey` is provided.
    public static func decryptRSA(
        _ encString: EncString,
        privateKeyPKCS8: borrowing SecretBox,
        macKey: Data? = nil
    ) throws -> Data {
        try CipherEnvelope(type: encString.type).decryptRSA(
            encString,
            privateKeyPKCS8: privateKeyPKCS8,
            macKey: macKey
        )
    }

    /// Decrypts an RSA-OAEP `EncString` (types `3`, `4`, `5`, `6`), using `macKey`'s 32-byte
    /// authentication key to verify HMAC-SHA256 for types `5`/`6` when provided.
    public static func decryptRSA(
        _ encString: EncString,
        privateKeyPKCS8: borrowing SecretBox,
        macKey: SymmetricCryptoKey?
    ) throws -> Data {
        try CipherEnvelope(type: encString.type).decryptRSA(
            encString,
            privateKeyPKCS8: privateKeyPKCS8,
            macKey: macKey
        )
    }

    public func decryptRSA(
        _ encString: EncString,
        privateKeyPKCS8: borrowing SecretBox,
        macKey: Data? = nil
    ) throws -> Data {
        guard encString.type == encryptionType else {
            throw CryptoError.invalidEncString
        }

        switch self {
        case .rsaOaepSha256, .rsaOaepSha1:
            return try RSACrypto.decrypt(encString, privateKeyPKCS8: privateKeyPKCS8)

        case .rsaOaepSha256HmacSha256, .rsaOaepSha1HmacSha256:
            guard encString.iv == nil,
                  let mac = encString.mac, mac.count == 32,
                  !encString.ciphertext.isEmpty else {
                throw CryptoError.invalidEncString
            }
            if let macKey {
                guard !macKey.isEmpty else {
                    throw CryptoError.invalidKeyLength
                }
                try macKey.withUnsafeBytes { macKeyBuf in
                    try Self.verifyHMAC(
                        key: macKeyBuf,
                        iv: nil,
                        ciphertext: encString.ciphertext,
                        expectedMAC: mac
                    )
                }
            }
            let innerType: EncryptionType = (self == .rsaOaepSha256HmacSha256)
                ? .rsa2048_OaepSha256_B64
                : .rsa2048_OaepSha1_B64
            let inner = EncString(type: innerType, iv: nil, ciphertext: encString.ciphertext, mac: nil)
            return try RSACrypto.decrypt(inner, privateKeyPKCS8: privateKeyPKCS8)

        case .coseEncrypt0:
            throw CryptoError.unsupportedEncStringType(EncryptionType.coseEncrypt0_B64.rawValue)

        case .aesCbc256, .aesCbc128HmacSha256, .aesCbc256HmacSha256:
            throw CryptoError.unsupportedEncStringType(encString.type.rawValue)
        }
    }

    public func decryptRSA(
        _ encString: EncString,
        privateKeyPKCS8: borrowing SecretBox,
        macKey: SymmetricCryptoKey?
    ) throws -> Data {
        guard let macKey else {
            return try decryptRSA(encString, privateKeyPKCS8: privateKeyPKCS8, macKey: Data?.none)
        }
        var macKeyCopy = Data(count: 32)
        defer { macKeyCopy.withUnsafeMutableBytes(SecureBytes.erase) }
        try macKey.withLiveAuthenticationSpan { span in
            guard span.count == 32 else {
                throw CryptoError.invalidKeyLength
            }
            macKeyCopy.withUnsafeMutableBytes { dst in
                for i in 0..<32 {
                    dst[i] = span[unchecked: i]
                }
            }
        }
        return try decryptRSA(encString, privateKeyPKCS8: privateKeyPKCS8, macKey: macKeyCopy)
    }

    // MARK: - Legacy Symmetric Primitives (Types 0 & 1)

    private static func decryptType0(
        _ encString: EncString,
        key32: UnsafeRawBufferPointer
    ) throws -> Data {
        guard let iv = encString.iv, iv.count == kCCBlockSizeAES128,
              encString.mac == nil else {
            throw CryptoError.invalidEncString
        }
        return try encString.ciphertext.withUnsafeBytes { ctBuf in
            try iv.withUnsafeBytes { ivBuf in
                try aesCBCDecrypt(ciphertext: ctBuf, key: key32, iv: ivBuf)
            }
        }
    }

    private static func decryptType1(
        _ encString: EncString,
        key32: UnsafeRawBufferPointer
    ) throws -> Data {
        guard key32.count == 32 else {
            throw CryptoError.invalidKeyLength
        }
        guard let iv = encString.iv, iv.count == kCCBlockSizeAES128,
              let mac = encString.mac, mac.count == 32 else {
            throw CryptoError.invalidEncString
        }

        let encKey16 = UnsafeRawBufferPointer(rebasing: key32[..<16])
        let macKey16 = UnsafeRawBufferPointer(rebasing: key32[16..<32])

        try verifyHMAC(key: macKey16, iv: iv, ciphertext: encString.ciphertext, expectedMAC: mac)

        return try encString.ciphertext.withUnsafeBytes { ctBuf in
            try iv.withUnsafeBytes { ivBuf in
                try aesCBCDecrypt(ciphertext: ctBuf, key: encKey16, iv: ivBuf)
            }
        }
    }

    private static func verifyHMAC(
        key: UnsafeRawBufferPointer,
        iv: Data?,
        ciphertext: Data,
        expectedMAC: Data
    ) throws {
        var hmac = HMAC<SHA256>(key: SymmetricKey(data: key))
        if let iv {
            hmac.update(data: iv)
        }
        hmac.update(data: ciphertext)
        let digest = hmac.finalize()

        let isValid = digest.withUnsafeBytes { computedRaw in
            expectedMAC.withUnsafeBytes { providedRaw in
                SecureBytes.constantTimeEqual(providedRaw, computedRaw)
            }
        }
        guard isValid else {
            throw CryptoError.macMismatch
        }
    }

    private static func aesCBCDecrypt(
        ciphertext: UnsafeRawBufferPointer,
        key: UnsafeRawBufferPointer,
        iv: UnsafeRawBufferPointer
    ) throws -> Data {
        guard (key.count == kCCKeySizeAES128 || key.count == kCCKeySizeAES256),
              iv.count == kCCBlockSizeAES128 else {
            throw CryptoError.invalidKeyLength
        }
        guard !ciphertext.isEmpty, ciphertext.count.isMultiple(of: kCCBlockSizeAES128) else {
            throw CryptoError.decryptionFailed
        }

        var out = Data(count: ciphertext.count + kCCBlockSizeAES128)
        let outCapacity = out.count
        var moved = 0

        let status: CCCryptorStatus = out.withUnsafeMutableBytes { outPtr in
            CCCrypt(
                CCOperation(kCCDecrypt),
                CCAlgorithm(kCCAlgorithmAES),
                CCOptions(kCCOptionPKCS7Padding),
                key.baseAddress, key.count,
                iv.baseAddress,
                ciphertext.baseAddress, ciphertext.count,
                outPtr.baseAddress, outCapacity,
                &moved
            )
        }

        guard status == kCCSuccess else {
            out.withUnsafeMutableBytes(SecureBytes.erase)
            throw CryptoError.decryptionFailed
        }

        if moved < outCapacity {
            out.withUnsafeMutableBytes { outPtr in
                let trailing = UnsafeMutableRawBufferPointer(rebasing: outPtr[moved..<outCapacity])
                SecureBytes.erase(trailing)
            }
        }

        out.removeSubrange(moved..<outCapacity)
        return out
    }
}
