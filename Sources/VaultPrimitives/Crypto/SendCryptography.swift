import CommonCrypto
import CryptoKit
import Foundation

public enum SendCryptography {
    private static let chunkSize = 64 * 1024
    private static let legacyFileHeaderSize = 1 + kCCBlockSizeAES128      // type (1) + IV (16)
    private static let fileHeaderSize = 1 + kCCBlockSizeAES128 + 32       // type (1) + IV (16) + MAC (32)

    /// Derives a 64-byte Bitwarden Send content key via HKDF-SHA256 from a 16-byte Send secret.
    public static func contentKey(secret: Data) throws -> SymmetricCryptoKey {
        guard secret.count == 16 else { throw CryptoError.invalidKeyLength }
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: secret),
            salt: Data("bitwarden-send".utf8),
            info: Data("send".utf8),
            outputByteCount: 64
        )
        var box = SecretBox(count: 64)
        derived.withUnsafeBytes { source in
            box.withUnsafeMutableBytes { destination in
                destination.copyMemory(from: source)
            }
        }
        return try SymmetricCryptoKey(combined: box)
    }

    /// Computes Bitwarden's Send password verifier:
    /// `base64(PBKDF2-HMAC-SHA256(password, salt = secret, iterations = 100_000, length = 32))`.
    public static func passwordVerifier(_ password: String, secret: Data) throws -> String {
        guard secret.count == 16 else { throw CryptoError.invalidKeyLength }
        var passwordBytes = Array(password.utf8)
        defer { passwordBytes.withUnsafeMutableBytes(SecureBytes.erase) }

        var verifier = SecretBox(count: 32)
        try passwordBytes.withUnsafeBytes { pwBuf in
            try secret.withUnsafeBytes { saltBuf in
                try PBKDF2.deriveSHA256(
                    password: pwBuf,
                    salt: saltBuf,
                    iterations: 100_000,
                    into: &verifier
                )
            }
        }
        return verifier.withUnsafeBytes { EncString.encodeBase64String($0) }
    }

    /// Streams `input` into `output` using Bitwarden's binary type-2 format:
    /// `[0x02] || IV (16) || HMAC-SHA256(IV || ciphertext) (32) || AES-256-CBC-PKCS7(plaintext)`.
    /// Uses key byte closures directly without copying key material to `Data`.
    public static func writeEncryptedFile(
        from input: FileHandle,
        to output: FileHandle,
        using key: SymmetricCryptoKey,
        maximumBytes: Int
    ) throws -> Int {
        guard maximumBytes >= 0 else { throw CocoaError(.fileReadTooLarge) }

        let iv = try SecureRandom.bytes(kCCBlockSizeAES128)
        var cryptor: CCCryptorRef?
        var authenticator: HMAC<SHA256> = try key.withLiveCombinedBytes { bytes in
            let encBytes = UnsafeRawBufferPointer(rebasing: bytes[..<32])
            let macBytes = UnsafeRawBufferPointer(rebasing: bytes[32...])
            let createStatus: CCCryptorStatus = iv.withUnsafeBytes { ivBytes in
                CCCryptorCreate(
                    CCOperation(kCCEncrypt),
                    CCAlgorithm(kCCAlgorithmAES),
                    CCOptions(kCCOptionPKCS7Padding),
                    encBytes.baseAddress, encBytes.count,
                    ivBytes.baseAddress,
                    &cryptor
                )
            }
            guard createStatus == kCCSuccess, cryptor != nil else {
                throw CryptoError.encryptionFailed
            }
            return HMAC<SHA256>(key: SymmetricKey(data: macBytes))
        }
        guard let cryptor else {
            throw CryptoError.encryptionFailed
        }
        defer { CCCryptorRelease(cryptor) }
        authenticator.update(data: iv)

        let startOffset = try output.offset()
        var header = Data(capacity: fileHeaderSize)
        header.append(UInt8(EncryptionType.aesCbc256_HmacSha256_B64.rawValue))
        header.append(iv)
        header.append(Data(count: 32))
        try output.write(contentsOf: header)

        var totalRead = 0
        var outBuffer = Data(count: chunkSize + kCCBlockSizeAES128)

        while true {
            try Task.checkCancellation()
            guard var chunk = try input.read(upToCount: chunkSize), !chunk.isEmpty else {
                break
            }
            defer { chunk.withUnsafeMutableBytes(SecureBytes.erase) }
            totalRead += chunk.count
            guard totalRead <= maximumBytes else { throw CocoaError(.fileReadTooLarge) }

            let requiredCapacity = chunk.count + kCCBlockSizeAES128
            if outBuffer.count < requiredCapacity {
                outBuffer.count = requiredCapacity
            }

            var written = 0
            let status: CCCryptorStatus = outBuffer.withUnsafeMutableBytes { target in
                chunk.withUnsafeBytes { source in
                    CCCryptorUpdate(
                        cryptor,
                        source.baseAddress, source.count,
                        target.baseAddress, requiredCapacity,
                        &written
                    )
                }
            }
            guard status == kCCSuccess else { throw CryptoError.encryptionFailed }
            if written > 0 {
                let slice = outBuffer.prefix(written)
                authenticator.update(data: slice)
                try output.write(contentsOf: slice)
            }
        }

        var finalBlock = Data(count: kCCBlockSizeAES128)
        var finalWritten = 0
        let finalStatus: CCCryptorStatus = finalBlock.withUnsafeMutableBytes { target in
            CCCryptorFinal(cryptor, target.baseAddress, target.count, &finalWritten)
        }
        guard finalStatus == kCCSuccess else { throw CryptoError.encryptionFailed }
        if finalWritten > 0 {
            let slice = finalBlock.prefix(finalWritten)
            authenticator.update(data: slice)
            try output.write(contentsOf: slice)
        }

        let endOffset = try output.offset()
        try output.seek(toOffset: startOffset + 1 + UInt64(kCCBlockSizeAES128))
        try output.write(contentsOf: Data(authenticator.finalize()))
        try output.seek(toOffset: endOffset)

        return Int(endOffset - startOffset)
    }

    /// Streams and decrypts a Bitwarden binary file from `input` to `output`.
    /// By default enforces authenticated type-2 files (`0x02 || IV(16) || MAC(32) || ciphertext`,
    /// verifying HMAC-SHA256 over the full stream BEFORE writing any plaintext).
    /// Legacy unauthenticated type-0 files (`0x00 || IV(16) || ciphertext`) are rejected unless
    /// `allowLegacyUnauthenticatedType0` is explicitly set to `true`.
    /// Uses key byte closures directly without copying key material to `Data`.
    public static func readDecryptedFile(
        from input: FileHandle,
        to output: FileHandle,
        using key: SymmetricCryptoKey,
        maximumBytes: Int,
        allowLegacyUnauthenticatedType0: Bool = false
    ) throws -> Int {
        guard maximumBytes >= 0 else { throw CocoaError(.fileReadTooLarge) }

        let (sumMaxCiphertext, maxOverflow) = maximumBytes.addingReportingOverflow(kCCBlockSizeAES128)
        let maxCiphertextBytes = maxOverflow ? Int.max : sumMaxCiphertext

        let startOffset = try input.offset()
        let outputStartOffset = try output.offset()
        guard let typeData = try input.read(upToCount: 1), typeData.count == 1 else {
            throw CryptoError.invalidEncString
        }
        let typeByte = typeData[typeData.startIndex]

        let iv: Data
        let ciphertextOffset: UInt64
        var ciphertextLength = 0

        if typeByte == UInt8(EncryptionType.aesCbc256_HmacSha256_B64.rawValue) {
            let remainingHeaderSize = fileHeaderSize - 1
            guard let headerBody = try input.read(upToCount: remainingHeaderSize),
                  headerBody.count == remainingHeaderSize else {
                throw CryptoError.invalidEncString
            }

            let ivStart = headerBody.startIndex
            let macStart = headerBody.index(ivStart, offsetBy: kCCBlockSizeAES128)
            iv = Data(headerBody[ivStart..<macStart])
            let expectedMAC = Data(headerBody[macStart..<headerBody.endIndex])
            ciphertextOffset = startOffset + UInt64(fileHeaderSize)

            // Pass 1: Verify HMAC-SHA256 across the entire ciphertext before emitting any plaintext.
            var authenticator = try key.withLiveCombinedBytes { bytes in
                let macBytes = UnsafeRawBufferPointer(rebasing: bytes[32...])
                return HMAC<SHA256>(key: SymmetricKey(data: macBytes))
            }
            authenticator.update(data: iv)

            while true {
                try Task.checkCancellation()
                guard let chunk = try input.read(upToCount: chunkSize), !chunk.isEmpty else {
                    break
                }
                let (nextLength, lengthOverflow) = ciphertextLength.addingReportingOverflow(chunk.count)
                guard !lengthOverflow, nextLength <= maxCiphertextBytes else {
                    throw CocoaError(.fileReadTooLarge)
                }
                ciphertextLength = nextLength
                authenticator.update(data: chunk)
            }

            guard ciphertextLength > 0, ciphertextLength.isMultiple(of: kCCBlockSizeAES128) else {
                throw CryptoError.decryptionFailed
            }

            let computedMAC = authenticator.finalize()
            let macValid: Bool = computedMAC.withUnsafeBytes { computedPtr in
                expectedMAC.withUnsafeBytes { expectedPtr in
                    SecureBytes.constantTimeEqual(computedPtr, expectedPtr)
                }
            }
            guard macValid else {
                throw CryptoError.macMismatch
            }
        } else if typeByte == UInt8(EncryptionType.aesCbc256_B64.rawValue) {
            guard allowLegacyUnauthenticatedType0 else {
                throw CryptoError.unsupportedEncStringType(Int(typeByte))
            }
            // Legacy Bitwarden binary attachment format: 0x00 || IV(16) || ciphertext (no MAC).
            guard let ivData = try input.read(upToCount: kCCBlockSizeAES128),
                  ivData.count == kCCBlockSizeAES128 else {
                throw CryptoError.invalidEncString
            }
            iv = ivData
            ciphertextOffset = startOffset + UInt64(legacyFileHeaderSize)

            // Validate ciphertext length and block alignment before emitting plaintext.
            while true {
                try Task.checkCancellation()
                guard let chunk = try input.read(upToCount: chunkSize), !chunk.isEmpty else {
                    break
                }
                let (nextLength, lengthOverflow) = ciphertextLength.addingReportingOverflow(chunk.count)
                guard !lengthOverflow, nextLength <= maxCiphertextBytes else {
                    throw CocoaError(.fileReadTooLarge)
                }
                ciphertextLength = nextLength
            }

            guard ciphertextLength > 0, ciphertextLength.isMultiple(of: kCCBlockSizeAES128) else {
                throw CryptoError.decryptionFailed
            }
        } else {
            throw CryptoError.unsupportedEncStringType(Int(typeByte))
        }

        // Pass 2: Seek back to ciphertext start and stream AES-256-CBC decryption.
        try input.seek(toOffset: ciphertextOffset)

        var cryptor: CCCryptorRef?
        let createStatus: CCCryptorStatus = try key.withLiveCombinedBytes { bytes in
            let encBytes = UnsafeRawBufferPointer(rebasing: bytes[..<32])
            return iv.withUnsafeBytes { ivBytes in
                CCCryptorCreate(
                    CCOperation(kCCDecrypt),
                    CCAlgorithm(kCCAlgorithmAES),
                    CCOptions(kCCOptionPKCS7Padding),
                    encBytes.baseAddress, encBytes.count,
                    ivBytes.baseAddress,
                    &cryptor
                )
            }
        }
        guard createStatus == kCCSuccess, let cryptor else {
            throw CryptoError.decryptionFailed
        }
        defer { CCCryptorRelease(cryptor) }

        var remaining = ciphertextLength
        var totalWritten = 0
        var didCompleteFinalization = false
        var outBuffer = Data(count: chunkSize + kCCBlockSizeAES128)
        defer {
            outBuffer.withUnsafeMutableBytes(SecureBytes.erase)
            if !didCompleteFinalization {
                try? output.truncate(atOffset: outputStartOffset)
                try? output.seek(toOffset: outputStartOffset)
            }
        }

        while remaining > 0 {
            try Task.checkCancellation()
            let toRead = min(chunkSize, remaining)
            guard let chunk = try input.read(upToCount: toRead), !chunk.isEmpty else {
                throw CryptoError.decryptionFailed
            }
            remaining -= chunk.count

            let requiredCapacity = chunk.count + kCCBlockSizeAES128
            if outBuffer.count < requiredCapacity {
                outBuffer.count = requiredCapacity
            }

            var written = 0
            let status: CCCryptorStatus = outBuffer.withUnsafeMutableBytes { target in
                chunk.withUnsafeBytes { source in
                    CCCryptorUpdate(
                        cryptor,
                        source.baseAddress, source.count,
                        target.baseAddress, requiredCapacity,
                        &written
                    )
                }
            }
            guard status == kCCSuccess else { throw CryptoError.decryptionFailed }
            if written > 0 {
                totalWritten += written
                guard totalWritten <= maximumBytes else { throw CocoaError(.fileReadTooLarge) }
                try output.write(contentsOf: outBuffer.prefix(written))
            }
        }

        var finalBlock = Data(count: kCCBlockSizeAES128)
        defer { finalBlock.withUnsafeMutableBytes(SecureBytes.erase) }
        var finalWritten = 0
        let finalStatus: CCCryptorStatus = finalBlock.withUnsafeMutableBytes { target in
            CCCryptorFinal(cryptor, target.baseAddress, target.count, &finalWritten)
        }
        guard finalStatus == kCCSuccess else { throw CryptoError.decryptionFailed }
        if finalWritten > 0 {
            totalWritten += finalWritten
            guard totalWritten <= maximumBytes else { throw CocoaError(.fileReadTooLarge) }
            try output.write(contentsOf: finalBlock.prefix(finalWritten))
        }
        didCompleteFinalization = true

        return totalWritten
    }
}
