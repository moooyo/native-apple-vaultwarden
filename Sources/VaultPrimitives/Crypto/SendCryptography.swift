import CommonCrypto
import CryptoKit
#if canImport(Darwin)
import Darwin
#endif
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
    ///
    /// Reads plaintext directly via POSIX `read(2)` into a single preallocated raw buffer
    /// inside an `autoreleasepool`, erasing the buffer in-place with `SecureBytes.erase` on
    /// every iteration and on exit. This eliminates `NSData` bridging Copy-on-Write traps and
    /// maintains constant O(1) memory across multi-hundred-MiB uploads.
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
        var didComplete = false
        defer {
            if !didComplete {
                try? output.truncate(atOffset: startOffset)
                try? output.seek(toOffset: startOffset)
            }
        }
        var header = Data(capacity: fileHeaderSize)
        header.append(UInt8(EncryptionType.aesCbc256_HmacSha256_B64.rawValue))
        header.append(iv)
        header.append(Data(count: 32))
        try output.write(contentsOf: header)

        let inFD = input.fileDescriptor
        let outFD = output.fileDescriptor

        let inBuffer = UnsafeMutableRawBufferPointer.allocate(
            byteCount: chunkSize,
            alignment: MemoryLayout<UInt64>.alignment
        )
        let outCapacity = chunkSize + kCCBlockSizeAES128
        let outBuffer = UnsafeMutableRawBufferPointer.allocate(
            byteCount: outCapacity,
            alignment: MemoryLayout<UInt64>.alignment
        )
        defer {
            SecureBytes.erase(inBuffer)
            SecureBytes.erase(outBuffer)
            inBuffer.deallocate()
            outBuffer.deallocate()
        }

        guard let inBase = inBuffer.baseAddress, let outBase = outBuffer.baseAddress else {
            throw CryptoError.encryptionFailed
        }

        var totalRead = 0

        while true {
            let shouldBreak: Bool = try autoreleasepool {
                try Task.checkCancellation()
                let bytesRead = try readPOSIXChunk(fd: inFD, into: inBase, maxBytes: chunkSize)
                guard bytesRead > 0 else {
                    return true
                }
                defer {
                    SecureBytes.erase(UnsafeMutableRawBufferPointer(start: inBase, count: bytesRead))
                }

                let (nextTotal, overflow) = totalRead.addingReportingOverflow(bytesRead)
                guard !overflow, nextTotal <= maximumBytes else {
                    throw CocoaError(.fileReadTooLarge)
                }
                totalRead = nextTotal

                var written = 0
                let status = CCCryptorUpdate(
                    cryptor,
                    inBase, bytesRead,
                    outBase, outCapacity,
                    &written
                )
                guard status == kCCSuccess else { throw CryptoError.encryptionFailed }
                if written > 0 {
                    let cipherSlice = UnsafeRawBufferPointer(start: outBase, count: written)
                    authenticator.update(data:cipherSlice)
                    try writeAllPOSIX(fd: outFD, from: cipherSlice)
                }
                return false
            }
            if shouldBreak { break }
        }

        var finalWritten = 0
        let finalStatus = CCCryptorFinal(cryptor, outBase, outCapacity, &finalWritten)
        guard finalStatus == kCCSuccess else { throw CryptoError.encryptionFailed }
        if finalWritten > 0 {
            let finalSlice = UnsafeRawBufferPointer(start: outBase, count: finalWritten)
            authenticator.update(data:finalSlice)
            try writeAllPOSIX(fd: outFD, from: finalSlice)
        }

        let endOffset = try output.offset()
        try output.seek(toOffset: startOffset + 1 + UInt64(kCCBlockSizeAES128))
        try output.write(contentsOf: Data(authenticator.finalize()))
        try output.seek(toOffset: endOffset)
        didComplete = true

        return Int(endOffset - startOffset)
    }

    /// Streams and decrypts a Bitwarden binary file from `input` to `output`.
    /// By default enforces authenticated type-2 files (`0x02 || IV(16) || MAC(32) || ciphertext`,
    /// verifying HMAC-SHA256 over the full stream BEFORE writing any plaintext).
    /// Legacy unauthenticated type-0 files (`0x00 || IV(16) || ciphertext`) are rejected unless
    /// `allowLegacyUnauthenticatedType0` is explicitly set to `true`.
    ///
    /// Uses preallocated raw buffers and POSIX `read(2)`/`write(2)` inside `autoreleasepool`
    /// with explicit in-place `SecureBytes.erase` on every plaintext output chunk and on exit.
    public static func readDecryptedFile(
        from input: FileHandle,
        to output: FileHandle,
        using key: SymmetricCryptoKey,
        maximumBytes: Int,
        allowLegacyUnauthenticatedType0: Bool = false
    ) throws -> Int {
        try readDecryptedFile(
            from: input,
            to: output,
            using: key,
            maximumBytes: maximumBytes,
            allowLegacyUnauthenticatedType0: allowLegacyUnauthenticatedType0,
            beforePass2: nil
        )
    }

    package static func readDecryptedFile(
        from input: FileHandle,
        to output: FileHandle,
        using key: SymmetricCryptoKey,
        maximumBytes: Int,
        allowLegacyUnauthenticatedType0: Bool = false,
        beforePass2: (() throws -> Void)?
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

        let inFD = input.fileDescriptor
        let outFD = output.fileDescriptor

        let inBuffer = UnsafeMutableRawBufferPointer.allocate(
            byteCount: chunkSize,
            alignment: MemoryLayout<UInt64>.alignment
        )
        let outCapacity = chunkSize + kCCBlockSizeAES128
        let outBuffer = UnsafeMutableRawBufferPointer.allocate(
            byteCount: outCapacity,
            alignment: MemoryLayout<UInt64>.alignment
        )
        defer {
            SecureBytes.erase(inBuffer)
            SecureBytes.erase(outBuffer)
            inBuffer.deallocate()
            outBuffer.deallocate()
        }

        guard let inBase = inBuffer.baseAddress, let outBase = outBuffer.baseAddress else {
            throw CryptoError.decryptionFailed
        }

        let iv: Data
        let expectedMAC: Data?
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
            let mac = Data(headerBody[macStart..<headerBody.endIndex])
            expectedMAC = mac
            ciphertextOffset = startOffset + UInt64(fileHeaderSize)

            // Pass 1: Verify HMAC-SHA256 across the entire ciphertext before emitting any plaintext.
            var authenticator = try key.withLiveCombinedBytes { bytes in
                let macBytes = UnsafeRawBufferPointer(rebasing: bytes[32...])
                return HMAC<SHA256>(key: SymmetricKey(data: macBytes))
            }
            authenticator.update(data: iv)

            while true {
                let shouldBreak: Bool = try autoreleasepool {
                    try Task.checkCancellation()
                    let bytesRead = try readPOSIXChunk(fd: inFD, into: inBase, maxBytes: chunkSize)
                    guard bytesRead > 0 else {
                        return true
                    }
                    let (nextLength, lengthOverflow) = ciphertextLength.addingReportingOverflow(bytesRead)
                    guard !lengthOverflow, nextLength <= maxCiphertextBytes else {
                        throw CocoaError(.fileReadTooLarge)
                    }
                    ciphertextLength = nextLength
                    authenticator.update(data:UnsafeRawBufferPointer(start: inBase, count: bytesRead))
                    return false
                }
                if shouldBreak { break }
            }

            guard ciphertextLength > 0, ciphertextLength.isMultiple(of: kCCBlockSizeAES128) else {
                throw CryptoError.decryptionFailed
            }

            let computedMAC = authenticator.finalize()
            let macValid: Bool = computedMAC.withUnsafeBytes { computedPtr in
                mac.withUnsafeBytes { expectedPtr in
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
            expectedMAC = nil
            ciphertextOffset = startOffset + UInt64(legacyFileHeaderSize)

            // Validate ciphertext length and block alignment before emitting plaintext.
            while true {
                let shouldBreak: Bool = try autoreleasepool {
                    try Task.checkCancellation()
                    let bytesRead = try readPOSIXChunk(fd: inFD, into: inBase, maxBytes: chunkSize)
                    guard bytesRead > 0 else {
                        return true
                    }
                    let (nextLength, lengthOverflow) = ciphertextLength.addingReportingOverflow(bytesRead)
                    guard !lengthOverflow, nextLength <= maxCiphertextBytes else {
                        throw CocoaError(.fileReadTooLarge)
                    }
                    ciphertextLength = nextLength
                    return false
                }
                if shouldBreak { break }
            }

            guard ciphertextLength > 0, ciphertextLength.isMultiple(of: kCCBlockSizeAES128) else {
                throw CryptoError.decryptionFailed
            }
        } else {
            throw CryptoError.unsupportedEncStringType(Int(typeByte))
        }

        // Pass 2: Seek back to ciphertext start, stream AES-256-CBC decryption, and recompute
        // HMAC-SHA256 over the exact Pass-2 ciphertext chunks to close Pass-1 -> Pass-2 TOCTOU.
        try beforePass2?()
        try input.seek(toOffset: ciphertextOffset)

        var cryptor: CCCryptorRef?
        var pass2Authenticator: HMAC<SHA256>?
        let createStatus: CCCryptorStatus = try key.withLiveCombinedBytes { bytes in
            let encBytes = UnsafeRawBufferPointer(rebasing: bytes[..<32])
            if expectedMAC != nil {
                let macBytes = UnsafeRawBufferPointer(rebasing: bytes[32...])
                pass2Authenticator = HMAC<SHA256>(key: SymmetricKey(data: macBytes))
            }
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
        pass2Authenticator?.update(data: iv)

        var remaining = ciphertextLength
        var totalWritten = 0
        var didCompleteFinalization = false
        defer {
            if !didCompleteFinalization {
                try? output.truncate(atOffset: outputStartOffset)
                try? output.seek(toOffset: outputStartOffset)
            }
        }

        while remaining > 0 {
            try autoreleasepool {
                try Task.checkCancellation()
                let toRead = min(chunkSize, remaining)
                let bytesRead = try readPOSIXChunk(fd: inFD, into: inBase, maxBytes: toRead)
                guard bytesRead > 0 else {
                    throw CryptoError.decryptionFailed
                }
                remaining -= bytesRead
                pass2Authenticator?.update(data: UnsafeRawBufferPointer(start: inBase, count: bytesRead))

                var written = 0
                let status = CCCryptorUpdate(
                    cryptor,
                    inBase, bytesRead,
                    outBase, outCapacity,
                    &written
                )
                guard status == kCCSuccess else { throw CryptoError.decryptionFailed }
                if written > 0 {
                    defer {
                        SecureBytes.erase(UnsafeMutableRawBufferPointer(start: outBase, count: written))
                    }
                    let (nextWritten, writeOverflow) = totalWritten.addingReportingOverflow(written)
                    guard !writeOverflow, nextWritten <= maximumBytes else {
                        throw CocoaError(.fileReadTooLarge)
                    }
                    totalWritten = nextWritten
                    try writeAllPOSIX(fd: outFD, from: UnsafeRawBufferPointer(start: outBase, count: written))
                }
            }
        }

        if let expectedMAC, let pass2Authenticator {
            let pass2MAC = pass2Authenticator.finalize()
            let pass2Valid: Bool = pass2MAC.withUnsafeBytes { computedPtr in
                expectedMAC.withUnsafeBytes { expectedPtr in
                    SecureBytes.constantTimeEqual(computedPtr, expectedPtr)
                }
            }
            guard pass2Valid else {
                throw CryptoError.macMismatch
            }
        }

        var finalWritten = 0
        let finalStatus = CCCryptorFinal(cryptor, outBase, outCapacity, &finalWritten)
        guard finalStatus == kCCSuccess else { throw CryptoError.decryptionFailed }
        if finalWritten > 0 {
            defer {
                SecureBytes.erase(UnsafeMutableRawBufferPointer(start: outBase, count: finalWritten))
            }
            let (nextWritten, writeOverflow) = totalWritten.addingReportingOverflow(finalWritten)
            guard !writeOverflow, nextWritten <= maximumBytes else {
                throw CocoaError(.fileReadTooLarge)
            }
            totalWritten = nextWritten
            try writeAllPOSIX(fd: outFD, from: UnsafeRawBufferPointer(start: outBase, count: finalWritten))
        }
        didCompleteFinalization = true

        return totalWritten
    }

    // MARK: - POSIX Streaming Helpers

    private static func readPOSIXChunk(
        fd: Int32,
        into base: UnsafeMutableRawPointer,
        maxBytes: Int
    ) throws -> Int {
        while true {
            let n = Darwin.read(fd, base, maxBytes)
            if n < 0 {
                if errno == EINTR { continue }
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
            return n
        }
    }

    private static func writeAllPOSIX(
        fd: Int32,
        from buffer: UnsafeRawBufferPointer
    ) throws {
        guard let base = buffer.baseAddress, !buffer.isEmpty else { return }
        var offset = 0
        while offset < buffer.count {
            let written = Darwin.write(fd, base.advanced(by: offset), buffer.count - offset)
            if written < 0 {
                if errno == EINTR { continue }
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
            guard written > 0 else {
                throw CocoaError(.fileWriteUnknown)
            }
            offset += written
        }
    }
}
