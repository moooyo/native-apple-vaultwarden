import CommonCrypto
import CryptoKit
#if canImport(Darwin)
import Darwin
#endif
import Foundation
import VaultPrimitives

/// Authenticated Bitwarden binary file streaming (`0x02 || IV(16) || HMAC-SHA256(32) || AES-256-CBC`).
///
/// Lives in `VaultCore` so `VaultPrimitives` remains strictly zero-I/O. Accepts an explicit
/// `checkCancellation` closure so callers executing on `NonCooperativeWorkerPool` observe real
/// task cancellation across GCD threads.
public enum AttachmentFileCrypto {
    private static let chunkSize = 64 * 1024
    private static let fileHeaderSize = 1 + kCCBlockSizeAES128 + 32 // type (1) + IV (16) + MAC (32)

    /// Streams `input` into `output` using Bitwarden's authenticated type-2 binary file format.
    public static func writeEncryptedFile(
        from input: FileHandle,
        to output: FileHandle,
        using key: SymmetricCryptoKey,
        maximumBytes: Int,
        checkCancellation: () throws -> Void = { try Task.checkCancellation() }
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
                try checkCancellation()
                let bytesRead = try readPOSIXChunk(fd: inFD, into: inBase, maxBytes: chunkSize)
                guard bytesRead > 0 else { return true }
                defer {
                    SecureBytes.erase(UnsafeMutableRawBufferPointer(start: inBase, count: bytesRead))
                }

                let (nextTotal, overflow) = totalRead.addingReportingOverflow(bytesRead)
                guard !overflow, nextTotal <= maximumBytes else {
                    throw CocoaError(.fileReadTooLarge)
                }
                totalRead = nextTotal

                var written = 0
                let status = CCCryptorUpdate(cryptor, inBase, bytesRead, outBase, outCapacity, &written)
                guard status == kCCSuccess else { throw CryptoError.encryptionFailed }
                if written > 0 {
                    let cipherSlice = UnsafeRawBufferPointer(start: outBase, count: written)
                    authenticator.update(data: cipherSlice)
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
            authenticator.update(data: finalSlice)
            try writeAllPOSIX(fd: outFD, from: finalSlice)
        }

        let endOffset = try output.offset()
        try output.seek(toOffset: startOffset + 1 + UInt64(kCCBlockSizeAES128))
        try output.write(contentsOf: Data(authenticator.finalize()))
        try output.seek(toOffset: endOffset)
        didComplete = true

        return Int(endOffset - startOffset)
    }

    /// Streams and decrypts an authenticated Bitwarden type-2 binary file from `input` to `output`,
    /// verifying HMAC-SHA256 over the full ciphertext before writing any plaintext.
    public static func readDecryptedFile(
        from input: FileHandle,
        to output: FileHandle,
        using key: SymmetricCryptoKey,
        maximumBytes: Int,
        checkCancellation: () throws -> Void = { try Task.checkCancellation() }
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
        guard typeByte == UInt8(EncryptionType.aesCbc256_HmacSha256_B64.rawValue) else {
            throw CryptoError.unsupportedEncStringType(Int(typeByte))
        }

        let remainingHeaderSize = fileHeaderSize - 1
        guard let headerBody = try input.read(upToCount: remainingHeaderSize),
              headerBody.count == remainingHeaderSize else {
            throw CryptoError.invalidEncString
        }

        let ivStart = headerBody.startIndex
        let macStart = headerBody.index(ivStart, offsetBy: kCCBlockSizeAES128)
        let iv = Data(headerBody[ivStart..<macStart])
        let expectedMAC = Data(headerBody[macStart..<headerBody.endIndex])
        let ciphertextOffset = startOffset + UInt64(fileHeaderSize)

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

        // Verify HMAC-SHA256 across the full ciphertext before emitting any plaintext.
        var authenticator = try key.withLiveCombinedBytes { bytes in
            let macBytes = UnsafeRawBufferPointer(rebasing: bytes[32...])
            return HMAC<SHA256>(key: SymmetricKey(data: macBytes))
        }
        authenticator.update(data: iv)

        var ciphertextLength = 0
        while true {
            let shouldBreak: Bool = try autoreleasepool {
                try checkCancellation()
                let bytesRead = try readPOSIXChunk(fd: inFD, into: inBase, maxBytes: chunkSize)
                guard bytesRead > 0 else { return true }
                let (nextLength, lengthOverflow) = ciphertextLength.addingReportingOverflow(bytesRead)
                guard !lengthOverflow, nextLength <= maxCiphertextBytes else {
                    throw CocoaError(.fileReadTooLarge)
                }
                ciphertextLength = nextLength
                authenticator.update(data: UnsafeRawBufferPointer(start: inBase, count: bytesRead))
                return false
            }
            if shouldBreak { break }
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

        // Seek back to ciphertext start and stream AES-256-CBC decryption while recomputing
        // Pass-2 HMAC-SHA256 over the exact decrypted ciphertext chunks to close any Pass-1->Pass-2 TOCTOU window.
        try input.seek(toOffset: ciphertextOffset)

        var pass2Authenticator = try key.withLiveCombinedBytes { bytes in
            let macBytes = UnsafeRawBufferPointer(rebasing: bytes[32...])
            return HMAC<SHA256>(key: SymmetricKey(data: macBytes))
        }
        pass2Authenticator.update(data: iv)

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
        defer {
            if !didCompleteFinalization {
                try? output.truncate(atOffset: outputStartOffset)
                try? output.seek(toOffset: outputStartOffset)
            }
        }

        while remaining > 0 {
            try autoreleasepool {
                try checkCancellation()
                let toRead = min(chunkSize, remaining)
                let bytesRead = try readPOSIXChunk(fd: inFD, into: inBase, maxBytes: toRead)
                guard bytesRead > 0 else { throw CryptoError.decryptionFailed }
                remaining -= bytesRead
                pass2Authenticator.update(data: UnsafeRawBufferPointer(start: inBase, count: bytesRead))

                var written = 0
                let status = CCCryptorUpdate(cryptor, inBase, bytesRead, outBase, outCapacity, &written)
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

        // Verify Pass-2 HMAC over the exact bytes decrypted into `output` before committing.
        let pass2MAC = pass2Authenticator.finalize()
        let pass2Valid: Bool = pass2MAC.withUnsafeBytes { computedPtr in
            expectedMAC.withUnsafeBytes { expectedPtr in
                SecureBytes.constantTimeEqual(computedPtr, expectedPtr)
            }
        }
        guard pass2Valid else {
            throw CryptoError.macMismatch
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
