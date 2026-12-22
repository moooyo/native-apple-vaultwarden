import CommonCrypto
import CryptoKit
import Foundation
import VaultBase

/// Authenticated Bitwarden binary file streaming (`0x02 || IV(16) || HMAC-SHA256(32) || AES-256-CBC`).
public enum AttachmentFileCrypto {
    private static let chunkSize = 64 * 1024
    private static let fileHeaderSize = 1 + kCCBlockSizeAES128 + 32 // type (1) + IV (16) + MAC (32)

    public static func writeEncryptedFile(
        from input: FileHandle,
        to output: FileHandle,
        using key: SymmetricCryptoKey,
        maximumBytes: Int
    ) throws -> Int {
        guard maximumBytes >= 0 else { throw CocoaError(.fileReadTooLarge) }

        let iv = try SecureRandom.bytes(kCCBlockSizeAES128)
        let (cryptor, initialAuth) = try makeCryptorAndHMAC(op: CCOperation(kCCEncrypt), iv: iv, key: key)
        defer { CCCryptorRelease(cryptor) }
        var authenticator = initialAuth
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

        var outBuf = Data(count: chunkSize + kCCBlockSizeAES128)
        defer { outBuf.withUnsafeMutableBytes(SecureBytes.erase) }

        var totalRead = 0
        while var chunk = try input.read(upToCount: chunkSize), !chunk.isEmpty {
            defer { chunk.withUnsafeMutableBytes(SecureBytes.erase) }
            totalRead += chunk.count
            guard totalRead <= maximumBytes else { throw CocoaError(.fileReadTooLarge) }
            let written = try updateCryptor(cryptor, input: chunk, into: &outBuf, failure: .encryptionFailed)
            if written > 0 {
                let cipher = outBuf.prefix(written)
                authenticator.update(data: cipher)
                try output.write(contentsOf: cipher)
            }
        }

        let finalWritten = try finalizeCryptor(cryptor, into: &outBuf, failure: .encryptionFailed)
        if finalWritten > 0 {
            let cipher = outBuf.prefix(finalWritten)
            authenticator.update(data: cipher)
            try output.write(contentsOf: cipher)
        }

        let endOffset = try output.offset()
        try output.seek(toOffset: startOffset + 1 + UInt64(kCCBlockSizeAES128))
        try output.write(contentsOf: Data(authenticator.finalize()))
        try output.seek(toOffset: endOffset)
        didComplete = true
        return Int(endOffset - startOffset)
    }

    /// Authenticates HMAC-SHA256 over the full ciphertext first, then streams AES-256-CBC plaintext to `output`.
    public static func readDecryptedFile(
        from input: FileHandle,
        to output: FileHandle,
        using key: SymmetricCryptoKey,
        maximumBytes: Int
    ) throws -> Int {
        guard maximumBytes >= 0 else { throw CocoaError(.fileReadTooLarge) }
        let inputStart = try input.offset()
        guard let header = try input.read(upToCount: fileHeaderSize), header.count == fileHeaderSize else {
            throw CryptoError.invalidEncString
        }
        guard header[0] == UInt8(EncryptionType.aesCbc256_HmacSha256_B64.rawValue) else {
            throw CryptoError.unsupportedEncStringType(Int(header[0]))
        }
        let iv = Data(header[1..<(1 + kCCBlockSizeAES128)])
        let expectedMAC = Data(header[(1 + kCCBlockSizeAES128)..<fileHeaderSize])

        let (cryptor, initialAuth) = try makeCryptorAndHMAC(op: CCOperation(kCCDecrypt), iv: iv, key: key)
        defer { CCCryptorRelease(cryptor) }

        // Pass 1: verify HMAC over ciphertext before writing any plaintext.
        let (sumCap, capOverflow) = maximumBytes.addingReportingOverflow(kCCBlockSizeAES128)
        let maxCiphertextBytes = capOverflow ? Int.max : sumCap

        var authenticator = initialAuth
        authenticator.update(data: iv)
        var ciphertextBytes = 0
        while let chunk = try input.read(upToCount: chunkSize), !chunk.isEmpty {
            let (nextBytes, overflow) = ciphertextBytes.addingReportingOverflow(chunk.count)
            guard !overflow, nextBytes <= maxCiphertextBytes else { throw CocoaError(.fileReadTooLarge) }
            ciphertextBytes = nextBytes
            authenticator.update(data: chunk)
        }
        guard ciphertextBytes > 0, ciphertextBytes.isMultiple(of: kCCBlockSizeAES128) else {
            throw CryptoError.decryptionFailed
        }
        let computedMAC = authenticator.finalize()
        let macValid = computedMAC.withUnsafeBytes { c in
            expectedMAC.withUnsafeBytes { e in SecureBytes.constantTimeEqual(e, c) }
        }
        guard macValid else { throw CryptoError.macMismatch }

        // Pass 2: decrypt verified ciphertext to output while re-verifying HMAC and exact byte count
        // so concurrent file modification between Pass 1 and Pass 2 (TOCTOU) cannot commit unverified plaintext.
        try input.seek(toOffset: inputStart + UInt64(fileHeaderSize))
        let outStart = try output.offset()
        var didComplete = false
        defer {
            if !didComplete {
                try? output.truncate(atOffset: outStart)
                try? output.seek(toOffset: outStart)
            }
        }

        var outBuf = Data(count: chunkSize + kCCBlockSizeAES128)
        defer { outBuf.withUnsafeMutableBytes(SecureBytes.erase) }

        var pass2Auth = initialAuth
        pass2Auth.update(data: iv)
        var pass2CiphertextBytes = 0
        var totalWritten = 0
        while let chunk = try input.read(upToCount: chunkSize), !chunk.isEmpty {
            let (nextCipher, overflow) = pass2CiphertextBytes.addingReportingOverflow(chunk.count)
            guard !overflow, nextCipher <= ciphertextBytes else { throw CryptoError.macMismatch }
            pass2CiphertextBytes = nextCipher
            pass2Auth.update(data: chunk)

            let written = try updateCryptor(cryptor, input: chunk, into: &outBuf)
            if written > 0 {
                let (nextWritten, writeOverflow) = totalWritten.addingReportingOverflow(written)
                guard !writeOverflow, nextWritten <= maximumBytes else { throw CocoaError(.fileReadTooLarge) }
                totalWritten = nextWritten
                try output.write(contentsOf: outBuf.prefix(written))
            }
        }
        guard pass2CiphertextBytes == ciphertextBytes else {
            throw CryptoError.macMismatch
        }
        let pass2MAC = pass2Auth.finalize()
        let pass2Valid = pass2MAC.withUnsafeBytes { c in
            expectedMAC.withUnsafeBytes { e in SecureBytes.constantTimeEqual(e, c) }
        }
        guard pass2Valid else { throw CryptoError.macMismatch }

        let finalWritten = try finalizeCryptor(cryptor, into: &outBuf)
        if finalWritten > 0 {
            let (nextWritten, writeOverflow) = totalWritten.addingReportingOverflow(finalWritten)
            guard !writeOverflow, nextWritten <= maximumBytes else { throw CocoaError(.fileReadTooLarge) }
            totalWritten = nextWritten
            try output.write(contentsOf: outBuf.prefix(finalWritten))
        }
        didComplete = true
        return totalWritten
    }

    private static func makeCryptorAndHMAC(
        op: CCOperation,
        iv: Data,
        key: SymmetricCryptoKey
    ) throws -> (CCCryptorRef, HMAC<SHA256>) {
        var cryptor: CCCryptorRef?
        let hmac: HMAC<SHA256> = try key.withLiveCombinedBytes { bytes in
            let enc = UnsafeRawBufferPointer(rebasing: bytes[..<32])
            let mac = UnsafeRawBufferPointer(rebasing: bytes[32...])
            let status: CCCryptorStatus = iv.withUnsafeBytes { ivBuf in
                CCCryptorCreate(
                    op,
                    CCAlgorithm(kCCAlgorithmAES),
                    CCOptions(kCCOptionPKCS7Padding),
                    enc.baseAddress, enc.count,
                    ivBuf.baseAddress,
                    &cryptor
                )
            }
            guard status == kCCSuccess, cryptor != nil else {
                throw op == CCOperation(kCCEncrypt) ? CryptoError.encryptionFailed : CryptoError.decryptionFailed
            }
            return HMAC<SHA256>(key: SymmetricKey(data: mac))
        }
        guard let cryptor else { throw CryptoError.encryptionFailed }
        return (cryptor, hmac)
    }

    private static func updateCryptor(
        _ cryptor: CCCryptorRef,
        input: Data,
        into outBuf: inout Data,
        failure: CryptoError = .decryptionFailed
    ) throws -> Int {
        var written = 0
        let capacity = outBuf.count
        let status: CCCryptorStatus = input.withUnsafeBytes { inPtr in
            outBuf.withUnsafeMutableBytes { outPtr in
                CCCryptorUpdate(cryptor, inPtr.baseAddress, input.count, outPtr.baseAddress, capacity, &written)
            }
        }
        guard status == kCCSuccess else { throw failure }
        return written
    }

    private static func finalizeCryptor(
        _ cryptor: CCCryptorRef,
        into outBuf: inout Data,
        failure: CryptoError = .decryptionFailed
    ) throws -> Int {
        var written = 0
        let capacity = outBuf.count
        let status: CCCryptorStatus = outBuf.withUnsafeMutableBytes { outPtr in
            CCCryptorFinal(cryptor, outPtr.baseAddress, capacity, &written)
        }
        guard status == kCCSuccess else { throw failure }
        return written
    }
}
