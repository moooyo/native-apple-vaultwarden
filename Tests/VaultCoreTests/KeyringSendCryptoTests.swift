import Foundation
import Testing
import VaultPrimitives
import VaultAutoFillEngine
@testable import VaultCore

@Suite("Streaming File Encryption (AttachmentFileCrypto / Attachments)")
struct KeyringSendCryptoTests {
    @Test("AttachmentFileCrypto streaming encrypt/decrypt round-trip, tamper rejection, rollback, and cancellation")
    func sendFileCryptoStreamingRoundTripAndCancellation() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("VaultCoreSendFileTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let key = try SymmetricCryptoKey.random()
        defer { key.erase() }

        for size in [0, 1, 16, 4097, 150_000] {
            let plaintext = try SecureRandom.bytes(size)
            let inURL = tempDir.appendingPathComponent("in-\(size).bin")
            let encURL = tempDir.appendingPathComponent("enc-\(size).bin")
            let outURL = tempDir.appendingPathComponent("out-\(size).bin")

            try plaintext.write(to: inURL)
            FileManager.default.createFile(atPath: encURL.path, contents: nil)
            FileManager.default.createFile(atPath: outURL.path, contents: nil)

            let inHandle = try FileHandle(forReadingFrom: inURL)
            let encWriteHandle = try FileHandle(forUpdating: encURL)
            let encryptedCount = try AttachmentFileCrypto.writeEncryptedFile(
                from: inHandle,
                to: encWriteHandle,
                using: key,
                maximumBytes: 200_000
            )
            try inHandle.close()
            try encWriteHandle.close()

            let encData = try Data(contentsOf: encURL)
            #expect(encryptedCount == encData.count)
            #expect(encData.first == 2)

            let encReadHandle = try FileHandle(forReadingFrom: encURL)
            let outWriteHandle = try FileHandle(forUpdating: outURL)
            let decryptedCount = try AttachmentFileCrypto.readDecryptedFile(
                from: encReadHandle,
                to: outWriteHandle,
                using: key,
                maximumBytes: 200_000
            )
            try encReadHandle.close()
            try outWriteHandle.close()

            #expect(decryptedCount == size)
            #expect(try Data(contentsOf: outURL) == plaintext)
        }

        // Tampered ciphertext must fail MAC verification before emitting plaintext
        let encURL = tempDir.appendingPathComponent("enc-150000.bin")
        var tampered = try Data(contentsOf: encURL)
        tampered[tampered.count - 1] ^= 0xFF
        let tamperedURL = tempDir.appendingPathComponent("tampered.bin")
        let emptyOutURL = tempDir.appendingPathComponent("empty-out.bin")
        try tampered.write(to: tamperedURL)
        FileManager.default.createFile(atPath: emptyOutURL.path, contents: nil)

        let tamperedRead = try FileHandle(forReadingFrom: tamperedURL)
        let emptyOutWrite = try FileHandle(forUpdating: emptyOutURL)
        defer {
            try? tamperedRead.close()
            try? emptyOutWrite.close()
        }
        #expect(throws: CryptoError.macMismatch) {
            _ = try AttachmentFileCrypto.readDecryptedFile(
                from: tamperedRead,
                to: emptyOutWrite,
                using: key,
                maximumBytes: 200_000
            )
        }
        #expect(try Data(contentsOf: emptyOutURL).isEmpty)

        // Legacy unauthenticated type-0 files are rejected
        let legacyURL = tempDir.appendingPathComponent("legacy0.bin")
        try Data([0] + Array(repeating: UInt8(0xAA), count: 32)).write(to: legacyURL)
        let legacyRead = try FileHandle(forReadingFrom: legacyURL)
        defer { try? legacyRead.close() }
        #expect(throws: CryptoError.unsupportedEncStringType(0)) {
            _ = try AttachmentFileCrypto.readDecryptedFile(
                from: legacyRead,
                to: emptyOutWrite,
                using: key,
                maximumBytes: Int.max
            )
        }

        // Explicit checkCancellation callback halts streaming cleanly and rolls back output
        let cancelIn = try FileHandle(forReadingFrom: tempDir.appendingPathComponent("in-4097.bin"))
        let cancelOutURL = tempDir.appendingPathComponent("cancel-out.bin")
        let sentinel = Data("KEEP:".utf8)
        try sentinel.write(to: cancelOutURL)
        let cancelOut = try FileHandle(forUpdating: cancelOutURL)
        try cancelOut.seekToEnd()
        defer {
            try? cancelIn.close()
            try? cancelOut.close()
        }
        #expect(throws: CancellationError.self) {
            _ = try AttachmentFileCrypto.writeEncryptedFile(
                from: cancelIn,
                to: cancelOut,
                using: key,
                maximumBytes: 200_000,
                checkCancellation: { throw CancellationError() }
            )
        }
        #expect(try Data(contentsOf: cancelOutURL) == sentinel)
    }
}
