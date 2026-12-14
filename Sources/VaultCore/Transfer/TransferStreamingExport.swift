import Foundation
import VaultPrimitives

/// Bounded chunking constants for reduced-residency vault exports.
public enum TransferExportLimits {
    /// Maximum number of personal ciphers decrypted in memory at once during streaming export.
    public static let defaultChunkSize: Int = 64

    /// Maximum plaintext JSON size accepted by `PasswordProtectedExport.encrypt` (24 MiB).
    static let maxEncryptedExportPlaintextBytes: Int = TransferLimits.maxPayloadBytes / 4 * 3
}

/// Pre-decryption classification allowing exports to skip trashed or format-unsupported rows
/// without materializing their decrypted secrets in memory.
public enum TransferExportRowClassification: Sendable, Equatable {
    case include
    case excludedTrash
    case excludedUnsupportedType(attachmentCount: Int)
}

/// Redacted summary metadata produced by a staged streaming export.
public struct TransferExportMetadata: Sendable, Equatable {
    public let suggestedFileExtension: String
    public let isEncrypted: Bool
    public let excludedAttachmentsCount: Int
    public let excludedTrashCount: Int
    public let excludedUnsupportedTypesCount: Int
    public let byteCount: Int

    public init(
        suggestedFileExtension: String,
        isEncrypted: Bool,
        excludedAttachmentsCount: Int,
        excludedTrashCount: Int,
        excludedUnsupportedTypesCount: Int,
        byteCount: Int
    ) {
        self.suggestedFileExtension = suggestedFileExtension
        self.isEncrypted = isEncrypted
        self.excludedAttachmentsCount = excludedAttachmentsCount
        self.excludedTrashCount = excludedTrashCount
        self.excludedUnsupportedTypesCount = excludedUnsupportedTypesCount
        self.byteCount = byteCount
    }
}

/// Private temporary export file staged with restrictive permissions (`0600`) until published
/// atomically to its final destination or securely cleaned up.
public struct StagedTransferExportFile: Sendable {
    public let fileURL: URL
    public let metadata: TransferExportMetadata

    public init(fileURL: URL, metadata: TransferExportMetadata) {
        self.fileURL = fileURL
        self.metadata = metadata
    }

    /// Atomically publishes the completed export to `destinationURL`.
    public func publish(to destinationURL: URL) throws {
        let fm = FileManager.default
        let parent = destinationURL.deletingLastPathComponent()
        if !fm.fileExists(atPath: parent.path) {
            try fm.createDirectory(at: parent, withIntermediateDirectories: true)
        }
        if fm.fileExists(atPath: destinationURL.path) {
            _ = try fm.replaceItemAt(destinationURL, withItemAt: fileURL)
        } else {
            try fm.moveItem(at: fileURL, to: destinationURL)
        }
    }

    /// Best-effort zero-overwrites and unlinks the staged temporary file if it still exists.
    public func cleanup() {
        Self.secureDelete(at: fileURL)
    }

    static func secureDelete(at url: URL) {
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path) else { return }
        if let attrs = try? fm.attributesOfItem(atPath: url.path),
           let fileSize = (attrs[.size] as? NSNumber)?.intValue,
           fileSize > 0,
           let handle = try? FileHandle(forWritingTo: url) {
            let chunkSize = min(fileSize, 64 * 1_024)
            let zeros = Data(count: chunkSize)
            var remaining = fileSize
            _ = try? handle.seek(toOffset: 0)
            while remaining > 0 {
                let toWrite = min(remaining, chunkSize)
                if toWrite == chunkSize {
                    try? handle.write(contentsOf: zeros)
                } else {
                    try? handle.write(contentsOf: Data(count: toWrite))
                }
                remaining -= toWrite
            }
            try? handle.synchronize()
            try? handle.close()
        }
        try? fm.removeItem(at: url)
    }
}

/// Chunked, bounded-residency exporter supporting all `TransferExportFormat` variants.
///
/// Key properties:
/// - Decrypts at most `chunkSize` (default 64) ciphers at a time instead of materializing an
///   unbounded full-vault `[PlaintextCipher]` array in memory.
/// - Skips trashed rows and (for CSV) unsupported cipher types before decryption when classified.
/// - Checks cooperative cancellation and unlock status before every chunk.
/// - Enforces payload byte limits incrementally while streaming, failing fast on oversized vaults.
/// - Zeroes partial plaintext buffers on error, lock, cancellation, or after encrypting.
public enum TransferStreamingExporter {
    public static func exportChunked<Row: Sendable>(
        rows: [Row],
        folders: [PlaintextFolder],
        format: TransferExportFormat,
        password: String? = nil,
        kdf: KdfParameters = .pbkdf2(iterations: KDF.recommendedPBKDF2Iterations),
        chunkSize: Int = TransferExportLimits.defaultChunkSize,
        protectCSVFormulas: Bool = false,
        classifyRow: (Row) -> TransferExportRowClassification = { _ in .include },
        checkActive: @Sendable () async throws -> Void = { try Task.checkCancellation() },
        decryptChunk: @Sendable ([Row]) async throws -> [PlaintextCipher],
        runCrypto: @Sendable (@escaping @Sendable () throws -> Data) async throws -> Data = { try $0() }
    ) async throws -> TransferExportPayload {
        try await checkActive()

        let validatedPassword: String?
        if format == .bitwardenEncryptedJSON {
            guard let password,
                  !password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw TransferError.passwordRequired
            }
            validatedPassword = password
        } else {
            validatedPassword = nil
        }

        let maxBytes: Int = (format == .bitwardenEncryptedJSON)
            ? TransferExportLimits.maxEncryptedExportPlaintextBytes
            : TransferLimits.maxPayloadBytes

        var buffer = Data()
        var completedNormally = false
        defer {
            if !completedNormally || format == .bitwardenEncryptedJSON {
                buffer.withUnsafeMutableBytes(SecureBytes.erase)
            }
        }

        let stats = try await streamFormattedBytes(
            rows: rows,
            folders: folders,
            format: format,
            chunkSize: chunkSize,
            maxBytes: maxBytes,
            protectCSVFormulas: protectCSVFormulas,
            classifyRow: classifyRow,
            checkActive: checkActive,
            decryptChunk: decryptChunk,
            writeBytes: { chunk in
                guard buffer.count + chunk.count <= maxBytes else {
                    throw TransferError.fileTooLarge
                }
                buffer.append(chunk)
            }
        )

        try await checkActive()

        switch format {
        case .bitwardenJSON:
            completedNormally = true
            return TransferExportPayload(
                data: buffer,
                suggestedFileExtension: "json",
                isEncrypted: false,
                excludedAttachmentsCount: stats.excludedAttachmentsCount,
                excludedTrashCount: stats.excludedTrashCount,
                excludedUnsupportedTypesCount: stats.excludedUnsupportedTypesCount
            )

        case .bitwardenCSV:
            completedNormally = true
            return TransferExportPayload(
                data: buffer,
                suggestedFileExtension: "csv",
                isEncrypted: false,
                excludedAttachmentsCount: stats.excludedAttachmentsCount,
                excludedTrashCount: stats.excludedTrashCount,
                excludedUnsupportedTypesCount: stats.excludedUnsupportedTypesCount
            )

        case .bitwardenEncryptedJSON:
            let exportPassword = validatedPassword ?? ""
            let plaintextSnapshot = buffer
            let encryptedData: Data
            do {
                encryptedData = try await runCrypto {
                    var mutablePlaintext = plaintextSnapshot
                    defer { mutablePlaintext.withUnsafeMutableBytes(SecureBytes.erase) }
                    do {
                        return try PasswordProtectedExport.encrypt(
                            mutablePlaintext,
                            password: exportPassword,
                            kdf: kdf
                        )
                    } catch let error as PasswordProtectedExportError {
                        throw BitwardenJSONTransfer.mapPasswordProtectedExportError(error)
                    } catch {
                        throw TransferError.invalidFormat(
                            "Failed to encrypt Bitwarden JSON export: \(error.localizedDescription)"
                        )
                    }
                }
            } catch {
                throw error
            }

            try await checkActive()
            completedNormally = true
            return TransferExportPayload(
                data: encryptedData,
                suggestedFileExtension: "json",
                isEncrypted: true,
                excludedAttachmentsCount: stats.excludedAttachmentsCount,
                excludedTrashCount: stats.excludedTrashCount,
                excludedUnsupportedTypesCount: stats.excludedUnsupportedTypesCount
            )
        }
    }

    /// Streams an export directly into a private temporary file (`0600`, `.completeFileProtection`).
    ///
    /// For unencrypted JSON and CSV exports, serialized chunks are flushed directly to the temporary
    /// file without assembling a full-vault plaintext `Data` buffer in RAM. For password-protected
    /// encrypted JSON, the intermediate plaintext JSON is zeroed immediately after encryption and
    /// only the encrypted envelope is written to disk. Any failure, lock, or cancellation removes
    /// the partial temporary file before returning.
    public static func exportToTemporaryFile<Row: Sendable>(
        rows: [Row],
        folders: [PlaintextFolder],
        format: TransferExportFormat,
        password: String? = nil,
        kdf: KdfParameters = .pbkdf2(iterations: KDF.recommendedPBKDF2Iterations),
        chunkSize: Int = TransferExportLimits.defaultChunkSize,
        temporaryDirectory: URL? = nil,
        protectCSVFormulas: Bool = false,
        classifyRow: (Row) -> TransferExportRowClassification = { _ in .include },
        checkActive: @Sendable () async throws -> Void = { try Task.checkCancellation() },
        decryptChunk: @Sendable ([Row]) async throws -> [PlaintextCipher],
        runCrypto: @Sendable (@escaping @Sendable () throws -> Data) async throws -> Data = { try $0() }
    ) async throws -> StagedTransferExportFile {
        try await checkActive()

        let baseDir = temporaryDirectory ?? FileManager.default.temporaryDirectory
        let fm = FileManager.default
        if !fm.fileExists(atPath: baseDir.path) {
            try fm.createDirectory(
                at: baseDir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        }

        let fileExtension = (format == .bitwardenCSV) ? "csv" : "json"
        let tempURL = baseDir.appendingPathComponent(
            ".openvault-export-\(UUID().uuidString.lowercased()).\(fileExtension).tmp"
        )

        var keepTempFile = false
        defer {
            if !keepTempFile {
                StagedTransferExportFile.secureDelete(at: tempURL)
            }
        }

        if format == .bitwardenEncryptedJSON {
            let payload = try await exportChunked(
                rows: rows,
                folders: folders,
                format: format,
                password: password,
                kdf: kdf,
                chunkSize: chunkSize,
                protectCSVFormulas: protectCSVFormulas,
                classifyRow: classifyRow,
                checkActive: checkActive,
                decryptChunk: decryptChunk,
                runCrypto: runCrypto
            )
            #if os(iOS) || os(macOS)
            try payload.data.write(to: tempURL, options: [.atomic, .completeFileProtection])
            #else
            try payload.data.write(to: tempURL, options: [.atomic])
            #endif
            try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tempURL.path)

            keepTempFile = true
            return StagedTransferExportFile(
                fileURL: tempURL,
                metadata: TransferExportMetadata(
                    suggestedFileExtension: payload.suggestedFileExtension,
                    isEncrypted: true,
                    excludedAttachmentsCount: payload.excludedAttachmentsCount,
                    excludedTrashCount: payload.excludedTrashCount,
                    excludedUnsupportedTypesCount: payload.excludedUnsupportedTypesCount,
                    byteCount: payload.data.count
                )
            )
        }

        // Unencrypted JSON / CSV: stream directly to the private temporary file with O(chunkSize) RAM.
        var fileAttributes: [FileAttributeKey: Any] = [.posixPermissions: 0o600]
        #if os(iOS) || os(macOS)
        fileAttributes[.protectionKey] = FileProtectionType.complete
        #endif
        guard fm.createFile(atPath: tempURL.path, contents: nil, attributes: fileAttributes) else {
            throw TransferError.invalidFormat("Unable to create temporary export file.")
        }

        let handle = try FileHandle(forWritingTo: tempURL)
        var closed = false
        defer {
            if !closed {
                try? handle.close()
            }
        }

        var writtenBytes = 0
        let maxBytes = TransferLimits.maxPayloadBytes

        let stats = try await streamFormattedBytes(
            rows: rows,
            folders: folders,
            format: format,
            chunkSize: chunkSize,
            maxBytes: maxBytes,
            protectCSVFormulas: protectCSVFormulas,
            classifyRow: classifyRow,
            checkActive: checkActive,
            decryptChunk: decryptChunk,
            writeBytes: { chunk in
                guard writtenBytes + chunk.count <= maxBytes else {
                    throw TransferError.fileTooLarge
                }
                try handle.write(contentsOf: chunk)
                writtenBytes += chunk.count
            }
        )

        try await checkActive()
        try handle.synchronize()
        try handle.close()
        closed = true

        keepTempFile = true
        return StagedTransferExportFile(
            fileURL: tempURL,
            metadata: TransferExportMetadata(
                suggestedFileExtension: fileExtension,
                isEncrypted: false,
                excludedAttachmentsCount: stats.excludedAttachmentsCount,
                excludedTrashCount: stats.excludedTrashCount,
                excludedUnsupportedTypesCount: stats.excludedUnsupportedTypesCount,
                byteCount: writtenBytes
            )
        )
    }

    // MARK: - Internal Streaming Loop

    private struct StreamStats {
        var excludedAttachmentsCount: Int = 0
        var excludedTrashCount: Int = 0
        var excludedUnsupportedTypesCount: Int = 0
    }

    private static func streamFormattedBytes<Row: Sendable>(
        rows: [Row],
        folders: [PlaintextFolder],
        format: TransferExportFormat,
        chunkSize: Int,
        maxBytes: Int,
        protectCSVFormulas: Bool,
        classifyRow: (Row) -> TransferExportRowClassification,
        checkActive: @Sendable () async throws -> Void,
        decryptChunk: @Sendable ([Row]) async throws -> [PlaintextCipher],
        writeBytes: (Data) throws -> Void
    ) async throws -> StreamStats {
        _ = maxBytes
        let effectiveChunkSize = max(1, chunkSize)
        var stats = StreamStats()
        var includedRows: [Row] = []
        includedRows.reserveCapacity(rows.count)

        for row in rows {
            switch classifyRow(row) {
            case .include:
                includedRows.append(row)
            case .excludedTrash:
                stats.excludedTrashCount += 1
            case .excludedUnsupportedType(let attachmentCount):
                stats.excludedAttachmentsCount += attachmentCount
                stats.excludedUnsupportedTypesCount += 1
            }
        }

        let prettyPrinted = (format == .bitwardenJSON)
        let folderNameByID: [String: String]
        switch format {
        case .bitwardenJSON, .bitwardenEncryptedJSON:
            folderNameByID = [:]
            let header = try BitwardenJSONTransfer.encodeStreamingHeader(
                folders: folders,
                prettyPrinted: prettyPrinted
            )
            try writeBytes(header)

        case .bitwardenCSV:
            folderNameByID = Dictionary(
                folders.map { ($0.id, $0.name) },
                uniquingKeysWith: { first, _ in first }
            )
            try writeBytes(CSVTransfer.encodeBitwardenCSVHeader())
        }

        let jsonItemSeparator = Data((prettyPrinted ? ",\n" : ",").utf8)
        let jsonFirstItemPrefix = prettyPrinted ? Data("\n".utf8) : Data()
        var emittedJSONItemCount = 0

        var startIndex = 0
        while startIndex < includedRows.count {
            try await checkActive()

            let endIndex = min(startIndex + effectiveChunkSize, includedRows.count)
            let chunkRows = Array(includedRows[startIndex..<endIndex])
            let decryptedChunk = try await decryptChunk(chunkRows)

            try await checkActive()

            for cipher in decryptedChunk {
                if cipher.deletedDate != nil {
                    stats.excludedTrashCount += 1
                    continue
                }
                stats.excludedAttachmentsCount += cipher.attachments.count

                switch format {
                case .bitwardenJSON, .bitwardenEncryptedJSON:
                    if emittedJSONItemCount == 0 {
                        if !jsonFirstItemPrefix.isEmpty {
                            try writeBytes(jsonFirstItemPrefix)
                        }
                    } else {
                        try writeBytes(jsonItemSeparator)
                    }
                    var itemData = try BitwardenJSONTransfer.encodeStreamingItem(
                        cipher,
                        prettyPrinted: prettyPrinted
                    )
                    defer { itemData.withUnsafeMutableBytes(SecureBytes.erase) }
                    try writeBytes(itemData)
                    emittedJSONItemCount += 1

                case .bitwardenCSV:
                    guard var rowData = CSVTransfer.encodeBitwardenCSVRow(
                        for: cipher,
                        folderNameByID: folderNameByID,
                        protectFormulas: protectCSVFormulas
                    ) else {
                        stats.excludedUnsupportedTypesCount += 1
                        continue
                    }
                    defer { rowData.withUnsafeMutableBytes(SecureBytes.erase) }
                    try writeBytes(rowData)
                }
            }

            startIndex = endIndex
        }

        if format == .bitwardenJSON || format == .bitwardenEncryptedJSON {
            let footer = BitwardenJSONTransfer.encodeStreamingFooter(
                hasItems: emittedJSONItemCount > 0,
                prettyPrinted: prettyPrinted
            )
            try writeBytes(footer)
        }

        return stats
    }
}
