import Foundation
import VaultCoreAPI
import VaultPrimitives
#if canImport(Darwin)
import Darwin
#endif

/// Output byte limits enforced on personal vault exports.
public enum TransferExportLimits {
    /// Maximum plaintext JSON size accepted by `PasswordProtectedExport.encrypt` (24 MiB).
    public static let maxEncryptedExportPlaintextBytes: Int = TransferLimits.maxPayloadBytes / 4 * 3

    /// Maximum unencrypted export size (32 MiB).
    public static let maxUnencryptedExportBytes: Int = TransferLimits.maxPayloadBytes
}

/// Redacted summary metadata produced by a staged export.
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

/// Private (`0600`) incremental buffered file writer backed by POSIX `open(2)`/`write(2)`/`fsync(2)`
/// that enforces an upper byte cap, wipes its flush buffer in-place with `SecureBytes.erase`
/// after every flush and on `deinit`, and securely deletes the temporary file unless committed.
final class PrivateStreamingFileSink {
    private static let flushThresholdBytes = 64 * 1024

    let exportID: UUID
    let fileURL: URL
    let maxBytes: Int

    private(set) var totalBytesWritten: Int = 0
    private var buffer: Data
    private var committed = false
    private var closed = false
    #if canImport(Darwin)
    private var fd: Int32
    #else
    private var handle: FileHandle?
    #endif

    init(
        in directoryURL: URL,
        fileExtension: String,
        maxBytes: Int
    ) throws {
        try TransferExportStaging.prepareDirectory(directoryURL)
        let id = UUID()
        let url = directoryURL
            .appendingPathComponent("export-\(id.uuidString.lowercased()).\(fileExtension)")
            .standardizedFileURL

        self.exportID = id
        self.fileURL = url
        self.maxBytes = max(0, maxBytes)
        self.buffer = Data()
        self.buffer.reserveCapacity(Self.flushThresholdBytes)

        #if canImport(Darwin)
        let openedFD = Darwin.open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
        guard openedFD >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        guard Darwin.fchmod(openedFD, mode_t(0o600)) == 0 else {
            let err = Int(errno)
            _ = Darwin.close(openedFD)
            TransferFileHandoff.secureDelete(at: url)
            throw NSError(domain: NSPOSIXErrorDomain, code: err)
        }
        TransferExportStaging.applyPrivateFileAttributes(at: url)
        self.fd = openedFD
        #else
        guard FileManager.default.createFile(
            atPath: url.path,
            contents: nil,
            attributes: [.posixPermissions: 0o600]
        ) else {
            throw TransferError.invalidFormat("Unable to create temporary export file.")
        }
        self.handle = try FileHandle(forWritingTo: url)
        #endif
    }

    deinit {
        buffer.withUnsafeMutableBytes(SecureBytes.erase)
        if !closed {
            #if canImport(Darwin)
            if fd >= 0 {
                _ = Darwin.close(fd)
                fd = -1
            }
            #else
            try? handle?.close()
            handle = nil
            #endif
            closed = true
        }
        if !committed {
            TransferFileHandoff.secureDelete(at: fileURL)
        }
    }

    func write(_ chunk: Data) throws {
        guard !closed else {
            throw TransferError.invalidFormat("Export writer is already closed.")
        }
        guard !chunk.isEmpty else { return }

        let (nextTotal, overflow) = totalBytesWritten.addingReportingOverflow(chunk.count)
        guard !overflow, nextTotal <= maxBytes else {
            abort()
            throw TransferError.fileTooLarge
        }

        if buffer.count + chunk.count >= Self.flushThresholdBytes {
            try flush()
            if chunk.count >= Self.flushThresholdBytes {
                try writeRawToDisk(chunk)
                totalBytesWritten = nextTotal
                return
            }
        }
        buffer.append(chunk)
        totalBytesWritten = nextTotal
    }

    func writeASCII(_ string: String) throws {
        try write(Data(string.utf8))
    }

    func finish() throws -> Int {
        guard !closed else {
            throw TransferError.invalidFormat("Export writer is already closed.")
        }
        try flush()
        #if canImport(Darwin)
        guard Darwin.fsync(fd) == 0 else {
            let err = Int(errno)
            abort()
            throw NSError(domain: NSPOSIXErrorDomain, code: err)
        }
        let closeRC = Darwin.close(fd)
        fd = -1
        closed = true
        guard closeRC == 0 else {
            TransferFileHandoff.secureDelete(at: fileURL)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        #else
        try handle?.synchronize()
        try handle?.close()
        handle = nil
        closed = true
        #endif
        committed = true
        return totalBytesWritten
    }

    func abort() {
        buffer.withUnsafeMutableBytes(SecureBytes.erase)
        buffer.removeAll(keepingCapacity: false)
        if !closed {
            #if canImport(Darwin)
            if fd >= 0 {
                _ = Darwin.close(fd)
                fd = -1
            }
            #else
            try? handle?.close()
            handle = nil
            #endif
            closed = true
        }
        if !committed {
            TransferFileHandoff.secureDelete(at: fileURL)
        }
    }

    private func flush() throws {
        guard !buffer.isEmpty else { return }
        defer {
            buffer.withUnsafeMutableBytes(SecureBytes.erase)
            buffer.removeAll(keepingCapacity: true)
        }
        try writeRawToDisk(buffer)
    }

    private func writeRawToDisk(_ data: Data) throws {
        #if canImport(Darwin)
        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var offset = 0
            while offset < rawBuffer.count {
                try Task.checkCancellation()
                let written = Darwin.write(fd, base.advanced(by: offset), rawBuffer.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
                }
                guard written > 0 else { throw CocoaError(.fileWriteUnknown) }
                offset += written
            }
        }
        #else
        try handle?.write(contentsOf: data)
        #endif
    }
}

/// Incremental page-by-page Bitwarden CSV export writer operating in O(1) RAM.
/// Produces bit-for-bit identical output to `CSVTransfer.exportBitwardenCSV`.
public final class StreamingCSVExportWriter {
    private let sink: PrivateStreamingFileSink
    private let folderNameByID: [String: String]
    private let protectFormulas: Bool
    private var excludedTrashCount = 0
    private var excludedAttachmentsCount = 0
    private var excludedUnsupportedTypesCount = 0
    private var isFinished = false

    public init(
        directoryURL: URL,
        folders: [PlaintextFolder],
        protectFormulas: Bool = false,
        maxBytes: Int = TransferExportLimits.maxUnencryptedExportBytes
    ) throws {
        self.folderNameByID = Dictionary(
            folders.map { ($0.id, $0.name) },
            uniquingKeysWith: { first, _ in first }
        )
        self.protectFormulas = protectFormulas
        self.sink = try PrivateStreamingFileSink(
            in: directoryURL,
            fileExtension: "csv",
            maxBytes: maxBytes
        )
        do {
            try sink.write(CSVTransfer.encodeBitwardenCSVHeader())
        } catch {
            sink.abort()
            throw error
        }
    }

    /// Streams a single cipher page/item directly to disk.
    public func append(_ cipher: PlaintextCipher) throws {
        guard !isFinished else {
            throw TransferError.invalidFormat("Streaming CSV export writer has already finished.")
        }
        try Task.checkCancellation()
        if cipher.deletedDate != nil {
            excludedTrashCount += 1
            return
        }
        excludedAttachmentsCount += cipher.attachments.count

        guard var rowData = CSVTransfer.encodeBitwardenCSVRow(
            for: cipher,
            folderNameByID: folderNameByID,
            protectFormulas: protectFormulas
        ) else {
            excludedUnsupportedTypesCount += 1
            return
        }
        defer { rowData.withUnsafeMutableBytes(SecureBytes.erase) }
        try sink.write(rowData)
    }

    /// Streams a batch/page of ciphers directly to disk.
    public func append(contentsOf ciphers: [PlaintextCipher]) throws {
        for cipher in ciphers {
            try append(cipher)
        }
    }

    /// Flushes, fsyncs, and closes the private `0600` CSV file, returning its staged handle.
    public func finish(
        sourceRevision: UInt64 = 0,
        metrics: TransferExportPipelineMetrics = TransferExportPipelineMetrics()
    ) throws -> StagedTransferExportFile {
        guard !isFinished else {
            throw TransferError.invalidFormat("Streaming CSV export writer has already finished.")
        }
        isFinished = true
        let byteCount = try sink.finish()
        let metadata = TransferExportMetadata(
            suggestedFileExtension: "csv",
            isEncrypted: false,
            excludedAttachmentsCount: excludedAttachmentsCount,
            excludedTrashCount: excludedTrashCount,
            excludedUnsupportedTypesCount: excludedUnsupportedTypesCount,
            byteCount: byteCount
        )
        return StagedTransferExportFile(
            id: sink.exportID,
            fileURL: sink.fileURL,
            metadata: metadata,
            sourceRevision: sourceRevision,
            metrics: metrics
        )
    }

    /// Aborts the export and securely deletes the temporary file.
    public func cancel() {
        isFinished = true
        sink.abort()
    }
}

/// Incremental page-by-page Bitwarden JSON export writer operating in O(1) RAM for unencrypted
/// exports (with bit-for-bit parity against `BitwardenJSONTransfer.exportUnencrypted`) and
/// supporting bounded encrypted JSON staging via `PasswordProtectedExport.encrypt`.
public final class StreamingBitwardenJSONExportWriter {
    public enum Mode: Sendable {
        case unencrypted
        case encrypted(password: String, kdf: KdfParameters = .pbkdf2(iterations: KDF.recommendedPBKDF2Iterations))
    }

    private let directoryURL: URL
    private let mode: Mode
    private let prettyPrinted: Bool
    private let callerMaxBytes: Int?
    private let encoder: JSONEncoder
    private let sink: PrivateStreamingFileSink
    private var itemCount = 0
    private var excludedTrashCount = 0
    private var excludedAttachmentsCount = 0
    private var isFinished = false

    public init(
        directoryURL: URL,
        folders: [PlaintextFolder],
        mode: Mode = .unencrypted,
        maxBytes: Int? = nil
    ) throws {
        let effectiveMaxBytes: Int
        let pretty: Bool
        switch mode {
        case .unencrypted:
            effectiveMaxBytes = maxBytes ?? TransferExportLimits.maxUnencryptedExportBytes
            pretty = true
        case .encrypted(let password, _):
            guard !password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw TransferError.passwordRequired
            }
            effectiveMaxBytes = maxBytes ?? TransferExportLimits.maxEncryptedExportPlaintextBytes
            pretty = false
        }

        self.directoryURL = directoryURL
        self.mode = mode
        self.prettyPrinted = pretty
        self.callerMaxBytes = maxBytes
        self.encoder = BitwardenJSONTransfer.makeExportEncoder(prettyPrinted: pretty)
        self.sink = try PrivateStreamingFileSink(
            in: directoryURL,
            fileExtension: pretty ? "json" : "json.stage",
            maxBytes: effectiveMaxBytes
        )

        do {
            try writeHeaderAndFolders(folders)
        } catch {
            sink.abort()
            throw error
        }
    }

    /// Streams a single cipher item directly to the private file sink.
    public func append(_ cipher: PlaintextCipher) throws {
        guard !isFinished else {
            throw TransferError.invalidFormat("Streaming JSON export writer has already finished.")
        }
        try Task.checkCancellation()
        if cipher.deletedDate != nil {
            excludedTrashCount += 1
            return
        }
        excludedAttachmentsCount += cipher.attachments.count

        var itemJSON = try BitwardenJSONTransfer.encodeStreamingCipher(cipher, using: encoder)
        defer { itemJSON.withUnsafeMutableBytes(SecureBytes.erase) }

        if prettyPrinted {
            if itemCount == 0 {
                try sink.writeASCII("\n")
            } else {
                try sink.writeASCII(",\n")
            }
            var indented = Self.indentLines(itemJSON, prefix: "    ")
            defer { indented.withUnsafeMutableBytes(SecureBytes.erase) }
            try sink.write(indented)
        } else {
            if itemCount > 0 {
                try sink.writeASCII(",")
            }
            try sink.write(itemJSON)
        }
        itemCount += 1
    }

    /// Streams a batch/page of ciphers directly to disk.
    public func append(contentsOf ciphers: [PlaintextCipher]) throws {
        for cipher in ciphers {
            try append(cipher)
        }
    }

    /// Finalizes the JSON document, fsyncs (and encrypts in `.encrypted` mode, wiping the
    /// staged plaintext file), and returns the completed `StagedTransferExportFile`.
    public func finish(
        sourceRevision: UInt64 = 0,
        metrics: TransferExportPipelineMetrics = TransferExportPipelineMetrics()
    ) throws -> StagedTransferExportFile {
        guard !isFinished else {
            throw TransferError.invalidFormat("Streaming JSON export writer has already finished.")
        }
        isFinished = true

        if prettyPrinted {
            if itemCount == 0 {
                try sink.writeASCII("\n\n  ]\n}")
            } else {
                try sink.writeASCII("\n  ]\n}")
            }
        } else {
            try sink.writeASCII("]}")
        }

        let stagedByteCount = try sink.finish()

        switch mode {
        case .unencrypted:
            let metadata = TransferExportMetadata(
                suggestedFileExtension: "json",
                isEncrypted: false,
                excludedAttachmentsCount: excludedAttachmentsCount,
                excludedTrashCount: excludedTrashCount,
                excludedUnsupportedTypesCount: 0,
                byteCount: stagedByteCount
            )
            return StagedTransferExportFile(
                id: sink.exportID,
                fileURL: sink.fileURL,
                metadata: metadata,
                sourceRevision: sourceRevision,
                metrics: metrics
            )

        case .encrypted(let password, let kdf):
            let stagedURL = sink.fileURL
            defer { TransferFileHandoff.secureDelete(at: stagedURL) }

            var plaintextJSON = try Data(contentsOf: stagedURL)
            defer { plaintextJSON.withUnsafeMutableBytes(SecureBytes.erase) }

            let encryptedData: Data
            do {
                encryptedData = try PasswordProtectedExport.encrypt(
                    plaintextJSON,
                    password: password,
                    kdf: kdf
                )
            } catch let error as PasswordProtectedExportError {
                throw BitwardenJSONTransfer.mapCryptoError(error)
            } catch {
                throw TransferError.invalidFormat(
                    "Failed to encrypt Bitwarden JSON export: \(error.localizedDescription)"
                )
            }

            if let callerMaxBytes, encryptedData.count > callerMaxBytes {
                throw TransferError.fileTooLarge
            }

            let (exportID, encryptedURL) = try TransferExportStaging.writePrivateFile(
                data: encryptedData,
                in: directoryURL,
                fileExtension: "json"
            )
            let metadata = TransferExportMetadata(
                suggestedFileExtension: "json",
                isEncrypted: true,
                excludedAttachmentsCount: excludedAttachmentsCount,
                excludedTrashCount: excludedTrashCount,
                excludedUnsupportedTypesCount: 0,
                byteCount: encryptedData.count
            )
            return StagedTransferExportFile(
                id: exportID,
                fileURL: encryptedURL,
                metadata: metadata,
                sourceRevision: sourceRevision,
                metrics: metrics
            )
        }
    }

    /// Aborts the export and securely deletes any temporary file.
    public func cancel() {
        isFinished = true
        sink.abort()
    }

    private func writeHeaderAndFolders(_ folders: [PlaintextFolder]) throws {
        var seenFolderIDs: Set<String> = []
        var uniqueFolders: [PlaintextFolder] = []
        uniqueFolders.reserveCapacity(folders.count)
        for folder in folders where seenFolderIDs.insert(folder.id).inserted {
            uniqueFolders.append(folder)
        }

        if prettyPrinted {
            try sink.writeASCII("{\n  \"encrypted\" : false,\n  \"folders\" : [")
            if uniqueFolders.isEmpty {
                try sink.writeASCII("\n\n  ],\n  \"items\" : [")
            } else {
                try sink.writeASCII("\n")
                for (index, folder) in uniqueFolders.enumerated() {
                    if index > 0 {
                        try sink.writeASCII(",\n")
                    }
                    var encodedFolder = try BitwardenJSONTransfer.encodeStreamingFolder(folder, using: encoder)
                    defer { encodedFolder.withUnsafeMutableBytes(SecureBytes.erase) }
                    var indentedFolder = Self.indentLines(encodedFolder, prefix: "    ")
                    defer { indentedFolder.withUnsafeMutableBytes(SecureBytes.erase) }
                    try sink.write(indentedFolder)
                }
                try sink.writeASCII("\n  ],\n  \"items\" : [")
            }
        } else {
            try sink.writeASCII("{\"encrypted\":false,\"folders\":[")
            for (index, folder) in uniqueFolders.enumerated() {
                if index > 0 {
                    try sink.writeASCII(",")
                }
                var encodedFolder = try BitwardenJSONTransfer.encodeStreamingFolder(folder, using: encoder)
                defer { encodedFolder.withUnsafeMutableBytes(SecureBytes.erase) }
                try sink.write(encodedFolder)
            }
            try sink.writeASCII("],\"items\":[")
        }
    }

    /// Indents every line of a single-object JSON payload by `prefix`.
    /// Because JSON strings escape literal newlines as `\n` (`0x5C 0x6E`), every raw `0x0A` byte
    /// in a JSONEncoder output is strictly structural pretty-printing whitespace.
    private static func indentLines(_ json: Data, prefix: String) -> Data {
        let prefixBytes = Array(prefix.utf8)
        var out = Data()
        out.reserveCapacity(json.count + prefixBytes.count * 8)
        out.append(contentsOf: prefixBytes)
        json.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            var sliceStart = 0
            for i in 0..<bytes.count where bytes[i] == 0x0A {
                if let base = bytes.baseAddress {
                    out.append(base.advanced(by: sliceStart), count: i - sliceStart + 1)
                }
                out.append(contentsOf: prefixBytes)
                sliceStart = i + 1
            }
            if sliceStart < bytes.count, let base = bytes.baseAddress {
                out.append(base.advanced(by: sliceStart), count: bytes.count - sliceStart)
            }
        }
        return out
    }
}

/// Lightweight private (`0600`) temporary file writer for vault exports.
enum TransferExportStaging {
    /// Writes `data` to a private `0600` file (`open` -> `fchmod` -> `fsync`) inside `directoryURL`
    /// with complete file protection and backup exclusion.
    static func writePrivateFile(
        data: Data,
        in directoryURL: URL,
        fileExtension: String
    ) throws -> (id: UUID, fileURL: URL) {
        let sink = try PrivateStreamingFileSink(
            in: directoryURL,
            fileExtension: fileExtension,
            maxBytes: max(data.count, TransferExportLimits.maxUnencryptedExportBytes)
        )
        do {
            try sink.write(data)
            _ = try sink.finish()
            return (sink.exportID, sink.fileURL)
        } catch {
            sink.abort()
            throw error
        }
    }

    static func prepareDirectory(_ directoryURL: URL) throws {
        let fm = FileManager.default
        guard !fm.fileExists(atPath: directoryURL.path) else { return }
        var attrs: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        #if os(iOS) || os(macOS)
        attrs[.protectionKey] = FileProtectionType.complete
        #endif
        try fm.createDirectory(at: directoryURL, withIntermediateDirectories: true, attributes: attrs)
        excludeFromBackup(directoryURL)
    }

    static func applyPrivateFileAttributes(at url: URL) {
        var attrs: [FileAttributeKey: Any] = [.posixPermissions: 0o600]
        #if os(iOS) || os(macOS)
        attrs[.protectionKey] = FileProtectionType.complete
        #endif
        try? FileManager.default.setAttributes(attrs, ofItemAtPath: url.path)
        excludeFromBackup(url)
    }

    private static func excludeFromBackup(_ url: URL) {
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var mutableURL = url
        try? mutableURL.setResourceValues(values)
    }
}

/// Private temporary export file staged with restrictive permissions (`0600`) until published
/// atomically to its final destination or cleaned up.
public struct StagedTransferExportFile: Sendable {
    public let id: UUID
    public let fileURL: URL
    public let metadata: TransferExportMetadata
    public let sourceRevision: UInt64
    public let metrics: TransferExportPipelineMetrics

    public init(
        id: UUID = UUID(),
        fileURL: URL,
        metadata: TransferExportMetadata,
        sourceRevision: UInt64 = 0,
        metrics: TransferExportPipelineMetrics = TransferExportPipelineMetrics()
    ) {
        self.id = id
        self.fileURL = fileURL
        self.metadata = metadata
        self.sourceRevision = sourceRevision
        self.metrics = metrics
    }

    /// Converts this staged file into a `TransferExportFile` handle for cross-boundary handoff.
    public func toTransferExportFile() -> TransferExportFile {
        TransferExportFile(
            id: id,
            fileURL: fileURL,
            suggestedFileExtension: metadata.suggestedFileExtension,
            isEncrypted: metadata.isEncrypted,
            excludedAttachmentsCount: metadata.excludedAttachmentsCount,
            excludedTrashCount: metadata.excludedTrashCount,
            excludedUnsupportedTypesCount: metadata.excludedUnsupportedTypesCount,
            byteCount: metadata.byteCount,
            sourceRevision: sourceRevision,
            metrics: metrics
        )
    }

    /// Atomically publishes the completed export to `destinationURL`, falling back to bounded
    /// private stream copy when moving across volumes.
    public func publish(to destinationURL: URL) throws {
        let fm = FileManager.default
        let parent = destinationURL.deletingLastPathComponent()
        if !fm.fileExists(atPath: parent.path) {
            try fm.createDirectory(at: parent, withIntermediateDirectories: true)
        }
        do {
            if fm.fileExists(atPath: destinationURL.path) {
                _ = try fm.replaceItemAt(destinationURL, withItemAt: fileURL)
            } else {
                try fm.moveItem(at: fileURL, to: destinationURL)
            }
        } catch {
            try TransferFileHandoff.copyToPrivateFile(from: fileURL, to: destinationURL)
            cleanup()
        }
    }

    /// Securely deletes the staged temporary file if it still exists.
    public func cleanup() {
        TransferFileHandoff.secureDelete(at: fileURL)
    }
}
