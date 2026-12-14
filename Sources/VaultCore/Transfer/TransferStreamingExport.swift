import Foundation
import os
import VaultCoreAPI
import VaultPrimitives

/// Bounded chunking and byte-residency constants for transfer exports.
public enum TransferExportLimits {
    /// Default and maximum number of personal ciphers buffered/decrypted per export page.
    public static let defaultChunkSize: Int = 64

    /// Hard upper ceiling on rows per export page.
    public static let maxChunkRows: Int = 64

    /// Maximum raw encrypted bytes buffered per storage page read (2 MiB).
    public static let defaultMaxChunkBytes: Int = 2 * 1_024 * 1_024

    /// Maximum bytes permitted for any single encrypted or serialized record (1 MiB).
    public static let defaultMaxRecordBytes: Int = 1 * 1_024 * 1_024

    /// Bounded write-flush buffer size when streaming to a protected temporary file (64 KiB).
    public static let fileFlushBufferBytes: Int = 64 * 1_024

    /// Maximum folder count accepted in an export snapshot header.
    public static let maxFolderCount: Int = 10_000

    /// Maximum combined folder metadata bytes accepted in an export snapshot header (2 MiB).
    public static let maxFolderBytes: Int = 2 * 1_024 * 1_024

    /// Default maximum number of clean restarts when the vault mutates mid-export.
    public static let defaultMaxSnapshotRestarts: Int = 2

    /// Maximum plaintext JSON size accepted by `PasswordProtectedExport.encrypt` (24 MiB).
    public static let maxEncryptedExportPlaintextBytes: Int = TransferLimits.maxPayloadBytes / 4 * 3

    /// Maximum unencrypted streaming export size (32 MiB).
    public static let maxUnencryptedExportBytes: Int = TransferLimits.maxPayloadBytes

    /// Clamps any caller-supplied chunk row count into `1...maxChunkRows`.
    public static func clampedChunkRows(_ requested: Int) -> Int {
        max(1, min(requested, maxChunkRows))
    }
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

/// Process-local single-owner registry for staged protected export files.
///
/// Tracks both in-progress `.in-progress-*.tmp` files and finalized `export-*` leases so:
/// - each finalized export file has a single explicit owner and lifetime (`release(id:)`),
/// - interrupted/orphaned files from prior crashes can be safely swept without touching live exports.
public final class TransferExportStagingRegistry: Sendable {
    public static let shared = TransferExportStagingRegistry()

    private struct LeaseEntry: Sendable {
        let accountID: String
        let fileURL: URL
    }

    private struct State: Sendable {
        var inProgressURLs: Set<URL> = []
        var finalizedLeases: [UUID: LeaseEntry] = [:]
    }

    static let inProgressPrefix = ".in-progress-"
    static let finalizedPrefix = "export-"

    private let state = OSAllocatedUnfairLock(initialState: State())

    public init() {}

    /// Creates `directoryURL` with `0700` permissions and complete file protection if it does not
    /// already exist. Never alters permissions on pre-existing directories.
    public func prepareDirectory(_ directoryURL: URL) throws {
        let fm = FileManager.default
        guard !fm.fileExists(atPath: directoryURL.path) else { return }
        var attrs: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        #if os(iOS) || os(macOS)
        attrs[.protectionKey] = FileProtectionType.complete
        #endif
        try fm.createDirectory(at: directoryURL, withIntermediateDirectories: true, attributes: attrs)
    }

    /// Allocates and registers a hidden in-progress temporary file URL inside `directoryURL`.
    func allocateInProgressURL(in directoryURL: URL, fileExtension: String) -> URL {
        let url = directoryURL.appendingPathComponent(
            "\(Self.inProgressPrefix)\(UUID().uuidString.lowercased()).\(fileExtension).tmp"
        ).standardizedFileURL
        _ = state.withLock { $0.inProgressURLs.insert(url) }
        return url
    }

    /// Unregisters and removes an aborted in-progress temporary file.
    func discardInProgressURL(_ url: URL) {
        let standardized = url.standardizedFileURL
        _ = state.withLock { $0.inProgressURLs.remove(standardized) }
        TransferFileHandoff.secureDelete(at: standardized)
    }

    /// Atomically promotes a verified in-progress file to its finalized protected URL and claims
    /// a single-owner lease identified by `id`.
    func finalize(
        id: UUID,
        accountID: String,
        inProgressURL: URL,
        in directoryURL: URL,
        fileExtension: String
    ) throws -> URL {
        let standardizedInProgress = inProgressURL.standardizedFileURL
        let finalURL = directoryURL.appendingPathComponent(
            "\(Self.finalizedPrefix)\(id.uuidString.lowercased()).\(fileExtension)"
        ).standardizedFileURL

        let fm = FileManager.default
        // Reserve the final path before moving so a concurrent orphan sweep
        // cannot unlink a file between rename and lease registration.
        _ = state.withLock { $0.inProgressURLs.insert(finalURL) }
        defer { _ = state.withLock { $0.inProgressURLs.remove(finalURL) } }
        try fm.moveItem(at: standardizedInProgress, to: finalURL)
        var attrs: [FileAttributeKey: Any] = [.posixPermissions: 0o600]
        #if os(iOS) || os(macOS)
        attrs[.protectionKey] = FileProtectionType.complete
        #endif
        try? fm.setAttributes(attrs, ofItemAtPath: finalURL.path)

        state.withLock { s in
            s.inProgressURLs.remove(standardizedInProgress)
            s.finalizedLeases[id] = LeaseEntry(accountID: accountID, fileURL: finalURL)
        }
        return finalURL
    }

    /// Unregisters a finalized lease without deleting the file (used after atomic publish/move).
    func detachLease(id: UUID) {
        _ = state.withLock { $0.finalizedLeases.removeValue(forKey: id) }
    }

    /// Releases a single-owner export lease and removes its staged file.
    @discardableResult
    public func release(id: UUID) -> Bool {
        let entry: LeaseEntry? = state.withLock { $0.finalizedLeases.removeValue(forKey: id) }
        guard let entry else { return false }
        TransferFileHandoff.secureDelete(at: entry.fileURL)
        return true
    }

    /// Releases and removes all active finalized export files belonging to `accountID`.
    @discardableResult
    public func releaseAll(accountID: String) -> Int {
        let matching: [LeaseEntry] = state.withLock { s in
            let ids = s.finalizedLeases.compactMap { $0.value.accountID == accountID ? $0.key : nil }
            return ids.compactMap { s.finalizedLeases.removeValue(forKey: $0) }
        }
        for entry in matching {
            TransferFileHandoff.secureDelete(at: entry.fileURL)
        }
        return matching.count
    }

    /// Returns `true` only for exact UUID-bearing OpenVault staging artifact names so unrelated
    /// files in the same directory are never touched during a sweep.
    static func isManagedStagingArtifactName(_ name: String) -> Bool {
        let allowedExtensions = ["json", "csv"]
        if name.hasPrefix(inProgressPrefix), name.hasSuffix(".tmp") {
            let trimmed = String(name.dropFirst(inProgressPrefix.count).dropLast(".tmp".count))
            for ext in allowedExtensions {
                let suffix = ".\(ext)"
                if trimmed.hasSuffix(suffix) {
                    let stem = String(trimmed.dropLast(suffix.count))
                    return UUID(uuidString: stem) != nil
                }
            }
            return false
        }
        if name.hasPrefix(finalizedPrefix) {
            let trimmed = String(name.dropFirst(finalizedPrefix.count))
            for ext in allowedExtensions {
                let suffix = ".\(ext)"
                if trimmed.hasSuffix(suffix) {
                    let stem = String(trimmed.dropLast(suffix.count))
                    return UUID(uuidString: stem) != nil
                }
            }
            return false
        }
        return false
    }

    /// Sweeps only orphaned UUID-scoped OpenVault export staging artifacts in `directoryURL`
    /// left behind by an interrupted process, without touching unrelated files or files owned
    /// by active in-process exports.
    @discardableResult
    public func sweepInterrupted(in directoryURL: URL) -> Int {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(
            at: directoryURL,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
            options: []
        ) else {
            return 0
        }

        let activeURLs: Set<URL> = state.withLock { s in
            var active = s.inProgressURLs
            for entry in s.finalizedLeases.values {
                active.insert(entry.fileURL)
            }
            return active
        }

        var swept = 0
        for candidate in entries {
            let values = try? candidate.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            guard values?.isRegularFile == true, values?.isSymbolicLink != true else { continue }
            guard Self.isManagedStagingArtifactName(candidate.lastPathComponent) else { continue }
            let standardized = candidate.standardizedFileURL
            guard !activeURLs.contains(standardized) else { continue }
            TransferFileHandoff.secureDelete(at: standardized)
            swept += 1
        }
        return swept
    }

    /// Returns whether `id` is currently held as an active single-owner export lease.
    public func isActive(id: UUID) -> Bool {
        state.withLock { $0.finalizedLeases[id] != nil }
    }
}

/// Private temporary export file staged with restrictive permissions (`0600`) until published
/// atomically to its final destination or securely cleaned up.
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
            TransferExportStagingRegistry.shared.detachLease(id: id)
        } catch {
            // Cross-volume fallback: stream copy in bounded 64 KiB chunks, then unlink the staged copy.
            try TransferFileHandoff.copyToPrivateFile(from: fileURL, to: destinationURL)
            cleanup()
        }
    }

    /// Removes the staged temporary file if it still exists.
    public func cleanup() {
        _ = TransferExportStagingRegistry.shared.release(id: id)
        Self.secureDelete(at: fileURL)
    }

    static func secureDelete(at url: URL) {
        TransferFileHandoff.secureDelete(at: url)
    }
}

/// Chunked, bounded-residency exporter supporting all `TransferExportFormat` variants.
///
/// Key properties:
/// - Pulls bounded pages (`<= 64` rows and `<= maxChunkBytes`) instead of loading all vault rows.
/// - Rejects oversized individual records explicitly via `TransferError.recordTooLarge`.
/// - Instruments peak buffered rows and bytes across the entire pipeline.
/// - Checks cooperative cancellation and unlock/lease status before every page.
/// - Streams unencrypted JSON/CSV directly into a hidden `.in-progress` `0600` file using a
///   64 KiB wiped flush buffer, promoting to the finalized path only after source consistency
///   is re-verified.
/// - Enforces and zeroes plaintext buffers for password-protected encrypted JSON (24 MiB ceiling).
public enum TransferStreamingExporter {
    /// Single bounded page yielded by a paged source reader.
    public struct PagedBatch<Row: Sendable, Cursor: Sendable>: Sendable {
        public let rows: [Row]
        public let rawBytes: Int
        public let nextCursor: Cursor?

        public init(rows: [Row], rawBytes: Int = 0, nextCursor: Cursor? = nil) {
            self.rows = rows
            self.rawBytes = max(0, rawBytes)
            self.nextCursor = nextCursor
        }
    }

    /// Streams a paged export directly into a protected temporary file (`0600`, `.completeFileProtection`).
    ///
    /// Only the finalized file is exposed. Any error, lock, cancellation, low-disk write failure,
    /// or snapshot-change signal immediately zeroes and removes the `.in-progress` file.
    public static func exportPagedToTemporaryFile<Row: Sendable, Cursor: Sendable>(
        accountID: String = "",
        sourceRevision: UInt64 = 0,
        folders: [PlaintextFolder],
        initialExcludedTrashCount: Int = 0,
        format: TransferExportFormat,
        password: String? = nil,
        kdf: KdfParameters = .pbkdf2(iterations: KDF.recommendedPBKDF2Iterations),
        maxChunkRows: Int = TransferExportLimits.defaultChunkSize,
        maxChunkBytes: Int = TransferExportLimits.defaultMaxChunkBytes,
        maxRecordBytes: Int = TransferExportLimits.defaultMaxRecordBytes,
        maxOutputBytes: Int? = nil,
        temporaryDirectory: URL? = nil,
        protectCSVFormulas: Bool = false,
        sweepInterruptedBeforeStart: Bool = true,
        snapshotRestarts: Int = 0,
        fetchNextPage: @Sendable (Cursor?) async throws -> PagedBatch<Row, Cursor>,
        classifyRow: (Row) -> TransferExportRowClassification = { _ in .include },
        checkActive: @Sendable () async throws -> Void = { try Task.checkCancellation() },
        verifyConsistentBeforeFinalize: @Sendable () async throws -> Void = {},
        decryptChunk: @Sendable ([Row]) async throws -> [PlaintextCipher],
        runCrypto: @Sendable (@escaping @Sendable () throws -> Data) async throws -> Data = { try $0() },
        writeChunkToFile: (@Sendable (FileHandle, Data) throws -> Void)? = nil
    ) async throws -> StagedTransferExportFile {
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

        let registry = TransferExportStagingRegistry.shared
        let baseDir = temporaryDirectory ?? FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-transfer-exports", isDirectory: true)
        try registry.prepareDirectory(baseDir)
        if sweepInterruptedBeforeStart {
            registry.sweepInterrupted(in: baseDir)
        }

        let fileExtension = (format == .bitwardenCSV) ? "csv" : "json"
        let inProgressURL = registry.allocateInProgressURL(in: baseDir, fileExtension: fileExtension)
        let exportID = UUID()

        var finalized = false
        defer {
            if !finalized {
                registry.discardInProgressURL(inProgressURL)
            }
        }

        let fm = FileManager.default
        var fileAttributes: [FileAttributeKey: Any] = [.posixPermissions: 0o600]
        #if os(iOS) || os(macOS)
        fileAttributes[.protectionKey] = FileProtectionType.complete
        #endif
        guard fm.createFile(atPath: inProgressURL.path, contents: nil, attributes: fileAttributes) else {
            throw TransferError.invalidFormat("Unable to create temporary export file.")
        }

        let handle = try FileHandle(forWritingTo: inProgressURL)
        var closed = false
        defer {
            if !closed {
                try? handle.close()
            }
        }

        let writeToHandle: (Data) throws -> Void = { data in
            if let writeChunkToFile {
                try writeChunkToFile(handle, data)
            } else {
                try handle.write(contentsOf: data)
            }
        }

        if format == .bitwardenEncryptedJSON {
            let maxPlaintextBytes = maxOutputBytes ?? TransferExportLimits.maxEncryptedExportPlaintextBytes
            var plaintextBuffer = Data()
            defer { plaintextBuffer.withUnsafeMutableBytes(SecureBytes.erase) }

            let streamResult = try await streamPagedBytes(
                folders: folders,
                initialExcludedTrashCount: initialExcludedTrashCount,
                format: format,
                maxChunkRows: maxChunkRows,
                maxChunkBytes: maxChunkBytes,
                maxRecordBytes: maxRecordBytes,
                maxOutputBytes: maxPlaintextBytes,
                protectCSVFormulas: protectCSVFormulas,
                fetchNextPage: fetchNextPage,
                classifyRow: classifyRow,
                checkActive: checkActive,
                decryptChunk: decryptChunk,
                writeBytes: { chunk in
                    guard plaintextBuffer.count + chunk.count <= maxPlaintextBytes else {
                        throw TransferError.fileTooLarge
                    }
                    plaintextBuffer.append(chunk)
                }
            )

            try await checkActive()

            let exportPassword = validatedPassword ?? ""
            let plaintextSnapshot = plaintextBuffer
            let encryptedData = try await runCrypto {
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

            try await checkActive()

            // Write encrypted envelope in bounded 64 KiB slices so write errors and cancellation
            // behave identically across all formats.
            var offset = 0
            let sliceLimit = TransferExportLimits.fileFlushBufferBytes
            while offset < encryptedData.count {
                try await checkActive()
                let end = min(offset + sliceLimit, encryptedData.count)
                try writeToHandle(encryptedData.subdata(in: offset..<end))
                offset = end
            }

            try handle.synchronize()
            try handle.close()
            closed = true

            try await checkActive()
            try await verifyConsistentBeforeFinalize()

            let finalURL = try registry.finalize(
                id: exportID,
                accountID: accountID,
                inProgressURL: inProgressURL,
                in: baseDir,
                fileExtension: fileExtension
            )
            finalized = true

            let metrics = TransferExportPipelineMetrics(
                maxBufferedRows: streamResult.maxBufferedRows,
                maxBufferedBytes: max(streamResult.maxBufferedBytes, plaintextBuffer.count),
                pagesRead: streamResult.pagesRead,
                exportedCipherCount: streamResult.exportedCipherCount,
                snapshotRestarts: snapshotRestarts,
                temporaryBytes: encryptedData.count
            )
            return StagedTransferExportFile(
                id: exportID,
                fileURL: finalURL,
                metadata: TransferExportMetadata(
                    suggestedFileExtension: fileExtension,
                    isEncrypted: true,
                    excludedAttachmentsCount: streamResult.excludedAttachmentsCount,
                    excludedTrashCount: streamResult.excludedTrashCount,
                    excludedUnsupportedTypesCount: streamResult.excludedUnsupportedTypesCount,
                    byteCount: encryptedData.count
                ),
                sourceRevision: sourceRevision,
                metrics: metrics
            )
        }

        // Unencrypted JSON / CSV: stream directly to protected file via bounded 64 KiB wiped flush buffer.
        let effectiveMaxOutput = maxOutputBytes ?? TransferExportLimits.maxUnencryptedExportBytes
        let flushLimit = TransferExportLimits.fileFlushBufferBytes
        var flushBuffer = Data()
        flushBuffer.reserveCapacity(flushLimit)
        defer { flushBuffer.withUnsafeMutableBytes(SecureBytes.erase) }

        var writtenBytes = 0
        var peakFlushBytes = 0

        func flushBufferedBytes() throws {
            guard !flushBuffer.isEmpty else { return }
            peakFlushBytes = max(peakFlushBytes, flushBuffer.count)
            try writeToHandle(flushBuffer)
            flushBuffer.withUnsafeMutableBytes(SecureBytes.erase)
            flushBuffer.removeAll(keepingCapacity: true)
        }

        let streamResult = try await streamPagedBytes(
            folders: folders,
            initialExcludedTrashCount: initialExcludedTrashCount,
            format: format,
            maxChunkRows: maxChunkRows,
            maxChunkBytes: maxChunkBytes,
            maxRecordBytes: maxRecordBytes,
            maxOutputBytes: effectiveMaxOutput,
            protectCSVFormulas: protectCSVFormulas,
            fetchNextPage: fetchNextPage,
            classifyRow: classifyRow,
            checkActive: checkActive,
            decryptChunk: decryptChunk,
            writeBytes: { chunk in
                guard writtenBytes + chunk.count <= effectiveMaxOutput else {
                    throw TransferError.fileTooLarge
                }
                writtenBytes += chunk.count
                if chunk.count >= flushLimit {
                    try flushBufferedBytes()
                    try writeToHandle(chunk)
                } else {
                    if flushBuffer.count + chunk.count > flushLimit {
                        try flushBufferedBytes()
                    }
                    flushBuffer.append(chunk)
                    peakFlushBytes = max(peakFlushBytes, flushBuffer.count)
                }
            }
        )

        try flushBufferedBytes()
        try await checkActive()
        try handle.synchronize()
        try handle.close()
        closed = true

        try await verifyConsistentBeforeFinalize()

        let finalURL = try registry.finalize(
            id: exportID,
            accountID: accountID,
            inProgressURL: inProgressURL,
            in: baseDir,
            fileExtension: fileExtension
        )
        finalized = true

        let metrics = TransferExportPipelineMetrics(
            maxBufferedRows: streamResult.maxBufferedRows,
            maxBufferedBytes: streamResult.maxBufferedBytes + peakFlushBytes,
            pagesRead: streamResult.pagesRead,
            exportedCipherCount: streamResult.exportedCipherCount,
            snapshotRestarts: snapshotRestarts,
            temporaryBytes: writtenBytes
        )
        return StagedTransferExportFile(
            id: exportID,
            fileURL: finalURL,
            metadata: TransferExportMetadata(
                suggestedFileExtension: fileExtension,
                isEncrypted: false,
                excludedAttachmentsCount: streamResult.excludedAttachmentsCount,
                excludedTrashCount: streamResult.excludedTrashCount,
                excludedUnsupportedTypesCount: streamResult.excludedUnsupportedTypesCount,
                byteCount: writtenBytes
            ),
            sourceRevision: sourceRevision,
            metrics: metrics
        )
    }

    /// Streams a paged export into an in-memory `TransferExportPayload` (used by legacy API callers).
    public static func exportPagedChunked<Row: Sendable, Cursor: Sendable>(
        folders: [PlaintextFolder],
        initialExcludedTrashCount: Int = 0,
        format: TransferExportFormat,
        password: String? = nil,
        kdf: KdfParameters = .pbkdf2(iterations: KDF.recommendedPBKDF2Iterations),
        maxChunkRows: Int = TransferExportLimits.defaultChunkSize,
        maxChunkBytes: Int = TransferExportLimits.defaultMaxChunkBytes,
        maxRecordBytes: Int = TransferExportLimits.defaultMaxRecordBytes,
        maxOutputBytes: Int? = nil,
        protectCSVFormulas: Bool = false,
        fetchNextPage: @Sendable (Cursor?) async throws -> PagedBatch<Row, Cursor>,
        classifyRow: (Row) -> TransferExportRowClassification = { _ in .include },
        checkActive: @Sendable () async throws -> Void = { try Task.checkCancellation() },
        verifyConsistentBeforeFinalize: @Sendable () async throws -> Void = {},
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

        let effectiveMaxBytes: Int = maxOutputBytes ?? (
            (format == .bitwardenEncryptedJSON)
                ? TransferExportLimits.maxEncryptedExportPlaintextBytes
                : TransferExportLimits.maxUnencryptedExportBytes
        )

        var buffer = Data()
        var completedNormally = false
        defer {
            if !completedNormally || format == .bitwardenEncryptedJSON {
                buffer.withUnsafeMutableBytes(SecureBytes.erase)
            }
        }

        let stats = try await streamPagedBytes(
            folders: folders,
            initialExcludedTrashCount: initialExcludedTrashCount,
            format: format,
            maxChunkRows: maxChunkRows,
            maxChunkBytes: maxChunkBytes,
            maxRecordBytes: maxRecordBytes,
            maxOutputBytes: effectiveMaxBytes,
            protectCSVFormulas: protectCSVFormulas,
            fetchNextPage: fetchNextPage,
            classifyRow: classifyRow,
            checkActive: checkActive,
            decryptChunk: decryptChunk,
            writeBytes: { chunk in
                guard buffer.count + chunk.count <= effectiveMaxBytes else {
                    throw TransferError.fileTooLarge
                }
                buffer.append(chunk)
            }
        )

        try await checkActive()
        try await verifyConsistentBeforeFinalize()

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
            let encryptedData = try await runCrypto {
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

            try await checkActive()
            try await verifyConsistentBeforeFinalize()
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

    // MARK: - Array-Backed Convenience Wrappers (Preserve Existing Call Sites)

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
        let effectiveChunkSize = TransferExportLimits.clampedChunkRows(chunkSize)
        return try await exportPagedChunked(
            folders: folders,
            format: format,
            password: password,
            kdf: kdf,
            maxChunkRows: effectiveChunkSize,
            protectCSVFormulas: protectCSVFormulas,
            fetchNextPage: { (cursor: Int?) in
                let start = cursor ?? 0
                guard start < rows.count else {
                    return PagedBatch(rows: [], rawBytes: 0, nextCursor: nil)
                }
                let end = min(start + effectiveChunkSize, rows.count)
                let slice = Array(rows[start..<end])
                let next: Int? = (end < rows.count) ? end : nil
                return PagedBatch(rows: slice, rawBytes: 0, nextCursor: next)
            },
            classifyRow: classifyRow,
            checkActive: checkActive,
            decryptChunk: decryptChunk,
            runCrypto: runCrypto
        )
    }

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
        let effectiveChunkSize = TransferExportLimits.clampedChunkRows(chunkSize)
        return try await exportPagedToTemporaryFile(
            folders: folders,
            format: format,
            password: password,
            kdf: kdf,
            maxChunkRows: effectiveChunkSize,
            temporaryDirectory: temporaryDirectory,
            protectCSVFormulas: protectCSVFormulas,
            sweepInterruptedBeforeStart: false,
            fetchNextPage: { (cursor: Int?) in
                let start = cursor ?? 0
                guard start < rows.count else {
                    return PagedBatch(rows: [], rawBytes: 0, nextCursor: nil)
                }
                let end = min(start + effectiveChunkSize, rows.count)
                let slice = Array(rows[start..<end])
                let next: Int? = (end < rows.count) ? end : nil
                return PagedBatch(rows: slice, rawBytes: 0, nextCursor: next)
            },
            classifyRow: classifyRow,
            checkActive: checkActive,
            decryptChunk: decryptChunk,
            runCrypto: runCrypto
        )
    }

    // MARK: - Internal Bounded Paged Streaming Loop

    private struct StreamResult {
        var excludedAttachmentsCount: Int = 0
        var excludedTrashCount: Int = 0
        var excludedUnsupportedTypesCount: Int = 0
        var exportedCipherCount: Int = 0
        var pagesRead: Int = 0
        var maxBufferedRows: Int = 0
        var maxBufferedBytes: Int = 0
    }

    private static func streamPagedBytes<Row: Sendable, Cursor: Sendable>(
        folders: [PlaintextFolder],
        initialExcludedTrashCount: Int,
        format: TransferExportFormat,
        maxChunkRows: Int,
        maxChunkBytes: Int,
        maxRecordBytes: Int,
        maxOutputBytes: Int,
        protectCSVFormulas: Bool,
        fetchNextPage: @Sendable (Cursor?) async throws -> PagedBatch<Row, Cursor>,
        classifyRow: (Row) -> TransferExportRowClassification,
        checkActive: @Sendable () async throws -> Void,
        decryptChunk: @Sendable ([Row]) async throws -> [PlaintextCipher],
        writeBytes: (Data) throws -> Void
    ) async throws -> StreamResult {
        _ = (maxChunkBytes, maxOutputBytes)
        let effectiveChunkRows = TransferExportLimits.clampedChunkRows(maxChunkRows)
        let effectiveMaxRecordBytes = max(1, maxRecordBytes)
        var result = StreamResult(excludedTrashCount: initialExcludedTrashCount)

        let prettyPrinted = (format == .bitwardenJSON)
        // Retain only the minimum folder representation required by the chosen format.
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

        var cursor: Cursor?
        var hasStarted = false

        while !hasStarted || cursor != nil {
            hasStarted = true
            try await checkActive()

            let page = try await fetchNextPage(cursor)
            result.pagesRead += 1
            result.maxBufferedRows = max(result.maxBufferedRows, page.rows.count)
            result.maxBufferedBytes = max(result.maxBufferedBytes, page.rawBytes)

            if !page.rows.isEmpty {
                // Classify only the current page (never accumulate all rows across pages).
                var includedBatch: [Row] = []
                includedBatch.reserveCapacity(min(page.rows.count, effectiveChunkRows))

                func drainIncludedBatch() async throws {
                    guard !includedBatch.isEmpty else { return }
                    let batchToDecrypt = includedBatch
                    includedBatch.removeAll(keepingCapacity: true)

                    try await checkActive()
                    result.maxBufferedRows = max(result.maxBufferedRows, batchToDecrypt.count)
                    let decryptedChunk = try await decryptChunk(batchToDecrypt)
                    try await checkActive()

                    for cipher in decryptedChunk {
                        if cipher.deletedDate != nil {
                            result.excludedTrashCount += 1
                            continue
                        }
                        result.excludedAttachmentsCount += cipher.attachments.count

                        switch format {
                        case .bitwardenJSON, .bitwardenEncryptedJSON:
                            var itemData = try BitwardenJSONTransfer.encodeStreamingItem(
                                cipher,
                                prettyPrinted: prettyPrinted
                            )
                            defer { itemData.withUnsafeMutableBytes(SecureBytes.erase) }
                            guard itemData.count <= effectiveMaxRecordBytes else {
                                throw TransferError.recordTooLarge(maxBytes: effectiveMaxRecordBytes)
                            }
                            result.maxBufferedBytes = max(result.maxBufferedBytes, page.rawBytes + itemData.count)

                            if emittedJSONItemCount == 0 {
                                if !jsonFirstItemPrefix.isEmpty {
                                    try writeBytes(jsonFirstItemPrefix)
                                }
                            } else {
                                try writeBytes(jsonItemSeparator)
                            }
                            try writeBytes(itemData)
                            emittedJSONItemCount += 1
                            result.exportedCipherCount += 1

                        case .bitwardenCSV:
                            guard var rowData = CSVTransfer.encodeBitwardenCSVRow(
                                for: cipher,
                                folderNameByID: folderNameByID,
                                protectFormulas: protectCSVFormulas
                            ) else {
                                result.excludedUnsupportedTypesCount += 1
                                continue
                            }
                            defer { rowData.withUnsafeMutableBytes(SecureBytes.erase) }
                            guard rowData.count <= effectiveMaxRecordBytes else {
                                throw TransferError.recordTooLarge(maxBytes: effectiveMaxRecordBytes)
                            }
                            result.maxBufferedBytes = max(result.maxBufferedBytes, page.rawBytes + rowData.count)
                            try writeBytes(rowData)
                            result.exportedCipherCount += 1
                        }
                    }
                }

                for row in page.rows {
                    switch classifyRow(row) {
                    case .include:
                        includedBatch.append(row)
                        if includedBatch.count >= effectiveChunkRows {
                            try await drainIncludedBatch()
                        }
                    case .excludedTrash:
                        result.excludedTrashCount += 1
                    case .excludedUnsupportedType(let attachmentCount):
                        result.excludedAttachmentsCount += attachmentCount
                        result.excludedUnsupportedTypesCount += 1
                    }
                }
                try await drainIncludedBatch()
            }

            cursor = page.nextCursor
        }

        if format == .bitwardenJSON || format == .bitwardenEncryptedJSON {
            let footer = BitwardenJSONTransfer.encodeStreamingFooter(
                hasItems: emittedJSONItemCount > 0,
                prettyPrinted: prettyPrinted
            )
            try writeBytes(footer)
        }

        return result
    }
}
