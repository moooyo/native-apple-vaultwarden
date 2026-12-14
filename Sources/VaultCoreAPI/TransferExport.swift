import Foundation
import VaultPrimitives
#if canImport(Darwin)
import Darwin
#endif

/// Pipeline residency and consistency metrics captured during a bounded transfer export.
public struct TransferExportPipelineMetrics: Codable, Sendable, Equatable {
    /// Peak number of vault rows buffered concurrently in a single read/decrypt page.
    public let maxBufferedRows: Int
    /// Peak buffered bytes (encrypted page rows plus in-flight serialized write buffer).
    public let maxBufferedBytes: Int
    /// Number of bounded storage pages read for the finalized attempt.
    public let pagesRead: Int
    /// Number of non-excluded personal items written to the export.
    public let exportedCipherCount: Int
    /// Number of clean snapshot restarts triggered by concurrent vault mutations.
    public let snapshotRestarts: Int
    /// Finalized protected temporary file size in bytes.
    public let temporaryBytes: Int

    public init(
        maxBufferedRows: Int = 0,
        maxBufferedBytes: Int = 0,
        pagesRead: Int = 0,
        exportedCipherCount: Int = 0,
        snapshotRestarts: Int = 0,
        temporaryBytes: Int = 0
    ) {
        self.maxBufferedRows = maxBufferedRows
        self.maxBufferedBytes = maxBufferedBytes
        self.pagesRead = pagesRead
        self.exportedCipherCount = exportedCipherCount
        self.snapshotRestarts = snapshotRestarts
        self.temporaryBytes = temporaryBytes
    }
}

/// Finalized, owner-scoped protected temporary export file ready for OS save/share handoff.
///
/// The file is written with owner-only (`0600`) permissions and complete file protection, and is
/// only exposed after the full export completes and its pinned source context is re-verified.
/// Exactly one owner holds this handle and must release it via `TransferExportServicing.releaseExportFile(id:)`
/// (or `TransferFileHandoff.secureDelete(at:)`) once the handoff finishes, cancels, or deactivates.
public struct TransferExportFile: Sendable, Equatable, Identifiable {
    public let id: UUID
    public let fileURL: URL
    public let suggestedFileExtension: String
    public let isEncrypted: Bool
    public let excludedAttachmentsCount: Int
    public let excludedTrashCount: Int
    public let excludedUnsupportedTypesCount: Int
    public let byteCount: Int
    public let sourceRevision: UInt64
    public let metrics: TransferExportPipelineMetrics

    public init(
        id: UUID = UUID(),
        fileURL: URL,
        suggestedFileExtension: String,
        isEncrypted: Bool,
        excludedAttachmentsCount: Int,
        excludedTrashCount: Int,
        excludedUnsupportedTypesCount: Int = 0,
        byteCount: Int,
        sourceRevision: UInt64 = 0,
        metrics: TransferExportPipelineMetrics = TransferExportPipelineMetrics()
    ) {
        self.id = id
        self.fileURL = fileURL
        self.suggestedFileExtension = suggestedFileExtension
        self.isEncrypted = isEncrypted
        self.excludedAttachmentsCount = excludedAttachmentsCount
        self.excludedTrashCount = excludedTrashCount
        self.excludedUnsupportedTypesCount = excludedUnsupportedTypesCount
        self.byteCount = byteCount
        self.sourceRevision = sourceRevision
        self.metrics = metrics
    }
}

public extension TransferExportFormat {
    /// Whether this export format requires full in-memory plaintext materialization before encryption.
    var requiresFullMaterialization: Bool {
        self == .bitwardenEncryptedJSON
    }

    /// Plaintext byte ceiling disclosed before starting formats that require full materialization.
    var materializationLimitBytes: Int? {
        switch self {
        case .bitwardenEncryptedJSON:
            return 24 * 1_024 * 1_024
        case .bitwardenJSON, .bitwardenCSV:
            return nil
        }
    }

    /// Maximum output file size supported by the format.
    var maxOutputBytes: Int {
        32 * 1_024 * 1_024
    }
}

/// Narrow capability protocol for bounded, protected-file vault export handoff and cleanup.
public protocol TransferExportServicing: Sendable {
    func exportVaultToFile(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportFile

    func releaseExportFile(id: UUID) async

    @discardableResult
    func sweepInterruptedExportFiles() async -> Int
}

/// Bounded-buffer private file handoff and secure deletion utilities shared by Core and platform bridges.
public enum TransferFileHandoff {
    /// Reusable chunk size (64 KiB) used when streaming a staged export file to a user-selected destination.
    public static let defaultCopyChunkBytes: Int = 64 * 1_024

    /// Streams `sourceURL` into `destinationURL` using a bounded `chunkBytes` buffer, enforcing
    /// owner-only (`0600`) permissions, `O_NOFOLLOW`, `fsync`, buffer zeroing, and automatic
    /// removal of partial destination files on error or cancellation.
    public static func copyToPrivateFile(
        from sourceURL: URL,
        to destinationURL: URL,
        chunkBytes: Int = defaultCopyChunkBytes
    ) throws {
        try Task.checkCancellation()
        let fm = FileManager.default
        guard sourceURL.isFileURL, destinationURL.isFileURL,
              sourceURL.standardizedFileURL != destinationURL.standardizedFileURL else { throw CocoaError(.fileWriteInvalidFileName) }
        // Never truncate an existing user document while copying. The replacement
        // directory is on the destination volume and works with sandbox save panels.
        let scratch = try fm.url(for: .itemReplacementDirectory, in: .userDomainMask,
                                 appropriateFor: destinationURL, create: true)
        defer { try? fm.removeItem(at: scratch) }
        let temporary = scratch.appendingPathComponent(UUID().uuidString)
        try stream(from: sourceURL, to: temporary, chunkBytes: chunkBytes)
        try Task.checkCancellation()
        if fm.fileExists(atPath: destinationURL.path) {
            let attributes = try destinationURL.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            guard attributes.isRegularFile == true, attributes.isSymbolicLink != true else { throw CocoaError(.fileWriteNoPermission) }
            _ = try fm.replaceItemAt(destinationURL, withItemAt: temporary, options: .usingNewMetadataOnly)
        } else {
            try fm.moveItem(at: temporary, to: destinationURL)
        }
    }

    private static func stream(from sourceURL: URL, to destinationURL: URL, chunkBytes: Int) throws {
        let effectiveChunkBytes = min(defaultCopyChunkBytes, max(4 * 1_024, chunkBytes))
        let inputHandle = try FileHandle(forReadingFrom: sourceURL)
        defer { try? inputHandle.close() }

        #if canImport(Darwin)
        let path = destinationURL.path
        let fd = Darwin.open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        var completed = false
        var closed = false
        defer {
            if !closed {
                _ = Darwin.close(fd)
            }
            if !completed {
                secureDelete(at: destinationURL)
            }
        }

        guard Darwin.fchmod(fd, mode_t(0o600)) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        while true {
            try Task.checkCancellation()
            guard var chunk = try inputHandle.read(upToCount: effectiveChunkBytes), !chunk.isEmpty else {
                break
            }
            defer { chunk.withUnsafeMutableBytes(SecureBytes.erase) }

            try chunk.withUnsafeBytes { rawBuffer in
                guard let base = rawBuffer.baseAddress else { return }
                var remaining = rawBuffer.count
                var offset = 0
                while remaining > 0 {
                    try Task.checkCancellation()
                    let written = Darwin.write(fd, base.advanced(by: offset), remaining)
                    if written < 0 {
                        if errno == EINTR { continue }
                        throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
                    }
                    guard written > 0 else { throw CocoaError(.fileWriteUnknown) }
                    offset += written
                    remaining -= written
                }
            }
        }

        guard Darwin.fsync(fd) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        guard Darwin.close(fd) == 0 else {
            closed = true
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        closed = true
        completed = true
        #else
        let fm = FileManager.default
        guard fm.createFile(
            atPath: destinationURL.path,
            contents: nil,
            attributes: [.posixPermissions: 0o600]
        ) else {
            throw CocoaError(.fileWriteUnknown)
        }
        let outputHandle = try FileHandle(forWritingTo: destinationURL)
        var completed = false
        defer {
            try? outputHandle.close()
            if !completed {
                secureDelete(at: destinationURL)
            }
        }
        while true {
            try Task.checkCancellation()
            guard var chunk = try inputHandle.read(upToCount: effectiveChunkBytes), !chunk.isEmpty else {
                break
            }
            defer { chunk.withUnsafeMutableBytes(SecureBytes.erase) }
            try outputHandle.write(contentsOf: chunk)
        }
        try outputHandle.synchronize()
        completed = true
        #endif
    }

    /// Unlink the private artifact without ever modifying a linked destination.
    /// On APFS, confidentiality at rest depends on file protection and access
    /// controls; neither unlinking nor a zero pass promises physical erasure.
    public static func secureDelete(at url: URL) {
        guard url.isFileURL else { return }
        #if canImport(Darwin)
        _ = Darwin.unlink(url.path)
        #else
        if (try? url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true {
            try? FileManager.default.removeItem(at: url)
        }
        #endif
    }
}
