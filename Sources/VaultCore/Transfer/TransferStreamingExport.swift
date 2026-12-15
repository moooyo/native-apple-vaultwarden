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

/// Lightweight private (`0600`) temporary file writer for vault exports.
enum TransferExportStaging {
    /// Writes `data` to a private `0600` file (`open` -> `fchmod` -> `fsync`) inside `directoryURL`
    /// with complete file protection and backup exclusion.
    static func writePrivateFile(
        data: Data,
        in directoryURL: URL,
        fileExtension: String
    ) throws -> (id: UUID, fileURL: URL) {
        try prepareDirectory(directoryURL)
        let exportID = UUID()
        let fileURL = directoryURL
            .appendingPathComponent("export-\(exportID.uuidString.lowercased()).\(fileExtension)")
            .standardizedFileURL

        var committed = false
        defer {
            if !committed {
                TransferFileHandoff.secureDelete(at: fileURL)
            }
        }

        #if canImport(Darwin)
        let fd = Darwin.open(fileURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        var closed = false
        defer {
            if !closed {
                _ = Darwin.close(fd)
            }
        }
        guard Darwin.fchmod(fd, mode_t(0o600)) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        applyPrivateFileAttributes(at: fileURL)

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
        guard Darwin.fsync(fd) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        guard Darwin.close(fd) == 0 else {
            closed = true
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        closed = true
        #else
        guard FileManager.default.createFile(
            atPath: fileURL.path,
            contents: nil,
            attributes: [.posixPermissions: 0o600]
        ) else {
            throw TransferError.invalidFormat("Unable to create temporary export file.")
        }
        let handle = try FileHandle(forWritingTo: fileURL)
        defer { try? handle.close() }
        try handle.write(contentsOf: data)
        try handle.synchronize()
        #endif

        committed = true
        return (exportID, fileURL)
    }

    private static func prepareDirectory(_ directoryURL: URL) throws {
        let fm = FileManager.default
        guard !fm.fileExists(atPath: directoryURL.path) else { return }
        var attrs: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        #if os(iOS) || os(macOS)
        attrs[.protectionKey] = FileProtectionType.complete
        #endif
        try fm.createDirectory(at: directoryURL, withIntermediateDirectories: true, attributes: attrs)
        excludeFromBackup(directoryURL)
    }

    private static func applyPrivateFileAttributes(at url: URL) {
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
