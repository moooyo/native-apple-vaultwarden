import Foundation
import os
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

/// Process-local single-owner registry for staged `0600` protected export files.
///
/// Tracks both in-progress `.in-progress-*.tmp` files and finalized `export-*` leases so each
/// finalized file has one explicit owner (`release(id:)`) and orphaned files from prior crashes
/// can be swept without touching live exports or unrelated files.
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

    private static let inProgressPrefix = ".in-progress-"
    private static let finalizedPrefix = "export-"
    private static let managedExtensions = ["json", "csv"]

    private let state = OSAllocatedUnfairLock(initialState: State())

    public init() {}

    /// Creates `directoryURL` with `0700` permissions, complete protection, and backup exclusion
    /// if it does not already exist. Never alters permissions on pre-existing directories.
    public func prepareDirectory(_ directoryURL: URL) throws {
        let fm = FileManager.default
        guard !fm.fileExists(atPath: directoryURL.path) else { return }
        var attrs: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        #if os(iOS) || os(macOS)
        attrs[.protectionKey] = FileProtectionType.complete
        #endif
        try fm.createDirectory(at: directoryURL, withIntermediateDirectories: true, attributes: attrs)
        Self.excludeFromBackup(directoryURL)
    }

    func allocateInProgressURL(in directoryURL: URL, fileExtension: String) -> URL {
        let url = directoryURL.appendingPathComponent(
            "\(Self.inProgressPrefix)\(UUID().uuidString.lowercased()).\(fileExtension).tmp"
        ).standardizedFileURL
        _ = state.withLock { $0.inProgressURLs.insert(url) }
        return url
    }

    func discardInProgressURL(_ url: URL) {
        let standardized = url.standardizedFileURL
        _ = state.withLock { $0.inProgressURLs.remove(standardized) }
        TransferFileHandoff.secureDelete(at: standardized)
    }

    /// Atomically promotes an in-progress file to its finalized protected URL and registers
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
        // Reserve the destination path before renaming so a concurrent sweep cannot unlink it.
        _ = state.withLock { $0.inProgressURLs.insert(finalURL) }
        defer { _ = state.withLock { $0.inProgressURLs.remove(finalURL) } }
        try fm.moveItem(at: standardizedInProgress, to: finalURL)
        Self.applyPrivateFileAttributes(at: finalURL)

        state.withLock { s in
            s.inProgressURLs.remove(standardizedInProgress)
            s.finalizedLeases[id] = LeaseEntry(accountID: accountID, fileURL: finalURL)
        }
        return finalURL
    }

    /// Atomically writes `data` into a private `0600` temporary file (`open` -> `fsync` -> `rename`)
    /// with complete file protection and backup exclusion, returning the finalized single-owner lease.
    func stageAtomically(
        data: Data,
        accountID: String,
        in directoryURL: URL,
        fileExtension: String,
        sweepInterruptedBeforeStart: Bool = true
    ) throws -> (id: UUID, fileURL: URL) {
        try prepareDirectory(directoryURL)
        if sweepInterruptedBeforeStart {
            _ = sweepInterrupted(in: directoryURL)
        }

        let inProgressURL = allocateInProgressURL(in: directoryURL, fileExtension: fileExtension)
        let exportID = UUID()
        var finalized = false
        defer {
            if !finalized {
                discardInProgressURL(inProgressURL)
            }
        }

        try Self.writePrivateFile(data, to: inProgressURL)
        let finalURL = try finalize(
            id: exportID,
            accountID: accountID,
            inProgressURL: inProgressURL,
            in: directoryURL,
            fileExtension: fileExtension
        )
        finalized = true
        return (exportID, finalURL)
    }

    func detachLease(id: UUID) {
        _ = state.withLock { $0.finalizedLeases.removeValue(forKey: id) }
    }

    public func isActive(id: UUID) -> Bool {
        state.withLock { $0.finalizedLeases[id] != nil }
    }

    @discardableResult
    public func release(id: UUID) -> Bool {
        guard let entry = state.withLock({ $0.finalizedLeases.removeValue(forKey: id) }) else {
            return false
        }
        TransferFileHandoff.secureDelete(at: entry.fileURL)
        return true
    }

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

    /// Sweeps only orphaned UUID-scoped OpenVault export staging artifacts in `directoryURL`,
    /// never touching unrelated files, symlinks, or active in-process leases.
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

    private static func isManagedStagingArtifactName(_ name: String) -> Bool {
        let trimmed: String
        if name.hasPrefix(inProgressPrefix), name.hasSuffix(".tmp") {
            trimmed = String(name.dropFirst(inProgressPrefix.count).dropLast(".tmp".count))
        } else if name.hasPrefix(finalizedPrefix) {
            trimmed = String(name.dropFirst(finalizedPrefix.count))
        } else {
            return false
        }
        for ext in managedExtensions {
            let suffix = ".\(ext)"
            if trimmed.hasSuffix(suffix) {
                let stem = String(trimmed.dropLast(suffix.count))
                return UUID(uuidString: stem) != nil
            }
        }
        return false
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

    private static func writePrivateFile(_ data: Data, to url: URL) throws {
        #if canImport(Darwin)
        let fd = Darwin.open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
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
        applyPrivateFileAttributes(at: url)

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
            atPath: url.path,
            contents: nil,
            attributes: [.posixPermissions: 0o600]
        ) else {
            throw TransferError.invalidFormat("Unable to create temporary export file.")
        }
        let handle = try FileHandle(forWritingTo: url)
        defer { try? handle.close() }
        try handle.write(contentsOf: data)
        try handle.synchronize()
        #endif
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
            TransferExportStagingRegistry.shared.detachLease(id: id)
        } catch {
            try TransferFileHandoff.copyToPrivateFile(from: fileURL, to: destinationURL)
            cleanup()
        }
    }

    /// Releases the lease and removes the staged temporary file if it still exists.
    public func cleanup() {
        _ = TransferExportStagingRegistry.shared.release(id: id)
        TransferFileHandoff.secureDelete(at: fileURL)
    }
}
