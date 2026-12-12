import Foundation
import Observation
import SwiftUI
import UniformTypeIdentifiers
import VaultCore
import VaultSharedUI

/// Read/write `FileDocument` wrapper used by SwiftUI's `fileExporter` to save vault exports.
struct VaultExportFileDocument: FileDocument {
    static let readableContentTypes: [UTType] = [.json, .commaSeparatedText, .data]
    static let writableContentTypes: [UTType] = [.json, .commaSeparatedText, .data]

    let data: Data

    init(data: Data) {
        self.data = data
    }

    init(configuration: ReadConfiguration) throws {
        self.data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

/// Thin iOS/iPadOS implementation of `PlatformBridge`, providing local-only expiring clipboard
/// operations, build-profile capability flags, and a SwiftUI `fileImporter`/`fileExporter`
/// document coordinator.
@MainActor
@Observable
final class IOSPlatformBridge: PlatformBridge {
    let supportsSSHAgent: Bool = false
    let runtimeProfile: CoreRuntimeProfile

    var supportsSystemAutoFill: Bool {
        runtimeProfile == .signed
    }

    // MARK: - SwiftUI Document Picker / Exporter State

    var isImportPickerPresented: Bool = false
    var isSendFilePickerPresented: Bool = false
    var isExportPickerPresented: Bool = false
    var pendingExportDocument: VaultExportFileDocument?
    var pendingExportContentType: UTType = .data
    var pendingExportFilename: String?

    let importAllowedContentTypes: [UTType] = [
        .json,
        .commaSeparatedText,
        .zip,
        .data,
        .item,
    ]
    let sendAllowedContentTypes: [UTType] = [.item, .data]

    private let clipboard: IOSClipboard
    private var importContinuation: CheckedContinuation<(data: Data, fileName: String)?, any Error>?
    private var sendFileContinuation: CheckedContinuation<URL?, any Error>?
    private var exportContinuation: CheckedContinuation<Bool, any Error>?

    init(
        runtimeProfile: CoreRuntimeProfile,
        clipboard: IOSClipboard = IOSClipboard()
    ) {
        self.runtimeProfile = runtimeProfile
        self.clipboard = clipboard
    }

    // MARK: - Clipboard

    func copySecret(_ value: String, lifetime: TimeInterval?) {
        clipboard.copySecret(value, lifetime: lifetime)
    }

    func copyPlaintext(_ value: String) {
        clipboard.copyPlaintext(value)
    }

    // MARK: - Biometrics

    /// On iOS, `VaultContainer` runs in-process and `DataProtectionSecureEnclaveKeyStore`
    /// evaluates biometrics directly in a single prompt; no externalized `LAContext` handoff
    /// is required.
    func evaluateBiometricsForUnlock(reason: String) async throws -> Data? {
        _ = reason
        return nil
    }

    // MARK: - Document Import / Export / Send Picker

    func pickImportFile() async throws -> (data: Data, fileName: String)? {
        cancelPendingImport()
        return try await withCheckedThrowingContinuation { continuation in
            importContinuation = continuation
            isImportPickerPresented = true
        }
    }

    func saveExportFile(_ data: Data, suggestedName: String) async throws -> Bool {
        cancelPendingExport()
        pendingExportDocument = VaultExportFileDocument(data: data)
        pendingExportContentType = Self.exportContentType(for: suggestedName)
        pendingExportFilename = suggestedName
        return try await withCheckedThrowingContinuation { continuation in
            exportContinuation = continuation
            isExportPickerPresented = true
        }
    }

    func pickSendFileURL() async throws -> URL? {
        cancelPendingSendFile()
        return try await withCheckedThrowingContinuation { continuation in
            sendFileContinuation = continuation
            isSendFilePickerPresented = true
        }
    }

    // MARK: - SwiftUI Coordinator Callbacks

    func handleImportCompletion(_ result: Result<[URL], any Error>) {
        guard let continuation = importContinuation else { return }
        importContinuation = nil

        switch result {
        case .success(let urls):
            guard let url = urls.first else {
                continuation.resume(returning: nil)
                return
            }
            let accessed = url.startAccessingSecurityScopedResource()
            defer {
                if accessed {
                    url.stopAccessingSecurityScopedResource()
                }
            }
            do {
                let resourceValues = try url.resourceValues(forKeys: [.fileSizeKey])
                if let fileSize = resourceValues.fileSize, fileSize > 32 * 1024 * 1024 {
                    throw NSError(
                        domain: "OpenVault.Transfer",
                        code: 1,
                        userInfo: [NSLocalizedDescriptionKey: String(localized: "Import file exceeds the 32 MiB size limit.")]
                    )
                }
                let data = try Data(contentsOf: url)
                continuation.resume(returning: (data: data, fileName: url.lastPathComponent))
            } catch {
                continuation.resume(throwing: error)
            }

        case .failure(let error):
            continuation.resume(throwing: error)
        }
    }

    func handleImportCancellation() {
        cancelPendingImport()
    }

    func handleSendFileCompletion(_ result: Result<[URL], any Error>) {
        guard let continuation = sendFileContinuation else { return }
        sendFileContinuation = nil

        switch result {
        case .success(let urls):
            guard let sourceURL = urls.first else {
                continuation.resume(returning: nil)
                return
            }
            do {
                let stagedURL = try Self.stageSecurityScopedSendFile(from: sourceURL)
                continuation.resume(returning: stagedURL)
            } catch {
                continuation.resume(throwing: error)
            }

        case .failure(let error):
            continuation.resume(throwing: error)
        }
    }

    func handleSendFileCancellation() {
        cancelPendingSendFile()
    }

    func handleExportCompletion(_ result: Result<URL, any Error>) {
        pendingExportDocument = nil
        pendingExportFilename = nil
        guard let continuation = exportContinuation else { return }
        exportContinuation = nil

        switch result {
        case .success:
            continuation.resume(returning: true)
        case .failure(let error):
            continuation.resume(throwing: error)
        }
    }

    func handleExportCancellation() {
        cancelPendingExport()
    }

    /// Cancels any active document picker/exporter continuations (e.g. on lock or sign-out).
    func cancelPendingDocumentOperations() {
        isImportPickerPresented = false
        isSendFilePickerPresented = false
        isExportPickerPresented = false
        cancelPendingImport()
        cancelPendingSendFile()
        cancelPendingExport()
    }

    // MARK: - Private Helpers

    private func cancelPendingImport() {
        if let continuation = importContinuation {
            importContinuation = nil
            continuation.resume(returning: nil)
        }
    }

    private func cancelPendingSendFile() {
        if let continuation = sendFileContinuation {
            sendFileContinuation = nil
            continuation.resume(returning: nil)
        }
    }

    private func cancelPendingExport() {
        pendingExportDocument = nil
        pendingExportFilename = nil
        if let continuation = exportContinuation {
            exportContinuation = nil
            continuation.resume(returning: false)
        }
    }

    private static func exportContentType(for suggestedName: String) -> UTType {
        let ext = URL(fileURLWithPath: suggestedName).pathExtension.lowercased()
        switch ext {
        case "json":
            return .json
        case "csv":
            return .commaSeparatedText
        default:
            return .data
        }
    }

    /// Copies a security-scoped document picker URL into an app-private temporary directory
    /// with `FileProtectionType.complete` so `VaultContainer.createSend` can safely stream it.
    private static func stageSecurityScopedSendFile(from sourceURL: URL) throws -> URL {
        let accessed = sourceURL.startAccessingSecurityScopedResource()
        defer {
            if accessed {
                sourceURL.stopAccessingSecurityScopedResource()
            }
        }

        let stagingDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-send-staging", isDirectory: true)
            .appendingPathComponent(UUID().uuidString.lowercased(), isDirectory: true)

        try FileManager.default.createDirectory(
            at: stagingDirectory,
            withIntermediateDirectories: true,
            attributes: [
                .posixPermissions: NSNumber(value: 0o700),
                .protectionKey: FileProtectionType.complete,
            ]
        )

        let fileName = sourceURL.lastPathComponent.isEmpty ? "send-upload" : sourceURL.lastPathComponent
        let destinationURL = stagingDirectory.appendingPathComponent(fileName, isDirectory: false)
        try FileManager.default.copyItem(at: sourceURL, to: destinationURL)
        try? FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.complete],
            ofItemAtPath: destinationURL.path
        )
        return destinationURL
    }
}

// MARK: - SwiftUI Document Coordinator Modifier

private struct IOSDocumentCoordinatorModifier: ViewModifier {
    @Bindable var bridge: IOSPlatformBridge

    func body(content: Content) -> some View {
        content
            .fileImporter(
                isPresented: $bridge.isImportPickerPresented,
                allowedContentTypes: bridge.importAllowedContentTypes,
                allowsMultipleSelection: false,
                onCompletion: { result in
                    bridge.handleImportCompletion(result)
                },
                onCancellation: {
                    bridge.handleImportCancellation()
                }
            )
            .fileImporter(
                isPresented: $bridge.isSendFilePickerPresented,
                allowedContentTypes: bridge.sendAllowedContentTypes,
                allowsMultipleSelection: false,
                onCompletion: { result in
                    bridge.handleSendFileCompletion(result)
                },
                onCancellation: {
                    bridge.handleSendFileCancellation()
                }
            )
            .fileExporter(
                isPresented: $bridge.isExportPickerPresented,
                document: bridge.pendingExportDocument,
                contentType: bridge.pendingExportContentType,
                defaultFilename: bridge.pendingExportFilename,
                onCompletion: { result in
                    bridge.handleExportCompletion(result)
                }
            )
            .onChange(of: bridge.isExportPickerPresented) { wasPresented, isPresented in
                if wasPresented && !isPresented {
                    bridge.handleExportCancellation()
                }
            }
    }
}

extension View {
    /// Attaches the iOS `fileImporter`/`fileExporter` coordinator driven by `IOSPlatformBridge`.
    func iosDocumentCoordinator(_ bridge: IOSPlatformBridge) -> some View {
        modifier(IOSDocumentCoordinatorModifier(bridge: bridge))
    }
}
