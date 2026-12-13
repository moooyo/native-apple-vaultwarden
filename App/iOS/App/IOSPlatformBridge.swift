import Foundation
import Observation
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import VaultCore
import VaultUI

/// Thin iOS/iPadOS implementation of `PlatformBridge`, providing local-only expiring clipboard
/// operations, build-profile capability flags, and a UIKit `UIDocumentPickerViewController`
/// coordinator that presents directly on the topmost view controller (including over active sheets).
@MainActor
@Observable
final class IOSPlatformBridge: PlatformBridge {
    let supportsSSHAgent: Bool = false
    let supportsSystemAutoFill: Bool = true

    private static let importAllowedContentTypes: [UTType] = [
        .json,
        .commaSeparatedText,
        .zip,
        .data,
        .item,
    ]
    private static let sendAllowedContentTypes: [UTType] = [.item, .data]
    private static let maxImportFileBytes = 32 * 1024 * 1024

    private let clipboard: IOSClipboard
    private var activePickerSession: DocumentPickerSession?
    private var trackedStagedSendFileURLs: Set<URL> = []

    init(
        clipboard: IOSClipboard = IOSClipboard()
    ) {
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
        cancelPendingDocumentOperations()

        guard let presenter = Self.topmostViewController() else {
            return nil
        }

        let pickedURLs: [URL]? = await withCheckedContinuation { continuation in
            let picker = UIDocumentPickerViewController(
                forOpeningContentTypes: Self.importAllowedContentTypes,
                asCopy: false
            )
            picker.allowsMultipleSelection = false
            let session = DocumentPickerSession(picker: picker) { [weak self] urls in
                self?.activePickerSession = nil
                continuation.resume(returning: urls)
            }
            self.activePickerSession = session
            presenter.present(picker, animated: true)
        }

        guard let url = pickedURLs?.first else {
            return nil
        }

        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed {
                url.stopAccessingSecurityScopedResource()
            }
        }

        let resourceValues = try url.resourceValues(forKeys: [.fileSizeKey])
        if let fileSize = resourceValues.fileSize, fileSize > Self.maxImportFileBytes {
            throw NSError(
                domain: "OpenVault.Transfer",
                code: 1,
                userInfo: [
                    NSLocalizedDescriptionKey: String(localized: "Import file exceeds the 32 MiB size limit."),
                ]
            )
        }

        let data = try Data(contentsOf: url)
        return (data: data, fileName: url.lastPathComponent)
    }

    func saveExportFile(_ data: Data, suggestedName: String) async throws -> Bool {
        cancelPendingDocumentOperations()

        guard let presenter = Self.topmostViewController() else {
            return false
        }

        let (tempDirectory, tempFileURL) = try Self.stagePrivateExportFile(
            data: data,
            suggestedName: suggestedName
        )
        defer {
            try? FileManager.default.removeItem(at: tempDirectory)
        }

        let exportedURLs: [URL]? = await withCheckedContinuation { continuation in
            let picker = UIDocumentPickerViewController(
                forExporting: [tempFileURL],
                asCopy: true
            )
            let session = DocumentPickerSession(picker: picker) { [weak self] urls in
                self?.activePickerSession = nil
                continuation.resume(returning: urls)
            }
            self.activePickerSession = session
            presenter.present(picker, animated: true)
        }

        return exportedURLs != nil
    }

    func pickSendFileURL() async throws -> URL? {
        cancelPendingDocumentOperations()

        guard let presenter = Self.topmostViewController() else {
            return nil
        }

        let pickedURLs: [URL]? = await withCheckedContinuation { continuation in
            let picker = UIDocumentPickerViewController(
                forOpeningContentTypes: Self.sendAllowedContentTypes,
                asCopy: false
            )
            picker.allowsMultipleSelection = false
            let session = DocumentPickerSession(picker: picker) { [weak self] urls in
                self?.activePickerSession = nil
                continuation.resume(returning: urls)
            }
            self.activePickerSession = session
            presenter.present(picker, animated: true)
        }

        guard let sourceURL = pickedURLs?.first else {
            return nil
        }

        let stagedURL = try Self.stageSecurityScopedSendFile(from: sourceURL)
        trackedStagedSendFileURLs.insert(stagedURL.standardizedFileURL)
        return stagedURL
    }

    /// Deletes a staged Send file (and its per-upload UUID directory under `tmp/openvault-send-staging/`),
    /// or cleans up all staged Send files tracked by this bridge when `url` is `nil`.
    func cleanupStagedSendFile(at url: URL?) {
        if let url {
            let standardized = url.standardizedFileURL
            trackedStagedSendFileURLs.remove(standardized)
            Self.removeStagedSendFile(at: standardized)
        } else {
            let urls = trackedStagedSendFileURLs
            trackedStagedSendFileURLs.removeAll()
            for stagedURL in urls {
                Self.removeStagedSendFile(at: stagedURL)
            }
        }
    }

    /// Cancels any active document picker/exporter session and purges staged Send files
    /// (e.g. on lock, sign-out, or scene teardown).
    func cancelPendingDocumentOperations() {
        let current = activePickerSession
        activePickerSession = nil
        current?.cancelAndDismiss()
        cleanupStagedSendFile(at: nil)
    }

    // MARK: - Private Helpers

    /// Walks the active foreground `UIWindowScene`'s key window presentation stack so
    /// `UIDocumentPickerViewController` presents cleanly even on top of nested SwiftUI `.sheet`s.
    private static func topmostViewController() -> UIViewController? {
        let scenes = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
        let activeScene = scenes.first(where: { $0.activationState == .foregroundActive })
            ?? scenes.first(where: { $0.activationState == .foregroundInactive })
            ?? scenes.first
        let rootWindow = activeScene?.windows.first(where: { $0.isKeyWindow && $0.windowLevel == .normal })
            ?? activeScene?.windows.first(where: { $0.windowLevel == .normal && !$0.isHidden })
            ?? activeScene?.keyWindow
        var top = rootWindow?.rootViewController
        while let presented = top?.presentedViewController {
            top = presented
        }
        return top
    }

    private static func stagePrivateExportFile(
        data: Data,
        suggestedName: String
    ) throws -> (directory: URL, fileURL: URL) {
        let tempDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-export-staging", isDirectory: true)
            .appendingPathComponent(UUID().uuidString.lowercased(), isDirectory: true)

        try FileManager.default.createDirectory(
            at: tempDirectory,
            withIntermediateDirectories: true,
            attributes: [
                .posixPermissions: NSNumber(value: 0o700),
                .protectionKey: FileProtectionType.complete,
            ]
        )

        let sanitizedName = URL(fileURLWithPath: suggestedName).lastPathComponent
        let fileName = sanitizedName.isEmpty || sanitizedName == "/" ? "openvault-export.json" : sanitizedName
        let fileURL = tempDirectory.appendingPathComponent(fileName, isDirectory: false)
        try data.write(to: fileURL, options: [.atomic, .completeFileProtection])
        try? FileManager.default.setAttributes(
            [.posixPermissions: NSNumber(value: 0o600)],
            ofItemAtPath: fileURL.path
        )
        return (tempDirectory, fileURL)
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

    private static func removeStagedSendFile(at fileURL: URL) {
        let stagingRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-send-staging", isDirectory: true)
            .standardizedFileURL
        let standardized = fileURL.standardizedFileURL
        guard standardized.path.hasPrefix(stagingRoot.path + "/") else { return }
        let parentDir = standardized.deletingLastPathComponent()
        if parentDir.deletingLastPathComponent() == stagingRoot {
            try? FileManager.default.removeItem(at: parentDir)
        } else {
            try? FileManager.default.removeItem(at: standardized)
        }
    }
}

/// Bridges `UIDocumentPickerDelegate` and swipe-down `UIAdaptivePresentationControllerDelegate`
/// into a single guaranteed-once completion callback.
@MainActor
private final class DocumentPickerSession: NSObject, UIDocumentPickerDelegate, UIAdaptivePresentationControllerDelegate {
    private weak var picker: UIDocumentPickerViewController?
    private var completion: (([URL]?) -> Void)?

    init(
        picker: UIDocumentPickerViewController,
        completion: @escaping ([URL]?) -> Void
    ) {
        self.picker = picker
        self.completion = completion
        super.init()
        picker.delegate = self
        picker.presentationController?.delegate = self
    }

    func cancelAndDismiss() {
        let currentPicker = picker
        finish(with: nil)
        currentPicker?.dismiss(animated: false)
    }

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        finish(with: urls)
    }

    func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
        finish(with: nil)
    }

    func presentationControllerDidDismiss(_ presentationController: UIPresentationController) {
        finish(with: nil)
    }

    private func finish(with urls: [URL]?) {
        guard let completion else { return }
        self.completion = nil
        self.picker = nil
        completion(urls)
    }
}
