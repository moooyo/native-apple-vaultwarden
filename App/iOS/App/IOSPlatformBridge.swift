import AuthenticationServices
import AVFoundation
import Foundation
import Observation
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import VaultCoreAPI
import VaultPrimitives
import VaultUI

/// Thin iOS/iPadOS implementation of `PlatformBridge`, providing local-only expiring clipboard
/// operations, build-profile capability flags, and a UIKit `UIDocumentPickerViewController`
/// coordinator that presents directly on the topmost view controller (including over active sheets).
@MainActor
@Observable
final class IOSPlatformBridge: PlatformBridge {
    let supportsSSHAgent: Bool = false
    let supportsSystemAutoFill: Bool = true
    var contentGenerationProvider: (() -> UUID)?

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
    private var activeWebAuthnSession: IOSWebAuthnAssertionSession?
    private weak var activeQRScanner: IOSQRCodeScannerViewController?
    private var trackedStagedSendFileURLs: Set<URL> = []
    private var trackedStagedExportDirectories: Set<URL> = []

    var supportsCameraQRScanning: Bool {
        AVCaptureDevice.default(for: .video) != nil
    }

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

    func clearClipboardIfOwned() {
        clipboard.clearIfOwned()
    }

    // MARK: - Biometrics

    // MARK: - Document Import / Export / Send Picker

    func pickImportFile() async throws -> (data: Data, fileName: String)? {
        dismissActivePicker()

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
        dismissActivePicker()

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

    func saveExportFile(at sourceURL: URL, suggestedName: String) async throws -> Bool {
        let startGeneration = contentGenerationProvider?()
        dismissActivePicker()

        guard let presenter = Self.topmostViewController() else {
            return false
        }

        let (tempDirectory, tempFileURL) = try Self.stagePrivateExportFile(
            from: sourceURL,
            suggestedName: suggestedName
        )
        let standardizedDir = tempDirectory.standardizedFileURL
        trackedStagedExportDirectories.insert(standardizedDir)
        defer {
            trackedStagedExportDirectories.remove(standardizedDir)
            TransferFileHandoff.secureDelete(at: tempFileURL)
            try? FileManager.default.removeItem(at: standardizedDir)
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
            && !Task.isCancelled
            && contentGenerationProvider?() == startGeneration
    }

    func pickSendFileURL() async throws -> URL? {
        dismissActivePicker()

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

    /// Dismisses only an active document picker/exporter without deleting unrelated staged Send
    /// or attachment files that another flow may still be uploading or awaiting reprompt on.
    private func dismissActivePicker() {
        let current = activePickerSession
        activePickerSession = nil
        current?.cancelAndDismiss()
    }

    /// Cancels any active document picker/exporter, QR scanner, or WebAuthn session and purges all staged
    /// Send/attachment files (e.g. on lock, sign-out, or scene teardown).
    func cancelPendingDocumentOperations() {
        dismissActivePicker()
        activeQRScanner?.cancelAndDismiss()
        activeQRScanner = nil
        activeWebAuthnSession?.cancel()
        activeWebAuthnSession = nil
        cleanupStagedSendFile(at: nil)
        let exportDirs = trackedStagedExportDirectories
        trackedStagedExportDirectories.removeAll()
        for dir in exportDirs {
            Self.secureRemoveDirectory(dir)
        }
    }

    // MARK: - TOTP QR Code Scanning (Camera, Image Picker, Clipboard)

    func scanTOTPQRCodeWithCamera() async throws -> String? {
        let startGeneration = contentGenerationProvider?()
        dismissActivePicker()
        activeQRScanner?.cancelAndDismiss()
        activeQRScanner = nil

        guard AVCaptureDevice.default(for: .video) != nil else {
            throw VaultCoreError.invalidInput("Camera is not available on this device.")
        }

        let status = AVCaptureDevice.authorizationStatus(for: .video)
        switch status {
        case .authorized:
            break
        case .notDetermined:
            let granted = await AVCaptureDevice.requestAccess(for: .video)
            guard !Task.isCancelled, contentGenerationProvider?() == startGeneration else {
                return nil
            }
            guard granted else {
                throw VaultCoreError.invalidInput(
                    "Camera access is required to scan authenticator QR codes. Enable Camera access in Settings."
                )
            }
        case .denied, .restricted:
            throw VaultCoreError.invalidInput(
                "Camera access is disabled. Enable Camera access for OpenVault in Settings to scan QR codes."
            )
        @unknown default:
            throw VaultCoreError.invalidInput("Camera access is unavailable.")
        }

        guard !Task.isCancelled,
              contentGenerationProvider?() == startGeneration,
              let presenter = Self.topmostViewController() else {
            return nil
        }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let scanner = IOSQRCodeScannerViewController { [weak self] result in
                    self?.activeQRScanner = nil
                    continuation.resume(with: result)
                }
                let nav = UINavigationController(rootViewController: scanner)
                nav.modalPresentationStyle = .pageSheet
                nav.presentationController?.delegate = scanner
                self.activeQRScanner = scanner
                presenter.present(nav, animated: true)
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.activeQRScanner?.cancelAndDismiss()
                self?.activeQRScanner = nil
            }
        }
    }

    func pickTOTPQRCodeImageData() async throws -> Data? {
        let startGeneration = contentGenerationProvider?()
        dismissActivePicker()

        guard let presenter = Self.topmostViewController() else {
            return nil
        }

        let pickedURLs: [URL]? = await withCheckedContinuation { continuation in
            let picker = UIDocumentPickerViewController(
                forOpeningContentTypes: [.image],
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

        guard !Task.isCancelled,
              contentGenerationProvider?() == startGeneration,
              let url = pickedURLs?.first else {
            return nil
        }

        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed {
                url.stopAccessingSecurityScopedResource()
            }
        }

        let resourceValues = try url.resourceValues(forKeys: [.fileSizeKey])
        if let fileSize = resourceValues.fileSize, fileSize > TOTPQRCodeDecoder.maximumImageBytes {
            throw TOTPQRCodeError.imageTooLarge
        }

        let data = try Data(contentsOf: url)
        guard !Task.isCancelled, contentGenerationProvider?() == startGeneration else {
            return nil
        }
        return data
    }

    func readClipboardImageData() -> Data? {
        let pasteboard = UIPasteboard.general
        for typeIdentifier in [UTType.png.identifier, UTType.jpeg.identifier, UTType.heic.identifier, UTType.tiff.identifier] {
            if let data = pasteboard.data(forPasteboardType: typeIdentifier), !data.isEmpty {
                return data
            }
        }
        if let image = pasteboard.image,
           let pngData = image.pngData(),
           !pngData.isEmpty {
            return pngData
        }
        return nil
    }

    // MARK: - WebAuthn 2FA

    func performWebAuthnTwoFactorAssertion(
        _ challenge: WebAuthnTwoFactorChallenge
    ) async throws -> String? {
        activeWebAuthnSession?.cancel()
        activeWebAuthnSession = nil

        guard let anchor = Self.activeWindow() else {
            throw VaultCoreError.invalidInput("No active window available for WebAuthn verification.")
        }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let session = IOSWebAuthnAssertionSession(
                    challenge: challenge,
                    presentationAnchor: anchor
                ) { [weak self] result in
                    self?.activeWebAuthnSession = nil
                    continuation.resume(with: result)
                }
                self.activeWebAuthnSession = session
                session.start()
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.activeWebAuthnSession?.cancel()
                self?.activeWebAuthnSession = nil
            }
        }
    }

    // MARK: - Private Helpers

    private static func activeWindow() -> UIWindow? {
        let scenes = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
        let activeScene = scenes.first(where: { $0.activationState == .foregroundActive })
            ?? scenes.first(where: { $0.activationState == .foregroundInactive })
            ?? scenes.first
        return activeScene?.windows.first(where: { $0.isKeyWindow && $0.windowLevel == .normal })
            ?? activeScene?.windows.first(where: { $0.windowLevel == .normal && !$0.isHidden })
            ?? activeScene?.keyWindow
    }

    /// Walks the active foreground `UIWindowScene`'s key window presentation stack so
    /// `UIDocumentPickerViewController` presents cleanly even on top of nested SwiftUI `.sheet`s,
    /// skipping any view controller currently in the middle of being dismissed.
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
        while let presented = top?.presentedViewController, !presented.isBeingDismissed {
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

    private static func stagePrivateExportFile(
        from sourceURL: URL,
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
        try TransferFileHandoff.copyToPrivateFile(from: sourceURL, to: fileURL)
        try? FileManager.default.setAttributes(
            [
                .posixPermissions: NSNumber(value: 0o600),
                .protectionKey: FileProtectionType.complete,
            ],
            ofItemAtPath: fileURL.path
        )
        return (tempDirectory, fileURL)
    }

    private static func secureRemoveDirectory(_ directoryURL: URL) {
        let fm = FileManager.default
        if let contents = try? fm.contentsOfDirectory(at: directoryURL, includingPropertiesForKeys: nil) {
            for item in contents {
                TransferFileHandoff.secureDelete(at: item)
            }
        }
        try? fm.removeItem(at: directoryURL)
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

@MainActor
private final class IOSWebAuthnAssertionSession: NSObject,
    ASAuthorizationControllerDelegate,
    ASAuthorizationControllerPresentationContextProviding {
    private let anchor: ASPresentationAnchor
    private var controller: ASAuthorizationController?
    private var completion: ((Result<String?, Error>) -> Void)?

    init(
        challenge: WebAuthnTwoFactorChallenge,
        presentationAnchor: ASPresentationAnchor,
        completion: @escaping (Result<String?, Error>) -> Void
    ) {
        self.anchor = presentationAnchor
        self.completion = completion
        super.init()

        let provider = ASAuthorizationSecurityKeyPublicKeyCredentialProvider(
            relyingPartyIdentifier: challenge.relyingPartyID
        )
        let request = provider.createCredentialAssertionRequest(challenge: challenge.challenge)
        request.userVerificationPreference = Self.mapUserVerification(challenge.userVerification)
        if !challenge.allowCredentials.isEmpty {
            request.allowedCredentials = challenge.allowCredentials.map { cred in
                ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor(
                    credentialID: cred.id,
                    transports: Self.mapTransports(cred.transports)
                )
            }
        }

        let controller = ASAuthorizationController(authorizationRequests: [request])
        controller.delegate = self
        controller.presentationContextProvider = self
        self.controller = controller
    }

    func start() {
        controller?.performRequests()
    }

    func cancel() {
        controller?.cancel()
        finish(.success(nil))
    }

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        anchor
    }

    func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        guard let credential = authorization.credential as? any ASAuthorizationPublicKeyCredentialAssertion else {
            finish(.failure(VaultCoreError.invalidInput("Unexpected WebAuthn credential response.")))
            return
        }
        let assertion = WebAuthnTwoFactorAssertion(
            credentialID: credential.credentialID,
            authenticatorData: credential.rawAuthenticatorData,
            clientDataJSON: credential.rawClientDataJSON,
            signature: credential.signature,
            userHandle: credential.userID
        )
        do {
            finish(.success(try assertion.encodedBitwardenToken()))
        } catch {
            finish(.failure(error))
        }
    }

    func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithError error: any Error
    ) {
        if let authError = error as? ASAuthorizationError, authError.code == .canceled {
            finish(.success(nil))
            return
        }
        finish(.failure(error))
    }

    private func finish(_ result: Result<String?, Error>) {
        guard let completion else { return }
        self.completion = nil
        self.controller = nil
        completion(result)
    }

    private static func mapUserVerification(
        _ raw: String?
    ) -> ASAuthorizationPublicKeyCredentialUserVerificationPreference {
        switch raw?.lowercased() {
        case "required":
            return .required
        case "discouraged":
            return .discouraged
        default:
            return .preferred
        }
    }

    private static func mapTransports(
        _ raw: [String]
    ) -> [ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor.Transport] {
        let mapped: [ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor.Transport] = raw.compactMap { t in
            switch t.lowercased() {
            case "usb": return .usb
            case "nfc": return .nfc
            case "ble": return .bluetooth
            default: return nil
            }
        }
        return mapped.isEmpty
            ? ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor.Transport.allSupported
            : mapped
    }
}
