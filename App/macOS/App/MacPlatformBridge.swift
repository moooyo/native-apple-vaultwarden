import AppKit
import AuthenticationServices
import Foundation
import UniformTypeIdentifiers
import VaultCoreAPI
import VaultPrimitives
import VaultUI

/// macOS L4 implementation of `PlatformBridge`, injecting privacy-hardened pasteboard,
/// Option A Core-owned biometric delegation, AppKit file panels, and build-profile flags
/// into shared L3 `VaultSharedUI` views.
@MainActor
final class MacPlatformBridge: PlatformBridge {
    let clipboard: MacClipboard
    let supportsSSHAgent: Bool = true
    let supportsSystemAutoFill: Bool = true
    var localeProvider: (() -> Locale?)?
    var contentGenerationProvider: (() -> UUID)?

    private weak var activePanel: NSSavePanel?

    init(clipboard: MacClipboard) {
        self.clipboard = clipboard
    }

    /// Dismisses any open `NSOpenPanel` / `NSSavePanel` and cancels any active WebAuthn
    /// assertion sheet immediately (for example on lock, sign-out, or account switch).
    func cancelActiveFilePanel() {
        activePanel?.cancel(nil)
        activePanel = nil
        activeWebAuthnSession?.cancel()
        activeWebAuthnSession = nil
    }

    private func localized(_ key: String.LocalizationValue) -> String {
        if let locale = localeProvider?() {
            var resource = LocalizedStringResource(key, bundle: .main)
            resource.locale = locale
            return String(localized: resource)
        }
        return String(localized: key, bundle: .main)
    }

    func copySecret(_ value: String, lifetime: TimeInterval?) {
        clipboard.copySecret(value, lifetime: lifetime)
    }

    func copyPlaintext(_ value: String) {
        clipboard.copyPlaintext(value)
    }

    func clearClipboardIfOwned() {
        clipboard.clearIfOwned()
    }

    func pickImportFile() async throws -> (data: Data, fileName: String)? {
        let startGeneration = contentGenerationProvider?()
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.json, .commaSeparatedText, .plainText, .data]
        panel.prompt = localized("Import")

        let response = await presentPanel(panel)
        guard response == .OK,
              contentGenerationProvider?() == startGeneration,
              let url = panel.url else {
            return nil
        }

        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed {
                url.stopAccessingSecurityScopedResource()
            }
        }

        let resourceValues = try url.resourceValues(forKeys: [.fileSizeKey])
        if let fileSize = resourceValues.fileSize, fileSize > 32 * 1024 * 1024 {
            throw NSError(
                domain: "OpenVault.Transfer",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: localized("Import file exceeds the 32 MiB size limit.")]
            )
        }

        let data = try Data(contentsOf: url)
        guard contentGenerationProvider?() == startGeneration else {
            return nil
        }
        return (data: data, fileName: url.lastPathComponent)
    }

    func saveExportFile(_ data: Data, suggestedName: String) async throws -> Bool {
        let startGeneration = contentGenerationProvider?()
        let panel = NSSavePanel()
        panel.nameFieldStringValue = suggestedName
        panel.canCreateDirectories = true
        panel.isExtensionHidden = false
        panel.prompt = localized("Export")

        let ext = (suggestedName as NSString).pathExtension
        if !ext.isEmpty, let contentType = UTType(filenameExtension: ext) {
            panel.allowedContentTypes = [contentType]
        }

        let response = await presentPanel(panel)
        guard response == .OK,
              contentGenerationProvider?() == startGeneration,
              let url = panel.url else {
            return false
        }

        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed {
                url.stopAccessingSecurityScopedResource()
            }
        }

        try Self.writePrivateFile(data, to: url)
        return true
    }

    func saveExportFile(at sourceURL: URL, suggestedName: String) async throws -> Bool {
        let startGeneration = contentGenerationProvider?()
        let panel = NSSavePanel()
        panel.nameFieldStringValue = suggestedName
        panel.canCreateDirectories = true
        panel.isExtensionHidden = false
        panel.prompt = localized("Export")

        let ext = (suggestedName as NSString).pathExtension
        if !ext.isEmpty, let contentType = UTType(filenameExtension: ext) {
            panel.allowedContentTypes = [contentType]
        }

        let response = await presentPanel(panel)
        guard response == .OK,
              !Task.isCancelled,
              contentGenerationProvider?() == startGeneration,
              let url = panel.url else {
            return false
        }

        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed {
                url.stopAccessingSecurityScopedResource()
            }
        }

        try TransferFileHandoff.copyToPrivateFile(from: sourceURL, to: url)
        return true
    }

    /// Writes `data` directly to `url` with strict owner-only (`0o600`) POSIX permissions
    /// enforced before any plaintext bytes are written to disk.
    private static func writePrivateFile(_ data: Data, to url: URL) throws {
        let path = url.path
        let fd = Darwin.open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, mode_t(0o600))
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        defer { _ = Darwin.close(fd) }

        guard Darwin.fchmod(fd, mode_t(0o600)) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var remaining = rawBuffer.count
            var offset = 0
            while remaining > 0 {
                let written = Darwin.write(fd, base.advanced(by: offset), remaining)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
                }
                offset += written
                remaining -= written
            }
        }

        _ = Darwin.fsync(fd)
    }

    func pickSendFileURL() async throws -> URL? {
        let startGeneration = contentGenerationProvider?()
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.prompt = localized("Select File")

        let response = await presentPanel(panel)
        guard response == .OK,
              contentGenerationProvider?() == startGeneration else {
            return nil
        }
        return panel.url
    }

    // MARK: - TOTP QR Code Image Import (Zero-Camera-Entitlement macOS Option A)

    func pickTOTPQRCodeImageData() async throws -> Data? {
        let startGeneration = contentGenerationProvider?()
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.image]
        panel.prompt = localized("Scan QR Code")

        let response = await presentPanel(panel)
        guard response == .OK,
              contentGenerationProvider?() == startGeneration,
              let url = panel.url else {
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
        guard contentGenerationProvider?() == startGeneration else {
            return nil
        }
        return data
    }

    func readClipboardImageData() -> Data? {
        let pasteboard = NSPasteboard.general
        for type: NSPasteboard.PasteboardType in [.png, .tiff] {
            if let data = pasteboard.data(forType: type), !data.isEmpty {
                return data
            }
        }
        if let image = NSImage(pasteboard: pasteboard),
           let tiffData = image.tiffRepresentation,
           !tiffData.isEmpty {
            return tiffData
        }
        return nil
    }

    private func presentPanel(_ panel: NSSavePanel) async -> NSApplication.ModalResponse {
        activePanel?.cancel(nil)
        activePanel = panel
        defer {
            if activePanel === panel {
                activePanel = nil
            }
        }
        if let window = NSApp.keyWindow ?? NSApp.mainWindow {
            return await panel.beginSheetModal(for: window)
        }
        return await panel.begin()
    }

    // MARK: - WebAuthn 2FA

    private var activeWebAuthnSession: MacWebAuthnAssertionSession?

    func performWebAuthnTwoFactorAssertion(
        _ challenge: WebAuthnTwoFactorChallenge
    ) async throws -> String? {
        activeWebAuthnSession?.cancel()
        activeWebAuthnSession = nil

        guard let anchor = NSApp.keyWindow ?? NSApp.mainWindow ?? NSApp.windows.first else {
            throw VaultCoreError.invalidInput("No active window available for WebAuthn verification.")
        }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let session = MacWebAuthnAssertionSession(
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
}

@MainActor
private final class MacWebAuthnAssertionSession: NSObject,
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
