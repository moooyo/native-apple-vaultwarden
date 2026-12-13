import AppKit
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

    /// Dismisses any open `NSOpenPanel` / `NSSavePanel` immediately (for example on lock,
    /// sign-out, or account switch) so stale panels cannot read or export decrypted data.
    func cancelActiveFilePanel() {
        activePanel?.cancel(nil)
        activePanel = nil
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

    /// Under Option A, `OpenVaultCore.xpc` owns Touch ID presentation and Secure Enclave
    /// unwrapping directly so `OpenVault.app` requires zero Keychain entitlements and never
    /// touches unlock key material.
    func evaluateBiometricsForUnlock(reason: String) async throws -> Data? {
        _ = reason
        return nil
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
}
