import Foundation
import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Platform-specific capabilities injected by thin L4 app shells (`OpenVault-macOS` and
/// `OpenVault-iOS`) into `VaultSharedUI` views. Keeps L3 strictly decoupled from L4 targets.
@MainActor
public protocol PlatformBridge: AnyObject, Sendable {
    /// Copies `value` to the system pasteboard using platform privacy flags
    /// (`localOnly` + expiration on iOS; concealed/transient/no-Universal-Clipboard on macOS).
    func copySecret(_ value: String, lifetime: TimeInterval?)

    /// Copies a non-secret share link or identifier.
    func copyPlaintext(_ value: String)

    /// Evaluates platform biometrics when the UI process participates in authentication, or
    /// returns `nil` when Core owns biometric presentation directly (macOS Option A).
    func evaluateBiometricsForUnlock(reason: String) async throws -> Data?

    /// Whether this platform shell supports the local macOS SSH agent UI.
    var supportsSSHAgent: Bool { get }

    /// Whether system AutoFill / Passkey settings are active in this platform shell.
    var supportsSystemAutoFill: Bool { get }

    /// Presents a platform file importer and returns the selected file's bytes and filename.
    func pickImportFile() async throws -> (data: Data, fileName: String)?

    /// Presents a platform file exporter to save `data` with `suggestedName`.
    func saveExportFile(_ data: Data, suggestedName: String) async throws -> Bool

    /// Presents a file picker for Send file upload and returns a security-scoped URL.
    func pickSendFileURL() async throws -> URL?

    /// Deletes a temporary Send staging file (or all tracked staged Send files when `url` is `nil`).
    func cleanupStagedSendFile(at url: URL?)

    /// Performs a native WebAuthn / FIDO2 security-key or passkey assertion for 2FA sign-in
    /// and returns the Bitwarden-formatted `twoFactorToken` JSON string, or `nil` if cancelled.
    func performWebAuthnTwoFactorAssertion(_ challenge: WebAuthnTwoFactorChallenge) async throws -> String?
}

public extension PlatformBridge {
    func cleanupStagedSendFile(at url: URL?) {}
    func performWebAuthnTwoFactorAssertion(_ challenge: WebAuthnTwoFactorChallenge) async throws -> String? {
        _ = challenge
        return nil
    }
}

/// Default no-op bridge for previews and headless tests.
@MainActor
public final class PreviewPlatformBridge: PlatformBridge {
    public let supportsSSHAgent: Bool
    public let supportsSystemAutoFill: Bool

    nonisolated public init(
        supportsSSHAgent: Bool = false,
        supportsSystemAutoFill: Bool = true
    ) {
        self.supportsSSHAgent = supportsSSHAgent
        self.supportsSystemAutoFill = supportsSystemAutoFill
    }

    public func copySecret(_ value: String, lifetime: TimeInterval?) {}
    public func copyPlaintext(_ value: String) {}
    public func evaluateBiometricsForUnlock(reason: String) async throws -> Data? { nil }
    public func pickImportFile() async throws -> (data: Data, fileName: String)? { nil }
    public func saveExportFile(_ data: Data, suggestedName: String) async throws -> Bool { false }
    public func pickSendFileURL() async throws -> URL? { nil }
}

private struct PlatformBridgeKey: EnvironmentKey {
    static let defaultValue: any PlatformBridge = PreviewPlatformBridge()
}

public extension EnvironmentValues {
    @MainActor
    var platformBridge: any PlatformBridge {
        get { self[PlatformBridgeKey.self] }
        set { self[PlatformBridgeKey.self] = newValue }
    }
}
