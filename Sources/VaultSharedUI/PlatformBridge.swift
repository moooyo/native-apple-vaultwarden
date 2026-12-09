import Foundation
#if os(macOS)
import LocalAuthentication
#endif
import SwiftUI
import VaultCoreAPI
import VaultProtocol

/// Platform-specific capabilities injected by thin L4 app shells (`OpenVault-macOS` and
/// `OpenVault-iOS`) into `VaultSharedUI` views. Keeps L3 strictly decoupled from L4 targets.
@MainActor
public protocol PlatformBridge: AnyObject, Sendable {
    /// Copies `value` to the system pasteboard using platform privacy flags
    /// (`localOnly` + expiration on iOS; concealed/transient/no-Universal-Clipboard on macOS).
    func copySecret(_ value: String, lifetime: TimeInterval?)

    /// Copies a non-secret share link or identifier.
    func copyPlaintext(_ value: String)

    /// Evaluates local biometrics and optionally returns an `LAContext.externalizedContext`
    /// token for cross-XPC Secure Enclave unwrapping on macOS.
    func evaluateBiometricsForUnlock(reason: String) async throws -> Data?

    #if os(macOS)
    /// Whether this bridge supports macOS embedded `LAAuthenticationView` passive Touch ID.
    var supportsEmbeddedTouchIDView: Bool { get }

    /// Evaluates biometrics using an `LAContext` paired with `LAAuthenticationView`,
    /// automatically falling back to a fresh system dialog if macOS rejects embedded presentation (`-1007`).
    func evaluateBiometricsForUnlock(
        embeddedContext: LAContext,
        reason: String,
        onFallbackToSystemDialog: @escaping @MainActor () -> Void
    ) async throws -> Data?
    #endif

    /// Whether this platform shell supports the local macOS SSH agent UI.
    var supportsSSHAgent: Bool { get }

    /// Whether system AutoFill / Passkey settings are active in this build profile.
    var supportsSystemAutoFill: Bool { get }

    /// Runtime build profile (`local` vs `signed`) displayed in Settings.
    var runtimeProfile: CoreRuntimeProfile { get }

    /// Presents a platform file importer and returns the selected file's bytes and filename.
    func pickImportFile() async throws -> (data: Data, fileName: String)?

    /// Presents a platform file exporter to save `data` with `suggestedName`.
    func saveExportFile(_ data: Data, suggestedName: String) async throws -> Bool

    /// Presents a file picker for Send file upload and returns a security-scoped URL.
    func pickSendFileURL() async throws -> URL?
}

#if os(macOS)
public extension PlatformBridge {
    var supportsEmbeddedTouchIDView: Bool { false }

    func evaluateBiometricsForUnlock(
        embeddedContext: LAContext,
        reason: String,
        onFallbackToSystemDialog: @escaping @MainActor () -> Void
    ) async throws -> Data? {
        onFallbackToSystemDialog()
        return try await evaluateBiometricsForUnlock(reason: reason)
    }
}
#endif

/// Default no-op bridge for previews and headless tests.
@MainActor
public final class PreviewPlatformBridge: PlatformBridge {
    public let supportsSSHAgent: Bool
    public let supportsSystemAutoFill: Bool
    public let runtimeProfile: CoreRuntimeProfile

    nonisolated public init(
        supportsSSHAgent: Bool = false,
        supportsSystemAutoFill: Bool = false,
        runtimeProfile: CoreRuntimeProfile = .local
    ) {
        self.supportsSSHAgent = supportsSSHAgent
        self.supportsSystemAutoFill = supportsSystemAutoFill
        self.runtimeProfile = runtimeProfile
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
