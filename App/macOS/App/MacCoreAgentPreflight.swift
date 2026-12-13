import Darwin
import Foundation
import os
import ServiceManagement

/// User-actionable startup issue preventing `OpenVault.app` from registering or connecting
/// to the embedded `OpenVaultCore.app` `SMAppService` Mach Agent.
enum CoreAgentPreflightIssue: Equatable, Sendable {
    case needsMoveToApplications(message: String)
    case requiresLoginItemApproval(message: String)
    case registrationFailed(message: String)

    var title: String {
        switch self {
        case .needsMoveToApplications:
            return "Move OpenVault to Applications"
        case .requiresLoginItemApproval:
            return "Background Service Approval Required"
        case .registrationFailed:
            return "Background Service Unavailable"
        }
    }

    var message: String {
        switch self {
        case .needsMoveToApplications(let message),
             .requiresLoginItemApproval(let message),
             .registrationFailed(let message):
            return message
        }
    }

    var canOpenLoginItemsSettings: Bool {
        if case .requiresLoginItemApproval = self {
            return true
        }
        return false
    }
}

enum CoreAgentPreflightStatus: Equatable, Sendable {
    case ready
    case issue(CoreAgentPreflightIssue)
}

/// Startup and upgrade preflight state machine for the `OpenVaultCore.app` `SMAppService` Mach Agent.
///
/// - Detects App Translocation (`/AppTranslocation/`) and read-only volumes (`MNT_RDONLY`).
/// - Registers `SMAppService.agent(plistName:)` on demand when `.notRegistered` / `.notFound`.
/// - Surfaces `.requiresApproval` with a direct System Settings Login Items shortcut.
/// - Refreshes stale Agent registrations across app upgrades when `handshake` detects a
///   `schemaVersion`, `schemaDigest`, or `CFBundleVersion` mismatch.
enum MacCoreAgentPreflight {
    private static let logger = Logger(
        subsystem: Bundle.main.bundleIdentifier ?? "dev.moooyo.openvault",
        category: "CoreAgentPreflight"
    )

    static var coreAgentPlistName: String {
        if let configured = Bundle.main.object(forInfoDictionaryKey: "OpenVaultCoreLaunchAgentPlist") as? String {
            let trimmed = configured.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty, !trimmed.contains("$("), !trimmed.contains("${") {
                return trimmed
            }
        }
        return "dev.moooyo.openvault.core.plist"
    }

    static var currentBundleVersion: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? "0"
    }

    /// Checks whether the running `OpenVault.app` bundle is translocated or mounted read-only.
    static func checkBundleLocation(bundlePath: String = Bundle.main.bundlePath) -> CoreAgentPreflightIssue? {
        if bundlePath.contains("/AppTranslocation/") {
            return .needsMoveToApplications(
                message: "OpenVault is running from a temporary App Translocation path. Move OpenVault.app into /Applications and relaunch so macOS can register the background core service."
            )
        }

        var fs = Darwin.statfs()
        let statResult: Int32 = bundlePath.withCString { cPath in
            statfs(cPath, &fs)
        }
        if statResult == 0 {
            if (fs.f_flags & UInt32(MNT_RDONLY)) != 0 {
                return .needsMoveToApplications(
                    message: "OpenVault is running from a read-only disk image or volume. Copy OpenVault.app into /Applications and relaunch."
                )
            }
        }
        return nil
    }

    /// Ensures the `OpenVaultCore.app` `SMAppService` Mach Agent is registered and enabled.
    static func ensureRegistered() -> CoreAgentPreflightStatus {
        if let locationIssue = checkBundleLocation() {
            logger.error("Core agent preflight failed bundle location check: \(locationIssue.title, privacy: .public)")
            return .issue(locationIssue)
        }

        let plistName = coreAgentPlistName
        let service = SMAppService.agent(plistName: plistName)

        switch service.status {
        case .enabled:
            return .ready

        case .requiresApproval:
            logger.notice("OpenVaultCore Mach Agent requires Login Items approval.")
            return .issue(
                .requiresLoginItemApproval(
                    message: "OpenVault Core is disabled in Login Items. Enable OpenVault in System Settings -> General -> Login Items & Extensions, then return to OpenVault."
                )
            )

        case .notRegistered, .notFound:
            do {
                try service.register()
                logger.notice("Registered OpenVaultCore SMAppService Mach Agent (\(plistName, privacy: .public)).")
            } catch {
                if service.status == .requiresApproval {
                    return .issue(
                        .requiresLoginItemApproval(
                            message: "OpenVault Core requires approval in System Settings -> General -> Login Items & Extensions."
                        )
                    )
                }
                logger.error("Failed to register OpenVaultCore Mach Agent: \(error.localizedDescription, privacy: .private)")
                return .issue(
                    .registrationFailed(
                        message: "Unable to register OpenVault Core background service: \(error.localizedDescription)"
                    )
                )
            }

            switch service.status {
            case .enabled:
                return .ready
            case .requiresApproval:
                return .issue(
                    .requiresLoginItemApproval(
                        message: "OpenVault Core requires approval in System Settings -> General -> Login Items & Extensions."
                    )
                )
            default:
                return .issue(
                    .registrationFailed(
                        message: "OpenVault Core background service did not become enabled after registration."
                    )
                )
            }

        @unknown default:
            return .issue(
                .registrationFailed(
                    message: "OpenVault Core background service reported an unknown registration state."
                )
            )
        }
    }

    /// Refreshes the LaunchAgent registration if `handshake` reports a schema or bundle version mismatch.
    static func refreshRegistrationIfNeeded(
        currentBundleVersion: String = MacCoreAgentPreflight.currentBundleVersion,
        coreBundleVersion: String,
        schemaVersionMatches: Bool,
        schemaDigestMatches: Bool
    ) -> CoreAgentPreflightStatus {
        if schemaVersionMatches && schemaDigestMatches && coreBundleVersion == currentBundleVersion {
            return .ready
        }
        logger.notice(
            "OpenVaultCore handshake mismatch (uiVersion=\(currentBundleVersion, privacy: .public), coreVersion=\(coreBundleVersion, privacy: .public), schemaVersionMatches=\(schemaVersionMatches, privacy: .public), schemaDigestMatches=\(schemaDigestMatches, privacy: .public)); refreshing SMAppService registration."
        )
        return forceReregister()
    }

    /// Unregisters and re-registers the `OpenVaultCore` Mach Agent so `launchd` loads the latest bundle.
    static func forceReregister() -> CoreAgentPreflightStatus {
        let plistName = coreAgentPlistName
        let service = SMAppService.agent(plistName: plistName)
        do {
            try service.unregister()
        } catch {
            logger.notice("Best-effort unregister before reregister returned: \(error.localizedDescription, privacy: .private)")
        }
        return ensureRegistered()
    }

    /// Opens macOS System Settings -> General -> Login Items & Extensions.
    @MainActor
    static func openLoginItemsSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }
}
