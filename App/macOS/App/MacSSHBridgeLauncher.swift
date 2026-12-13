import Foundation
import os
import ServiceManagement

/// Manages registration of the embedded `OpenVaultSSHBridge` `SMAppService` LaunchAgent
/// from the containing `OpenVault.app` bundle (requires zero additional entitlements).
@MainActor
enum MacSSHBridgeServiceController {
    static var launchAgentPlistName: String {
        if let configured = Bundle.main.object(forInfoDictionaryKey: "OpenVaultSSHBridgeLaunchAgentPlist") as? String {
            let trimmed = configured.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty, !trimmed.contains("$("), !trimmed.contains("${") {
                return trimmed
            }
        }
        return "dev.moooyo.openvault.ssh-bridge.plist"
    }

    private static let logger = Logger(
        subsystem: Bundle.main.bundleIdentifier ?? "dev.moooyo.openvault",
        category: "SSHBridge"
    )

    static func syncRegistration(enabled: Bool) {
        let service = SMAppService.agent(plistName: launchAgentPlistName)
        if enabled {
            if service.status != .enabled {
                do {
                    try service.register()
                    logger.notice("Registered OpenVaultSSHBridge SMAppService LaunchAgent.")
                } catch {
                    logger.error("Failed to register OpenVaultSSHBridge LaunchAgent: \(error.localizedDescription, privacy: .private)")
                }
            }
        } else if service.status == .enabled || service.status == .requiresApproval {
            do {
                try service.unregister()
                logger.notice("Unregistered OpenVaultSSHBridge SMAppService LaunchAgent.")
            } catch {
                logger.error("Failed to unregister OpenVaultSSHBridge LaunchAgent: \(error.localizedDescription, privacy: .private)")
            }
        }
    }
}
