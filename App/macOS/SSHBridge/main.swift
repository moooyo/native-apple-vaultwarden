import AppKit
import Darwin
import Foundation
import os
import VaultCoreAPI
import VaultProtocol

/// Tracks the currently connected `OpenVaultCore.xpc` signer connection and wakes
/// `OpenVault.app` on demand whenever an SSH `SIGN_REQUEST` arrives while Core is idle.
final class SSHBridgeSignerHub: NSObject, NSXPCListenerDelegate, OpenVaultSSHBridgeXPCProtocol, @unchecked Sendable {
    private final class SendableConnBox: @unchecked Sendable {
        let id = UUID()
        let connection: NSXPCConnection
        init(_ connection: NSXPCConnection) { self.connection = connection }
    }

    private struct State: Sendable {
        var activeConnection: SendableConnBox?
        var waiters: [UUID: CheckedContinuation<SendableConnBox?, Never>] = [:]
    }

    private let state = OSAllocatedUnfairLock(initialState: State())
    private let logger = Logger(subsystem: "dev.moooyo.openvault.ssh-bridge", category: "SignerHub")
    private let hostBundleID: String
    private let coreBundleID: String
    private let teamID: String
    var onReloadIdentities: (@Sendable () -> Void)?

    init(hostBundleID: String, coreBundleID: String, teamID: String) {
        self.hostBundleID = hostBundleID
        self.coreBundleID = coreBundleID
        self.teamID = teamID
        super.init()
    }

    // MARK: - NSXPCListenerDelegate

    func listener(
        _ listener: NSXPCListener,
        shouldAcceptNewConnection newConnection: NSXPCConnection
    ) -> Bool {
        _ = listener
        guard newConnection.effectiveUserIdentifier == Darwin.geteuid() else {
            logger.error("Rejected SSHBridge Mach connection from mismatched UID.")
            return false
        }

        // Enforce strict code-signing verification: only OpenVaultCore.xpc from our Team ID may register.
        guard !coreBundleID.isEmpty,
              !coreBundleID.contains("$("),
              teamID.count == 10,
              teamID.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else {
            logger.error("Rejected SSHBridge Mach connection: invalid code-signing metadata.")
            return false
        }
        let requirement = "anchor apple generic and identifier \"\(coreBundleID)\" and certificate leaf[subject.OU] = \"\(teamID)\""
        newConnection.setCodeSigningRequirement(requirement)

        newConnection.exportedInterface = NSXPCInterface(with: OpenVaultSSHBridgeXPCProtocol.self)
        newConnection.exportedObject = self
        newConnection.remoteObjectInterface = NSXPCInterface(with: OpenVaultSSHBridgeHostCallbackXPCProtocol.self)

        let box = SendableConnBox(newConnection)
        let boxID = box.id
        newConnection.invalidationHandler = { [weak self] in
            guard let self else { return }
            self.state.withLock { s in
                if s.activeConnection?.id == boxID {
                    s.activeConnection = nil
                }
            }
        }
        newConnection.interruptionHandler = { [weak self] in
            guard let self else { return }
            self.state.withLock { s in
                if s.activeConnection?.id == boxID {
                    s.activeConnection = nil
                }
            }
        }

        state.withLock { s in
            s.activeConnection = box
            let pending = s.waiters
            s.waiters.removeAll()
            for continuation in pending.values {
                continuation.resume(returning: box)
            }
        }

        newConnection.resume()
        return true
    }

    // MARK: - OpenVaultSSHBridgeXPCProtocol

    func registerHostSigner(_ reply: @escaping @Sendable (Bool) -> Void) {
        reply(true)
    }

    func ping(_ reply: @escaping @Sendable (Bool) -> Void) {
        reply(true)
    }

    func reloadIdentities(_ reply: @escaping @Sendable (Bool) -> Void) {
        onReloadIdentities?()
        reply(true)
    }

    // MARK: - Signing Relay + On-Demand Host Wakeup

    func relaySignRequest(_ request: SSHBridgeSignRequest) async -> SSHBridgeSignResponse {
        guard let requestData = try? XPCWireCodec.encode(request) else {
            return .denied("Failed to encode SSH sign request.")
        }

        let box: SendableConnBox?
        if let existing = state.withLock({ $0.activeConnection }) {
            box = existing
        } else {
            wakeHostAppForSigning()
            box = await waitForSignerConnection(timeout: .seconds(15))
        }

        guard let box else {
            return .denied("OpenVault signing core did not respond in time.")
        }

        return await withCheckedContinuation { continuation in
            let done = OSAllocatedUnfairLock(initialState: false)
            let finish: @Sendable (SSHBridgeSignResponse) -> Void = { response in
                let shouldResume = done.withLock { already -> Bool in
                    if already { return false }
                    already = true
                    return true
                }
                if shouldResume {
                    continuation.resume(returning: response)
                }
            }

            guard let proxy = box.connection.remoteObjectProxyWithErrorHandler({ _ in
                finish(.denied("Lost XPC connection to OpenVaultCore."))
            }) as? OpenVaultSSHBridgeHostCallbackXPCProtocol else {
                finish(.denied("Unable to obtain signer proxy."))
                return
            }

            proxy.performSSHSign(requestData) { responseData in
                if let decoded = try? XPCWireCodec.decode(SSHBridgeSignResponse.self, from: responseData) {
                    finish(decoded)
                } else {
                    finish(.denied("Malformed sign response."))
                }
            }
        }
    }

    private func wakeHostAppForSigning() {
        guard let appURL = NSWorkspace.shared.urlForApplication(withBundleIdentifier: hostBundleID) else {
            logger.error("Unable to locate OpenVault host app bundle (\(self.hostBundleID, privacy: .public)) for SSH sign wake.")
            return
        }
        let config = NSWorkspace.OpenConfiguration()
        config.activates = false
        config.arguments = ["--ssh-sign-wake"]
        NSWorkspace.shared.openApplication(at: appURL, configuration: config) { _, error in
            if let error {
                self.logger.error("Failed to wake OpenVault for SSH sign: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    private func waitForSignerConnection(timeout: Duration) async -> SendableConnBox? {
        let waiterID = UUID()
        return await withCheckedContinuation { continuation in
            let alreadyConnected: SendableConnBox? = state.withLock { s in
                if let existing = s.activeConnection {
                    return existing
                }
                s.waiters[waiterID] = continuation
                return nil
            }
            if let alreadyConnected {
                continuation.resume(returning: alreadyConnected)
                return
            }

            Task.detached { [weak self] in
                try? await Task.sleep(for: timeout)
                guard let self else { return }
                let timedOut = self.state.withLock { $0.waiters.removeValue(forKey: waiterID) }
                timedOut?.resume(returning: nil)
            }
        }
    }
}

// MARK: - LaunchAgent Entry Point

private func resolveRealUserHomeDirectory() -> URL {
    if let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir {
        return URL(fileURLWithPath: String(cString: dir), isDirectory: true)
    }
    return FileManager.default.homeDirectoryForCurrentUser
}

private let logger = Logger(subsystem: "dev.moooyo.openvault.ssh-bridge", category: "Main")

guard let appGroupID = Bundle.main.object(forInfoDictionaryKey: "OpenVaultAppGroupID") as? String,
      let groupURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID) else {
    logger.fault("OpenVaultSSHBridge: Shared App Group container unavailable.")
    Darwin._exit(1)
}

let hostBundleID = (Bundle.main.object(forInfoDictionaryKey: "OpenVaultHostBundleID") as? String) ?? "dev.moooyo.openvault"
let coreBundleID = (Bundle.main.object(forInfoDictionaryKey: "OpenVaultCoreBundleID") as? String) ?? "dev.moooyo.openvault.core"
let teamID = (Bundle.main.object(forInfoDictionaryKey: "OpenVaultDevelopmentTeam") as? String) ?? ""
let machServiceName = (Bundle.main.object(forInfoDictionaryKey: "OpenVaultSSHBridgeMachService") as? String)
    ?? "dev.moooyo.openvault.ssh-bridge"

let identitiesURL = groupURL
    .appendingPathComponent("ssh", isDirectory: true)
    .appendingPathComponent(SSHPublicIdentitySnapshotStore.fileName, isDirectory: false)

let groupSocketPath = groupURL.appendingPathComponent("ssh-agent.sock", isDirectory: false).path
let socketPath = groupSocketPath.utf8.count <= 103
    ? groupSocketPath
    : FileManager.default.temporaryDirectory.appendingPathComponent("openvault-ssh-agent.sock").path
let compatPath = resolveRealUserHomeDirectory()
    .appendingPathComponent(".bitwarden-ssh-agent.sock", isDirectory: false)
    .path

let hub = SSHBridgeSignerHub(
    hostBundleID: hostBundleID,
    coreBundleID: coreBundleID,
    teamID: teamID
)
let bridgeListener = SSHBridgeListener(
    socketPath: socketPath,
    compatSymlinkPath: compatPath,
    identitiesFileURL: identitiesURL,
    signRelay: { request in
        await hub.relaySignRequest(request)
    }
)
hub.onReloadIdentities = { [weak bridgeListener] in
    bridgeListener?.reconcileCompatSymlink()
}

do {
    try bridgeListener.start()
} catch {
    logger.fault("OpenVaultSSHBridge failed to start Unix socket listener: \(error.localizedDescription, privacy: .public)")
    Darwin._exit(1)
}

let xpcListener = NSXPCListener(machServiceName: machServiceName)
xpcListener.delegate = hub
xpcListener.resume()

dispatchMain()
