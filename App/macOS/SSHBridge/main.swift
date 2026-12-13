import Darwin
import Dispatch
import Foundation
import os
import VaultCoreAPI
import VaultPrimitives

// MARK: - Direct Mach XPC Client to OpenVaultCore (`core-ssh`)

/// Lightweight `CoreRPCClientTransport` connecting `OpenVaultSSHBridge` directly to
/// `OpenVaultCore.app`'s isolated `core-ssh` Mach service (`launchd` on-demand activation).
final class SSHBridgeCoreClient: CoreRPCClientTransport, @unchecked Sendable {
    private final class SendableConnBox: @unchecked Sendable {
        let id = UUID()
        let connection: NSXPCConnection
        init(_ connection: NSXPCConnection) { self.connection = connection }
    }

    private final class TransportBridge: CoreRPCClientTransport, @unchecked Sendable {
        weak var owner: SSHBridgeCoreClient?

        func send(
            requestData: Data,
            metadata: CoreRPCMethodMetadata,
            schemaVersion: UInt16,
            schemaDigest: UInt64,
            biometricRequestID: UUID?
        ) async throws -> Data {
            guard let owner else {
                throw VaultCoreError.storage("SSHBridgeCoreClient was deallocated.")
            }
            return try await owner.send(
                requestData: requestData,
                metadata: metadata,
                schemaVersion: schemaVersion,
                schemaDigest: schemaDigest,
                biometricRequestID: biometricRequestID
            )
        }
    }

    private struct State: Sendable {
        var activeConnection: SendableConnBox?
        var inFlightCount: Int = 0
    }

    private let coreSSHMachService: String
    private let codeSigningRequirement: String
    private let state = OSAllocatedUnfairLock(initialState: State())
    private let rpcClient: CoreSSHServiceRPCClient
    private let logger = Logger(
        subsystem: "dev.moooyo.openvault.ssh-bridge",
        category: "CoreSSHClient"
    )

    init(
        coreSSHMachService: String,
        coreBundleID: String,
        teamID: String
    ) {
        self.coreSSHMachService = coreSSHMachService
        self.codeSigningRequirement = "anchor apple generic and identifier \"\(coreBundleID)\" and certificate leaf[subject.OU] = \"\(teamID)\""
        let bridge = TransportBridge()
        self.rpcClient = CoreSSHServiceRPCClient(transport: bridge)
        bridge.owner = self
    }

    deinit {
        let existing = state.withLock { s -> SendableConnBox? in
            let box = s.activeConnection
            s.activeConnection = nil
            return box
        }
        existing?.connection.invalidate()
    }

    /// Relays an OpenSSH `SIGN_REQUEST` directly to `OpenVaultCore.app` over `core-ssh`.
    /// `launchd` automatically spawns `OpenVaultCore.app` on demand if it is not running.
    func signSSHRequest(_ request: SSHBridgeSignRequest) async -> SSHBridgeSignResponse {
        let requestID = request.requestID
        return await withTaskCancellationHandler {
            do {
                return try await rpcClient.signSSHRequest(request)
            } catch let coreError as VaultCoreError {
                return .denied(LogRedaction.redact(coreError.localizedDescription))
            } catch {
                return .denied(LogRedaction.redact(error.localizedDescription))
            }
        } onCancel: { [weak self] in
            self?.sendOutOfBandCancel(requestID: requestID)
        }
    }

    // MARK: - CoreRPCClientTransport

    func send(
        requestData: Data,
        metadata: CoreRPCMethodMetadata,
        schemaVersion: UInt16,
        schemaDigest: UInt64,
        biometricRequestID: UUID?
    ) async throws -> Data {
        _ = metadata
        _ = schemaVersion
        _ = schemaDigest
        _ = biometricRequestID

        let box = acquireConnection()
        defer { releaseConnectionIfIdle(boxID: box.id) }

        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            let done = OSAllocatedUnfairLock(initialState: false)
            let resumeOnce: @Sendable (Result<Data, Error>) -> Void = { result in
                let shouldResume = done.withLock { already -> Bool in
                    if already { return false }
                    already = true
                    return true
                }
                if shouldResume {
                    continuation.resume(with: result)
                }
            }

            guard let proxy = box.connection.remoteObjectProxyWithErrorHandler({ [weak self] error in
                self?.invalidateConnection(boxID: box.id)
                resumeOnce(
                    .failure(
                        VaultCoreError.storage(
                            "core-ssh transport error: \(LogRedaction.redact(error.localizedDescription))"
                        )
                    )
                )
            }) as? OpenVaultCoreSSHXPCProtocol else {
                invalidateConnection(boxID: box.id)
                resumeOnce(.failure(VaultCoreError.storage("Unable to obtain core-ssh XPC proxy.")))
                return
            }

            proxy.invokeSSH(requestData) { responseData, errorMessage in
                if let errorMessage {
                    resumeOnce(.failure(VaultCoreError.storage(LogRedaction.redact(errorMessage))))
                    return
                }
                guard let responseData else {
                    resumeOnce(.failure(VaultCoreError.storage("Empty core-ssh XPC response.")))
                    return
                }
                resumeOnce(.success(responseData))
            }
        }
    }

    private func sendOutOfBandCancel(requestID: UUID) {
        let box = state.withLock { $0.activeConnection }
        guard let proxy = box?.connection.remoteObjectProxyWithErrorHandler({ _ in })
            as? OpenVaultCoreSSHXPCProtocol else {
            return
        }
        proxy.cancelSSHRequest(requestID.uuidString)
    }

    private func acquireConnection() -> SendableConnBox {
        state.withLock { s in
            s.inFlightCount += 1
            if let existing = s.activeConnection {
                return existing
            }

            let connection = NSXPCConnection(machServiceName: coreSSHMachService, options: [])
            connection.setCodeSigningRequirement(codeSigningRequirement)
            connection.remoteObjectInterface = NSXPCInterface(with: OpenVaultCoreSSHXPCProtocol.self)

            let box = SendableConnBox(connection)
            let boxID = box.id

            connection.interruptionHandler = { [weak self] in
                self?.logger.notice("core-ssh Mach connection interrupted (Core exited or restarted).")
                self?.invalidateConnection(boxID: boxID)
            }
            connection.invalidationHandler = { [weak self] in
                self?.state.withLock { inner in
                    if inner.activeConnection?.id == boxID {
                        inner.activeConnection = nil
                    }
                }
            }

            s.activeConnection = box
            connection.resume()
            return box
        }
    }

    private func releaseConnectionIfIdle(boxID: UUID) {
        let toInvalidate: SendableConnBox? = state.withLock { s in
            s.inFlightCount = max(0, s.inFlightCount - 1)
            guard s.inFlightCount == 0, s.activeConnection?.id == boxID else {
                return nil
            }
            let current = s.activeConnection
            s.activeConnection = nil
            return current
        }
        toInvalidate?.connection.invalidate()
    }

    private func invalidateConnection(boxID: UUID) {
        let toInvalidate: SendableConnBox? = state.withLock { s in
            guard s.activeConnection?.id == boxID else { return nil }
            let current = s.activeConnection
            s.activeConnection = nil
            return current
        }
        toInvalidate?.connection.invalidate()
    }
}

// MARK: - DispatchSource Watcher on <AppGroup>/ssh/

/// Watches `<AppGroup>/ssh/` via `DispatchSource.makeFileSystemObjectSource` so atomic
/// replacements of `identities.bin` by `OpenVaultCore.app` automatically reconcile the
/// `~/.bitwarden-ssh-agent.sock` compatibility symlink with zero reverse IPC.
final class SSHIdentitiesDirectoryWatcher: @unchecked Sendable {
    private let directoryURL: URL
    private let onChange: @Sendable () -> Void
    private let queue = DispatchQueue(label: "dev.moooyo.openvault.ssh-bridge.dirwatch", qos: .utility)
    private let logger = Logger(subsystem: "dev.moooyo.openvault.ssh-bridge", category: "DirWatcher")
    private var source: DispatchSourceFileSystemObject?

    init(directoryURL: URL, onChange: @escaping @Sendable () -> Void) {
        self.directoryURL = directoryURL
        self.onChange = onChange
    }

    deinit {
        stop()
    }

    func start() {
        queue.async { [weak self] in
            self?.installWatcherLocked()
        }
    }

    func stop() {
        queue.sync {
            source?.cancel()
            source = nil
        }
    }

    private func installWatcherLocked() {
        source?.cancel()
        source = nil

        do {
            try FileManager.default.createDirectory(
                at: directoryURL,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
            )
        } catch {
            logger.error("Unable to ensure SSH identities directory exists: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
            return
        }

        let fd = Darwin.open(directoryURL.path, O_EVTONLY | O_CLOEXEC)
        guard fd >= 0 else {
            logger.error("Unable to open SSH identities directory for DispatchSource watch (errno=\(errno, privacy: .public)).")
            return
        }

        let fsSource = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .rename, .delete, .extend, .attrib],
            queue: queue
        )
        fsSource.setEventHandler { [weak self, weak fsSource] in
            guard let self else { return }
            let flags = fsSource?.data ?? []
            self.onChange()
            if flags.contains(.delete) || flags.contains(.rename) {
                self.installWatcherLocked()
            }
        }
        fsSource.setCancelHandler {
            _ = Darwin.close(fd)
        }
        source = fsSource
        fsSource.resume()
    }
}

// MARK: - LaunchAgent Entry Point

private func resolveRealUserHomeDirectory() -> URL {
    if let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir {
        return URL(fileURLWithPath: String(cString: dir), isDirectory: true)
    }
    return FileManager.default.homeDirectoryForCurrentUser
}

private func validatedInfoString(_ key: String) -> String? {
    guard let raw = Bundle.main.object(forInfoDictionaryKey: key) as? String else {
        return nil
    }
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty,
          !trimmed.contains("$("),
          !trimmed.contains("${"),
          !trimmed.contains("__"),
          !trimmed.contains("\""),
          !trimmed.contains("'"),
          !trimmed.contains("\\") else {
        return nil
    }
    return trimmed
}

private let logger = Logger(subsystem: "dev.moooyo.openvault.ssh-bridge", category: "Main")

guard let appGroupID = validatedInfoString("OpenVaultAppGroupID"),
      let groupURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID) else {
    logger.fault("OpenVaultSSHBridge: Shared App Group container unavailable.")
    Darwin._exit(1)
}

guard let coreBundleID = validatedInfoString("OpenVaultCoreBundleID"),
      let teamID = validatedInfoString("OpenVaultDevelopmentTeam"),
      teamID.count == 10,
      teamID.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }),
      let coreSSHMachService = validatedInfoString("OpenVaultCoreSSHMachService") else {
    logger.fault("OpenVaultSSHBridge: missing or invalid code-signing / core-ssh Mach service metadata.")
    Darwin._exit(1)
}

let sshDirectoryURL = groupURL.appendingPathComponent("ssh", isDirectory: true)
let identitiesURL = sshDirectoryURL.appendingPathComponent(
    SSHPublicIdentitySnapshotStore.fileName,
    isDirectory: false
)

let groupSocketPath = groupURL.appendingPathComponent("ssh-agent.sock", isDirectory: false).path
let socketPath = groupSocketPath.utf8.count <= 103
    ? groupSocketPath
    : FileManager.default.temporaryDirectory.appendingPathComponent("openvault-ssh-agent.sock").path
let compatPath = resolveRealUserHomeDirectory()
    .appendingPathComponent(".bitwarden-ssh-agent.sock", isDirectory: false)
    .path

let coreClient = SSHBridgeCoreClient(
    coreSSHMachService: coreSSHMachService,
    coreBundleID: coreBundleID,
    teamID: teamID
)

let bridgeListener = SSHBridgeListener(
    socketPath: socketPath,
    compatSymlinkPath: compatPath,
    identitiesFileURL: identitiesURL,
    signRelay: { request in
        await coreClient.signSSHRequest(request)
    }
)

let directoryWatcher = SSHIdentitiesDirectoryWatcher(directoryURL: sshDirectoryURL) { [weak bridgeListener] in
    bridgeListener?.reconcileCompatSymlink()
}

do {
    try bridgeListener.start()
} catch {
    logger.fault("OpenVaultSSHBridge failed to start Unix socket listener: \(LogRedaction.redact(error.localizedDescription), privacy: .public)")
    Darwin._exit(1)
}

directoryWatcher.start()

withExtendedLifetime((coreClient, bridgeListener, directoryWatcher)) {
    dispatchMain()
}
