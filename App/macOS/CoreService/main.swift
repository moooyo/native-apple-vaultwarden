import Darwin
import Dispatch
import Foundation
import os
import VaultCore
import VaultCoreAPI
import VaultPrimitives

// MARK: - XPC Concurrency Transfer Wrappers

private struct UncheckedSendableFileHandle: @unchecked Sendable {
    let handle: FileHandle
}

private final class WeakXPCConnection: @unchecked Sendable {
    weak var value: NSXPCConnection?

    init(_ connection: NSXPCConnection?) {
        self.value = connection
    }
}

// MARK: - Info.plist Validation & Code-Signing Helpers

private enum CoreSigningValidator {
    static func validatedMachServiceName(forKey key: String) -> String? {
        guard let raw = Bundle.main.object(forInfoDictionaryKey: key) as? String else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.contains("$("),
              !trimmed.contains("${"),
              !trimmed.contains("__") else {
            return nil
        }
        return trimmed
    }

    static func makeCodeSigningRequirement(
        bundleIDInfoKey: String,
        teamIDInfoKey: String = "OpenVaultDevelopmentTeam"
    ) -> String? {
        guard let rawBundleID = Bundle.main.object(forInfoDictionaryKey: bundleIDInfoKey) as? String,
              let rawTeamID = Bundle.main.object(forInfoDictionaryKey: teamIDInfoKey) as? String else {
            return nil
        }
        let bundleID = rawBundleID.trimmingCharacters(in: .whitespacesAndNewlines)
        let teamID = rawTeamID.trimmingCharacters(in: .whitespacesAndNewlines)
        let isValidBundleID = !bundleID.isEmpty
            && !bundleID.contains("$(")
            && !bundleID.contains("${")
            && !bundleID.contains("\"")
            && !bundleID.contains("'")
            && !bundleID.contains("\\")
        let isValidTeamID = teamID.count == 10
            && teamID.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber) }
        guard isValidBundleID, isValidTeamID else {
            return nil
        }
        return "anchor apple generic and identifier \"\(bundleID)\" and certificate leaf[subject.OU] = \"\(teamID)\""
    }
}

// MARK: - Exported UI XPC Service Object (`core-ui`)

private enum FileStagingError: Error, Sendable {
    case nonRegularFile
    case exceedsLimit(Int)
    case ioFailure(String)
}

/// Exported per-connection `OpenVaultCoreXPCProtocol` handler on `core-ui` dispatching
/// `"OVRP"` binary plist `@CoreRPC` frames to `CoreUIServiceRPCDispatcher`.
final class CoreUIXPCExportedObject: NSObject, OpenVaultCoreXPCProtocol, @unchecked Sendable {
    private static let maximumRequestBytes = CoreRPCWireCodec.maximumFrameBytes

    private let compositionRoot: CoreServiceCompositionRoot
    private weak var connection: NSXPCConnection?
    private let activeBiometricTasks = OSAllocatedUnfairLock<[UUID: Task<Void, Never>]>(initialState: [:])
    private let registrationState = OSAllocatedUnfairLock<UUID?>(initialState: nil)

    init(
        compositionRoot: CoreServiceCompositionRoot,
        connection: NSXPCConnection
    ) {
        self.compositionRoot = compositionRoot
        self.connection = connection
        super.init()
    }

    /// Registers this UI connection in `compositionRoot` lazily on the first dispatched incoming
    /// message — AFTER `libxpc` has cryptographically enforced `setCodeSigningRequirement(_:)`.
    /// Prevents unauthenticated same-UID processes from hijacking the single-PID slot or receiving
    /// outbound reverse callbacks before code-signing verification executes.
    @discardableResult
    private func ensureAuthenticatedRegistration() -> Bool {
        if registrationState.withLock({ $0 != nil }) {
            return true
        }
        guard let conn = connection else { return false }
        let pid = conn.processIdentifier
        guard let handle = compositionRoot.tryRegisterUIClient(connection: conn, pid: pid) else {
            conn.invalidate()
            return false
        }
        let installed = registrationState.withLock { current -> Bool in
            if current != nil { return false }
            current = handle.id
            return true
        }
        if !installed {
            compositionRoot.handleUIClientDisconnected(id: handle.id)
        }
        return true
    }

    func takeRegisteredClientID() -> UUID? {
        registrationState.withLock { current in
            defer { current = nil }
            return current
        }
    }

    func invoke(
        _ requestData: Data,
        fileHandle: FileHandle?,
        reply: @escaping @Sendable (Data?, FileHandle?, String?) -> Void
    ) {
        let transferredHandle = fileHandle.map(UncheckedSendableFileHandle.init)

        guard ensureAuthenticatedRegistration() else {
            if let transferredHandle {
                try? transferredHandle.handle.close()
            }
            Self.replyCoreError(.locked, opcode: 0, to: reply)
            return
        }

        guard requestData.count <= Self.maximumRequestBytes else {
            if let transferredHandle {
                try? transferredHandle.handle.close()
            }
            Self.replyWireError(
                .frameTooLarge(actualBytes: requestData.count, maxBytes: Self.maximumRequestBytes),
                opcode: 0,
                to: reply
            )
            return
        }

        let inspection: CoreRPCHeaderInspection
        do {
            inspection = try CoreUIServiceRPCDispatcher<VaultCoreUIServiceAdapter>.inspectHeader(requestData)
        } catch let wireError as CoreRPCWireError {
            if let transferredHandle {
                try? transferredHandle.handle.close()
            }
            Self.replyWireError(wireError, opcode: 0, to: reply)
            return
        } catch {
            if let transferredHandle {
                try? transferredHandle.handle.close()
            }
            Self.replyWireError(
                .invalidFrame(LogRedaction.redact(error.localizedDescription)),
                opcode: 0,
                to: reply
            )
            return
        }

        let biometricRequestID = inspection.biometricRequestID
        let metadata = inspection.metadata

        let task = Task { [compositionRoot, activeBiometricTasks] in
            defer {
                if let biometricRequestID {
                    activeBiometricTasks.withLock { _ = $0.removeValue(forKey: biometricRequestID) }
                }
            }

            var stagedFileURL: URL?
            defer {
                if let stagedFileURL {
                    try? FileManager.default.removeItem(at: stagedFileURL)
                }
            }

            if let transferredHandle {
                guard metadata.stagedInputLimit > 0 else {
                    try? transferredHandle.handle.close()
                    Self.replyCoreError(
                        .invalidInput("Method \(metadata.name) does not accept a transferred FileHandle."),
                        opcode: metadata.opcode,
                        to: reply
                    )
                    return
                }
                do {
                    stagedFileURL = try Self.stageFileHandle(
                        transferredHandle.handle,
                        maximumBytes: metadata.stagedInputLimit
                    )
                } catch FileStagingError.nonRegularFile {
                    Self.replyCoreError(
                        .invalidInput("Transferred FileHandle must reference a regular file."),
                        opcode: metadata.opcode,
                        to: reply
                    )
                    return
                } catch FileStagingError.exceedsLimit(let limit) {
                    Self.replyCoreError(
                        .invalidInput("Transferred file exceeds the \(limit)-byte limit."),
                        opcode: metadata.opcode,
                        to: reply
                    )
                    return
                } catch FileStagingError.ioFailure(let message) {
                    Self.replyCoreError(
                        .storage(LogRedaction.redact(message)),
                        opcode: metadata.opcode,
                        to: reply
                    )
                    return
                } catch {
                    Self.replyCoreError(
                        .storage(LogRedaction.redact(error.localizedDescription)),
                        opcode: metadata.opcode,
                        to: reply
                    )
                    return
                }
            }

            let dispatcher: CoreUIServiceRPCDispatcher<VaultCoreUIServiceAdapter>
            do {
                dispatcher = try await compositionRoot.rpcDispatcher()
            } catch let coreError as VaultCoreError {
                Self.replyCoreError(coreError, opcode: metadata.opcode, to: reply)
                return
            } catch {
                Self.replyCoreError(
                    .storage(LogRedaction.redact(error.localizedDescription)),
                    opcode: metadata.opcode,
                    to: reply
                )
                return
            }

            let outgoingBox = CoreRPCFileHandleBox()
            let responseData = await CoreRPCServerContext.$outgoingFileHandleBox.withValue(outgoingBox) {
                await dispatcher.dispatch(
                    requestData,
                    stagedFileURL: stagedFileURL
                )
            }
            let outgoingHandle = outgoingBox.take()?.handle
            defer {
                if let outgoingHandle {
                    try? outgoingHandle.close()
                }
            }
            reply(responseData, outgoingHandle, nil)
        }
        if let biometricRequestID {
            activeBiometricTasks.withLock { $0[biometricRequestID] = task }
        }
    }

    func ping(_ reply: @escaping @Sendable (Bool) -> Void) {
        guard ensureAuthenticatedRegistration() else {
            reply(false)
            return
        }
        reply(true)
    }

    func handshake(_ reply: @escaping @Sendable (UInt16, UInt64, String) -> Void) {
        guard ensureAuthenticatedRegistration() else {
            reply(0, 0, "0")
            return
        }
        let bundleVersion = (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? "0"
        reply(
            CoreUIServiceMethodDescriptor.schemaVersion,
            CoreUIServiceMethodDescriptor.schemaDigest,
            bundleVersion
        )
    }

    func cancelBiometricAuth(_ requestID: String) {
        guard ensureAuthenticatedRegistration() else { return }
        guard let uuid = UUID(uuidString: requestID) else { return }
        let task = activeBiometricTasks.withLock { $0.removeValue(forKey: uuid) }
        task?.cancel()
    }

    func shutdownForLock(_ reply: @escaping @Sendable () -> Void) {
        guard ensureAuthenticatedRegistration() else {
            reply()
            return
        }
        compositionRoot.requestLockShutdownFromUI()

        Task { [compositionRoot] in
            if compositionRoot.activeSSHSignRequestCount == 0 {
                await compositionRoot.shutdownForLock()
                reply()
                CoreProcessLifecycle.scheduleFallbackExit()
            } else {
                reply()
            }
        }
    }

    // MARK: - File Staging & Reply Helpers

    private static func stageFileHandle(
        _ handle: FileHandle,
        maximumBytes: Int
    ) throws -> URL {
        defer { try? handle.close() }

        var st = stat()
        guard Darwin.fstat(handle.fileDescriptor, &st) == 0 else {
            throw FileStagingError.ioFailure("Unable to inspect transferred file descriptor (errno=\(errno)).")
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw FileStagingError.nonRegularFile
        }
        if st.st_size > Int64(maximumBytes) {
            throw FileStagingError.exceedsLimit(maximumBytes)
        }

        try? handle.seek(toOffset: 0)

        let stagingDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-xpc-staging", isDirectory: true)
        do {
            try FileManager.default.createDirectory(
                at: stagingDirectory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: NSNumber(value: 0o700)]
            )
        } catch {
            throw FileStagingError.ioFailure("Unable to prepare temporary file staging directory.")
        }

        let tempURL = stagingDirectory.appendingPathComponent(
            "staged-\(UUID().uuidString.lowercased()).tmp",
            isDirectory: false
        )

        let fd = Darwin.open(
            tempURL.path,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            0o600
        )
        guard fd >= 0 else {
            throw FileStagingError.ioFailure("Unable to create temporary staged file (errno=\(errno)).")
        }

        var closed = false
        var succeeded = false
        defer {
            if !closed {
                _ = Darwin.close(fd)
            }
            if !succeeded {
                try? FileManager.default.removeItem(at: tempURL)
            }
        }

        guard Darwin.fchmod(fd, 0o600) == 0 else {
            throw FileStagingError.ioFailure("Unable to restrict staged file permissions (errno=\(errno)).")
        }

        let chunkSize = 64 * 1024
        var totalWritten = 0

        while true {
            let chunk: Data?
            do {
                chunk = try handle.read(upToCount: chunkSize)
            } catch {
                throw FileStagingError.ioFailure("Unable to read transferred file descriptor.")
            }

            guard let chunk, !chunk.isEmpty else {
                break
            }

            totalWritten += chunk.count
            if totalWritten > maximumBytes {
                throw FileStagingError.exceedsLimit(maximumBytes)
            }

            let writeSucceeded = chunk.withUnsafeBytes { raw -> Bool in
                guard let base = raw.baseAddress else { return true }
                var offset = 0
                while offset < raw.count {
                    let written = Darwin.write(fd, base.advanced(by: offset), raw.count - offset)
                    if written < 0 {
                        if errno == EINTR { continue }
                        return false
                    }
                    if written == 0 {
                        return false
                    }
                    offset += written
                }
                return true
            }
            guard writeSucceeded else {
                throw FileStagingError.ioFailure("Unable to write staged file (errno=\(errno)).")
            }
        }

        guard Darwin.close(fd) == 0 else {
            closed = true
            throw FileStagingError.ioFailure("Unable to close staged file (errno=\(errno)).")
        }
        closed = true
        succeeded = true
        return tempURL
    }

    private static func replyCoreError(
        _ error: VaultCoreError,
        opcode: UInt16,
        to reply: @escaping @Sendable (Data?, FileHandle?, String?) -> Void
    ) {
        replyWireError(.coreError(error), opcode: opcode, to: reply)
    }

    private static func replyWireError(
        _ error: CoreRPCWireError,
        opcode: UInt16,
        to reply: @escaping @Sendable (Data?, FileHandle?, String?) -> Void
    ) {
        reply(
            CoreRPCWireCodec.encodeErrorResponseFrame(
                error,
                opcode: opcode,
                schemaVersion: CoreUIServiceMethodDescriptor.schemaVersion,
                schemaDigest: CoreUIServiceMethodDescriptor.schemaDigest
            ),
            nil,
            nil
        )
    }
}

// MARK: - Exported SSH XPC Service Object (`core-ssh`)

/// Exported per-connection `OpenVaultCoreSSHXPCProtocol` handler strictly on `core-ssh`,
/// serving ONLY `signSSHRequest` and `cancelSSHRequest` to `OpenVaultSSHBridge`.
final class CoreSSHXPCExportedObject: NSObject, OpenVaultCoreSSHXPCProtocol, @unchecked Sendable {
    private static let maximumRequestBytes = CoreRPCWireCodec.maximumFrameBytes

    private let compositionRoot: CoreServiceCompositionRoot
    private weak var connection: NSXPCConnection?
    private let registrationState = OSAllocatedUnfairLock<UUID?>(initialState: nil)

    init(
        compositionRoot: CoreServiceCompositionRoot,
        connection: NSXPCConnection
    ) {
        self.compositionRoot = compositionRoot
        self.connection = connection
        super.init()
    }

    @discardableResult
    private func ensureAuthenticatedRegistration() -> Bool {
        if registrationState.withLock({ $0 != nil }) {
            return true
        }
        guard let conn = connection else { return false }
        let pid = conn.processIdentifier
        guard let bridgeID = compositionRoot.tryRegisterSSHBridgeClient(pid: pid) else {
            conn.invalidate()
            return false
        }
        let installed = registrationState.withLock { current -> Bool in
            if current != nil { return false }
            current = bridgeID
            return true
        }
        if !installed {
            compositionRoot.unregisterSSHBridgeClient(id: bridgeID)
        }
        return true
    }

    func takeRegisteredBridgeID() -> UUID? {
        registrationState.withLock { current in
            defer { current = nil }
            return current
        }
    }

    func invokeSSH(
        _ requestData: Data,
        reply: @escaping @Sendable (Data?, String?) -> Void
    ) {
        guard ensureAuthenticatedRegistration() else {
            Self.replyCoreError(.locked, opcode: 0, to: reply)
            return
        }
        guard requestData.count <= Self.maximumRequestBytes else {
            Self.replyWireError(
                .frameTooLarge(actualBytes: requestData.count, maxBytes: Self.maximumRequestBytes),
                opcode: 0,
                to: reply
            )
            return
        }

        let inspection: CoreRPCHeaderInspection
        do {
            inspection = try CoreSSHServiceRPCDispatcher<CompositionRootSSHService>.inspectHeader(requestData)
        } catch let wireError as CoreRPCWireError {
            Self.replyWireError(wireError, opcode: 0, to: reply)
            return
        } catch {
            Self.replyWireError(
                .invalidFrame(LogRedaction.redact(error.localizedDescription)),
                opcode: 0,
                to: reply
            )
            return
        }

        let tracksActiveSSHRequest = (
            inspection.metadata.name == "signSSHRequest"
                || inspection.metadata.name == "fetchSSHIdentitySnapshot"
        )
        if tracksActiveSSHRequest {
            guard compositionRoot.beginSSHSignRequest() else {
                Self.replyCoreError(.locked, opcode: inspection.metadata.opcode, to: reply)
                return
            }
        }

        let weakConn = WeakXPCConnection(connection)
        Task { [compositionRoot] in
            let dispatcher = await compositionRoot.sshRPCDispatcher()
            let responseData = await dispatcher.dispatch(requestData)
            reply(responseData, nil)

            if tracksActiveSSHRequest {
                let ended = OSAllocatedUnfairLock(initialState: false)
                let finishOnce: @Sendable () -> Void = {
                    let shouldEnd = ended.withLock { already -> Bool in
                        if already { return false }
                        already = true
                        return true
                    }
                    if shouldEnd {
                        compositionRoot.endSSHSignRequest()
                    }
                }
                if let conn = weakConn.value {
                    DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .milliseconds(250)) {
                        finishOnce()
                    }
                    conn.scheduleSendBarrierBlock {
                        finishOnce()
                    }
                } else {
                    finishOnce()
                }
            }
        }
    }

    func cancelSSHRequest(_ requestID: String) {
        guard ensureAuthenticatedRegistration() else { return }
        guard let uuid = UUID(uuidString: requestID) else { return }
        compositionRoot.cancelSSHSignRequest(requestID: uuid)
    }

    private static func replyCoreError(
        _ error: VaultCoreError,
        opcode: UInt16,
        to reply: @escaping @Sendable (Data?, String?) -> Void
    ) {
        replyWireError(.coreError(error), opcode: opcode, to: reply)
    }

    private static func replyWireError(
        _ error: CoreRPCWireError,
        opcode: UInt16,
        to reply: @escaping @Sendable (Data?, String?) -> Void
    ) {
        reply(
            CoreRPCWireCodec.encodeErrorResponseFrame(
                error,
                opcode: opcode,
                schemaVersion: CoreSSHServiceMethodDescriptor.schemaVersion,
                schemaDigest: CoreSSHServiceMethodDescriptor.schemaDigest
            ),
            nil
        )
    }
}

// MARK: - Listener A Delegate (`core-ui`)

/// Authenticates `OpenVault.app` connections on `core-ui` by UID, Team ID + Host Bundle ID
/// code-signing requirement, and single active PID (releasing on both interruption and invalidation).
final class CoreUIListenerDelegate: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    private let compositionRoot: CoreServiceCompositionRoot
    private let logger = Logger(
        subsystem: OpenVaultConstants.xpcServiceName,
        category: "CoreUIListener"
    )

    init(compositionRoot: CoreServiceCompositionRoot) {
        self.compositionRoot = compositionRoot
        super.init()
    }

    func listener(
        _ listener: NSXPCListener,
        shouldAcceptNewConnection newConnection: NSXPCConnection
    ) -> Bool {
        _ = listener
        guard !compositionRoot.isShuttingDownNow else {
            logger.notice("Rejected core-ui connection while OpenVaultCore is shutting down")
            return false
        }

        let expectedUID = Darwin.geteuid()
        guard newConnection.effectiveUserIdentifier == expectedUID else {
            logger.error("Rejected core-ui connection from mismatched UID \(newConnection.effectiveUserIdentifier)")
            return false
        }

        guard let requirement = CoreSigningValidator.makeCodeSigningRequirement(
            bundleIDInfoKey: "OpenVaultHostBundleID"
        ) else {
            logger.error("Rejected core-ui connection: missing or invalid signing metadata")
            return false
        }
        newConnection.setCodeSigningRequirement(requirement)

        let exportedObject = CoreUIXPCExportedObject(
            compositionRoot: compositionRoot,
            connection: newConnection
        )
        newConnection.exportedInterface = NSXPCInterface(with: OpenVaultCoreXPCProtocol.self)
        newConnection.exportedObject = exportedObject
        newConnection.remoteObjectInterface = NSXPCInterface(with: OpenVaultClientCallbackXPCProtocol.self)

        let root = compositionRoot
        let weakConn = WeakXPCConnection(newConnection)

        // Defer registration until the first authenticated incoming message arrives so unverified
        // same-UID peers cannot hijack the single-PID slot, receive reverse callbacks, or trigger
        // disconnect-lock teardown.
        newConnection.interruptionHandler = { [logger, exportedObject] in
            if let clientID = exportedObject.takeRegisteredClientID() {
                logger.notice("core-ui connection interrupted (id=\(clientID.uuidString, privacy: .public))")
                root.handleUIClientDisconnected(id: clientID)
            }
            weakConn.value?.invalidate()
        }

        newConnection.invalidationHandler = { [logger, exportedObject] in
            if let clientID = exportedObject.takeRegisteredClientID() {
                logger.notice("core-ui connection invalidated (id=\(clientID.uuidString, privacy: .public))")
                root.handleUIClientDisconnected(id: clientID)
            }
        }

        newConnection.resume()
        return true
    }
}

// MARK: - Listener B Delegate (`core-ssh`)

/// Authenticates `OpenVaultSSHBridge` connections on `core-ssh` by UID, Team ID + Bridge Bundle ID
/// code-signing requirement, and single active PID (registered lazily on first authenticated message).
final class CoreSSHListenerDelegate: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    private let compositionRoot: CoreServiceCompositionRoot
    private let logger = Logger(
        subsystem: OpenVaultConstants.xpcServiceName,
        category: "CoreSSHListener"
    )

    init(compositionRoot: CoreServiceCompositionRoot) {
        self.compositionRoot = compositionRoot
        super.init()
    }

    func listener(
        _ listener: NSXPCListener,
        shouldAcceptNewConnection newConnection: NSXPCConnection
    ) -> Bool {
        _ = listener
        guard !compositionRoot.isShuttingDownNow else {
            logger.notice("Rejected core-ssh connection while OpenVaultCore is shutting down")
            return false
        }

        let expectedUID = Darwin.geteuid()
        guard newConnection.effectiveUserIdentifier == expectedUID else {
            logger.error("Rejected core-ssh connection from mismatched UID \(newConnection.effectiveUserIdentifier)")
            return false
        }

        guard let requirement = CoreSigningValidator.makeCodeSigningRequirement(
            bundleIDInfoKey: "OpenVaultSSHBridgeBundleID"
        ) else {
            logger.error("Rejected core-ssh connection: missing or invalid signing metadata")
            return false
        }
        newConnection.setCodeSigningRequirement(requirement)

        let exportedObject = CoreSSHXPCExportedObject(
            compositionRoot: compositionRoot,
            connection: newConnection
        )
        newConnection.exportedInterface = NSXPCInterface(with: OpenVaultCoreSSHXPCProtocol.self)
        newConnection.exportedObject = exportedObject

        let root = compositionRoot
        let weakConn = WeakXPCConnection(newConnection)

        newConnection.interruptionHandler = { [logger, exportedObject] in
            if let bridgeID = exportedObject.takeRegisteredBridgeID() {
                logger.notice("core-ssh connection interrupted (id=\(bridgeID.uuidString, privacy: .public))")
                root.unregisterSSHBridgeClient(id: bridgeID)
            }
            weakConn.value?.invalidate()
        }

        newConnection.invalidationHandler = { [logger, exportedObject] in
            if let bridgeID = exportedObject.takeRegisteredBridgeID() {
                logger.notice("core-ssh connection invalidated (id=\(bridgeID.uuidString, privacy: .public))")
                root.unregisterSSHBridgeClient(id: bridgeID)
            }
        }

        newConnection.resume()
        return true
    }
}

// MARK: - Dual Mach Service Entry Point

private let startupLogger = Logger(
    subsystem: OpenVaultConstants.xpcServiceName,
    category: "Main"
)

guard let coreUIMachService = CoreSigningValidator.validatedMachServiceName(forKey: "OpenVaultCoreUIMachService"),
      let coreSSHMachService = CoreSigningValidator.validatedMachServiceName(forKey: "OpenVaultCoreSSHMachService") else {
    startupLogger.fault("OpenVaultCore: missing or unexpanded Mach service names in Info.plist.")
    Darwin._exit(1)
}

let compositionRoot = CoreServiceCompositionRoot()
let uiDelegate = CoreUIListenerDelegate(compositionRoot: compositionRoot)
let sshDelegate = CoreSSHListenerDelegate(compositionRoot: compositionRoot)

let uiListener = NSXPCListener(machServiceName: coreUIMachService)
uiListener.delegate = uiDelegate

let sshListener = NSXPCListener(machServiceName: coreSSHMachService)
sshListener.delegate = sshDelegate

withExtendedLifetime((compositionRoot, uiDelegate, sshDelegate, uiListener, sshListener)) {
    uiListener.resume()
    sshListener.resume()
    dispatchMain()
}
