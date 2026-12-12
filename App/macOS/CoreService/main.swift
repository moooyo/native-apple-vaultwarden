import Darwin
import Foundation
import os
import VaultCore
import VaultCrypto
import VaultProtocol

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

// MARK: - Exported XPC Service Object

private enum FileStagingError: Error, Sendable {
    case exceedsLimit(Int)
    case ioFailure(String)
}

/// Exported per-connection `OpenVaultCoreXPCProtocol` handler dispatching RPC envelopes
/// to the shared `CoreServiceCompositionRoot`.
final class XPCServiceExportedObject: NSObject, OpenVaultCoreXPCProtocol, @unchecked Sendable {
    private static let maximumRequestBytes = XPCTransportLimits.maximumRequestBytes
    private static let maximumStagedFileBytes = XPCTransportLimits.maximumStagedFileBytes

    private let compositionRoot: CoreServiceCompositionRoot
    private weak var connection: NSXPCConnection?
    private let activeBiometricTasks = OSAllocatedUnfairLock<[UUID: Task<Void, Never>]>(initialState: [:])

    init(
        compositionRoot: CoreServiceCompositionRoot,
        connection: NSXPCConnection
    ) {
        self.compositionRoot = compositionRoot
        self.connection = connection
        super.init()
    }

    func invoke(
        _ requestData: Data,
        fileHandle: FileHandle?,
        reply: @escaping @Sendable (Data?, String?) -> Void
    ) {
        let transferredHandle = fileHandle.map(UncheckedSendableFileHandle.init)

        guard requestData.count <= Self.maximumRequestBytes else {
            if let transferredHandle {
                try? transferredHandle.handle.close()
            }
            Self.replyEncoded(
                .error(.invalidInput("XPC request exceeds the \(Self.maximumRequestBytes)-byte limit.")),
                to: reply
            )
            return
        }

        let decodedRequest: XPCRequestEnvelope
        do {
            decodedRequest = try XPCWireCodec.decode(
                XPCRequestEnvelope.self,
                from: requestData
            )
        } catch {
            if let transferredHandle {
                try? transferredHandle.handle.close()
            }
            reply(
                nil,
                "Invalid XPC request envelope: \(LogRedaction.redact(error.localizedDescription))"
            )
            return
        }

        let biometricRequestID: UUID?
        if case .unlockWithBiometrics(_, _, _, let reqID) = decodedRequest {
            biometricRequestID = reqID
        } else {
            biometricRequestID = nil
        }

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

            let effectiveRequest: XPCRequestEnvelope
            if let transferredHandle {
                do {
                    let tempURL = try Self.stageFileHandle(
                        transferredHandle.handle,
                        maximumBytes: Self.maximumStagedFileBytes
                    )
                    stagedFileURL = tempURL
                    effectiveRequest = try Self.attachStagedFile(
                        tempURL,
                        to: decodedRequest
                    )
                } catch FileStagingError.exceedsLimit(let limit) {
                    Self.replyEncoded(
                        .error(.invalidInput("Transferred file exceeds the \(limit)-byte limit.")),
                        to: reply
                    )
                    return
                } catch FileStagingError.ioFailure(let message) {
                    Self.replyEncoded(
                        .error(.storage(LogRedaction.redact(message))),
                        to: reply
                    )
                    return
                } catch {
                    Self.replyEncoded(
                        .error(.storage(LogRedaction.redact(error.localizedDescription))),
                        to: reply
                    )
                    return
                }
            } else {
                effectiveRequest = decodedRequest
            }

            let container: VaultContainer
            do {
                container = try await compositionRoot.container()
            } catch let coreError as VaultCoreError {
                Self.replyEncoded(.error(coreError), to: reply)
                return
            } catch {
                Self.replyEncoded(
                    .error(.storage(LogRedaction.redact(error.localizedDescription))),
                    to: reply
                )
                return
            }

            let response = await XPCRequestDispatcher.dispatch(
                effectiveRequest,
                using: container
            )
            Self.replyEncoded(response, to: reply)
        }
        if let biometricRequestID {
            activeBiometricTasks.withLock { $0[biometricRequestID] = task }
        }
    }

    func ping(_ reply: @escaping @Sendable (Bool) -> Void) {
        reply(true)
    }

    func hasExistingDatabase(_ reply: @escaping @Sendable (Bool) -> Void) {
        reply(compositionRoot.hasExistingDatabase())
    }

    func bootstrapWithDatabasePassphrase(
        _ passphrase: Data,
        reply: @escaping @Sendable (String?) -> Void
    ) {
        let keyBuffer = ZeroizingKeyBuffer(copying: passphrase)
        Task { [compositionRoot] in
            defer { keyBuffer.erase() }
            do {
                try await compositionRoot.bootstrap(databasePassphrase: keyBuffer)
                reply(nil)
            } catch {
                reply(LogRedaction.redact(error.localizedDescription))
            }
        }
    }

    func cancelBiometricAuth(_ requestID: String) {
        guard let uuid = UUID(uuidString: requestID) else { return }
        let task = activeBiometricTasks.withLock { $0.removeValue(forKey: uuid) }
        task?.cancel()
    }

    func shutdownForLock(_ reply: @escaping @Sendable () -> Void) {
        compositionRoot.markShuttingDown()
        let weakConnection = WeakXPCConnection(connection)

        Task { [compositionRoot] in
            await compositionRoot.shutdownForLock()
            reply()
            Self.scheduleCleanExit(afterFlushing: weakConnection.value)
        }
    }

    // MARK: - File Staging & Reply Helpers

    private static func attachStagedFile(
        _ stagedURL: URL,
        to request: XPCRequestEnvelope
    ) throws -> XPCRequestEnvelope {
        switch request {
        case .createSend(let accountID, var draft, let originalFileURL):
            let trimmedName = draft.fileName?.trimmingCharacters(in: .whitespacesAndNewlines)
            if (trimmedName?.isEmpty ?? true),
               let originalName = originalFileURL?.lastPathComponent,
               !originalName.isEmpty {
                draft.fileName = originalName
            }
            return .createSend(accountID: accountID, draft: draft, fileURL: stagedURL)

        case .importVault(let accountID, let data, let format, let password, let destinationFolderID)
            where data.isEmpty:
            let fileData = try Data(contentsOf: stagedURL)
            return .importVault(
                accountID: accountID,
                data: fileData,
                format: format,
                password: password,
                destinationFolderID: destinationFolderID
            )

        default:
            return request
        }
    }

    /// Streams `handle` into an exclusively created `0o600` temporary file inside the
    /// XPC service's sandbox temporary directory, enforcing `maximumBytes`.
    private static func stageFileHandle(
        _ handle: FileHandle,
        maximumBytes: Int
    ) throws -> URL {
        defer { try? handle.close() }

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

    private static func replyEncoded(
        _ response: XPCResponseEnvelope,
        to reply: @escaping @Sendable (Data?, String?) -> Void
    ) {
        do {
            let encoded = try XPCWireCodec.encode(response)
            reply(encoded, nil)
        } catch {
            reply(
                nil,
                "Failed to encode XPC response envelope: \(LogRedaction.redact(error.localizedDescription))"
            )
        }
    }

    private static func scheduleCleanExit(afterFlushing connection: NSXPCConnection?) {
        let exited = OSAllocatedUnfairLock(initialState: false)
        let exitOnce: @Sendable () -> Void = {
            let shouldExit = exited.withLock { alreadyExited -> Bool in
                if alreadyExited { return false }
                alreadyExited = true
                return true
            }
            if shouldExit {
                Darwin.exit(0)
            }
        }

        connection?.scheduleSendBarrierBlock {
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .milliseconds(25)) {
                exitOnce()
            }
        }

        // Safety fallback in case the connection invalidated before the send barrier fired.
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .milliseconds(250)) {
            exitOnce()
        }
    }
}

// MARK: - NSXPCListener Delegate & Entry Point

/// `NSXPCListenerDelegate` authenticating incoming host-app connections by effective UID,
/// wiring bidirectional XPC interfaces, and tracking active UI clients for push events and SSH approvals.
final class CoreServiceDelegate: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    private let compositionRoot: CoreServiceCompositionRoot
    private let logger = Logger(
        subsystem: OpenVaultConstants.xpcServiceName,
        category: "XPCListener"
    )

    init(compositionRoot: CoreServiceCompositionRoot) {
        self.compositionRoot = compositionRoot
        super.init()
    }

    func listener(
        _ listener: NSXPCListener,
        shouldAcceptNewConnection newConnection: NSXPCConnection
    ) -> Bool {
        guard !compositionRoot.isShuttingDownNow else {
            logger.notice("Rejected XPC connection while OpenVaultCore is shutting down for lock")
            return false
        }

        let expectedUID = Darwin.geteuid()
        guard newConnection.effectiveUserIdentifier == expectedUID else {
            logger.error(
                "Rejected XPC connection from mismatched UID \(newConnection.effectiveUserIdentifier) (expected \(expectedUID))"
            )
            return false
        }

        // Enforce single host PID while a primary host connection is active.
        if let activeClient = compositionRoot.activeClientPID,
           activeClient != newConnection.processIdentifier {
            logger.error(
                "Rejected XPC connection from secondary PID \(newConnection.processIdentifier) while host PID \(activeClient) is active"
            )
            return false
        }

        #if OPENVAULT_SIGNED_PROFILE
        if let hostBundleID = Bundle.main.object(forInfoDictionaryKey: "OpenVaultHostBundleID") as? String,
           let teamID = Bundle.main.object(forInfoDictionaryKey: "OpenVaultDevelopmentTeam") as? String,
           !hostBundleID.isEmpty, !hostBundleID.contains("$("),
           !teamID.isEmpty, !teamID.contains("$(") {
            let requirement = "anchor apple generic and identifier \"\(hostBundleID)\" and certificate leaf[subject.OU] = \"\(teamID)\""
            newConnection.setCodeSigningRequirement(requirement)
        }
        #endif

        let clientHandle = XPCClientHandle(connection: newConnection)
        let exportedObject = XPCServiceExportedObject(
            compositionRoot: compositionRoot,
            connection: newConnection
        )

        newConnection.exportedInterface = NSXPCInterface(with: OpenVaultCoreXPCProtocol.self)
        newConnection.exportedObject = exportedObject
        newConnection.remoteObjectInterface = NSXPCInterface(with: OpenVaultClientCallbackXPCProtocol.self)

        let clientID = clientHandle.id
        let root = compositionRoot

        newConnection.interruptionHandler = { [logger] in
            logger.notice("XPC client connection interrupted (id=\(clientID.uuidString, privacy: .public))")
        }

        newConnection.invalidationHandler = { [logger] in
            root.unregisterClient(id: clientID)
            logger.notice("XPC client connection invalidated (id=\(clientID.uuidString, privacy: .public))")
        }

        // Register synchronously before resuming so push events and SSH approvals observe
        // this client from the very first RPC onward.
        root.registerClient(clientHandle)
        newConnection.resume()
        return true
    }
}

let compositionRoot = CoreServiceCompositionRoot()
let serviceDelegate = CoreServiceDelegate(compositionRoot: compositionRoot)
let serviceListener = NSXPCListener.service()
serviceListener.delegate = serviceDelegate

withExtendedLifetime(serviceDelegate) {
    serviceListener.resume()
}
