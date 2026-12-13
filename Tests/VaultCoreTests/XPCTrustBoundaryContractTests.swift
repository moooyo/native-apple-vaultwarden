#if os(macOS)
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import os
import VaultCore
import Testing
import VaultCoreAPI
import VaultPrimitives
import VaultAutoFillEngine

// MARK: - In-Process Anonymous NSXPCListener @CoreRPC Test Harnesses (CoreUI & CoreSSH)

private enum TestFileStagingError: Error, Sendable {
    case nonRegularFile
    case exceedsLimit(Int)
    case ioFailure(String)
}

private final class AnonymousCoreUIXPCHost: NSObject, NSXPCListenerDelegate, OpenVaultCoreXPCProtocol, @unchecked Sendable {
    let listener: NSXPCListener
    private let dispatcher: CoreUIServiceRPCDispatcher<VaultCoreUIServiceAdapter>
    private let activeBiometricTasks = OSAllocatedUnfairLock<[UUID: Task<Void, Never>]>(initialState: [:])
    private let biometricUnlockHook: (@Sendable (UUID) async -> Void)?

    init(
        service: any VaultCoreServicing,
        rateLimiter: (any CoreRPCRateLimiting)? = nil,
        biometricUnlockHook: (@Sendable (UUID) async -> Void)? = nil
    ) {
        self.listener = NSXPCListener.anonymous()
        self.dispatcher = CoreUIServiceRPCDispatcher(
            service: VaultCoreUIServiceAdapter(service: service),
            rateLimiter: rateLimiter
        )
        self.biometricUnlockHook = biometricUnlockHook
        super.init()
        self.listener.delegate = self
        self.listener.resume()
    }

    deinit {
        listener.invalidate()
    }

    func makeConnection() -> NSXPCConnection {
        let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
        connection.remoteObjectInterface = NSXPCInterface(with: OpenVaultCoreXPCProtocol.self)
        connection.resume()
        return connection
    }

    func listener(
        _ listener: NSXPCListener,
        shouldAcceptNewConnection newConnection: NSXPCConnection
    ) -> Bool {
        _ = listener
        newConnection.exportedInterface = NSXPCInterface(with: OpenVaultCoreXPCProtocol.self)
        newConnection.exportedObject = self
        newConnection.resume()
        return true
    }

    static func stageFileHandle(_ handle: FileHandle, maximumBytes: Int) throws -> URL {
        defer { try? handle.close() }

        var st = stat()
        guard Darwin.fstat(handle.fileDescriptor, &st) == 0 else {
            throw TestFileStagingError.ioFailure("Unable to inspect transferred file descriptor (errno=\(errno)).")
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw TestFileStagingError.nonRegularFile
        }
        if st.st_size > Int64(maximumBytes) {
            throw TestFileStagingError.exceedsLimit(maximumBytes)
        }

        try? handle.seek(toOffset: 0)
        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("xpc-test-staged-\(UUID().uuidString.lowercased()).tmp", isDirectory: false)
        let fd = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            throw TestFileStagingError.ioFailure("Unable to create staged file (errno=\(errno)).")
        }
        var closed = false
        var succeeded = false
        defer {
            if !closed { _ = Darwin.close(fd) }
            if !succeeded { try? FileManager.default.removeItem(at: tempURL) }
        }

        var totalWritten = 0
        while true {
            guard let chunk = try handle.read(upToCount: 64 * 1024), !chunk.isEmpty else {
                break
            }
            totalWritten += chunk.count
            if totalWritten > maximumBytes {
                throw TestFileStagingError.exceedsLimit(maximumBytes)
            }
            let wroteAll = chunk.withUnsafeBytes { raw -> Bool in
                guard let base = raw.baseAddress else { return true }
                var offset = 0
                while offset < raw.count {
                    let n = Darwin.write(fd, base.advanced(by: offset), raw.count - offset)
                    if n < 0 {
                        if errno == EINTR { continue }
                        return false
                    }
                    if n == 0 { return false }
                    offset += n
                }
                return true
            }
            guard wroteAll else {
                throw TestFileStagingError.ioFailure("Write failure")
            }
        }
        guard Darwin.close(fd) == 0 else {
            closed = true
            throw TestFileStagingError.ioFailure("Close failure")
        }
        closed = true
        succeeded = true
        return tempURL
    }

    func invoke(
        _ requestData: Data,
        fileHandle: FileHandle?,
        reply: @escaping @Sendable (Data?, FileHandle?, String?) -> Void
    ) {
        let sendableHandle = fileHandle.map(CoreRPCSendableFileHandle.init)

        guard requestData.count <= CoreRPCWireCodec.maximumFrameBytes else {
            try? sendableHandle?.handle.close()
            let err = CoreRPCWireCodec.encodeErrorResponseFrame(
                .frameTooLarge(actualBytes: requestData.count, maxBytes: CoreRPCWireCodec.maximumFrameBytes),
                opcode: 0,
                schemaVersion: CoreUIServiceMethodDescriptor.schemaVersion,
                schemaDigest: CoreUIServiceMethodDescriptor.schemaDigest
            )
            reply(err, nil, nil)
            return
        }

        let inspection: CoreRPCHeaderInspection
        do {
            inspection = try dispatcher.inspectHeader(requestData)
        } catch let wireError as CoreRPCWireError {
            try? sendableHandle?.handle.close()
            let err = CoreRPCWireCodec.encodeErrorResponseFrame(
                wireError,
                opcode: 0,
                schemaVersion: CoreUIServiceMethodDescriptor.schemaVersion,
                schemaDigest: CoreUIServiceMethodDescriptor.schemaDigest
            )
            reply(err, nil, nil)
            return
        } catch {
            try? sendableHandle?.handle.close()
            reply(nil, nil, error.localizedDescription)
            return
        }

        let bioID = inspection.biometricRequestID
        let metadata = inspection.metadata
        let rpcDispatcher = dispatcher

        let task = Task { [activeBiometricTasks, biometricUnlockHook] in
            var stagedURL: URL?
            defer {
                if let stagedURL {
                    try? FileManager.default.removeItem(at: stagedURL)
                }
                if let bioID {
                    activeBiometricTasks.withLock { _ = $0.removeValue(forKey: bioID) }
                }
            }

            if let sendableHandle {
                guard metadata.stagedInputLimit > 0 else {
                    try? sendableHandle.handle.close()
                    reply(
                        CoreRPCWireCodec.encodeErrorResponseFrame(
                            .coreError(.invalidInput("Method \(metadata.name) does not accept a transferred FileHandle.")),
                            opcode: metadata.opcode,
                            schemaVersion: CoreUIServiceMethodDescriptor.schemaVersion,
                            schemaDigest: CoreUIServiceMethodDescriptor.schemaDigest
                        ),
                        nil,
                        nil
                    )
                    return
                }
                do {
                    stagedURL = try Self.stageFileHandle(
                        sendableHandle.handle,
                        maximumBytes: metadata.stagedInputLimit
                    )
                } catch TestFileStagingError.nonRegularFile {
                    reply(
                        CoreRPCWireCodec.encodeErrorResponseFrame(
                            .coreError(.invalidInput("Transferred FileHandle must reference a regular file.")),
                            opcode: metadata.opcode,
                            schemaVersion: CoreUIServiceMethodDescriptor.schemaVersion,
                            schemaDigest: CoreUIServiceMethodDescriptor.schemaDigest
                        ),
                        nil,
                        nil
                    )
                    return
                } catch TestFileStagingError.exceedsLimit(let limit) {
                    reply(
                        CoreRPCWireCodec.encodeErrorResponseFrame(
                            .coreError(.invalidInput("Transferred file exceeds the \(limit)-byte limit.")),
                            opcode: metadata.opcode,
                            schemaVersion: CoreUIServiceMethodDescriptor.schemaVersion,
                            schemaDigest: CoreUIServiceMethodDescriptor.schemaDigest
                        ),
                        nil,
                        nil
                    )
                    return
                } catch {
                    reply(
                        CoreRPCWireCodec.encodeErrorResponseFrame(
                            .coreError(.storage(error.localizedDescription)),
                            opcode: metadata.opcode,
                            schemaVersion: CoreUIServiceMethodDescriptor.schemaVersion,
                            schemaDigest: CoreUIServiceMethodDescriptor.schemaDigest
                        ),
                        nil,
                        nil
                    )
                    return
                }
            }

            if let bioID, let biometricUnlockHook {
                await biometricUnlockHook(bioID)
                if Task.isCancelled {
                    reply(
                        CoreRPCWireCodec.encodeErrorResponseFrame(
                            .coreError(.biometricCanceled),
                            opcode: metadata.opcode,
                            schemaVersion: CoreUIServiceMethodDescriptor.schemaVersion,
                            schemaDigest: CoreUIServiceMethodDescriptor.schemaDigest
                        ),
                        nil,
                        nil
                    )
                    return
                }
            }

            let outgoingBox = CoreRPCFileHandleBox()
            let responseData = await CoreRPCServerContext.$outgoingFileHandleBox.withValue(outgoingBox) {
                await rpcDispatcher.dispatch(
                    requestData,
                    stagedFileURL: stagedURL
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

        if let bioID {
            activeBiometricTasks.withLock { $0[bioID] = task }
        }
    }

    func ping(_ reply: @escaping @Sendable (Bool) -> Void) {
        reply(true)
    }

    func handshake(_ reply: @escaping @Sendable (UInt16, UInt64, String) -> Void) {
        reply(
            CoreUIServiceMethodDescriptor.schemaVersion,
            CoreUIServiceMethodDescriptor.schemaDigest,
            "test-1"
        )
    }

    func cancelBiometricAuth(_ requestID: String) {
        guard let uuid = UUID(uuidString: requestID) else { return }
        let task = activeBiometricTasks.withLock { $0.removeValue(forKey: uuid) }
        task?.cancel()
    }

    func shutdownForLock(_ reply: @escaping @Sendable () -> Void) {
        reply()
    }
}

private final class AnonymousCoreSSHXPCHost: NSObject, NSXPCListenerDelegate, OpenVaultCoreSSHXPCProtocol, @unchecked Sendable {
    let listener: NSXPCListener
    private let dispatcher: CoreSSHServiceRPCDispatcher<VaultCoreSSHServiceAdapter>
    let cancelledRequests: OSAllocatedUnfairLock<[UUID]>

    init(service: any VaultCoreServicing) {
        let cancelled = OSAllocatedUnfairLock<[UUID]>(initialState: [])
        self.cancelledRequests = cancelled
        self.listener = NSXPCListener.anonymous()
        self.dispatcher = CoreSSHServiceRPCDispatcher(
            service: VaultCoreSSHServiceAdapter(
                service: service,
                onCancel: { id in
                    cancelled.withLock { $0.append(id) }
                }
            )
        )
        super.init()
        self.listener.delegate = self
        self.listener.resume()
    }

    deinit {
        listener.invalidate()
    }

    func makeConnection() -> NSXPCConnection {
        let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
        connection.remoteObjectInterface = NSXPCInterface(with: OpenVaultCoreSSHXPCProtocol.self)
        connection.resume()
        return connection
    }

    func listener(
        _ listener: NSXPCListener,
        shouldAcceptNewConnection newConnection: NSXPCConnection
    ) -> Bool {
        _ = listener
        newConnection.exportedInterface = NSXPCInterface(with: OpenVaultCoreSSHXPCProtocol.self)
        newConnection.exportedObject = self
        newConnection.resume()
        return true
    }

    func invokeSSH(
        _ requestData: Data,
        reply: @escaping @Sendable (Data?, String?) -> Void
    ) {
        let rpcDispatcher = dispatcher
        Task {
            let responseData = await rpcDispatcher.dispatch(requestData)
            reply(responseData, nil)
        }
    }

    func cancelSSHRequest(_ requestID: String) {
        guard let uuid = UUID(uuidString: requestID) else { return }
        cancelledRequests.withLock { $0.append(uuid) }
    }
}

private final class SendableConnBox: @unchecked Sendable {
    let connection: NSXPCConnection
    init(_ connection: NSXPCConnection) { self.connection = connection }
}

private func sendRawCoreUIXPC(
    on box: SendableConnBox,
    requestData: Data,
    fileHandle: FileHandle? = nil
) async throws -> Data {
    let incomingBox = CoreRPCClientContext.incomingFileHandleBox
    return try await withCheckedThrowingContinuation { continuation in
        let proxy = box.connection.remoteObjectProxyWithErrorHandler { error in
            continuation.resume(throwing: error)
        } as! OpenVaultCoreXPCProtocol
        proxy.invoke(requestData, fileHandle: fileHandle) { data, responseFileHandle, errorMessage in
            if let errorMessage {
                try? responseFileHandle?.close()
                continuation.resume(throwing: VaultCoreError.storage(errorMessage))
            } else if let data {
                if let responseFileHandle {
                    if let incomingBox {
                        incomingBox.store(CoreRPCSendableFileHandle(responseFileHandle))
                    } else {
                        try? responseFileHandle.close()
                    }
                }
                continuation.resume(returning: data)
            } else {
                try? responseFileHandle?.close()
                continuation.resume(throwing: VaultCoreError.storage("Empty XPC reply"))
            }
        }
    }
}

private func sendRawCoreSSHXPC(
    on box: SendableConnBox,
    requestData: Data
) async throws -> Data {
    try await withCheckedThrowingContinuation { continuation in
        let proxy = box.connection.remoteObjectProxyWithErrorHandler { error in
            continuation.resume(throwing: error)
        } as! OpenVaultCoreSSHXPCProtocol
        proxy.invokeSSH(requestData) { data, errorMessage in
            if let errorMessage {
                continuation.resume(throwing: VaultCoreError.storage(errorMessage))
            } else if let data {
                continuation.resume(returning: data)
            } else {
                continuation.resume(throwing: VaultCoreError.storage("Empty XPC SSH reply"))
            }
        }
    }
}

/// Client `CoreRPCClientTransport` backed by an anonymous `NSXPCConnection` recording the
/// exact raw `"OVRP"` wire bytes and `CoreRPCMethodMetadata` for trust-boundary verification.
private final class RecordingAnonymousCoreUITransport: CoreRPCClientTransport, @unchecked Sendable {
    let connectionBox: SendableConnBox
    private let wireCapture = OSAllocatedUnfairLock<(lastMethod: String, lastRequest: Data, lastReply: Data)>(
        initialState: ("", Data(), Data())
    )

    init(connection: NSXPCConnection) {
        self.connectionBox = SendableConnBox(connection)
    }

    var lastMethodName: String {
        wireCapture.withLock { $0.lastMethod }
    }

    var lastRequestBytes: Data {
        wireCapture.withLock { $0.lastRequest }
    }

    var lastReplyBytes: Data {
        wireCapture.withLock { $0.lastReply }
    }

    func send(
        requestData: Data,
        metadata: CoreRPCMethodMetadata,
        schemaVersion: UInt16,
        schemaDigest: UInt64,
        biometricRequestID: UUID?
    ) async throws -> Data {
        _ = schemaVersion
        _ = schemaDigest
        _ = biometricRequestID
        let reply = try await sendRawCoreUIXPC(
            on: connectionBox,
            requestData: requestData,
            fileHandle: CoreRPCClientContext.outgoingFileHandle?.handle
        )
        wireCapture.withLock { $0 = (metadata.name, requestData, reply) }
        return reply
    }

    func cancelBiometricAuth(requestID: UUID) {
        guard let proxy = connectionBox.connection.remoteObjectProxyWithErrorHandler({ _ in })
            as? OpenVaultCoreXPCProtocol else {
            return
        }
        proxy.cancelBiometricAuth(requestID.uuidString)
    }
}

private final class RecordingAnonymousCoreSSHTransport: CoreRPCClientTransport, @unchecked Sendable {
    let connectionBox: SendableConnBox

    init(connection: NSXPCConnection) {
        self.connectionBox = SendableConnBox(connection)
    }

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
        return try await sendRawCoreSSHXPC(on: connectionBox, requestData: requestData)
    }
}

private func makeRemoteCoreUIClient(
    for host: AnonymousCoreUIXPCHost
) -> (client: CoreUIServiceRPCClient, transport: RecordingAnonymousCoreUITransport) {
    let transport = RecordingAnonymousCoreUITransport(connection: host.makeConnection())
    let client = CoreUIServiceRPCClient(transport: transport)
    return (client, transport)
}

private func makeRemoteCoreSSHClient(
    for host: AnonymousCoreSSHXPCHost
) -> (client: CoreSSHServiceRPCClient, transport: RecordingAnonymousCoreSSHTransport) {
    let transport = RecordingAnonymousCoreSSHTransport(connection: host.makeConnection())
    let client = CoreSSHServiceRPCClient(transport: transport)
    return (client, transport)
}

// MARK: - L4 XPC Trust Boundary Contract Suites

@Suite("L4 XPC Trust Boundary Contracts (NSXPCListener.anonymous + @CoreRPC)")
struct XPCTrustBoundaryContractTests {
    @Test("XPCDataPlaneRedaction: cipherDetail, cipherEditDraft, and importVault never transmit secrets over XPC")
    func dataPlaneRedactionOverRealXPC() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try harness.server.addAccount(
            email: "xpc-redact@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let info) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: account.email, password: account.password)
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        let created = try await harness.container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Sensitive Corp Login",
                notes: "TOP-SECRET-RECOVERY-NOTE-991",
                reprompt: 1,
                login: PlaintextLogin(
                    username: "alice@corp.test",
                    password: "ULTRA-SECRET-PASSWORD-882",
                    totp: "JBSWY3DPEHPK3PXP",
                    passkeys: [
                        PlaintextPasskey(
                            credentialID: "cred-xpc-1",
                            keyValue: "PKCS8-PRIVATE-KEY-MATERIAL-773",
                            rpID: "corp.test",
                            userName: "alice@corp.test"
                        )
                    ]
                ),
                fields: [
                    PlaintextField(type: .hidden, name: "Token", value: "HIDDEN-FIELD-SECRET-664"),
                    PlaintextField(type: .text, name: "Region", value: "us-east-1"),
                ]
            )
        )

        // Simulate org viewPassword == false.
        let storedRow = try #require(try await harness.database.cipher(id: created.id, accountID: info.id))
        let restrictedRow = CipherRow(
            id: storedRow.id,
            accountID: storedRow.accountID,
            type: storedRow.type,
            folderID: storedRow.folderID,
            organizationID: storedRow.organizationID,
            favorite: storedRow.favorite,
            reprompt: 1,
            edit: true,
            viewPassword: false,
            revisionDate: storedRow.revisionDate,
            creationDate: storedRow.creationDate,
            deletedDate: storedRow.deletedDate,
            archivedDate: storedRow.archivedDate,
            encName: storedRow.encName,
            encNotes: storedRow.encNotes,
            encBlob: storedRow.encBlob,
            encCipherKey: storedRow.encCipherKey
        )
        try await harness.database.upsertCiphers([restrictedRow])

        let host = AnonymousCoreUIXPCHost(service: harness.container)
        let (remoteCore, transport) = makeRemoteCoreUIClient(for: host)
        defer { transport.connectionBox.connection.invalidate() }

        let forbiddenSecrets = [
            "TOP-SECRET-RECOVERY-NOTE-991",
            "ULTRA-SECRET-PASSWORD-882",
            "JBSWY3DPEHPK3PXP",
            "PKCS8-PRIVATE-KEY-MATERIAL-773",
            "HIDDEN-FIELD-SECRET-664",
        ]

        // 1. cipherDetail over real XPC @CoreRPC must not contain any secret substring on the wire.
        let detail = try await remoteCore.cipherDetail(accountID: info.id, cipherID: created.id)
        #expect(detail.id == created.id)
        let detailWire = String(decoding: transport.lastReplyBytes, as: UTF8.self)
        for secret in forbiddenSecrets {
            #expect(!detailWire.contains(secret))
        }

        // 2. cipherEditDraft rejects missing reprompt password, and with valid password still redacts restricted secrets.
        do {
            _ = try await remoteCore.cipherEditDraft(
                accountID: info.id,
                cipherID: created.id,
                repromptPassword: nil
            )
            Issue.record("Expected reprompt rejection")
        } catch VaultCoreError.invalidInput {
            // Expected structured error propagated across XPC boundary.
        } catch {
            Issue.record("Expected VaultCoreError.invalidInput, got \(error)")
        }

        let editDraft = try await remoteCore.cipherEditDraft(
            accountID: info.id,
            cipherID: created.id,
            repromptPassword: account.password
        )
        #expect(editDraft.login?.password == .redacted)
        let editWire = String(decoding: transport.lastReplyBytes, as: UTF8.self)
        #expect(!editWire.contains("ULTRA-SECRET-PASSWORD-882"))
        #expect(!editWire.contains("JBSWY3DPEHPK3PXP"))
        #expect(!editWire.contains("PKCS8-PRIVATE-KEY-MATERIAL-773"))
        #expect(!editWire.contains("HIDDEN-FIELD-SECRET-664"))

        // 3. Streamed FileHandle importVault over real XPC returns TransferImportSummary with zero imported passwords.
        let importJSON = """
        {
          "encrypted": false,
          "folders": [],
          "items": [
            {
              "type": 1,
              "name": "Streamed Import Item",
              "login": {
                "username": "bob",
                "password": "IMPORTED-SECRET-NEVER-ECHOED-555"
              }
            }
          ]
        }
        """
        let tempURL = FileManager.default.temporaryDirectory.appendingPathComponent("xpc-import-\(UUID().uuidString).json")
        try Data(importJSON.utf8).write(to: tempURL)
        defer { try? FileManager.default.removeItem(at: tempURL) }
        let importHandle = try FileHandle(forReadingFrom: tempURL)
        defer { try? importHandle.close() }

        let summary = try await CoreRPCClientContext.$outgoingFileHandle.withValue(CoreRPCSendableFileHandle(importHandle)) {
            try await remoteCore.importVault(
                accountID: info.id,
                data: Data(),
                format: .bitwardenJSON,
                password: nil,
                destinationFolderID: nil
            )
        }
        #expect(transport.lastMethodName == "importVault")
        let importWire = String(decoding: transport.lastReplyBytes, as: UTF8.self)
        #expect(!importWire.contains("IMPORTED-SECRET-NEVER-ECHOED-555"))
        #expect(summary.importedCipherCount == 1)
    }

    @Test("XPCEnvelopeAndLimits: rejects >4 MiB OVRP invocation requests before decoding")
    func rejectsOversizedXPCRequest() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let host = AnonymousCoreUIXPCHost(service: harness.container)
        let conn = SendableConnBox(host.makeConnection())
        defer { conn.connection.invalidate() }

        let oversized = Data(repeating: 0x41, count: CoreRPCWireCodec.maximumFrameBytes + 1)
        let replyData = try await sendRawCoreUIXPC(on: conn, requestData: oversized)
        let response = try CoreRPCWireCodec.decodeResponseFrame(CoreUIServiceResponse.self, from: replyData)
        if case .failure(.frameTooLarge(let actual, let maxBytes)) = response {
            #expect(actual == oversized.count)
            #expect(maxBytes == CoreRPCWireCodec.maximumFrameBytes)
        } else {
            Issue.record("Expected oversized request rejection, got \(response)")
        }
    }

    @Test("XPCBiometricOptionA: generated withTaskCancellationHandler cancels in-flight biometric unlock over XPC")
    func cancelBiometricAuthOverRealXPC() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let startedFlag = OSAllocatedUnfairLock(initialState: false)
        let host = AnonymousCoreUIXPCHost(service: harness.container) { _ in
            startedFlag.withLock { $0 = true }
            try? await Task.sleep(for: .seconds(10))
        }
        let (remoteCore, transport) = makeRemoteCoreUIClient(for: host)
        defer { transport.connectionBox.connection.invalidate() }

        let unlockTask = Task<AccountInfo, Error> {
            try await remoteCore.unlockWithBiometrics(
                accountID: "acct-1",
                reason: "Unlock",
                externalizedContext: nil
            )
        }

        // Wait until the XPC server inspects the OVRP biometric UUID header and enters the biometric task.
        for _ in 0..<50 {
            if startedFlag.withLock({ $0 }) { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(startedFlag.withLock { $0 } == true)

        // Cancelling the Swift Task triggers CoreUIServiceRPCClient's generated onCancel -> cancelBiometricAuth.
        unlockTask.cancel()

        await #expect(throws: VaultCoreError.biometricCanceled) {
            _ = try await unlockTask.value
        }
    }

    @Test("XPCLockLifecycle: lockAll returns LockResult and preserves SSH preference across clean cold-start")
    func lockResultAndCleanSSHListenerRestore() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try harness.server.addAccount(
            email: "ssh-lifecycle@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let info) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: account.email, password: account.password)
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        // Enable SSH agent -> persists sshAgentEnabled = true in SQLCipher app_preference.
        let status = try await harness.container.setSSHAgentEnabled(true, useBitwardenCompatPath: false)
        #expect(status.isEnabled == true)
        #expect(status.isRunning == true)

        // lockAll returns LockResult with sshAgentShouldStayListening == true and zero unlocked accounts.
        let lockResult = await harness.container.lockAll()
        #expect(lockResult.anyAccountRemainsUnlocked == false)
        #expect(lockResult.sshAgentShouldStayListening == true)
        #expect(lockResult.accounts.count == 1)
        #expect(lockResult.accounts[0].isUnlocked == false)

        // Teardown stops the live socket WITHOUT clearing the persisted preference.
        await harness.container.stopSSHAgentForTeardown()
        let afterTeardown = await harness.container.sshAgentStatus()
        #expect(afterTeardown.isRunning == false)

        // Clean cold-start restores SSH socket listening while keeping VaultKeyring completely locked/empty.
        await harness.container.restoreSSHAgentListenerIfPersisted()
        let restored = await harness.container.sshAgentStatus()
        #expect(restored.isEnabled == true)
        #expect(restored.isRunning == true)
        #expect(await harness.keyring.isUnlocked(accountID: info.id) == false)

        // Clean up socket before harness deletes temp directory.
        await harness.container.stopSSHAgentForTeardown()
    }

    @Test("XPCFileSendTrustBoundary: rejects file Send without FileHandle, rejects unexpected FileHandle on non-streaming RPC, and succeeds when FileHandle is transferred")
    func fileSendTrustBoundaryOverCoreRPCXPC() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try harness.server.addAccount(
            email: "xpc-send-boundary@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let info) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: account.email, password: account.password)
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        // Create a real file on disk to ensure the server refuses to open client paths without a FileHandle.
        let secretFileURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("xpc-sandbox-secret-\(UUID().uuidString).txt")
        try Data("TRANSFER-VIA-FILEHANDLE-ONLY".utf8).write(to: secretFileURL)
        defer { try? FileManager.default.removeItem(at: secretFileURL) }

        let host = AnonymousCoreUIXPCHost(service: harness.container)
        let (remoteCore, transport) = makeRemoteCoreUIClient(for: host)
        defer { transport.connectionBox.connection.invalidate() }

        let deletionDate = Date(timeIntervalSince1970: 1_900_000_000)

        // 1. File Send without a transferred FileHandle MUST be rejected with .invalidInput.
        let fileDraft = SendDraftInput(
            type: .file,
            name: "Untrusted File Send",
            fileName: "secret.txt",
            deletionDate: deletionDate
        )
        do {
            _ = try await remoteCore.createSend(
                accountID: info.id,
                draft: fileDraft,
                originalFileName: secretFileURL.lastPathComponent
            )
            Issue.record("Expected .invalidInput rejection for file Send without FileHandle")
        } catch VaultCoreError.invalidInput(let message) {
            #expect(message.contains("FileHandle"))
        } catch {
            Issue.record("Expected VaultCoreError.invalidInput, got \(error)")
        }

        // 2. Even a .text Send carrying a non-nil originalFileName without a FileHandle MUST be rejected.
        let textWithNameDraft = SendDraftInput(
            type: .text,
            name: "Sneaky Text Send With FileName",
            text: "hello",
            deletionDate: deletionDate
        )
        do {
            _ = try await remoteCore.createSend(
                accountID: info.id,
                draft: textWithNameDraft,
                originalFileName: secretFileURL.lastPathComponent
            )
            Issue.record("Expected .invalidInput rejection for text Send with originalFileName and no FileHandle")
        } catch VaultCoreError.invalidInput(let message) {
            #expect(message.contains("FileHandle"))
        } catch {
            Issue.record("Expected VaultCoreError.invalidInput, got \(error)")
        }

        // 3. Attaching a FileHandle to a method with stagedInputLimit == 0 MUST be rejected before staging.
        let unexpectedHandle = try FileHandle(forReadingFrom: secretFileURL)
        defer { try? unexpectedHandle.close() }
        do {
            _ = try await CoreRPCClientContext.$outgoingFileHandle.withValue(CoreRPCSendableFileHandle(unexpectedHandle)) {
                try await remoteCore.accounts()
            }
            Issue.record("Expected .invalidInput rejection for FileHandle on non-streaming RPC")
        } catch VaultCoreError.invalidInput(let message) {
            #expect(message.contains("FileHandle"))
        } catch {
            Issue.record("Expected VaultCoreError.invalidInput, got \(error)")
        }

        // 4. A File Send WITH a transferred regular FileHandle succeeds cleanly over @CoreRPC XPC.
        let fileHandle = try FileHandle(forReadingFrom: secretFileURL)
        defer { try? fileHandle.close() }
        let createdSend = try await CoreRPCClientContext.$outgoingFileHandle.withValue(CoreRPCSendableFileHandle(fileHandle)) {
            try await remoteCore.createSend(
                accountID: info.id,
                draft: SendDraftInput(
                    type: .file,
                    name: "Authorized File Send",
                    fileName: nil,
                    deletionDate: deletionDate
                ),
                originalFileName: secretFileURL.lastPathComponent
            )
        }
        #expect(transport.lastMethodName == "createSend")
        #expect(createdSend.name == "Authorized File Send")
        #expect(createdSend.fileName == secretFileURL.lastPathComponent)
    }

    @Test("XPCFileStagingHardening: stageFileHandle rejects a Pipe() FileHandle without blocking")
    func stageFileHandleRejectsPipeWithoutBlocking() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let host = AnonymousCoreUIXPCHost(service: harness.container)
        let (remoteCore, transport) = makeRemoteCoreUIClient(for: host)
        defer { transport.connectionBox.connection.invalidate() }

        // Keep write end open with zero bytes written: a naive blocking read would hang indefinitely.
        let pipe = Pipe()
        defer {
            try? pipe.fileHandleForReading.close()
            try? pipe.fileHandleForWriting.close()
        }

        // Direct unit check on stageFileHandle helper.
        #expect(throws: TestFileStagingError.self) {
            _ = try AnonymousCoreUIXPCHost.stageFileHandle(
                pipe.fileHandleForReading,
                maximumBytes: 100 * 1_024 * 1_024
            )
        }

        // Over real NSXPCListener.anonymous() using a fresh Pipe() through CoreUIServiceRPCClient.
        let xpcPipe = Pipe()
        defer {
            try? xpcPipe.fileHandleForReading.close()
            try? xpcPipe.fileHandleForWriting.close()
        }

        do {
            _ = try await CoreRPCClientContext.$outgoingFileHandle.withValue(
                CoreRPCSendableFileHandle(xpcPipe.fileHandleForReading)
            ) {
                try await remoteCore.importVault(
                    accountID: "acct-pipe",
                    data: Data(),
                    format: .bitwardenJSON,
                    password: nil,
                    destinationFolderID: nil
                )
            }
            Issue.record("Expected .invalidInput rejection for Pipe FileHandle")
        } catch VaultCoreError.invalidInput(let message) {
            #expect(message.contains("regular file"))
        } catch {
            Issue.record("Expected VaultCoreError.invalidInput, got \(error)")
        }
    }

    @Test("CoreRPCRoundTrip: CoreUIServiceRPCClient over anonymous XPC propagates values, handshake, and structured VaultCoreError")
    func coreRPCRoundTripOverAnonymousXPC() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let host = AnonymousCoreUIXPCHost(service: harness.container)
        let (remoteCore, transport) = makeRemoteCoreUIClient(for: host)
        defer { transport.connectionBox.connection.invalidate() }

        // 0. Handshake reports compile-time schemaVersion & schemaDigest.
        let handshakeResult: (UInt16, UInt64, String) = await withCheckedContinuation { continuation in
            let proxy = transport.connectionBox.connection.remoteObjectProxy as! OpenVaultCoreXPCProtocol
            proxy.handshake { version, digest, bundleVersion in
                continuation.resume(returning: (version, digest, bundleVersion))
            }
        }
        #expect(handshakeResult.0 == CoreUIServiceMethodDescriptor.schemaVersion)
        #expect(handshakeResult.1 == CoreUIServiceMethodDescriptor.schemaDigest)
        #expect(handshakeResult.2 == "test-1")

        // 1. Initial empty state & structured error propagation.
        #expect(try await remoteCore.accounts().isEmpty)
        #expect(transport.lastMethodName == "accounts")
        #expect(try await remoteCore.activeAccount() == nil)

        await #expect(throws: VaultCoreError.locked) {
            _ = try await remoteCore.vaultOverview(accountID: "missing-account")
        }

        // 2. Sign in, create folder & cipher, fetch snapshot, update policy, and lock via @CoreRPC client.
        let fixture = try harness.server.addAccount(
            email: "core-rpc@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let outcome = try await remoteCore.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        )
        guard case .authenticated(let account) = outcome else {
            Issue.record("Expected .authenticated outcome")
            return
        }

        let folder = try await remoteCore.createFolder(accountID: account.id, name: "Engineering")
        #expect(folder.name == "Engineering")

        let created = try await remoteCore.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .login,
                name: "CoreRPC GitHub",
                folderID: folder.id,
                login: PlaintextLogin(
                    username: "dev@example.com",
                    password: "SuperSecretPassword!99",
                    totp: "JBSWY3DPEHPK3PXP"
                )
            )
        )
        #expect(created.name == "CoreRPC GitHub")
        #expect(created.folderID == folder.id)

        let overview = try await remoteCore.vaultOverview(accountID: account.id)
        let page = try await remoteCore.querySummaries(
            accountID: account.id,
            request: SummaryQueryRequest(scope: .active)
        )
        #expect(page.items.contains(where: { $0.id == created.id }))
        #expect(overview.folders.contains(where: { $0.id == folder.id }))

        let totp = try await remoteCore.totpCode(
            accountID: account.id,
            cipherID: created.id,
            at: Date(timeIntervalSince1970: 1_700_000_000)
        )
        #expect(totp.code.count == 6)

        let updatedPolicy = try await remoteCore.updateCorePolicyPreferences(
            CorePolicyPatch(
                conditionalPasskeyUpgradeEnabled: false,
                copyCodeAfterFill: false,
                sshApprovalPolicy: .cache15Minutes
            )
        )
        #expect(transport.lastMethodName == "updateCorePolicyPreferences")
        #expect(updatedPolicy.conditionalPasskeyUpgradeEnabled == false)
        #expect(updatedPolicy.copyCodeAfterFill == false)
        #expect(updatedPolicy.sshApprovalPolicy == .cache15Minutes)

        let fetchedPolicy = try await remoteCore.corePolicyPreferences()
        #expect(transport.lastMethodName == "corePolicyPreferences")
        #expect(fetchedPolicy == updatedPolicy)

        // Direct autoFillIndependentBiometric mutation through updateCorePolicyPreferences is rejected.
        do {
            _ = try await remoteCore.updateCorePolicyPreferences(
                CorePolicyPatch(autoFillIndependentBiometric: true)
            )
            Issue.record("Expected VaultCoreError.invalidInput")
        } catch VaultCoreError.invalidInput {
            // Expected structured error.
        } catch {
            Issue.record("Expected VaultCoreError.invalidInput, got \(error)")
        }

        let lockResult = await remoteCore.lockAll()
        #expect(lockResult.anyAccountRemainsUnlocked == false)
        await #expect(throws: VaultCoreError.locked) {
            _ = try await remoteCore.vaultOverview(accountID: account.id)
        }
    }

    @Test("External SSH Bridge: CoreSSHServiceRPCClient signs JIT over isolated core-ssh XPC, publishes public-only identities.bin, and bumps lockEpoch")
    func externalSSHBridgeSnapshotSigningAndLockLifecycle() async throws {
        struct ApproveOncePrompter: SSHApprovalPrompter {
            let allow: Bool
            func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
                _ = request
                return allow ? .approved(duration: .once) : .denied
            }
        }

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-ssh-bridge-test-\(UUID().uuidString.lowercased())")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let db = try VaultDatabase(
            databaseURL: tempDir.appendingPathComponent("core-private.sqlite"),
            passphrase: Data("bridge-test-passphrase-32bytes!!".utf8),
            mode: .readWrite
        )
        let keychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.group", service: "test.openvault"),
            itemStore: InMemoryKeychainItemStore(),
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        let sshStore = SSHPublicIdentitySnapshotStore(directoryURL: tempDir.appendingPathComponent("ssh"))
        let server = MockBitwardenServer()
        let account = try server.addAccount(
            email: "sshbridge@example.com",
            password: "BridgeStrongPassword!42",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )

        let apiFactory: VaultAPIClientFactory = { env, auth in
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [VaultCoreStubURLProtocol.self]
            return BitwardenAPIClient(
                environment: env,
                transport: HTTPTransport(pinnedSPKISHA256: env.pinnedSPKISHA256, baseConfiguration: cfg),
                authMiddleware: auth
            )
        }

        let container = VaultContainer(
            database: db,
            keychain: keychain,
            sshIdentitySnapshotStore: sshStore,
            sshApprovalPrompter: ApproveOncePrompter(allow: true),
            configuration: VaultContainerConfiguration(useExternalSSHBridge: true),
            apiClientFactory: apiFactory
        )

        let outcome = try await container.signIn(
            LoginRequest(serverURL: server.baseURLString, email: account.email, password: account.password)
        )
        guard case .authenticated(let info) = outcome else {
            Issue.record("Expected authenticated outcome")
            return
        }

        // Generate a real Ed25519 PKCS#8 PEM + OpenSSH public key string.
        let edKey = Curve25519.Signing.PrivateKey()
        let pkcs8Prefix = Data([
            0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
            0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
        ])
        let pkcs8DER = pkcs8Prefix + edKey.rawRepresentation
        let privatePEM = "-----BEGIN PRIVATE KEY-----\n\(pkcs8DER.base64EncodedString())\n-----END PRIVATE KEY-----\n"
        var pubBlob = Data()
        func appendSSHStr(_ b: Data) {
            var len = UInt32(b.count).bigEndian
            withUnsafeBytes(of: &len) { pubBlob.append(contentsOf: $0) }
            pubBlob.append(b)
        }
        appendSSHStr(Data("ssh-ed25519".utf8))
        appendSSHStr(edKey.publicKey.rawRepresentation)
        let publicKeyStr = "ssh-ed25519 \(pubBlob.base64EncodedString()) test@openvault"

        let created = try await container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .sshKey,
                name: "Prod Deploy Key",
                sshKey: PlaintextSshKey(
                    privateKey: privatePEM,
                    publicKey: publicKeyStr,
                    keyFingerprint: SSHKeyEncoding.fingerprint(forPublicKeyBlob: pubBlob)
                )
            )
        )

        _ = try await container.setSSHAgentEnabled(true, useBitwardenCompatPath: false)

        // Verify identities.bin exists, lists the public key, and contains ZERO private key bytes.
        let snapshot = try #require(await sshStore.read())
        #expect(snapshot.isEnabled == true)
        #expect(snapshot.identities.count == 1)
        #expect(snapshot.identities[0].cipherID == created.id)
        #expect(snapshot.identities[0].publicKeyBlob == pubBlob)
        let diskBytes = try Data(contentsOf: await sshStore.fileURL)
        #expect(diskBytes.range(of: Data("BEGIN PRIVATE KEY".utf8)) == nil)

        // Relay a sign request strictly over the isolated CoreSSHService XPC endpoint -> JIT signing succeeds!
        let sshHost = AnonymousCoreSSHXPCHost(service: container)
        let (sshClient, sshTransport) = makeRemoteCoreSSHClient(for: sshHost)
        defer { sshTransport.connectionBox.connection.invalidate() }

        let signReq = SSHBridgeSignRequest(
            accountID: info.id,
            cipherID: created.id,
            itemName: "Prod Deploy Key",
            publicKeyBlob: pubBlob,
            publicKeyFingerprint: snapshot.identities[0].fingerprint,
            dataToSign: Data("git-commit-payload".utf8),
            flags: 0,
            peerUID: geteuid(),
            peerPID: getpid(),
            peerSigningIdentifier: "com.apple.openssh",
            peerTeamIdentifier: nil,
            peerExecutablePath: "/usr/bin/ssh",
            peerDisplayName: "ssh-keygen",
            peerIsCodeSigned: true,
            verifiedHostKeyFingerprint: nil,
            verifiedHostName: nil
        )
        let signResp = try await sshClient.signSSHRequest(signReq)
        #expect(signResp.signatureBlob != nil)
        #expect(signResp.signatureBlob?.isEmpty == false)

        // Exercise cancelSSHRequest over CoreSSHServiceRPCClient.
        let cancelID = UUID()
        await sshClient.cancelSSHRequest(requestID: cancelID)
        #expect(sshHost.cancelledRequests.withLock { $0.contains(cancelID) })

        // Verify CoreUIService exposes zero SSH signing opcodes (strict core-ui vs core-ssh isolation).
        #expect(!CoreUIServiceMethodDescriptor.all.contains(where: { $0.name.localizedCaseInsensitiveContains("signSSH") }))

        // Locking bumps lockEpoch and returns sshAgentShouldStayListening == false (Core never respawns!).
        let prevEpoch = snapshot.lockEpoch
        let lockResult = await container.lockAll()
        #expect(lockResult.anyAccountRemainsUnlocked == false)
        #expect(lockResult.sshAgentShouldStayListening == false)

        let postLockSnap = try #require(await sshStore.read())
        #expect(postLockSnap.lockEpoch == prevEpoch + 1)
        #expect(postLockSnap.identities.count == 1)
    }

    @Test("Bidirectional XPC FileHandle streaming transfers > 5 MiB exportVault payloads beyond the 4 MiB OVRP frame cap")
    func bidirectionalFileHandleStreamingTransfersLargeExportBeyondFrameCap() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "large-export@example.com",
            password: "LargeExportStreamPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let account) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        // Create a cipher with a > 5 MiB note so the Bitwarden JSON export exceeds CoreRPCWireCodec.maximumFrameBytes (4 MiB).
        let hugeNote = String(repeating: "A", count: 5 * 1024 * 1024 + 256 * 1024)
        _ = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .secureNote,
                name: "Huge Export Item",
                notes: hugeNote
            )
        )

        let host = AnonymousCoreUIXPCHost(service: harness.container)
        let transport = RecordingAnonymousCoreUITransport(connection: host.makeConnection())
        defer { transport.connectionBox.connection.invalidate() }
        let remoteCore = CoreUIServiceRPCClient(transport: transport)

        let incomingBox = CoreRPCFileHandleBox()
        let response = try await CoreRPCClientContext.$incomingFileHandleBox.withValue(incomingBox) {
            try await remoteCore.exportVault(
                accountID: account.id,
                masterPassword: fixture.password,
                format: .bitwardenJSON,
                exportPassword: nil
            )
        }

        // The OVRP binary plist wire reply MUST stay tiny (< 4 KiB) while the > 5 MiB payload
        // arrives out-of-band over the anonymous unlinked FileHandle.
        #expect(transport.lastReplyBytes.count < 4_096)
        #expect(response.data.isEmpty)
        let streamedHandle = try #require(incomingBox.take()?.handle)
        let streamedData = try CoreRPCAnonymousFileHandle.readAll(from: streamedHandle)
        #expect(streamedData.count > CoreRPCWireCodec.maximumFrameBytes)
        #expect(String(data: streamedData, encoding: .utf8)?.contains("Huge Export Item") == true)
    }

    @Test("Bidirectional FileHandle XPC streaming: >5 MiB attachment upload and download bypass 4 MiB frame cap and enforce C-2")
    func largeAttachmentUploadAndDownloadStreamOverAnonymousXPC() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "large-attach@example.com",
            password: "LargeAttachStreamPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let account) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        let created = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(type: .secureNote, name: "Large Attachment Host")
        )

        let host = AnonymousCoreUIXPCHost(service: harness.container)
        let transport = RecordingAnonymousCoreUITransport(connection: host.makeConnection())
        defer { transport.connectionBox.connection.invalidate() }
        let remoteCore = CoreUIServiceRPCClient(transport: transport)

        // C-2 invariant: calling uploadAttachment over XPC without an attached FileHandle MUST fail.
        await #expect(throws: VaultCoreError.self) {
            _ = try await remoteCore.uploadAttachment(
                accountID: account.id,
                cipherID: created.id,
                originalFileName: "missing-fd.bin",
                repromptPassword: nil
            )
        }

        // Upload a 5.2 MiB payload (> CoreRPCWireCodec.maximumFrameBytes = 4 MiB) via FileHandle.
        let payloadCount = 5 * 1024 * 1024 + 200 * 1024
        let pattern = Data((0..<256).map { UInt8($0) })
        var largePayload = Data()
        largePayload.reserveCapacity(payloadCount)
        while largePayload.count + pattern.count <= payloadCount {
            largePayload.append(pattern)
        }
        largePayload.append(pattern.prefix(payloadCount - largePayload.count))
        let uploadHandle = try CoreRPCAnonymousFileHandle.make(
            containing: largePayload,
            prefix: "openvault-test-att-up"
        )
        defer { try? uploadHandle.close() }

        let uploadedDetail = try await CoreRPCClientContext.$outgoingFileHandle.withValue(
            CoreRPCSendableFileHandle(uploadHandle)
        ) {
            try await remoteCore.uploadAttachment(
                accountID: account.id,
                cipherID: created.id,
                originalFileName: "large-bundle.bin",
                repromptPassword: nil
            )
        }
        #expect(uploadedDetail.attachments.count == 1)
        let attachment = try #require(uploadedDetail.attachments.first)
        #expect(attachment.fileName == "large-bundle.bin")

        // Download the 5.2 MiB attachment back via server -> client anonymous FileHandle streaming.
        let incomingBox = CoreRPCFileHandleBox()
        let downloadMeta = try await CoreRPCClientContext.$incomingFileHandleBox.withValue(incomingBox) {
            try await remoteCore.downloadAttachment(
                accountID: account.id,
                cipherID: created.id,
                attachmentID: attachment.id,
                repromptPassword: nil
            )
        }
        #expect(transport.lastReplyBytes.count < 4_096)
        #expect(downloadMeta.data.isEmpty)
        #expect(downloadMeta.fileName == "large-bundle.bin")

        let downloadedHandle = try #require(incomingBox.take()?.handle)
        let downloadedBytes = try CoreRPCAnonymousFileHandle.readAll(from: downloadedHandle)
        #expect(downloadedBytes == largePayload)

        // Delete over XPC.
        let deletedDetail = try await remoteCore.deleteAttachment(
            accountID: account.id,
            cipherID: created.id,
            attachmentID: attachment.id,
            repromptPassword: nil
        )
        #expect(deletedDetail.attachments.isEmpty)
    }
}
#endif
