#if os(macOS)
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import os
import SSHAgentCore
import Testing
import VaultCore
import VaultCoreAPI
import VaultCrypto
import VaultKeyring
import VaultNetwork
import VaultProtocol
import VaultSecurityBridge
import VaultStorage

// MARK: - In-Process Anonymous NSXPCListener Test Harness

private enum TestFileStagingError: Error, Sendable {
    case nonRegularFile
    case exceedsLimit(Int)
    case ioFailure(String)
}

private final class AnonymousXPCHost: NSObject, NSXPCListenerDelegate, OpenVaultCoreXPCProtocol, @unchecked Sendable {
    private static let maximumImportFileBytes = 32 * 1_024 * 1_024
    private static let maximumSendFileBytes = 100 * 1_024 * 1_024

    let listener: NSXPCListener
    private let service: any VaultCoreServicing
    private let activeBiometricTasks = OSAllocatedUnfairLock<[UUID: Task<Void, Never>]>(initialState: [:])
    private let biometricUnlockHook: (@Sendable (UUID) async -> Void)?

    init(
        service: any VaultCoreServicing,
        biometricUnlockHook: (@Sendable (UUID) async -> Void)? = nil
    ) {
        self.listener = NSXPCListener.anonymous()
        self.service = service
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

    private static func maximumStagedBytes(for request: XPCRequestEnvelope) -> Int {
        switch request {
        case .importVault:
            return maximumImportFileBytes
        case .createSend:
            return maximumSendFileBytes
        default:
            return maximumImportFileBytes
        }
    }

    func invoke(
        _ requestData: Data,
        fileHandle: FileHandle?,
        reply: @escaping @Sendable (Data?, String?) -> Void
    ) {
        guard requestData.count <= XPCTransportLimits.maximumRequestBytes else {
            try? fileHandle?.close()
            let err = try? XPCWireCodec.encode(
                XPCResponseEnvelope.error(.invalidInput("XPC request exceeds the \(XPCTransportLimits.maximumRequestBytes)-byte limit."))
            )
            reply(err, nil)
            return
        }

        let decoded: XPCRequestEnvelope
        do {
            decoded = try XPCWireCodec.decode(XPCRequestEnvelope.self, from: requestData)
        } catch {
            try? fileHandle?.close()
            reply(nil, error.localizedDescription)
            return
        }

        var stagedURL: URL?
        var effectiveRequest = decoded
        if let fileHandle {
            do {
                let tempURL = try Self.stageFileHandle(
                    fileHandle,
                    maximumBytes: Self.maximumStagedBytes(for: decoded)
                )
                stagedURL = tempURL
                switch decoded {
                case .createSend(let accountID, var draft, let originalFileURL):
                    let trimmed = draft.fileName?.trimmingCharacters(in: .whitespacesAndNewlines)
                    if (trimmed?.isEmpty ?? true),
                       let originalName = originalFileURL?.lastPathComponent,
                       !originalName.isEmpty {
                        draft.fileName = originalName
                    }
                    effectiveRequest = .createSend(accountID: accountID, draft: draft, fileURL: tempURL)
                case .importVault(let accountID, let inlineData, let format, let password, let folderID)
                    where inlineData.isEmpty:
                    let streamed = try Data(contentsOf: tempURL)
                    effectiveRequest = .importVault(
                        accountID: accountID,
                        data: streamed,
                        format: format,
                        password: password,
                        destinationFolderID: folderID
                    )
                default:
                    effectiveRequest = decoded
                }
            } catch TestFileStagingError.nonRegularFile {
                let err = try? XPCWireCodec.encode(
                    XPCResponseEnvelope.error(.invalidInput("Transferred FileHandle must reference a regular file."))
                )
                reply(err, nil)
                return
            } catch TestFileStagingError.exceedsLimit(let limit) {
                let err = try? XPCWireCodec.encode(
                    XPCResponseEnvelope.error(.invalidInput("Transferred file exceeds the \(limit)-byte limit."))
                )
                reply(err, nil)
                return
            } catch {
                let err = try? XPCWireCodec.encode(
                    XPCResponseEnvelope.error(.storage(error.localizedDescription))
                )
                reply(err, nil)
                return
            }
        } else if case .createSend(_, let draft, let fileURL) = decoded,
                  draft.type == .file || fileURL != nil {
            let err = try? XPCWireCodec.encode(
                XPCResponseEnvelope.error(.invalidInput("File Send over XPC requires a transferred FileHandle."))
            )
            reply(err, nil)
            return
        }

        let bioID: UUID?
        if case .unlockWithBiometrics(_, _, _, let reqID) = effectiveRequest {
            bioID = reqID
        } else {
            bioID = nil
        }

        let capturedStagedURL = stagedURL
        let task = Task { [service, activeBiometricTasks, biometricUnlockHook, effectiveRequest] in
            defer {
                if let capturedStagedURL {
                    try? FileManager.default.removeItem(at: capturedStagedURL)
                }
                if let bioID {
                    activeBiometricTasks.withLock { _ = $0.removeValue(forKey: bioID) }
                }
            }
            if let bioID, let biometricUnlockHook {
                await biometricUnlockHook(bioID)
                if Task.isCancelled {
                    let canceled = try? XPCWireCodec.encode(XPCResponseEnvelope.error(.biometricCanceled))
                    reply(canceled, nil)
                    return
                }
            }
            let response = await XPCRequestDispatcher.dispatch(effectiveRequest, using: service)
            let encoded = try? XPCWireCodec.encode(response)
            reply(encoded, nil)
        }

        if let bioID {
            activeBiometricTasks.withLock { $0[bioID] = task }
        }
    }

    func ping(_ reply: @escaping @Sendable (Bool) -> Void) {
        reply(true)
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

private final class SendableConnBox: @unchecked Sendable {
    let connection: NSXPCConnection
    init(_ connection: NSXPCConnection) { self.connection = connection }
}

private func sendRawXPC(
    on box: SendableConnBox,
    requestData: Data,
    fileHandle: FileHandle? = nil
) async throws -> Data {
    try await withCheckedThrowingContinuation { continuation in
        let proxy = box.connection.remoteObjectProxyWithErrorHandler { error in
            continuation.resume(throwing: error)
        } as! OpenVaultCoreXPCProtocol
        proxy.invoke(requestData, fileHandle: fileHandle) { data, errorMessage in
            if let errorMessage {
                continuation.resume(throwing: VaultCoreError.storage(errorMessage))
            } else if let data {
                continuation.resume(returning: data)
            } else {
                continuation.resume(throwing: VaultCoreError.storage("Empty XPC reply"))
            }
        }
    }
}

// MARK: - L4 XPC Trust Boundary Contract Suites

@Suite("L4 XPC Trust Boundary Contracts (NSXPCListener.anonymous)")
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

        let host = AnonymousXPCHost(service: harness.container)
        let conn = SendableConnBox(host.makeConnection())
        defer { conn.connection.invalidate() }

        let forbiddenSecrets = [
            "TOP-SECRET-RECOVERY-NOTE-991",
            "ULTRA-SECRET-PASSWORD-882",
            "JBSWY3DPEHPK3PXP",
            "PKCS8-PRIVATE-KEY-MATERIAL-773",
            "HIDDEN-FIELD-SECRET-664",
        ]

        // 1. cipherDetail over real XPC must not contain any secret substring.
        let detailBytes = try await sendRawXPC(
            on: conn,
            requestData: try XPCWireCodec.encode(XPCRequestEnvelope.cipherDetail(accountID: info.id, cipherID: created.id))
        )
        let detailWire = String(decoding: detailBytes, as: UTF8.self)
        for secret in forbiddenSecrets {
            #expect(!detailWire.contains(secret))
        }

        // 2. cipherEditDraft rejects missing reprompt password, and with valid password still redacts restricted secrets.
        let missingRepromptBytes = try await sendRawXPC(
            on: conn,
            requestData: try XPCWireCodec.encode(
                XPCRequestEnvelope.cipherEditDraft(accountID: info.id, cipherID: created.id, repromptPassword: nil)
            )
        )
        let missingRepromptResp = try XPCWireCodec.decode(XPCResponseEnvelope.self, from: missingRepromptBytes)
        if case .error(.invalidInput) = missingRepromptResp {} else {
            Issue.record("Expected reprompt rejection, got \(missingRepromptResp)")
        }

        let editBytes = try await sendRawXPC(
            on: conn,
            requestData: try XPCWireCodec.encode(
                XPCRequestEnvelope.cipherEditDraft(
                    accountID: info.id,
                    cipherID: created.id,
                    repromptPassword: account.password
                )
            )
        )
        let editWire = String(decoding: editBytes, as: UTF8.self)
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

        let importBytes = try await sendRawXPC(
            on: conn,
            requestData: try XPCWireCodec.encode(
                XPCRequestEnvelope.importVault(
                    accountID: info.id,
                    data: Data(),
                    format: .bitwardenJSON,
                    password: nil,
                    destinationFolderID: nil
                )
            ),
            fileHandle: importHandle
        )
        let importWire = String(decoding: importBytes, as: UTF8.self)
        #expect(!importWire.contains("IMPORTED-SECRET-NEVER-ECHOED-555"))
        let importResp = try XPCWireCodec.decode(XPCResponseEnvelope.self, from: importBytes)
        guard case .importSummary(let summary) = importResp else {
            Issue.record("Expected .importSummary, got \(importResp)")
            return
        }
        #expect(summary.importedCipherCount == 1)
    }

    @Test("XPCEnvelopeAndLimits: rejects >4 MiB JSON requests before decoding")
    func rejectsOversizedXPCRequest() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let host = AnonymousXPCHost(service: harness.container)
        let conn = SendableConnBox(host.makeConnection())
        defer { conn.connection.invalidate() }

        let oversized = Data(repeating: 0x41, count: XPCTransportLimits.maximumRequestBytes + 1)
        let replyData = try await sendRawXPC(on: conn, requestData: oversized)
        let response = try XPCWireCodec.decode(XPCResponseEnvelope.self, from: replyData)
        if case .error(.invalidInput(let message)) = response {
            #expect(message.contains("limit"))
        } else {
            Issue.record("Expected oversized request rejection, got \(response)")
        }
    }

    @Test("XPCBiometricOptionA: cancelBiometricAuth cancels in-flight biometric unlock task over XPC")
    func cancelBiometricAuthOverRealXPC() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let startedFlag = OSAllocatedUnfairLock(initialState: false)
        let host = AnonymousXPCHost(service: harness.container) { _ in
            startedFlag.withLock { $0 = true }
            try? await Task.sleep(for: .seconds(10))
        }
        let conn = SendableConnBox(host.makeConnection())
        defer { conn.connection.invalidate() }

        let requestID = UUID()
        let reqData = try XPCWireCodec.encode(
            XPCRequestEnvelope.unlockWithBiometrics(
                accountID: "acct-1",
                reason: "Unlock",
                externalizedContext: nil,
                authRequestID: requestID
            )
        )

        let unlockTask = Task<XPCResponseEnvelope, Error> {
            let reply = try await sendRawXPC(on: conn, requestData: reqData)
            return try XPCWireCodec.decode(XPCResponseEnvelope.self, from: reply)
        }

        // Wait until the XPC server registers and enters the biometric unlock task.
        for _ in 0..<50 {
            if startedFlag.withLock({ $0 }) { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(startedFlag.withLock { $0 } == true)

        let proxy = conn.connection.remoteObjectProxy as! OpenVaultCoreXPCProtocol
        proxy.cancelBiometricAuth(requestID.uuidString)

        let response = try await unlockTask.value
        #expect(response == .error(.biometricCanceled))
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

    @Test("XPCFileSendTrustBoundary: rejects file Send or client-supplied fileURL without transferred FileHandle")
    func rejectsFileSendWithoutTransferredFileHandle() async throws {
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

        // Create a real file on disk to ensure the server refuses to open client-supplied paths directly.
        let secretFileURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("xpc-sandbox-secret-\(UUID().uuidString).txt")
        try Data("DO-NOT-READ-WITHOUT-FILEHANDLE".utf8).write(to: secretFileURL)
        defer { try? FileManager.default.removeItem(at: secretFileURL) }

        let host = AnonymousXPCHost(service: harness.container)
        let conn = SendableConnBox(host.makeConnection())
        defer { conn.connection.invalidate() }

        let deletionDate = Date().addingTimeInterval(3600)

        // 1. File Send with real fileURL but fileHandle == nil MUST be rejected with .invalidInput.
        let fileDraft = SendDraftInput(
            type: .file,
            name: "Untrusted File Send",
            fileName: "secret.txt",
            deletionDate: deletionDate
        )
        let fileSendReply = try await sendRawXPC(
            on: conn,
            requestData: try XPCWireCodec.encode(
                XPCRequestEnvelope.createSend(
                    accountID: info.id,
                    draft: fileDraft,
                    fileURL: secretFileURL
                )
            ),
            fileHandle: nil
        )
        let fileSendResponse = try XPCWireCodec.decode(XPCResponseEnvelope.self, from: fileSendReply)
        if case .error(.invalidInput(let message)) = fileSendResponse {
            #expect(message.contains("FileHandle"))
        } else {
            Issue.record("Expected .invalidInput rejection for file Send without FileHandle, got \(fileSendResponse)")
        }

        // 2. Even a .text Send carrying a non-nil fileURL without a FileHandle MUST be rejected.
        let textWithURLDraft = SendDraftInput(
            type: .text,
            name: "Sneaky Text Send With Path",
            text: "hello",
            deletionDate: deletionDate
        )
        let sneakyReply = try await sendRawXPC(
            on: conn,
            requestData: try XPCWireCodec.encode(
                XPCRequestEnvelope.createSend(
                    accountID: info.id,
                    draft: textWithURLDraft,
                    fileURL: secretFileURL
                )
            ),
            fileHandle: nil
        )
        let sneakyResponse = try XPCWireCodec.decode(XPCResponseEnvelope.self, from: sneakyReply)
        if case .error(.invalidInput(let message)) = sneakyResponse {
            #expect(message.contains("FileHandle"))
        } else {
            Issue.record("Expected .invalidInput rejection for text Send with fileURL and no FileHandle, got \(sneakyResponse)")
        }
    }

    @Test("XPCFileStagingHardening: stageFileHandle rejects a Pipe() FileHandle without blocking")
    func stageFileHandleRejectsPipeWithoutBlocking() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let host = AnonymousXPCHost(service: harness.container)
        let conn = SendableConnBox(host.makeConnection())
        defer { conn.connection.invalidate() }

        // Keep write end open with zero bytes written: a naive blocking read would hang indefinitely.
        let pipe = Pipe()
        defer {
            try? pipe.fileHandleForReading.close()
            try? pipe.fileHandleForWriting.close()
        }

        // Direct unit check on stageFileHandle helper.
        #expect(throws: TestFileStagingError.self) {
            _ = try AnonymousXPCHost.stageFileHandle(
                pipe.fileHandleForReading,
                maximumBytes: 32 * 1_024 * 1_024
            )
        }

        // Over real NSXPCListener.anonymous() using a fresh Pipe().
        let xpcPipe = Pipe()
        defer {
            try? xpcPipe.fileHandleForReading.close()
            try? xpcPipe.fileHandleForWriting.close()
        }

        let replyData = try await sendRawXPC(
            on: conn,
            requestData: try XPCWireCodec.encode(
                XPCRequestEnvelope.importVault(
                    accountID: "acct-pipe",
                    data: Data(),
                    format: .bitwardenJSON,
                    password: nil,
                    destinationFolderID: nil
                )
            ),
            fileHandle: xpcPipe.fileHandleForReading
        )
        let response = try XPCWireCodec.decode(XPCResponseEnvelope.self, from: replyData)
        if case .error(.invalidInput(let message)) = response {
            #expect(message.contains("regular file"))
        } else {
            Issue.record("Expected .invalidInput rejection for Pipe FileHandle, got \(response)")
        }
    }

    @Test("External SSH Bridge: publishes public-only identities.bin, signs JIT over XPC, bumps lockEpoch, and never respawns Core on lock")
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

        // Relay a sign request over real anonymous XPC -> JIT signing succeeds!
        let host = AnonymousXPCHost(service: container)
        let conn = SendableConnBox(host.makeConnection())
        defer { conn.connection.invalidate() }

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
            peerDisplayName: "ssh",
            peerIsCodeSigned: true,
            verifiedHostKeyFingerprint: "SHA256:hostfp",
            verifiedHostName: "github.com"
        )
        let replyData = try await sendRawXPC(
            on: conn,
            requestData: try XPCWireCodec.encode(XPCRequestEnvelope.signSSHBridgeRequest(request: signReq))
        )
        let decoded = try XPCWireCodec.decode(XPCResponseEnvelope.self, from: replyData)
        guard case .sshBridgeSignResponse(let signResp) = decoded else {
            Issue.record("Expected .sshBridgeSignResponse, got \(decoded)")
            return
        }
        #expect(signResp.signatureBlob != nil)
        #expect(signResp.signatureBlob?.isEmpty == false)

        // Locking bumps lockEpoch and returns sshAgentShouldStayListening == false (Core never respawns!).
        let prevEpoch = snapshot.lockEpoch
        let lockResult = await container.lockAll()
        #expect(lockResult.anyAccountRemainsUnlocked == false)
        #expect(lockResult.sshAgentShouldStayListening == false)

        let postLockSnap = try #require(await sshStore.read())
        #expect(postLockSnap.lockEpoch == prevEpoch + 1)
        #expect(postLockSnap.identities.count == 1)
    }
}
#endif
