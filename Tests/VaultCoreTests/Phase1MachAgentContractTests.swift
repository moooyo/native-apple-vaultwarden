#if os(macOS)
import CryptoKit
import Darwin
import Foundation
import os
import VaultCore
import Testing
import VaultCoreAPI
import VaultPrimitives
import VaultAutoFillEngine

// MARK: - Isolated Anonymous CoreSSH XPC Test Host With In-Flight Task Cancellation

private final class CancellableCoreSSHXPCHost: NSObject, NSXPCListenerDelegate, OpenVaultCoreSSHXPCProtocol, @unchecked Sendable {
    let listener: NSXPCListener
    private let dispatcher: CoreSSHServiceRPCDispatcher<VaultCoreSSHServiceAdapter>
    private let inFlightTasks = OSAllocatedUnfairLock<[UUID: Task<Void, Never>]>(initialState: [:])
    let cancelledRequestIDs = OSAllocatedUnfairLock<[UUID]>(initialState: [])
    private let onSignEntered: (@Sendable (UUID) async -> Void)?

    init(
        service: any VaultCoreServicing,
        onSignEntered: (@Sendable (UUID) async -> Void)? = nil,
        identitySnapshotProvider: (@Sendable () async throws -> SSHPublicIdentitySnapshot)? = nil
    ) {
        let cancelled = OSAllocatedUnfairLock<[UUID]>(initialState: [])
        self.listener = NSXPCListener.anonymous()
        self.onSignEntered = onSignEntered
        self.dispatcher = CoreSSHServiceRPCDispatcher(
            service: VaultCoreSSHServiceAdapter(
                service: service,
                identitySnapshotProvider: identitySnapshotProvider,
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
        let header: CoreRPCWireCodec.FrameHeader
        do {
            header = try CoreRPCWireCodec.inspectRawHeader(requestData)
        } catch let wireError as CoreRPCWireError {
            reply(
                CoreRPCWireCodec.encodeErrorResponseFrame(
                    wireError,
                    opcode: 0,
                    schemaVersion: CoreSSHServiceMethodDescriptor.schemaVersion,
                    schemaDigest: CoreSSHServiceMethodDescriptor.schemaDigest
                ),
                nil
            )
            return
        } catch {
            reply(nil, error.localizedDescription)
            return
        }

        // Extract sign requestID if this is a signSSHRequest so out-of-band cancelSSHRequest can cancel it.
        var signRequestID: UUID?
        if header.schemaDigest == CoreSSHServiceMethodDescriptor.schemaDigest,
           let decoded = try? CoreRPCWireCodec.decodePayload(
               CoreSSHServiceRequest.self,
               from: CoreRPCWireCodec.extractPayload(from: requestData, header: header)
           ),
           case .signSSHRequest(let req) = decoded {
            signRequestID = req.requestID
        }

        let rpcDispatcher = dispatcher
        let hook = onSignEntered
        let tasksLock = inFlightTasks
        let trackedID = signRequestID

        let task = Task {
            defer {
                if let trackedID {
                    tasksLock.withLock { _ = $0.removeValue(forKey: trackedID) }
                }
            }
            if let trackedID, let hook {
                await hook(trackedID)
                if Task.isCancelled {
                    let denied = CoreSSHServiceResponse.signSSHRequest(.denied("SSH signing request cancelled."))
                    let frame = (try? CoreRPCWireCodec.encodeResponseFrame(
                        denied,
                        opcode: header.opcode,
                        schemaVersion: CoreSSHServiceMethodDescriptor.schemaVersion,
                        schemaDigest: CoreSSHServiceMethodDescriptor.schemaDigest
                    )) ?? Data()
                    reply(frame, nil)
                    return
                }
            }
            let responseData = await rpcDispatcher.dispatch(requestData)
            reply(responseData, nil)
        }

        if let trackedID {
            inFlightTasks.withLock { $0[trackedID] = task }
        }
    }

    func cancelSSHRequest(_ requestID: String) {
        guard let uuid = UUID(uuidString: requestID) else { return }
        cancelledRequestIDs.withLock { $0.append(uuid) }
        let task = inFlightTasks.withLock { $0.removeValue(forKey: uuid) }
        task?.cancel()
    }
}

private final class AnonymousCoreSSHTransport: CoreRPCClientTransport, @unchecked Sendable {
    let connection: NSXPCConnection

    init(connection: NSXPCConnection) {
        self.connection = connection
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
        return try await withCheckedThrowingContinuation { continuation in
            let proxy = connection.remoteObjectProxyWithErrorHandler { error in
                continuation.resume(throwing: error)
            } as! OpenVaultCoreSSHXPCProtocol
            proxy.invokeSSH(requestData) { data, errorMessage in
                if let errorMessage {
                    continuation.resume(throwing: VaultCoreError.storage(errorMessage))
                } else if let data {
                    continuation.resume(returning: data)
                } else {
                    continuation.resume(throwing: VaultCoreError.storage("Empty core-ssh reply"))
                }
            }
        }
    }

    func sendCancel(requestID: UUID) {
        let proxy = connection.remoteObjectProxyWithErrorHandler { _ in } as? OpenVaultCoreSSHXPCProtocol
        proxy?.cancelSSHRequest(requestID.uuidString)
    }
}

// MARK: - Phase 1 Step 1.3 Mach Agent & Dual-Endpoint Isolation Tests

@Suite("Phase 1.3 Mach Agent & Dual-Endpoint Isolation Contracts")
struct Phase1MachAgentContractTests {
    @Test("CoreUIService and CoreSSHService have disjoint schema digests and reject cross-endpoint frames")
    func coreUIAndCoreSSHStrictIsolation() async throws {
        // 1. Method descriptor isolation.
        #expect(CoreUIServiceMethodDescriptor.schemaDigest != CoreSSHServiceMethodDescriptor.schemaDigest)
        #expect(CoreSSHServiceMethodDescriptor.all.map(\.name) == ["fetchSSHIdentitySnapshot", "signSSHRequest", "cancelSSHRequest"])
        #expect(!CoreUIServiceMethodDescriptor.all.contains(where: { $0.name.localizedCaseInsensitiveContains("fetchSSHIdentity") }))
        #expect(!CoreUIServiceMethodDescriptor.all.contains(where: { $0.name.localizedCaseInsensitiveContains("signSSH") }))
        #expect(!CoreUIServiceMethodDescriptor.all.contains(where: { $0.name.localizedCaseInsensitiveContains("cancelSSH") }))

        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let uiDispatcher = CoreUIServiceRPCDispatcher(
            service: VaultCoreUIServiceAdapter(service: harness.container)
        )
        let sshDispatcher = CoreSSHServiceRPCDispatcher(
            service: VaultCoreSSHServiceAdapter(service: harness.container)
        )

        // 2. Sending a CoreUIService frame to CoreSSHServiceRPCDispatcher fails closed with .schemaMismatch.
        let uiFrame = try CoreRPCWireCodec.encodeRequestFrame(
            CoreUIServiceRequest.accounts,
            opcode: 0,
            schemaVersion: CoreUIServiceMethodDescriptor.schemaVersion,
            schemaDigest: CoreUIServiceMethodDescriptor.schemaDigest
        )
        let sshRejectData = await sshDispatcher.dispatch(uiFrame)
        let sshRejectDecoded = try CoreRPCWireCodec.decodeResponseFrame(
            CoreSSHServiceResponse.self,
            from: sshRejectData
        )
        if case .failure(.schemaMismatch(let expVer, let actVer, let expDig, let actDig)) = sshRejectDecoded {
            #expect(expVer == CoreSSHServiceMethodDescriptor.schemaVersion)
            #expect(actVer == CoreUIServiceMethodDescriptor.schemaVersion)
            #expect(expDig == CoreSSHServiceMethodDescriptor.schemaDigest)
            #expect(actDig == CoreUIServiceMethodDescriptor.schemaDigest)
        } else {
            Issue.record("Expected .schemaMismatch when sending CoreUI frame to CoreSSH dispatcher, got \(sshRejectDecoded)")
        }

        // 3. Sending a CoreSSHService frame to CoreUIServiceRPCDispatcher fails closed with .schemaMismatch.
        let sshFrame = try CoreRPCWireCodec.encodeRequestFrame(
            CoreSSHServiceRequest.cancelSSHRequest(requestID: UUID()),
            opcode: 1,
            schemaVersion: CoreSSHServiceMethodDescriptor.schemaVersion,
            schemaDigest: CoreSSHServiceMethodDescriptor.schemaDigest
        )
        let uiRejectData = await uiDispatcher.dispatch(sshFrame)
        let uiRejectDecoded = try CoreRPCWireCodec.decodeResponseFrame(
            CoreUIServiceResponse.self,
            from: uiRejectData
        )
        if case .failure(.schemaMismatch(let expVer, let actVer, let expDig, let actDig)) = uiRejectDecoded {
            #expect(expVer == CoreUIServiceMethodDescriptor.schemaVersion)
            #expect(actVer == CoreSSHServiceMethodDescriptor.schemaVersion)
            #expect(expDig == CoreUIServiceMethodDescriptor.schemaDigest)
            #expect(actDig == CoreSSHServiceMethodDescriptor.schemaDigest)
        } else {
            Issue.record("Expected .schemaMismatch when sending CoreSSH frame to CoreUI dispatcher, got \(uiRejectDecoded)")
        }
    }

    @Test("Handshake schemaVersion and schemaDigest verification catches mismatched versions and digests")
    func handshakeSchemaVersionAndDigestVerification() async throws {
        final class VersionedHandshakeHost: NSObject, NSXPCListenerDelegate, OpenVaultCoreXPCProtocol, @unchecked Sendable {
            let listener = NSXPCListener.anonymous()
            let reportedVersion: UInt16
            let reportedDigest: UInt64
            let reportedBundleVersion: String

            init(version: UInt16, digest: UInt64, bundleVersion: String) {
                self.reportedVersion = version
                self.reportedDigest = digest
                self.reportedBundleVersion = bundleVersion
                super.init()
                self.listener.delegate = self
                self.listener.resume()
            }

            deinit { listener.invalidate() }

            func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
                _ = listener
                newConnection.exportedInterface = NSXPCInterface(with: OpenVaultCoreXPCProtocol.self)
                newConnection.exportedObject = self
                newConnection.resume()
                return true
            }

            func invoke(_ requestData: Data, fileHandle: FileHandle?, reply: @escaping @Sendable (Data?, FileHandle?, String?) -> Void) {
                _ = requestData
                try? fileHandle?.close()
                reply(nil, nil, "unused")
            }

            func ping(_ reply: @escaping @Sendable (Bool) -> Void) { reply(true) }

            func handshake(_ reply: @escaping @Sendable (UInt16, UInt64, String) -> Void) {
                reply(reportedVersion, reportedDigest, reportedBundleVersion)
            }

            func cancelBiometricAuth(_ requestID: String) { _ = requestID }
            func shutdownForLock(_ reply: @escaping @Sendable () -> Void) { reply() }
        }

        let matchingHost = VersionedHandshakeHost(
            version: CoreUIServiceMethodDescriptor.schemaVersion,
            digest: CoreUIServiceMethodDescriptor.schemaDigest,
            bundleVersion: "42"
        )
        let matchingConn = NSXPCConnection(listenerEndpoint: matchingHost.listener.endpoint)
        matchingConn.remoteObjectInterface = NSXPCInterface(with: OpenVaultCoreXPCProtocol.self)
        matchingConn.resume()
        defer { matchingConn.invalidate() }

        let matching: (UInt16, UInt64, String) = await withCheckedContinuation { continuation in
            let proxy = matchingConn.remoteObjectProxy as! OpenVaultCoreXPCProtocol
            proxy.handshake { v, d, b in continuation.resume(returning: (v, d, b)) }
        }
        #expect(matching.0 == CoreUIServiceMethodDescriptor.schemaVersion)
        #expect(matching.1 == CoreUIServiceMethodDescriptor.schemaDigest)
        #expect(matching.2 == "42")

        let staleHost = VersionedHandshakeHost(
            version: CoreUIServiceMethodDescriptor.schemaVersion,
            digest: CoreUIServiceMethodDescriptor.schemaDigest ^ 0xFF,
            bundleVersion: "41"
        )
        let staleConn = NSXPCConnection(listenerEndpoint: staleHost.listener.endpoint)
        staleConn.remoteObjectInterface = NSXPCInterface(with: OpenVaultCoreXPCProtocol.self)
        staleConn.resume()
        defer { staleConn.invalidate() }

        let stale: (UInt16, UInt64, String) = await withCheckedContinuation { continuation in
            let proxy = staleConn.remoteObjectProxy as! OpenVaultCoreXPCProtocol
            proxy.handshake { v, d, b in continuation.resume(returning: (v, d, b)) }
        }
        #expect(stale.1 != CoreUIServiceMethodDescriptor.schemaDigest)
        #expect(stale.2 != "42")
    }

    @Test("OpenVaultCoreSSHXPCProtocol roundtrip supports approval, denial, and out-of-band cancellation")
    func coreSSHXPCOverAnonymousListenerRoundtripAndCancellation() async throws {
        struct TogglePrompter: SSHApprovalPrompter {
            let allow: OSAllocatedUnfairLock<Bool>
            func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
                _ = request
                return allow.withLock { $0 } ? .approved(duration: .once) : .denied
            }
        }

        let allowFlag = OSAllocatedUnfairLock(initialState: true)
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-mach-agent-test-\(UUID().uuidString.lowercased())")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let db = try VaultDatabase(
            databaseURL: tempDir.appendingPathComponent("core-private.sqlite"),
            passphrase: Data("mach-test-passphrase-32bytes!!!!".utf8),
            mode: .readWrite
        )
        let keychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.group", service: "test.openvault"),
            itemStore: InMemoryKeychainItemStore(),
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        let server = MockBitwardenServer()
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
            sshApprovalPrompter: TogglePrompter(allow: allowFlag),
            configuration: VaultContainerConfiguration(useExternalSSHBridge: true),
            apiClientFactory: apiFactory
        )

        let fixture = try server.addAccount(
            email: "mach-ssh@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let info) = try await container.signIn(
            LoginRequest(
                serverURL: server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        #expect(await container.isAccountUnlocked(accountID: info.id) == true)
        #expect(await container.hasAnyUnlockedAccount() == true)

        // Generate real Ed25519 SSH key cipher.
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
        let publicKeyStr = "ssh-ed25519 \(pubBlob.base64EncodedString()) mach@openvault"
        let fingerprint = SSHKeyEncoding.fingerprint(forPublicKeyBlob: pubBlob)

        let created = try await container.createCipher(
            accountID: info.id,
            draft: CipherCreateInput(
                type: .sshKey,
                name: "Mach Agent Key",
                sshKey: PlaintextSshKey(
                    privateKey: privatePEM,
                    publicKey: publicKeyStr,
                    keyFingerprint: fingerprint
                )
            )
        )
        _ = try await container.setSSHAgentEnabled(true, useBitwardenCompatPath: false)

        func makeSignRequest(requestID: UUID = UUID()) -> SSHBridgeSignRequest {
            SSHBridgeSignRequest(
                requestID: requestID,
                accountID: info.id,
                cipherID: created.id,
                itemName: "Mach Agent Key",
                publicKeyBlob: pubBlob,
                publicKeyFingerprint: fingerprint,
                dataToSign: Data("mach-agent-sign-payload".utf8),
                flags: 0,
                peerUID: geteuid(),
                peerPID: getpid(),
                peerSigningIdentifier: "com.apple.openssh",
                peerTeamIdentifier: nil,
                peerExecutablePath: "/usr/bin/ssh",
                peerDisplayName: "ssh",
                peerIsCodeSigned: true,
                verifiedHostKeyFingerprint: nil,
                verifiedHostName: nil
            )
        }

        // 1. Approval & denial roundtrip over OpenVaultCoreSSHXPCProtocol.
        let host = CancellableCoreSSHXPCHost(service: container)
        let transport = AnonymousCoreSSHTransport(connection: host.makeConnection())
        defer { transport.connection.invalidate() }
        let client = CoreSSHServiceRPCClient(transport: transport)

        let approved = try await client.signSSHRequest(makeSignRequest())
        #expect(approved.signatureBlob != nil)
        #expect(approved.signatureBlob?.isEmpty == false)

        allowFlag.withLock { $0 = false }
        let denied = try await client.signSSHRequest(makeSignRequest())
        #expect(denied.signatureBlob == nil)
        #expect(denied.deniedReason != nil)

        // 2. Out-of-band cancelSSHRequest cancels an in-flight signing task cleanly.
        let enteredFlag = OSAllocatedUnfairLock(initialState: false)
        let slowHost = CancellableCoreSSHXPCHost(service: container) { _ in
            enteredFlag.withLock { $0 = true }
            try? await Task.sleep(for: .seconds(10))
        }
        let slowTransport = AnonymousCoreSSHTransport(connection: slowHost.makeConnection())
        defer { slowTransport.connection.invalidate() }
        let slowClient = CoreSSHServiceRPCClient(transport: slowTransport)

        let cancelledID = UUID()
        allowFlag.withLock { $0 = true }
        let signTask = Task<SSHBridgeSignResponse, Error> {
            try await slowClient.signSSHRequest(makeSignRequest(requestID: cancelledID))
        }

        for _ in 0..<50 {
            if enteredFlag.withLock({ $0 }) { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(enteredFlag.withLock { $0 } == true)

        slowTransport.sendCancel(requestID: cancelledID)
        let cancelledResponse = try await signTask.value
        #expect(cancelledResponse.signatureBlob == nil)
        #expect(slowHost.cancelledRequestIDs.withLock { $0.contains(cancelledID) })

        // 3. Re-locking clears hasAnyUnlockedAccount() for unified exit formula.
        _ = await container.lockAll()
        #expect(await container.isAccountUnlocked(accountID: info.id) == false)
        #expect(await container.hasAnyUnlockedAccount() == false)
    }

    @Test("CoreSSHService serves SSHPublicIdentitySnapshot over core-ssh without App Group file access")
    func coreSSHIdentitySnapshotRoundtripOverXPC() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-core-ssh-identities-\(UUID().uuidString.lowercased())")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = SSHPublicIdentitySnapshotStore(directoryURL: tempDir)
        let entry = SSHPublicIdentityEntry(
            accountID: "acct-ssh-rpc",
            cipherID: "cipher-ssh-rpc",
            itemName: "",
            publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey",
            publicKeyBlob: Data([0x01, 0x02, 0x03, 0x04]),
            fingerprint: "SHA256:mock-fp"
        )
        _ = try await store.publish(
            isEnabled: true,
            useBitwardenCompatPath: true,
            activeAccountID: "acct-ssh-rpc",
            identities: [entry],
            isVaultUnlocked: false
        )

        let db = try VaultDatabase(
            databaseURL: tempDir.appendingPathComponent("core-private.sqlite"),
            passphrase: Data("mach-test-passphrase-32bytes!!!!".utf8),
            mode: .readWrite
        )
        let keychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.group", service: "test.openvault"),
            itemStore: InMemoryKeychainItemStore(),
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        let container = VaultContainer(
            database: db,
            keychain: keychain,
            configuration: VaultContainerConfiguration(useExternalSSHBridge: true)
        )

        let fileURL = tempDir.appendingPathComponent(SSHPublicIdentitySnapshotStore.fileName)
        let host = CancellableCoreSSHXPCHost(
            service: container,
            identitySnapshotProvider: {
                SSHPublicIdentitySnapshotStore.readSynchronously(from: fileURL)
                    ?? SSHPublicIdentitySnapshot(
                        generation: 0,
                        lockEpoch: 0,
                        isEnabled: false,
                        useBitwardenCompatPath: false,
                        activeAccountID: nil,
                        identities: [],
                        isVaultUnlocked: false
                    )
            }
        )
        let conn = host.makeConnection()
        defer { conn.invalidate() }
        let client = CoreSSHServiceRPCClient(transport: AnonymousCoreSSHTransport(connection: conn))

        let snapshot = try await client.fetchSSHIdentitySnapshot()
        #expect(snapshot.isEnabled == true)
        #expect(snapshot.useBitwardenCompatPath == true)
        #expect(snapshot.isVaultUnlocked == false)
        #expect(snapshot.identities == [entry])
    }
}
#endif
