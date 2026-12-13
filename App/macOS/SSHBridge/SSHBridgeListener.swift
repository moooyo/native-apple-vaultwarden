import Darwin
import Dispatch
import Foundation
import os
import VaultCoreAPI
import VaultPrimitives

/// Zero-privilege OpenSSH Unix-domain socket listener running inside the `OpenVaultSSHBridge`
/// `SMAppService` LaunchAgent.
///
/// Security invariants:
/// - Zero App Group, zero network, zero Keychain, zero SQLCipher, zero private keys.
/// - Answers `SSH_AGENTC_REQUEST_IDENTITIES` (`ssh-add -l`) by fetching public keys from
///   `OpenVaultCore.app` over code-signed Mach XPC (`core-ssh`), suppressing vault item titles
///   (`itemName`) whenever the vault is locked.
/// - Authenticates every connecting Unix-socket peer via `SSHWirePeerIdentity.resolveMacOS`
///   (`getpeereid` + `LOCAL_PEERTOKEN` `audit_token_t`, rejecting ad-hoc signatures and requiring Apple
///   trust roots).
/// - Cryptographically verifies `session-bind@openssh.com` host-key signatures, rejects forwarded
///   sessions, and validates bound `SSH_MSG_USERAUTH_REQUEST` payloads via `VaultSSHWire`.
/// - Bounds concurrent connections (`8`) and uses non-blocking `SSHWireAsyncUnixSocket` I/O with
///   idle/I/O timeouts so slow or malicious local peers cannot stall the Swift cooperative thread pool.
/// - Relays `SSH_AGENTC_SIGN_REQUEST` directly over code-signed Mach XPC (`core-ssh`) to
///   `OpenVaultCore.app` (`launchd` on-demand activation without waking `OpenVault.app`).
final class SSHBridgeListener: @unchecked Sendable {
    typealias IdentitiesProvider = @Sendable () async -> SSHPublicIdentitySnapshot?
    typealias SignRelayHandler = @Sendable (SSHBridgeSignRequest) async -> SSHBridgeSignResponse

    private enum ExtensionOutcome {
        case bound(SSHWireVerifiedSessionBinding)
        case unsupportedExtension
        case failure(shouldClose: Bool)
    }

    private struct LifecycleState: @unchecked Sendable {
        var listenFDs: [Int32] = []
        var acceptSources: [DispatchSourceRead] = []
        var boundSocketIdentity: SSHWireFileIdentity?
        var ownsBoundSocket = false
    }

    private static let maxPacketsPerConnection = 96
    private static let maxConcurrentConnections = 8
    private static let idleTimeout: Duration = SSHWireAsyncUnixSocket.defaultIdleTimeout
    private static let ioTimeout: Duration = SSHWireAsyncUnixSocket.defaultIOTimeout

    private let socketPath: String
    private let compatSymlinkPath: String?
    private let identitiesProvider: IdentitiesProvider
    private let signRelay: SignRelayHandler
    private let ioQueue = DispatchQueue(label: "dev.moooyo.openvault.ssh-bridge.io", qos: .userInitiated)
    private let logger = Logger(subsystem: "dev.moooyo.openvault.ssh-bridge", category: "Listener")

    private let activeConnectionCount = OSAllocatedUnfairLock(initialState: 0)
    private let lifecycleState = OSAllocatedUnfairLock(initialState: LifecycleState())

    init(
        socketPath: String,
        compatSymlinkPath: String?,
        identitiesProvider: @escaping IdentitiesProvider,
        signRelay: @escaping SignRelayHandler
    ) {
        self.socketPath = socketPath
        self.compatSymlinkPath = compatSymlinkPath
        self.identitiesProvider = identitiesProvider
        self.signRelay = signRelay
    }

    func start() throws {
        var newFDs: [Int32] = []
        var didBindSelf = false

        // Prefer launchd Socket Activation when configured in the LaunchAgent plist.
        var activatedFDs: UnsafeMutablePointer<Int32>!
        var activatedCount: Int = 0
        if launch_activate_socket("Listeners", &activatedFDs, &activatedCount) == 0,
           let ptr = activatedFDs,
           activatedCount > 0 {
            defer { Darwin.free(ptr) }
            for i in 0..<activatedCount {
                let fd = ptr[i]
                try SSHWireSocketLifecycle.configureNonBlockingAndSafeFlags(fd)
                newFDs.append(fd)
            }
            logger.notice("Adopted \(activatedCount, privacy: .public) launchd-activated SSH socket(s).")
        } else {
            let fd = try SSHWireSocketLifecycle.bindUnixSocket(at: socketPath)
            newFDs.append(fd)
            didBindSelf = true
            logger.notice("Bound OpenVaultSSHBridge Unix socket at \(self.socketPath, privacy: .private).")
        }

        let identity = SSHWireSocketLifecycle.statOwnedSocketIdentity(at: socketPath)
        var newSources: [DispatchSourceRead] = []
        newSources.reserveCapacity(newFDs.count)

        for fd in newFDs {
            let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
            source.setEventHandler { [weak self] in
                self?.acceptPending(on: fd)
            }
            source.setCancelHandler {
                _ = Darwin.close(fd)
            }
            newSources.append(source)
        }

        let finalFDs = newFDs
        let finalSources = newSources
        let finalOwnsSocket = didBindSelf
        lifecycleState.withLock { state in
            state.listenFDs = finalFDs
            state.acceptSources = finalSources
            state.boundSocketIdentity = identity
            state.ownsBoundSocket = finalOwnsSocket
        }

        for source in finalSources {
            source.resume()
        }
    }

    func stop() {
        let (sources, identity, ownsSocket) = lifecycleState.withLock { state -> ([DispatchSourceRead], SSHWireFileIdentity?, Bool) in
            let oldSources = state.acceptSources
            let oldIdentity = state.boundSocketIdentity
            let oldOwns = state.ownsBoundSocket
            state.acceptSources.removeAll()
            state.listenFDs.removeAll()
            state.boundSocketIdentity = nil
            state.ownsBoundSocket = false
            return (oldSources, oldIdentity, oldOwns)
        }

        for source in sources {
            source.cancel()
        }

        if ownsSocket {
            if let compatSymlinkPath {
                SSHWireSocketLifecycle.reconcileCompatSymlink(
                    at: compatSymlinkPath,
                    socketPath: socketPath,
                    shouldLink: false,
                    expectedTargetIdentity: identity
                )
            }
            SSHWireSocketLifecycle.unlinkSocketIfOwned(at: socketPath, expectedIdentity: identity)
        }
    }

    func refreshAndReconcileCompatSymlink() async {
        let snapshot = await identitiesProvider()
        reconcileCompatSymlink(using: snapshot)
    }

    func reconcileCompatSymlink(using snapshot: SSHPublicIdentitySnapshot?) {
        guard let compatSymlinkPath else { return }
        let shouldLink = (snapshot?.isEnabled == true) && (snapshot?.useBitwardenCompatPath == true)
        let expectedIdentity = lifecycleState.withLock { $0.boundSocketIdentity }

        SSHWireSocketLifecycle.reconcileCompatSymlink(
            at: compatSymlinkPath,
            socketPath: socketPath,
            shouldLink: shouldLink,
            expectedTargetIdentity: expectedIdentity
        )
    }

    // MARK: - Accept Loop

    private func acceptPending(on listenFD: Int32) {
        while true {
            let clientFD = Darwin.accept(listenFD, nil, nil)
            if clientFD < 0 {
                if errno == EINTR { continue }
                // EAGAIN / EWOULDBLOCK or closed listen socket: stop draining.
                break
            }

            let admitted = activeConnectionCount.withLock { count -> Bool in
                guard count < Self.maxConcurrentConnections else { return false }
                count += 1
                return true
            }
            guard admitted else {
                _ = Darwin.close(clientFD)
                continue
            }

            do {
                try SSHWireSocketLifecycle.configureNonBlockingAndSafeFlags(clientFD)
                guard let peer = SSHWirePeerIdentity.resolveMacOS(socketFD: clientFD),
                      peer.uid == Darwin.geteuid() else {
                    _ = Darwin.close(clientFD)
                    releaseConnectionSlot()
                    continue
                }

                let socket = SSHWireAsyncUnixSocket(fd: clientFD, queue: ioQueue)
                Task(priority: .userInitiated) { [weak self] in
                    defer {
                        socket.close()
                        self?.releaseConnectionSlot()
                    }
                    await self?.handleClient(socket: socket, peer: peer)
                }
            } catch {
                _ = Darwin.close(clientFD)
                releaseConnectionSlot()
            }
        }
    }

    private func releaseConnectionSlot() {
        activeConnectionCount.withLock { count in
            count = max(0, count - 1)
        }
    }

    // MARK: - OpenSSH Agent Protocol Loop

    private func handleClient(socket: SSHWireAsyncUnixSocket, peer: SSHWirePeerIdentity) async {
        var packetCount = 0
        var sessionBinding: SSHWireVerifiedSessionBinding?
        var connectionSnapshot: SSHPublicIdentitySnapshot?

        while !Task.isCancelled && packetCount < Self.maxPacketsPerConnection {
            let payload: Data
            do {
                guard let nextPayload = try await socket.readFrame(
                    idleTimeout: Self.idleTimeout,
                    ioTimeout: Self.ioTimeout
                ) else {
                    break
                }
                payload = nextPayload
            } catch is SSHWireError {
                try? await socket.writeFrame(
                    payload: SSHWireCodec.buildFailure(),
                    timeout: Self.ioTimeout
                )
                break
            } catch {
                break
            }

            packetCount += 1

            let msgType = payload[0]
            let reply: Data
            var shouldClose = false

            switch msgType {
            case SSHWireMessageType.requestIdentities:
                if payload.count != 1 {
                    reply = SSHWireCodec.buildFailure()
                    shouldClose = true
                } else {
                    let snapshot = await identitiesProvider()
                    connectionSnapshot = snapshot
                    reconcileCompatSymlink(using: snapshot)
                    reply = buildIdentitiesAnswer(using: snapshot)
                }

            case SSHWireMessageType.extensionMessage:
                switch handleExtension(payload: payload, alreadyBound: sessionBinding != nil) {
                case .bound(let binding):
                    sessionBinding = binding
                    reply = SSHWireCodec.buildSuccess()
                case .unsupportedExtension:
                    reply = SSHWireCodec.buildExtensionFailure()
                case .failure(let closeConnection):
                    reply = SSHWireCodec.buildFailure()
                    shouldClose = closeConnection
                }

            case SSHWireMessageType.signRequest:
                reply = await handleSignRequest(
                    payload: payload,
                    peer: peer,
                    sessionBinding: sessionBinding,
                    cachedSnapshot: connectionSnapshot
                )

            default:
                // Strict read-only agent surface.
                reply = SSHWireCodec.buildFailure()
            }

            do {
                try await socket.writeFrame(payload: reply, timeout: Self.ioTimeout)
            } catch {
                break
            }
            if shouldClose {
                break
            }
        }
    }

    private func buildIdentitiesAnswer(using snapshot: SSHPublicIdentitySnapshot?) -> Data {
        let isEnabled = snapshot?.isEnabled == true
        let isVaultUnlocked = snapshot?.isVaultUnlocked == true
        let entries = isEnabled ? (snapshot?.identities ?? []) : []

        // Never disclose vault item titles (`itemName`) over REQUEST_IDENTITIES while locked.
        let wireIdentities = entries.map { entry in
            SSHWireIdentity(
                publicKeyBlob: entry.publicKeyBlob,
                comment: isVaultUnlocked ? entry.itemName : ""
            )
        }
        return SSHWireCodec.buildIdentitiesAnswer(wireIdentities)
    }

    private func handleExtension(payload: Data, alreadyBound: Bool) -> ExtensionOutcome {
        var reader = SSHWireReader(payload)
        guard (try? reader.readByte()) == SSHWireMessageType.extensionMessage,
              let extName = try? reader.readString() else {
            return .failure(shouldClose: true)
        }
        guard extName == SSHWireSessionBind.extensionName else {
            return .unsupportedExtension
        }

        let bindRequest: SSHWireSessionBind
        do {
            bindRequest = try SSHWireSessionBind.parse(reader: &reader)
        } catch {
            // Forwarding, truncation, empty fields, or trailing bytes immediately close the connection.
            return .failure(shouldClose: true)
        }

        if alreadyBound {
            // Disallow rebinding an already-bound connection.
            return .failure(shouldClose: true)
        }

        do {
            let verified = try bindRequest.verify()
            return .bound(verified)
        } catch SSHWireError.invalidSignature {
            return .failure(shouldClose: false)
        } catch {
            return .failure(shouldClose: true)
        }
    }

    private func handleSignRequest(
        payload: Data,
        peer: SSHWirePeerIdentity,
        sessionBinding: SSHWireVerifiedSessionBinding?,
        cachedSnapshot: SSHPublicIdentitySnapshot?
    ) async -> Data {
        let wireRequest: SSHWireSignRequest
        do {
            wireRequest = try SSHWireSignRequest.parse(payload: payload)
            // Validate key algorithm and signature flags (reject RSA SHA-1 downgrade early).
            _ = try SSHWireUserAuthRequest.resolvedSignatureAlgorithm(
                forPublicKeyBlob: wireRequest.publicKeyBlob,
                flags: wireRequest.flags
            )
            // If session-bound, strictly validate the SSH_MSG_USERAUTH_REQUEST payload against
            // the cryptographically verified session ID and host key blob before waking Core.
            if let sessionBinding {
                _ = try SSHWireUserAuthRequest.validate(
                    dataToSign: wireRequest.dataToSign,
                    binding: sessionBinding,
                    userKeyBlob: wireRequest.publicKeyBlob,
                    flags: wireRequest.flags
                )
            }
        } catch {
            return SSHWireCodec.buildFailure()
        }

        let resolvedSnapshot: SSHPublicIdentitySnapshot?
        if let cachedSnapshot {
            resolvedSnapshot = cachedSnapshot
        } else {
            resolvedSnapshot = await identitiesProvider()
        }
        guard let snapshot = resolvedSnapshot,
              snapshot.isEnabled,
              let identity = snapshot.identities.first(where: { $0.publicKeyBlob == wireRequest.publicKeyBlob }) else {
            return SSHWireCodec.buildFailure()
        }

        let request = SSHBridgeSignRequest(
            accountID: identity.accountID,
            cipherID: identity.cipherID,
            itemName: identity.itemName,
            publicKeyBlob: identity.publicKeyBlob,
            publicKeyFingerprint: identity.fingerprint,
            dataToSign: wireRequest.dataToSign,
            flags: wireRequest.flags,
            peerUID: peer.uid,
            peerPID: peer.pid,
            peerSigningIdentifier: peer.signingIdentifier,
            peerTeamIdentifier: peer.teamIdentifier,
            peerExecutablePath: peer.executablePath,
            peerDisplayName: peer.displayName,
            peerIsCodeSigned: peer.isCodeSigned,
            verifiedHostKeyFingerprint: sessionBinding?.hostKeyFingerprint,
            verifiedHostName: nil
        )

        let response = await signRelay(request)
        guard let sigBlob = response.signatureBlob, !sigBlob.isEmpty else {
            return SSHWireCodec.buildFailure()
        }

        return SSHWireCodec.buildSignResponse(sigBlob)
    }
}
