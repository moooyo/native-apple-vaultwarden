import AppKit
import CryptoKit
import Darwin
import Dispatch
import Foundation
import os
import Security
import VaultCoreAPI
import VaultProtocol

/// Zero-privilege OpenSSH Unix-domain socket listener running inside the `OpenVaultSSHBridge`
/// `SMAppService` LaunchAgent.
///
/// Security invariants:
/// - Zero network, zero Keychain, zero SQLCipher, zero private keys.
/// - Answers `SSH_AGENTC_REQUEST_IDENTITIES` (`ssh-add -l`) directly from `<AppGroup>/ssh/identities.bin`,
///   suppressing vault item titles (`itemName`) whenever the vault is locked.
/// - Authenticates every connecting Unix-socket peer via `getpeereid` + `LOCAL_PEERTOKEN` (`audit_token_t`),
///   rejecting ad-hoc signatures and requiring Apple trust roots (`anchor apple` / `anchor apple generic`).
/// - Cryptographically verifies `session-bind@openssh.com` host-key signatures, rejects forwarded sessions,
///   and validates bound `SSH_MSG_USERAUTH_REQUEST` payloads.
/// - Bounds concurrent connections and uses non-blocking `DispatchSource` I/O with idle/I/O timeouts so
///   slow or malicious local peers cannot stall the Swift cooperative thread pool.
/// - Relays `SSH_AGENTC_SIGN_REQUEST` over code-signed Mach XPC to `OpenVaultCore.xpc`,
///   waking `OpenVault.app` on demand when closed or locked.
final class SSHBridgeListener: @unchecked Sendable {
    typealias SignRelayHandler = @Sendable (SSHBridgeSignRequest) async -> SSHBridgeSignResponse

    private struct FileIdentity: Equatable, Sendable {
        let dev: dev_t
        let ino: ino_t
    }

    private struct SessionBinding: Sendable {
        let hostKeyBlob: Data
        let hostKeyFingerprint: String
        let sessionID: Data
    }

    private enum ExtensionOutcome {
        case bound(SessionBinding)
        case unsupportedExtension
        case failure(shouldClose: Bool)
    }

    private static let msgFailure: UInt8 = 5
    private static let msgSuccess: UInt8 = 6
    private static let msgRequestIdentities: UInt8 = 11
    private static let msgIdentitiesAnswer: UInt8 = 12
    private static let msgSignRequest: UInt8 = 13
    private static let msgSignResponse: UInt8 = 14
    private static let msgExtension: UInt8 = 27
    private static let msgExtensionFailure: UInt8 = 28

    private static let rsaSHA256Flag: UInt32 = 0x02
    private static let rsaSHA512Flag: UInt32 = 0x04

    private static let maxPacketBytes = 256 * 1_024
    private static let maxPacketsPerConnection = 96
    private static let maxConcurrentConnections = 8
    private static let idleTimeout: Duration = .seconds(30)
    private static let ioTimeout: Duration = .seconds(3)

    private static let rsaMinimumBitLength = 1_024
    private static let rsaMaximumBitLength = 8_192

    private let socketPath: String
    private let compatSymlinkPath: String?
    private let identitiesFileURL: URL
    private let signRelay: SignRelayHandler
    private let ioQueue = DispatchQueue(label: "dev.moooyo.openvault.ssh-bridge.io", qos: .userInitiated)
    private let logger = Logger(subsystem: "dev.moooyo.openvault.ssh-bridge", category: "Listener")

    private let activeConnectionCount = OSAllocatedUnfairLock(initialState: 0)
    private let boundSocketIdentity = OSAllocatedUnfairLock<FileIdentity?>(initialState: nil)
    private var listenFDs: [Int32] = []
    private var acceptSources: [DispatchSourceRead] = []

    init(
        socketPath: String,
        compatSymlinkPath: String?,
        identitiesFileURL: URL,
        signRelay: @escaping SignRelayHandler
    ) {
        self.socketPath = socketPath
        self.compatSymlinkPath = compatSymlinkPath
        self.identitiesFileURL = identitiesFileURL
        self.signRelay = signRelay
    }

    func start() throws {
        // Prefer launchd Socket Activation when configured in the LaunchAgent plist.
        var activatedFDs: UnsafeMutablePointer<Int32>!
        var activatedCount: Int = 0
        if launch_activate_socket("Listeners", &activatedFDs, &activatedCount) == 0,
           let ptr = activatedFDs,
           activatedCount > 0 {
            defer { Darwin.free(ptr) }
            for i in 0..<activatedCount {
                let fd = ptr[i]
                try Self.configureNonBlockingAndSafeFlags(fd)
                listenFDs.append(fd)
            }
            if let identity = Self.statOwnedSocketIdentity(at: socketPath) {
                boundSocketIdentity.withLock { $0 = identity }
            }
            logger.notice("Adopted \(activatedCount, privacy: .public) launchd-activated SSH socket(s).")
        } else {
            let fd = try bindUnixSocket(at: socketPath)
            listenFDs.append(fd)
            if let identity = Self.statOwnedSocketIdentity(at: socketPath) {
                boundSocketIdentity.withLock { $0 = identity }
            }
            logger.notice("Bound OpenVaultSSHBridge Unix socket at \(self.socketPath, privacy: .public).")
        }

        reconcileCompatSymlink()

        for fd in listenFDs {
            let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
            source.setEventHandler { [weak self] in
                self?.acceptPending(on: fd)
            }
            source.setCancelHandler {
                _ = Darwin.close(fd)
            }
            source.resume()
            acceptSources.append(source)
        }
    }

    func reconcileCompatSymlink() {
        guard let compatSymlinkPath else { return }
        let snapshot = SSHPublicIdentitySnapshotStore.readSynchronously(from: identitiesFileURL)
        let shouldLink = (snapshot?.isEnabled == true) && (snapshot?.useBitwardenCompatPath == true)
        let expectedIdentity = boundSocketIdentity.withLock { $0 }
            ?? Self.statOwnedSocketIdentity(at: socketPath)

        var st = stat()
        let exists = Darwin.lstat(compatSymlinkPath, &st) == 0
        let lstatErrno = exists ? 0 : errno
        let isOwnedSymlink = exists
            && ((st.st_mode & S_IFMT) == S_IFLNK)
            && (st.st_uid == Darwin.geteuid())

        if shouldLink {
            if exists {
                // Never overwrite a non-symlink or another user's filesystem entry.
                guard isOwnedSymlink else {
                    return
                }
                if Self.symlinkPointsToSocket(
                    at: compatSymlinkPath,
                    expectedTargetPath: socketPath,
                    expectedTargetIdentity: expectedIdentity
                ) {
                    return
                }
                guard Darwin.unlink(compatSymlinkPath) == 0 else {
                    return
                }
            } else if lstatErrno != ENOENT {
                return
            }

            guard Darwin.symlink(socketPath, compatSymlinkPath) == 0 else {
                return
            }

            // Post-creation verification: confirm symlink metadata (S_IFLNK + UID) and resolved target.
            var linkStat = stat()
            guard Darwin.lstat(compatSymlinkPath, &linkStat) == 0,
                  (linkStat.st_mode & S_IFMT) == S_IFLNK,
                  linkStat.st_uid == Darwin.geteuid() else {
                _ = Darwin.unlink(compatSymlinkPath)
                return
            }
            if let expectedIdentity {
                var targetStat = stat()
                guard Darwin.fstatat(AT_FDCWD, compatSymlinkPath, &targetStat, 0) == 0,
                      targetStat.st_dev == expectedIdentity.dev,
                      targetStat.st_ino == expectedIdentity.ino else {
                    _ = Darwin.unlink(compatSymlinkPath)
                    return
                }
            }
        } else if isOwnedSymlink {
            // Only remove the compatibility symlink if it actually targets our socket.
            if Self.symlinkPointsToSocket(
                at: compatSymlinkPath,
                expectedTargetPath: socketPath,
                expectedTargetIdentity: expectedIdentity
            ) {
                _ = Darwin.unlink(compatSymlinkPath)
            }
        }
    }

    // MARK: - Socket Setup & Accept

    private func bindUnixSocket(at path: String) throws -> Int32 {
        try Self.prepareSecureParentDirectory(for: path)
        try Self.removeStaleSocketIfOwned(at: path)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }

        do {
            try Self.configureNonBlockingAndSafeFlags(fd)

            var addr = try Self.makeSockAddrUn(path: path)
            let bindRC = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard bindRC == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }

            guard Darwin.chmod(path, 0o600) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }

            guard Darwin.listen(fd, 16) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            return fd
        } catch {
            _ = Darwin.close(fd)
            throw error
        }
    }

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
                try Self.configureNonBlockingAndSafeFlags(clientFD)
                guard let peer = Self.resolvePeerIdentity(socketFD: clientFD),
                      peer.uid == Darwin.geteuid() else {
                    _ = Darwin.close(clientFD)
                    releaseConnectionSlot()
                    continue
                }

                let socket = BridgeAsyncUnixSocket(fd: clientFD, queue: ioQueue)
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

    private func handleClient(socket: BridgeAsyncUnixSocket, peer: PeerInfo) async {
        var packetCount = 0
        var sessionBinding: SessionBinding?

        while !Task.isCancelled && packetCount < Self.maxPacketsPerConnection {
            let header: Data
            do {
                header = try await socket.readExact(
                    4,
                    timeout: Self.idleTimeout,
                    allowEOFAtStart: true
                )
            } catch {
                break
            }
            if header.isEmpty { break }

            let payloadLen = Int(Self.readBE32(header, at: 0))
            guard payloadLen > 0, payloadLen <= Self.maxPacketBytes else {
                try? await Self.writeFrame(
                    socket: socket,
                    payload: Data([Self.msgFailure]),
                    timeout: Self.ioTimeout
                )
                break
            }

            let payload: Data
            do {
                payload = try await socket.readExact(
                    payloadLen,
                    timeout: Self.ioTimeout,
                    allowEOFAtStart: false
                )
            } catch {
                break
            }
            packetCount += 1

            let msgType = payload[0]
            let reply: Data
            var shouldClose = false

            switch msgType {
            case Self.msgRequestIdentities:
                if payload.count != 1 {
                    reply = Data([Self.msgFailure])
                    shouldClose = true
                } else {
                    reply = buildIdentitiesAnswer()
                }

            case Self.msgExtension:
                switch handleExtension(payload: payload, alreadyBound: sessionBinding != nil) {
                case .bound(let binding):
                    sessionBinding = binding
                    reply = Data([Self.msgSuccess])
                case .unsupportedExtension:
                    reply = Data([Self.msgExtensionFailure])
                case .failure(let closeConnection):
                    reply = Data([Self.msgFailure])
                    shouldClose = closeConnection
                }

            case Self.msgSignRequest:
                reply = await handleSignRequest(
                    payload: payload,
                    peer: peer,
                    sessionBinding: sessionBinding
                )

            default:
                // Strict read-only agent surface.
                reply = Data([Self.msgFailure])
            }

            do {
                try await Self.writeFrame(socket: socket, payload: reply, timeout: Self.ioTimeout)
            } catch {
                break
            }
            if shouldClose {
                break
            }
        }
    }

    private func buildIdentitiesAnswer() -> Data {
        let snapshot = SSHPublicIdentitySnapshotStore.readSynchronously(from: identitiesFileURL)
        let isEnabled = snapshot?.isEnabled == true
        let isVaultUnlocked = snapshot?.isVaultUnlocked == true
        let entries = isEnabled ? (snapshot?.identities ?? []) : []

        var body = Data()
        body.append(Self.msgIdentitiesAnswer)
        Self.appendBE32(UInt32(entries.count), to: &body)
        for entry in entries {
            Self.appendSSHString(entry.publicKeyBlob, to: &body)
            // Never disclose vault item titles (`itemName`) over REQUEST_IDENTITIES while locked.
            let comment = isVaultUnlocked ? Data(entry.itemName.utf8) : Data()
            Self.appendSSHString(comment, to: &body)
        }
        return body
    }

    private func handleExtension(payload: Data, alreadyBound: Bool) -> ExtensionOutcome {
        var offset = 1
        guard let extNameData = Self.readSSHString(payload, offset: &offset),
              let extName = String(data: extNameData, encoding: .utf8) else {
            return .failure(shouldClose: true)
        }
        guard extName == "session-bind@openssh.com" else {
            return .unsupportedExtension
        }

        guard let hostKeyBlob = Self.readSSHString(payload, offset: &offset),
              let sessionID = Self.readSSHString(payload, offset: &offset),
              let signatureBlob = Self.readSSHString(payload, offset: &offset),
              offset + 1 == payload.count else {
            return .failure(shouldClose: true)
        }

        let isForwarding = payload[offset] != 0
        if isForwarding {
            // Immediately reject forwarded agent sessions and close the connection.
            return .failure(shouldClose: true)
        }
        if alreadyBound {
            // Disallow rebinding an already-bound connection.
            return .failure(shouldClose: true)
        }
        guard !hostKeyBlob.isEmpty, !sessionID.isEmpty, !signatureBlob.isEmpty else {
            return .failure(shouldClose: true)
        }

        guard Self.verifyHostKeySignature(
            signatureBlob: signatureBlob,
            for: sessionID,
            publicKeyBlob: hostKeyBlob
        ) else {
            return .failure(shouldClose: false)
        }

        let fp = Self.sha256Fingerprint(for: hostKeyBlob)
        return .bound(SessionBinding(
            hostKeyBlob: hostKeyBlob,
            hostKeyFingerprint: fp,
            sessionID: sessionID
        ))
    }

    private func handleSignRequest(
        payload: Data,
        peer: PeerInfo,
        sessionBinding: SessionBinding?
    ) async -> Data {
        var offset = 1
        guard let keyBlob = Self.readSSHString(payload, offset: &offset),
              let dataToSign = Self.readSSHString(payload, offset: &offset),
              offset + 4 == payload.count else {
            return Data([Self.msgFailure])
        }
        let flags = Self.readBE32(payload, at: offset)

        // Validate key algorithm and signature flags (reject RSA SHA-1 downgrade early).
        guard let expectedSigAlgo = Self.resolvedSignatureAlgorithm(forPublicKeyBlob: keyBlob, flags: flags) else {
            return Data([Self.msgFailure])
        }

        // If session-bound, strictly validate the SSH_MSG_USERAUTH_REQUEST payload against
        // the cryptographically verified session ID and host key blob before waking Core.
        if let sessionBinding {
            guard Self.validateBoundUserAuthRequest(
                dataToSign: dataToSign,
                binding: sessionBinding,
                userKeyBlob: keyBlob,
                expectedSignatureAlgorithm: expectedSigAlgo
            ) else {
                return Data([Self.msgFailure])
            }
        }

        guard let snapshot = SSHPublicIdentitySnapshotStore.readSynchronously(from: identitiesFileURL),
              snapshot.isEnabled,
              let identity = snapshot.identities.first(where: { $0.publicKeyBlob == keyBlob }) else {
            return Data([Self.msgFailure])
        }

        let request = SSHBridgeSignRequest(
            accountID: identity.accountID,
            cipherID: identity.cipherID,
            itemName: identity.itemName,
            publicKeyBlob: identity.publicKeyBlob,
            publicKeyFingerprint: identity.fingerprint,
            dataToSign: dataToSign,
            flags: flags,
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
            return Data([Self.msgFailure])
        }

        var out = Data()
        out.append(Self.msgSignResponse)
        Self.appendSSHString(sigBlob, to: &out)
        return out
    }

    // MARK: - Cryptographic Host-Key Signature & UserAuth Verification

    private static func sha256Fingerprint(for publicKeyBlob: Data) -> String {
        let digest = SHA256.hash(data: publicKeyBlob)
        return "SHA256:" + Data(digest)
            .base64EncodedString()
            .trimmingCharacters(in: CharacterSet(charactersIn: "="))
    }

    private static func resolvedSignatureAlgorithm(
        forPublicKeyBlob publicKeyBlob: Data,
        flags: UInt32
    ) -> String? {
        var offset = 0
        guard let algoData = readSSHString(publicKeyBlob, offset: &offset),
              let algo = String(data: algoData, encoding: .utf8) else {
            return nil
        }

        switch algo {
        case "ssh-ed25519":
            guard let pk = readSSHString(publicKeyBlob, offset: &offset),
                  offset == publicKeyBlob.count,
                  pk.count == 32 else {
                return nil
            }
            return algo

        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            guard let (expectedCurve, _, expectedPointSize) = ecdsaCurveParameters(for: algo),
                  let curveData = readSSHString(publicKeyBlob, offset: &offset),
                  let curveName = String(data: curveData, encoding: .utf8),
                  let point = readSSHString(publicKeyBlob, offset: &offset),
                  offset == publicKeyBlob.count,
                  curveName == expectedCurve,
                  point.count == expectedPointSize,
                  point.first == 0x04 else {
                return nil
            }
            return algo

        case "ssh-rsa":
            guard let e = readMPIntPositive(publicKeyBlob, offset: &offset),
                  let n = readMPIntPositive(publicKeyBlob, offset: &offset),
                  offset == publicKeyBlob.count,
                  validatedRSAModulusBitLength(e: e, n: n) != nil else {
                return nil
            }
            if (flags & rsaSHA512Flag) != 0 {
                return "rsa-sha2-512"
            }
            if (flags & rsaSHA256Flag) != 0 {
                return "rsa-sha2-256"
            }
            // Reject legacy SHA-1 (flags == 0).
            return nil

        default:
            return nil
        }
    }

    private static func verifyHostKeySignature(
        signatureBlob: Data,
        for data: Data,
        publicKeyBlob: Data
    ) -> Bool {
        var pubOffset = 0
        guard let algoData = readSSHString(publicKeyBlob, offset: &pubOffset),
              let algo = String(data: algoData, encoding: .utf8) else {
            return false
        }

        switch algo {
        case "ssh-ed25519":
            guard let pkData = readSSHString(publicKeyBlob, offset: &pubOffset),
                  pubOffset == publicKeyBlob.count,
                  pkData.count == 32,
                  let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: pkData) else {
                return false
            }

            var sigOffset = 0
            guard let sigAlgoData = readSSHString(signatureBlob, offset: &sigOffset),
                  let sigAlgo = String(data: sigAlgoData, encoding: .utf8),
                  let rawSig = readSSHString(signatureBlob, offset: &sigOffset),
                  sigOffset == signatureBlob.count,
                  sigAlgo == "ssh-ed25519",
                  rawSig.count == 64 else {
                return false
            }
            return publicKey.isValidSignature(rawSig, for: data)

        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            guard let (expectedCurve, fieldSize, expectedPointSize) = ecdsaCurveParameters(for: algo),
                  let curveData = readSSHString(publicKeyBlob, offset: &pubOffset),
                  let curveName = String(data: curveData, encoding: .utf8),
                  let point = readSSHString(publicKeyBlob, offset: &pubOffset),
                  pubOffset == publicKeyBlob.count,
                  curveName == expectedCurve,
                  point.count == expectedPointSize,
                  point.first == 0x04 else {
                return false
            }

            var sigOffset = 0
            guard let sigAlgoData = readSSHString(signatureBlob, offset: &sigOffset),
                  let sigAlgo = String(data: sigAlgoData, encoding: .utf8),
                  let innerBlob = readSSHString(signatureBlob, offset: &sigOffset),
                  sigOffset == signatureBlob.count,
                  sigAlgo == algo else {
                return false
            }

            var innerOffset = 0
            guard let r = readMPIntPositive(innerBlob, offset: &innerOffset),
                  let s = readMPIntPositive(innerBlob, offset: &innerOffset),
                  innerOffset == innerBlob.count,
                  !r.isEmpty, !s.isEmpty,
                  r.count <= fieldSize, s.count <= fieldSize else {
                return false
            }

            var rawRS = Data(capacity: fieldSize * 2)
            if r.count < fieldSize {
                rawRS.append(contentsOf: repeatElement(UInt8(0), count: fieldSize - r.count))
            }
            rawRS.append(r)
            if s.count < fieldSize {
                rawRS.append(contentsOf: repeatElement(UInt8(0), count: fieldSize - s.count))
            }
            rawRS.append(s)

            switch algo {
            case "ecdsa-sha2-nistp256":
                guard let pubKey = try? P256.Signing.PublicKey(x963Representation: point),
                      let sig = try? P256.Signing.ECDSASignature(rawRepresentation: rawRS) else {
                    return false
                }
                return pubKey.isValidSignature(sig, for: data)
            case "ecdsa-sha2-nistp384":
                guard let pubKey = try? P384.Signing.PublicKey(x963Representation: point),
                      let sig = try? P384.Signing.ECDSASignature(rawRepresentation: rawRS) else {
                    return false
                }
                return pubKey.isValidSignature(sig, for: data)
            case "ecdsa-sha2-nistp521":
                guard let pubKey = try? P521.Signing.PublicKey(x963Representation: point),
                      let sig = try? P521.Signing.ECDSASignature(rawRepresentation: rawRS) else {
                    return false
                }
                return pubKey.isValidSignature(sig, for: data)
            default:
                return false
            }

        case "ssh-rsa":
            guard let e = readMPIntPositive(publicKeyBlob, offset: &pubOffset),
                  let n = readMPIntPositive(publicKeyBlob, offset: &pubOffset),
                  pubOffset == publicKeyBlob.count,
                  let modulusBits = validatedRSAModulusBitLength(e: e, n: n) else {
                return false
            }

            var sigOffset = 0
            guard let sigAlgoData = readSSHString(signatureBlob, offset: &sigOffset),
                  let sigAlgo = String(data: sigAlgoData, encoding: .utf8),
                  let rawSig = readSSHString(signatureBlob, offset: &sigOffset),
                  sigOffset == signatureBlob.count else {
                return false
            }

            let secAlgorithm: SecKeyAlgorithm
            switch sigAlgo {
            case "rsa-sha2-512":
                secAlgorithm = .rsaSignatureMessagePKCS1v15SHA512
            case "rsa-sha2-256":
                secAlgorithm = .rsaSignatureMessagePKCS1v15SHA256
            default:
                // Reject legacy "ssh-rsa" (SHA-1) and unknown signature algorithms.
                return false
            }

            let blockSize = (modulusBits + 7) / 8
            guard !rawSig.isEmpty, rawSig.count <= blockSize else {
                return false
            }
            let paddedSig: Data = rawSig.count < blockSize
                ? Data(repeating: 0, count: blockSize - rawSig.count) + rawSig
                : rawSig

            let pkcs1Public = encodePKCS1RSAPublicKey(n: n, e: e)
            let attributes: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
                kSecAttrKeySizeInBits as String: modulusBits,
            ]
            var error: Unmanaged<CFError>?
            guard let publicKey = SecKeyCreateWithData(
                pkcs1Public as CFData,
                attributes as CFDictionary,
                &error
            ),
                  SecKeyIsAlgorithmSupported(publicKey, .verify, secAlgorithm) else {
                return false
            }
            return SecKeyVerifySignature(
                publicKey,
                secAlgorithm,
                data as CFData,
                paddedSig as CFData,
                &error
            )

        default:
            return false
        }
    }

    private static func validateBoundUserAuthRequest(
        dataToSign: Data,
        binding: SessionBinding,
        userKeyBlob: Data,
        expectedSignatureAlgorithm: String
    ) -> Bool {
        var offset = 0
        guard let sessionID = readSSHString(dataToSign, offset: &offset),
              offset < dataToSign.count else {
            return false
        }
        let messageType = dataToSign[offset]
        offset += 1
        guard messageType == 50 else { // SSH_MSG_USERAUTH_REQUEST
            return false
        }

        guard let userNameData = readSSHString(dataToSign, offset: &offset),
              String(data: userNameData, encoding: .utf8) != nil,
              let serviceData = readSSHString(dataToSign, offset: &offset),
              let serviceName = String(data: serviceData, encoding: .utf8),
              let methodData = readSSHString(dataToSign, offset: &offset),
              let methodName = String(data: methodData, encoding: .utf8),
              offset < dataToSign.count else {
            return false
        }
        let hasSignature = dataToSign[offset] != 0
        offset += 1

        guard let algData = readSSHString(dataToSign, offset: &offset),
              let algorithmName = String(data: algData, encoding: .utf8),
              let publicKeyBlob = readSSHString(dataToSign, offset: &offset) else {
            return false
        }

        let hostKeyBlob: Data?
        if methodName == "publickey-hostbound-v00@openssh.com" {
            guard let parsedHostKey = readSSHString(dataToSign, offset: &offset) else {
                return false
            }
            hostKeyBlob = parsedHostKey
        } else if methodName == "publickey" {
            hostKeyBlob = nil
        } else {
            return false
        }

        guard offset == dataToSign.count else {
            return false
        }
        guard sessionID == binding.sessionID,
              serviceName == "ssh-connection",
              hasSignature,
              publicKeyBlob == userKeyBlob,
              algorithmName == expectedSignatureAlgorithm else {
            return false
        }
        if let hostKeyBlob, hostKeyBlob != binding.hostKeyBlob {
            return false
        }
        return true
    }

    private static func ecdsaCurveParameters(
        for algorithm: String
    ) -> (curveName: String, fieldSize: Int, pointSize: Int)? {
        switch algorithm {
        case "ecdsa-sha2-nistp256": return ("nistp256", 32, 65)
        case "ecdsa-sha2-nistp384": return ("nistp384", 48, 97)
        case "ecdsa-sha2-nistp521": return ("nistp521", 66, 133)
        default: return nil
        }
    }

    private static func validatedRSAModulusBitLength(e: Data, n: Data) -> Int? {
        guard !n.isEmpty, !e.isEmpty else { return nil }
        let topByte = n[n.startIndex]
        guard topByte != 0 else { return nil }
        let modulusBits = (n.count - 1) * 8 + (8 - topByte.leadingZeroBitCount)
        guard modulusBits >= rsaMinimumBitLength, modulusBits <= rsaMaximumBitLength else {
            return nil
        }
        // Modulus n must be odd.
        guard (n[n.index(before: n.endIndex)] & 1) == 1 else {
            return nil
        }
        // Exponent e must be odd, >= 3, and strictly less than n.
        guard (e[e.index(before: e.endIndex)] & 1) == 1,
              e.count > 1 || e[e.startIndex] >= 3 else {
            return nil
        }
        let eLessThanN = e.count < n.count || (e.count == n.count && e.lexicographicallyPrecedes(n))
        guard eLessThanN else {
            return nil
        }
        return modulusBits
    }

    private static func encodePKCS1RSAPublicKey(n: Data, e: Data) -> Data {
        var content = Data()
        content.append(derEncodeUnsignedInteger(n))
        content.append(derEncodeUnsignedInteger(e))
        return derEncodeSequence(content)
    }

    private static func derEncodeUnsignedInteger(_ bytes: Data) -> Data {
        var start = bytes.startIndex
        while start < bytes.endIndex, bytes[start] == 0 {
            start = bytes.index(after: start)
        }
        var payload = Data()
        if start == bytes.endIndex {
            payload.append(0x00)
        } else {
            if (bytes[start] & 0x80) != 0 {
                payload.append(0x00)
            }
            payload.append(contentsOf: bytes[start..<bytes.endIndex])
        }
        var out = Data([0x02])
        out.append(contentsOf: derEncodeLength(payload.count))
        out.append(payload)
        return out
    }

    private static func derEncodeSequence(_ content: Data) -> Data {
        var out = Data([0x30])
        out.append(contentsOf: derEncodeLength(content.count))
        out.append(content)
        return out
    }

    private static func derEncodeLength(_ length: Int) -> [UInt8] {
        if length < 0x80 {
            return [UInt8(length)]
        } else if length <= 0xFF {
            return [0x81, UInt8(length)]
        } else if length <= 0xFFFF {
            return [0x82, UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
        } else {
            return [
                0x83,
                UInt8((length >> 16) & 0xFF),
                UInt8((length >> 8) & 0xFF),
                UInt8(length & 0xFF),
            ]
        }
    }

    // MARK: - Peer Audit Token & Code-Signing Resolution

    private struct PeerInfo: Sendable {
        let uid: UInt32
        let pid: Int32
        let signingIdentifier: String?
        let teamIdentifier: String?
        let executablePath: String?
        let displayName: String
        let isCodeSigned: Bool
    }

    private static func resolvePeerIdentity(socketFD: Int32) -> PeerInfo? {
        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        guard Darwin.getpeereid(socketFD, &peerUID, &peerGID) == 0,
              peerUID == Darwin.geteuid() else {
            return nil
        }

        var fallbackPID: pid_t = 0
        var pidLen = socklen_t(MemoryLayout<pid_t>.size)
        _ = Darwin.getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERPID, &fallbackPID, &pidLen)

        var token = audit_token_t()
        var tokenLen = socklen_t(MemoryLayout<audit_token_t>.size)
        let hasAuditToken = Darwin.getsockopt(
            socketFD,
            SOL_LOCAL,
            LOCAL_PEERTOKEN,
            &token,
            &tokenLen
        ) == 0 && Int(tokenLen) == MemoryLayout<audit_token_t>.size

        var resolvedPID = fallbackPID
        if hasAuditToken {
            // In XNU audit_token_t: val.1 is effective UID, val.5 is PID.
            let tokenEUID = uid_t(token.val.1)
            guard tokenEUID == peerUID else {
                return nil
            }
            let tokenPID = pid_t(bitPattern: token.val.5)
            if tokenPID > 0 {
                resolvedPID = tokenPID
            }
        }

        let execPath: String?
        if resolvedPID > 0 {
            var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
            let pathLen = Darwin.proc_pidpath(resolvedPID, &pathBuf, UInt32(pathBuf.count))
            execPath = pathLen > 0
                ? String(bytes: pathBuf.prefix(Int(pathLen)).map { UInt8(bitPattern: $0) }, encoding: .utf8)
                : nil
        } else {
            execPath = nil
        }

        var signingID: String?
        var teamID: String?
        var isCodeSigned = false

        if hasAuditToken {
            let tokenData = withUnsafeBytes(of: &token) { Data($0) }
            let attrs: [String: Any] = [kSecGuestAttributeAudit as String: tokenData]
            var guestCode: SecCode?
            if SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, SecCSFlags(), &guestCode) == errSecSuccess,
               let guestCode {
                // Only treat the peer as trusted code-signed if its signature is valid,
                // NOT ad-hoc signed, and anchored to Apple's trust root:
                // - Binaries with a Team ID must satisfy `anchor apple generic`.
                // - Platform binaries without a Team ID must satisfy `anchor apple` so a
                //   self-signed or ad-hoc binary cannot spoof `com.apple.ssh` and hijack approvals.
                let validStatus = SecCodeCheckValidity(guestCode, SecCSFlags(), nil)
                var staticCode: SecStaticCode?
                let staticStatus = SecCodeCopyStaticCode(guestCode, SecCSFlags(), &staticCode)

                if validStatus == errSecSuccess,
                   staticStatus == errSecSuccess,
                   let staticCode {
                    var infoCF: CFDictionary?
                    let infoStatus = SecCodeCopySigningInformation(
                        staticCode,
                        SecCSFlags(rawValue: kSecCSSigningInformation),
                        &infoCF
                    )
                    if infoStatus == errSecSuccess, let info = infoCF as? [String: Any] {
                        let rawFlags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
                        let isAdHoc = (rawFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0
                        if !isAdHoc,
                           let identifier = info[kSecCodeInfoIdentifier as String] as? String,
                           !identifier.isEmpty {
                            let rawTeam = info[kSecCodeInfoTeamIdentifier as String] as? String
                            let resolvedTeam = (rawTeam?.isEmpty == false) ? rawTeam : nil
                            let requirementString = resolvedTeam != nil
                                ? "anchor apple generic"
                                : "anchor apple"
                            var anchorRequirement: SecRequirement?
                            if SecRequirementCreateWithString(
                                requirementString as CFString,
                                SecCSFlags(),
                                &anchorRequirement
                            ) == errSecSuccess,
                               let anchorRequirement,
                               SecCodeCheckValidity(guestCode, SecCSFlags(), anchorRequirement) == errSecSuccess {
                                signingID = identifier
                                teamID = resolvedTeam
                                isCodeSigned = true
                            }
                        }
                    }
                }
            }
        }

        let displayName: String
        if let execPath, !execPath.isEmpty {
            let lastComponent = URL(fileURLWithPath: execPath).lastPathComponent
            displayName = lastComponent.isEmpty ? execPath : lastComponent
        } else if let signingID, !signingID.isEmpty {
            displayName = signingID
        } else if resolvedPID > 0 {
            displayName = "PID \(resolvedPID)"
        } else {
            displayName = "Local Process"
        }

        return PeerInfo(
            uid: peerUID,
            pid: resolvedPID,
            signingIdentifier: signingID,
            teamIdentifier: teamID,
            executablePath: execPath,
            displayName: displayName,
            isCodeSigned: isCodeSigned
        )
    }

    // MARK: - Socket & Filesystem Security Helpers

    private static func prepareSecureParentDirectory(for socketPath: String) throws {
        let dirPath = URL(fileURLWithPath: socketPath).deletingLastPathComponent().path
        var st = stat()
        if Darwin.lstat(dirPath, &st) != 0 {
            guard errno == ENOENT else {
                throw CocoaError(.fileWriteNoPermission)
            }
            try FileManager.default.createDirectory(
                atPath: dirPath,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
            )
            guard Darwin.lstat(dirPath, &st) == 0 else {
                throw CocoaError(.fileWriteNoPermission)
            }
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == Darwin.geteuid() else {
            throw CocoaError(.fileWriteNoPermission)
        }
        if (st.st_mode & 0o077) != 0 {
            guard Darwin.chmod(dirPath, 0o700) == 0 else {
                throw CocoaError(.fileWriteNoPermission)
            }
        }
    }

    private static func removeStaleSocketIfOwned(at socketPath: String) throws {
        var st = stat()
        guard Darwin.lstat(socketPath, &st) == 0 else {
            if errno == ENOENT { return }
            throw CocoaError(.fileWriteFileExists)
        }

        // Only consider unlinking an existing Unix domain socket owned by the current user.
        guard (st.st_mode & S_IFMT) == S_IFSOCK, st.st_uid == Darwin.geteuid() else {
            throw CocoaError(.fileWriteFileExists)
        }

        // Probe the socket: if an active server accepts the connection, refuse to unlink it.
        let probeFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard probeFD >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        defer { _ = Darwin.close(probeFD) }

        var addr = try makeSockAddrUn(path: socketPath)
        let connectResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(probeFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if connectResult == 0 || errno != ECONNREFUSED {
            throw CocoaError(.fileWriteFileExists)
        }

        // Confirmed stale socket (ECONNREFUSED) owned by current UID: safe to unlink.
        guard Darwin.unlink(socketPath) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
    }

    private static func statOwnedSocketIdentity(at path: String) -> FileIdentity? {
        var st = stat()
        guard Darwin.lstat(path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFSOCK,
              st.st_uid == Darwin.geteuid() else {
            return nil
        }
        return FileIdentity(dev: st.st_dev, ino: st.st_ino)
    }

    private static func symlinkPointsToSocket(
        at symlinkPath: String,
        expectedTargetPath: String,
        expectedTargetIdentity: FileIdentity?
    ) -> Bool {
        if let expectedTargetIdentity {
            var targetStat = stat()
            if Darwin.fstatat(AT_FDCWD, symlinkPath, &targetStat, 0) == 0,
               targetStat.st_dev == expectedTargetIdentity.dev,
               targetStat.st_ino == expectedTargetIdentity.ino {
                return true
            }
        }
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
        let len = Darwin.readlink(symlinkPath, &buffer, buffer.count - 1)
        if len > 0 {
            let targetBytes = buffer.prefix(len).map { UInt8(bitPattern: $0) }
            if String(bytes: targetBytes, encoding: .utf8) == expectedTargetPath {
                return true
            }
        }
        return false
    }

    private static func configureNonBlockingAndSafeFlags(_ fd: Int32) throws {
        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSigPipe,
            socklen_t(MemoryLayout<Int32>.size)
        )

        let fdFlags = Darwin.fcntl(fd, F_GETFD, 0)
        if fdFlags >= 0 {
            _ = Darwin.fcntl(fd, F_SETFD, fdFlags | FD_CLOEXEC)
        }

        let statusFlags = Darwin.fcntl(fd, F_GETFL, 0)
        guard statusFlags >= 0,
              Darwin.fcntl(fd, F_SETFL, statusFlags | O_NONBLOCK) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
    }

    private static func makeSockAddrUn(path: String) throws -> sockaddr_un {
        var addr = sockaddr_un()
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        addr.sun_family = sa_family_t(AF_UNIX)
        let utf8 = Array(path.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard !utf8.isEmpty, utf8.count < maxLen else {
            throw POSIXError(.ENAMETOOLONG)
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, byte) in utf8.enumerated() {
                raw[idx] = byte
            }
        }
        return addr
    }

    // MARK: - Wire Framing Helpers

    private static func writeFrame(
        socket: BridgeAsyncUnixSocket,
        payload: Data,
        timeout: Duration
    ) async throws {
        var frame = Data()
        frame.reserveCapacity(4 + payload.count)
        appendBE32(UInt32(payload.count), to: &frame)
        frame.append(payload)
        try await socket.writeAll(frame, timeout: timeout)
    }

    private static func readBE32(_ data: Data, at offset: Int) -> UInt32 {
        (UInt32(data[offset]) << 24)
            | (UInt32(data[offset + 1]) << 16)
            | (UInt32(data[offset + 2]) << 8)
            | UInt32(data[offset + 3])
    }

    private static func appendBE32(_ v: UInt32, to data: inout Data) {
        data.append(UInt8((v >> 24) & 0xFF))
        data.append(UInt8((v >> 16) & 0xFF))
        data.append(UInt8((v >> 8) & 0xFF))
        data.append(UInt8(v & 0xFF))
    }

    private static func appendSSHString(_ bytes: Data, to data: inout Data) {
        appendBE32(UInt32(bytes.count), to: &data)
        data.append(bytes)
    }

    private static func readSSHString(_ data: Data, offset: inout Int) -> Data? {
        guard offset + 4 <= data.count else { return nil }
        let len = Int(readBE32(data, at: offset))
        offset += 4
        guard len >= 0, offset + len <= data.count else { return nil }
        let slice = data.subdata(in: offset..<(offset + len))
        offset += len
        return slice
    }

    /// Reads a canonical non-negative RFC 4251 `mpint` and returns its minimal unsigned
    /// big-endian magnitude (empty `Data` represents zero).
    private static func readMPIntPositive(_ data: Data, offset: inout Int) -> Data? {
        guard let raw = readSSHString(data, offset: &offset) else { return nil }
        if raw.isEmpty { return Data() }
        // Reject negative two's complement values (high bit set).
        if (raw[raw.startIndex] & 0x80) != 0 {
            return nil
        }
        if raw[raw.startIndex] == 0x00 {
            // Leading zero byte is canonical ONLY when the following byte has its high bit set.
            guard raw.count >= 2, (raw[raw.startIndex + 1] & 0x80) != 0 else {
                return nil
            }
            return Data(raw[(raw.startIndex + 1)...])
        }
        return raw
    }
}

// MARK: - Non-Blocking Async Unix Socket Helper

private final class BridgeAsyncUnixSocket: @unchecked Sendable {
    private enum EventKind {
        case read
        case write
    }

    private enum WaitOutcome: Sendable {
        case ready
        case timedOut
        case cancelled
    }

    private struct SendableDispatchSource: @unchecked Sendable {
        let raw: any DispatchSourceProtocol
        func cancel() { raw.cancel() }
    }

    private struct WaitState: @unchecked Sendable {
        var outcome: WaitOutcome?
        var source: SendableDispatchSource?
        var timer: SendableDispatchSource?
        var earlyCancelled = false
    }

    private let fdLock = OSAllocatedUnfairLock<Int32>(initialState: -1)
    private let queue: DispatchQueue

    init(fd: Int32, queue: DispatchQueue) {
        self.queue = queue
        self.fdLock.withLock { $0 = fd }
    }

    deinit {
        close()
    }

    func close() {
        let fd = fdLock.withLock { current -> Int32 in
            let old = current
            current = -1
            return old
        }
        if fd >= 0 {
            _ = Darwin.close(fd)
        }
    }

    private func currentFD() throws -> Int32 {
        let fd = fdLock.withLock { $0 }
        guard fd >= 0 else {
            throw POSIXError(.EBADF)
        }
        return fd
    }

    func readExact(
        _ count: Int,
        timeout: Duration,
        allowEOFAtStart: Bool
    ) async throws -> Data {
        guard count > 0 else { return Data() }
        var buffer = [UInt8](repeating: 0, count: count)
        var totalRead = 0
        let deadline = ContinuousClock.now.advanced(by: timeout)

        while totalRead < count {
            try Task.checkCancellation()
            let fd = try currentFD()

            let n: Int = buffer.withUnsafeMutableBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return -1 }
                return Darwin.read(fd, base.advanced(by: totalRead), count - totalRead)
            }

            if n > 0 {
                totalRead += n
                continue
            }
            if n == 0 {
                if totalRead == 0 && allowEOFAtStart {
                    return Data()
                }
                throw POSIXError(.ECONNRESET)
            }

            let err = errno
            if err == EINTR { continue }
            if err == EAGAIN || err == EWOULDBLOCK {
                let remaining = ContinuousClock.now.duration(to: deadline)
                guard remaining > .zero else {
                    throw POSIXError(.ETIMEDOUT)
                }
                let outcome = await waitForEvent(fd: fd, kind: .read, timeout: remaining)
                switch outcome {
                case .ready:
                    continue
                case .timedOut:
                    throw POSIXError(.ETIMEDOUT)
                case .cancelled:
                    throw CancellationError()
                }
            }
            throw POSIXError(POSIXErrorCode(rawValue: err) ?? .EIO)
        }

        return Data(buffer)
    }

    func writeAll(_ data: Data, timeout: Duration) async throws {
        guard !data.isEmpty else { return }
        let bytes = Array(data)
        var totalWritten = 0
        let deadline = ContinuousClock.now.advanced(by: timeout)

        while totalWritten < bytes.count {
            try Task.checkCancellation()
            let fd = try currentFD()

            let n: Int = bytes.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return -1 }
                return Darwin.write(fd, base.advanced(by: totalWritten), bytes.count - totalWritten)
            }

            if n > 0 {
                totalWritten += n
                continue
            }

            let err = errno
            if err == EINTR { continue }
            if err == EAGAIN || err == EWOULDBLOCK {
                let remaining = ContinuousClock.now.duration(to: deadline)
                guard remaining > .zero else {
                    throw POSIXError(.ETIMEDOUT)
                }
                let outcome = await waitForEvent(fd: fd, kind: .write, timeout: remaining)
                switch outcome {
                case .ready:
                    continue
                case .timedOut:
                    throw POSIXError(.ETIMEDOUT)
                case .cancelled:
                    throw CancellationError()
                }
            }
            throw POSIXError(POSIXErrorCode(rawValue: err) ?? .EIO)
        }
    }

    private func waitForEvent(
        fd: Int32,
        kind: EventKind,
        timeout: Duration
    ) async -> WaitOutcome {
        if Task.isCancelled {
            return .cancelled
        }

        let state = OSAllocatedUnfairLock<WaitState>(initialState: WaitState())

        @Sendable func finish(_ outcome: WaitOutcome) {
            let sourceToCancel: SendableDispatchSource? = state.withLock { s in
                guard s.outcome == nil else { return nil }
                if let src = s.source {
                    s.outcome = outcome
                    return src
                } else {
                    if outcome == .cancelled {
                        s.earlyCancelled = true
                    }
                    return nil
                }
            }
            sourceToCancel?.cancel()
        }

        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<WaitOutcome, Never>) in
                let rawSource: any DispatchSourceProtocol = switch kind {
                case .read:
                    DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
                case .write:
                    DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
                }
                let rawTimer = DispatchSource.makeTimerSource(queue: queue)
                let wrappedSource = SendableDispatchSource(raw: rawSource)
                let wrappedTimer = SendableDispatchSource(raw: rawTimer)

                rawSource.setEventHandler {
                    finish(.ready)
                }
                rawTimer.setEventHandler {
                    finish(.timedOut)
                }
                // Resume continuation ONLY inside cancelHandler so libdispatch has fully
                // unregistered the kevent before the caller can close `fd`.
                rawSource.setCancelHandler {
                    wrappedTimer.cancel()
                    let finalOutcome = state.withLock { s -> WaitOutcome in
                        s.source = nil
                        s.timer = nil
                        return s.outcome ?? .cancelled
                    }
                    continuation.resume(returning: finalOutcome)
                }

                let nanos = Self.nanoseconds(from: timeout)
                rawTimer.schedule(deadline: .now() + .nanoseconds(nanos), leeway: .milliseconds(5))

                let wasEarlyCancelled = state.withLock { s -> Bool in
                    s.source = wrappedSource
                    s.timer = wrappedTimer
                    return s.earlyCancelled
                }

                rawTimer.resume()
                rawSource.resume()

                if wasEarlyCancelled {
                    finish(.cancelled)
                }
            }
        } onCancel: {
            finish(.cancelled)
        }
    }

    private static func nanoseconds(from duration: Duration) -> Int {
        let components = duration.components
        let secNanos = components.seconds.multipliedReportingOverflow(by: 1_000_000_000)
        if secNanos.overflow { return Int.max }
        let attoNanos = components.attoseconds / 1_000_000_000
        let total = secNanos.partialValue.addingReportingOverflow(attoNanos)
        if total.overflow || total.partialValue <= 0 {
            return total.overflow ? Int.max : 1
        }
        return Int(min(total.partialValue, Int64(Int.max)))
    }
}
