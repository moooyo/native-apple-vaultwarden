import AppKit
import CryptoKit
import Darwin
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
/// - Answers `SSH_AGENTC_REQUEST_IDENTITIES` (`ssh-add -l`) directly from `<AppGroup>/ssh/identities.bin`.
/// - Authenticates every connecting Unix-socket peer via `LOCAL_PEERTOKEN` (`audit_token_t`).
/// - Rejects forwarded `session-bind@openssh.com` connections immediately.
/// - Relays `SSH_AGENTC_SIGN_REQUEST` over code-signed Mach XPC to `OpenVaultCore.xpc`,
///   waking `OpenVault.app` on demand when closed or locked.
final class SSHBridgeListener: @unchecked Sendable {
    typealias SignRelayHandler = @Sendable (SSHBridgeSignRequest) async -> SSHBridgeSignResponse

    private static let msgFailure: UInt8 = 5
    private static let msgSuccess: UInt8 = 6
    private static let msgRequestIdentities: UInt8 = 11
    private static let msgIdentitiesAnswer: UInt8 = 12
    private static let msgSignRequest: UInt8 = 13
    private static let msgSignResponse: UInt8 = 14
    private static let msgExtension: UInt8 = 27
    private static let maxPacketBytes = 256 * 1_024
    private static let maxPacketsPerConnection = 96

    private let socketPath: String
    private let compatSymlinkPath: String?
    private let identitiesFileURL: URL
    private let signRelay: SignRelayHandler
    private let ioQueue = DispatchQueue(label: "dev.moooyo.openvault.ssh-bridge.io", qos: .userInitiated)
    private let logger = Logger(subsystem: "dev.moooyo.openvault.ssh-bridge", category: "Listener")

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
                listenFDs.append(ptr[i])
            }
            logger.notice("Adopted \(activatedCount, privacy: .public) launchd-activated SSH socket(s).")
        } else {
            let fd = try bindUnixSocket(at: socketPath)
            listenFDs.append(fd)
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

        var st = stat()
        let exists = Darwin.lstat(compatSymlinkPath, &st) == 0
        let isLink = exists && ((st.st_mode & S_IFMT) == S_IFLNK)

        if shouldLink {
            if exists && !isLink {
                return
            }
            if isLink {
                _ = Darwin.unlink(compatSymlinkPath)
            }
            _ = Darwin.symlink(socketPath, compatSymlinkPath)
        } else if isLink {
            _ = Darwin.unlink(compatSymlinkPath)
        }
    }

    // MARK: - Socket Setup & Accept

    private func bindUnixSocket(at path: String) throws -> Int32 {
        let dir = URL(fileURLWithPath: path).deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
        )

        var st = stat()
        if Darwin.lstat(path, &st) == 0 {
            if (st.st_mode & S_IFMT) == S_IFSOCK && st.st_uid == Darwin.geteuid() {
                _ = Darwin.unlink(path)
            } else {
                throw CocoaError(.fileWriteFileExists)
            }
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let utf8 = Array(path.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard utf8.count < maxLen else {
            _ = Darwin.close(fd)
            throw POSIXError(.ENAMETOOLONG)
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (idx, byte) in utf8.enumerated() {
                raw[idx] = byte
            }
            raw[utf8.count] = 0
        }

        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRC == 0 else {
            let err = errno
            _ = Darwin.close(fd)
            throw POSIXError(POSIXErrorCode(rawValue: err) ?? .EIO)
        }

        _ = Darwin.chmod(path, 0o600)
        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            _ = Darwin.close(fd)
            throw POSIXError(POSIXErrorCode(rawValue: err) ?? .EIO)
        }
        return fd
    }

    private func acceptPending(on listenFD: Int32) {
        let clientFD = Darwin.accept(listenFD, nil, nil)
        guard clientFD >= 0 else { return }

        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        guard let peer = Self.resolvePeerIdentity(socketFD: clientFD),
              peer.uid == Darwin.geteuid() else {
            _ = Darwin.close(clientFD)
            return
        }

        Task.detached(priority: .userInitiated) { [weak self] in
            defer { _ = Darwin.close(clientFD) }
            await self?.handleClient(fd: clientFD, peer: peer)
        }
    }

    // MARK: - OpenSSH Agent Protocol Loop

    private func handleClient(fd: Int32, peer: PeerInfo) async {
        var packetCount = 0
        var boundHostFingerprint: String?
        var isBound = false

        while packetCount < Self.maxPacketsPerConnection {
            guard let header = Self.readExact(fd: fd, count: 4, allowEOFAtStart: true) else {
                break
            }
            if header.isEmpty { break }

            let payloadLen = Int(Self.readBE32(header, at: 0))
            guard payloadLen > 0, payloadLen <= Self.maxPacketBytes,
                  let payload = Self.readExact(fd: fd, count: payloadLen, allowEOFAtStart: false) else {
                Self.writeFrame(fd: fd, payload: Data([Self.msgFailure]))
                break
            }
            packetCount += 1

            let msgType = payload[0]
            switch msgType {
            case Self.msgRequestIdentities:
                let reply = buildIdentitiesAnswer()
                Self.writeFrame(fd: fd, payload: reply)

            case Self.msgExtension:
                let (ok, hostFP, shouldClose) = handleExtension(payload: payload, alreadyBound: isBound)
                if ok {
                    isBound = true
                    boundHostFingerprint = hostFP
                    Self.writeFrame(fd: fd, payload: Data([Self.msgSuccess]))
                } else {
                    Self.writeFrame(fd: fd, payload: Data([Self.msgFailure]))
                }
                if shouldClose { return }

            case Self.msgSignRequest:
                let reply = await handleSignRequest(
                    payload: payload,
                    peer: peer,
                    verifiedHostFingerprint: boundHostFingerprint
                )
                Self.writeFrame(fd: fd, payload: reply)

            default:
                // Strict read-only agent surface.
                Self.writeFrame(fd: fd, payload: Data([Self.msgFailure]))
            }
        }
    }

    private func buildIdentitiesAnswer() -> Data {
        let snapshot = SSHPublicIdentitySnapshotStore.readSynchronously(from: identitiesFileURL)
        let entries = (snapshot?.isEnabled == true) ? (snapshot?.identities ?? []) : []

        var body = Data()
        body.append(Self.msgIdentitiesAnswer)
        Self.appendBE32(UInt32(entries.count), to: &body)
        for entry in entries {
            Self.appendSSHString(entry.publicKeyBlob, to: &body)
            Self.appendSSHString(Data(entry.itemName.utf8), to: &body)
        }
        return body
    }

    private func handleExtension(payload: Data, alreadyBound: Bool) -> (Bool, String?, Bool) {
        var offset = 1
        guard let extNameData = Self.readSSHString(payload, offset: &offset),
              let extName = String(data: extNameData, encoding: .utf8),
              extName == "session-bind@openssh.com",
              !alreadyBound,
              let hostKeyBlob = Self.readSSHString(payload, offset: &offset),
              let _ = Self.readSSHString(payload, offset: &offset), // sessionID
              let _ = Self.readSSHString(payload, offset: &offset), // signature
              offset < payload.count else {
            return (false, nil, true)
        }
        let isForwarding = payload[offset] != 0
        if isForwarding {
            return (false, nil, true)
        }
        let digest = SHA256.hash(data: hostKeyBlob)
        let fp = "SHA256:" + Data(digest).base64EncodedString().trimmingCharacters(in: CharacterSet(charactersIn: "="))
        return (true, fp, false)
    }

    private func handleSignRequest(
        payload: Data,
        peer: PeerInfo,
        verifiedHostFingerprint: String?
    ) async -> Data {
        var offset = 1
        guard let keyBlob = Self.readSSHString(payload, offset: &offset),
              let dataToSign = Self.readSSHString(payload, offset: &offset),
              offset + 4 <= payload.count else {
            return Data([Self.msgFailure])
        }
        let flags = Self.readBE32(payload, at: offset)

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
            verifiedHostKeyFingerprint: verifiedHostFingerprint,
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

    // MARK: - Peer Audit Token Resolution

    private struct PeerInfo: Sendable {
        let uid: UInt32
        let pid: Int32
        let signingIdentifier: String?
        let teamIdentifier: String?
        let executablePath: String?
        let isCodeSigned: Bool

        var displayName: String {
            if let signingIdentifier, !signingIdentifier.isEmpty { return signingIdentifier }
            if let executablePath, !executablePath.isEmpty {
                return URL(fileURLWithPath: executablePath).lastPathComponent
            }
            return "pid \(pid)"
        }
    }

    private static func resolvePeerIdentity(socketFD: Int32) -> PeerInfo? {
        var token = audit_token_t()
        var tokenLen = socklen_t(MemoryLayout<audit_token_t>.size)
        guard Darwin.getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tokenLen) == 0 else {
            return nil
        }
        let uid = uid_t(token.val.1)
        let pid = pid_t(bitPattern: token.val.5)

        var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let pathLen = proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count))
        let execPath: String? = pathLen > 0
            ? String(decoding: pathBuf.prefix(Int(pathLen)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
            : nil

        let tokenData = withUnsafeBytes(of: &token) { Data($0) }
        var secCode: SecCode?
        var signingID: String?
        var teamID: String?
        var isSigned = false

        let attrs: [String: Any] = [kSecGuestAttributeAudit as String: tokenData]
        if SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &secCode) == errSecSuccess,
           let code = secCode,
           SecCodeCheckValidity(code, [], nil) == errSecSuccess {
            var staticCode: SecStaticCode?
            var infoCF: CFDictionary?
            if SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess,
               let sc = staticCode,
               SecCodeCopySigningInformation(sc, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
               let info = infoCF as? [String: Any] {
                signingID = info[kSecCodeInfoIdentifier as String] as? String
                teamID = info[kSecCodeInfoTeamIdentifier as String] as? String
                isSigned = signingID != nil
            }
        }

        return PeerInfo(
            uid: uid,
            pid: pid,
            signingIdentifier: signingID,
            teamIdentifier: teamID,
            executablePath: execPath,
            isCodeSigned: isSigned
        )
    }

    // MARK: - Wire Framing Helpers

    private static func readExact(fd: Int32, count: Int, allowEOFAtStart: Bool) -> Data? {
        var buf = Data(count: count)
        var total = 0
        let ok = buf.withUnsafeMutableBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            while total < count {
                let n = Darwin.read(fd, base.advanced(by: total), count - total)
                if n == 0 {
                    return allowEOFAtStart && total == 0
                }
                if n < 0 {
                    if errno == EINTR { continue }
                    return false
                }
                total += n
            }
            return true
        }
        guard ok else { return nil }
        if total == 0 { return Data() }
        return buf
    }

    private static func writeFrame(fd: Int32, payload: Data) {
        var frame = Data()
        frame.reserveCapacity(4 + payload.count)
        appendBE32(UInt32(payload.count), to: &frame)
        frame.append(payload)
        frame.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var written = 0
            while written < raw.count {
                let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                if n <= 0 {
                    if n < 0 && errno == EINTR { continue }
                    break
                }
                written += n
            }
        }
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
}
