#if os(macOS)
import Darwin
import Foundation
import LocalAuthentication

/// Authenticated local Unix-domain socket peer identity (UID + executable path).
public struct SSHPeerIdentity: Sendable, Equatable, Hashable {
    public let uid: uid_t
    public let gid: gid_t
    public let pid: pid_t?
    public let executablePath: String?

    public init(uid: uid_t, gid: gid_t, pid: pid_t? = nil, executablePath: String? = nil) {
        self.uid = uid
        self.gid = gid
        self.pid = pid
        self.executablePath = executablePath
    }

    public var displayName: String {
        if let path = executablePath, !path.isEmpty {
            return URL(fileURLWithPath: path).lastPathComponent
        }
        if let pid { return "pid \(pid)" }
        return "uid \(uid)"
    }

    public var peerIdentityKey: String {
        if let path = executablePath, !path.isEmpty { return "uid:\(uid):path:\(path)" }
        if let pid { return "uid:\(uid):pid:\(pid)" }
        return "uid:\(uid)"
    }

    public static func inspect(socketFD: Int32) throws -> SSHPeerIdentity {
        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        guard getpeereid(socketFD, &peerUID, &peerGID) == 0 else {
            throw SSHAgentError.peerAuthenticationFailed("getpeereid failed (errno=\(errno))")
        }
        guard peerUID == geteuid() else {
            throw SSHAgentError.peerAuthenticationFailed("Peer UID \(peerUID) does not match current user")
        }

        var pid: pid_t?
        var token = audit_token_t()
        var tokenSize = socklen_t(MemoryLayout<audit_token_t>.size)
        if getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tokenSize) == 0,
           tokenSize == socklen_t(MemoryLayout<audit_token_t>.size) {
            guard uid_t(token.val.1) == peerUID else {
                throw SSHAgentError.peerAuthenticationFailed("Audit token UID mismatch")
            }
            let tokenPID = pid_t(bitPattern: token.val.5)
            if tokenPID > 0 { pid = tokenPID }
        } else {
            var peerPID: pid_t = 0
            var pidSize = socklen_t(MemoryLayout<pid_t>.size)
            if getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERPID, &peerPID, &pidSize) == 0, peerPID > 0 {
                pid = peerPID
            }
        }

        let execPath: String?
        if let pid {
            var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
            let len = proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count))
            execPath = len > 0 ? String(decoding: pathBuf.prefix(Int(len)).map { UInt8(bitPattern: $0) }, as: UTF8.self) : nil
        } else {
            execPath = nil
        }
        return SSHPeerIdentity(uid: peerUID, gid: peerGID, pid: pid, executablePath: execPath)
    }
}

/// Hardware-presence authentication helper (Touch ID, Apple Watch, or macOS login password).
public enum SSHDeviceOwnerAuth {
    private final class ContextBox: @unchecked Sendable {
        let raw: LAContext
        init() {
            let ctx = LAContext()
            ctx.touchIDAuthenticationAllowableReuseDuration = 0
            self.raw = ctx
        }
    }

    public static func evaluatePresence(reason: String) async -> Bool {
        let box = ContextBox()
        var error: NSError?
        let policy: LAPolicy
        if box.raw.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) {
            policy = .deviceOwnerAuthentication
        } else if box.raw.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
            policy = .deviceOwnerAuthenticationWithBiometrics
        } else {
            return false
        }

        return await withTaskCancellationHandler {
            do { return try await box.raw.evaluatePolicy(policy, localizedReason: reason) }
            catch { return false }
        } onCancel: {
            box.raw.invalidate()
        }
    }
}
#endif
