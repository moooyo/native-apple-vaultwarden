#if os(macOS)
import Darwin
import Foundation
import LocalAuthentication
import VaultBase
import VaultCore

// MARK: - Peer Identity (UID + Process Path, Homebrew/Nix Compatible)

/// Authenticated local Unix-domain socket peer identity.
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
            let tokenEUID = uid_t(token.val.1)
            let tokenPID = pid_t(bitPattern: token.val.5)
            guard tokenEUID == peerUID else {
                throw SSHAgentError.peerAuthenticationFailed("Audit token UID mismatch")
            }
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

// MARK: - Approval Policy & Cache (Single Account)

public enum SSHApprovalDuration: Sendable, Equatable {
    case once
    case minutes(Int)
    case untilLock
}

public struct SSHApprovalRequest: Sendable {
    public let requestID: UUID
    public let cipherID: String
    public let itemName: String
    public let publicKeyFingerprint: String
    public let peer: SSHPeerIdentity
    public let signContext: SSHSignContext
    public let isVaultLocked: Bool
    public let deadline: ContinuousClock.Instant

    public init(
        requestID: UUID = UUID(),
        cipherID: String,
        itemName: String,
        publicKeyFingerprint: String,
        peer: SSHPeerIdentity,
        signContext: SSHSignContext = SSHSignContext(),
        isVaultLocked: Bool,
        deadline: ContinuousClock.Instant
    ) {
        self.requestID = requestID
        self.cipherID = cipherID
        self.itemName = itemName
        self.publicKeyFingerprint = publicKeyFingerprint
        self.peer = peer
        self.signContext = signContext
        self.isVaultLocked = isVaultLocked
        self.deadline = deadline
    }

    public var localizedPromptReason: String {
        let peerLabel: String
        if let path = peer.executablePath, !path.isEmpty {
            peerLabel = "\(peer.displayName) (\(path))"
        } else {
            peerLabel = peer.displayName
        }
        return "Sign \(signContext.displaySummary) for \(peerLabel) using \"\(itemName)\" (\(publicKeyFingerprint))"
    }
}

public enum SSHApprovalDecision: Sendable {
    case approved(duration: SSHApprovalDuration)
    case approvedWithEphemeralKey(SymmetricCryptoKey)
    case denied

    public func eraseEphemeralKeyIfNeeded() {
        if case .approvedWithEphemeralKey(let key) = self {
            key.erase()
        }
    }
}

public protocol SSHApprovalPrompter: Sendable {
    func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision
}

public struct DenyAllSSHApprovalPrompter: SSHApprovalPrompter, Sendable {
    public init() {}
    public func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision { .denied }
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
            do {
                return try await box.raw.evaluatePolicy(policy, localizedReason: reason)
            } catch {
                return false
            }
        } onCancel: {
            box.raw.invalidate()
        }
    }
}

/// In-memory cache of approved SSH signing authorizations scoped to `(cipherID, peer, destination)`.
public actor SSHApprovalCache {
    private struct CacheKey: Hashable, Sendable {
        let cipherID: String
        let peerIdentityKey: String
        let destinationKey: String
    }

    private struct CacheEntry: Sendable {
        let expiresAt: ContinuousClock.Instant?
    }

    private var entries: [CacheKey: CacheEntry] = [:]

    public init() {}

    public func isApproved(
        cipherID: String,
        peer: SSHPeerIdentity,
        destinationKey: String = "",
        now: ContinuousClock.Instant = .now
    ) -> Bool {
        let key = CacheKey(cipherID: cipherID, peerIdentityKey: peer.peerIdentityKey, destinationKey: destinationKey)
        guard let entry = entries[key] else { return false }
        if let expiresAt = entry.expiresAt, expiresAt <= now {
            entries.removeValue(forKey: key)
            return false
        }
        return true
    }

    public func recordApproval(
        cipherID: String,
        peer: SSHPeerIdentity,
        destinationKey: String = "",
        duration: SSHApprovalDuration,
        now: ContinuousClock.Instant = .now
    ) {
        let key = CacheKey(cipherID: cipherID, peerIdentityKey: peer.peerIdentityKey, destinationKey: destinationKey)
        switch duration {
        case .once:
            return
        case .minutes(let mins) where mins > 0:
            entries[key] = CacheEntry(expiresAt: now + .seconds(mins * 60))
        case .minutes:
            return
        case .untilLock:
            entries[key] = CacheEntry(expiresAt: nil)
        }
    }

    public func activeCount(now: ContinuousClock.Instant = .now) -> Int {
        entries = entries.filter { _, entry in
            guard let exp = entry.expiresAt else { return true }
            return exp > now
        }
        return entries.count
    }

    public func clearAll() {
        entries.removeAll(keepingCapacity: false)
    }
}
#endif
