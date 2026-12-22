#if os(macOS)
import AppKit
import Darwin
import Foundation
import LocalAuthentication
import Security
import VaultBase
import VaultCore

/// Authenticated local Unix-domain socket peer identity (UID + audit-token-bound code signing identity + executable path + resolved GUI app).
public struct SSHPeerIdentity: Sendable, Equatable, Hashable {
    public let uid: uid_t
    public let gid: gid_t
    public let pid: pid_t?
    public let executablePath: String?
    public let callingAppName: String?
    public let callingAppBundlePath: String?
    public let commandDescription: String?
    public let codeSigningIdentity: String?
    private let auditTokenData: Data?

    public init(
        uid: uid_t,
        gid: gid_t,
        pid: pid_t? = nil,
        executablePath: String? = nil,
        callingAppName: String? = nil,
        callingAppBundlePath: String? = nil,
        commandDescription: String? = nil,
        codeSigningIdentity: String? = nil
    ) {
        self.uid = uid
        self.gid = gid
        self.pid = pid
        self.executablePath = executablePath
        self.callingAppName = callingAppName
        self.callingAppBundlePath = callingAppBundlePath
        self.commandDescription = commandDescription
        self.codeSigningIdentity = codeSigningIdentity
        self.auditTokenData = nil
    }

    private init(
        uid: uid_t,
        gid: gid_t,
        pid: pid_t?,
        executablePath: String?,
        callingAppName: String?,
        callingAppBundlePath: String?,
        commandDescription: String?,
        codeSigningIdentity: String?,
        auditTokenData: Data?
    ) {
        self.uid = uid
        self.gid = gid
        self.pid = pid
        self.executablePath = executablePath
        self.callingAppName = callingAppName
        self.callingAppBundlePath = callingAppBundlePath
        self.commandDescription = commandDescription
        self.codeSigningIdentity = codeSigningIdentity
        self.auditTokenData = auditTokenData
    }

    public var displayName: String {
        if let callingAppName, !callingAppName.isEmpty {
            return callingAppName
        }
        if let path = executablePath, !path.isEmpty {
            return URL(fileURLWithPath: path).lastPathComponent
        }
        if let pid { return "pid \(pid)" }
        return "uid \(uid)"
    }

    /// Cache isolation key that ALWAYS binds to the connecting process's code signing identity
    /// and/or executable path alongside any owning GUI app bundle path, preventing distinct
    /// subprocesses under the same terminal or IDE from sharing cached approvals.
    public var peerIdentityKey: String {
        var parts: [String] = ["uid:\(uid)"]
        if let app = callingAppBundlePath, !app.isEmpty {
            parts.append("app:\(app)")
        }
        if let cs = codeSigningIdentity, !cs.isEmpty {
            parts.append("cs:\(cs)")
        }
        if let path = executablePath, !path.isEmpty {
            parts.append("path:\(path)")
        } else if codeSigningIdentity == nil, let pid {
            parts.append("pid:\(pid)")
        }
        return parts.joined(separator: ":")
    }

    /// Fast kernel-only peer authentication (`getpeereid` + `LOCAL_PEERTOKEN`/`LOCAL_PEERPID` + `SecCode` via `audit_token_t`).
    /// Defers LaunchServices `NSRunningApplication` IPC off `acceptQueue` until a `SIGN_REQUEST` actually needs it.
    static func inspectBasic(socketFD: Int32) throws -> SSHPeerIdentity {
        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        guard getpeereid(socketFD, &peerUID, &peerGID) == 0 else {
            throw SSHAgentError.peerAuthenticationFailed("getpeereid failed (errno=\(errno))")
        }
        guard peerUID == geteuid() else {
            throw SSHAgentError.peerAuthenticationFailed("Peer UID \(peerUID) does not match current user")
        }

        var pid: pid_t?
        var tokenData: Data?
        var token = audit_token_t()
        var tokenSize = socklen_t(MemoryLayout<audit_token_t>.size)
        if getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tokenSize) == 0,
           tokenSize == socklen_t(MemoryLayout<audit_token_t>.size) {
            guard uid_t(token.val.1) == peerUID else {
                throw SSHAgentError.peerAuthenticationFailed("Audit token UID mismatch")
            }
            let tokenPID = pid_t(bitPattern: token.val.5)
            if tokenPID > 0 { pid = tokenPID }
            tokenData = withUnsafeBytes(of: token) { Data($0) }
        } else {
            var peerPID: pid_t = 0
            var pidSize = socklen_t(MemoryLayout<pid_t>.size)
            if getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERPID, &peerPID, &pidSize) == 0, peerPID > 0 {
                pid = peerPID
            }
        }

        // Bind code signing identity and executable path to the exact kernel audit_token_t at accept() time,
        // eliminating PID-reuse TOCTOU and path-only spoofing.
        let resolvedCode = tokenData.flatMap(Self.resolveCodeIdentity(auditTokenData:))
        let execPath: String?
        if let verifiedPath = resolvedCode?.executablePath {
            execPath = verifiedPath
        } else if let pid {
            execPath = processPath(pid: pid)
        } else {
            execPath = nil
        }
        let cmdDesc = execPath.map { URL(fileURLWithPath: $0).lastPathComponent }

        return SSHPeerIdentity(
            uid: peerUID,
            gid: peerGID,
            pid: pid,
            executablePath: execPath,
            callingAppName: nil,
            callingAppBundlePath: nil,
            commandDescription: cmdDesc,
            codeSigningIdentity: resolvedCode?.signingIdentity,
            auditTokenData: tokenData
        )
    }

    func resolvingCallingGUIApp() -> SSHPeerIdentity {
        guard callingAppBundlePath == nil, let pid else { return self }
        if let auditTokenData, !Self.isAuditTokenAlive(auditTokenData) {
            return self
        }
        let resolvedApp = Self.resolveCallingGUIApp(startingAt: pid)
        guard resolvedApp.name != nil || resolvedApp.bundlePath != nil else { return self }
        return SSHPeerIdentity(
            uid: uid,
            gid: gid,
            pid: pid,
            executablePath: executablePath,
            callingAppName: resolvedApp.name,
            callingAppBundlePath: resolvedApp.bundlePath,
            commandDescription: commandDescription,
            codeSigningIdentity: codeSigningIdentity,
            auditTokenData: auditTokenData
        )
    }

    private static func isAuditTokenAlive(_ tokenData: Data) -> Bool {
        var code: SecCode?
        let attrs: [String: Any] = [kSecGuestAttributeAudit as String: tokenData]
        return SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &code) == errSecSuccess && code != nil
    }

    private static func resolveCodeIdentity(auditTokenData: Data) -> (executablePath: String?, signingIdentity: String?)? {
        var code: SecCode?
        let attrs: [String: Any] = [kSecGuestAttributeAudit as String: auditTokenData]
        guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &code) == errSecSuccess,
              let code else {
            return nil
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess,
              let staticCode else {
            return nil
        }

        var pathURL: CFURL?
        let execPath: String?
        if SecCodeCopyPath(staticCode, [], &pathURL) == errSecSuccess, let url = pathURL as URL? {
            execPath = url.path
        } else {
            execPath = nil
        }

        var infoCF: CFDictionary?
        var signingIdentity: String?
        if SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
           let info = infoCF as? [String: Any] {
            var components: [String] = []
            if let team = info[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty {
                components.append("team=\(team)")
            }
            if let identifier = info[kSecCodeInfoIdentifier as String] as? String, !identifier.isEmpty {
                components.append("id=\(identifier)")
            }
            if let cdhash = info[kSecCodeInfoUnique as String] as? Data, !cdhash.isEmpty {
                let hex = cdhash.map { String(format: "%02x", $0) }.joined()
                components.append("cd=\(hex)")
            }
            if !components.isEmpty {
                signingIdentity = components.joined(separator: ",")
            }
        }
        return (execPath, signingIdentity)
    }

    private static func processPath(pid: pid_t) -> String? {
        var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let len = proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count))
        guard len > 0 else { return nil }
        return String(decoding: pathBuf.prefix(Int(len)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    private static func parentPID(of pid: pid_t) -> pid_t? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let res = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard res == size, info.pbi_ppid > 1 else { return nil }
        return pid_t(info.pbi_ppid)
    }

    /// Walks up the process tree to find the owning GUI application bundle (e.g. Terminal, iTerm2, VS Code).
    private static func resolveCallingGUIApp(startingAt pid: pid_t) -> (name: String?, bundlePath: String?) {
        var current: pid_t = pid
        for _ in 0..<24 {
            if let app = NSRunningApplication(processIdentifier: current),
               let bundleURL = app.bundleURL,
               bundleURL.pathExtension == "app" {
                return (app.localizedName ?? bundleURL.deletingPathExtension().lastPathComponent, bundleURL.path)
            }
            guard let parent = parentPID(of: current), parent != current else { break }
            current = parent
        }
        return (nil, nil)
    }
}

/// Request payload passed to the macOS Liquid Glass SSH approval panel.
public struct SSHApprovalRequest: Sendable, Equatable {
    public let peer: SSHPeerIdentity
    public let keyName: String
    public let keyAlgorithm: String
    public let fingerprint: String
    public let operationSummary: String
    public let isVaultLocked: Bool
    public let requiresReprompt: Bool
    public let defaultPolicy: SSHApprovalPolicyPreference

    public init(
        peer: SSHPeerIdentity,
        keyName: String,
        keyAlgorithm: String,
        fingerprint: String,
        operationSummary: String,
        isVaultLocked: Bool,
        requiresReprompt: Bool = false,
        defaultPolicy: SSHApprovalPolicyPreference
    ) {
        self.peer = peer
        self.keyName = keyName
        self.keyAlgorithm = keyAlgorithm
        self.fingerprint = fingerprint
        self.operationSummary = operationSummary
        self.isVaultLocked = isVaultLocked
        self.requiresReprompt = requiresReprompt
        self.defaultPolicy = defaultPolicy
    }
}

/// Decision returned by the SSH approval panel, including optional per-request TTL, unlocked key,
/// and verified master password for reprompt-protected SSH keys.
public struct SSHApprovalDecision: Sendable {
    public let approved: Bool
    public let ttl: SSHApprovalPolicyPreference
    public let unlockedUserKey: SymmetricCryptoKey?
    public let repromptPassword: String?

    public init(
        approved: Bool,
        ttl: SSHApprovalPolicyPreference = .askEveryTime,
        unlockedUserKey: SymmetricCryptoKey? = nil,
        repromptPassword: String? = nil
    ) {
        self.approved = approved
        self.ttl = ttl
        self.unlockedUserKey = unlockedUserKey
        self.repromptPassword = repromptPassword
    }
}

public typealias SSHApprovalHandler = @Sendable (SSHApprovalRequest) async -> SSHApprovalDecision

/// Outcome of a macOS hardware-presence check for SSH signing approval.
public enum SSHPresenceAuthResult: Sendable, Equatable {
    case approved
    case cancelled
    case embeddedPresentationUnavailable
    case failed
}

/// Hardware-presence authentication helper (Touch ID, Apple Watch, or macOS login password).
public enum SSHDeviceOwnerAuth {
    /// Returns whether Touch ID or Apple Watch is available for an embedded `LAAuthenticationView`.
    public static func canEvaluateEmbeddedBiometrics() -> Bool {
        let ctx = LAContext()
        var error: NSError?
        return ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometricsOrCompanion, error: &error)
    }

    public static func evaluatePresence(reason: String) async -> Bool {
        await evaluatePresence(reason: reason, context: nil) == .approved
    }

    public static func evaluatePresence(
        reason: String,
        context externalContext: BiometricContextBox?
    ) async -> SSHPresenceAuthResult {
        let box = externalContext ?? BiometricContextBox()
        defer { box.invalidate() }
        box.context.touchIDAuthenticationAllowableReuseDuration = 0
        var error: NSError?
        let policy: LAPolicy

        if externalContext != nil {
            guard box.context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometricsOrCompanion, error: &error) else {
                return .embeddedPresentationUnavailable
            }
            policy = .deviceOwnerAuthenticationWithBiometricsOrCompanion
        } else if box.context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) {
            policy = .deviceOwnerAuthentication
        } else {
            return .failed
        }

        return await withTaskCancellationHandler {
            do {
                let ok = try await box.context.evaluatePolicy(policy, localizedReason: reason)
                return ok ? .approved : .failed
            } catch let laError as LAError {
                if externalContext != nil && (laError.code == .invalidDimensions || laError.code.rawValue == -1007) {
                    return .embeddedPresentationUnavailable
                }
                switch laError.code {
                case .userCancel, .appCancel, .systemCancel, .userFallback:
                    return .cancelled
                default:
                    return .failed
                }
            } catch {
                return .failed
            }
        } onCancel: {
            box.invalidate()
        }
    }
}
#endif
