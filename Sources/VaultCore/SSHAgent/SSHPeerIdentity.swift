import Darwin
import Foundation
#if os(macOS)
import Security
#endif

/// Authenticated local Unix-domain socket peer identity used to scope signing
/// approvals per calling application and display peer context in approval prompts.
public struct SSHPeerIdentity: Sendable, Equatable, Hashable {
    public let uid: uid_t
    public let pid: pid_t
    public let signingIdentifier: String?
    public let teamIdentifier: String?
    public let executablePath: String?
    public let displayName: String
    public let isCodeSigned: Bool

    /// `true` when the peer is validly code-signed against Apple's trust root and
    /// eligible for cached signing approvals.
    public var canCacheApproval: Bool { isCodeSigned }

    public init(
        uid: uid_t,
        pid: pid_t,
        signingIdentifier: String? = nil,
        teamIdentifier: String? = nil,
        executablePath: String? = nil,
        displayName: String,
        isCodeSigned: Bool
    ) {
        self.uid = uid
        self.pid = pid
        self.signingIdentifier = signingIdentifier
        self.teamIdentifier = teamIdentifier
        self.executablePath = executablePath
        self.displayName = displayName
        self.isCodeSigned = isCodeSigned
    }

    public var peerIdentityKey: String {
        if isCodeSigned, let signingID = signingIdentifier, !signingID.isEmpty {
            if let teamID = teamIdentifier, !teamID.isEmpty {
                return "\(teamID):\(signingID)"
            }
            return "platform:\(signingID)"
        }
        if let path = executablePath, !path.isEmpty {
            return "path:\(path)"
        }
        return "pid:\(pid)"
    }

    /// Extracts and authenticates the peer identity connected to Unix domain socket `fd`.
    /// Always verifies `getpeereid` UID matches `geteuid()`.
    public static func resolve(socketFD fd: Int32) throws -> SSHPeerIdentity {
        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        guard Darwin.getpeereid(fd, &peerUID, &peerGID) == 0,
              peerUID == Darwin.geteuid() else {
            throw SSHAgentError.peerAuthenticationFailed
        }

        var peerPID: pid_t = 0
        var pidLen = socklen_t(MemoryLayout<pid_t>.size)
        _ = Darwin.getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peerPID, &pidLen)

        #if os(macOS)
        return try resolveMacOS(socketFD: fd, peerUID: peerUID, fallbackPID: peerPID)
        #else
        return SSHPeerIdentity(
            uid: peerUID,
            pid: peerPID,
            displayName: peerPID > 0 ? "PID \(peerPID)" : "Local Process",
            isCodeSigned: false
        )
        #endif
    }

    #if os(macOS)
    private static func resolveMacOS(
        socketFD fd: Int32,
        peerUID: uid_t,
        fallbackPID: pid_t
    ) throws -> SSHPeerIdentity {
        var auditToken = audit_token_t()
        var tokenLen = socklen_t(MemoryLayout<audit_token_t>.size)
        let hasAuditToken = Darwin.getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERTOKEN,
            &auditToken,
            &tokenLen
        ) == 0 && Int(tokenLen) == MemoryLayout<audit_token_t>.size

        var resolvedPID = fallbackPID
        if hasAuditToken {
            let tokenEUID = uid_t(auditToken.val.1)
            guard tokenEUID == peerUID else {
                throw SSHAgentError.peerAuthenticationFailed
            }
            let tokenPID = pid_t(bitPattern: auditToken.val.5)
            if tokenPID > 0 {
                resolvedPID = tokenPID
            }
        }

        var executablePath: String?
        var signingID: String?
        var teamID: String?
        var isCodeSigned = false

        if hasAuditToken {
            let tokenData = withUnsafeBytes(of: &auditToken) { Data($0) }
            let attributes: [String: Any] = [kSecGuestAttributeAudit as String: tokenData]
            var guestCode: SecCode?
            if SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, SecCSFlags(), &guestCode) == errSecSuccess,
               let guestCode {
                var staticCode: SecStaticCode?
                if SecCodeCopyStaticCode(guestCode, SecCSFlags(), &staticCode) == errSecSuccess,
                   let staticCode {
                    var pathCF: CFURL?
                    if SecCodeCopyPath(staticCode, SecCSFlags(), &pathCF) == errSecSuccess,
                       let pathURL = pathCF as URL? {
                        executablePath = pathURL.path
                    }
                    var infoCF: CFDictionary?
                    if SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
                       let info = infoCF as? [String: Any] {
                        let rawFlags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
                        let isAdHoc = (rawFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0
                        let hasLibraryValidation = (rawFlags & SecCodeSignatureFlags.libraryValidation.rawValue) != 0
                        let entitlements = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any]
                        let disablesLibraryValidation =
                            (entitlements?["com.apple.security.cs.disable-library-validation"] as? Bool) == true
                            || (entitlements?["com.apple.security.cs.allow-dyld-environment-variables"] as? Bool) == true

                        if !isAdHoc,
                           hasLibraryValidation,
                           !disablesLibraryValidation,
                           let identifier = info[kSecCodeInfoIdentifier as String] as? String,
                           !identifier.isEmpty {
                            let rawTeam = info[kSecCodeInfoTeamIdentifier as String] as? String
                            let resolvedTeam = (rawTeam?.isEmpty == false) ? rawTeam : nil
                            let reqStr: String
                            if let resolvedTeam,
                               resolvedTeam.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) {
                                reqStr = "anchor apple generic and certificate leaf[subject.OU] = \"\(resolvedTeam)\""
                            } else if resolvedTeam == nil {
                                reqStr = "anchor apple"
                            } else {
                                reqStr = ""
                            }
                            var anchorRequirement: SecRequirement?
                            if !reqStr.isEmpty,
                               SecRequirementCreateWithString(reqStr as CFString, SecCSFlags(), &anchorRequirement) == errSecSuccess,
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
        } else if resolvedPID > 0 {
            executablePath = resolveExecutablePath(pid: resolvedPID)
        }

        let displayName: String
        if let executablePath, !executablePath.isEmpty {
            let lastComponent = URL(fileURLWithPath: executablePath).lastPathComponent
            displayName = lastComponent.isEmpty ? executablePath : lastComponent
        } else if let signingID, !signingID.isEmpty {
            displayName = signingID
        } else if resolvedPID > 0 {
            displayName = "PID \(resolvedPID)"
        } else {
            displayName = "Local Process"
        }

        return SSHPeerIdentity(
            uid: peerUID,
            pid: resolvedPID,
            signingIdentifier: signingID,
            teamIdentifier: teamID,
            executablePath: executablePath,
            displayName: displayName,
            isCodeSigned: isCodeSigned
        )
    }

    private static func resolveExecutablePath(pid: pid_t) -> String? {
        let bufferSize = Int(MAXPATHLEN) * 4
        var buffer = [CChar](repeating: 0, count: bufferSize)
        let length = Darwin.proc_pidpath(pid, &buffer, UInt32(bufferSize))
        guard length > 0 else { return nil }
        let utf8Bytes = buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }
        return String(bytes: utf8Bytes, encoding: .utf8)
    }
    #endif
}
