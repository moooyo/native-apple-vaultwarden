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

    /// Stable identity key used to scope cached signing approvals to a single calling app:
    /// - Signed binary with team ID: `<teamID>:<signingID>`
    /// - Signed platform binary without team ID: `platform:<signingID>`
    /// - Ad-hoc or unsigned binary with executable path: `path:<executablePath>`
    /// - Fallback: `pid:<pid>`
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
    ///
    /// Always verifies `getpeereid` UID matches `geteuid()`. On macOS, extracts the peer's
    /// kernel `audit_token_t` via `LOCAL_PEERTOKEN` and resolves its validated code signing
    /// identity via `SecCodeCopyGuestWithAttributes` + `SecCodeCopySigningInformation`.
    public static func resolve(socketFD fd: Int32) throws -> SSHPeerIdentity {
        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        guard Darwin.getpeereid(fd, &peerUID, &peerGID) == 0 else {
            throw SSHAgentError.peerAuthenticationFailed
        }
        guard peerUID == Darwin.geteuid() else {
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
            signingIdentifier: nil,
            teamIdentifier: nil,
            executablePath: nil,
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
            // In XNU audit_token_t: val.1 is effective UID, val.5 is PID.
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
            let attributes: [String: Any] = [
                kSecGuestAttributeAudit as String: tokenData,
            ]
            var guestCode: SecCode?
            let copyStatus = SecCodeCopyGuestWithAttributes(
                nil,
                attributes as CFDictionary,
                SecCSFlags(),
                &guestCode
            )
            if copyStatus == errSecSuccess, let guestCode {
                // Only treat the peer as trusted code-signed if its signature is valid,
                // NOT ad-hoc signed, and anchored to Apple's trust root:
                // - Binaries with a Team ID must satisfy `anchor apple generic`.
                // - Platform binaries without a Team ID must satisfy `anchor apple` so a
                //   self-signed binary cannot spoof `platform:<signingID>` and hijack approvals.
                let validStatus = SecCodeCheckValidity(guestCode, SecCSFlags(), nil)
                var staticCode: SecStaticCode?
                let staticStatus = SecCodeCopyStaticCode(guestCode, SecCSFlags(), &staticCode)

                if staticStatus == errSecSuccess, let staticCode {
                    var pathCF: CFURL?
                    if SecCodeCopyPath(staticCode, SecCSFlags(), &pathCF) == errSecSuccess,
                       let pathURL = pathCF as URL? {
                        executablePath = pathURL.path
                    }
                }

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
        // PROC_PIDPATHINFO_MAXSIZE is 4 * MAXPATHLEN (4096 bytes on Darwin).
        let bufferSize = Int(MAXPATHLEN) * 4
        var buffer = [CChar](repeating: 0, count: bufferSize)
        let length = Darwin.proc_pidpath(pid, &buffer, UInt32(bufferSize))
        guard length > 0 else { return nil }
        let utf8Bytes = buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }
        return String(bytes: utf8Bytes, encoding: .utf8)
    }
    #endif
}
