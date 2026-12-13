import Foundation
#if os(macOS)
import Darwin
import Security
#endif

/// Authenticated local Unix-domain socket peer identity resolved from kernel
/// credentials (`getpeereid` + `LOCAL_PEERTOKEN` `audit_token_t`) and macOS code signing.
public struct SSHWirePeerIdentity: Sendable, Equatable, Hashable {
    public let uid: UInt32
    public let pid: Int32
    public let signingIdentifier: String?
    public let teamIdentifier: String?
    public let executablePath: String?
    public let displayName: String
    public let isCodeSigned: Bool

    public init(
        uid: UInt32,
        pid: Int32,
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

    /// Stable identity key used to scope signing approvals to a single calling binary:
    /// - Signed binary with Team ID: `<teamID>:<signingID>`
    /// - Signed Apple platform binary without Team ID: `platform:<signingID>`
    /// - Unsigned or ad-hoc binary with executable path: `path:<executablePath>`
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

    #if os(macOS)
    /// Resolves and authenticates the peer connected to Unix-domain socket `socketFD`.
    ///
    /// Security invariants:
    /// - Verifies `getpeereid` UID equals `geteuid()`.
    /// - Cross-verifies `LOCAL_PEERTOKEN` (`audit_token_t`) effective UID (`val.1`) against `getpeereid`.
    /// - Inspects code signing via `SecCodeCopyGuestWithAttributes` + `SecCodeCheckValidity`.
    /// - Rejects ad-hoc signatures (`SecCodeSignatureFlags.adhoc`).
    /// - Enforces Apple trust anchors (`anchor apple generic` when a Team ID is present,
    ///   `anchor apple` for platform binaries without a Team ID so self-signed binaries cannot
    ///   spoof platform identifiers such as `com.apple.ssh`).
    public static func resolveMacOS(socketFD: Int32) -> SSHWirePeerIdentity? {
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

        var execPath: String?
        var signingID: String?
        var teamID: String?
        var isCodeSigned = false

        if hasAuditToken {
            let tokenData = withUnsafeBytes(of: &token) { Data($0) }
            let attrs: [String: Any] = [kSecGuestAttributeAudit as String: tokenData]
            var guestCode: SecCode?
            if SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, SecCSFlags(), &guestCode) == errSecSuccess,
               let guestCode {
                let validStatus = SecCodeCheckValidity(guestCode, SecCSFlags(), nil)
                var staticCode: SecStaticCode?
                let staticStatus = SecCodeCopyStaticCode(guestCode, SecCSFlags(), &staticCode)

                if staticStatus == errSecSuccess, let staticCode {
                    var pathCF: CFURL?
                    if SecCodeCopyPath(staticCode, SecCSFlags(), &pathCF) == errSecSuccess,
                       let pathURL = pathCF as URL? {
                        execPath = pathURL.path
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
            execPath = resolveExecutablePath(pid: resolvedPID)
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

        return SSHWirePeerIdentity(
            uid: peerUID,
            pid: resolvedPID,
            signingIdentifier: signingID,
            teamIdentifier: teamID,
            executablePath: execPath,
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
