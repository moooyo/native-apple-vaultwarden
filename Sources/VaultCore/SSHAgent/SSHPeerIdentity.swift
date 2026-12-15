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
    /// `true` when the peer process enforces macOS library validation (no
    /// `disable-library-validation` or `allow-dyld-environment-variables` entitlement,
    /// not dynamically debugged, and hardened/platform library validation active).
    /// Peers without library validation can have arbitrary dylibs injected into them
    /// and are therefore clamped to `.once` approvals.
    public let isLibraryValidationEnforced: Bool

    /// `true` only when the peer is validly code-signed against Apple's trust root AND
    /// enforces library validation, making it eligible for cached signing approvals.
    public var canCacheApproval: Bool {
        isCodeSigned && isLibraryValidationEnforced
    }

    public init(
        uid: uid_t,
        pid: pid_t,
        signingIdentifier: String? = nil,
        teamIdentifier: String? = nil,
        executablePath: String? = nil,
        displayName: String,
        isCodeSigned: Bool,
        isLibraryValidationEnforced: Bool = true
    ) {
        self.uid = uid
        self.pid = pid
        self.signingIdentifier = signingIdentifier
        self.teamIdentifier = teamIdentifier
        self.executablePath = executablePath
        self.displayName = displayName
        self.isCodeSigned = isCodeSigned
        self.isLibraryValidationEnforced = isCodeSigned ? isLibraryValidationEnforced : false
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
    /// identity via `SecCodeCopyGuestWithAttributes` + `SecCodeCopySigningInformation` +
    /// a single `SecCodeCheckValidity` call.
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
            isCodeSigned: false,
            isLibraryValidationEnforced: false
        )
        #endif
    }

    #if os(macOS)
    /// XNU `CS_GET_TASK_ALLOW` bit (`0x0004`) permitting debugger / task-port attachment.
    static let csGetTaskAllow: UInt32 = 0x0000_0004
    /// XNU `CS_REQUIRE_LV` bit (`0x2000`) indicating active library validation enforcement.
    static let csRequireLibraryValidation: UInt32 = 0x0000_2000
    /// XNU `CS_RUNTIME` bit (`0x10000`) indicating hardened runtime.
    static let csHardenedRuntime: UInt32 = 0x0001_0000

    /// Evaluates whether a validated signed peer enforces library validation and is safe for
    /// cached SSH signing approvals.
    static func evaluateLibraryValidation(
        staticFlags: UInt32,
        dynamicStatus: UInt32?,
        entitlements: [String: Any]?,
        isApplePlatformAnchor: Bool
    ) -> Bool {
        if let entitlements {
            if isTrueEntitlement(entitlements["com.apple.security.cs.disable-library-validation"]) {
                return false
            }
            if isTrueEntitlement(entitlements["com.apple.security.cs.allow-dyld-environment-variables"]) {
                return false
            }
            if isTrueEntitlement(entitlements["com.apple.security.get-task-allow"]) {
                return false
            }
            if isTrueEntitlement(entitlements["com.apple.security.cs.debugger"]) {
                return false
            }
        }

        if (staticFlags & csGetTaskAllow) != 0 {
            return false
        }

        if let dynamicStatus {
            // Reject dynamically invalid, task-port-attachable, or debugger-attached processes.
            if (dynamicStatus & SecCodeStatus.valid.rawValue) == 0 {
                return false
            }
            if (dynamicStatus & SecCodeStatus.debugged.rawValue) != 0 {
                return false
            }
            if (dynamicStatus & csGetTaskAllow) != 0 {
                return false
            }
            if (dynamicStatus & csRequireLibraryValidation) != 0 {
                return true
            }
            if (dynamicStatus & SecCodeStatus.platform.rawValue) != 0 {
                return true
            }
        }

        // Apple platform binaries (`anchor apple`) enforce platform library validation unless
        // explicitly opted out via the entitlements checked above.
        if isApplePlatformAnchor {
            return true
        }

        // Third-party binaries must opt into library validation or hardened runtime.
        let hasStaticLV = (staticFlags & csRequireLibraryValidation) != 0
        let hasHardenedRuntime = (staticFlags & csHardenedRuntime) != 0
        return hasStaticLV || hasHardenedRuntime
    }

    private static func isTrueEntitlement(_ value: Any?) -> Bool {
        if let boolVal = value as? Bool {
            return boolVal
        }
        if let numVal = value as? NSNumber {
            return numVal.boolValue
        }
        return false
    }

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
        var isLibraryValidationEnforced = false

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
                var staticCode: SecStaticCode?
                let staticStatus = SecCodeCopyStaticCode(guestCode, SecCSFlags(), &staticCode)

                if staticStatus == errSecSuccess, let staticCode {
                    var pathCF: CFURL?
                    if SecCodeCopyPath(staticCode, SecCSFlags(), &pathCF) == errSecSuccess,
                       let pathURL = pathCF as URL? {
                        executablePath = pathURL.path
                    }

                    // Extract static signing info + entitlements, and dynamic runtime status.
                    var infoCF: CFDictionary?
                    let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSDynamicInformation)
                    let infoStatus = SecCodeCopySigningInformation(staticCode, infoFlags, &infoCF)

                    // Query dynamic status (`kSecCodeInfoStatus`) directly from the live `SecCode`
                    // object when available (`SecCode` is toll-free subtype of `SecStaticCode` in CF).
                    var dynamicStatusValue: UInt32?
                    var dynamicInfoCF: CFDictionary?
                    let guestAsStatic = unsafeBitCast(guestCode, to: SecStaticCode.self)
                    if SecCodeCopySigningInformation(
                        guestAsStatic,
                        SecCSFlags(rawValue: kSecCSDynamicInformation),
                        &dynamicInfoCF
                    ) == errSecSuccess,
                       let dynamicInfo = dynamicInfoCF as? [String: Any],
                       let statusNum = dynamicInfo[kSecCodeInfoStatus as String] as? NSNumber {
                        dynamicStatusValue = statusNum.uint32Value
                    }

                    if infoStatus == errSecSuccess, let info = infoCF as? [String: Any] {
                        if dynamicStatusValue == nil,
                           let statusNum = info[kSecCodeInfoStatus as String] as? NSNumber {
                            dynamicStatusValue = statusNum.uint32Value
                        }
                        let rawFlags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
                        let isAdHoc = (rawFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0
                        if !isAdHoc,
                           let identifier = info[kSecCodeInfoIdentifier as String] as? String,
                           !identifier.isEmpty {
                            let rawTeam = info[kSecCodeInfoTeamIdentifier as String] as? String
                            let resolvedTeam = (rawTeam?.isEmpty == false) ? rawTeam : nil
                            let isApplePlatformAnchor = (resolvedTeam == nil)
                            let requirementString = isApplePlatformAnchor
                                ? "anchor apple"
                                : "anchor apple generic"

                            // Single `SecCodeCheckValidity` call verifying both the full
                            // static/dynamic signature and the Apple trust root requirement.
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
                                let entitlements = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any]
                                isLibraryValidationEnforced = Self.evaluateLibraryValidation(
                                    staticFlags: rawFlags,
                                    dynamicStatus: dynamicStatusValue,
                                    entitlements: entitlements,
                                    isApplePlatformAnchor: isApplePlatformAnchor
                                )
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
            isCodeSigned: isCodeSigned,
            isLibraryValidationEnforced: isLibraryValidationEnforced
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
