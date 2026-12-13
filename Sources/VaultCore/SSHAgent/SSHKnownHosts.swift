import CryptoKit
import Darwin
import Foundation
import VaultPrimitives

/// Parser and verifier for system (`/etc/ssh/ssh_known_hosts`, `/etc/ssh/ssh_known_hosts2`)
/// and user-supplied OpenSSH `known_hosts` entries, supporting both plain patterns and
/// `|1|` HMAC-SHA1 hashed hostnames.
public struct SSHKnownHosts: Sendable, Equatable {
    public static let defaultSystemPaths: [String] = [
        "/etc/ssh/ssh_known_hosts",
        "/etc/ssh/ssh_known_hosts2",
    ]

    public static let empty = SSHKnownHosts(lines: [])

    private static let maxSystemFileBytes = 4 * 1024 * 1024

    private struct HashedHostPattern: Sendable, Equatable, Hashable {
        let salt: Data
        let hash: Data
    }

    private struct Entry: Sendable, Equatable {
        let positivePatterns: [String]
        let negatedPatterns: [String]
        let hashedPattern: HashedHostPattern?
        let publicKeyBlob: Data
    }

    private let entries: [Entry]
    private let revokedKeys: Set<Data>
    private let defaultCandidateHostNames: [String]

    /// Parses `known_hosts` lines directly without touching the filesystem.
    public init(lines: [String], candidateHostNames: [String] = []) {
        var parsedEntries: [Entry] = []
        var parsedRevoked = Set<Data>()

        for rawLine in lines {
            Self.parseLine(rawLine, into: &parsedEntries, revoked: &parsedRevoked)
        }

        self.entries = parsedEntries
        self.revokedKeys = parsedRevoked
        self.defaultCandidateHostNames = candidateHostNames
    }

    /// Loads strictly root-owned system `known_hosts` files (opening with `O_NOFOLLOW`
    /// and verifying `S_IFREG`, `st_uid == 0`, and non-group/world-writable permissions)
    /// merged with optional caller-provided `userLines`.
    public static func load(
        systemPaths: [String] = defaultSystemPaths,
        userLines: [String] = [],
        candidateHostNames: [String] = []
    ) -> SSHKnownHosts {
        var combinedLines: [String] = []
        for path in systemPaths {
            if let content = readRootOwnedSystemFile(atPath: path) {
                combinedLines.append(contentsOf: content.split(whereSeparator: \.isNewline).map(String.init))
            }
        }
        combinedLines.append(contentsOf: userLines)
        return SSHKnownHosts(lines: combinedLines, candidateHostNames: candidateHostNames)
    }

    /// Returns `true` if `publicKeyBlob` is marked `@revoked` in any loaded entry.
    public func isRevoked(publicKeyBlob: Data) -> Bool {
        revokedKeys.contains(publicKeyBlob)
    }

    /// Returns all unambiguous, non-wildcard, non-revoked host names associated with `blob`.
    /// Also checks `|1|` HMAC-SHA1 hashed entries against `candidateHostNames`.
    public func hostNames(
        forPublicKeyBlob blob: Data,
        candidateHostNames: [String] = []
    ) -> [String] {
        guard !revokedKeys.contains(blob) else {
            return []
        }

        var seen = Set<String>()
        var result: [String] = []
        let candidates = defaultCandidateHostNames + candidateHostNames

        for entry in entries where entry.publicKeyBlob == blob {
            if let hashed = entry.hashedPattern {
                for candidate in candidates {
                    if Self.matchesHashedPattern(hashed, hostName: candidate),
                       seen.insert(candidate).inserted {
                        result.append(candidate)
                    }
                }
            } else {
                for pattern in entry.positivePatterns {
                    // Only include unambiguous concrete hostnames (exclude wildcards).
                    guard !pattern.contains("*"), !pattern.contains("?") else {
                        continue
                    }
                    // Ensure this concrete hostname is not negated on the same line.
                    let isNegated = entry.negatedPatterns.contains { neg in
                        Self.matchesGlob(pattern: neg, hostName: pattern)
                    }
                    if !isNegated, seen.insert(pattern).inserted {
                        result.append(pattern)
                    }
                }
            }
        }

        return result
    }

    /// Returns a formatted unambiguous verified host name string for `blob`, or `nil`
    /// if the host key is unknown, wildcard-only, or revoked.
    public func verifiedHostName(
        forPublicKeyBlob blob: Data,
        candidateHostNames: [String] = []
    ) -> String? {
        let names = hostNames(forPublicKeyBlob: blob, candidateHostNames: candidateHostNames)
        guard !names.isEmpty else { return nil }
        return names.joined(separator: ", ")
    }

    /// Verifies whether `hostName` matches `publicKeyBlob` in either plain, globbed,
    /// or `|1|` HMAC-SHA1 hashed `known_hosts` entries (always `false` if revoked).
    public func verifyHostName(_ hostName: String, forPublicKeyBlob blob: Data) -> Bool {
        guard !hostName.isEmpty, !revokedKeys.contains(blob) else {
            return false
        }

        for entry in entries where entry.publicKeyBlob == blob {
            if let hashed = entry.hashedPattern {
                if Self.matchesHashedPattern(hashed, hostName: hostName) {
                    return true
                }
            } else {
                let negated = entry.negatedPatterns.contains {
                    Self.matchesGlob(pattern: $0, hostName: hostName)
                }
                if negated { continue }
                let matched = entry.positivePatterns.contains {
                    Self.matchesGlob(pattern: $0, hostName: hostName)
                }
                if matched {
                    return true
                }
            }
        }

        return false
    }

    /// Computes an OpenSSH `|1|<base64-salt>|<base64-hmac-sha1>` hashed host pattern.
    public static func hashHostName(_ hostName: String, salt: Data) -> String {
        let mac = HMAC<Insecure.SHA1>.authenticationCode(
            for: Data(hostName.utf8),
            using: SymmetricKey(data: salt)
        )
        let saltB64 = salt.base64EncodedString()
        let macB64 = Data(mac).base64EncodedString()
        return "|1|\(saltB64)|\(macB64)"
    }

    // MARK: - Line Parsing

    private static func parseLine(
        _ rawLine: String,
        into entries: inout [Entry],
        revoked: inout Set<Data>
    ) {
        let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("#") else {
            return
        }

        let tokens = trimmed.split(maxSplits: 4, omittingEmptySubsequences: true) {
            $0 == " " || $0 == "\t"
        }
        guard tokens.count >= 3 else { return }

        var index = 0
        var isRevoked = false

        if tokens[0].hasPrefix("@") {
            let marker = String(tokens[0])
            if marker == "@revoked" {
                isRevoked = true
                index = 1
            } else if marker == "@cert-authority" {
                // CA keys are not individual host identities.
                return
            } else {
                // Unknown marker: ignore safely.
                return
            }
        }

        guard tokens.count >= index + 3 else { return }
        let hostField = String(tokens[index])
        let keyType = String(tokens[index + 1])
        let keyBase64 = String(tokens[index + 2])

        guard let keyBlob = Data(base64Encoded: keyBase64),
              !keyBlob.isEmpty,
              let embeddedAlgo = try? SSHKeyEncoding.algorithmName(fromPublicKeyBlob: keyBlob),
              embeddedAlgo == keyType else {
            return
        }

        if isRevoked {
            revoked.insert(keyBlob)
            return
        }

        if hostField.hasPrefix("|1|") {
            guard let hashed = parseHashedHostField(hostField) else { return }
            entries.append(
                Entry(
                    positivePatterns: [],
                    negatedPatterns: [],
                    hashedPattern: hashed,
                    publicKeyBlob: keyBlob
                )
            )
            return
        }

        let rawPatterns = hostField.split(separator: ",", omittingEmptySubsequences: true)
        var positive: [String] = []
        var negated: [String] = []

        for rawPattern in rawPatterns {
            let pattern = String(rawPattern)
            if pattern.hasPrefix("!") {
                let stripped = String(pattern.dropFirst())
                if !stripped.isEmpty {
                    negated.append(stripped)
                }
            } else if !pattern.isEmpty {
                positive.append(pattern)
            }
        }

        guard !positive.isEmpty else { return }
        entries.append(
            Entry(
                positivePatterns: positive,
                negatedPatterns: negated,
                hashedPattern: nil,
                publicKeyBlob: keyBlob
            )
        )
    }

    private static func parseHashedHostField(_ field: String) -> HashedHostPattern? {
        // Format: "|1|<base64_salt>|<base64_hash>"
        let parts = field.split(separator: "|", omittingEmptySubsequences: false)
        guard parts.count == 4,
              parts[0].isEmpty,
              parts[1] == "1",
              let salt = Data(base64Encoded: String(parts[2])),
              let hash = Data(base64Encoded: String(parts[3])),
              salt.count == 20,
              hash.count == 20 else {
            return nil
        }
        return HashedHostPattern(salt: salt, hash: hash)
    }

    private static func matchesHashedPattern(_ pattern: HashedHostPattern, hostName: String) -> Bool {
        let computed = HMAC<Insecure.SHA1>.authenticationCode(
            for: Data(hostName.utf8),
            using: SymmetricKey(data: pattern.salt)
        )
        return Data(computed).withUnsafeBytes { lhs in
            pattern.hash.withUnsafeBytes { rhs in
                SecureBytes.constantTimeEqual(lhs, rhs)
            }
        }
    }

    /// Case-insensitive OpenSSH host pattern matcher supporting `*` and `?`.
    private static func matchesGlob(pattern: String, hostName: String) -> Bool {
        let p = Array(pattern.lowercased().utf8)
        let s = Array(hostName.lowercased().utf8)
        var pi = 0
        var si = 0
        var starIdx: Int?
        var matchIdx = 0

        while si < s.count {
            if pi < p.count && (p[pi] == UInt8(ascii: "?") || p[pi] == s[si]) {
                pi += 1
                si += 1
            } else if pi < p.count && p[pi] == UInt8(ascii: "*") {
                starIdx = pi
                matchIdx = si
                pi += 1
            } else if let star = starIdx {
                pi = star + 1
                matchIdx += 1
                si = matchIdx
            } else {
                return false
            }
        }
        while pi < p.count && p[pi] == UInt8(ascii: "*") {
            pi += 1
        }
        return pi == p.count
    }

    // MARK: - Strict Root-Owned System File Reader

    private static func readRootOwnedSystemFile(atPath path: String) -> String? {
        let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else { return nil }
        defer { _ = Darwin.close(fd) }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0 else { return nil }
        // Must be a regular file, owned by root (uid 0), and neither group- nor world-writable.
        guard (st.st_mode & S_IFMT) == S_IFREG,
              st.st_uid == 0,
              (st.st_mode & 0o022) == 0,
              st.st_size >= 0,
              st.st_size <= maxSystemFileBytes else {
            return nil
        }

        let size = Int(st.st_size)
        if size == 0 { return "" }

        var data = Data(count: size)
        var totalRead = 0
        let ok = data.withUnsafeMutableBytes { rawBuf -> Bool in
            guard let base = rawBuf.baseAddress else { return false }
            while totalRead < size {
                let n = Darwin.read(fd, base.advanced(by: totalRead), size - totalRead)
                if n > 0 {
                    totalRead += n
                } else if n == 0 {
                    break
                } else if errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
        guard ok else { return nil }
        if totalRead < size {
            data.removeSubrange(totalRead..<size)
        }
        return String(data: data, encoding: .utf8)
    }
}
