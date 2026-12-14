import CryptoKit
import Foundation
import VaultPrimitives

/// Transport abstraction for Have I Been Pwned k-anonymity range queries, enabling
/// deterministic offline unit tests without live network traffic.
public protocol HIBPHTTPTransport: Sendable {
    func data(for request: URLRequest) async throws -> (Data, URLResponse)
}

/// Default hardened ephemeral transport for HIBP k-anonymity range queries:
/// blocks HTTP redirects, enforces a strict streaming response byte cap, never persists
/// cookies/caches/credentials, and invalidates its `URLSession` on deallocation.
public final class EphemeralHIBPHTTPTransport: HIBPHTTPTransport, Sendable {
    /// Maximum allowed HIBP range response body size (512 KiB; typical padded range response is ~40 KiB).
    public static let maximumResponseBytes: Int = 512 * 1024

    private let transport: HTTPTransport
    private let maximumResponseBytes: Int

    public init(
        timeoutInterval: TimeInterval = 15,
        maximumResponseBytes: Int = EphemeralHIBPHTTPTransport.maximumResponseBytes
    ) {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.timeoutIntervalForRequest = timeoutInterval
        config.timeoutIntervalForResource = timeoutInterval
        self.transport = HTTPTransport(baseConfiguration: config)
        self.maximumResponseBytes = max(1024, maximumResponseBytes)
    }

    public func data(for request: URLRequest) async throws -> (Data, URLResponse) {
        let (data, httpResponse) = try await transport.perform(
            request,
            maximumResponseBytes: maximumResponseBytes
        )
        return (data, httpResponse)
    }
}

/// Errors thrown during opt-in HIBP k-anonymity breach lookups.
public enum HIBPBreachCheckerError: Error, Equatable, Sendable {
    case invalidEndpoint
    case unexpectedHTTPStatus(Int)
    case invalidResponseEncoding
}

/// Result of an opt-in Have I Been Pwned k-anonymity password check.
///
/// By invariant, never stores the checked password or its full SHA-1 digest.
public struct HIBPBreachResult: Sendable, Equatable, Hashable, Codable {
    public let isBreached: Bool
    public let exposureCount: Int

    public init(exposureCount: Int) {
        let sanitized = max(0, exposureCount)
        self.exposureCount = sanitized
        self.isBreached = sanitized > 0
    }
}

/// Opt-in Have I Been Pwned Pwned Passwords k-anonymity checker.
///
/// Hashes passwords with SHA-1 locally (erasing temporary password bytes in `defer`),
/// transmits ONLY the 5-character uppercase hex prefix to
/// `https://api.pwnedpasswords.com/range/<prefix>` with `Add-Padding: true` over an
/// `.ephemeral` `URLSession`, and matches the remaining 35-character suffix locally.
public struct HIBPBreachChecker: Sendable {
    public static let defaultBaseURL = URL(string: "https://api.pwnedpasswords.com/range/")!
    private static let userAgent = "OpenVault-HIBP-Client/1.0"

    private let transport: any HIBPHTTPTransport
    private let baseURL: URL

    public init(
        transport: any HIBPHTTPTransport = EphemeralHIBPHTTPTransport(),
        baseURL: URL = HIBPBreachChecker.defaultBaseURL
    ) {
        self.transport = transport
        self.baseURL = baseURL
    }

    /// Checks whether `password` appears in public breach corpuses using k-anonymity.
    /// Erases temporary UTF-8 password bytes immediately after SHA-1 hashing, before any network I/O.
    public func check(password: String) async throws -> HIBPBreachResult {
        guard !password.isEmpty else {
            return HIBPBreachResult(exposureCount: 0)
        }
        let (prefix, suffix): (String, String) = {
            var bytes = Data(password.utf8)
            defer { bytes.withUnsafeMutableBytes(SecureBytes.erase) }
            return Self.sha1PrefixAndSuffix(for: bytes)
        }()
        return try await queryRange(prefix: prefix, suffix: suffix)
    }

    /// Checks UTF-8 password bytes against the HIBP k-anonymity range API.
    /// Hashes synchronously before any network I/O; callers retain ownership of `passwordBytes`.
    public func check(passwordBytes: Data) async throws -> HIBPBreachResult {
        guard !passwordBytes.isEmpty else {
            return HIBPBreachResult(exposureCount: 0)
        }

        let (prefix, suffix) = Self.sha1PrefixAndSuffix(for: passwordBytes)
        return try await queryRange(prefix: prefix, suffix: suffix)
    }

    /// Computes local SHA-1 and splits into a 5-char uppercase hex prefix and 35-char suffix.
    /// Does not copy `passwordBytes`; callers retain ownership and are responsible for erasing
    /// their wipeable `Data` buffer immediately after calling this helper.
    internal static func sha1PrefixAndSuffix(for passwordBytes: Data) -> (prefix: String, suffix: String) {
        let digest = Insecure.SHA1.hash(data: passwordBytes)
        let fullHex = digest.map { byte -> String in
            let hi = hexDigits[Int(byte >> 4)]
            let lo = hexDigits[Int(byte & 0x0F)]
            return String([hi, lo])
        }.joined()
        let splitIndex = fullHex.index(fullHex.startIndex, offsetBy: 5)
        return (String(fullHex[..<splitIndex]), String(fullHex[splitIndex...]))
    }

    /// Queries a single 5-character SHA-1 hex prefix once and returns exposure counts for every
    /// matching 35-character suffix in `suffixes` (zero-count padding entries are ignored).
    internal func queryPrefix(
        _ prefix: String,
        matchingSuffixes suffixes: Set<String>
    ) async throws -> [String: Int] {
        guard !suffixes.isEmpty else { return [:] }
        let body = try await fetchRangeBody(prefix: prefix)
        return Self.parseRangeResponse(body, matchingSuffixes: suffixes)
    }

    /// Parses an HIBP `SUFFIX:COUNT` range response body, ignoring zero-count padding entries.
    internal static func parseRangeResponse(_ responseBody: String, matchingSuffix suffix: String) -> Int {
        let normalizedTarget = suffix.uppercased()
        return parseRangeResponse(responseBody, matchingSuffixes: [normalizedTarget])[normalizedTarget] ?? 0
    }

    /// Parses an HIBP `SUFFIX:COUNT` range response body against a set of uppercase 35-char suffixes.
    internal static func parseRangeResponse(
        _ responseBody: String,
        matchingSuffixes suffixes: Set<String>
    ) -> [String: Int] {
        guard !suffixes.isEmpty else { return [:] }
        let normalizedTargets = Set(suffixes.map { $0.uppercased() })
        var matches: [String: Int] = [:]
        for rawLine in responseBody.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard let colonIndex = line.firstIndex(of: ":") else { continue }
            let candidateSuffix = line[..<colonIndex].trimmingCharacters(in: .whitespaces).uppercased()
            guard normalizedTargets.contains(candidateSuffix) else { continue }
            let countString = line[line.index(after: colonIndex)...].trimmingCharacters(in: .whitespaces)
            if let count = Int(countString), count > 0 {
                matches[candidateSuffix] = count
            }
            if matches.count == normalizedTargets.count {
                break
            }
        }
        return matches
    }

    private func queryRange(prefix: String, suffix: String) async throws -> HIBPBreachResult {
        let body = try await fetchRangeBody(prefix: prefix)
        let count = Self.parseRangeResponse(body, matchingSuffix: suffix)
        return HIBPBreachResult(exposureCount: count)
    }

    private func fetchRangeBody(prefix: String) async throws -> String {
        guard baseURL.scheme?.lowercased() == "https",
              let host = baseURL.host, !host.isEmpty else {
            throw HIBPBreachCheckerError.invalidEndpoint
        }
        guard prefix.count == 5,
              prefix.allSatisfy({ ($0 >= "0" && $0 <= "9") || ($0 >= "A" && $0 <= "F") }) else {
            throw HIBPBreachCheckerError.invalidEndpoint
        }

        let endpoint = baseURL.appendingPathComponent(prefix)
        var request = URLRequest(url: endpoint)
        request.httpMethod = "GET"
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue("true", forHTTPHeaderField: "Add-Padding")
        request.setValue(Self.userAgent, forHTTPHeaderField: "User-Agent")

        let (data, response) = try await transport.data(for: request)
        guard let httpResponse = response as? HTTPURLResponse else {
            throw HIBPBreachCheckerError.invalidEndpoint
        }
        guard (200...299).contains(httpResponse.statusCode) else {
            throw HIBPBreachCheckerError.unexpectedHTTPStatus(httpResponse.statusCode)
        }
        guard let body = String(data: data, encoding: .utf8) else {
            throw HIBPBreachCheckerError.invalidResponseEncoding
        }
        return body
    }

    private static let hexDigits: [Character] = Array("0123456789ABCDEF")
}
