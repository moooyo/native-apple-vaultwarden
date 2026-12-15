import CryptoKit
import Foundation
import os
import Security
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("Phase 2 Track 2C: Homelab Networking & AuthMiddleware")
struct Phase2HomelabNetworkAndSignalRTests {

    // MARK: - Self-Signed SPKI Pinning & Custom Root CA Tests

    @Test("DirectHTTPDelegate accepts self-signed leaf matching explicit SPKI pin and rejects mismatched pin")
    func selfSignedLeafAcceptedByExplicitSPKIPin() throws {
        let leafKey = P256.Signing.PrivateKey()
        let selfSignedDER = try Self.makeX509CertificateDER(
            subjectCN: "vault.homelab.local",
            issuerCN: "vault.homelab.local",
            subjectPublicKey: leafKey.publicKey,
            signingKey: leafKey,
            isCA: false,
            sanDNS: "vault.homelab.local"
        )
        let leafCert = try #require(SecCertificateCreateWithData(nil, selfSignedDER as CFData))
        let leafPin = try #require(DirectHTTPDelegate.spkiSHA256(for: leafCert))

        let policy = SecPolicyCreateSSL(true, "vault.homelab.local" as CFString)
        var trustRef: SecTrust?
        let status = SecTrustCreateWithCertificates([leafCert] as CFArray, policy, &trustRef)
        #expect(status == errSecSuccess)
        let trust = try #require(trustRef)

        // Baseline: system trust rejects the untrusted self-signed certificate.
        var baselineError: CFError?
        #expect(SecTrustEvaluateWithError(trust, &baselineError) == false)

        // Explicit matching SPKI pin accepts the self-signed homelab leaf certificate.
        #expect(DirectHTTPDelegate.evaluateServerTrust(
            trust,
            pinnedSPKISHA256: [leafPin],
            customRootCADER: []
        ) == true)
        #expect(DirectHTTPDelegate.evaluatePinnedTrust(trust, against: [leafPin]) == true)

        // Mismatched SPKI pin must still reject.
        let wrongPin = Data(repeating: 0xEE, count: 32)
        #expect(DirectHTTPDelegate.evaluateServerTrust(
            trust,
            pinnedSPKISHA256: [wrongPin],
            customRootCADER: []
        ) == false)

        // String-based pin initializer on ServerEnvironment decodes sha256/ Base64 and hex pins.
        let env = try ServerEnvironment(
            baseURL: URL(string: "https://vault.homelab.local")!,
            pinnedSPKISHA256: ["sha256/\(leafPin.base64EncodedString())"]
        )
        #expect(env.pinnedSPKISHA256 == [leafPin])
    }

    @Test("DirectHTTPDelegate rejects MITM chain appending pinned victim cert behind untrusted attacker leaf")
    func spkiPinningRejectsUnverifiedAppendedPinnedCertAndWrongHostname() throws {
        let victimKey = P256.Signing.PrivateKey()
        let attackerKey = P256.Signing.PrivateKey()

        let victimDER = try Self.makeX509CertificateDER(
            subjectCN: "vault.homelab.local",
            issuerCN: "vault.homelab.local",
            subjectPublicKey: victimKey.publicKey,
            signingKey: victimKey,
            isCA: false,
            sanDNS: "vault.homelab.local"
        )
        let attackerDER = try Self.makeX509CertificateDER(
            subjectCN: "vault.homelab.local",
            issuerCN: "vault.homelab.local",
            subjectPublicKey: attackerKey.publicKey,
            signingKey: attackerKey,
            isCA: false,
            sanDNS: "vault.homelab.local"
        )
        let victimCert = try #require(SecCertificateCreateWithData(nil, victimDER as CFData))
        let attackerCert = try #require(SecCertificateCreateWithData(nil, attackerDER as CFData))
        let victimPin = try #require(DirectHTTPDelegate.spkiSHA256(for: victimCert))

        // Attack 1: MITM presents [attackerLeaf, victimPinnedCert] in unverified peer chain.
        let sslPolicy = SecPolicyCreateSSL(true, "vault.homelab.local" as CFString)
        var mitmTrustRef: SecTrust?
        #expect(SecTrustCreateWithCertificates([attackerCert, victimCert] as CFArray, sslPolicy, &mitmTrustRef) == errSecSuccess)
        let mitmTrust = try #require(mitmTrustRef)
        #expect(DirectHTTPDelegate.evaluateServerTrust(
            mitmTrust,
            pinnedSPKISHA256: [victimPin],
            customRootCADER: []
        ) == false)

        // Attack 2: Pinned self-signed leaf presented for a mismatched hostname must also fail.
        let wrongHostPolicy = SecPolicyCreateSSL(true, "other.example.com" as CFString)
        var wrongHostTrustRef: SecTrust?
        #expect(SecTrustCreateWithCertificates([victimCert] as CFArray, wrongHostPolicy, &wrongHostTrustRef) == errSecSuccess)
        let wrongHostTrust = try #require(wrongHostTrustRef)
        #expect(DirectHTTPDelegate.evaluateServerTrust(
            wrongHostTrust,
            pinnedSPKISHA256: [victimPin],
            customRootCADER: []
        ) == false)
    }

    @Test("DirectHTTPDelegate trusts leaf certificate signed by configured customRootCADER")
    func customRootCAAcceptsPrivateCAIssuedLeaf() throws {
        let caKey = P256.Signing.PrivateKey()
        let leafKey = P256.Signing.PrivateKey()

        let rootCADER = try Self.makeX509CertificateDER(
            subjectCN: "Homelab Private Root CA",
            issuerCN: "Homelab Private Root CA",
            subjectPublicKey: caKey.publicKey,
            signingKey: caKey,
            isCA: true,
            sanDNS: nil
        )
        let leafDER = try Self.makeX509CertificateDER(
            subjectCN: "vault.homelab.local",
            issuerCN: "Homelab Private Root CA",
            subjectPublicKey: leafKey.publicKey,
            signingKey: caKey,
            isCA: false,
            sanDNS: "vault.homelab.local"
        )

        let leafCert = try #require(SecCertificateCreateWithData(nil, leafDER as CFData))

        // Without custom Root CA -> system trust fails.
        do {
            let policy = SecPolicyCreateSSL(true, "vault.homelab.local" as CFString)
            var untrustedRef: SecTrust?
            #expect(SecTrustCreateWithCertificates([leafCert] as CFArray, policy, &untrustedRef) == errSecSuccess)
            let untrusted = try #require(untrustedRef)
            var err: CFError?
            #expect(SecTrustEvaluateWithError(untrusted, &err) == false)
        }

        // With matching custom Root CA -> accepted.
        do {
            let policy = SecPolicyCreateSSL(true, "vault.homelab.local" as CFString)
            var trustRef: SecTrust?
            #expect(SecTrustCreateWithCertificates([leafCert] as CFArray, policy, &trustRef) == errSecSuccess)
            let trust = try #require(trustRef)
            #expect(DirectHTTPDelegate.evaluateServerTrust(
                trust,
                pinnedSPKISHA256: [],
                customRootCADER: [rootCADER]
            ) == true)
        }

        // With an unrelated Root CA -> rejected.
        do {
            let otherCAKey = P256.Signing.PrivateKey()
            let otherCADER = try Self.makeX509CertificateDER(
                subjectCN: "Unrelated Root CA",
                issuerCN: "Unrelated Root CA",
                subjectPublicKey: otherCAKey.publicKey,
                signingKey: otherCAKey,
                isCA: true,
                sanDNS: nil
            )
            let policy = SecPolicyCreateSSL(true, "vault.homelab.local" as CFString)
            var trustRef: SecTrust?
            #expect(SecTrustCreateWithCertificates([leafCert] as CFArray, policy, &trustRef) == errSecSuccess)
            let trust = try #require(trustRef)
            #expect(DirectHTTPDelegate.evaluateServerTrust(
                trust,
                pinnedSPKISHA256: [],
                customRootCADER: [otherCADER]
            ) == false)
        }
    }

    // MARK: - Custom Headers & New BitwardenAPIClient Endpoints

    @Test("Custom headers are sanitized, injected onto outgoing requests, and never override Authorization or Content-Type")
    func customHeadersInjectionAndProtection() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let env = try ServerEnvironment(
            baseURL: URL(string: "https://\(host)")!,
            customHeaders: [
                "CF-Access-Client-Id": "cf-id-123",
                "X-Homelab-Proxy": "tailnet",
                "Authorization": "Bearer evil-override",
                "content-type": "text/evil",
                "   ": "blank-name",
                "Injected\r\nHeader": "bad",
                "X-Bad-Value": "ok\r\nEvil: 1",
            ]
        )

        #expect(env.customHeaders["CF-Access-Client-Id"] == "cf-id-123")
        #expect(env.customHeaders["X-Homelab-Proxy"] == "tailnet")
        #expect(env.customHeaders["Authorization"] == nil)
        #expect(env.customHeaders["content-type"] == nil)
        #expect(env.customHeaders.count == 2)

        let capturedHeaders = OSAllocatedUnfairLock<[[String: String]]>(initialState: [])
        let capturedPaths = OSAllocatedUnfairLock<[(method: String, path: String, body: String)]>(initialState: [])

        StubURLProtocol.register(host: host) { request, body in
            capturedHeaders.withLock { $0.append(request.allHTTPHeaderFields ?? [:]) }
            capturedPaths.withLock {
                $0.append((
                    method: request.httpMethod ?? "",
                    path: request.url?.path ?? "",
                    body: String(decoding: body, as: UTF8.self)
                ))
            }
            if request.url?.path == "/api/ciphers/cipher-42" {
                let json = """
                {
                    "id": "cipher-42",
                    "type": 1,
                    "name": "2.aXY=|Y3Q=|bWFj",
                    "favorite": false,
                    "reprompt": 0,
                    "revisionDate": "2026-01-01T00:00:00Z"
                }
                """
                return .response(statusCode: 200, headers: ["Content-Type": "application/json"], body: Data(json.utf8))
            }
            return .response(statusCode: 200, headers: ["Content-Type": "application/json"], body: Data("{}".utf8))
        }

        let transport = HTTPTransport(
            environment: env,
            baseConfiguration: StubURLProtocol.makeStubSessionConfiguration()
        )
        let auth = AuthMiddleware()
        let lease = AccountSessionLease(accountID: "acct-homelab", sessionID: UUID(), generation: 1)
        await auth.installGrant(
            accountID: "acct-homelab",
            lease: lease,
            grant: AccessGrant(token: "real-bearer-token", expiresIn: 3600)
        )

        let client = BitwardenAPIClient(
            environment: env,
            transport: transport,
            authMiddleware: auth
        )

        // 1. GET /api/ciphers/{id}
        let fetched = try await client.fetchCipher(id: "cipher-42", accountID: "acct-homelab", lease: lease)
        #expect(fetched.id == "cipher-42")

        // 2. PUT /api/ciphers/{id}/collections
        try await client.updateCipherCollections(
            id: "cipher-42",
            collectionIDs: ["col-a", "col-b"],
            accountID: "acct-homelab",
            lease: lease
        )

        let recordedHeaders = capturedHeaders.withLock { $0 }
        let recordedRequests = capturedPaths.withLock { $0 }
        #expect(recordedRequests.count == 2)
        #expect(recordedRequests[0].method == "GET")
        #expect(recordedRequests[0].path == "/api/ciphers/cipher-42")
        #expect(recordedRequests[1].method == "PUT")
        #expect(recordedRequests[1].path == "/api/ciphers/cipher-42/collections")
        #expect(recordedRequests[1].body.contains("col-a"))
        #expect(recordedRequests[1].body.contains("col-b"))

        for headerMap in recordedHeaders {
            let folded = Dictionary(headerMap.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { a, _ in a })
            #expect(folded["cf-access-client-id"] == "cf-id-123")
            #expect(folded["x-homelab-proxy"] == "tailnet")
            #expect(folded["authorization"] == "Bearer real-bearer-token")
        }
        let putFolded = Dictionary(recordedHeaders[1].map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { a, _ in a })
        #expect(putFolded["content-type"] == "application/json")
    }

    // MARK: - AuthMiddleware Caller Cancellation & Latest-Grant Return

    @Test("AuthMiddleware immediately throws CancellationError for a cancelled caller while keeping shared refresh alive for other waiters")
    func authMiddlewareCallerCancellationDoesNotStallOrBreakOtherWaiters() async throws {
        let base = ContinuousClock.now
        let middleware = AuthMiddleware(now: { base.advanced(by: .seconds(95)) })
        let lease = AccountSessionLease(accountID: "acct-cancel", sessionID: UUID(), generation: 1)
        await middleware.installGrant(
            accountID: "acct-cancel",
            lease: lease,
            grant: AccessGrant(token: "stale-tok", expiresIn: 100, now: base)
        )

        let refreshStarted = AsyncStream<Void>.makeStream()
        let allowFinish = AsyncStream<Void>.makeStream()
        let refreshCalls = OSAllocatedUnfairLock<Int>(initialState: 0)

        let handler: TokenRefreshHandler = { _, _ in
            refreshCalls.withLock { $0 += 1 }
            refreshStarted.continuation.yield()
            for await _ in allowFinish.stream { break }
            return AccessGrant(token: "fresh-shared-tok", expiresIn: 600, now: base.advanced(by: .seconds(95)))
        }

        let caller1 = Task {
            try await middleware.validBearer(
                accountID: "acct-cancel",
                expectedLease: lease,
                refreshHandler: handler
            )
        }
        for await _ in refreshStarted.stream { break }

        let caller2 = Task {
            try await middleware.validBearer(
                accountID: "acct-cancel",
                expectedLease: lease,
                refreshHandler: handler
            )
        }
        try await Task.sleep(for: .milliseconds(25))

        // Cancel caller1 while the shared refresh is still suspended.
        let cancelStart = ContinuousClock.now
        caller1.cancel()

        do {
            _ = try await caller1.value
            Issue.record("Expected caller1 to throw CancellationError")
        } catch is CancellationError {
            // Expected immediate cancellation propagation.
        }
        let elapsed = ContinuousClock.now - cancelStart
        #expect(elapsed < .milliseconds(150))

        // Shared refresh remains alive for caller2.
        allowFinish.continuation.yield()
        allowFinish.continuation.finish()

        #expect(try await caller2.value == "fresh-shared-tok")
        #expect(refreshCalls.withLock { $0 } == 1)
    }

    @Test("AuthMiddleware returns newer token installed concurrently via installGrant for the same lease")
    func authMiddlewareReturnsLatestInstalledGrantOnSameLease() async throws {
        let base = ContinuousClock.now
        let middleware = AuthMiddleware(now: { base.advanced(by: .seconds(95)) })
        let lease = AccountSessionLease(accountID: "acct-latest", sessionID: UUID(), generation: 1)
        await middleware.installGrant(
            accountID: "acct-latest",
            lease: lease,
            grant: AccessGrant(token: "stale-tok", expiresIn: 100, now: base)
        )

        let refreshStarted = AsyncStream<Void>.makeStream()
        let allowFinish = AsyncStream<Void>.makeStream()

        let waitingCaller = Task {
            try await middleware.validBearer(
                accountID: "acct-latest",
                expectedLease: lease,
                refreshHandler: { _, _ in
                    refreshStarted.continuation.yield()
                    for await _ in allowFinish.stream { break }
                    return AccessGrant(token: "older-refreshed-tok", expiresIn: 600, now: base.advanced(by: .seconds(95)))
                }
            )
        }

        for await _ in refreshStarted.stream { break }

        // Concurrently install a newer token for the SAME lease while refresh is in flight.
        await middleware.installGrant(
            accountID: "acct-latest",
            lease: lease,
            grant: AccessGrant(token: "newer-installed-tok", expiresIn: 600, now: base.advanced(by: .seconds(95)))
        )

        allowFinish.continuation.yield()
        allowFinish.continuation.finish()

        let returned = try await waitingCaller.value
        #expect(returned == "newer-installed-tok")
    }


    // MARK: - Minimal Pure-Swift DER X.509 v3 Certificate Generator (P-256)

    private static func makeX509CertificateDER(
        subjectCN: String,
        issuerCN: String,
        subjectPublicKey: P256.Signing.PublicKey,
        signingKey: P256.Signing.PrivateKey,
        isCA: Bool,
        sanDNS: String?
    ) throws -> Data {
        // v3 version: [0] EXPLICIT INTEGER 2
        let version = derExplicitTag(0, derInteger(Data([0x02])))
        // Random positive 8-byte serial number (MSB cleared)
        var serialBytes = (0..<8).map { _ in UInt8.random(in: 0...255) }
        serialBytes[0] = (serialBytes[0] & 0x7F) | 0x01
        let serial = derInteger(Data(serialBytes))
        // AlgorithmIdentifier: ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
        let sigAlg = derSequence(derOID([1, 2, 840, 10045, 4, 3, 2]))
        let issuer = derName(commonName: issuerCN)
        // Validity: CA 2020-2035; leaf <= 365 days around current date (Apple TLS policy enforces <= 825 days on leaves).
        let validity: Data
        if isCA {
            validity = derSequence(
                derUTCTime("200101000000Z") + derUTCTime("350101000000Z")
            )
        } else {
            let fmt = DateFormatter()
            fmt.calendar = Calendar(identifier: .gregorian)
            fmt.locale = Locale(identifier: "en_US_POSIX")
            fmt.timeZone = TimeZone(secondsFromGMT: 0)
            fmt.dateFormat = "yyMMddHHmmss'Z'"
            let now = Date()
            let notBefore = fmt.string(from: now.addingTimeInterval(-86_400))
            let notAfter = fmt.string(from: now.addingTimeInterval(365 * 86_400))
            validity = derSequence(derUTCTime(notBefore) + derUTCTime(notAfter))
        }
        let subject = derName(commonName: subjectCN)

        // SubjectPublicKeyInfo for P-256 (uncompressed x963 point: 0x04 || X || Y)
        let spkiPrefix = Data([
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86,
            0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
            0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03,
            0x42, 0x00,
        ])
        let spki = spkiPrefix + subjectPublicKey.x963Representation

        // X.509 v3 Extensions
        var extList = Data()
        // BasicConstraints (OID 2.5.29.19), critical = true
        let bcValue = isCA ? derSequence(Data([0x01, 0x01, 0xFF])) : derSequence(Data())
        extList.append(derExtension(oid: [2, 5, 29, 19], critical: true, value: bcValue))

        // KeyUsage (OID 2.5.29.15), critical = true
        let kuBitString: Data = isCA
            ? Data([0x03, 0x02, 0x01, 0x06]) // keyCertSign (bit 5) + cRLSign (bit 6)
            : Data([0x03, 0x02, 0x07, 0x80]) // digitalSignature (bit 0)
        extList.append(derExtension(oid: [2, 5, 29, 15], critical: true, value: kuBitString))

        if !isCA {
            // ExtendedKeyUsage (OID 2.5.29.37): id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
            let eku = derSequence(derOID([1, 3, 6, 1, 5, 5, 7, 3, 1]))
            extList.append(derExtension(oid: [2, 5, 29, 37], critical: false, value: eku))
        }

        if let sanDNS {
            // SubjectAlternativeName (OID 2.5.29.17): dNSName [2] IMPLICIT IA5String
            let dnsBytes = Data(sanDNS.utf8)
            var dnsEntry = Data([0x82])
            dnsEntry.append(derLength(dnsBytes.count))
            dnsEntry.append(dnsBytes)
            extList.append(derExtension(oid: [2, 5, 29, 17], critical: false, value: derSequence(dnsEntry)))
        }

        let extensions = derExplicitTag(3, derSequence(extList))
        let tbs = derSequence(version + serial + sigAlg + issuer + validity + subject + spki + extensions)

        let signature = try signingKey.signature(for: tbs).derRepresentation
        return derSequence(tbs + sigAlg + derBitString(signature))
    }

    private static func derLength(_ length: Int) -> Data {
        if length < 0x80 {
            return Data([UInt8(length)])
        }
        var bytes: [UInt8] = []
        var rem = length
        while rem > 0 {
            bytes.insert(UInt8(rem & 0xFF), at: 0)
            rem >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }

    private static func derTLV(tag: UInt8, content: Data) -> Data {
        var out = Data([tag])
        out.append(derLength(content.count))
        out.append(content)
        return out
    }

    private static func derSequence(_ content: Data) -> Data {
        derTLV(tag: 0x30, content: content)
    }

    private static func derSet(_ content: Data) -> Data {
        derTLV(tag: 0x31, content: content)
    }

    private static func derInteger(_ bytes: Data) -> Data {
        derTLV(tag: 0x02, content: bytes)
    }

    private static func derBitString(_ content: Data) -> Data {
        derTLV(tag: 0x03, content: Data([0x00]) + content)
    }

    private static func derOctetString(_ content: Data) -> Data {
        derTLV(tag: 0x04, content: content)
    }

    private static func derExplicitTag(_ tagNumber: UInt8, _ content: Data) -> Data {
        derTLV(tag: 0xA0 | tagNumber, content: content)
    }

    private static func derUTCTime(_ ascii: String) -> Data {
        derTLV(tag: 0x17, content: Data(ascii.utf8))
    }

    private static func derUTF8String(_ text: String) -> Data {
        derTLV(tag: 0x0C, content: Data(text.utf8))
    }

    private static func derOID(_ arcs: [UInt64]) -> Data {
        precondition(arcs.count >= 2)
        var body = Data([UInt8(arcs[0] * 40 + arcs[1])])
        for arc in arcs.dropFirst(2) {
            if arc < 0x80 {
                body.append(UInt8(arc))
            } else {
                var encoded: [UInt8] = [UInt8(arc & 0x7F)]
                var remaining = arc >> 7
                while remaining > 0 {
                    encoded.insert(UInt8((remaining & 0x7F) | 0x80), at: 0)
                    remaining >>= 7
                }
                body.append(contentsOf: encoded)
            }
        }
        return derTLV(tag: 0x06, content: body)
    }

    private static func derName(commonName: String) -> Data {
        // RDNSequence -> SET -> SEQUENCE { OID 2.5.4.3 (CN), UTF8String }
        let atv = derSequence(derOID([2, 5, 4, 3]) + derUTF8String(commonName))
        return derSequence(derSet(atv))
    }

    @Test("ServerEnvironment.validateTLSConfiguration rejects corrupt DER CA and corrupt or wrong-password PKCS#12")
    func validateTLSConfigurationStrictness() throws {
        let caKey = P256.Signing.PrivateKey()
        let validCADER = try Self.makeX509CertificateDER(
            subjectCN: "Valid Homelab CA",
            issuerCN: "Valid Homelab CA",
            subjectPublicKey: caKey.publicKey,
            signingKey: caKey,
            isCA: true,
            sanDNS: nil
        )

        // Valid CA with no mTLS passes.
        try ServerEnvironment.validateTLSConfiguration(
            customRootCADER: [validCADER],
            clientCertificatePKCS12: nil,
            clientCertificatePassword: nil
        )

        // Second entry corrupt DER must fail with exact index 1 (no silent drop).
        #expect(throws: TLSConfigurationError.invalidRootCADER(index: 1)) {
            try ServerEnvironment.validateTLSConfiguration(
                customRootCADER: [validCADER, Data([0xDE, 0xAD, 0xBE, 0xEF])],
                clientCertificatePKCS12: nil,
                clientCertificatePassword: nil
            )
        }

        // Empty DER must fail with index 0.
        #expect(throws: TLSConfigurationError.invalidRootCADER(index: 0)) {
            try ServerEnvironment.validateTLSConfiguration(
                customRootCADER: [Data()],
                clientCertificatePKCS12: nil,
                clientCertificatePassword: nil
            )
        }

        // Corrupt PKCS#12 bytes must throw invalidClientCertificatePKCS12.
        do {
            try ServerEnvironment.validateTLSConfiguration(
                customRootCADER: [validCADER],
                clientCertificatePKCS12: Data("not-a-pkcs12-archive".utf8),
                clientCertificatePassword: "secret"
            )
            Issue.record("Expected invalidClientCertificatePKCS12 for corrupt PKCS#12")
        } catch TLSConfigurationError.invalidClientCertificatePKCS12 {
            // expected
        }

        #if os(macOS)
        // Generate a real password-protected PKCS#12 via openssl to test valid vs wrong passphrase.
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-p12-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let keyPath = tempDir.appendingPathComponent("client.key").path
        let certPath = tempDir.appendingPathComponent("client.crt").path
        let p12Path = tempDir.appendingPathComponent("client.p12").path

        let gen = Process()
        gen.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        gen.arguments = [
            "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", keyPath, "-out", certPath, "-days", "1", "-nodes",
            "-subj", "/CN=client.homelab.local",
        ]
        gen.standardOutput = Pipe()
        gen.standardError = Pipe()
        try gen.run()
        gen.waitUntilExit()

        if gen.terminationStatus == 0 {
            let export = Process()
            export.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
            export.arguments = [
                "pkcs12", "-export", "-inkey", keyPath, "-in", certPath,
                "-out", p12Path, "-passout", "pass:correct-pass",
            ]
            export.standardOutput = Pipe()
            export.standardError = Pipe()
            try export.run()
            export.waitUntilExit()

            if export.terminationStatus == 0, let p12Data = try? Data(contentsOf: URL(fileURLWithPath: p12Path)) {
                // Correct passphrase succeeds.
                try ServerEnvironment.validateTLSConfiguration(
                    customRootCADER: [validCADER],
                    clientCertificatePKCS12: p12Data,
                    clientCertificatePassword: "correct-pass"
                )
                // Wrong passphrase throws invalidClientCertificatePKCS12.
                do {
                    try ServerEnvironment.validateTLSConfiguration(
                        customRootCADER: [validCADER],
                        clientCertificatePKCS12: p12Data,
                        clientCertificatePassword: "wrong-password"
                    )
                    Issue.record("Expected invalidClientCertificatePKCS12 for wrong passphrase")
                } catch TLSConfigurationError.invalidClientCertificatePKCS12 {
                    // expected
                }
            }
        }
        #endif
    }

    @Test("DirectHTTPDelegate distinguishes custom-CA trust failure from SPKI pinning failure")
    func customCATrustVsPinningFailureDistinction() throws {
        let caKey = P256.Signing.PrivateKey()
        let otherCAKey = P256.Signing.PrivateKey()
        let leafKey = P256.Signing.PrivateKey()

        let otherCADER = try Self.makeX509CertificateDER(
            subjectCN: "Other Root CA",
            issuerCN: "Other Root CA",
            subjectPublicKey: otherCAKey.publicKey,
            signingKey: otherCAKey,
            isCA: true,
            sanDNS: nil
        )
        let leafDER = try Self.makeX509CertificateDER(
            subjectCN: "vault.homelab.local",
            issuerCN: "Real Root CA",
            subjectPublicKey: leafKey.publicKey,
            signingKey: caKey,
            isCA: false,
            sanDNS: "vault.homelab.local"
        )
        let leafCert = try #require(SecCertificateCreateWithData(nil, leafDER as CFData))

        // 1. Custom CA only (empty pins) + untrusted leaf -> .customCATrustFailed (NOT .pinningFailed).
        do {
            let policy = SecPolicyCreateSSL(true, "vault.homelab.local" as CFString)
            var trustRef: SecTrust?
            #expect(SecTrustCreateWithCertificates([leafCert] as CFArray, policy, &trustRef) == errSecSuccess)
            let trust = try #require(trustRef)
            let outcome = DirectHTTPDelegate.evaluateServerTrustResult(
                trust,
                pinnedSPKISHA256: [],
                customRootCADER: [otherCADER]
            )
            #expect(outcome == .customCATrustFailed)
        }

        // 2. Corrupt DER mixed with valid DER in customRootCADER -> .customCATrustFailed (never silently dropped).
        do {
            let validCADER = try Self.makeX509CertificateDER(
                subjectCN: "Real Root CA",
                issuerCN: "Real Root CA",
                subjectPublicKey: caKey.publicKey,
                signingKey: caKey,
                isCA: true,
                sanDNS: nil
            )
            let policy = SecPolicyCreateSSL(true, "vault.homelab.local" as CFString)
            var trustRef: SecTrust?
            #expect(SecTrustCreateWithCertificates([leafCert] as CFArray, policy, &trustRef) == errSecSuccess)
            let trust = try #require(trustRef)
            let outcome = DirectHTTPDelegate.evaluateServerTrustResult(
                trust,
                pinnedSPKISHA256: [],
                customRootCADER: [validCADER, Data([0x01, 0x02])]
            )
            #expect(outcome == .customCATrustFailed)
        }

        // 3. Explicit pin mismatch -> .pinningFailed.
        do {
            let policy = SecPolicyCreateSSL(true, "vault.homelab.local" as CFString)
            var trustRef: SecTrust?
            #expect(SecTrustCreateWithCertificates([leafCert] as CFArray, policy, &trustRef) == errSecSuccess)
            let trust = try #require(trustRef)
            let outcome = DirectHTTPDelegate.evaluateServerTrustResult(
                trust,
                pinnedSPKISHA256: [Data(repeating: 0xAA, count: 32)],
                customRootCADER: []
            )
            #expect(outcome == .pinningFailed)
        }
    }

    @Test("ServerEnvironment strips Host, Content-Length, Transfer-Encoding, Cookie, Authorization, and Content-Type custom headers")
    func forbiddenCustomHeadersStripped() throws {
        let sanitized = ServerEnvironment.sanitizeCustomHeaders([
            "Host": "evil.example.com",
            "content-length": "9999",
            "Transfer-Encoding": "chunked",
            "Cookie": "session=hijack",
            "Authorization": "Bearer evil",
            "Content-Type": "text/plain",
            "X-Allowed-Proxy": "tailnet-ok",
        ])
        #expect(sanitized == ["X-Allowed-Proxy": "tailnet-ok"])
    }

    @Test("DirectHTTPDelegate extracts Ed25519 SPKI DER and falls back to X.509 DER SPKI extraction")
    func ed25519SPKIExtraction() throws {
        let edKey = Curve25519.Signing.PrivateKey()
        let rawPub = edKey.publicKey.rawRepresentation
        let spki = try #require(DirectHTTPDelegate.spkiDERForEd25519RawPublicKey(rawPub))
        #expect(spki.count == 44)
        // RFC 8410 Ed25519 SubjectPublicKeyInfo prefix (OID 1.3.101.112 = 2B 65 70)
        #expect(Array(spki.prefix(12)) == [0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00])
        #expect(Data(spki.suffix(32)) == rawPub)
        #expect(DirectHTTPDelegate.spkiDERForEd25519RawPublicKey(Data(count: 16)) == nil)

        // Build a minimal DER X.509 v3 certificate carrying that exact Ed25519 SPKI and verify
        // `spkiDER(fromCertificateDER:)` extracts it bit-for-bit.
        let version = Self.derTLV(tag: 0xA0, content: Self.derInteger(Data([0x02])))
        let serial = Self.derInteger(Data([0x01]))
        let sigAlg = Self.derSequence(Self.derOID([1, 3, 101, 112]))
        let name = Self.derName(commonName: "ed25519.homelab.local")
        let validity = Self.derSequence(
            Self.derTLV(tag: 0x17, content: Data("250101000000Z".utf8))
                + Self.derTLV(tag: 0x17, content: Data("350101000000Z".utf8))
        )
        let tbs = Self.derSequence(version + serial + sigAlg + name + validity + name + spki)
        let signature = try edKey.signature(for: tbs)
        let certDER = Self.derSequence(tbs + sigAlg + Self.derBitString(signature))

        let extractedSPKI = try #require(DirectHTTPDelegate.spkiDER(fromCertificateDER: certDER))
        #expect(extractedSPKI == spki)

        if let secCert = SecCertificateCreateWithData(nil, certDER as CFData) {
            let digest = try #require(DirectHTTPDelegate.spkiSHA256(for: secCert))
            #expect(digest == Data(SHA256.hash(data: spki)))
        }
    }

    private static func derExtension(oid: [UInt64], critical: Bool, value: Data) -> Data {
        var content = derOID(oid)
        if critical {
            content.append(Data([0x01, 0x01, 0xFF]))
        }
        content.append(derOctetString(value))
        return derSequence(content)
    }
}
