import Foundation
import Testing
@testable import VaultCore
import VaultAutoFillEngine
import VaultPrimitives

private struct DeterministicRNG {
    private var state: UInt64

    init(seed: UInt64) {
        self.state = seed == 0 ? 0x9E37_79B9_7F4A_7C15 : seed
    }

    mutating func nextUInt64() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }

    mutating func nextInt(upperBound: Int) -> Int {
        guard upperBound > 1 else { return 0 }
        return Int(nextUInt64() % UInt64(upperBound))
    }
}

/// Deterministic byte & string mutator for seed-reproducible parser fuzzing.
private struct FuzzMutator {
    var rng: DeterministicRNG

    init(seed: UInt64) {
        self.rng = DeterministicRNG(seed: seed)
    }

    mutating func mutateBytes(_ corpus: [Data], maxLength: Int = 512) -> Data {
        var data = corpus[rng.nextInt(upperBound: corpus.count)]
        let mutationCount = 1 + rng.nextInt(upperBound: 4)
        for _ in 0..<mutationCount {
            switch rng.nextInt(upperBound: 7) {
            case 0 where !data.isEmpty:
                // Flip a random bit.
                let idx = rng.nextInt(upperBound: data.count)
                data[idx] ^= UInt8(1 << rng.nextInt(upperBound: 8))
            case 1 where !data.isEmpty:
                // Overwrite a byte with boundary values (0x00, 0x7F, 0x80, 0xFF).
                let boundaries: [UInt8] = [0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF]
                data[rng.nextInt(upperBound: data.count)] = boundaries[rng.nextInt(upperBound: boundaries.count)]
            case 2 where data.count < maxLength:
                // Insert random byte chunk.
                let count = 1 + rng.nextInt(upperBound: min(16, maxLength - data.count))
                let insertPos = rng.nextInt(upperBound: data.count + 1)
                var chunk = Data(capacity: count)
                for _ in 0..<count {
                    chunk.append(UInt8(truncatingIfNeeded: rng.nextUInt64()))
                }
                data.insert(contentsOf: chunk, at: insertPos)
            case 3 where !data.isEmpty:
                // Truncate at random offset.
                let newCount = rng.nextInt(upperBound: data.count)
                data = data.prefix(newCount)
            case 4 where data.count >= 4:
                // Splice in 0xFFFFFFFF length-prefix bomb.
                let pos = rng.nextInt(upperBound: data.count - 3)
                data[pos] = 0xFF
                data[pos + 1] = 0xFF
                data[pos + 2] = 0xFF
                data[pos + 3] = 0xFF
            case 5 where !data.isEmpty && data.count * 2 <= maxLength:
                // Repeat data (nesting / repetition stress).
                data.append(data)
            default:
                // Completely random byte sequence.
                let len = rng.nextInt(upperBound: min(128, maxLength))
                var fresh = Data(capacity: len)
                for _ in 0..<len {
                    fresh.append(UInt8(truncatingIfNeeded: rng.nextUInt64()))
                }
                data = fresh
            }
        }
        return data
    }

    mutating func mutateString(_ corpus: [String], alphabet: [Character], maxLength: Int = 256) -> String {
        var chars = Array(corpus[rng.nextInt(upperBound: corpus.count)])
        let mutations = 1 + rng.nextInt(upperBound: 4)
        for _ in 0..<mutations {
            switch rng.nextInt(upperBound: 5) {
            case 0 where !chars.isEmpty:
                chars.remove(at: rng.nextInt(upperBound: chars.count))
            case 1 where chars.count < maxLength:
                let c = alphabet[rng.nextInt(upperBound: alphabet.count)]
                chars.insert(c, at: rng.nextInt(upperBound: chars.count + 1))
            case 2 where !chars.isEmpty:
                let c = alphabet[rng.nextInt(upperBound: alphabet.count)]
                chars[rng.nextInt(upperBound: chars.count)] = c
            case 3 where !chars.isEmpty:
                chars = Array(chars.prefix(rng.nextInt(upperBound: chars.count + 1)))
            default:
                let len = rng.nextInt(upperBound: min(64, maxLength))
                chars = (0..<len).map { _ in alphabet[rng.nextInt(upperBound: alphabet.count)] }
            }
        }
        return String(chars)
    }
}

@Suite("Step 4: Protocol & Binary Parser Fuzzing")
struct ProtocolParserFuzzTests {

    @Test("Fuzz EncString(parsing:) across 1,500 mutated ciphertexts and edge cases")
    func fuzzEncStringParser() {
        var mutator = FuzzMutator(seed: 0xF001_0001)
        let corpus = [
            "2.AAAAAAAAAAAAAAAAAAAAAA==|BBBBBBBBBBBBBBBBBBBBBB==|CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
            "0.AAAAAAAAAAAAAAAAAAAAAA==|BBBBBBBBBBBBBBBBBBBBBB==",
            "4.AAAA",
            "6.AAAA",
            "99.bad|format|extra|pipes",
            "",
            ".",
            "2.",
            "2.||",
            "-1.a|b",
        ]
        let alphabet = Array("0123456789.|=+/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_ \0\n")

        for _ in 0..<1_500 {
            let input = mutator.mutateString(corpus, alphabet: alphabet, maxLength: 300)
            if let parsed = try? EncString(parsing: input) {
                // Round-trip invariant: any successfully parsed EncString MUST re-parse identically.
                let reparsed = try? EncString(parsing: parsed.stringValue)
                #expect(reparsed == parsed)
            }
        }
    }

    @Test("Fuzz SSHAgentProtocol wire frames, SSHUserAuthRequest, authorized public keys, and private key PEMs")
    func fuzzSSHAgentAndKeyParsers() {
        var mutator = FuzzMutator(seed: 0xF004_0004)
        let validSign = Data([SSHAgentMessageType.signRequest, 0, 0, 0, 4, 1, 2, 3, 4, 0, 0, 0, 4, 5, 6, 7, 8, 0, 0, 0, 0])
        let validBind = Data([SSHAgentMessageType.extensionRequest, 0, 0, 0, 24])
            + Data("session-bind@openssh.com".utf8)
            + Data([0, 0, 0, 2, 1, 2, 0, 0, 0, 2, 3, 4, 0, 0, 0, 2, 5, 6, 0])
        let corpus: [Data] = [
            Data(),
            Data([SSHAgentMessageType.requestIdentities]),
            validSign,
            validBind,
            Data([0xFF, 0xFF, 0xFF, 0xFF]),
            Data([0x00, 0x00, 0x00, 0x00]),
            Data([SSHAgentMessageType.signRequest, 0x7F, 0xFF, 0xFF, 0xFF]),
        ]

        for _ in 0..<1_200 {
            let payload = mutator.mutateBytes(corpus, maxLength: 512)
            if payload.count >= 4 {
                _ = try? SSHAgentProtocol.decodeFrameHeader(Data(payload.prefix(4)))
            }
            _ = try? SSHAgentProtocol.decodeRequestPayload(payload)
            _ = try? SSHAgentProtocol.decodeResponsePayload(payload)
            _ = try? SSHUserAuthRequest.parse(from: payload)
        }

        let pemCorpus = [
            "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI user@host",
            "ecdsa-sha2-nistp256 AAAA user@host",
            "ssh-rsa AAAA",
            "",
        ]
        let pemAlphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=- \n:@.")
        for _ in 0..<600 {
            let text = mutator.mutateString(pemCorpus, alphabet: pemAlphabet, maxLength: 256)
            _ = try? SSHKeyEncoding.parseAuthorizedPublicKey(text)
            _ = try? SSHSigningKey.parse(privateKeyPEM: text)
        }
    }

    @Test("Fuzz FIDO2 CBOR, COSEKey, and AuthenticatorData parsers across 1,500 mutated binary inputs")
    func fuzzFido2CBORAndAuthenticatorData() {
        var mutator = FuzzMutator(seed: 0xF006_0006)
        let corpus: [Data] = [
            Data(),
            Data([0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]) + Data(repeating: 0x11, count: 32),
            Data(repeating: 0x9F, count: 80), // Indefinite-length array nesting bomb
            Data(repeating: 0x81, count: 80), // Deeply nested array bomb
            Data([0x9B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]), // Huge 64-bit array count
            Data(repeating: 0xAA, count: 37), // Minimal authenticatorData length (32 rpIdHash + 1 flags + 4 signCount)
            Data(repeating: 0xFF, count: 80), // AuthenticatorData with AT + ED flags set
        ]

        for _ in 0..<1_500 {
            let input = mutator.mutateBytes(corpus, maxLength: 512)
            _ = try? CBOR.decode(input, strictCanonical: false)
            _ = try? CBOR.decode(input, strictCanonical: true)
            _ = try? COSEKey.decode(input, strictCanonical: false)
            _ = try? AuthenticatorData.parse(input, strictCanonical: false)
        }
    }

    @Test("Fuzz TOTP, Base32, ApplePasswordRules, CipherPayload JSON, and ISO8601 date parsers")
    func fuzzTextAndProtocolParsers() {
        var mutator = FuzzMutator(seed: 0xF007_0007)
        let corpus = [
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=6&period=30&algorithm=SHA1",
            "steam://JBSWY3DPEHPK3PXP",
            "JBSWY3DPEHPK3PXP",
            "minlength: 12; maxlength: 64; required: upper; required: lower; required: digit; max-consecutive: 2;",
            #"{"login":{"username":"2.a|b|c","uris":[{"uri":"2.a|b|c","match":0}]}}"#,
            "2026-12-14T12:34:56.7891234Z",
            "",
        ]
        let alphabet = Array("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:/?=&%{}[]\"',;:-._+ \0\n")

        for _ in 0..<1_200 {
            let input = mutator.mutateString(corpus, alphabet: alphabet, maxLength: 300)
            _ = try? TOTP.parse(input)
            _ = try? Base32.decode(input)
            _ = ApplePasswordRules.parse(input)
            _ = try? CipherPayload.decode(from: input)
            _ = BitwardenJSON.parseISO8601Date(input)
        }
    }

    @Test("Fuzz single-file .ovsnap v4 binary files: mutated/corrupt files always fail closed without crashing")
    func fuzzAutoFillSnapshotV4BinaryFiles() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-ovsnap-fuzz-\(UUID().uuidString.lowercased())")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let keychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "fuzz.group", service: "fuzz.ovsnap"),
            itemStore: InMemoryKeychainItemStore(),
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        let store = AutoFillSnapshotStore(directoryURL: tempDir)
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: "acct-fuzz", userKey: userKey)

        let buildInput = AutoFillSnapshotBuildInput(
            accountID: "acct-fuzz",
            recentCipherIDs: ["c-1"],
            ciphers: [
                AutoFillSnapshotCipher(
                    id: "c-1",
                    type: CipherType.login.rawValue,
                    revisionDate: "2026-12-14T00:00:00Z",
                    encName: try SymmetricCrypto.encrypt("Fuzz Login", using: userKey).stringValue
                ),
            ]
        )

        try await store.publish(buildInput, keyring: keyring)

        let snapPath = AutoFillSnapshotStore.snapshotURL(in: tempDir, accountID: "acct-fuzz")
        let validSnapBytes = try Data(contentsOf: snapPath)

        var mutator = FuzzMutator(seed: 0xF008_0008)

        // Mutate the on-disk `OVS1` file 100 times (header + sealed index + random mutations): MUST fail closed cleanly.
        for i in 0..<100 {
            var corrupted = validSnapBytes
            if i < 64 && i < corrupted.count {
                corrupted[i] ^= 0x01
            } else {
                corrupted = mutator.mutateBytes([validSnapBytes, Data("OVS1".utf8)], maxLength: validSnapBytes.count + 64)
            }
            if corrupted == validSnapBytes { continue }
            try corrupted.write(to: snapPath, options: .atomic)
            await #expect(throws: (any Error).self) {
                let reader = try await store.openSnapshot(accountID: "acct-fuzz", keyring: keyring)
                defer { Task { await reader.close() } }
                guard let blob = try await reader.loadCipher(id: "c-1"),
                      let rec = blob.toRecordInput(accountID: "acct-fuzz") else {
                    throw SecurityBridgeError.invalidHandoffEnvelope
                }
                _ = try await keyring.decryptDetail(accountID: "acct-fuzz", record: rec)
            }
        }
    }
}
