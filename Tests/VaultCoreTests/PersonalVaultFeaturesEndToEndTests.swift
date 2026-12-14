import Foundation
import Testing
@testable import VaultCore
import VaultCoreAPI
import VaultPrimitives

private actor MockHIBPTransport: HIBPHTTPTransport {
    private var requestedPrefixes: [String] = []
    private let responsesByPrefix: [String: String]

    init(responsesByPrefix: [String: String]) {
        self.responsesByPrefix = responsesByPrefix
    }

    var prefixesRequested: [String] {
        requestedPrefixes
    }

    func data(for request: URLRequest) async throws -> (Data, URLResponse) {
        let url = request.url ?? URL(string: "https://api.pwnedpasswords.com/range/00000")!
        let prefix = url.lastPathComponent.uppercased()
        requestedPrefixes.append(prefix)

        let body = responsesByPrefix[prefix] ?? ""
        let response = HTTPURLResponse(
            url: url,
            statusCode: 200,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": "text/plain"]
        )!
        return (Data(body.utf8), response)
    }
}

@Suite("Personal Vault Power Features End-to-End (HIBP, Clone, Passkey Delete)")
struct PersonalVaultFeaturesEndToEndTests {
    @Test("HIBP vault & single-item breach check deduplicates SHA-1 prefixes and enforces reprompt")
    func hibpBreachCheckFlow() async throws {
        let compromisedPassword = "ExposedPassword!2026"
        let safePassword = "UniqueSafePassword#991827"
        let compromisedParts = HIBPBreachChecker.sha1PrefixAndSuffix(for: Data(compromisedPassword.utf8))
        let safeParts = HIBPBreachChecker.sha1PrefixAndSuffix(for: Data(safePassword.utf8))

        let mockTransport = MockHIBPTransport(responsesByPrefix: [
            compromisedParts.prefix: "\(compromisedParts.suffix):4217\r\n00000000000000000000000000000000000:0\r\n",
            safeParts.prefix: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:12\r\n",
        ])
        let hibpChecker = HIBPBreachChecker(transport: mockTransport)

        let harness = try VaultCoreTestHarness(hibpChecker: hibpChecker)
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "hibp@example.com",
            password: "MasterPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let account) = try await harness.container.signIn(LoginRequest(
            serverURL: harness.server.baseURLString,
            email: fixture.email,
            password: fixture.password
        )) else {
            Issue.record("Sign-in failed")
            return
        }

        // Create two logins reusing the same compromised password (one with reprompt=1) + one safe login.
        let exposed1 = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Exposed Site A",
                login: PlaintextLogin(username: "alice", password: compromisedPassword)
            )
        )
        let exposed2 = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Exposed Site B",
                reprompt: 1,
                login: PlaintextLogin(username: "alice-b", password: compromisedPassword)
            )
        )
        let safeItem = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Safe Site",
                login: PlaintextLogin(username: "alice-safe", password: safePassword)
            )
        )

        // Vault-wide check must scan only non-reprompt logins (2 logins, 2 unique prefixes),
        // skip the reprompt == 1 item (`skippedCount == 1`), and find exposed1.
        let report = try await harness.container.checkVaultBreaches(accountID: account.id)
        #expect(report.scannedLoginCount == 2)
        #expect(report.skippedCount == 1)
        #expect(report.checkedUniquePasswords == 2)
        #expect(report.findings.count == 1)
        #expect(report.findings.map(\.cipherID) == [exposed1.id])
        #expect(report.findings[0].exposureCount == 4217)
        #expect(await mockTransport.prefixesRequested.count == 2)

        // Single-item check on safe login returns not breached.
        let safeResult = try await harness.container.checkCipherPasswordBreach(
            accountID: account.id,
            cipherID: safeItem.id,
            repromptPassword: nil
        )
        #expect(!safeResult.isBreached)
        #expect(safeResult.exposureCount == 0)

        // Single-item check on reprompt-protected login rejects missing reprompt password.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.checkCipherPasswordBreach(
                accountID: account.id,
                cipherID: exposed2.id,
                repromptPassword: nil
            )
        }
        let verifiedResult = try await harness.container.checkCipherPasswordBreach(
            accountID: account.id,
            cipherID: exposed2.id,
            repromptPassword: fixture.password
        )
        #expect(verifiedResult.isBreached)
        #expect(verifiedResult.exposureCount == 4217)

        // Regression test: Argon2id combined work factor (iterations * memoryMiB > 4096) fails fast with invalidInput.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.changeKDF(
                accountID: account.id,
                masterPassword: fixture.password,
                newParameters: .argon2id(iterations: 8, memoryMiB: 1024, parallelism: 4)
            )
        }

        // Regression test: updateAccountCredentials clears nullable kdf_memory & kdf_parallelism on Argon2id -> PBKDF2 switch.
        let switchedToArgon = try await harness.database.updateAccountCredentials(
            id: account.id,
            kdfType: KdfType.argon2id.rawValue,
            kdfIterations: 3,
            kdfMemory: 64,
            kdfParallelism: 4,
            encUserKey: "2.stub|ct|mac"
        )
        #expect(switchedToArgon?.kdfMemory == 64)
        let switchedToPBKDF2 = try await harness.database.updateAccountCredentials(
            id: account.id,
            kdfType: KdfType.pbkdf2.rawValue,
            kdfIterations: 600_000,
            kdfMemory: nil,
            kdfParallelism: nil,
            encUserKey: "2.stub2|ct|mac"
        )
        #expect(switchedToPBKDF2?.kdfMemory == nil)
        #expect(switchedToPBKDF2?.kdfParallelism == nil)
    }

    @Test("cloneCipher creates clean personal copy stripping passkeys and passwordHistory, and deletePasskey removes passkey")
    func cloneCipherAndDeletePasskeyFlow() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "clone-passkey@example.com",
            password: "MasterPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let account) = try await harness.container.signIn(LoginRequest(
            serverURL: harness.server.baseURLString,
            email: fixture.email,
            password: fixture.password
        )) else {
            Issue.record("Sign-in failed")
            return
        }

        let passkey1 = PlaintextPasskey(
            credentialID: "cred-pk-1",
            keyType: "public-key",
            keyAlgorithm: "ECDSA",
            keyCurve: "P-256",
            keyValue: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgAAAAAAAAAAAAAAAAAAAAAA==",
            rpID: "example.com",
            rpName: "Example",
            userHandle: "dXNlcg==",
            userName: "alice@example.com",
            userDisplayName: "Alice",
            counter: "0",
            discoverable: "true",
            creationDate: Date()
        )
        let created = try await harness.container.createPlaintextCipher(
            accountID: account.id,
            draft: PlaintextCipher(
                type: .login,
                name: "GitHub",
                favorite: true,
                reprompt: 1,
                login: PlaintextLogin(
                    username: "alice",
                    password: "OriginalPassword!2026",
                    passkeys: [passkey1]
                ),
                passwordHistory: [PlaintextPasswordHistory(password: "OldPassword!1", lastUsedDate: Date())]
            )
        )

        // Clone requires reprompt on reprompt == 1 item.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.cloneCipher(
                accountID: account.id,
                cipherID: created.id,
                repromptPassword: nil
            )
        }

        let cloned = try await harness.container.cloneCipher(
            accountID: account.id,
            cipherID: created.id,
            repromptPassword: fixture.password
        )
        #expect(cloned.id != created.id)
        #expect(cloned.name == "GitHub - Clone")
        #expect(cloned.favorite == false)

        let clonedDetail = try await harness.container.cipherDetail(accountID: account.id, cipherID: cloned.id)
        #expect(clonedDetail.login?.username == "alice")
        #expect(clonedDetail.login?.passkeys.isEmpty == true)
        #expect(clonedDetail.passwordHistoryDates.isEmpty == true)

        // Delete passkey requires reprompt, then cleanly removes passkey from original cipher.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.deletePasskey(
                accountID: account.id,
                cipherID: created.id,
                credentialID: "cred-pk-1",
                repromptPassword: nil
            )
        }
        let afterDelete = try await harness.container.deletePasskey(
            accountID: account.id,
            cipherID: created.id,
            credentialID: "cred-pk-1",
            repromptPassword: fixture.password
        )
        #expect(afterDelete.login?.passkeys.isEmpty == true)

        // Deleting a non-existent passkey throws invalidInput.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.deletePasskey(
                accountID: account.id,
                cipherID: created.id,
                credentialID: "missing-cred",
                repromptPassword: fixture.password
            )
        }
    }
}
