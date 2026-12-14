import Foundation
import Testing
@testable import VaultCore
import VaultCoreAPI
import VaultPrimitives

@Suite("Personal Vault Power Features End-to-End (KDF, Clone, Passkey Delete)")
struct PersonalVaultFeaturesEndToEndTests {
    @Test("Argon2id combined work factor guard and Argon2id -> PBKDF2 credential switch")
    func kdfValidationAndCredentialSwitch() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "kdf@example.com",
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
