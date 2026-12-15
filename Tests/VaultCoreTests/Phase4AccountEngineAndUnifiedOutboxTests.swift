import Foundation
import Testing
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("Per-Account AccountEngine Isolation & Online-First Sends")
struct Phase4AccountEngineAndUnifiedOutboxTests {
    private func signInAccount(
        in harness: VaultCoreTestHarness,
        email: String,
        password: String
    ) async throws -> AccountInfo {
        let fixture = try harness.server.addAccount(
            email: email,
            password: password,
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let outcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        )
        guard case .authenticated(let info) = outcome else {
            throw VaultCoreError.invalidInput("Expected authenticated signIn outcome")
        }
        _ = try await harness.container.sync(accountID: info.id, forceFullSync: true)
        return info
    }

    @Test("Account A occupying its AccountEngine & VaultMutationCoordinator never stalls Account B unlock, search, or detail reads")
    func accountAHeavyWorkNeverBlocksAccountB() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let acctA = try await signInAccount(
            in: harness,
            email: "alice-engine@example.com",
            password: "AliceEnginePassword!2026"
        )
        let acctB = try await signInAccount(
            in: harness,
            email: "bob-engine@example.com",
            password: "BobEnginePassword!2026"
        )

        let createdB = try await harness.container.createCipher(
            accountID: acctB.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Bob Production Login",
                login: PlaintextLogin(
                    username: "bob@prod.example",
                    password: "BobProdPassword!1",
                    uris: [PlaintextUri(uri: "https://prod.example", match: .domain)]
                )
            )
        )

        let engineA = harness.container.accountEngine(for: acctA.id)
        let engineB = harness.container.accountEngine(for: acctB.id)
        #expect(engineA !== engineB)
        #expect(engineA.mutationCoordinator !== engineB.mutationCoordinator)
        #expect(engineA.projectionRefresher !== engineB.projectionRefresher)

        _ = await harness.container.lock(accountID: acctB.id)

        actor AsyncGate {
            private var enteredContinuation: CheckedContinuation<Void, Never>?
            private var releaseContinuation: CheckedContinuation<Void, Never>?
            private var hasEntered = false
            private var isReleased = false

            func markEnteredAndWaitForRelease() async {
                hasEntered = true
                enteredContinuation?.resume()
                enteredContinuation = nil
                guard !isReleased else { return }
                await withCheckedContinuation { cont in
                    releaseContinuation = cont
                }
            }

            func waitUntilEntered() async {
                if hasEntered { return }
                await withCheckedContinuation { cont in
                    enteredContinuation = cont
                }
            }

            func release() {
                isReleased = true
                releaseContinuation?.resume()
                releaseContinuation = nil
            }
        }

        let gate = AsyncGate()
        let stalledAccountATask = Task<Void, Never> {
            await engineA.runNonThrowing { _ in
                _ = try? await engineA.mutationCoordinator.run {
                    await gate.markEnteredAndWaitForRelease()
                }
            }
        }
        await gate.waitUntilEntered()

        let unlockedB = try await harness.container.unlockWithMasterPassword(
            accountID: acctB.id,
            password: "BobEnginePassword!2026"
        )
        #expect(unlockedB.isUnlocked == true)

        let overviewB = try await harness.container.vaultOverview(accountID: acctB.id)
        #expect(overviewB.totalActiveCount == 1)

        let searchB = try await harness.container.querySummaries(
            accountID: acctB.id,
            request: SummaryQueryRequest(scope: .active, searchQuery: "Production")
        )
        #expect(searchB.items.map(\.id) == [createdB.id])

        let detailB = try await harness.container.cipherDetail(
            accountID: acctB.id,
            cipherID: createdB.id
        )
        #expect(detailB.name == "Bob Production Login")

        await gate.release()
        await stalledAccountATask.value
    }

    @Test("Text Sends are online-only: offline calls fail closed; online CRUD preserves password and updates cache")
    func onlineOnlySendMutationsAndCacheRefresh() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let account = try await signInAccount(
            in: harness,
            email: "outbox-send@example.com",
            password: "OutboxSendPassword!2026"
        )

        harness.server.setOffline(true)
        await #expect(throws: VaultCoreError.offline) {
            _ = try await harness.container.createSend(
                accountID: account.id,
                draft: SendDraftInput(
                    type: .text,
                    name: "Offline Send",
                    text: "Secret text",
                    deletionDate: Date().addingTimeInterval(3600)
                ),
                fileURL: nil
            )
        }

        harness.server.setOffline(false)
        let created = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Online Send v1",
                text: "Hello v1",
                deletionDate: Date().addingTimeInterval(7200),
                password: "SendPass!1"
            ),
            fileURL: nil
        )
        #expect(created.publicationState == .published)
        #expect(created.hasPassword == true)
        #expect(created.hasConfirmedShareLink == true)

        let updated = try await harness.container.updateSend(
            accountID: account.id,
            sendID: created.id,
            draft: SendDraftInput(
                type: .text,
                name: "Online Send v2",
                text: "Hello v2",
                deletionDate: Date().addingTimeInterval(7200)
            )
        )
        #expect(updated.name == "Online Send v2")
        #expect(try await harness.container.revealSendSecret(accountID: account.id, sendID: created.id, field: .text) == "Hello v2")
        #expect(updated.hasPassword == true)

        let noPass = try await harness.container.removeSendPassword(accountID: account.id, sendID: created.id)
        #expect(noPass.hasPassword == false)

        // Cached ciphertext serves JIT detail/reveal while lease is active (even if server goes offline).
        _ = try await harness.container.listSendSummaries(accountID: account.id)
        harness.server.setOffline(true)
        let cachedDetail = try await harness.container.sendDetail(accountID: account.id, sendID: created.id)
        #expect(cachedDetail.textLength == "Hello v2".count)
        let cachedText = try await harness.container.revealSendSecret(accountID: account.id, sendID: created.id, field: .text)
        #expect(cachedText == "Hello v2")

        // Locking purges the lease-fenced ciphertext cache; after re-unlock while still offline,
        // reveal must miss cache and fail with .offline instead of serving stale pre-lock cache.
        _ = await harness.container.lock(accountID: account.id)
        await #expect(throws: VaultCoreError.locked) {
            _ = try await harness.container.revealSendSecret(accountID: account.id, sendID: created.id, field: .text)
        }
        _ = try await harness.container.unlockWithMasterPassword(accountID: account.id, password: "OutboxSendPassword!2026")
        await #expect(throws: VaultCoreError.offline) {
            _ = try await harness.container.revealSendSecret(accountID: account.id, sendID: created.id, field: .text)
        }
        harness.server.setOffline(false)

        try await harness.container.deleteSend(accountID: account.id, sendID: created.id)
        #expect(try await harness.container.listSendSummaries(accountID: account.id).isEmpty)
    }
}
