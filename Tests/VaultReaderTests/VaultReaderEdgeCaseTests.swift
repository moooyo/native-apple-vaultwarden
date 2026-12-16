import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("VaultReader & SQLite DisplayIndex Edge-Case Regression Tests")
struct Phase0ReaderFixesTests {
    @Test("Search and textInsertableItems return exact bounded matches across 70+ items")
    func searchAndTextInsertAcrossItems() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        let baseTime = Date(timeIntervalSince1970: 1_767_225_600)
        let notePad = String(repeating: "A", count: 1_800)
        for index in 0..<70 {
            let isTarget = (index == 2 || index == 35 || index == 68)
            let title = isTarget ? "Needle Service \(String(format: "%02d", index))" : "Filler Account \(String(format: "%02d", index))"
            let encName = try SymmetricCrypto.encrypt(title, using: fixture.userKey)
            let encUser = try SymmetricCrypto.encrypt("user\(index)@example.com", using: fixture.userKey)
            let encPass = try SymmetricCrypto.encrypt("pass-\(index)-\(notePad)", using: fixture.userKey)
            let row = CipherResponse(
                id: String(format: "item-%03d", index),
                type: .login,
                name: encName,
                login: LoginModel(username: encUser, password: encPass),
                revisionDate: baseTime.addingTimeInterval(TimeInterval(index))
            )
            try await fixture.builder.upsertCiphers([row], republishNow: false)
        }

        let encCardName = try SymmetricCrypto.encrypt("Needle Corporate Card", using: fixture.userKey)
        let encBrand = try SymmetricCrypto.encrypt("Visa", using: fixture.userKey)
        let encHolder = try SymmetricCrypto.encrypt("Alice Example", using: fixture.userKey)
        try await fixture.builder.upsertCiphers([
            CipherResponse(
                id: "card-needle",
                type: .card,
                name: encCardName,
                card: CardModel(cardholderName: encHolder, brand: encBrand),
                revisionDate: baseTime.addingTimeInterval(500)
            ),
        ], republishNow: true)

        _ = try await fixture.reader.unlockWithBiometrics(reason: "Test search")

        let searchHits = try await fixture.reader.searchCandidates(query: "needle", limit: 2)
        #expect(searchHits.count == 2)
        #expect(searchHits.map(\.title) == ["Needle Service 02", "Needle Service 35"])

        let allSearchHits = try await fixture.reader.searchCandidates(query: "needle", limit: 10)
        #expect(allSearchHits.map(\.title) == ["Needle Service 02", "Needle Service 35", "Needle Service 68"])

        let textCards = try await fixture.reader.textInsertableItems(query: "needle", category: .card, limit: 5)
        #expect(textCards.count == 1)
        #expect(textCards[0].cipherID == "card-needle")
        #expect(textCards[0].subtitle == "Visa · Alice Example")

        let boundedTextLogins = try await fixture.reader.textInsertableItems(query: "needle", category: .login, limit: 2)
        #expect(boundedTextLogins.map(\.title) == ["Needle Service 02", "Needle Service 35"])
    }

    @Test("Offline registered passkey repeated assertion reads and advances signCount monotonically")
    func stagedPasskeyRepeatedAssertionAdvancesSignCount() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        _ = try await fixture.reader.unlockWithBiometrics(reason: "Test offline passkey signCount")

        let clientDataHash = Data(repeating: 0x3C, count: 32)
        let registered = try await fixture.reader.registerPasskey(
            rpID: "staged.example.com",
            rpName: "Staged RP",
            userName: "alice@staged.example.com",
            userHandle: Data("alice-handle".utf8),
            userDisplayName: "Alice",
            clientDataHash: clientDataHash
        )

        let offlineCipherID = "offline-\(registered.stagedEntryID.uuidString.lowercased())"
        try await fixture.eventStore.append(
            .passkeySignCount(
                StagedPasskeySignCount(
                    accountID: fixture.accountID,
                    cipherID: offlineCipherID,
                    credentialID: registered.credentialID,
                    signCount: 4
                )
            )
        )
        await fixture.reader.handleMemoryWarning()

        let first = try await fixture.reader.assertPasskey(
            recordIdentifier: nil,
            rpID: "staged.example.com",
            credentialID: registered.credentialID,
            clientDataHash: clientDataHash,
            userVerified: true
        )
        #expect(first.nextSignCount == 5)
        #expect(Self.readAuthenticatorDataSignCount(first.authenticatorData) == 5)

        let scKey = AutoFillInboxSnapshot.signCountKey(cipherID: offlineCipherID, credentialID: registered.credentialID)
        let pendingAfterFirst = try await fixture.eventStore.inspectPendingSnapshot(accountID: fixture.accountID, keyring: fixture.keyring).passkeySignCounts[scKey]
        #expect(pendingAfterFirst == 5)

        let second = try await fixture.reader.assertPasskey(
            recordIdentifier: nil,
            rpID: "staged.example.com",
            credentialID: registered.credentialID,
            clientDataHash: clientDataHash,
            userVerified: true
        )
        #expect(second.nextSignCount == 6)
        #expect(Self.readAuthenticatorDataSignCount(second.authenticatorData) == 6)

        let pendingAfterSecond = try await fixture.eventStore.inspectPendingSnapshot(accountID: fixture.accountID, keyring: fixture.keyring).passkeySignCounts[scKey]
        #expect(pendingAfterSecond == 6)
    }

    private static func readAuthenticatorDataSignCount(_ authenticatorData: Data) -> UInt32 {
        guard authenticatorData.count >= 37 else { return 0 }
        let b0 = UInt32(authenticatorData[33]) << 24
        let b1 = UInt32(authenticatorData[34]) << 16
        let b2 = UInt32(authenticatorData[35]) << 8
        let b3 = UInt32(authenticatorData[36])
        return b0 | b1 | b2 | b3
    }
}
