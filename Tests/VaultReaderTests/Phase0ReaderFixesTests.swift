import Foundation
import Testing
import VaultCrypto
import VaultFido2
import VaultProtocol
@testable import VaultReader
import VaultSecurityBridge

@Suite("Phase 0 VaultReader & Snapshot Streaming Fixes Regression Tests")
struct Phase0ReaderFixesTests {
    @Test("AutoFillSnapshotReader.recentLoginCiphers streams multi-page snapshot with bounded Top-K order")
    func streamingRecentLoginCiphersMultiPageTopK() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        let baseTime = Date(timeIntervalSince1970: 1_767_225_600)
        // Insert enough logins with padded blobs to span multiple 64 KiB `.ovsnap` pages.
        let padding = String(repeating: "x", count: 1_500)
        var rows: [AutoFillSnapshotCipher] = []
        rows.reserveCapacity(90)
        for index in 0..<90 {
            let rev = BitwardenJSON.formatISO8601Date(baseTime.addingTimeInterval(TimeInterval(index * 60)))
            rows.append(
                AutoFillSnapshotCipher(
                    id: String(format: "login-%03d", index),
                    accountID: fixture.accountID,
                    type: CipherType.login.rawValue,
                    revisionDate: rev,
                    encName: "2.iv|name-\(index)|mac",
                    encBlob: "{\"pad\":\"\(padding)\"}"
                )
            )
        }
        try await fixture.snapshotBuilder.upsertCiphers(rows, republishNow: false)
        try await fixture.snapshotBuilder.recordUse(of: "login-005")
        try await fixture.snapshotBuilder.recordUse(of: "login-012")

        let derived = try fixture.userKey.deriveScopedKey(info: "OpenVault.AutoFillSnapshot.v1")
        defer { derived.erase() }
        let snapKey = ErasableBuffer(count: 32)
        defer { snapKey.erase() }
        try derived.withLiveCombinedBytes { bytes in
            snapKey.withUnsafeMutableBytes { $0.copyMemory(from: UnsafeRawBufferPointer(rebasing: bytes.prefix(32))) }
        }

        let reader = try await fixture.snapshotStore.openSnapshot(
            accountID: fixture.accountID,
            snapshotKey: snapKey
        )
        defer { reader.close() }

        #expect(reader.pageCount > 1)
        let top6 = try reader.recentLoginCiphers(limit: 6)
        #expect(top6.map(\.id) == [
            "login-012",
            "login-005",
            "login-089",
            "login-088",
            "login-087",
            "login-086",
        ])
    }

    @Test("Streaming searchCandidates and textInsertableItems return exact bounded matches across multiple pages")
    func streamingSearchAndTextInsertAcrossPages() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }
        try await fixture.publishLease()

        let baseTime = Date(timeIntervalSince1970: 1_767_225_600)
        // Seed 70 login items spanning multiple 64 KiB pages plus matching items on both early and late pages.
        let notePad = String(repeating: "A", count: 1_800)
        for index in 0..<70 {
            let isTarget = (index == 2 || index == 35 || index == 68)
            let title = isTarget ? "Needle Service \(String(format: "%02d", index))" : "Filler Account \(String(format: "%02d", index))"
            let encName = try SymmetricCrypto.encrypt(title, using: fixture.userKey)
            let encUser = try SymmetricCrypto.encrypt("user\(index)@example.com", using: fixture.userKey)
            let encPass = try SymmetricCrypto.encrypt("pass-\(index)-\(notePad)", using: fixture.userKey)
            let payload = CipherPayload(
                login: LoginModel(username: encUser, password: encPass, totp: nil, uris: nil, fido2Credentials: nil)
            )
            let row = AutoFillSnapshotCipher(
                id: String(format: "item-%03d", index),
                accountID: fixture.accountID,
                type: CipherType.login.rawValue,
                revisionDate: BitwardenJSON.formatISO8601Date(baseTime.addingTimeInterval(TimeInterval(index))),
                encName: encName.stringValue,
                encBlob: try payload.encodedJSON()
            )
            try await fixture.snapshotBuilder.upsertCiphers([row], republishNow: false)
        }

        // Also insert a card item for textInsertableItems category filtering.
        let encCardName = try SymmetricCrypto.encrypt("Needle Corporate Card", using: fixture.userKey)
        let encBrand = try SymmetricCrypto.encrypt("Visa", using: fixture.userKey)
        let encHolder = try SymmetricCrypto.encrypt("Alice Example", using: fixture.userKey)
        let cardPayload = CipherPayload(
            card: CardModel(
                cardholderName: encHolder,
                brand: encBrand,
                number: nil,
                expMonth: nil,
                expYear: nil,
                code: nil
            )
        )
        try await fixture.snapshotBuilder.upsertCiphers([
            AutoFillSnapshotCipher(
                id: "card-needle",
                accountID: fixture.accountID,
                type: CipherType.card.rawValue,
                revisionDate: BitwardenJSON.formatISO8601Date(baseTime.addingTimeInterval(500)),
                encName: encCardName.stringValue,
                encBlob: try cardPayload.encodedJSON()
            ),
        ], republishNow: true)

        _ = try await fixture.reader.unlockWithBiometrics(reason: "Test streaming search")

        let searchHits = try await fixture.reader.searchCandidates(query: "needle", limit: 2)
        #expect(searchHits.count == 2)
        #expect(searchHits.map(\.title) == ["Needle Service 02", "Needle Service 35"])

        let allSearchHits = try await fixture.reader.searchCandidates(query: "needle", limit: 10)
        #expect(allSearchHits.map(\.title) == [
            "Needle Service 02",
            "Needle Service 35",
            "Needle Service 68",
        ])

        let textCards = try await fixture.reader.textInsertableItems(
            query: "needle",
            category: .card,
            limit: 5
        )
        #expect(textCards.count == 1)
        #expect(textCards[0].cipherID == "card-needle")
        #expect(textCards[0].subtitle == "Visa · Alice Example")

        let boundedTextLogins = try await fixture.reader.textInsertableItems(
            query: "needle",
            category: .login,
            limit: 2
        )
        #expect(boundedTextLogins.map(\.title) == ["Needle Service 02", "Needle Service 35"])
    }

    @Test("Staged passkey repeated assertion reads and advances eventInbox signCount monotonically")
    func stagedPasskeyRepeatedAssertionAdvancesSignCount() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }
        try await fixture.publishLease()

        _ = try await fixture.reader.unlockWithBiometrics(reason: "Test staged passkey signCount")

        let clientDataHash = Data(repeating: 0x3C, count: 32)
        let registered = try await fixture.reader.registerPasskey(
            rpID: "staged.example.com",
            rpName: "Staged RP",
            userName: "alice@staged.example.com",
            userHandle: Data("alice-handle".utf8),
            userDisplayName: "Alice",
            clientDataHash: clientDataHash
        )

        // Seed a non-zero pending signCount for this staged registration so WebAuthn Level 3
        // counter advancement (N -> N+1) is exercised across consecutive assertions before drain.
        let stagedID = registered.stagedEntryID.uuidString.lowercased()
        try await fixture.eventInbox.append(
            .passkeySignCount(
                StagedPasskeySignCount(
                    accountID: fixture.accountID,
                    cipherID: stagedID,
                    credentialID: registered.credentialID,
                    signCount: 4
                )
            ),
            keyring: fixture.keyring
        )

        let first = try await fixture.reader.assertPasskey(
            recordIdentifier: nil,
            rpID: "staged.example.com",
            credentialID: registered.credentialID,
            clientDataHash: clientDataHash,
            userVerified: true
        )
        #expect(first.nextSignCount == 5)
        #expect(Self.readAuthenticatorDataSignCount(first.authenticatorData) == 5)

        let pendingAfterFirst = await fixture.eventInbox.pendingSignCount(
            accountID: fixture.accountID,
            cipherID: stagedID,
            credentialID: registered.credentialID,
            keyring: fixture.keyring
        )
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

        let pendingAfterSecond = await fixture.eventInbox.pendingSignCount(
            accountID: fixture.accountID,
            cipherID: stagedID,
            credentialID: registered.credentialID,
            keyring: fixture.keyring
        )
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
