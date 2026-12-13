import Foundation
import Testing
import VaultCrypto
import VaultKeyring
import VaultProtocol
@testable import VaultReader
import VaultSecurityBridge

@Suite("Phase 3 Strictly Streaming VaultReader 2,500-Item Snapshot Tests")
struct Phase3StreamingReaderMemoryTests {
    @Test("2,500-item multi-page .ovsnap streams bounded Top-K searchCandidates and textInsertableItems via forEachCipherPage")
    func streamingBoundedTopKAcross2500Items() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-stream-2500")
        defer { Task { await fixture.cleanup() } }
        try await fixture.publishLease()

        let baseTime = Date(timeIntervalSince1970: 1_767_225_600)

        // Reuse pre-encrypted filler username/password ciphertexts so building 2,500 authentic
        // encrypted records remains fast while still producing realistic multi-page `.ovsnap` sizes.
        let fillerUser = try SymmetricCrypto.encrypt("filler@example.com", using: fixture.userKey)
        let fillerPass = try SymmetricCrypto.encrypt(
            "filler-secret-\(String(repeating: "p", count: 120))",
            using: fixture.userKey
        )
        let fillerBlob = try CipherPayload(
            login: LoginModel(username: fillerUser, password: fillerPass, totp: nil, uris: nil, fido2Credentials: nil)
        ).encodedJSON()
        let fillerName = try SymmetricCrypto.encrypt("Ordinary Filler Account", using: fixture.userKey).stringValue

        let targetLoginIndices: Set<Int> = [5, 620, 1_240, 1_880, 2_490]
        var rows: [AutoFillSnapshotCipher] = []
        rows.reserveCapacity(2_500)

        for index in 0..<2_495 {
            let id = String(format: "login-%04d", index)
            let rev = BitwardenJSON.formatISO8601Date(baseTime.addingTimeInterval(TimeInterval(index)))
            if targetLoginIndices.contains(index) {
                let title = String(format: "Zircon Service %04d", index)
                let encName = try SymmetricCrypto.encrypt(title, using: fixture.userKey)
                let encUser = try SymmetricCrypto.encrypt("zircon\(index)@example.org", using: fixture.userKey)
                let payload = CipherPayload(
                    login: LoginModel(username: encUser, password: fillerPass, totp: nil, uris: nil, fido2Credentials: nil)
                )
                rows.append(
                    AutoFillSnapshotCipher(
                        id: id,
                        accountID: fixture.accountID,
                        type: CipherType.login.rawValue,
                        revisionDate: rev,
                        encName: encName.stringValue,
                        encBlob: try payload.encodedJSON()
                    )
                )
            } else {
                rows.append(
                    AutoFillSnapshotCipher(
                        id: id,
                        accountID: fixture.accountID,
                        type: CipherType.login.rawValue,
                        revisionDate: rev,
                        encName: fillerName,
                        encBlob: fillerBlob
                    )
                )
            }
        }

        // Add 5 card items (3 matching "Zircon") to reach exactly 2,500 active items.
        let cardConfigs: [(id: String, title: String, brand: String, holder: String)] = [
            ("card-0001", "Zircon Card Alpha", "Visa", "Alice Alpha"),
            ("card-0002", "Zircon Card Beta", "Mastercard", "Alice Beta"),
            ("card-0003", "Zircon Card Gamma", "Amex", "Alice Gamma"),
            ("card-0004", "Ordinary Debit One", "Visa", "Bob One"),
            ("card-0005", "Ordinary Debit Two", "Visa", "Bob Two"),
        ]
        for (offset, card) in cardConfigs.enumerated() {
            let encCardName = try SymmetricCrypto.encrypt(card.title, using: fixture.userKey)
            let encBrand = try SymmetricCrypto.encrypt(card.brand, using: fixture.userKey)
            let encHolder = try SymmetricCrypto.encrypt(card.holder, using: fixture.userKey)
            let cardBlob = try CipherPayload(
                card: CardModel(
                    cardholderName: encHolder,
                    brand: encBrand,
                    number: nil,
                    expMonth: nil,
                    expYear: nil,
                    code: nil
                )
            ).encodedJSON()
            rows.append(
                AutoFillSnapshotCipher(
                    id: card.id,
                    accountID: fixture.accountID,
                    type: CipherType.card.rawValue,
                    revisionDate: BitwardenJSON.formatISO8601Date(baseTime.addingTimeInterval(TimeInterval(3_000 + offset))),
                    encName: encCardName.stringValue,
                    encBlob: cardBlob
                )
            )
        }

        #expect(rows.count == 2_500)
        try await fixture.snapshotBuilder.upsertCiphers(rows, republishNow: true)

        // Promote a late-page target login via hot `recents.ovrec` so it ranks #1 without rewriting `.ovsnap`.
        let derived = try fixture.userKey.deriveScopedKey(info: VaultKeyring.autoFillSnapshotHKDFInfo)
        defer { derived.erase() }
        let snapKey = ErasableBuffer(count: 32)
        defer { snapKey.erase() }
        try derived.withLiveCombinedBytes { bytes in
            snapKey.withUnsafeMutableBytes { $0.copyMemory(from: UnsafeRawBufferPointer(rebasing: bytes.prefix(32))) }
        }
        try await fixture.snapshotStore.publishRecents(
            accountID: fixture.accountID,
            recentCipherIDs: ["login-2490"],
            snapshotKey: snapKey
        )

        // Verify direct paged streaming properties on `AutoFillSnapshotReader` (no full-vault materializer).
        let rawReader = try await fixture.snapshotStore.openSnapshot(
            accountID: fixture.accountID,
            snapshotKey: snapKey
        )
        defer { rawReader.close() }
        #expect(rawReader.cipherCount == 2_500)
        #expect(rawReader.pageCount >= 10)

        var visitedPages = 0
        var streamedCount = 0
        try rawReader.forEachCipherPage { pageCiphers in
            visitedPages += 1
            streamedCount += pageCiphers.count
            return true
        }
        #expect(visitedPages == rawReader.pageCount)
        #expect(streamedCount == 2_500)

        // Early termination in `forEachCipherPage` stops after page 1.
        var earlyStopPages = 0
        try rawReader.forEachCipherPage { _ in
            earlyStopPages += 1
            return false
        }
        #expect(earlyStopPages == 1)

        // Unlock `VaultReader` and verify bounded Top-K streaming `searchCandidates` and `textInsertableItems`.
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Test 2,500-item streaming reader")

        let top3Search = try await fixture.reader.searchCandidates(query: "zircon", limit: 3)
        #expect(top3Search.count == 3)
        #expect(top3Search.map(\.title) == [
            "Zircon Service 2490",
            "Zircon Service 0005",
            "Zircon Service 0620",
        ])
        #expect(top3Search[0].recentlyUsed == true)

        let allZirconSearch = try await fixture.reader.searchCandidates(query: "zircon", limit: 10)
        #expect(allZirconSearch.map(\.title) == [
            "Zircon Service 2490",
            "Zircon Service 0005",
            "Zircon Service 0620",
            "Zircon Service 1240",
            "Zircon Service 1880",
        ])

        let top3TextLogins = try await fixture.reader.textInsertableItems(
            query: "zircon",
            category: .login,
            limit: 3
        )
        #expect(top3TextLogins.map(\.title) == [
            "Zircon Service 2490",
            "Zircon Service 0005",
            "Zircon Service 0620",
        ])

        let top2TextCards = try await fixture.reader.textInsertableItems(
            query: "zircon",
            category: .card,
            limit: 2
        )
        #expect(top2TextCards.map(\.title) == [
            "Zircon Card Alpha",
            "Zircon Card Beta",
        ])
        #expect(top2TextCards[0].subtitle == "Visa · Alice Alpha")

        let top4TextAll = try await fixture.reader.textInsertableItems(
            query: "zircon",
            category: nil,
            limit: 4
        )
        #expect(top4TextAll.map(\.title) == [
            "Zircon Service 2490",
            "Zircon Card Alpha",
            "Zircon Card Beta",
            "Zircon Card Gamma",
        ])

        let unboundedQueryBoundedLimit = try await fixture.reader.textInsertableItems(
            query: "",
            category: nil,
            limit: 20
        )
        #expect(unboundedQueryBoundedLimit.count == 20)
        #expect(unboundedQueryBoundedLimit[0].cipherID == "login-2490")
    }
}
