import Foundation
import Testing
import VaultCoreAPI
import VaultProtocol

@Suite("Phase 0 XPCBinaryCodec Large Container Roundtrip Tests")
struct Phase0XPCBinaryCodecTests {
    @Test("XPCBinaryCodec encodes and decodes a 5,000-item VaultSnapshot cleanly without quadratic CoW slowdown")
    func largeVaultSnapshotRoundTrip() throws {
        let itemCount = 5_000
        let baseTimestamp: Double = 1_750_000_000

        let folders: [FolderSummary] = (0..<25).map { idx in
            FolderSummary(
                id: String(format: "folder-%02d", idx),
                accountID: "acct-phase0",
                name: "Folder \(idx)",
                itemCount: itemCount / 25,
                revisionDate: Date(timeIntervalSince1970: baseTimestamp + Double(idx))
            )
        }

        var summaries: [CipherSummary] = []
        summaries.reserveCapacity(itemCount)
        for idx in 0..<itemCount {
            let domain = "app-\(idx).example.org"
            summaries.append(
                CipherSummary(
                    id: String(format: "cipher-%04d", idx),
                    accountID: "acct-phase0",
                    type: .login,
                    name: "Vault Item \(idx)",
                    subtitle: "user-\(idx)@example.org",
                    folderID: folders[idx % folders.count].id,
                    organizationID: nil,
                    collectionIDs: [],
                    favorite: idx.isMultiple(of: 10),
                    reprompt: 0,
                    hasTOTP: idx.isMultiple(of: 3),
                    hasPasskey: idx.isMultiple(of: 7),
                    hasAttachments: idx.isMultiple(of: 19),
                    domains: [domain],
                    iconDomain: domain,
                    revisionDate: Date(timeIntervalSince1970: baseTimestamp + Double(idx)),
                    creationDate: Date(timeIntervalSince1970: baseTimestamp - Double(idx)),
                    deletedDate: nil,
                    archivedDate: nil,
                    hasPendingChanges: false,
                    pendingIssue: nil
                )
            )
        }

        let snapshot = VaultSnapshot(
            accountID: "acct-phase0",
            summaries: summaries,
            folders: folders,
            organizations: [],
            collections: [],
            pendingOutboxCount: 2,
            outboxIssuesCount: 0,
            archivedCount: 5,
            trashedCount: 1
        )

        let clock = ContinuousClock()
        var encoded = Data()
        var decoded: VaultSnapshot?
        let elapsed = try clock.measure {
            encoded = try XPCBinaryCodec.encode(snapshot)
            decoded = try XPCBinaryCodec.decode(VaultSnapshot.self, from: encoded)
        }

        #expect(!encoded.isEmpty)
        #expect(decoded == snapshot)
        #expect(decoded?.summaries.count == itemCount)
        #expect(decoded?.summaries.first?.id == "cipher-0000")
        #expect(decoded?.summaries[2_500].id == "cipher-2500")
        #expect(decoded?.summaries.last?.id == "cipher-4999")
        #expect(elapsed < .seconds(10))
    }

    @Test("XPCBinaryCodec encodes and decodes a 5,000-entry keyed dictionary deterministically and quickly")
    func largeKeyedDictionaryRoundTrip() throws {
        let entryCount = 5_000
        var largeMap: [String: String] = [:]
        largeMap.reserveCapacity(entryCount)
        for idx in 0..<entryCount {
            largeMap[String(format: "key-%04d", idx)] = "value-\(idx)"
        }

        let clock = ContinuousClock()
        var encodedFirst = Data()
        var encodedSecond = Data()
        var decoded: [String: String] = [:]
        let elapsed = try clock.measure {
            encodedFirst = try XPCBinaryCodec.encode(largeMap)
            encodedSecond = try XPCBinaryCodec.encode(largeMap)
            decoded = try XPCBinaryCodec.decode([String: String].self, from: encodedFirst)
        }

        #expect(encodedFirst == encodedSecond)
        #expect(decoded == largeMap)
        #expect(decoded.count == entryCount)
        #expect(elapsed < .seconds(10))
    }
}
