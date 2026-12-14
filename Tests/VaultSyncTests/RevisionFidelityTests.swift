import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("Revision fidelity")
struct RevisionFidelityTests {
    @Test func everyWireMillisecondIsStable() throws {
        for millisecond in 0..<1000 {
            let token = String(format: "2026-12-15T01:01:01.%03dZ", millisecond)
            let date = try #require(BitwardenJSON.parseISO8601Date(token))
            let fromStorage = Date(timeIntervalSince1970: date.timeIntervalSince1970)
            try #require(BitwardenJSON.formatISO8601Date(date) == token)
            try #require(BitwardenJSON.formatISO8601Date(fromStorage) == token)
        }
    }

    @Test func folderAndMarkerRoundTrips() throws {
        let token = "2026-12-15T02:01:01.9999999+01:00"
        let encrypted = EncString(type: .aesCbc256_HmacSha256_B64, iv: Data(repeating: 1, count: 16),
                                  ciphertext: Data(repeating: 2, count: 16), mac: Data(repeating: 3, count: 32))
        let bytes = try JSONSerialization.data(withJSONObject: ["Id": "f", "Name": encrypted.stringValue, "RevisionDate": token])
        var folder = try BitwardenJSON.decoder().decode(FolderResponse.self, from: bytes)
        folder.id = "local"
        let encoded = try BitwardenJSON.encoder().encode(folder)
        let result = try BitwardenJSON.decoder().decode(FolderResponse.self, from: encoded)
        #expect(result.revision.rawValue == token)
        #expect(SyncEngine.revisionDatesMatch(token, "2026-12-15T01:01:01.99999990Z"))
        #expect(!SyncEngine.revisionDatesMatch(token, "2026-12-15T01:01:02Z"))
        let marker = try BitwardenJSON.decoder().decode(RevisionDateResponse.self, from: Data("1767225600005".utf8))
        #expect(SyncEngine.canonicalRevisionString(from: marker) == "2026-01-01T00:00:00.005Z")
        #expect(try BitwardenJSON.encoder().encode(marker) == Data("1767225600005".utf8))
    }

    @Test func revisionsDoNotShareAMillisecondBucket() throws {
        let first = "2026-12-15T01:01:01.0050001Z"
        let next = "2026-12-15T01:01:01.0050002Z"
        #expect(!SyncEngine.revisionDatesMatch(first, next))
        #expect(!SyncEngine.revisionDatesMatch(first, "2026-12-15T01:01:01.005Z"))
        #expect(SyncEngine.revisionDatesMatch(first, "2026-12-15T02:01:01.005000100+01:00"))
        #expect(SyncEngine.revisionDatesMatch("2026-12-15T01:01:01Z", "2026-12-15T01:01:01.000Z"))
        #expect(!SyncEngine.revisionDatesMatch(nil, nil))
        for json in ["\"\(first)\"", "{\"RevisionDate\":\"\(first)\"}"] {
            let marker = try BitwardenJSON.decoder().decode(RevisionDateResponse.self, from: Data(json.utf8))
            #expect(SyncEngine.canonicalRevisionString(from: marker) == first)
        }
    }
}
