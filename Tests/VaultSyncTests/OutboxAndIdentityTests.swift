import Foundation
import Testing
import VaultPrimitives
import VaultAutoFillEngine
@testable import VaultCore

@Suite("Incremental AutoFill Publishing")
struct OutboxAndIdentityTests {
    @Test("Incremental AutoFill identity publishing diffs only changed cipher and excludes trashed/archived/unreadable org items")
    func incrementalAutoFillIdentityDiffing() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let now = Date(timeIntervalSince1970: 1_767_225_600)
        let passkey = try harness.makeValidPasskey(
            rpID: "alpha.example.com",
            userName: "alice@alpha.example.com"
        )
        let activeCipher1 = try await harness.makeEncryptedLoginCipher(
            id: "c-1",
            name: "Alpha",
            username: "alice@alpha.example.com",
            password: "pw-1",
            totp: "JBSWY3DPEHPK3PXP",
            uris: ["https://alpha.example.com/signin"],
            passkeys: [passkey],
            revisionDate: now
        )
        let activeCipher2 = try await harness.makeEncryptedLoginCipher(
            id: "c-2",
            name: "Beta",
            username: "bob@beta.example.com",
            password: "pw-2",
            uris: ["https://beta.example.com"],
            revisionDate: now
        )
        let trashedCipher = try await harness.makeEncryptedLoginCipher(
            id: "c-trashed",
            name: "Trashed",
            uris: ["https://trashed.example.com"],
            revisionDate: now,
            deletedDate: now
        )
        let archivedCipher = try await harness.makeEncryptedLoginCipher(
            id: "c-archived",
            name: "Archived",
            uris: ["https://archived.example.com"],
            revisionDate: now,
            archivedDate: now
        )
        let missingOrgKey = try SymmetricCryptoKey.random()
        defer { missingOrgKey.erase() }
        let missingKeyOrgCipher = try await harness.makeEncryptedLoginCipher(
            id: "c-missing-org",
            name: "Locked Org Item",
            uris: ["https://secret-org.example.com"],
            organizationID: "org-missing-key",
            revisionDate: now,
            usingKey: missingOrgKey
        )

        let profile = ProfileResponse(
            id: harness.accountID,
            email: "alice@example.com",
            key: harness.protectedUserKey
        )

        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(
                profile: profile,
                ciphers: [activeCipher1, activeCipher2, trashedCipher, archivedCipher, missingKeyOrgCipher]
            )
        }

        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)

        let initialEvents = await harness.publisher.events
        #expect(initialEvents.count == 1)
        if case .replaceAll(let initialList) = initialEvents[0] {
            #expect(initialList.count == 4)
            #expect(initialList.filter { $0.kind == .password }.count == 2)
            #expect(initialList.filter { $0.kind == .oneTimeCode }.count == 1)
            #expect(initialList.filter { $0.kind == .passkey }.count == 1)
            #expect(!initialList.contains { $0.serviceIdentifier.contains("trashed") })
            #expect(!initialList.contains { $0.serviceIdentifier.contains("archived") })
            #expect(!initialList.contains { $0.serviceIdentifier.contains("secret-org") })

            for identity in initialList {
                let decodedCipherID = CredentialRecordIdentifier.decode(
                    identity.recordIdentifier,
                    expectedAccountID: harness.accountID,
                    expectedKind: identity.kind,
                    expectedServiceIdentifier: identity.serviceIdentifier,
                    expectedUser: identity.user
                )
                #expect(decodedCipherID == "c-1" || decodedCipherID == "c-2")
            }
        } else {
            Issue.record("Expected initial sync to call replaceAll")
        }

        await harness.publisher.resetEvents()

        let updatedCipher2 = try await harness.makeEncryptedLoginCipher(
            id: "c-2",
            name: "Beta",
            username: "bob.new@beta.example.com",
            password: "pw-2-updated",
            uris: ["https://beta.example.com"],
            revisionDate: now.addingTimeInterval(30)
        )
        let updatedCipher2Row = CipherRow(
            id: "c-2",
            accountID: harness.accountID,
            type: CipherType.login.rawValue,
            revisionDate: BitwardenJSON.formatISO8601Date(updatedCipher2.revisionDate),
            creationDate: BitwardenJSON.formatISO8601Date(now),
            encName: updatedCipher2.name.stringValue,
            encBlob: try CipherPayload(from: updatedCipher2).encodedJSON()
        )
        try await harness.database.upsertCiphers([updatedCipher2Row])

        let genBefore = await harness.engine.identityWriteGeneration(for: harness.accountID)
        await harness.engine.publishIncrementalDiff(
            accountID: harness.accountID,
            changedCipherIDs: ["c-2"]
        )
        let genAfter = await harness.engine.identityWriteGeneration(for: harness.accountID)
        #expect(genAfter > genBefore)

        let editEvents = await harness.publisher.events
        #expect(editEvents.count == 1)
        if case .applyIncremental(let added, let removed) = editEvents[0] {
            #expect(added.count == 1)
            #expect(added[0].user == "bob.new@beta.example.com")
            #expect(added[0].serviceIdentifier == "beta.example.com")
            #expect(removed.count == 1)
            #expect(removed[0].user == "bob@beta.example.com")
            #expect(removed[0].serviceIdentifier == "beta.example.com")
        } else {
            Issue.record("Expected publishIncrementalDiff to call applyIncremental, not replaceAll")
        }

        await harness.publisher.resetEvents()

        let addedCipher3 = try await harness.makeEncryptedLoginCipher(
            id: "c-3",
            name: "Gamma",
            username: "carol@gamma.example.com",
            password: "pw-3",
            uris: ["https://gamma.example.com"],
            revisionDate: now.addingTimeInterval(60)
        )
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: profile, ciphers: [activeCipher1, updatedCipher2, addedCipher3])
        }
        _ = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease,
            forceFullSync: true
        )

        let syncDiffEvents = await harness.publisher.events
        #expect(syncDiffEvents.count == 1)
        if case .applyIncremental(let added, let removed) = syncDiffEvents[0] {
            #expect(removed.isEmpty)
            #expect(added.count == 1)
            #expect(added[0].serviceIdentifier == "gamma.example.com")
            #expect(added[0].user == "carol@gamma.example.com")
        } else {
            Issue.record("Expected subsequent sync to call applyIncremental with only the new cipher, not replaceAll")
        }

        #expect(await harness.publisher.currentStore.count == 5)

        await harness.publisher.resetEvents()
        try await harness.database.setCipherVisibility(
            id: "c-2",
            accountID: harness.accountID,
            deletedDate: BitwardenJSON.formatISO8601Date(now.addingTimeInterval(90)),
            archivedDate: nil
        )
        await harness.engine.publishIncrementalDiff(
            accountID: harness.accountID,
            changedCipherIDs: ["c-2"]
        )
        let trashEvents = await harness.publisher.events
        #expect(trashEvents.count == 1)
        if case .applyIncremental(let added, let removed) = trashEvents[0] {
            #expect(added.isEmpty)
            #expect(removed.count == 1)
            #expect(removed[0].serviceIdentifier == "beta.example.com")
        } else {
            Issue.record("Expected trashing a cipher to call applyIncremental with removal only")
        }
        #expect(await harness.publisher.currentStore.count == 4)
    }

    @Test("Identity publishing preserves full URLs for .exact, .startsWith, and non-default-port .host URIs")
    func identityPublishingPreservesURLsForStrictURIMatchTypes() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let now = Date(timeIntervalSince1970: 1_767_225_600)
        let cipher = try await harness.makeEncryptedLoginCipher(
            id: "c-uri-modes",
            name: "Strict URI Modes",
            username: "alice@example.com",
            password: "pw-strict",
            uriEntries: [
                PlaintextUri(uri: "https://Portal.Example.COM/admin", match: .exact),
                PlaintextUri(uri: "https://apps.example.com/v2/billing", match: .startsWith),
                PlaintextUri(uri: "https://svc.example.com:8443/api", match: .host),
                PlaintextUri(uri: "https://plain.example.com/login", match: .host),
                PlaintextUri(uri: "https://normal.example.com/signin", match: .domain),
                PlaintextUri(uri: "https://never.example.com/secret", match: .never),
            ],
            revisionDate: now
        )
        let profile = ProfileResponse(
            id: harness.accountID,
            email: "alice@example.com",
            key: harness.protectedUserKey
        )
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: profile, ciphers: [cipher])
        }

        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)

        let published = await harness.engine.publishedIdentities(for: harness.accountID)
        let identifiers = Set(published.map(\.serviceIdentifier))
        #expect(identifiers == [
            "https://portal.example.com/admin",
            "https://apps.example.com/v2/billing",
            "https://svc.example.com:8443",
            "https://plain.example.com",
            "normal.example.com",
        ])

        for identity in published {
            let decoded = CredentialRecordIdentifier.decode(
                identity.recordIdentifier,
                expectedAccountID: harness.accountID,
                expectedKind: identity.kind,
                expectedServiceIdentifier: identity.serviceIdentifier,
                expectedUser: identity.user
            )
            #expect(decoded == "c-uri-modes")
        }

        let leakedEnc = "2.AAAAAAAAAAAAAAAAAAAAAA==|BBBBBBBBBBBBBBBBBBBBBB==|CCCCCCCCCCCCCCCCCCCCCC=="
        let storageErr = SyncError.storage(.stepFailed("bad \(leakedEnc)"))
        #expect(storageErr.errorDescription?.contains(leakedEnc) == false)
        #expect(storageErr.errorDescription?.contains("<redacted>") == true)
    }
}
