import Foundation
import SQLCipher
import VaultStore

private func withEncryptedDatabase<T>(
    at databasePath: String,
    passphrase: Data,
    mode: Int32 = SQLITE_OPEN_READONLY,
    _ body: (OpaquePointer) -> T?
) -> T? {
    var db: OpaquePointer?
    guard sqlite3_open_v2(databasePath, &db, mode | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let db else {
        if let db { sqlite3_close(db) }
        return nil
    }
    defer { sqlite3_close(db) }

    let keyResult = passphrase.withUnsafeBytes { bytes in
        sqlite3_key(db, bytes.baseAddress, Int32(bytes.count))
    }
    guard keyResult == SQLITE_OK else { return nil }
    return body(db)
}

func encryptedScalarInt(at databasePath: String, passphrase: Data, sql: String) -> Int32? {
    withEncryptedDatabase(at: databasePath, passphrase: passphrase) { db in
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK,
              let statement else { return nil }
        defer { sqlite3_finalize(statement) }
        guard sqlite3_step(statement) == SQLITE_ROW else { return nil }
        return sqlite3_column_int(statement, 0)
    }
}

func makeRow(id: String, account: String = "acct1", name: String, revision: String) -> CipherRow {
    CipherRow(
        id: id,
        accountID: account,
        type: 1,
        favorite: false,
        revisionDate: revision,
        creationDate: "2026-06-01T00:00:00Z",
        encName: "2.\(name)Enc",
        encBlob: "2.\(name)Blob"
    )
}

func runAllTests() async -> Int {
    var r = TestRunner()

    r.expect(VaultStoreError.notFound, VaultStoreError.notFound, "error equatable smoke")

    // A fresh temp-file DB path; clean up at the end.
    let dbURL = FileManager.default.temporaryDirectory
        .appendingPathComponent("vaultstore-test-\(UUID().uuidString).sqlite")
    let passphrase = Data((0..<32).map { UInt8($0) })
    let plaintextSentinel = "vaultstore-account-\(UUID().uuidString)@example.com"

    defer {
        // Remove the db and WAL/SHM sidecars.
        for suffix in ["", "-wal", "-shm"] {
            try? FileManager.default.removeItem(
                at: dbURL.deletingPathExtension()
                    .appendingPathExtension("sqlite\(suffix.isEmpty ? "" : suffix)"))
        }
        try? FileManager.default.removeItem(at: dbURL)
        try? FileManager.default.removeItem(at: URL(fileURLWithPath: dbURL.path + "-wal"))
        try? FileManager.default.removeItem(at: URL(fileURLWithPath: dbURL.path + "-shm"))
    }

    do {
        let store = try VaultStore(databaseURL: dbURL, passphrase: passphrase)

        // Parent account row — children FK-reference account(id) ON DELETE CASCADE.
        let account = AccountRow(
            id: "acct1",
            email: plaintextSentinel,
            serverURL: "https://vault.example.com/team",
            kdfType: 0,
            kdfIters: 600000,
            revisionDate: "2026-06-09T00:00:00Z",
            securityStamp: "stamp",
            encUserKey: "2.user-key",
            encPrivateKey: "2.private-key"
        )
        try await store.upsertAccounts([account])
        r.expect(try await store.account(id: "acct1"), account,
                 "account lookup returns the complete row")
        r.expectTrue(try await store.account(id: "missing-account") == nil,
                     "account lookup returns nil for a missing id")
        try await store.upsertAccounts([
            AccountRow(id: "acct1", securityStamp: "new-stamp")
        ])
        let partiallyUpdatedAccount = try await store.account(id: "acct1")
        r.expect(partiallyUpdatedAccount?.serverURL, account.serverURL,
                 "partial account upsert preserves server URL")
        r.expect(partiallyUpdatedAccount?.kdfIters, account.kdfIters,
                 "partial account upsert preserves KDF metadata")
        r.expect(partiallyUpdatedAccount?.encUserKey, account.encUserKey,
                 "partial account upsert preserves protected user key")
        r.expect(partiallyUpdatedAccount?.securityStamp, "new-stamp",
                 "partial account upsert updates supplied fields")

        let secondConnection = try VaultStore(databaseURL: dbURL, passphrase: passphrase)
        let initialGeneration = try await secondConnection.sendCacheGeneration(accountID: account.id)
        r.expect(try await store.completeCachedSends(accountID: account.id)?.count, nil, "an account row is not a Send snapshot")
        try await store.cacheSends([], accountID: account.id, update: .partialListing)
        r.expect(try await secondConnection.cacheSends([], accountID: account.id, update: .completeListing, ifUnchangedSince: initialGeneration), nil,
                 "another connection cannot certify an outdated snapshot")
        r.expect(try await secondConnection.completeCachedSends(accountID: account.id)?.count, nil, "a conflicted refresh leaves completeness unknown")
        try await store.cacheSends([], accountID: account.id, update: .completeListing)
        r.expect(try await secondConnection.completeCachedSends(accountID: account.id)?.count, 0, "a complete empty snapshot survives reopening the store")
        let beforeLogout = try await secondConnection.sendCacheGeneration(accountID: account.id)
        r.expect(try await store.completeCachedSends(accountID: account.id, ifUnchangedSince: initialGeneration)?.count, nil,
                 "a read that predates the current generation cannot consume a new complete listing")
        r.expect(try await store.completeCachedSends(accountID: account.id, ifUnchangedSince: beforeLogout)?.count, 0,
                 "offline reads accept the current authorized generation")
        try await store.clearSendCache(accountID: account.id)
        r.expect(try await secondConnection.cacheSends([], accountID: account.id, update: .completeListing, ifUnchangedSince: beforeLogout), nil,
                 "logout invalidates in-flight Send snapshots across connections")
        r.expect(try await store.completeCachedSends(accountID: account.id)?.count, nil, "logout resets the Send cache to unknown, not empty")
        try await store.clearSendCache(accountID: "unregistered-send-account")
        r.expect(try await store.account(id: "unregistered-send-account")?.id, nil, "denial before the first snapshot does not create an account")

        // --- Ciphers: upsert + read back equal ---
        let a = makeRow(id: "c1", name: "Alpha", revision: "2026-06-10T00:00:00Z")
        let b = makeRow(id: "c2", name: "Bravo", revision: "2026-06-11T00:00:00Z")
        try await store.upsertCiphers([a, b])

        try await store.recordUse(of: "c2", accountID: "acct1", context: "password|example.com")
        try await store.recordUse(of: "c1", accountID: "acct1")
        try await store.recordUse(of: "c2", accountID: "acct1")
        try await store.recordUse(of: "missing", accountID: "acct1")
        r.expect(try await store.recentItemIDs(accountID: "acct1", limit: 8), ["c2", "c1"],
                 "recent items reflect actual use and merge multiple contexts")
        r.expect(try await store.recentCredentialUses(accountID: "acct1").map(\.cipherID), ["c2"],
                 "reading an item does not fabricate AutoFill usage")
        r.expect(try await store.recentItemIDs(accountID: "different", limit: 8), [],
                 "usage never crosses accounts")

        r.expect(encryptedScalarInt(at: dbURL.path, passphrase: passphrase, sql: """
        SELECT count(*) FROM pragma_table_info('cipher') WHERE name='search_text';
        """), 0, "fresh schema has no search column after writing ciphers")

        // SQLCipher must keep the stored account email out of on-disk artifacts.
        let sentinelBytes = Data(plaintextSentinel.utf8)
        for (url, label) in [
            (dbURL, "database"),
            (URL(fileURLWithPath: dbURL.path + "-wal"), "WAL"),
            (URL(fileURLWithPath: dbURL.path + "-shm"), "SHM"),
        ] {
            r.expectTrue(FileManager.default.fileExists(atPath: url.path),
                         "\(label) exists for encryption inspection")
            if let bytes = try? Data(contentsOf: url) {
                r.expectTrue(bytes.range(of: sentinelBytes) == nil,
                             "unique account email absent from \(label)")
            } else {
                r.expectTrue(false, "read \(label) for encryption inspection")
            }
        }

        let all = try await store.allCiphers(accountID: "acct1")
        r.expect(all.count, 2, "upsert two ciphers -> two rows")
        // Ordered by revision_date DESC -> b (newer) first.
        r.expect(all.first?.id, "c2", "allCiphers ordered by revision DESC")

        let fetchedA = try await store.cipher(id: "c1", accountID: "acct1")
        r.expectTrue(fetchedA != nil, "cipher(id:) finds c1")
        r.expect(fetchedA, a, "cipher(id:) round-trips equal")

        r.expectTrue((try await store.cipher(id: "nope", accountID: "acct1")) == nil,
                     "cipher(id:accountID:) missing -> nil")

        // --- Update (upsert same id) ---
        let aUpdated = makeRow(id: "c1", name: "AlphaV2", revision: "2026-06-12T00:00:00Z")
        try await store.upsertCiphers([aUpdated])
        let countAfterUpdate = try await store.allCiphers(accountID: "acct1").count
        r.expect(countAfterUpdate, 2, "upsert same id updates not inserts")
        let reFetched = try await store.cipher(id: "c1", accountID: "acct1")
        r.expect(reFetched?.encName, "2.AlphaV2Enc", "upsert overwrites enc_name")
        r.expect(reFetched?.revisionDate, "2026-06-12T00:00:00Z", "upsert overwrites revision")

        // Account scoping.
        let otherAccount = try await store.allCiphers(accountID: "other")
        r.expect(otherAccount.count, 0, "allCiphers scoped by account")

        // Identical server UUIDs can occur on cloned Vaultwarden instances. Composite
        // entity keys must preserve both rows and scope children/deletes to their account.
        try await store.upsertAccounts([AccountRow(id: "acct2", email: "two@example.com")])
        let sharedA = makeRow(id: "shared-id", account: "acct1", name: "SharedA",
                              revision: "2026-06-12T00:00:00Z")
        let sharedB = makeRow(id: "shared-id", account: "acct2", name: "SharedB",
                              revision: "2026-06-13T00:00:00Z")
        try await store.upsertCiphers([sharedA, sharedB])
        r.expect((try await store.cipher(id: "shared-id", accountID: "acct1"))?.encName,
                 sharedA.encName, "composite cipher key preserves account A")
        r.expect((try await store.cipher(id: "shared-id", accountID: "acct2"))?.encName,
                 sharedB.encName, "composite cipher key preserves account B")
        try await store.upsertCipherURIs([
            CipherURIRow(id: "shared-uri", accountID: "acct1", cipherID: "shared-id",
                         encURI: "2.AccountAURI"),
            CipherURIRow(id: "shared-uri", accountID: "acct2", cipherID: "shared-id",
                         encURI: "2.AccountBURI"),
        ])
        r.expect((try await store.cipherURIs(
            cipherID: "shared-id", accountID: "acct1"
        )).first?.encURI, "2.AccountAURI", "composite child key preserves account A")
        r.expect((try await store.cipherURIs(
            cipherID: "shared-id", accountID: "acct2"
        )).first?.encURI, "2.AccountBURI", "composite child key preserves account B")
        let sharedFolderA = FolderRow(
            id: "shared-folder", accountID: "acct1", encName: "2.FolderA",
            revisionDate: "2026-06-12T00:00:00Z"
        )
        let sharedFolderB = FolderRow(
            id: "shared-folder", accountID: "acct2", encName: "2.FolderB",
            revisionDate: "2026-06-13T00:00:00Z"
        )
        try await store.upsertFolders([sharedFolderA, sharedFolderB])
        r.expect((try await store.folder(id: "shared-folder", accountID: "acct1"))?.encName,
                 "2.FolderA", "composite folder key preserves account A")
        r.expect((try await store.folder(id: "shared-folder", accountID: "acct2"))?.encName,
                 "2.FolderB", "composite folder key preserves account B")
        try await store.deleteCipher(id: "shared-id", accountID: "acct1")
        r.expectTrue(try await store.cipher(id: "shared-id", accountID: "acct1") == nil,
                     "account A delete removes only its cipher")
        r.expectTrue(try await store.cipher(id: "shared-id", accountID: "acct2") != nil,
                     "account A delete cannot remove account B cipher")
        r.expect(try await store.cipherURIs(
            cipherID: "shared-id", accountID: "acct1"
        ).count, 0, "account A child cascades within its composite parent")
        r.expect(try await store.cipherURIs(
            cipherID: "shared-id", accountID: "acct2"
        ).count, 1, "account B child survives account A cascade")
        try await store.deleteCipher(id: "shared-id", accountID: "acct2")
        try await store.deleteFolder(id: "shared-folder", accountID: "acct1")
        r.expectTrue(try await store.folder(
            id: "shared-folder", accountID: "acct2"
        ) != nil, "folder delete is account scoped")
        try await store.deleteFolder(id: "shared-folder", accountID: "acct2")

        // --- Delete ---
        try await store.deleteCipher(id: "c2", accountID: "acct1")
        r.expect(try await store.allCiphers(accountID: "acct1").count, 1, "deleteCipher removes row")
        do {
            try await store.deleteCipher(id: "c2", accountID: "acct1")
            r.expectTrue(false, "deleting missing cipher should throw")
        } catch let e as VaultStoreError {
            r.expect(e, .notFound, "deleteCipher missing -> notFound")
        }

        // --- Folders ---
        let f1 = FolderRow(id: "f1", accountID: "acct1", encName: "2.WorkEnc",
                           revisionDate: "2026-06-05T00:00:00Z")
        try await store.upsertFolders([f1])
        let folders = try await store.allFolders(accountID: "acct1")
        r.expect(folders.count, 1, "upsert one folder")
        r.expect(folders.first, f1, "folder round-trips equal")
        // Update folder.
        let f1v2 = FolderRow(id: "f1", accountID: "acct1", encName: "2.PersonalEnc",
                             revisionDate: "2026-06-06T00:00:00Z")
        try await store.upsertFolders([f1v2])
        r.expect((try await store.allFolders(accountID: "acct1")).first?.encName, "2.PersonalEnc",
                 "upsert folder updates")

        // --- Sync state round-trip ---
        r.expectTrue((try await store.syncState(accountID: "acct1")) == nil, "syncState absent -> nil")
        let ss = SyncStateRow(accountID: "acct1", lastAccountRevision: "2026-06-12T00:00:00Z",
                              lastFullSyncAt: "2026-06-12T01:00:00Z")
        try await store.setSyncState(ss)
        r.expect(try await store.syncState(accountID: "acct1"), ss, "syncState round-trips")
        // Update.
        let ss2 = SyncStateRow(accountID: "acct1", lastAccountRevision: "2026-06-13T00:00:00Z",
                               lastFullSyncAt: "2026-06-13T01:00:00Z")
        try await store.setSyncState(ss2)
        r.expect((try await store.syncState(accountID: "acct1"))?.lastAccountRevision,
                 "2026-06-13T00:00:00Z", "setSyncState upserts")

        // --- Outbox enqueue/read/clear ---
        let id1 = try await store.enqueueOutbox(OutboxDraft(
            accountID: "acct1", opType: "update", entityType: "cipher", entityID: "c1",
            payloadJSON: "{\"a\":1}", lastKnownRevisionDate: "2026-06-12T00:00:00Z"))
        let id2 = try await store.enqueueOutbox(OutboxDraft(
            accountID: "acct1", opType: "create", entityType: "folder", entityID: "f9",
            payloadJSON: "{\"b\":2}"))
        try await store.upsertAccounts([AccountRow(id: "acct2", email: "two@example.com")])
        let id3 = try await store.enqueueOutbox(OutboxDraft(
            accountID: "acct2", opType: "delete", entityType: "cipher", entityID: "other-c",
            payloadJSON: "{}"))
        r.expectTrue(id2 > id1, "outbox ids autoincrement")
        r.expectTrue(id3 > id2, "outbox ids continue across accounts")

        let outbox = try await store.outbox()
        r.expect(outbox.count, 3, "outbox has pending ops across accounts")
        r.expect(outbox.first?.id, id1, "outbox ordered by id ASC")
        r.expect(outbox.first?.accountID, "acct1", "outbox account id round-trips")
        r.expect(outbox.first?.entityID, "c1", "outbox first op entity")
        r.expect(outbox.first?.payloadJSON, "{\"a\":1}", "outbox payload round-trips")
        r.expectTrue(outbox[1].lastKnownRevisionDate == nil, "outbox null revision round-trips")
        r.expect(try await store.outbox(accountID: "acct1").count, 2,
                 "account-scoped outbox returns only account 1")
        r.expect(try await store.outbox(accountID: "acct2").count, 1,
                 "account-scoped outbox returns only account 2")
        do {
            try await store.clearOutbox(id: id3, accountID: "acct1")
            r.expectTrue(false, "wrong account must not clear another account's row")
        } catch let e as VaultStoreError {
            r.expect(e, .notFound, "wrong-account clear is rejected")
        }
        r.expect(try await store.outbox(accountID: "acct2").count, 1,
                 "wrong-account clear leaves row queued")
        try await store.clearOutbox(id: id3, accountID: "acct2")

        try await store.clearOutbox(id: id1)
        let outboxAfter = try await store.outbox()
        r.expect(outboxAfter.count, 1, "clearOutbox removes one")
        r.expect(outboxAfter.first?.id, id2, "remaining outbox op")
        do {
            try await store.clearOutbox(id: 99999)
            r.expectTrue(false, "clearing missing outbox should throw")
        } catch let e as VaultStoreError {
            r.expect(e, .notFound, "clearOutbox missing -> notFound")
        }

        // --- ON DELETE CASCADE: account + cipher + cipher_uri; delete cipher -> uri gone ---
        let parent = makeRow(id: "cascade1", name: "Cascade", revision: "2026-06-14T00:00:00Z")
        try await store.upsertCiphers([parent])
        try await store.upsertCipherURIs([
            CipherURIRow(id: "u1", accountID: "acct1", cipherID: "cascade1",
                         encURI: "2.uriEnc", matchType: 0),
            CipherURIRow(id: "u2", accountID: "acct1", cipherID: "cascade1",
                         encURI: "2.uri2Enc", matchType: nil),
        ])
        r.expect((try await store.cipherURIs(cipherID: "cascade1", accountID: "acct1")).count, 2,
                 "cipher_uri rows inserted")
        r.expect((try await store.cipherURIs(cipherID: "cascade1", accountID: "acct1")).first?.matchType, 0,
                 "cipher_uri matchType round-trips")
        r.expectTrue((try await store.cipherURIs(cipherID: "cascade1", accountID: "acct1"))[1].matchType == nil,
                     "cipher_uri null matchType round-trips")

        try await store.deleteCipher(id: "cascade1", accountID: "acct1")
        r.expect((try await store.cipherURIs(cipherID: "cascade1", accountID: "acct1")).count, 0,
                 "ON DELETE CASCADE: cipher_uri removed with parent cipher")
    } catch {
        r.expectTrue(false, "VaultStore session threw: \(error)")
    }

    // sqlite3_key installs a candidate key lazily. VaultStore forces a sqlite_master
    // page read during init so a wrong key is rejected immediately on reopen.
    do {
        _ = try VaultStore(databaseURL: dbURL, passphrase: Data(repeating: 0xA5, count: 32))
        r.expectTrue(false, "reopen DB with wrong key should fail")
    } catch let error as VaultStoreError {
        if case .keyValidationFailed = error {
            r.expectTrue(true, "reopen DB with wrong key fails validation")
        } else {
            r.expectTrue(false, "wrong key returned unexpected error: \(error)")
        }
    } catch {
        r.expectTrue(false, "wrong key returned non-VaultStoreError: \(error)")
    }

    // --- Persistence: reopen the same file, rows survive ---
    do {
        let store2 = try VaultStore(databaseURL: dbURL, passphrase: passphrase)
        let persisted = try await store2.allCiphers(accountID: "acct1")
        r.expect(persisted.count, 1, "reopen DB -> cipher persists")
        r.expect(persisted.first?.id, "c1", "persisted cipher is c1")
        r.expect(persisted.first?.encName, "2.AlphaV2Enc", "persisted cipher keeps updated enc_name")
        let ss = try await store2.syncState(accountID: "acct1")
        r.expect(ss?.lastAccountRevision, "2026-06-13T00:00:00Z", "reopen -> sync_state persists")
        let outbox = try await store2.outbox()
        r.expect(outbox.count, 1, "reopen -> outbox persists")
    } catch {
        r.expectTrue(false, "VaultStore reopen threw: \(error)")
    }

    await checkOutboxRecovery(&r)
    await checkLocalVaultSessionPersistence(&r)
    return r.summary()
}

let failures = await runAllTests()
if failures != 0 { exit(1) }
