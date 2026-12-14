import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("Passkey Receipts, Send CAS & Utility Triggers")
struct OutboxPasskeyAndUtilityTests {
    @Test("Passkey import receipts record and deduplicate by event ID")
    func passkeyImportReceiptDeduplication() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("receipts.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x43)
        )
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))

        let eventID = UUID().uuidString.lowercased()
        #expect(try await db.isPasskeyImportCompleted(id: eventID, accountID: "acct-1") == false)
        try await db.completePasskeyImport(id: eventID, accountID: "acct-1")
        #expect(try await db.isPasskeyImportCompleted(id: eventID, accountID: "acct-1") == true)
        // Idempotent repeat completion does not throw.
        try await db.completePasskeyImport(id: eventID, accountID: "acct-1")
        #expect(try await db.isPasskeyImportCompleted(id: eventID, accountID: "acct-1") == true)
    }

    @Test("SendStore generation CAS and generator history trimming")
    func sendCacheCASAndGeneratorHistory() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("sends.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x44)
        )
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))

        #expect(try await db.sendCacheGeneration(accountID: "acct-1") == 0)
        #expect(try await db.completeCachedSends(accountID: "acct-1") == nil)

        let s1 = TestDBFactory.makeSendResponse(id: "s-1")
        let s2 = TestDBFactory.makeSendResponse(id: "s-2")

        let gen1 = try await db.cacheSends([s1], accountID: "acct-1", update: .completeListing, ifUnchangedSince: 0)
        #expect(gen1 == 1)
        #expect(try await db.completeCachedSends(accountID: "acct-1", ifUnchangedSince: 1)?.map(\.id) == ["s-1"])

        // Stale generation CAS returns nil and leaves cache untouched.
        let stale = try await db.cacheSends([s2], accountID: "acct-1", update: .completeListing, ifUnchangedSince: 0)
        #expect(stale == nil)

        let gen2 = try await db.cacheSends([s2], accountID: "acct-1", update: .mutation, ifUnchangedSince: 1)
        #expect(gen2 == 2)
        #expect(try await db.completeCachedSends(accountID: "acct-1")?.map(\.id) == ["s-1", "s-2"])

        try await db.evictSend(id: "s-1", accountID: "acct-1")
        #expect(try await db.sendCacheGeneration(accountID: "acct-1") == 3)
        #expect(try await db.completeCachedSends(accountID: "acct-1")?.map(\.id) == ["s-2"])

        try await db.clearSendCache(accountID: "acct-1")
        #expect(try await db.sendCacheGeneration(accountID: "acct-1") == 4)
        #expect(try await db.completeCachedSends(accountID: "acct-1") == nil)

        // Generator history keeps newest entries up to limit.
        for i in 1...5 {
            try await db.insertGeneration("enc-gen-\(i)", id: UUID(), accountID: "acct-1", limit: 3)
        }
        #expect(try await db.encryptedGenerationHistory(accountID: "acct-1") == ["enc-gen-5", "enc-gen-4", "enc-gen-3"])
        try await db.clearGenerationHistory(accountID: "acct-1")
        #expect(try await db.encryptedGenerationHistory(accountID: "acct-1").isEmpty)
    }

    @Test("SSH public identity cache is automatically invalidated by cipher and organization triggers")
    func sshPublicIdentityTriggerInvalidation() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("ssh-triggers.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x45)
        )
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))
        try await db.upsertOrganizations([
            OrganizationRow(id: "org-1", accountID: "acct-1", name: "Eng", encOrgKey: "4.orgkey-v1", status: 2, enabled: true),
            OrganizationRow(id: "org-2", accountID: "acct-1", name: "Ops", encOrgKey: "4.orgkey-ops", status: 2, enabled: true),
        ])

        let personalSSH = TestDBFactory.makeCipher(
            id: "ssh-personal",
            type: .sshKey,
            encName: "2.p1|p1|p1",
            encBlob: "{\"sshKey\":{}}"
        )
        let org1SSH = TestDBFactory.makeCipher(
            id: "ssh-org-1",
            type: .sshKey,
            organizationID: "org-1",
            encName: "2.o1|o1|o1",
            encBlob: "{\"sshKey\":{}}"
        )
        let org2SSH = TestDBFactory.makeCipher(
            id: "ssh-org-2",
            type: .sshKey,
            organizationID: "org-2",
            encName: "2.o2|o2|o2",
            encBlob: "{\"sshKey\":{}}"
        )
        try await db.upsertCiphers([personalSSH, org1SSH, org2SSH])

        try await db.replaceSSHPublicIdentities([
            SSHPublicIdentityRow(accountID: "acct-1", cipherID: "ssh-personal", name: "Personal", publicKey: "ssh-ed25519 AAAAP"),
            SSHPublicIdentityRow(accountID: "acct-1", cipherID: "ssh-org-1", name: "Eng Key", publicKey: "ssh-ed25519 AAAAE"),
            SSHPublicIdentityRow(accountID: "acct-1", cipherID: "ssh-org-2", name: "Ops Key", publicKey: "ssh-ed25519 AAAAO"),
        ], accountID: "acct-1")
        #expect(try await db.sshPublicIdentities(accountID: "acct-1").count == 3)

        // 1. Updating cipher's enc_blob invalidates ONLY that cipher's cached SSH identity.
        try await db.upsertCiphers([
            TestDBFactory.makeCipher(
                id: "ssh-personal",
                type: .sshKey,
                encName: "2.p1|p1|p1",
                encBlob: "{\"sshKey\":{\"updated\":true}}"
            )
        ])
        #expect(Set(try await db.sshPublicIdentities(accountID: "acct-1").map(\.cipherID)) == ["ssh-org-1", "ssh-org-2"])

        // 2. Rotating org-1's enc_org_key invalidates ONLY org-1's SSH identity via trigger.
        try await db.upsertOrganizations([
            OrganizationRow(id: "org-1", accountID: "acct-1", name: "Eng", encOrgKey: "4.orgkey-v2", status: 2, enabled: true),
        ])
        #expect(try await db.sshPublicIdentities(accountID: "acct-1").map(\.cipherID) == ["ssh-org-2"])

        // 3. Deleting org-2 invalidates org-2's SSH identity via trigger.
        try await db.deleteOrganization(id: "org-2", accountID: "acct-1")
        #expect(try await db.sshPublicIdentities(accountID: "acct-1").isEmpty)
    }
}
