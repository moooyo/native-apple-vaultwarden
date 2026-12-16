#if os(macOS)
import Foundation
import Testing
import VaultAutoFillEngine
import VaultPrimitives
@testable import VaultSSHAgent

@Suite("SSHApprovalCache Isolation & Lock Lifecycle")
struct SSHApprovalCacheTests {
    @Test("SSHApprovalCache isolates approvals across account, cipher, and peer")
    func approvalCacheTupleIsolation() async {
        let cache = SSHApprovalCache()
        let now = ContinuousClock.now

        let sshPeer = SSHPeerIdentity(uid: 501, gid: 20, pid: 1001, executablePath: "/opt/homebrew/bin/ssh")
        let otherPeer = SSHPeerIdentity(uid: 501, gid: 20, pid: 1002, executablePath: "/usr/bin/git")

        await cache.recordApproval(
            accountID: "acct-1",
            cipherID: "cipher-1",
            peer: sshPeer,
            duration: .minutes(5),
            now: now
        )

        #expect(await cache.isApproved(accountID: "acct-1", cipherID: "cipher-1", peer: sshPeer, now: now.advanced(by: .seconds(60))))
        #expect(await cache.isApproved(accountID: "acct-1", cipherID: "cipher-1", peer: otherPeer, now: now) == false)
        #expect(await cache.isApproved(accountID: "acct-1", cipherID: "cipher-2", peer: sshPeer, now: now) == false)
        #expect(await cache.isApproved(accountID: "acct-2", cipherID: "cipher-1", peer: sshPeer, now: now) == false)
        #expect(await cache.isApproved(accountID: "acct-1", cipherID: "cipher-1", peer: sshPeer, now: now.advanced(by: .seconds(301))) == false)

        await cache.recordApproval(accountID: "acct-1", cipherID: "cipher-1", peer: sshPeer, duration: .once, now: now)
        #expect(await cache.isApproved(accountID: "acct-1", cipherID: "cipher-1", peer: sshPeer, now: now) == false)
    }

    @Test("SSHApprovalCache automatically wipes entries on VaultKeyring lock and lockAll events")
    func approvalCacheWipesOnKeyringLock() async throws {
        let keyring = VaultKeyring()
        let key1 = try SymmetricCryptoKey.random()
        let key2 = try SymmetricCryptoKey.random()
        defer {
            key1.erase()
            key2.erase()
        }

        _ = try await keyring.unlock(accountID: "acct-1", userKey: key1)
        _ = try await keyring.unlock(accountID: "acct-2", userKey: key2)

        let cache = SSHApprovalCache()
        await cache.subscribe(to: keyring)

        let peer = SSHPeerIdentity(uid: 501, gid: 20, pid: 2001, executablePath: "/usr/bin/ssh")
        await cache.recordApproval(accountID: "acct-1", cipherID: "c1", peer: peer, duration: .untilLock)
        await cache.recordApproval(accountID: "acct-2", cipherID: "c2", peer: peer, duration: .untilLock)
        #expect(await cache.activeCount() == 2)

        await keyring.lock(accountID: "acct-1")
        let cleared1 = await waitUntil {
            await cache.isApproved(accountID: "acct-1", cipherID: "c1", peer: peer) == false
        }
        #expect(cleared1)
        #expect(await cache.isApproved(accountID: "acct-2", cipherID: "c2", peer: peer))

        await keyring.lockAll()
        let clearedAll = await waitUntil { await cache.activeCount() == 0 }
        #expect(clearedAll)
    }

    private func waitUntil(timeout: Duration = .seconds(2), condition: @Sendable () async -> Bool) async -> Bool {
        let deadline = ContinuousClock.now.advanced(by: timeout)
        while ContinuousClock.now < deadline {
            if await condition() { return true }
            try? await Task.sleep(for: .milliseconds(10))
        }
        return await condition()
    }
}
#endif
