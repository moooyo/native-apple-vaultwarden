import Foundation
import Testing
@testable import VaultCore
import VaultPrimitives
import VaultAutoFillEngine

@Suite("SSHApprovalCache Isolation & Lock Lifecycle")
struct SSHApprovalCacheTests {
    @Test("SSHApprovalCache isolates approvals across account, cipher, hostKey, and peerIdentity")
    func approvalCacheStrictTupleIsolation() async {
        let cache = SSHApprovalCache()
        let now = ContinuousClock.now

        let sshPeer = SSHPeerIdentity(
            uid: 501,
            pid: 1001,
            signingIdentifier: "com.apple.openssh.ssh",
            teamIdentifier: nil,
            executablePath: "/usr/bin/ssh",
            displayName: "ssh",
            isCodeSigned: true
        )
        let otherSignedPeer = SSHPeerIdentity(
            uid: 501,
            pid: 1002,
            signingIdentifier: "com.example.othertool",
            teamIdentifier: "TEAM123456",
            executablePath: "/Applications/Other.app/Contents/MacOS/Other",
            displayName: "Other",
            isCodeSigned: true
        )
        let unsignedPeer = SSHPeerIdentity(
            uid: 501,
            pid: 1003,
            signingIdentifier: nil,
            teamIdentifier: nil,
            executablePath: "/tmp/rogue-client",
            displayName: "rogue-client",
            isCodeSigned: false
        )

        #expect(sshPeer.peerIdentityKey == "platform:com.apple.openssh.ssh")
        #expect(otherSignedPeer.peerIdentityKey == "TEAM123456:com.example.othertool")
        #expect(unsignedPeer.peerIdentityKey == "path:/tmp/rogue-client")

        await cache.recordApproval(
            accountID: "acct-1",
            cipherID: "cipher-1",
            verifiedHostKeyFingerprint: "SHA256:hostA",
            peer: sshPeer,
            duration: .minutes(5),
            now: now
        )

        // Exact tuple matches before expiry.
        #expect(await cache.isApproved(
            accountID: "acct-1",
            cipherID: "cipher-1",
            verifiedHostKeyFingerprint: "SHA256:hostA",
            peer: sshPeer,
            now: now.advanced(by: .seconds(60))
        ))

        // Different peer (cross-process isolation!) MUST NOT share approval.
        #expect(await cache.isApproved(
            accountID: "acct-1",
            cipherID: "cipher-1",
            verifiedHostKeyFingerprint: "SHA256:hostA",
            peer: otherSignedPeer,
            now: now
        ) == false)
        #expect(await cache.isApproved(
            accountID: "acct-1",
            cipherID: "cipher-1",
            verifiedHostKeyFingerprint: "SHA256:hostA",
            peer: unsignedPeer,
            now: now
        ) == false)

        // Different host key MUST NOT share approval.
        #expect(await cache.isApproved(
            accountID: "acct-1",
            cipherID: "cipher-1",
            verifiedHostKeyFingerprint: "SHA256:hostB",
            peer: sshPeer,
            now: now
        ) == false)

        // Different cipher MUST NOT share approval.
        #expect(await cache.isApproved(
            accountID: "acct-1",
            cipherID: "cipher-2",
            verifiedHostKeyFingerprint: "SHA256:hostA",
            peer: sshPeer,
            now: now
        ) == false)

        // Different account MUST NOT share approval.
        #expect(await cache.isApproved(
            accountID: "acct-2",
            cipherID: "cipher-1",
            verifiedHostKeyFingerprint: "SHA256:hostA",
            peer: sshPeer,
            now: now
        ) == false)

        // Expired after 5 minutes.
        #expect(await cache.isApproved(
            accountID: "acct-1",
            cipherID: "cipher-1",
            verifiedHostKeyFingerprint: "SHA256:hostA",
            peer: sshPeer,
            now: now.advanced(by: .seconds(301))
        ) == false)

        // .once and unbound (nil hostKey) are NEVER cached.
        await cache.recordApproval(
            accountID: "acct-1",
            cipherID: "cipher-1",
            verifiedHostKeyFingerprint: "SHA256:hostA",
            peer: sshPeer,
            duration: .once,
            now: now
        )
        #expect(await cache.isApproved(
            accountID: "acct-1",
            cipherID: "cipher-1",
            verifiedHostKeyFingerprint: "SHA256:hostA",
            peer: sshPeer,
            now: now
        ) == false)

        await cache.recordApproval(
            accountID: "acct-1",
            cipherID: "cipher-1",
            verifiedHostKeyFingerprint: nil,
            peer: sshPeer,
            duration: .untilLock,
            now: now
        )
        #expect(await cache.isApproved(
            accountID: "acct-1",
            cipherID: "cipher-1",
            verifiedHostKeyFingerprint: nil,
            peer: sshPeer,
            now: now
        ) == false)
    }

    @Test("SSHApprovalCache automatically wipes entries on VaultKeyring lock and lockAll events")
    func approvalCacheWipesAutomaticallyOnKeyringLock() async throws {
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

        let peer = SSHPeerIdentity(
            uid: 501,
            pid: 2001,
            signingIdentifier: "com.apple.openssh.ssh",
            teamIdentifier: nil,
            executablePath: "/usr/bin/ssh",
            displayName: "ssh",
            isCodeSigned: true
        )

        await cache.recordApproval(
            accountID: "acct-1",
            cipherID: "c1",
            verifiedHostKeyFingerprint: "SHA256:host1",
            peer: peer,
            duration: .untilLock
        )
        await cache.recordApproval(
            accountID: "acct-2",
            cipherID: "c2",
            verifiedHostKeyFingerprint: "SHA256:host2",
            peer: peer,
            duration: .untilLock
        )

        #expect(await cache.activeCount() == 2)

        // Lock acct-1 only -> acct-1 entry clears automatically, acct-2 remains.
        await keyring.lock(accountID: "acct-1")
        let clearedAcct1 = await waitUntil {
            await cache.isApproved(
                accountID: "acct-1",
                cipherID: "c1",
                verifiedHostKeyFingerprint: "SHA256:host1",
                peer: peer
            ) == false
        }
        #expect(clearedAcct1)
        #expect(await cache.isApproved(
            accountID: "acct-2",
            cipherID: "c2",
            verifiedHostKeyFingerprint: "SHA256:host2",
            peer: peer
        ))

        // lockAll -> acct-2 clears automatically.
        await keyring.lockAll()
        let clearedAll = await waitUntil {
            await cache.activeCount() == 0
        }
        #expect(clearedAll)
    }

    private func waitUntil(
        timeout: Duration = .seconds(2),
        condition: @Sendable () async -> Bool
    ) async -> Bool {
        let deadline = ContinuousClock.now.advanced(by: timeout)
        while ContinuousClock.now < deadline {
            if await condition() {
                return true
            }
            try? await Task.sleep(for: .milliseconds(10))
        }
        return await condition()
    }
}
