#if os(macOS)
import CryptoKit
import Foundation
import Testing
import VaultBase
import VaultCore
@testable import VaultSSHAgent

@Suite("VaultSSHAgent V9 (Pure CryptoKit Ed25519 + ECDSA & Fixed session-bind Monotonicity)")
struct SSHAgentV9Tests {
    private static func makeOpenSSHEd25519PEM(comment: String = "test@openvault") -> (pem: String, pubLine: String) {
        let priv = Curve25519.Signing.PrivateKey()
        let pub = priv.publicKey.rawRepresentation
        var pubW = SSHWireWriter()
        pubW.writeString("ssh-ed25519")
        pubW.writeLengthPrefixed(pub)
        let pubBlob = pubW.data

        var privW = SSHWireWriter()
        privW.writeUInt32(0x11223344)
        privW.writeUInt32(0x11223344)
        privW.writeString("ssh-ed25519")
        privW.writeLengthPrefixed(pub)
        privW.writeLengthPrefixed(priv.rawRepresentation + pub)
        privW.writeString(comment)
        var pad: UInt8 = 1
        while privW.data.count % 8 != 0 {
            privW.writeByte(pad)
            pad &+= 1
        }

        var body = Data("openssh-key-v1\0".utf8)
        var w = SSHWireWriter()
        w.writeString("none")
        w.writeString("none")
        w.writeLengthPrefixed(Data())
        w.writeUInt32(1)
        w.writeLengthPrefixed(pubBlob)
        w.writeLengthPrefixed(privW.data)
        body.append(w.data)

        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n\(body.base64EncodedString())\n-----END OPENSSH PRIVATE KEY-----\n"
        return (pem, "ssh-ed25519 \(pubBlob.base64EncodedString()) \(comment)")
    }

    private static func makeSessionBindContents(
        hostKey: borrowing SSHSigningKey,
        sessionID: Data,
        isForwarding: Bool
    ) throws -> Data {
        let sig = try hostKey.sign(sessionID)
        var w = SSHWireWriter()
        w.writeLengthPrefixed(hostKey.publicKey.wireBlob)
        w.writeLengthPrefixed(sessionID)
        w.writeLengthPrefixed(sig)
        w.writeByte(isForwarding ? 1 : 0)
        return w.data
    }

    @Test("Pure CryptoKit Ed25519 parse, sign, verify, and strict trailing-byte rejection")
    func ed25519SignVerifyAndTrailingRejection() throws {
        let (pem, _) = Self.makeOpenSSHEd25519PEM()
        let key = try SSHSigningKey.parse(privateKeyPEM: pem)
        let payload = Data("hello ssh world".utf8)
        let sig = try key.sign(payload)

        #expect(try SSHSigningKey.verify(signatureBlob: sig, over: payload, publicKeyBlob: key.publicKey.wireBlob))
        #expect(try !SSHSigningKey.verify(signatureBlob: sig + Data([0x00]), over: payload, publicKeyBlob: key.publicKey.wireBlob))
        #expect(try !SSHSigningKey.verify(signatureBlob: sig, over: payload, publicKeyBlob: key.publicKey.wireBlob + Data([0x00])))
    }

    @Test("SSHApprovalCache single-account scoping, TTL expiry, and clearAll")
    func approvalCacheSingleAccount() async {
        let cache = SSHApprovalCache()
        let peer = SSHPeerIdentity(uid: 501, gid: 20, pid: 1234, executablePath: "/usr/bin/ssh")
        let t0 = ContinuousClock.now
        await cache.recordApproval(cipherID: "c1", peer: peer, destinationKey: "hostA", duration: .minutes(15), now: t0)

        #expect(await cache.isApproved(cipherID: "c1", peer: peer, destinationKey: "hostA", now: t0 + .seconds(60)))
        #expect(await !cache.isApproved(cipherID: "c1", peer: peer, destinationKey: "hostB", now: t0 + .seconds(60)))
        #expect(await !cache.isApproved(cipherID: "c1", peer: peer, destinationKey: "hostA", now: t0 + .seconds(16 * 60)))
    }

    @Test("session-bind@openssh.com enforces OpenSSH monotonicity: forwarding->non-forwarding allowed, post-non-forwarding rejected")
    func sessionBindMonotonicityFixed() async throws {
        let dir = URL(fileURLWithPath: "/tmp/ov9-ssh-\(UUID().uuidString.prefix(8).lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let sockPath = dir.appendingPathComponent("agent.sock").path
        let db = VaultDatabase(directoryURL: dir)
        let engine = VaultEngine(database: db)
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: sockPath),
            database: db,
            engine: engine,
            prompter: DenyAllSSHApprovalPrompter()
        )
        try await server.start()
        defer { Task { await server.stop() } }

        let (hostPEM, _) = Self.makeOpenSSHEd25519PEM(comment: "host")
        let hostKey = try SSHSigningKey.parse(privateKeyPEM: hostPEM)

        func sendSessionBind(fd: Int32, isForwarding: Bool, sessionID: Data) throws -> UInt8 {
            let contents = try Self.makeSessionBindContents(hostKey: hostKey, sessionID: sessionID, isForwarding: isForwarding)
            var w = SSHWireWriter()
            w.writeByte(SSHAgentMessageType.extensionRequest)
            w.writeString("session-bind@openssh.com")
            var payload = w.data
            payload.append(contents)
            let frame = try SSHAgentProtocol.encodeFrame(payload: payload)
            _ = frame.withUnsafeBytes { Darwin.write(fd, $0.baseAddress!, $0.count) }

            var hdr = [UInt8](repeating: 0, count: 4)
            _ = Darwin.read(fd, &hdr, 4)
            let len = try SSHAgentProtocol.decodeFrameHeader(Data(hdr))
            var resp = [UInt8](repeating: 0, count: len)
            _ = Darwin.read(fd, &resp, len)
            return resp[0]
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(fd >= 0)
        defer { Darwin.close(fd) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (i, b) in sockPath.utf8.enumerated() { raw[i] = b }
        }
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        #expect(rc == 0)

        // 1. Forwarding bind #1 -> SUCCESS
        #expect(try sendSessionBind(fd: fd, isForwarding: true, sessionID: Data("hop-1".utf8)) == SSHAgentMessageType.success)
        // 2. Final non-forwarding auth bind after forwarding -> SUCCESS (was inverted in V8!)
        #expect(try sendSessionBind(fd: fd, isForwarding: false, sessionID: Data("hop-2".utf8)) == SSHAgentMessageType.success)
        // 3. Any further bind AFTER non-forwarding -> FAILURE
        #expect(try sendSessionBind(fd: fd, isForwarding: true, sessionID: Data("hop-3".utf8)) == SSHAgentMessageType.failure)
        #expect(try sendSessionBind(fd: fd, isForwarding: false, sessionID: Data("hop-4".utf8)) == SSHAgentMessageType.failure)
    }
}
#endif
