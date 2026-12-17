#if os(macOS)
import CryptoKit
import Foundation
import Testing
import VaultBase
import VaultCore
@testable import VaultSSHAgent

@Suite("VaultSSHAgent (Pure CryptoKit Ed25519 + ECDSA & Extension Failure Fallback)")
struct SSHAgentTests {
    private static func makeOpenSSHEd25519PEM(comment: String = "test@openvault") -> (pem: String, pubLine: String, rawPub: Data) {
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
        return (pem, "ssh-ed25519 \(pubBlob.base64EncodedString()) \(comment)", pub)
    }

    @Test("Pure CryptoKit Ed25519 parse and sign produce valid RFC 8709 wire signature")
    func ed25519ParseAndSign() throws {
        let (pem, _, rawPub) = Self.makeOpenSSHEd25519PEM()
        let key = try SSHSigningKey.parse(privateKeyPEM: pem)
        #expect(key.publicKey.keyType == "ssh-ed25519")

        let payload = Data("hello ssh world".utf8)
        let sigBlob = try key.sign(payload)

        var reader = SSHWireReader(data: sigBlob)
        let alg = try reader.readString()
        let rawSig = try reader.readLengthPrefixedData()
        #expect(alg == "ssh-ed25519")
        #expect(reader.isAtEnd)

        let verifier = try Curve25519.Signing.PublicKey(rawRepresentation: rawPub)
        #expect(verifier.isValidSignature(rawSig, for: payload))
    }

    @Test("SSHSignSummary describes userauth and ssig requests clearly")
    func signSummaryDescription() {
        var userauth = SSHWireWriter()
        userauth.writeLengthPrefixed(Data([1, 2, 3]))
        userauth.writeByte(50)
        userauth.writeString("alice")
        userauth.writeString("ssh-connection")
        userauth.writeString("publickey")
        #expect(SSHSignSummary.describe(userauth.data).label.contains("alice"))

        var ssig = Data("SSHSIG".utf8)
        var ssigW = SSHWireWriter()
        ssigW.writeString("git")
        ssig.append(ssigW.data)
        #expect(SSHSignSummary.describe(ssig).label.contains("git"))
    }

    @Test("session-bind@openssh.com and unknown extensions return SSH_AGENT_EXTENSION_FAILURE (28) for clean OpenSSH fallback")
    func extensionsReturnExtensionFailure() async throws {
        let dir = URL(fileURLWithPath: "/tmp/ov10-ssh-\(UUID().uuidString.prefix(8).lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let sockPath = dir.appendingPathComponent("agent.sock").path
        let db = VaultDatabase(directoryURL: dir)
        let engine = VaultEngine(database: db)
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: sockPath),
            database: db,
            engine: engine,
            authorizeUnlockedOverride: { _ in false }
        )
        try await server.start()
        defer { Task { await server.stop() } }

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

        func sendExtension(_ name: String) throws -> UInt8 {
            var w = SSHWireWriter()
            w.writeByte(SSHAgentMessageType.extensionRequest)
            w.writeString(name)
            let frame = try SSHAgentProtocol.encodeFrame(payload: w.data)
            _ = frame.withUnsafeBytes { Darwin.write(fd, $0.baseAddress!, $0.count) }

            var hdr = [UInt8](repeating: 0, count: 4)
            _ = Darwin.read(fd, &hdr, 4)
            let len = try SSHAgentProtocol.decodeFrameHeader(Data(hdr))
            var resp = [UInt8](repeating: 0, count: len)
            _ = Darwin.read(fd, &resp, len)
            return resp[0]
        }

        // OpenSSH treats SSH_AGENT_EXTENSION_FAILURE (28) as "unsupported extension -> proceed normally".
        #expect(try sendExtension("session-bind@openssh.com") == SSHAgentMessageType.extensionFailure)
        #expect(try sendExtension("unknown@example.com") == SSHAgentMessageType.extensionFailure)
    }
}
#endif
