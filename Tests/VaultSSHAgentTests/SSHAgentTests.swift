#if os(macOS)
import CryptoKit
import Darwin
import Foundation
import Security
import Testing
import VaultBase
import VaultCore
@testable import VaultSSHAgent

@Suite("VaultSSHAgent (Pure CryptoKit Ed25519 + ECDSA, End-to-End Socket & Approval Cache)")
struct SSHAgentTests {
    // MARK: - OpenSSH PEM Builders

    private static func wrapOpenSSHPEM(pubBlob: Data, privSection: Data) -> String {
        var privW = privSection
        var pad: UInt8 = 1
        while privW.count % 8 != 0 {
            privW.append(pad)
            pad &+= 1
        }
        var body = Data("openssh-key-v1\0".utf8)
        var w = SSHWireWriter()
        w.writeString("none")
        w.writeString("none")
        w.writeLengthPrefixed(Data())
        w.writeUInt32(1)
        w.writeLengthPrefixed(pubBlob)
        w.writeLengthPrefixed(privW)
        body.append(w.data)
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n\(body.base64EncodedString())\n-----END OPENSSH PRIVATE KEY-----\n"
    }

    private static func makeOpenSSHEd25519PEM(comment: String = "test@openvault") -> (pem: String, pubLine: String, rawPub: Data, pubBlob: Data) {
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

        let pem = wrapOpenSSHPEM(pubBlob: pubBlob, privSection: privW.data)
        return (pem, "ssh-ed25519 \(pubBlob.base64EncodedString()) \(comment)", pub, pubBlob)
    }

    private static func makeOpenSSHECDSAPEM(
        keyType: String,
        curveName: String,
        rawScalar: Data,
        x963Pub: Data,
        comment: String = "ecdsa@openvault"
    ) -> (pem: String, pubLine: String, pubBlob: Data) {
        var pubW = SSHWireWriter()
        pubW.writeString(keyType)
        pubW.writeString(curveName)
        pubW.writeLengthPrefixed(x963Pub)
        let pubBlob = pubW.data

        var privW = SSHWireWriter()
        privW.writeUInt32(0x55667788)
        privW.writeUInt32(0x55667788)
        privW.writeString(keyType)
        privW.writeString(curveName)
        privW.writeLengthPrefixed(x963Pub)
        privW.writeMPIntUnsigned(rawScalar)
        privW.writeString(comment)

        let pem = wrapOpenSSHPEM(pubBlob: pubBlob, privSection: privW.data)
        return (pem, "\(keyType) \(pubBlob.base64EncodedString()) \(comment)", pubBlob)
    }

    private static func connectUnixSocket(at path: String) -> Int32 {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return -1 }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (i, b) in path.utf8.enumerated() { raw[i] = b }
        }
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if rc != 0 {
            Darwin.close(fd)
            return -1
        }
        return fd
    }

    private static func sendFrame(fd: Int32, payload: Data) throws -> Data {
        let frame = try SSHAgentProtocol.encodeFrame(payload: payload)
        _ = frame.withUnsafeBytes { Darwin.write(fd, $0.baseAddress!, $0.count) }
        var hdr = [UInt8](repeating: 0, count: 4)
        var read = 0
        while read < 4 {
            let n = Darwin.read(fd, &hdr[read], 4 - read)
            if n <= 0 { throw SSHAgentError.malformedWireFrame("EOF reading header") }
            read += n
        }
        let len = try SSHAgentProtocol.decodeFrameHeader(Data(hdr))
        var resp = [UInt8](repeating: 0, count: len)
        read = 0
        while read < len {
            let n = Darwin.read(fd, &resp[read], len - read)
            if n <= 0 { throw SSHAgentError.malformedWireFrame("EOF reading payload") }
            read += n
        }
        return Data(resp)
    }

    // MARK: - Key Parsing & Signing Tests

    @Test("Pure CryptoKit Ed25519 parse (from SecretBox bytes) and sign produce valid RFC 8709 signature")
    func ed25519ParseAndSign() throws {
        let (pem, _, rawPub, _) = Self.makeOpenSSHEd25519PEM()
        let box = SecretBox(copying: Data(pem.utf8))
        defer { box.erase() }
        let key = try box.withLiveBytes { try SSHSigningKey.parse(privateKeyPEMBytes: $0) }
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

    @Test("Pure CryptoKit ECDSA P-256, P-384, and P-521 parse and sign produce verifiable RFC 5656 signatures")
    func ecdsaAllCurvesParseAndSign() throws {
        let payload = Data("ecdsa-ssh-agent-payload".utf8)

        func pad(_ bytes: Data, to size: Int) -> Data {
            bytes.count < size ? Data(repeating: 0, count: size - bytes.count) + bytes : bytes
        }

        // P-256
        do {
            let k = P256.Signing.PrivateKey()
            let (pem, _, _) = Self.makeOpenSSHECDSAPEM(
                keyType: "ecdsa-sha2-nistp256",
                curveName: "nistp256",
                rawScalar: k.rawRepresentation,
                x963Pub: k.publicKey.x963Representation
            )
            let parsed = try SSHSigningKey.parse(privateKeyPEM: pem)
            let sigBlob = try parsed.sign(payload)
            var outer = SSHWireReader(data: sigBlob)
            #expect(try outer.readString() == "ecdsa-sha2-nistp256")
            var inner = SSHWireReader(data: try outer.readLengthPrefixedData())
            let rawSig = pad(try inner.readMPIntUnsignedBytes(), to: 32) + pad(try inner.readMPIntUnsignedBytes(), to: 32)
            let sig = try P256.Signing.ECDSASignature(rawRepresentation: rawSig)
            #expect(k.publicKey.isValidSignature(sig, for: payload))
        }

        // P-384
        do {
            let k = P384.Signing.PrivateKey()
            let (pem, _, _) = Self.makeOpenSSHECDSAPEM(
                keyType: "ecdsa-sha2-nistp384",
                curveName: "nistp384",
                rawScalar: k.rawRepresentation,
                x963Pub: k.publicKey.x963Representation
            )
            let parsed = try SSHSigningKey.parse(privateKeyPEM: pem)
            let sigBlob = try parsed.sign(payload)
            var outer = SSHWireReader(data: sigBlob)
            #expect(try outer.readString() == "ecdsa-sha2-nistp384")
            var inner = SSHWireReader(data: try outer.readLengthPrefixedData())
            let rawSig = pad(try inner.readMPIntUnsignedBytes(), to: 48) + pad(try inner.readMPIntUnsignedBytes(), to: 48)
            let sig = try P384.Signing.ECDSASignature(rawRepresentation: rawSig)
            #expect(k.publicKey.isValidSignature(sig, for: payload))
        }

        // P-521
        do {
            let k = P521.Signing.PrivateKey()
            let (pem, _, _) = Self.makeOpenSSHECDSAPEM(
                keyType: "ecdsa-sha2-nistp521",
                curveName: "nistp521",
                rawScalar: k.rawRepresentation,
                x963Pub: k.publicKey.x963Representation
            )
            let parsed = try SSHSigningKey.parse(privateKeyPEM: pem)
            let sigBlob = try parsed.sign(payload)
            var outer = SSHWireReader(data: sigBlob)
            #expect(try outer.readString() == "ecdsa-sha2-nistp521")
            var inner = SSHWireReader(data: try outer.readLengthPrefixedData())
            let rawSig = pad(try inner.readMPIntUnsignedBytes(), to: 66) + pad(try inner.readMPIntUnsignedBytes(), to: 66)
            let sig = try P521.Signing.ECDSASignature(rawRepresentation: rawSig)
            #expect(k.publicKey.isValidSignature(sig, for: payload))
        }
    }

    @Test("Rejects encrypted and malformed SSH private keys cleanly")
    func rejectsEncryptedAndMalformedKeys() {
        #expect(throws: SSHAgentError.encryptedPrivateKeyNotSupported) {
            _ = try SSHSigningKey.parse(privateKeyPEM: "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----")
        }
        #expect(throws: SSHAgentError.self) {
            _ = try SSHSigningKey.parse(privateKeyPEM: "not a pem key")
        }
    }

    @Test("SSHSignSummary describes userauth and sshsig requests clearly")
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

    @Test("SSHPeerIdentity formats displayName and peerIdentityKey and stop() does not unlink unbound paths")
    func peerIdentityAndSafeStop() async throws {
        let p1 = SSHPeerIdentity(uid: 501, gid: 20, pid: 123, executablePath: "/usr/bin/ssh")
        #expect(p1.displayName == "ssh")
        #expect(p1.peerIdentityKey == "uid:501:path:/usr/bin/ssh")
        let p2 = SSHPeerIdentity(uid: 501, gid: 20, pid: 123, executablePath: nil)
        #expect(p2.displayName == "pid 123")

        // Calling stop() on an unstarted server must NOT unlink an existing file at socketPath.
        let dir = URL(fileURLWithPath: "/tmp/ov-ssh-stop-\(UUID().uuidString.prefix(8).lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let sentinel = dir.appendingPathComponent("keep-me")
        try Data("keep".utf8).write(to: sentinel)

        let db = VaultDatabase(directoryURL: dir)
        let engine = VaultEngine(database: db)
        let server = SSHAgentServer(configuration: SSHAgentConfiguration(socketPath: sentinel.path), database: db, engine: engine)
        await server.stop()
        #expect(FileManager.default.fileExists(atPath: sentinel.path))
    }

    // MARK: - End-to-End Unix Socket & Approval Cache Tests

    @Test("End-to-end REQUEST_IDENTITIES, SIGN_REQUEST, approval caching, and extension fallback (28)")
    func endToEndSocketIdentitiesSignAndApprovalCache() async throws {
        let dir = URL(fileURLWithPath: "/tmp/ov-ssh-e2e-\(UUID().uuidString.prefix(8).lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let sockPath = dir.appendingPathComponent("agent.sock").path
        let db = VaultDatabase(directoryURL: dir)

        // Seed an unlocked account with 1 Ed25519 SSH key cipher.
        let password = "MasterPassword123!"
        let email = "ssh@example.com"
        let kdf = KdfParameters.pbkdf2(iterations: 5_000)
        let mk = try KDF.deriveMasterKey(password: password, email: email, parameters: kdf)
        defer { mk.erase() }
        let stretched = try KeyStretch.stretchMasterKey(mk)
        defer { stretched.erase() }
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let protectedUserKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }

        try await db.saveAccount(StoredAccount(
            id: "u-ssh",
            email: email,
            serverURL: "https://vault.test.example",
            kdfConfig: kdf,
            protectedUserKey: protectedUserKey.stringValue
        ))

        let (pem, pubLine, rawPub, pubBlob) = Self.makeOpenSSHEd25519PEM(comment: "prod-bastion")
        let draft = PlaintextCipher(
            body: .sshKey(PlaintextSshKey(
                privateKey: pem,
                publicKey: pubLine,
                keyFingerprint: SSHPublicKey.sha256Fingerprint(for: pubBlob)
            )),
            name: "Prod Bastion"
        )
        let encReq = try VaultCrypto.encryptCipher(draft, using: userKey)
        let sshCipher = CipherResponse(id: "ssh-c1", type: .sshKey, name: encReq.name, sshKey: encReq.sshKey, key: encReq.key, revisionDate: Date())
        _ = try await db.upsertCipher(sshCipher)

        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            private var value = 0
            func increment() -> Int { lock.withLock { value += 1; return value } }
            var current: Int { lock.withLock { value } }
        }
        let promptCounter = Counter()

        let engine = VaultEngine(
            database: db,
            configuration: VaultEngine.Configuration(enableAutomaticBackgroundSync: false)
        )
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: sockPath),
            database: db,
            engine: engine,
            approvalPolicy: .cache15Minutes,
            authorizeUnlockedOverride: { _ in
                _ = promptCounter.increment()
                return true
            }
        )
        await engine.setSSHAgentManager(server)
        _ = try await engine.unlockWithPassword(password)
        _ = try await engine.setSSHAgentEnabled(true)
        defer { Task { await engine.stopSSHAgentForTeardown() } }

        let fd = Self.connectUnixSocket(at: sockPath)
        #expect(fd >= 0)
        defer { Darwin.close(fd) }

        // 1. REQUEST_IDENTITIES returns the indexed Ed25519 public key.
        let idResp = try Self.sendFrame(fd: fd, payload: Data([SSHAgentMessageType.requestIdentities]))
        var idReader = SSHWireReader(data: idResp)
        #expect(try idReader.readByte() == SSHAgentMessageType.identitiesAnswer)
        #expect(try idReader.readUInt32() == 1)
        #expect(try idReader.readLengthPrefixedData() == pubBlob)
        #expect(try idReader.readString() == "Prod Bastion")

        // 2. First SIGN_REQUEST prompts once and returns a valid CryptoKit-verifiable signature.
        let signPayload = Data("sign-me-ssh-payload".utf8)
        var signW = SSHWireWriter()
        signW.writeByte(SSHAgentMessageType.signRequest)
        signW.writeLengthPrefixed(pubBlob)
        signW.writeLengthPrefixed(signPayload)
        signW.writeUInt32(0)

        let signResp1 = try Self.sendFrame(fd: fd, payload: signW.data)
        var sr1 = SSHWireReader(data: signResp1)
        #expect(try sr1.readByte() == SSHAgentMessageType.signResponse)
        let sigBlob1 = try sr1.readLengthPrefixedData()
        var outer1 = SSHWireReader(data: sigBlob1)
        #expect(try outer1.readString() == "ssh-ed25519")
        let rawSig1 = try outer1.readLengthPrefixedData()
        let verifier = try Curve25519.Signing.PublicKey(rawRepresentation: rawPub)
        #expect(verifier.isValidSignature(rawSig1, for: signPayload))
        #expect(promptCounter.current == 1)

        // 3. Second SIGN_REQUEST hits the 15-minute approval cache (no new prompt).
        let signResp2 = try Self.sendFrame(fd: fd, payload: signW.data)
        #expect(signResp2.first == SSHAgentMessageType.signResponse)
        #expect(promptCounter.current == 1)

        // 4. Switching policy to .askEveryTime clears cache and prompts again.
        try await engine.updateSSHApprovalPolicy(.askEveryTime)
        let signResp3 = try Self.sendFrame(fd: fd, payload: signW.data)
        #expect(signResp3.first == SSHAgentMessageType.signResponse)
        #expect(promptCounter.current == 2)

        // 5. Unsupported extensions return SSH_AGENT_EXTENSION_FAILURE (28).
        var extW = SSHWireWriter()
        extW.writeByte(SSHAgentMessageType.extensionRequest)
        extW.writeString("unsupported-ext@example.com")
        let extResp = try Self.sendFrame(fd: fd, payload: extW.data)
        #expect(extResp.first == SSHAgentMessageType.extensionFailure)

        // 6. signOut() stops the running SSH agent socket cleanly.
        await engine.signOut()
        #expect(await server.isRunning == false)
    }

    @Test("VaultEngine and SSHAgentServer have no strong retain cycle")
    func noEngineServerRetainCycle() async throws {
        let dir = URL(fileURLWithPath: "/tmp/ov-ssh-cycle-\(UUID().uuidString.prefix(8).lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        weak var weakEngine: VaultEngine?
        weak var weakServer: SSHAgentServer?

        do {
            let db = VaultDatabase(directoryURL: dir)
            let engine = VaultEngine(database: db, configuration: VaultEngine.Configuration(enableAutomaticBackgroundSync: false))
            let server = SSHAgentServer(
                configuration: SSHAgentConfiguration(socketPath: dir.appendingPathComponent("a.sock").path),
                database: db,
                engine: engine
            )
            await engine.setSSHAgentManager(server)
            weakEngine = engine
            weakServer = server
        }

        #expect(weakEngine == nil)
        #expect(weakServer == nil)
    }

    @Test("SSHPeerIdentity.peerIdentityKey isolates approvals per calling GUI app")
    func peerIdentityKeySeparatesCallingApps() {
        let terminal = SSHPeerIdentity(
            uid: 501,
            gid: 20,
            pid: 1001,
            executablePath: "/usr/bin/ssh",
            callingAppName: "Terminal",
            callingAppBundlePath: "/System/Applications/Utilities/Terminal.app"
        )
        let vscode = SSHPeerIdentity(
            uid: 501,
            gid: 20,
            pid: 1002,
            executablePath: "/usr/bin/ssh",
            callingAppName: "Visual Studio Code",
            callingAppBundlePath: "/Applications/Visual Studio Code.app"
        )
        let headless = SSHPeerIdentity(
            uid: 501,
            gid: 20,
            pid: 1003,
            executablePath: "/usr/bin/ssh"
        )
        let terminalKeygen = SSHPeerIdentity(
            uid: 501,
            gid: 20,
            pid: 1004,
            executablePath: "/usr/bin/ssh-keygen",
            callingAppName: "Terminal",
            callingAppBundlePath: "/System/Applications/Utilities/Terminal.app"
        )
        #expect(terminal.peerIdentityKey == terminalKeygen.peerIdentityKey)
        #expect(terminal.peerIdentityKey != vscode.peerIdentityKey)
        #expect(terminal.peerIdentityKey != headless.peerIdentityKey)
        #expect(vscode.peerIdentityKey != headless.peerIdentityKey)
    }

    @Test("Per-request TTL in approval panel caches under .askEveryTime default and clears on lock")
    func perRequestTTLWorksUnderAskEveryTimeDefaultAndClearsOnLock() async throws {
        let dir = URL(fileURLWithPath: "/tmp/ov-ssh-ttl-\(UUID().uuidString.prefix(8).lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let sockPath = dir.appendingPathComponent("agent.sock").path
        let db = VaultDatabase(directoryURL: dir)

        let password = "MasterPassword123!"
        let email = "ttl@example.com"
        let kdf = KdfParameters.pbkdf2(iterations: 5_000)
        let mk = try KDF.deriveMasterKey(password: password, email: email, parameters: kdf)
        defer { mk.erase() }
        let stretched = try KeyStretch.stretchMasterKey(mk)
        defer { stretched.erase() }
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let protectedUserKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }

        try await db.saveAccount(StoredAccount(
            id: "u-ssh-ttl",
            email: email,
            serverURL: "https://vault.test.example",
            kdfConfig: kdf,
            protectedUserKey: protectedUserKey.stringValue
        ))

        let (pem, pubLine, _, pubBlob) = Self.makeOpenSSHEd25519PEM(comment: "github")
        let draft = PlaintextCipher(
            body: .sshKey(PlaintextSshKey(
                privateKey: pem,
                publicKey: pubLine,
                keyFingerprint: SSHPublicKey.sha256Fingerprint(for: pubBlob)
            )),
            name: "GitHub"
        )
        let encReq = try VaultCrypto.encryptCipher(draft, using: userKey)
        _ = try await db.upsertCipher(CipherResponse(id: "ssh-ttl-1", type: .sshKey, name: encReq.name, sshKey: encReq.sshKey, key: encReq.key, revisionDate: Date()))

        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            private var value = 0
            func increment() -> Int { lock.withLock { value += 1; return value } }
            var current: Int { lock.withLock { value } }
        }
        let promptCounter = Counter()

        let engine = VaultEngine(database: db, configuration: VaultEngine.Configuration(enableAutomaticBackgroundSync: false))
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: sockPath, approvalTimeout: .milliseconds(250)),
            database: db,
            engine: engine,
            approvalPolicy: .askEveryTime,
            approvalHandler: { request in
                let call = promptCounter.increment()
                #expect(request.defaultPolicy == .askEveryTime)
                return SSHApprovalDecision(approved: true, ttl: call == 1 ? .cache15Minutes : .askEveryTime)
            }
        )
        await engine.setSSHAgentManager(server)
        _ = try await engine.unlockWithPassword(password)
        try await engine.updateSSHApprovalPolicy(.askEveryTime)
        _ = try await engine.setSSHAgentEnabled(true)
        defer { Task { await engine.stopSSHAgentForTeardown() } }

        let fd = Self.connectUnixSocket(at: sockPath)
        #expect(fd >= 0)
        defer { Darwin.close(fd) }

        var signW = SSHWireWriter()
        signW.writeByte(SSHAgentMessageType.signRequest)
        signW.writeLengthPrefixed(pubBlob)
        signW.writeLengthPrefixed(Data("ssh-sign-ttl-test".utf8))
        signW.writeUInt32(0)

        // First request prompts; panel chooses 15-minute TTL despite .askEveryTime default.
        #expect(try Self.sendFrame(fd: fd, payload: signW.data).first == SSHAgentMessageType.signResponse)
        #expect(promptCounter.current == 1)

        // Second request uses the granted 15-minute cache (no new prompt).
        #expect(try Self.sendFrame(fd: fd, payload: signW.data).first == SSHAgentMessageType.signResponse)
        #expect(promptCounter.current == 1)

        // Locking and re-unlocking must clear cached approvals and prompt again.
        await engine.lock()
        _ = try await engine.unlockWithPassword(password)
        #expect(try Self.sendFrame(fd: fd, payload: signW.data).first == SSHAgentMessageType.signResponse)
        #expect(promptCounter.current == 2)
    }

    @Test("Until-vault-locks approval caches across different SSH signing contexts until lock")
    func untilVaultLocksApprovalCachesUntilLock() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ov-ssh-uvl-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let sockPath = dir.appendingPathComponent("agent.sock").path
        let db = VaultDatabase(directoryURL: dir)
        let password = "MasterPassword123!"
        let email = "uvl@example.com"
        let kdf = KdfParameters.pbkdf2(iterations: 5_000)
        let mk = try KDF.deriveMasterKey(password: password, email: email, parameters: kdf)
        defer { mk.erase() }
        let stretched = try KeyStretch.stretchMasterKey(mk)
        defer { stretched.erase() }
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let protectedUserKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }

        try await db.saveAccount(StoredAccount(
            id: "u-ssh-uvl",
            email: email,
            serverURL: "https://vault.test.example",
            kdfConfig: kdf,
            protectedUserKey: protectedUserKey.stringValue
        ))

        let (pem, pubLine, _, pubBlob) = Self.makeOpenSSHEd25519PEM(comment: "github-uvl")
        let draft = PlaintextCipher(
            body: .sshKey(PlaintextSshKey(
                privateKey: pem,
                publicKey: pubLine,
                keyFingerprint: SSHPublicKey.sha256Fingerprint(for: pubBlob)
            )),
            name: "GitHub UVL"
        )
        let encReq = try VaultCrypto.encryptCipher(draft, using: userKey)
        _ = try await db.upsertCipher(CipherResponse(id: "ssh-uvl-1", type: .sshKey, name: encReq.name, sshKey: encReq.sshKey, key: encReq.key, revisionDate: Date()))

        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            private var value = 0
            func increment() -> Int { lock.withLock { value += 1; return value } }
            var current: Int { lock.withLock { value } }
        }
        let promptCounter = Counter()

        let engine = VaultEngine(database: db, configuration: VaultEngine.Configuration(enableAutomaticBackgroundSync: false))
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: sockPath, bitwardenCompatSocketPath: nil, approvalTimeout: .milliseconds(250)),
            database: db,
            engine: engine,
            approvalPolicy: .untilVaultLocks,
            approvalHandler: { _ in
                _ = promptCounter.increment()
                return SSHApprovalDecision(approved: true, ttl: .untilVaultLocks)
            }
        )
        await engine.setSSHAgentManager(server)
        _ = try await engine.unlockWithPassword(password)
        try await engine.updateSSHApprovalPolicy(.untilVaultLocks)
        _ = try await engine.setSSHAgentEnabled(true)
        defer { Task { await engine.stopSSHAgentForTeardown() } }

        let fd = Self.connectUnixSocket(at: sockPath)
        #expect(fd >= 0)
        defer { Darwin.close(fd) }

        func makeSignFrame(payload: Data) -> Data {
            var w = SSHWireWriter()
            w.writeByte(SSHAgentMessageType.signRequest)
            w.writeLengthPrefixed(pubBlob)
            w.writeLengthPrefixed(payload)
            w.writeUInt32(0)
            return w.data
        }

        // First userauth request as "git" prompts once and grants .untilVaultLocks.
        var userauthGit = SSHWireWriter()
        userauthGit.writeLengthPrefixed(Data(repeating: 0x11, count: 32))
        userauthGit.writeByte(50)
        userauthGit.writeString("git")
        #expect(try Self.sendFrame(fd: fd, payload: makeSignFrame(payload: userauthGit.data)).first == SSHAgentMessageType.signResponse)
        #expect(promptCounter.current == 1)

        // Repeated identical userauth as "git" hits the .untilVaultLocks cache without re-prompting.
        #expect(try Self.sendFrame(fd: fd, payload: makeSignFrame(payload: userauthGit.data)).first == SSHAgentMessageType.signResponse)
        #expect(promptCounter.current == 1)

        // Switching to a different SSH user ("root") or operation type (SSHSIG git commit) MUST prompt separately.
        var userauthRoot = SSHWireWriter()
        userauthRoot.writeLengthPrefixed(Data(repeating: 0x22, count: 32))
        userauthRoot.writeByte(50)
        userauthRoot.writeString("root")
        #expect(try Self.sendFrame(fd: fd, payload: makeSignFrame(payload: userauthRoot.data)).first == SSHAgentMessageType.signResponse)
        #expect(promptCounter.current == 2)

        var sshsigBody = SSHWireWriter()
        sshsigBody.writeString("git")
        var sshsigPayload = Data("SSHSIG".utf8)
        sshsigPayload.append(sshsigBody.data)
        #expect(try Self.sendFrame(fd: fd, payload: makeSignFrame(payload: sshsigPayload)).first == SSHAgentMessageType.signResponse)
        #expect(promptCounter.current == 3)

        // Locking and unlocking clears the .untilVaultLocks cache and prompts again for "git".
        await engine.lock()
        _ = try await engine.unlockWithPassword(password)
        #expect(try Self.sendFrame(fd: fd, payload: makeSignFrame(payload: userauthGit.data)).first == SSHAgentMessageType.signResponse)
        #expect(promptCounter.current == 4)

        // Timed approval options map to expected cache durations.
        #expect(SSHApprovalPolicyPreference.askEveryTime.cacheDurationSeconds == nil)
        #expect(SSHApprovalPolicyPreference.cache15Minutes.cacheDurationSeconds == 15 * 60)
        #expect(SSHApprovalPolicyPreference.cache30Minutes.cacheDurationSeconds == 30 * 60)
        #expect(SSHApprovalPolicyPreference.cache1Hour.cacheDurationSeconds == 60 * 60)
        #expect(SSHApprovalPolicyPreference.cache6Hours.cacheDurationSeconds == 6 * 60 * 60)
        #expect(SSHApprovalPolicyPreference.untilVaultLocks.cacheDurationSeconds == nil)
    }

    @Test("SSHAgentServer enforces Master Password Reprompt and disables caching on reprompt SSH keys")
    func repromptSSHKeyRequiresMasterPasswordEveryTime() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ov-ssh-rep-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let sockPath = dir.appendingPathComponent("agent.sock").path
        let db = VaultDatabase(directoryURL: dir)
        let password = "MasterPassword123!"
        let email = "reprompt@example.com"
        let kdf = KdfParameters.pbkdf2(iterations: 5_000)
        let mk = try KDF.deriveMasterKey(password: password, email: email, parameters: kdf)
        defer { mk.erase() }
        let stretched = try KeyStretch.stretchMasterKey(mk)
        defer { stretched.erase() }
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let protectedUserKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }

        try await db.saveAccount(StoredAccount(
            id: "u-ssh-rep",
            email: email,
            serverURL: "https://vault.test.example",
            kdfConfig: kdf,
            protectedUserKey: protectedUserKey.stringValue
        ))

        let (pem, pubLine, _, pubBlob) = Self.makeOpenSSHEd25519PEM(comment: "reprompt-key")
        let draft = PlaintextCipher(
            body: .sshKey(PlaintextSshKey(
                privateKey: pem,
                publicKey: pubLine,
                keyFingerprint: SSHPublicKey.sha256Fingerprint(for: pubBlob)
            )),
            name: "Reprompt Key",
            reprompt: 1
        )
        let encReq = try VaultCrypto.encryptCipher(draft, using: userKey)
        _ = try await db.upsertCipher(CipherResponse(
            id: "ssh-rep-1",
            type: .sshKey,
            name: encReq.name,
            reprompt: 1,
            sshKey: encReq.sshKey,
            key: encReq.key,
            revisionDate: Date()
        ))

        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            private var n = 0
            func next() -> Int { lock.withLock { n += 1; return n } }
            var value: Int { lock.withLock { n } }
        }
        let counter = Counter()
        let engine = VaultEngine(database: db, configuration: VaultEngine.Configuration(enableAutomaticBackgroundSync: false))
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: sockPath),
            database: db,
            engine: engine,
            approvalPolicy: .untilVaultLocks,
            approvalHandler: { request in
                #expect(request.requiresReprompt == true)
                let call = counter.next()
                // Call 1: approves WITHOUT master password (must fail closed)
                if call == 1 {
                    return SSHApprovalDecision(approved: true, ttl: .untilVaultLocks, repromptPassword: nil)
                }
                // Call 2 & 3: supplies verified master password (must succeed, never cached)
                return SSHApprovalDecision(approved: true, ttl: .untilVaultLocks, repromptPassword: password)
            }
        )
        await engine.setSSHAgentManager(server)
        _ = try await engine.unlockWithPassword(password)
        _ = try await engine.setSSHAgentEnabled(true)
        defer { Task { await engine.stopSSHAgentForTeardown() } }

        let fd = Self.connectUnixSocket(at: sockPath)
        #expect(fd >= 0)
        defer { Darwin.close(fd) }

        var signW = SSHWireWriter()
        signW.writeByte(SSHAgentMessageType.signRequest)
        signW.writeLengthPrefixed(pubBlob)
        signW.writeLengthPrefixed(Data("reprompt-payload".utf8))
        signW.writeUInt32(0)

        // 1. Missing reprompt password -> rejected
        #expect(try Self.sendFrame(fd: fd, payload: signW.data).first == SSHAgentMessageType.failure)
        // 2. Valid reprompt password -> signed
        #expect(try Self.sendFrame(fd: fd, payload: signW.data).first == SSHAgentMessageType.signResponse)
        // 3. Second sign still prompts (no caching for reprompt SSH keys)
        #expect(try Self.sendFrame(fd: fd, payload: signW.data).first == SSHAgentMessageType.signResponse)
        #expect(counter.value == 3)
    }

    @Test("Approval panel timeout cancels handler and frees promptInFlight for subsequent requests")
    func approvalTimeoutCancelsHangingPanelAndReleasesPromptSlot() async throws {
        let dir = URL(fileURLWithPath: "/tmp/ov-ssh-timeout-\(UUID().uuidString.prefix(8).lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let sockPath = dir.appendingPathComponent("agent.sock").path
        let db = VaultDatabase(directoryURL: dir)

        let password = "MasterPassword123!"
        let email = "timeout@example.com"
        let kdf = KdfParameters.pbkdf2(iterations: 5_000)
        let mk = try KDF.deriveMasterKey(password: password, email: email, parameters: kdf)
        defer { mk.erase() }
        let stretched = try KeyStretch.stretchMasterKey(mk)
        defer { stretched.erase() }
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let protectedUserKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }

        try await db.saveAccount(StoredAccount(
            id: "u-ssh-to",
            email: email,
            serverURL: "https://vault.test.example",
            kdfConfig: kdf,
            protectedUserKey: protectedUserKey.stringValue
        ))

        let (pem, pubLine, _, pubBlob) = Self.makeOpenSSHEd25519PEM(comment: "timeout-key")
        let draft = PlaintextCipher(
            body: .sshKey(PlaintextSshKey(
                privateKey: pem,
                publicKey: pubLine,
                keyFingerprint: SSHPublicKey.sha256Fingerprint(for: pubBlob)
            )),
            name: "Timeout Key"
        )
        let encReq = try VaultCrypto.encryptCipher(draft, using: userKey)
        _ = try await db.upsertCipher(CipherResponse(id: "ssh-to-1", type: .sshKey, name: encReq.name, sshKey: encReq.sshKey, key: encReq.key, revisionDate: Date()))

        final class State: @unchecked Sendable {
            private let lock = NSLock()
            private var calls = 0
            var didCancelFirst = false
            func nextCall() -> Int { lock.withLock { calls += 1; return calls } }
            func markCancelled() { lock.withLock { didCancelFirst = true } }
            var cancelled: Bool { lock.withLock { didCancelFirst } }
        }
        let state = State()

        let engine = VaultEngine(database: db, configuration: VaultEngine.Configuration(enableAutomaticBackgroundSync: false))
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: sockPath, approvalTimeout: .milliseconds(150)),
            database: db,
            engine: engine,
            approvalPolicy: .askEveryTime,
            approvalHandler: { _ in
                if state.nextCall() == 1 {
                    do {
                        try await Task.sleep(for: .seconds(5))
                    } catch {
                        state.markCancelled()
                    }
                    return SSHApprovalDecision(approved: false)
                }
                return SSHApprovalDecision(approved: true, ttl: .askEveryTime)
            }
        )
        await engine.setSSHAgentManager(server)
        _ = try await engine.unlockWithPassword(password)
        _ = try await engine.setSSHAgentEnabled(true)
        defer { Task { await engine.stopSSHAgentForTeardown() } }

        let fd = Self.connectUnixSocket(at: sockPath)
        #expect(fd >= 0)
        defer { Darwin.close(fd) }

        var signW = SSHWireWriter()
        signW.writeByte(SSHAgentMessageType.signRequest)
        signW.writeLengthPrefixed(pubBlob)
        signW.writeLengthPrefixed(Data("ssh-sign-timeout-test".utf8))
        signW.writeUInt32(0)

        // First request times out and cancels the hanging handler.
        #expect(try Self.sendFrame(fd: fd, payload: signW.data).first == SSHAgentMessageType.failure)
        #expect(state.cancelled == true)

        // Second request immediately succeeds (promptInFlight was properly released).
        #expect(try Self.sendFrame(fd: fd, payload: signW.data).first == SSHAgentMessageType.signResponse)
    }

    @Test("Bitwarden compatibility listens on both sockets, replaces dangling symlinks, and skips active listeners")
    func bitwardenCompatDualListenAndProbeConflict() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ov-ssh-bw-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let primaryPath = dir.appendingPathComponent("agent.sock").path
        let compatPath = dir.appendingPathComponent("bitwarden.sock").path

        let db = VaultDatabase(directoryURL: dir)
        let email = "compat@example.com"
        let password = "MasterPassword123!"
        let kdf = KdfParameters.pbkdf2(iterations: 5_000)
        let masterKey = try KDF.deriveMasterKey(password: password, email: email, parameters: kdf)
        let stretched = try KeyStretch.stretchMasterKey(masterKey)
        let userKey = try SymmetricCryptoKey.random()
        let protectedUserKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }
        defer { masterKey.erase(); stretched.erase(); userKey.erase() }

        try await db.saveAccount(StoredAccount(
            id: "u-compat",
            email: email,
            serverURL: "https://vault.test.example",
            kdfConfig: kdf,
            protectedUserKey: protectedUserKey.stringValue
        ))

        let (pem, pubLine, _, pubBlob) = Self.makeOpenSSHEd25519PEM(comment: "compat-key")
        let draft = PlaintextCipher(
            body: .sshKey(PlaintextSshKey(
                privateKey: pem,
                publicKey: pubLine,
                keyFingerprint: SSHPublicKey.sha256Fingerprint(for: pubBlob)
            )),
            name: "Compat Key"
        )
        let encReq = try VaultCrypto.encryptCipher(draft, using: userKey)
        _ = try await db.upsertCipher(CipherResponse(id: "ssh-bw-1", type: .sshKey, name: encReq.name, sshKey: encReq.sshKey, key: encReq.key, revisionDate: Date()))

        let engine = VaultEngine(
            database: db,
            configuration: VaultEngine.Configuration(enableAutomaticBackgroundSync: false)
        )
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: primaryPath, bitwardenCompatSocketPath: compatPath),
            database: db,
            engine: engine,
            approvalPolicy: .untilVaultLocks,
            authorizeUnlockedOverride: { _ in true }
        )
        await engine.setSSHAgentManager(server)
        _ = try await engine.unlockWithPassword(password)
        defer { Task { await engine.stopSSHAgentForTeardown() } }

        // 1. Place a dangling symlink at compatPath; OpenVault should detect no active listener and take over.
        try FileManager.default.createSymbolicLink(atPath: compatPath, withDestinationPath: dir.appendingPathComponent("missing.sock").path)

        _ = try await engine.setSSHAgentEnabled(true)
        let bothStatus = try await engine.setSSHAgentBitwardenCompatEnabled(true)
        #expect(bothStatus.running == true)
        #expect(bothStatus.bitwardenCompatRunning == true)
        #expect(bothStatus.bitwardenCompatConflict == false)

        // Both sockets serve identities simultaneously.
        let fdPrimary = try Self.connectUnixSocket(at: primaryPath)
        let fdCompat = try Self.connectUnixSocket(at: compatPath)
        defer { Darwin.close(fdPrimary); Darwin.close(fdCompat) }

        let respPrimary = try Self.sendFrame(fd: fdPrimary, payload: Data([SSHAgentMessageType.requestIdentities]))
        let respCompat = try Self.sendFrame(fd: fdCompat, payload: Data([SSHAgentMessageType.requestIdentities]))
        #expect(respPrimary.first == SSHAgentMessageType.identitiesAnswer)
        #expect(respCompat.first == SSHAgentMessageType.identitiesAnswer)

        // Disabling compat stops only compatPath while keeping primaryPath active.
        let primaryOnly = try await engine.setSSHAgentBitwardenCompatEnabled(false)
        #expect(primaryOnly.running == true)
        #expect(primaryOnly.bitwardenCompatRunning == false)
        #expect(!FileManager.default.fileExists(atPath: compatPath))
        let stillAlive = try Self.sendFrame(fd: fdPrimary, payload: Data([SSHAgentMessageType.requestIdentities]))
        #expect(stillAlive.first == SSHAgentMessageType.identitiesAnswer)

        // 2. Bind an external active listener on compatPath; OpenVault must detect it and refuse to clobber it.
        let externalFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(externalFD >= 0)
        var extAddr = sockaddr_un()
        extAddr.sun_family = sa_family_t(AF_UNIX)
        let compatBytes = Array(compatPath.utf8)
        withUnsafeMutableBytes(of: &extAddr.sun_path) { raw in
            for (i, b) in compatBytes.enumerated() { raw[i] = b }
            raw[compatBytes.count] = 0
        }
        let bindRC = withUnsafePointer(to: &extAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(externalFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        #expect(bindRC == 0)
        #expect(Darwin.listen(externalFD, 4) == 0)

        let conflictStatus = try await engine.setSSHAgentBitwardenCompatEnabled(true)
        #expect(conflictStatus.running == true)
        #expect(conflictStatus.bitwardenCompatRunning == false)
        #expect(conflictStatus.bitwardenCompatConflict == true)

        // External listener is still intact and accepting connections.
        let verifyExt = try Self.connectUnixSocket(at: compatPath)
        Darwin.close(verifyExt)

        // Once the external listener shuts down, re-enabling compat cleanly takes over.
        Darwin.close(externalFD)
        let recovered = try await engine.setSSHAgentBitwardenCompatEnabled(true)
        #expect(recovered.bitwardenCompatRunning == true)
        #expect(recovered.bitwardenCompatConflict == false)

        await engine.stopSSHAgentForTeardown()
        #expect(!FileManager.default.fileExists(atPath: primaryPath))
        #expect(!FileManager.default.fileExists(atPath: compatPath))
    }

    @Test("session-bind@openssh.com verifies Ed25519/ECDSA/RSA host keys and scopes approvals by (key, host)")
    func sessionBindVerificationAndHostScopedApprovals() async throws {
        func buildEd25519HostBind(key: Curve25519.Signing.PrivateKey, sessionID: Data, forwarding: Bool) throws -> (payload: Data, fingerprint: String) {
            var pubW = SSHWireWriter()
            pubW.writeString("ssh-ed25519")
            pubW.writeLengthPrefixed(key.publicKey.rawRepresentation)
            let hostBlob = pubW.data

            let rawSig = try key.signature(for: sessionID)
            var sigW = SSHWireWriter()
            sigW.writeString("ssh-ed25519")
            sigW.writeLengthPrefixed(rawSig)

            var bindW = SSHWireWriter()
            bindW.writeLengthPrefixed(hostBlob)
            bindW.writeLengthPrefixed(sessionID)
            bindW.writeLengthPrefixed(sigW.data)
            bindW.writeByte(forwarding ? 1 : 0)
            return (bindW.data, SSHPublicKey.sha256Fingerprint(for: hostBlob))
        }

        // 1. Unit-verify Ed25519, ECDSA P-256, and RSA-2048 session-bind verification + tamper rejection.
        let edKey = Curve25519.Signing.PrivateKey()
        let sid = Data("session-id-32-bytes-0123456789ab".utf8)
        let (edPayload, edFP) = try buildEd25519HostBind(key: edKey, sessionID: sid, forwarding: false)
        var state = SSHSessionBindState()
        #expect(state.apply(payload: edPayload) == true)
        #expect(state.hostFingerprint == edFP)
        #expect(state.isForwarding == false)
        #expect(state.authorizationScopeKey == "local:\(edFP)")

        // Tampered payload leaves state unchanged.
        var tampered = edPayload
        tampered[tampered.count - 5] ^= 0xFF
        #expect(state.apply(payload: tampered) == false)
        #expect(state.hostFingerprint == edFP)

        func encodePositiveMPInt(_ raw: Data) -> Data {
            let trimmed = raw.drop(while: { $0 == 0 })
            var out = Data()
            if let first = trimmed.first, (first & 0x80) != 0 { out.append(0x00) }
            out.append(contentsOf: trimmed)
            return out
        }

        // ECDSA P-256 host key verification.
        let p256Key = P256.Signing.PrivateKey()
        var p256PubW = SSHWireWriter()
        p256PubW.writeString("ecdsa-sha2-nistp256")
        p256PubW.writeString("nistp256")
        p256PubW.writeLengthPrefixed(p256Key.publicKey.x963Representation)
        let p256Sig = try p256Key.signature(for: sid).rawRepresentation
        var p256Inner = SSHWireWriter()
        p256Inner.writeLengthPrefixed(encodePositiveMPInt(Data(p256Sig.prefix(32))))
        p256Inner.writeLengthPrefixed(encodePositiveMPInt(Data(p256Sig.suffix(32))))
        var p256Outer = SSHWireWriter()
        p256Outer.writeString("ecdsa-sha2-nistp256")
        p256Outer.writeLengthPrefixed(p256Inner.data)
        var p256Bind = SSHWireWriter()
        p256Bind.writeLengthPrefixed(p256PubW.data)
        p256Bind.writeLengthPrefixed(sid)
        p256Bind.writeLengthPrefixed(p256Outer.data)
        p256Bind.writeByte(1)
        #expect(state.apply(payload: p256Bind.data) == true)
        #expect(state.isForwarding == true)
        #expect(state.authorizationScopeKey == "forwarded:\(SSHPublicKey.sha256Fingerprint(for: p256PubW.data))")

        // Subsequent non-forwarding bind cannot clear isForwarding.
        #expect(state.apply(payload: edPayload) == true)
        #expect(state.isForwarding == true)
        #expect(state.authorizationScopeKey == "forwarded:\(edFP)")

        // RSA-2048 host key verification (rsa-sha2-256).
        var rsaErr: Unmanaged<CFError>?
        let rsaPriv = try #require(SecKeyCreateRandomKey([
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
        ] as CFDictionary, &rsaErr))
        let rsaPub = try #require(SecKeyCopyPublicKey(rsaPriv))
        let rsaPKCS1 = try #require(SecKeyCopyExternalRepresentation(rsaPub, &rsaErr) as Data?)
        // Parse minimal PKCS#1 SEQUENCE { INTEGER n, INTEGER e } to build OpenSSH ssh-rsa blob.
        func readDERLength(_ data: Data, idx: inout Int) -> Int {
            let first = Int(data[idx]); idx += 1
            if first < 0x80 { return first }
            let count = first & 0x7F
            var len = 0
            for _ in 0..<count { len = (len << 8) | Int(data[idx]); idx += 1 }
            return len
        }
        var dIdx = 0
        #expect(rsaPKCS1[dIdx] == 0x30); dIdx += 1; _ = readDERLength(rsaPKCS1, idx: &dIdx)
        #expect(rsaPKCS1[dIdx] == 0x02); dIdx += 1; let nLen = readDERLength(rsaPKCS1, idx: &dIdx)
        let nBytes = rsaPKCS1[dIdx..<(dIdx + nLen)]; dIdx += nLen
        #expect(rsaPKCS1[dIdx] == 0x02); dIdx += 1; let eLen = readDERLength(rsaPKCS1, idx: &dIdx)
        let eBytes = rsaPKCS1[dIdx..<(dIdx + eLen)]

        var rsaBlobW = SSHWireWriter()
        rsaBlobW.writeString("ssh-rsa")
        rsaBlobW.writeLengthPrefixed(encodePositiveMPInt(Data(eBytes)))
        rsaBlobW.writeLengthPrefixed(encodePositiveMPInt(Data(nBytes)))
        let rsaRawSig = try #require(SecKeyCreateSignature(rsaPriv, .rsaSignatureMessagePKCS1v15SHA256, sid as CFData, &rsaErr) as Data?)
        var rsaSigOuter = SSHWireWriter()
        rsaSigOuter.writeString("rsa-sha2-256")
        rsaSigOuter.writeLengthPrefixed(rsaRawSig)
        var rsaBind = SSHWireWriter()
        rsaBind.writeLengthPrefixed(rsaBlobW.data)
        rsaBind.writeLengthPrefixed(sid)
        rsaBind.writeLengthPrefixed(rsaSigOuter.data)
        rsaBind.writeByte(0)
        var rsaState = SSHSessionBindState()
        #expect(rsaState.apply(payload: rsaBind.data) == true)
        #expect(rsaState.authorizationScopeKey == "local:\(SSHPublicKey.sha256Fingerprint(for: rsaBlobW.data))")

        // 2. End-to-end socket approval isolation by (key, host) across separate connections.
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ov-ssh-host-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let sockPath = dir.appendingPathComponent("agent.sock").path
        let db = VaultDatabase(directoryURL: dir)
        let password = "MasterPassword123!"
        let email = "hostscope@example.com"
        let kdf = KdfParameters.pbkdf2(iterations: 5_000)
        let mk = try KDF.deriveMasterKey(password: password, email: email, parameters: kdf)
        let stretched = try KeyStretch.stretchMasterKey(mk)
        let userKey = try SymmetricCryptoKey.random()
        let protectedUserKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }
        defer { mk.erase(); stretched.erase(); userKey.erase() }

        try await db.saveAccount(StoredAccount(
            id: "u-hostscope",
            email: email,
            serverURL: "https://vault.test.example",
            kdfConfig: kdf,
            protectedUserKey: protectedUserKey.stringValue
        ))

        let (pem, pubLine, _, pubBlob) = Self.makeOpenSSHEd25519PEM(comment: "deploy-key")
        let draft = PlaintextCipher(
            body: .sshKey(PlaintextSshKey(
                privateKey: pem,
                publicKey: pubLine,
                keyFingerprint: SSHPublicKey.sha256Fingerprint(for: pubBlob)
            )),
            name: "Deploy Key"
        )
        let encReq = try VaultCrypto.encryptCipher(draft, using: userKey)
        _ = try await db.upsertCipher(CipherResponse(id: "ssh-host-1", type: .sshKey, name: encReq.name, sshKey: encReq.sshKey, key: encReq.key, revisionDate: Date()))

        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            private var value = 0
            func increment() -> Int { lock.withLock { value += 1; return value } }
            var current: Int { lock.withLock { value } }
        }
        let promptCounter = Counter()

        let engine = VaultEngine(database: db, configuration: VaultEngine.Configuration(enableAutomaticBackgroundSync: false))
        let server = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: sockPath, bitwardenCompatSocketPath: nil, approvalTimeout: .milliseconds(250)),
            database: db,
            engine: engine,
            approvalPolicy: .cache1Hour,
            approvalHandler: { _ in
                _ = promptCounter.increment()
                return SSHApprovalDecision(approved: true, ttl: .cache1Hour)
            }
        )
        await engine.setSSHAgentManager(server)
        _ = try await engine.unlockWithPassword(password)
        _ = try await engine.setSSHAgentEnabled(true)
        defer { Task { await engine.stopSSHAgentForTeardown() } }

        func sendSessionBind(fd: Int32, payload: Data) throws -> UInt8? {
            var ext = SSHWireWriter()
            ext.writeByte(SSHAgentMessageType.extensionRequest)
            ext.writeString(SSHSessionBindState.extensionName)
            var frame = ext.data
            frame.append(payload)
            return try Self.sendFrame(fd: fd, payload: frame).first
        }

        func makeSignPayload() -> Data {
            var w = SSHWireWriter()
            w.writeByte(SSHAgentMessageType.signRequest)
            w.writeLengthPrefixed(pubBlob)
            w.writeLengthPrefixed(Data("ssh-host-scope-test".utf8))
            w.writeUInt32(0)
            return w.data
        }

        let hostA = Curve25519.Signing.PrivateKey()
        let hostB = Curve25519.Signing.PrivateKey()
        let (bindA1, _) = try buildEd25519HostBind(key: hostA, sessionID: Data("sid-a-1".utf8), forwarding: false)
        let (bindA2, _) = try buildEd25519HostBind(key: hostA, sessionID: Data("sid-a-2".utf8), forwarding: false)
        let (bindB1, _) = try buildEd25519HostBind(key: hostB, sessionID: Data("sid-b-1".utf8), forwarding: false)
        let (bindAFwd, _) = try buildEd25519HostBind(key: hostA, sessionID: Data("sid-a-fwd".utf8), forwarding: true)

        // Connection 1 -> Host A (local): prompts once (count = 1).
        let fd1 = Self.connectUnixSocket(at: sockPath)
        #expect(fd1 >= 0)
        defer { Darwin.close(fd1) }
        #expect(try sendSessionBind(fd: fd1, payload: bindA1) == SSHAgentMessageType.success)
        #expect(try Self.sendFrame(fd: fd1, payload: makeSignPayload()).first == SSHAgentMessageType.signResponse)
        #expect(promptCounter.current == 1)

        // Connection 2 -> Same Host A (local, new connection): hits (key, hostA) cache without prompting (count = 1).
        let fd2 = Self.connectUnixSocket(at: sockPath)
        #expect(fd2 >= 0)
        defer { Darwin.close(fd2) }
        #expect(try sendSessionBind(fd: fd2, payload: bindA2) == SSHAgentMessageType.success)
        #expect(try Self.sendFrame(fd: fd2, payload: makeSignPayload()).first == SSHAgentMessageType.signResponse)
        #expect(promptCounter.current == 1)

        // Connection 3 -> Different Host B (local): isolated host prompts again (count = 2).
        let fd3 = Self.connectUnixSocket(at: sockPath)
        #expect(fd3 >= 0)
        defer { Darwin.close(fd3) }
        #expect(try sendSessionBind(fd: fd3, payload: bindB1) == SSHAgentMessageType.success)
        #expect(try Self.sendFrame(fd: fd3, payload: makeSignPayload()).first == SSHAgentMessageType.signResponse)
        #expect(promptCounter.current == 2)

        // Connection 4 -> Host A via agent forwarding (`ssh -A`): isolated from local direct auth (count = 3).
        let fd4 = Self.connectUnixSocket(at: sockPath)
        #expect(fd4 >= 0)
        defer { Darwin.close(fd4) }
        #expect(try sendSessionBind(fd: fd4, payload: bindAFwd) == SSHAgentMessageType.success)
        #expect(try Self.sendFrame(fd: fd4, payload: makeSignPayload()).first == SSHAgentMessageType.signResponse)
        #expect(promptCounter.current == 3)
    }
}
#endif
