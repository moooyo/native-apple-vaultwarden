import Foundation
import os
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("BitwardenAPIClient")
struct BitwardenAPIClientTests {

    private func makeEncString(_ label: String = "test") -> EncString {
        EncString(
            type: .aesCbc256_HmacSha256_B64,
            iv: Data(repeating: 0x11, count: 16),
            ciphertext: Data(label.utf8) + Data(repeating: 0x22, count: 16),
            mac: Data(repeating: 0x33, count: 32)
        )
    }

    private func makeClient(
        host: String,
        accountID: String = "acct-1",
        token: String = "tok-initial",
        refreshHandler: TokenRefreshHandler? = nil
    ) async throws -> (BitwardenAPIClient, AccountSessionLease) {
        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)
        let transport = HTTPTransport(baseConfiguration: StubURLProtocol.makeStubSessionConfiguration())
        let auth = AuthMiddleware()
        let lease = AccountSessionLease(accountID: accountID, sessionID: UUID(), generation: 1)
        await auth.installGrant(
            accountID: accountID,
            lease: lease,
            grant: AccessGrant(token: token, expiresIn: 3600)
        )
        let client = BitwardenAPIClient(
            environment: env,
            transport: transport,
            authMiddleware: auth,
            refreshHandler: refreshHandler
        )
        return (client, lease)
    }

    @Test("Unauthenticated endpoints: alive, config, prelogin, passwordToken, 2FA challenge, refreshToken, deviceLoginToken, email 2FA, passwordHint")
    func unauthenticatedEndpoints() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let captured = OSAllocatedUnfairLock<[(String, String, [String: String], String)]>(initialState: [])

        StubURLProtocol.register(host: host) { request, body in
            let path = request.url?.path ?? ""
            let method = request.httpMethod ?? ""
            let headers = request.allHTTPHeaderFields ?? [:]
            let bodyStr = String(decoding: body, as: UTF8.self)
            captured.withLock { $0.append((method, path, headers, bodyStr)) }

            switch (method, path) {
            case ("GET", "/api/alive"):
                return .response(statusCode: 200, body: Data("\"2026-12-09T00:00:00Z\"".utf8))
            case ("GET", "/api/config"):
                return .response(
                    statusCode: 200,
                    body: Data(#"{"Version":"2026.1.0","GitHash":"abc123","FeatureStates":{"ssh-agent":true}}"#.utf8)
                )
            case ("POST", "/identity/accounts/prelogin"):
                return .response(
                    statusCode: 200,
                    body: Data(#"{"Kdf":1,"KdfIterations":3,"KdfMemory":64,"KdfParallelism":4}"#.utf8)
                )
            case ("POST", "/identity/connect/token"):
                if bodyStr.contains("grant_type=refresh_token") {
                    if bodyStr.contains("revoked-refresh") {
                        return .response(
                            statusCode: 400,
                            body: Data(#"{"error":"invalid_grant","error_description":"Refresh token revoked"}"#.utf8)
                        )
                    }
                    return .response(
                        statusCode: 200,
                        body: Data(#"{"access_token":"refreshed-tok","expires_in":3600,"refresh_token":"new-rt","token_type":"Bearer"}"#.utf8)
                    )
                }
                if bodyStr.contains("authRequest=req-99") {
                    return .response(
                        statusCode: 200,
                        body: Data(#"{"access_token":"device-tok","expires_in":3600,"token_type":"Bearer"}"#.utf8)
                    )
                }
                if !bodyStr.contains("twoFactorToken=") {
                    return .response(
                        statusCode: 400,
                        body: Data(#"{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0","1"],"TwoFactorProviders2":{"0":null,"1":{"Email":"u***@example.com"}}}"#.utf8)
                    )
                }
                return .response(
                    statusCode: 200,
                    body: Data(#"{"access_token":"pw-tok","expires_in":3600,"refresh_token":"rt-1","twoFactorToken":"rem-1","token_type":"Bearer"}"#.utf8)
                )
            case ("POST", "/api/two-factor/send-email-login"):
                return .response(statusCode: 200)
            case ("POST", "/api/accounts/password-hint"):
                return .response(statusCode: 200)
            default:
                return .response(statusCode: 404)
            }
        }

        let (client, _) = try await makeClient(host: host)
        let device = DeviceMetadata(
            type: DeviceMetadata.DeviceType.macOSDesktop,
            identifier: "dev-uuid-1",
            name: "MacBook Pro"
        )

        try await client.alive()

        let cfg = try await client.config()
        #expect(cfg.version == "2026.1.0")
        #expect(cfg.featureStates?["ssh-agent"] == true)

        let prelogin = try await client.prelogin(email: "User@Example.com")
        #expect(prelogin.kdfType == .argon2id)
        #expect(prelogin.kdfIterations == 3)
        #expect(prelogin.kdfMemory == 64)
        #expect(prelogin.kdfParallelism == 4)

        // Password login returning 2FA challenge
        do {
            _ = try await client.passwordToken(
                email: "User@Example.com",
                masterPasswordHash: "a+b/c==",
                device: device
            )
            Issue.record("Expected twoFactorRequired error")
        } catch let error as NetworkingError {
            #expect(error == .twoFactorRequired(
                providers: [.authenticator, .email],
                details: ["Email": "u***@example.com"]
            ))
        }

        // Password login with 2FA code succeeds and properly percent-encodes Base64 hash (+, /, =)
        let pwToken = try await client.passwordToken(
            email: "User@Example.com",
            masterPasswordHash: "a+b/c==",
            device: device,
            twoFactor: TwoFactorLoginRequest(provider: .authenticator, token: "123456", remember: true)
        )
        #expect(pwToken.accessToken == "pw-tok")
        #expect(pwToken.refreshToken == "rt-1")
        #expect(pwToken.twoFactorToken == "rem-1")

        // Verify Auth-Email Base64URL header & strict form encoding of password hash
        let tokenRequest = try #require(captured.withLock { list in
            list.last(where: { $0.1 == "/identity/connect/token" })
        })
        #expect(tokenRequest.2["Auth-Email"] == Base64URL.encode(Data("user@example.com".utf8)))
        #expect(tokenRequest.3.contains("password=a%2Bb%2Fc%3D%3D"))
        #expect(tokenRequest.3.contains("twoFactorProvider=0"))
        #expect(tokenRequest.3.contains("twoFactorToken=123456"))
        #expect(tokenRequest.3.contains("twoFactorRemember=1"))

        // Refresh token success and revoked error
        let refreshed = try await client.refreshToken("rt-1", device: device)
        #expect(refreshed.accessToken == "refreshed-tok")

        await #expect(throws: NetworkingError.unauthorized(message: "Refresh token revoked")) {
            _ = try await client.refreshToken("revoked-refresh", device: device)
        }

        // Device login token
        let deviceTok = try await client.deviceLoginToken(
            email: "User@Example.com",
            requestID: "req-99",
            accessCode: "code-xyz",
            device: device
        )
        #expect(deviceTok.accessToken == "device-tok")

        // Email 2FA & password hint
        try await client.sendTwoFactorEmailLogin(email: "User@Example.com", masterPasswordHash: "hash")
        try await client.passwordHint(email: "User@Example.com")
    }

    @Test("Revision date, sync with 401 auto-refresh retry, and profile")
    func revisionDateSyncAndProfile() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let encName = makeEncString("Vault Item")
        let syncCallCount = OSAllocatedUnfairLock<Int>(initialState: 0)

        StubURLProtocol.register(host: host) { request, _ in
            let path = request.url?.path ?? ""
            let auth = request.value(forHTTPHeaderField: "Authorization")

            switch path {
            case "/api/accounts/revision-date":
                return .response(statusCode: 200, body: Data("1733702400000".utf8))
            case "/api/sync":
                let n = syncCallCount.withLock { c -> Int in
                    c += 1
                    return c
                }
                if n == 1 {
                    #expect(auth == "Bearer tok-initial")
                    return .response(statusCode: 401, body: Data(#"{"message":"Token expired"}"#.utf8))
                }
                #expect(auth == "Bearer tok-after-401")
                #expect(request.url?.query == "excludeDomains=true")
                let json = """
                {
                  "Profile": { "Id": "u1", "Email": "user@example.com", "Organizations": [] },
                  "Ciphers": [{
                    "Id": "c1",
                    "Type": 1,
                    "Name": "\(encName.stringValue)",
                    "Favorite": false,
                    "Reprompt": 0,
                    "RevisionDate": "2026-12-09T01:02:03.1234567Z"
                  }],
                  "Folders": [],
                  "Collections": [],
                  "Sends": []
                }
                """
                return .response(statusCode: 200, body: Data(json.utf8))
            case "/api/accounts/profile":
                return .response(
                    statusCode: 200,
                    body: Data(#"{"id":"u1","email":"user@example.com","name":"Alice","organizations":[]}"#.utf8)
                )
            default:
                return .response(statusCode: 404)
            }
        }

        let (client, lease) = try await makeClient(host: host) { _, _ in
            AccessGrant(token: "tok-after-401", expiresIn: 3600)
        }

        let rev = try await client.revisionDate(accountID: "acct-1", lease: lease)
        #expect(rev.rawMilliseconds == 1_733_702_400_000)

        let syncResp = try await client.sync(accountID: "acct-1", lease: lease)
        #expect(syncResp.profile.id == "u1")
        #expect(syncResp.ciphers.count == 1)
        #expect(syncResp.ciphers[0].id == "c1")
        #expect(syncCallCount.withLock { $0 } == 2)

        let prof = try await client.profile(accountID: "acct-1", lease: lease)
        #expect(prof.email == "user@example.com")
        #expect(prof.name == "Alice")
    }

    @Test("Cipher CRUD, unconfirmed create protection, no 401 double-POST, and path traversal guard")
    func cipherCRUDEndpoints() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let encName = makeEncString("My Login")
        let cipherJSON = """
        {"id":"c-42","type":1,"name":"\(encName.stringValue)","favorite":false,"reprompt":0,"revisionDate":"2026-12-09T00:00:00Z"}
        """
        let postAttempts = OSAllocatedUnfairLock<Int>(initialState: 0)
        let createMode = OSAllocatedUnfairLock<String>(initialState: "ok")

        StubURLProtocol.register(host: host) { request, _ in
            let method = request.httpMethod ?? ""
            let path = request.url?.path ?? ""

            switch (method, path) {
            case ("POST", "/api/ciphers"):
                postAttempts.withLock { $0 += 1 }
                let mode = createMode.withLock { $0 }
                switch mode {
                case "timeout":
                    return .error(URLError(.timedOut))
                case "401":
                    return .response(statusCode: 401, body: Data(#"{"message":"Unauthorized"}"#.utf8))
                default:
                    return .response(statusCode: 200, body: Data(cipherJSON.utf8))
                }
            case ("POST", "/api/ciphers/create"):
                return .response(statusCode: 200, body: Data(cipherJSON.utf8))
            case ("PUT", "/api/ciphers/c-42"):
                return .response(statusCode: 200, body: Data(cipherJSON.utf8))
            case ("DELETE", "/api/ciphers/c-42"):
                return .response(statusCode: 200)
            case ("PUT", "/api/ciphers/c-42/delete"):
                return .response(statusCode: 200)
            case ("PUT", "/api/ciphers/c-42/restore"):
                return .response(statusCode: 200, body: Data(cipherJSON.utf8))
            case ("PUT", "/api/ciphers/c-42/archive"):
                return .response(statusCode: 200, body: Data(cipherJSON.utf8))
            case ("PUT", "/api/ciphers/c-42/unarchive"):
                return .response(statusCode: 200, body: Data(cipherJSON.utf8))
            default:
                return .response(statusCode: 404)
            }
        }

        let (client, lease) = try await makeClient(host: host) { _, _ in
            AccessGrant(token: "tok-refreshed", expiresIn: 3600)
        }
        let req = CipherRequest(type: .login, name: encName)

        let created = try await client.createCipher(req, accountID: "acct-1", lease: lease)
        #expect(created.id == "c-42")

        // Timeout during createCipher -> .cipherCreateUnconfirmed
        createMode.withLock { $0 = "timeout" }
        await #expect(throws: NetworkingError.cipherCreateUnconfirmed) {
            _ = try await client.createCipher(req, accountID: "acct-1", lease: lease)
        }

        // 401 during createCipher does NOT double-POST (allowRetryOn401: false)
        postAttempts.withLock { $0 = 0 }
        createMode.withLock { $0 = "401" }
        await #expect(throws: NetworkingError.unauthorized(message: "Unauthorized")) {
            _ = try await client.createCipher(req, accountID: "acct-1", lease: lease)
        }
        #expect(postAttempts.withLock { $0 } == 1)

        // Collections create, update, soft-delete, restore, archive, unarchive, delete
        let colCreated = try await client.createCipherWithCollections(
            CipherCreateWithCollectionsRequest(cipher: req, collectionIds: ["col-1"]),
            accountID: "acct-1",
            lease: lease
        )
        #expect(colCreated.id == "c-42")

        _ = try await client.updateCipher(id: "c-42", request: req, accountID: "acct-1", lease: lease)
        try await client.softDeleteCipher(id: "c-42", accountID: "acct-1", lease: lease)
        _ = try await client.restoreCipher(id: "c-42", accountID: "acct-1", lease: lease)
        _ = try await client.archiveCipher(id: "c-42", accountID: "acct-1", lease: lease)
        _ = try await client.unarchiveCipher(id: "c-42", accountID: "acct-1", lease: lease)
        try await client.deleteCipher(id: "c-42", accountID: "acct-1", lease: lease)

        // Path traversal rejected before transport
        await #expect(throws: NetworkingError.invalidPathComponent("../admin")) {
            try await client.deleteCipher(id: "../admin", accountID: "acct-1", lease: lease)
        }
    }

    @Test("Folders, Sends (direct & Azure streaming upload), Attachments, and Pagination guard")
    func foldersSendsAndAttachments() async throws {
        let host = TestFixtures.uniqueHost()
        let azureHost = TestFixtures.uniqueHost()
        defer {
            StubURLProtocol.unregister(host: host)
            StubURLProtocol.unregister(host: azureHost)
        }

        let enc = makeEncString("Secret")
        let folderJSON = #"{"id":"f-1","name":"\#(enc.stringValue)","revisionDate":"2026-12-09T00:00:00Z"}"#
        let sendJSON = """
        {"id":"s-1","accessId":"acc-1","type":0,"key":"\(enc.stringValue)","name":"\(enc.stringValue)","accessCount":0,"disabled":false,"revisionDate":"2026-12-09T00:00:00Z","deletionDate":"2026-12-16T00:00:00Z"}
        """
        let folderReturnPaginated = OSAllocatedUnfairLock<Bool>(initialState: false)
        let uploadedMultipartBodies = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let azureAuthHeader = OSAllocatedUnfairLock<String?>(initialState: "UNSET")
        let azureBlobType = OSAllocatedUnfairLock<String?>(initialState: nil)

        StubURLProtocol.register(host: host) { request, body in
            let method = request.httpMethod ?? ""
            let path = request.url?.path ?? ""

            switch (method, path) {
            case ("GET", "/api/folders"):
                if folderReturnPaginated.withLock({ $0 }) {
                    return .response(statusCode: 200, body: Data(#"{"data":[\#(folderJSON)],"continuationToken":"page-2"}"#.utf8))
                }
                return .response(statusCode: 200, body: Data(#"{"data":[\#(folderJSON)]}"#.utf8))
            case ("POST", "/api/folders"), ("PUT", "/api/folders/f-1"):
                return .response(statusCode: 200, body: Data(folderJSON.utf8))
            case ("DELETE", "/api/folders/f-1"):
                return .response(statusCode: 200)
            case ("GET", "/api/sends"):
                return .response(statusCode: 200, body: Data(#"{"data":[\#(sendJSON)]}"#.utf8))
            case ("POST", "/api/sends"), ("PUT", "/api/sends/s-1"), ("PUT", "/api/sends/s-1/remove-password"):
                return .response(statusCode: 200, body: Data(sendJSON.utf8))
            case ("POST", "/api/sends/file/v2"):
                let uploadResp = #"{"fileUploadType":0,"url":"https://\#(host)/api/sends/s-1/file/file-1","sendResponse":\#(sendJSON)}"#
                return .response(statusCode: 200, body: Data(uploadResp.utf8))
            case ("POST", "/api/sends/s-1/file/file-1"):
                uploadedMultipartBodies.withLock { $0.append(body) }
                return .response(statusCode: 200)
            case ("DELETE", "/api/sends/s-1"):
                return .response(statusCode: 200)
            case ("POST", "/api/ciphers/c-1/attachment/v2"):
                let attResp = #"{"attachmentId":"att-1","url":"https://\#(host)/api/ciphers/c-1/attachment/att-1","fileUploadType":0}"#
                return .response(statusCode: 200, body: Data(attResp.utf8))
            case ("POST", "/api/ciphers/c-1/attachment/att-1"):
                uploadedMultipartBodies.withLock { $0.append(body) }
                return .response(statusCode: 200)
            case ("GET", "/api/ciphers/c-1/attachment/att-1"):
                let infoResp = #"{"id":"att-1","url":"https://\#(host)/download/att-1","fileName":"\#(enc.stringValue)","size":42}"#
                return .response(statusCode: 200, body: Data(infoResp.utf8))
            case ("DELETE", "/api/ciphers/c-1/attachment/att-1"):
                return .response(statusCode: 200)
            default:
                return .response(statusCode: 404)
            }
        }

        StubURLProtocol.register(host: azureHost) { request, _ in
            azureAuthHeader.withLock { $0 = request.value(forHTTPHeaderField: "Authorization") }
            azureBlobType.withLock { $0 = request.value(forHTTPHeaderField: "x-ms-blob-type") }
            return .response(statusCode: 201)
        }

        let (client, lease) = try await makeClient(host: host)

        // Folders + paginationUnsupported
        let folderList = try await client.folders(accountID: "acct-1", lease: lease)
        #expect(folderList.count == 1)
        #expect(folderList[0].id == "f-1")

        folderReturnPaginated.withLock { $0 = true }
        await #expect(throws: NetworkingError.paginationUnsupported) {
            _ = try await client.folders(accountID: "acct-1", lease: lease)
        }

        _ = try await client.createFolder(FolderRequest(name: enc), accountID: "acct-1", lease: lease)
        _ = try await client.updateFolder(id: "f-1", request: FolderRequest(name: enc), accountID: "acct-1", lease: lease)
        try await client.deleteFolder(id: "f-1", accountID: "acct-1", lease: lease)

        // Sends
        let sendList = try await client.sends(accountID: "acct-1", lease: lease)
        #expect(sendList.count == 1)
        let sendReq = SendRequest(type: .text, key: enc, name: enc, deletionDate: Date())
        _ = try await client.createTextSend(sendReq, accountID: "acct-1", lease: lease)
        let fileSendResp = try await client.createFileSend(sendReq, accountID: "acct-1", lease: lease)
        #expect(fileSendResp.sendResponse.id == "s-1")

        // Create temp file for streaming upload tests
        let tempFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("vault-network-test-\(UUID().uuidString).bin")
        let payloadBytes = Data("ENCRYPTED-FILE-CONTENT-12345".utf8)
        try payloadBytes.write(to: tempFile)
        defer { try? FileManager.default.removeItem(at: tempFile) }

        try await client.uploadSendFile(
            sendID: "s-1",
            fileID: "file-1",
            fileURL: tempFile,
            uploadType: .direct,
            accountID: "acct-1",
            lease: lease
        )

        // Azure upload does NOT leak Bearer token and sets x-ms-blob-type: BlockBlob
        try await client.uploadSendFile(
            sendID: "s-1",
            fileID: "file-1",
            fileURL: tempFile,
            uploadURL: URL(string: "https://\(azureHost)/blob/file-1?sig=abc")!,
            uploadType: .azure,
            accountID: "acct-1",
            lease: lease
        )
        #expect(azureAuthHeader.withLock { $0 } == nil)
        #expect(azureBlobType.withLock { $0 } == "BlockBlob")

        _ = try await client.updateSend(id: "s-1", request: sendReq, accountID: "acct-1", lease: lease)
        _ = try await client.removeSendPassword(id: "s-1", accountID: "acct-1", lease: lease)
        try await client.deleteSend(id: "s-1", accountID: "acct-1", lease: lease)

        // Attachments
        let attCreate = try await client.createAttachment(
            cipherID: "c-1",
            request: AttachmentUploadRequest(key: enc, fileName: enc, fileSize: payloadBytes.count),
            accountID: "acct-1",
            lease: lease
        )
        #expect(attCreate.attachmentId == "att-1")

        try await client.uploadAttachment(
            cipherID: "c-1",
            attachmentID: "att-1",
            fileURL: tempFile,
            uploadType: .direct,
            accountID: "acct-1",
            lease: lease
        )

        let bodies = uploadedMultipartBodies.withLock { $0 }
        #expect(bodies.count == 2)
        for body in bodies {
            let text = String(decoding: body, as: UTF8.self)
            #expect(text.contains("ENCRYPTED-FILE-CONTENT-12345"))
            #expect(text.contains("name=\"data\""))
        }

        let dlInfo = try await client.attachmentDownloadInfo(
            cipherID: "c-1",
            attachmentID: "att-1",
            accountID: "acct-1",
            lease: lease
        )
        #expect(dlInfo.id == "att-1")
        #expect(dlInfo.size == "42")

        try await client.deleteAttachment(cipherID: "c-1", attachmentID: "att-1", accountID: "acct-1", lease: lease)
    }

    @Test("Account security endpoints (2FA, Device Approval) and 429 Retry-After")
    func accountSecurityAndRetryAfter() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        StubURLProtocol.register(host: host) { request, _ in
            let method = request.httpMethod ?? ""
            let path = request.url?.path ?? ""

            switch (method, path) {
            case ("GET", "/api/two-factor"):
                return .response(statusCode: 200, body: Data(#"{"data":[{"enabled":true,"type":0},{"enabled":false,"type":1}]}"#.utf8))
            case ("POST", "/api/two-factor/get-authenticator"):
                return .response(statusCode: 200, body: Data(#"{"enabled":false,"key":"BASE32SECRET"}"#.utf8))
            case ("PUT", "/api/two-factor/authenticator"):
                return .response(statusCode: 200, body: Data(#"{"enabled":true,"key":"BASE32SECRET"}"#.utf8))
            case ("DELETE", "/api/two-factor/authenticator"):
                return .response(statusCode: 200, body: Data(#"{"enabled":false,"type":0}"#.utf8))
            case ("GET", "/api/auth-requests/pending"):
                return .response(statusCode: 200, body: Data(#"{"data":[{"id":"ar-1","publicKey":"pk-b64","requestDeviceType":7}]}"#.utf8))
            case ("PUT", "/api/auth-requests/ar-1"):
                return .response(statusCode: 200, body: Data(#"{"id":"ar-1","publicKey":"pk-b64","requestApproved":true}"#.utf8))
            case ("GET", "/api/alive"):
                return .response(
                    statusCode: 429,
                    headers: ["Retry-After": "45"],
                    body: Data(#"{"message":"Slow down"}"#.utf8)
                )
            default:
                return .response(statusCode: 404)
            }
        }

        let (client, lease) = try await makeClient(host: host)

        let providers = try await client.twoFactorProviders(accountID: "acct-1", lease: lease)
        #expect(providers.count == 2)
        #expect(providers[0] == TwoFactorProviderResponse(enabled: true, type: .authenticator))

        let setup = try await client.verifyTwoFactor(
            provider: .authenticator,
            request: TwoFactorVerifyRequest(masterPasswordHash: "hash"),
            accountID: "acct-1",
            lease: lease
        )
        #expect(setup.key == "BASE32SECRET")

        let enabled = try await client.enableAuthenticator(
            TwoFactorAuthenticatorRequest(token: "123456", key: "BASE32SECRET", masterPasswordHash: "hash"),
            accountID: "acct-1",
            lease: lease
        )
        #expect(enabled.enabled == true)

        let disabled = try await client.disableTwoFactor(
            TwoFactorDisableRequest(type: .authenticator, masterPasswordHash: "hash"),
            accountID: "acct-1",
            lease: lease
        )
        #expect(disabled.enabled == false)

        let pending = try await client.deviceApprovalPending(accountID: "acct-1", lease: lease)
        #expect(pending.count == 1)
        #expect(pending[0].id == "ar-1")
        #expect(pending[0].requestDeviceType == "7")

        let responded = try await client.respondDeviceApproval(
            id: "ar-1",
            request: .deny(deviceIdentifier: "dev-1"),
            accountID: "acct-1",
            lease: lease
        )
        #expect(responded.requestApproved == true)

        // 429 Retry-After parsing
        await #expect(throws: NetworkingError.httpStatus(429, message: "Slow down", retryAfter: 45)) {
            try await client.alive()
        }
    }

    @Test("External upload keeps server SPKI pin for same-origin targets and blocks SSRF upload URLs")
    func externalUploadPinningAndSSRFGuard() async throws {
        let splitEnv = try ServerEnvironment(
            baseURL: URL(string: "https://vault.bitwarden.com")!,
            identityURL: URL(string: "https://identity.bitwarden.com")!,
            apiURL: URL(string: "https://api.bitwarden.com")!
        )

        #expect(try splitEnv.validateDownloadURL(
            URL(string: "https://api.bitwarden.com/uploads/blob-1")!
        ).isSameOrigin == true)
        #expect(try splitEnv.validateDownloadURL(
            URL(string: "https://VAULT.BITWARDEN.COM./uploads/blob-1")!
        ).isSameOrigin == true)
        #expect(try splitEnv.validateDownloadURL(
            URL(string: "https://account.blob.core.windows.net/container/blob")!
        ).isSameOrigin == false)

        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let (client, lease) = try await makeClient(host: host)
        let tempFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("vault-ssrf-test-\(UUID().uuidString).bin")
        try Data("encrypted".utf8).write(to: tempFile)
        defer { try? FileManager.default.removeItem(at: tempFile) }

        let metadataURL = URL(string: "https://169.254.169.254/latest/meta-data/")!
        await #expect(throws: NetworkingError.invalidServerURL) {
            try await client.uploadSendFile(
                sendID: "s-1",
                fileID: "f-1",
                fileURL: tempFile,
                uploadURL: metadataURL,
                uploadType: .azure,
                accountID: "acct-1",
                lease: lease
            )
        }
        await #expect(throws: NetworkingError.invalidServerURL) {
            try await client.uploadAttachment(
                cipherID: "c-1",
                attachmentID: "att-1",
                fileURL: tempFile,
                uploadURL: metadataURL,
                uploadType: .azure,
                accountID: "acct-1",
                lease: lease
            )
        }
    }

    @Test("Non-idempotent POST/mutation endpoints never retry on HTTP 401")
    func nonIdempotentMutationsDoNotRetryOn401() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let attempts = OSAllocatedUnfairLock<[String: Int]>(initialState: [:])
        let refreshCalls = OSAllocatedUnfairLock<Int>(initialState: 0)

        StubURLProtocol.register(host: host) { request, _ in
            let key = "\(request.httpMethod ?? "") \(request.url?.path ?? "")"
            attempts.withLock { $0[key, default: 0] += 1 }
            return .response(statusCode: 401, body: Data(#"{"message":"Token rejected"}"#.utf8))
        }

        let (client, lease) = try await makeClient(host: host) { _, _ in
            refreshCalls.withLock { $0 += 1 }
            return AccessGrant(token: "refreshed-tok", expiresIn: 3600)
        }

        let enc = makeEncString("secret")
        let tempFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("no-retry-401-\(UUID().uuidString).bin")
        try Data("encrypted-payload".utf8).write(to: tempFile)
        defer { try? FileManager.default.removeItem(at: tempFile) }

        let textSendReq = SendRequest(type: .text, key: enc, name: enc, deletionDate: Date(timeIntervalSinceNow: 3600))
        let fileSendReq = SendRequest(type: .file, key: enc, name: enc, deletionDate: Date(timeIntervalSinceNow: 3600))

        await #expect(throws: NetworkingError.unauthorized(message: "Token rejected")) {
            _ = try await client.createFolder(FolderRequest(name: enc), accountID: "acct-1", lease: lease)
        }
        await #expect(throws: NetworkingError.unauthorized(message: "Token rejected")) {
            _ = try await client.createTextSend(textSendReq, accountID: "acct-1", lease: lease)
        }
        await #expect(throws: NetworkingError.unauthorized(message: "Token rejected")) {
            _ = try await client.createFileSend(fileSendReq, accountID: "acct-1", lease: lease)
        }
        await #expect(throws: NetworkingError.unauthorized(message: "Token rejected")) {
            _ = try await client.createAttachment(
                cipherID: "c-1",
                request: AttachmentUploadRequest(key: enc, fileName: enc, fileSize: 17),
                accountID: "acct-1",
                lease: lease
            )
        }
        await #expect(throws: NetworkingError.unauthorized(message: "Token rejected")) {
            try await client.uploadAttachment(
                cipherID: "c-1",
                attachmentID: "att-1",
                fileURL: tempFile,
                uploadType: .direct,
                accountID: "acct-1",
                lease: lease
            )
        }
        await #expect(throws: NetworkingError.unauthorized(message: "Token rejected")) {
            try await client.changeMasterPassword(
                ChangeMasterPasswordRequest(
                    masterPasswordHash: "old-hash",
                    newMasterPasswordHash: "new-hash",
                    masterPasswordHint: nil,
                    key: enc.stringValue
                ),
                accountID: "acct-1",
                lease: lease
            )
        }
        let kdfSpec = KDFSpecPayload(kdfType: KdfType.argon2id.rawValue, iterations: 3, memory: 64, parallelism: 4)
        await #expect(throws: NetworkingError.unauthorized(message: "Token rejected")) {
            try await client.changeKDF(
                ChangeKDFRequest(
                    masterPasswordHash: "old-hash",
                    authenticationData: KDFAuthenticationDataPayload(
                        kdf: kdfSpec,
                        masterPasswordAuthenticationHash: "new-hash",
                        salt: "user@example.com"
                    ),
                    unlockData: KDFUnlockDataPayload(
                        kdf: kdfSpec,
                        masterKeyWrappedUserKey: enc.stringValue,
                        salt: "user@example.com"
                    )
                ),
                accountID: "acct-1",
                lease: lease
            )
        }
        await #expect(throws: NetworkingError.unauthorized(message: "Token rejected")) {
            _ = try await client.enableAuthenticator(
                TwoFactorAuthenticatorRequest(token: "123456", key: "BASE32", masterPasswordHash: "hash"),
                accountID: "acct-1",
                lease: lease
            )
        }

        let recorded = attempts.withLock { $0 }
        #expect(recorded["POST /api/folders"] == 1)
        #expect(recorded["POST /api/sends"] == 1)
        #expect(recorded["POST /api/sends/file/v2"] == 1)
        #expect(recorded["POST /api/ciphers/c-1/attachment/v2"] == 1)
        #expect(recorded["POST /api/ciphers/c-1/attachment/att-1"] == 1)
        #expect(recorded["POST /api/accounts/password"] == 1)
        #expect(recorded["POST /api/accounts/kdf"] == 1)
        #expect(recorded["PUT /api/two-factor/authenticator"] == 1)
        #expect(refreshCalls.withLock { $0 } == 0)
    }

    @Test("Bounded 429 Retry-After retries idempotent GET once when delay <= 5s and never retries POST or large delays")
    func bounded429RetryAfterBehavior() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let revAttempts = OSAllocatedUnfairLock<Int>(initialState: 0)
        let folderPostAttempts = OSAllocatedUnfairLock<Int>(initialState: 0)
        let profileAttempts = OSAllocatedUnfairLock<Int>(initialState: 0)

        StubURLProtocol.register(host: host) { request, _ in
            switch (request.httpMethod, request.url?.path) {
            case ("GET", "/api/accounts/revision-date"):
                let n = revAttempts.withLock { c -> Int in c += 1; return c }
                if n == 1 {
                    return .response(
                        statusCode: 429,
                        headers: ["Retry-After": "0"],
                        body: Data(#"{"message":"Rate limited"}"#.utf8)
                    )
                }
                return .response(statusCode: 200, body: Data("1733702400000".utf8))
            case ("GET", "/api/accounts/profile"):
                profileAttempts.withLock { $0 += 1 }
                return .response(
                    statusCode: 429,
                    headers: ["Retry-After": "30"],
                    body: Data(#"{"message":"Too long"}"#.utf8)
                )
            case ("POST", "/api/folders"):
                folderPostAttempts.withLock { $0 += 1 }
                return .response(
                    statusCode: 429,
                    headers: ["Retry-After": "0"],
                    body: Data(#"{"message":"Write limited"}"#.utf8)
                )
            default:
                return .response(statusCode: 404)
            }
        }

        let (client, lease) = try await makeClient(host: host)

        // Idempotent GET with Retry-After: 0 retries once and succeeds.
        let rev = try await client.revisionDate(accountID: "acct-1", lease: lease)
        #expect(rev.rawMilliseconds == 1_733_702_400_000)
        #expect(revAttempts.withLock { $0 } == 2)

        // Idempotent GET with Retry-After: 30 (> 5s cap) fails immediately with 1 attempt.
        await #expect(throws: NetworkingError.httpStatus(429, message: "Too long", retryAfter: 30)) {
            _ = try await client.profile(accountID: "acct-1", lease: lease)
        }
        #expect(profileAttempts.withLock { $0 } == 1)

        // Non-idempotent POST never retries even when Retry-After is 0.
        let enc = makeEncString("Folder")
        await #expect(throws: NetworkingError.httpStatus(429, message: "Write limited", retryAfter: 0)) {
            _ = try await client.createFolder(FolderRequest(name: enc), accountID: "acct-1", lease: lease)
        }
        #expect(folderPostAttempts.withLock { $0 } == 1)
    }

    @Test("BitwardenAPIClient.invalidateAndCancel cancels in-flight requests")
    func invalidateAndCancelCancelsInFlightRequest() async throws {
        let host = TestFixtures.uniqueHost()
        defer { StubURLProtocol.unregister(host: host) }

        let requestStarted = AsyncStream<Void>.makeStream()
        let releaseStub = DispatchSemaphore(value: 0)
        StubURLProtocol.register(host: host) { _, _ in
            requestStarted.continuation.yield()
            _ = releaseStub.wait(timeout: .now() + 5.0)
            return .response(statusCode: 200, body: Data("{}".utf8))
        }
        defer { releaseStub.signal() }

        let (client, _) = try await makeClient(host: host)
        let inFlight = Task {
            try await client.alive()
        }

        for await _ in requestStarted.stream { break }
        client.invalidateAndCancel()

        await #expect(throws: NetworkingError.cancelled) {
            try await inFlight.value
        }
    }
}
