import Foundation
import AppShared
import VaultModels
import CryptoCore

/// URLSession async/await client for the Bitwarden/Vaultwarden REST API.
///
/// Two base paths are used: `/identity/*` for auth (`prelogin`, `token`, `refresh`)
/// and `/api/*` for the vault. The non-`/api` health route `/alive` is hit directly
/// on the base URL.
///
/// ## Design / testability
/// `init` injects the `URLSession`, so tests pass a session configured with a
/// custom `URLProtocol` that returns canned responses and captures the outgoing
/// request (method/path/headers/body). All transports check the destination before
/// dispatch and refuse redirects, regardless of the URLSession used.
///
/// ## Auth token
/// The access token and its lifetime are held together on the actor. The auth layer
/// installs a grant after sign-in or refresh and checks its lifetime before sync.
/// `/api/*` methods inject the current `Authorization: Bearer` header without
/// replaying requests on authorization errors.
public actor APIClient {
    private var environment: ServerEnvironment
    private let session: URLSession
    private let device: DeviceMetadata
    private let clientVersion: String
    private let destinationPolicy: TransportDestinationPolicy
    private let now: @Sendable () -> ContinuousClock.Instant

    private struct AccessGrant {
        let token: String
        let expiresAt: ContinuousClock.Instant?
        let renewAt: ContinuousClock.Instant?
    }

    private var accessGrant: AccessGrant?
    /// Canonical account id whose server + bearer are currently installed.
    private var activeAccountID: String?
    private var activeServerUserID: String?
    /// Unique owner of the current authentication incarnation. Account id alone cannot
    /// distinguish logout(A-old) from a newer login(A-new).
    private var activeAuthenticationContextID: UUID?
    /// Monotonically changes whenever the server/account/bearer context changes.
    /// A scoped request captures this value before suspension and validates it again
    /// after the response, preventing an A -> B -> A switch from reviving stale work.
    private var accountLeaseGeneration: UInt64 = 0
    /// Orders refresh-token grants without invalidating ordinary same-account vault
    /// requests when a bearer rotates.
    private var refreshAttemptGeneration: UInt64 = 0

    private struct AccountLease: Sendable, Equatable {
        let accountID: String
        let generation: UInt64
    }

    private struct ProfileIdentity: Decodable {
        let id: String
        let key: EncString?
    }

    /// Decoder shared with VaultModels (case-insensitive, ISO-8601 w/ fractional seconds).
    private let decoder = VaultModels.VaultJSON.decoder()

    /// `requestAllowed` further scopes allowed destinations. Only on macOS can it also opt in
    /// to HTTP, and only at an explicitly named port on literal `127.0.0.1`.
    public init(environment: ServerEnvironment,
                session: URLSession = .shared,
                device: DeviceMetadata,
                clientVersion: String,
                requestAllowed: (@Sendable (URL) -> Bool)? = nil) {
        self.init(environment: environment, session: session, device: device, clientVersion: clientVersion,
                  requestAllowed: requestAllowed, now: { .now })
    }

    package init(environment: ServerEnvironment,
                 session: URLSession,
                 device: DeviceMetadata,
                 clientVersion: String,
                 requestAllowed: (@Sendable (URL) -> Bool)? = nil,
                 now: @escaping @Sendable () -> ContinuousClock.Instant) {
        self.environment = environment
        self.session = session
        self.device = device
        self.clientVersion = clientVersion
        self.destinationPolicy = TransportDestinationPolicy(requestAllowed: requestAllowed)
        self.now = now
    }

    /// Validates the deployment base and any split identity/API bases without making requests.
    /// Use this before applying settings or starting authentication.
    public nonisolated func allowsServer(_ server: ServerEnvironment) -> Bool {
        destinationPolicy.allows(server)
    }

    /// Applies the server selected by the user before an authentication attempt.
    ///
    /// A bearer token is scoped to the server that issued it. Clear any existing token
    /// whenever an environment is applied so a subsequent request can never send a token
    /// from the previous server (this also makes a fresh login to the same server start
    /// from a clean authentication context).
    public func setEnvironment(_ environment: ServerEnvironment) {
        self.environment = environment
        accessGrant = nil
        activeAccountID = nil
        activeAuthenticationContextID = nil
        advanceAccountLease()
        refreshAttemptGeneration &+= 1
    }

    /// Bind (or revoke) the account lease required by scoped vault requests.
    public func setAccountID(_ accountID: String?) {
        activeAccountID = accountID
        activeAuthenticationContextID = nil
        accessGrant = nil
        advanceAccountLease()
        refreshAttemptGeneration &+= 1
    }

    /// Bind the account lease to a unique repository authentication incarnation.
    public func bindAccount(_ accountID: String, contextID: UUID) {
        activeAccountID = accountID
        activeAuthenticationContextID = contextID
        accessGrant = nil
        advanceAccountLease()
        refreshAttemptGeneration &+= 1
    }

    /// Set a raw bearer without lifetime information, or clear the current grant.
    public func setAccessToken(_ token: String?) {
        accessGrant = token.map { AccessGrant(token: $0, expiresAt: nil, renewAt: nil) }
        if token == nil { advanceAccountLease() }
        refreshAttemptGeneration &+= 1
    }

    /// Install a bearer only if this account still owns the API environment.
    public func setAccessToken(_ token: String?, for accountID: String) throws {
        try requireAccount(accountID)
        setAccessToken(token)
    }

    public func setAccessToken(_ token: String?, for accountID: String, contextID: UUID) throws {
        try requireAuthenticationContext(accountID: accountID, contextID: contextID)
        setAccessToken(token)
    }

    public func installAccessToken(_ token: String, expiresIn: Int, for accountID: String, contextID: UUID) throws {
        try requireAuthenticationContext(accountID: accountID, contextID: contextID)
        installAccessGrant(token, expiresIn: expiresIn)
    }

    private func installAccessGrant(_ token: String, expiresIn: Int) {
        let lifetime = max(0, expiresIn)
        let expiresAt = now() + .seconds(lifetime)
        // Leave time for sync to start, without repeatedly refreshing short-lived grants.
        let renewAt = expiresAt - .seconds(min(30, lifetime / 10))
        accessGrant = AccessGrant(token: token, expiresAt: expiresAt, renewAt: renewAt)
        refreshAttemptGeneration &+= 1
    }

    /// Revoke an account's bearer lease without disturbing a newer authentication
    /// context. In particular, an old logout that resumes after an A -> B transition
    /// becomes a no-op instead of clearing B's bearer/account binding.
    public func clearAccountContext(accountID: String, contextID: UUID) {
        guard activeAccountID == accountID,
              activeAuthenticationContextID == contextID else { return }
        accessGrant = nil
        activeAccountID = nil
        activeAuthenticationContextID = nil
        advanceAccountLease()
        refreshAttemptGeneration &+= 1
    }

    /// The currently held access token, if any.
    public func currentAccessToken() -> String? { accessGrant?.token }

    public func hasUsableAccessToken(accountID: String, contextID: UUID) throws -> Bool {
        try requireAuthenticationContext(accountID: accountID, contextID: contextID)
        guard let accessGrant, !accessGrant.token.isEmpty else { return false }
        return accessGrant.renewAt.map { now() < $0 } ?? true
    }

    private func requireAuthenticationContext(accountID: String, contextID: UUID) throws {
        guard activeAccountID == accountID, activeAuthenticationContextID == contextID else {
            throw NetworkingError.accountContextChanged
        }
    }

    private func requireAccount(_ accountID: String) throws {
        guard activeAccountID == accountID else {
            throw NetworkingError.accountContextChanged
        }
    }

    private func accountLease(for accountID: String, contextID: UUID? = nil,
                              requiresBearer: Bool = true) throws -> AccountLease {
        if let contextID {
            try requireAuthenticationContext(accountID: accountID, contextID: contextID)
        } else {
            try requireAccount(accountID)
        }
        if requiresBearer { try requireUnexpiredBearer() }
        return AccountLease(accountID: accountID, generation: accountLeaseGeneration)
    }

    private func requireUnexpiredBearer() throws {
        guard let accessGrant, !accessGrant.token.isEmpty,
              accessGrant.expiresAt.map({ now() < $0 }) ?? true else {
            throw NetworkingError.accessTokenUnavailable
        }
    }

    private func requireAccountLease(_ lease: AccountLease) throws {
        guard activeAccountID == lease.accountID,
              accountLeaseGeneration == lease.generation else {
            throw NetworkingError.accountContextChanged
        }
    }

    private func advanceAccountLease() {
        accountLeaseGeneration &+= 1
        activeServerUserID = nil
    }

    // MARK: - Identity (auth)

    /// `POST /identity/accounts/prelogin` with body `{"email": ...}`.
    /// Returns the server-driven KDF parameters. PBKDF2-only enforcement (kdf != 0
    /// rejection) is the auth layer's job, not this client's.
    public func prelogin(email: String) async throws -> PreloginResponse {
        try await prelogin(email: email, server: environment)
    }

    /// Server-bound prelogin used by the repository's reentrant login flow. Unlike the
    /// convenience overload, this never consults mutable shared environment state.
    public func prelogin(email: String,
                         server: ServerEnvironment) async throws -> PreloginResponse {
        let url = server.identityURL(path: "accounts/prelogin")
        var request = baseRequest(url: url, method: "POST")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: ["email": email])
        return try await sendDecoding(request, as: PreloginResponse.self, server: server)
    }

    public func requestPasswordHint(email: String, server: ServerEnvironment) async throws {
        var request = baseRequest(url: server.apiURL(path: "accounts/password-hint"), method: "POST")
        try attachJSONBody(&request, ["email": email])
        _ = try await perform(request, server: server)
    }

    /// `POST /identity/connect/token` (form-encoded password grant).
    ///
    /// On the first attempt `twoFactor` is `nil`. If the server replies 400 with a
    /// body containing `TwoFactorProviders2`, this returns `.twoFactorRequired`;
    /// the caller then retries with a populated `TwoFactorPayload`.
    public func token(email: String,
                      passwordHash: String,
                      twoFactor: TwoFactorPayload? = nil) async throws -> TokenResult {
        try await token(email: email, passwordHash: passwordHash, twoFactor: twoFactor,
                        server: environment)
    }

    /// Ask Vaultwarden/Bitwarden to issue an Email-2FA login code. This endpoint is
    /// unauthenticated but proves the master-password hash from the pending login.
    public func sendEmailLoginCode(
        email: String,
        masterPasswordHash: String,
        server: ServerEnvironment
    ) async throws {
        var request = baseRequest(
            url: server.apiURL(path: "two-factor/send-email-login"),
            method: "POST"
        )
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: [
            "email": email,
            "masterPasswordHash": masterPasswordHash,
            "deviceIdentifier": device.identifier,
        ])
        _ = try await perform(request, server: server)
    }

    /// Server-bound password grant used by an authentication attempt. Keeping the server
    /// in the call prevents another reentrant login from redirecting these credentials.
    public func token(email: String,
                      passwordHash: String,
                      twoFactor: TwoFactorPayload? = nil,
                      server: ServerEnvironment) async throws -> TokenResult {
        try await passwordGrant(email: email, verifier: passwordHash, twoFactor: twoFactor, server: server)
    }

    public func deviceLoginToken(email: String, accessCode: DeviceLoginAccessCode, requestID: UUID,
                                  twoFactor: TwoFactorPayload?, server: ServerEnvironment) async throws -> TokenResult {
        guard HTTPOrigin(server.identityBase) == HTTPOrigin(server.base) else { throw TransportDestinationPolicy.denied }
        return try await passwordGrant(email: email, verifier: accessCode.wireValue, twoFactor: twoFactor,
                                       server: server, deviceRequest: requestID)
    }

    public func sendDeviceLoginEmailCode(email: String, accessCode: DeviceLoginAccessCode,
                                         requestID: UUID, server: ServerEnvironment) async throws {
        let body = try JSONEncoder().encode(["email": email, "deviceIdentifier": device.identifier,
                                             "authRequestId": requestID.uuidString.lowercased(),
                                             "authRequestAccessCode": accessCode.wireValue])
        _ = try await anonymousAccountAction(server: server, method: .post, path: ["two-factor", "send-email-login"], body: body)
    }

    private func passwordGrant(email: String, verifier: String, twoFactor: TwoFactorPayload?,
                               server: ServerEnvironment, deviceRequest: UUID? = nil) async throws -> TokenResult {
        var fields: [(String, String)] = [
            ("grant_type", "password"),
            ("username", email),
            ("password", verifier),
            ("scope", "api offline_access"),
            ("client_id", Self.clientID),
            ("deviceType", String(device.type)),
            ("deviceIdentifier", device.identifier),
            ("deviceName", device.name),
        ]
        if let deviceRequest { fields.append(("authRequest", deviceRequest.uuidString.lowercased())) }
        if let twoFactor {
            fields.append(("twoFactorToken", twoFactor.token))
            fields.append(("twoFactorProvider", String(twoFactor.provider.rawValue)))
            fields.append(("twoFactorRemember", twoFactor.remember ? "1" : "0"))
        }

        let request = formRequest(url: server.identityURL(path: "connect/token"), fields: fields)

        do {
            let (data, _) = try await perform(request, server: server)
            let token = try decode(TokenResponse.self, from: data)
            return .success(token)
        } catch let NetworkingError.http(status, body) where status == 400 {
            // A 400 whose body carries TwoFactorProviders2 is the 2FA challenge,
            // not a real error. Anything else (bad credentials, etc.) re-throws.
            if let providers = TwoFactorProviders(errorResponseData: Data(body.utf8)) {
                return .twoFactorRequired(providers)
            }
            throw NetworkingError.http(status: status, body: body)
        }
    }

    /// `POST /identity/connect/token` (refresh grant). On failure the caller must
    /// fall back to a full re-login.
    public func refresh(refreshToken: String) async throws -> TokenResponse {
        try await refresh(refreshToken: refreshToken, server: environment)
    }

    /// Server-bound refresh grant. A stale repository operation can therefore fail its
    /// account lease without ever disclosing one server's refresh token to another.
    public func refresh(refreshToken: String,
                        server: ServerEnvironment) async throws -> TokenResponse {
        let fields: [(String, String)] = [
            ("grant_type", "refresh_token"),
            ("refresh_token", refreshToken),
            ("client_id", Self.clientID),
        ]
        let request = formRequest(url: server.identityURL(path: "connect/token"), fields: fields)
        return try await sendDecoding(request, as: TokenResponse.self, server: server)
    }

    /// Refresh and install a bearer under one account lease. The generation captured before
    /// sending must still be current after the response, so an A -> B -> A switch cannot let
    /// an old refresh overwrite the newly authenticated A bearer.
    public func refresh(refreshToken: String, server: ServerEnvironment,
                        accountID: String, contextID: UUID? = nil) async throws -> TokenResponse {
        try await refresh(refreshToken: refreshToken, server: server, accountID: accountID,
                          contextID: contextID, installAccessToken: true)
    }

    public func refresh(refreshToken: String, server: ServerEnvironment, accountID: String,
                        contextID: UUID?, installAccessToken: Bool) async throws -> TokenResponse {
        let lease = try accountLease(for: accountID, contextID: contextID, requiresBearer: false)
        refreshAttemptGeneration &+= 1
        let refreshAttempt = refreshAttemptGeneration
        let fields: [(String, String)] = [
            ("grant_type", "refresh_token"),
            ("refresh_token", refreshToken),
            ("client_id", Self.clientID),
        ]
        let request = formRequest(url: server.identityURL(path: "connect/token"), fields: fields)
        let response = try await sendDecoding(request, as: TokenResponse.self, server: server)
        guard installAccessToken else { return response }
        try requireAccountLease(lease)
        guard refreshAttemptGeneration == refreshAttempt else {
            throw NetworkingError.accountContextChanged
        }
        installAccessGrant(response.accessToken, expiresIn: response.expiresIn)
        return response
    }

    // MARK: - Vault (api)

    /// `GET /api/sync`. `excludeDomains=true` skips the equivalent-domains payload.
    public func sync(excludeDomains: Bool = true) async throws -> SyncResponse {
        var components = URLComponents(url: environment.apiURL(path: "sync"),
                                       resolvingAgainstBaseURL: false)!
        components.queryItems = [URLQueryItem(name: "excludeDomains",
                                              value: excludeDomains ? "true" : "false")]
        let request = authedRequest(url: components.url!, method: "GET")
        return try await sendDecoding(request, as: SyncResponse.self)
    }

    public func sync(accountID: String, excludeDomains: Bool) async throws -> SyncResponse {
        try await sync(accountID: accountID, excludeDomains: excludeDomains, collectUpgradeMetadata: false)
    }

    public func syncForCipherKeyUpgrade(accountID: String) async throws -> SyncResponse {
        try await sync(accountID: accountID, excludeDomains: true, collectUpgradeMetadata: true)
    }

    private func sync(accountID: String, excludeDomains: Bool,
                      collectUpgradeMetadata: Bool) async throws -> SyncResponse {
        let lease = try accountLease(for: accountID)
        var components = URLComponents(url: environment.apiURL(path: "sync"),
                                       resolvingAgainstBaseURL: false)!
        components.queryItems = [URLQueryItem(name: "excludeDomains",
                                              value: excludeDomains ? "true" : "false")]
        var request = authedRequest(url: components.url!, method: "GET")
        request.cachePolicy = .reloadIgnoringLocalCacheData
        let response: SyncResponse
        if collectUpgradeMetadata {
            let (data, _) = try await perform(request)
            do { response = try VaultJSON.decoder(collectUpgradeMetadata: true).decode(SyncResponse.self, from: data) }
            catch { throw NetworkingError.decoding("\(error)") }
        } else {
            response = try await sendDecoding(request, as: SyncResponse.self)
        }
        try requireAccountLease(lease)
        let userID = response.profile.id
        activeServerUserID = userID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : userID
        return response
    }

    /// `POST /api/ciphers` — create a personal-vault cipher.
    public func createCipher(accountID: String, _ req: CipherRequest) async throws -> CipherResponse {
        try await writeCipher(req, accountID: accountID, path: "ciphers", method: .create)
    }

    /// `PUT /api/ciphers/{id}` — update a cipher.
    public func updateCipher(accountID: String, id: String,
                             _ req: CipherRequest) async throws -> CipherResponse {
        try await writeCipher(req, accountID: accountID, path: "ciphers/\(id)", method: .update)
    }

    private enum CipherWriteMethod: String {
        case create = "POST"
        case update = "PUT"
    }

    private func writeCipher(_ payload: CipherRequest, accountID: String, path: String,
                             method: CipherWriteMethod) async throws -> CipherResponse {
        let lease = try accountLease(for: accountID)
        var body = payload
        body.encryptedFor = try await cipherOwnerID(for: lease)
        try requireAccountLease(lease)
        try requireUnexpiredBearer()
        var request = authedRequest(url: environment.apiURL(path: path), method: method.rawValue)
        try attachJSONBody(&request, body)
        try Task.checkCancellation()

        let data: Data
        do {
            (data, _) = try await perform(request, isCipherCreate: method == .create)
        } catch {
            try requireAccountLease(lease)
            throw error
        }
        try requireAccountLease(lease)
        if method == .create {
            guard let created = try? decode(CipherResponse.self, from: data),
                  !created.id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw NetworkingError.cipherCreateUnconfirmed
            }
            return created
        }
        return try decode(CipherResponse.self, from: data)
    }

    package func currentProtectedAccountKey(accountID: String, contextID: UUID) async throws -> EncString? {
        try await readProfile(for: accountLease(for: accountID, contextID: contextID)).key
    }

    private func cipherOwnerID(for lease: AccountLease) async throws -> String {
        if let activeServerUserID { return activeServerUserID }
        return try await readProfile(for: lease).id
    }

    private func readProfile(for lease: AccountLease) async throws -> ProfileIdentity {
        var request = authedRequest(url: environment.apiURL(path: "accounts/profile"), method: "GET")
        request.cachePolicy = .reloadIgnoringLocalCacheData
        let profile = try await sendDecoding(request, as: ProfileIdentity.self)
        try requireAccountLease(lease)
        guard !profile.id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw NetworkingError.decoding("Missing server user ID")
        }
        activeServerUserID = profile.id
        return profile
    }

    /// `DELETE /api/ciphers/{id}` — hard-delete a cipher.
    public func deleteCipher(id: String) async throws {
        let request = authedRequest(url: environment.apiURL(path: "ciphers/\(id)"), method: "DELETE")
        _ = try await perform(request)
    }

    public func deleteCipher(accountID: String, id: String) async throws {
        let lease = try accountLease(for: accountID)
        let request = authedRequest(url: environment.apiURL(path: "ciphers/\(id)"), method: "DELETE")
        _ = try await perform(request)
        try requireAccountLease(lease)
    }

    public func changeCipherVisibility(accountID: String, id: String,
                                       change: CipherVisibilityChange) async throws -> CipherResponse? {
        let lease = try accountLease(for: accountID)
        let url = environment.apiURL(path: "ciphers/\(id)/\(change.rawValue)")
        let (data, _) = try await perform(authedRequest(url: url, method: "PUT"))
        try requireAccountLease(lease)
        if change == .trash { return nil }
        return try decode(CipherResponse.self, from: data)
    }

    /// `GET /api/folders` — returns the user's folders (Bitwarden wraps them in
    /// `{ "data": [...] }`; Vaultwarden returns the same shape).
    public func folders() async throws -> [FolderResponse] {
        let request = authedRequest(url: environment.apiURL(path: "folders"), method: "GET")
        return try await sendDecoding(request, as: ListResponse<FolderResponse>.self).data
    }

    public func folders(accountID: String) async throws -> [FolderResponse] {
        let lease = try accountLease(for: accountID)
        let request = authedRequest(url: environment.apiURL(path: "folders"), method: "GET")
        let response = try await sendDecoding(request, as: ListResponse<FolderResponse>.self)
        try requireAccountLease(lease)
        return response.data
    }

    /// `POST /api/folders` — create a folder.
    public func createFolder(_ req: FolderRequest) async throws -> FolderResponse {
        var request = authedRequest(url: environment.apiURL(path: "folders"), method: "POST")
        try attachJSONBody(&request, req)
        return try await sendDecoding(request, as: FolderResponse.self)
    }

    /// `PUT /api/folders/{id}` — rename a folder.
    public func updateFolder(id: String, _ req: FolderRequest) async throws -> FolderResponse {
        var request = authedRequest(url: environment.apiURL(path: "folders/\(id)"), method: "PUT")
        try attachJSONBody(&request, req)
        return try await sendDecoding(request, as: FolderResponse.self)
    }

    /// `DELETE /api/folders/{id}` — delete a folder.
    public func deleteFolder(id: String) async throws {
        let request = authedRequest(url: environment.apiURL(path: "folders/\(id)"), method: "DELETE")
        _ = try await perform(request)
    }

    public func createFolder(accountID: String, _ req: FolderRequest) async throws -> FolderResponse {
        let lease = try accountLease(for: accountID)
        var request = authedRequest(url: environment.apiURL(path: "folders"), method: "POST")
        try attachJSONBody(&request, req)
        let folder = try await sendDecoding(request, as: FolderResponse.self)
        try requireAccountLease(lease)
        return folder
    }

    public func updateFolder(accountID: String, id: String, _ req: FolderRequest) async throws -> FolderResponse {
        let lease = try accountLease(for: accountID)
        var request = authedRequest(url: environment.apiURL(path: "folders/\(id)"), method: "PUT")
        try attachJSONBody(&request, req)
        let folder = try await sendDecoding(request, as: FolderResponse.self)
        try requireAccountLease(lease)
        return folder
    }

    public func deleteFolder(accountID: String, id: String) async throws {
        let lease = try accountLease(for: accountID)
        let request = authedRequest(url: environment.apiURL(path: "folders/\(id)"), method: "DELETE")
        _ = try await perform(request)
        try requireAccountLease(lease)
    }

    public func sends(accountID: String) async throws -> [SendResponse] {
        let list: ListResponse<SendResponse> = try await sendOperation(accountID, path: "sends", method: "GET")
        guard list.continuationToken?.isEmpty != false else { throw NetworkingError.decoding("Incomplete Send listing") }
        return list.data
    }

    public func send(accountID: String, id: String) async throws -> SendResponse {
        try await sendOperation(accountID, path: sendPath(id), method: "GET")
    }

    public func createTextSend(accountID: String, request: SendRequest) async throws -> SendResponse {
        try await sendOperation(accountID, path: "sends", method: "POST", body: request)
    }

    public func createFileSend(accountID: String, request: SendRequest) async throws -> SendUploadResponse {
        try await sendOperation(accountID, path: "sends/file/v2", method: "POST", body: request)
    }

    public func updateSend(accountID: String, id: String, request: SendRequest) async throws -> SendResponse {
        try await sendOperation(accountID, path: sendPath(id), method: "PUT", body: request)
    }

    public func removeSendPassword(accountID: String, id: String) async throws -> SendResponse {
        try await sendOperation(accountID, path: sendPath(id) + "/remove-password", method: "PUT")
    }

    public func deleteSend(accountID: String, id: String) async throws {
        let lease = try accountLease(for: accountID)
        let url = environment.apiURL(path: try sendPath(id))
        let request = authedRequest(url: url, method: "DELETE")
        _ = try await performSend(request, expectsEmptyBody: true)
        try requireAccountLease(lease)
    }

    public func uploadSendFile(accountID: String, id: String, fileID: String,
                               multipart: URL, boundary: String) async throws {
        let lease = try accountLease(for: accountID)
        guard Self.isIdentifierPathComponent(fileID) else { throw NetworkingError.decoding("Invalid Send file ID") }
        let path = try sendPath(id) + "/file/" + fileID
        var request = authedRequest(url: environment.apiURL(path: path), method: "POST")
        request.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        _ = try await performSend(request, uploading: multipart, expectsEmptyBody: true)
        try requireAccountLease(lease)
    }

    private func sendOperation<Response: Decodable & Sendable>(
        _ accountID: String, path: String, method: String, body: SendRequest? = nil
    ) async throws -> Response {
        let lease = try accountLease(for: accountID)
        var request = authedRequest(url: environment.apiURL(path: path), method: method)
        if let body { try attachJSONBody(&request, body) }
        let bytes = try await performSend(request)
        try requireAccountLease(lease)
        return try decode(Response.self, from: bytes)
    }

    private func sendPath(_ id: String) throws -> String {
        guard Self.isIdentifierPathComponent(id) else { throw NetworkingError.decoding("Invalid Send ID") }
        return "sends/\(id)"
    }

    private static func isIdentifierPathComponent(_ value: String) -> Bool {
        (1...128).contains(value.utf8.count) && value.utf8.allSatisfy {
            (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95
        }
    }

    // MARK: - Attachments (v2)

    /// Attachment upload step 1: `POST /api/ciphers/{id}/attachment/v2` with body
    /// `{key, fileName, fileSize}`. Only direct uploads to the configured API are supported.
    public func attachmentUploadURL(cipherID: String,
                                    _ req: AttachmentRequest) async throws -> AttachmentUploadResponse {
        guard Self.isIdentifierPathComponent(cipherID) else { throw TransportDestinationPolicy.denied }
        let server = environment
        var request = authedRequest(url: server.apiURL(path: "ciphers/\(cipherID)/attachment/v2"), method: "POST")
        try attachJSONBody(&request, req)
        let response = try await sendDecoding(request, as: AttachmentUploadResponse.self, server: server)
        guard response.fileUploadType == FileUploadType.direct.rawValue else { throw TransportDestinationPolicy.denied }
        try requireDirectAttachmentURL(response.url, server: server, cipherID: cipherID, attachmentID: response.attachmentId)
        return response
    }

    /// Attachment upload step 2: post the encrypted blob to the expected API route.
    /// Do not send ciphertext or API credentials to an arbitrary URL, including Azure SAS endpoints.
    public func uploadAttachment(to url: URL,
                                 cipherID: String,
                                 attachmentID: String,
                                 encryptedData: Data) async throws {
        try requireDirectAttachmentURL(url, server: environment, cipherID: cipherID, attachmentID: attachmentID)
        var request = authedRequest(url: url, method: "POST")
        let boundary = "Boundary-\(UUID().uuidString)"
        request.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        request.httpBody = multipartBody(boundary: boundary, fieldName: "data", fileName: attachmentID, data: encryptedData)
        _ = try await perform(request)
    }

    private func requireDirectAttachmentURL(_ url: URL, server: ServerEnvironment, cipherID: String, attachmentID: String) throws {
        guard Self.isIdentifierPathComponent(cipherID), Self.isIdentifierPathComponent(attachmentID) else {
            throw TransportDestinationPolicy.denied
        }
        let expectedURL = server.apiURL(path: "ciphers/\(cipherID)/attachment/\(attachmentID)")
        guard destinationPolicy.allows(url), let origin = HTTPOrigin(url), origin == HTTPOrigin(expectedURL),
              url.query == nil, url.path(percentEncoded: true) == expectedURL.path(percentEncoded: true) else {
            throw TransportDestinationPolicy.denied
        }
    }

    // MARK: - Misc

    /// `GET /api/config` — server version/capabilities. No auth required.
    public func config() async throws -> ServerConfig {
        let request = baseRequest(url: environment.apiURL(path: "config"), method: "GET")
        return try await sendDecoding(request, as: ServerConfig.self)
    }

    /// `GET /alive` — reachability probe. Returns `true` on a 2xx response.
    /// Transport failures map to `false` rather than throwing, since this is a probe.
    public func alive() async throws -> Bool {
        let request = baseRequest(url: environment.aliveURL, method: "GET")
        do {
            _ = try await perform(request)
            return true
        } catch NetworkingError.transport, NetworkingError.serverUnreachable {
            return false
        }
    }

    /// `POST /api/devices/identifier/{id}/token` — register a push token.
    ///
    /// NO-OP for self-hosted Vaultwarden: VW has no APNs relay (`pushTechnology = 0`)
    /// and ignores `devicePushToken`, so we deliberately do nothing here. The client
    /// uses polling + background refresh instead (see SyncEngine). Kept as a method
    /// so the call site is explicit and a future cloud target can fill it in.
    public func registerDevicePushToken(_ token: String) async throws {
        // Intentionally no network call — see doc comment.
        _ = token
    }

    // MARK: - Request building

    /// OAuth `client_id`. Bitwarden mobile clients send `mobile`.
    static let clientID = "mobile"

    /// Builds a request with the standard Bitwarden client headers but no auth.
    private func baseRequest(url: URL, method: String) -> URLRequest {
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue(String(device.type), forHTTPHeaderField: "Device-Type")
        request.setValue("mobile", forHTTPHeaderField: "Bitwarden-Client-Name")
        request.setValue(clientVersion, forHTTPHeaderField: "Bitwarden-Client-Version")
        request.setValue(device.identifier, forHTTPHeaderField: "Device-Identifier")
        request.setValue(device.name, forHTTPHeaderField: "Device-Name")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        return request
    }

    /// Builds an `/api/*` request with the bearer token attached.
    private func authedRequest(url: URL, method: String) -> URLRequest {
        var request = baseRequest(url: url, method: method)
        if let accessGrant {
            request.setValue("Bearer \(accessGrant.token)", forHTTPHeaderField: "Authorization")
        }
        return request
    }

    /// Builds a form-urlencoded request (used for the token endpoint).
    private func formRequest(url: URL, fields: [(String, String)]) -> URLRequest {
        var request = baseRequest(url: url, method: "POST")
        request.setValue("application/x-www-form-urlencoded; charset=utf-8",
                         forHTTPHeaderField: "Content-Type")
        request.httpBody = Self.formEncode(fields).data(using: .utf8)
        return request
    }

    /// JSON-encodes an `Encodable` body and sets the content-type.
    private func attachJSONBody<T: Encodable>(_ request: inout URLRequest, _ body: T) throws {
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        do {
            request.httpBody = try encoder.encode(body)
        } catch {
            throw NetworkingError.decoding("request encode: \(error)")
        }
    }

    // MARK: - Scoped account operations

    public nonisolated var deviceIdentifier: String { device.identifier }

    package enum AccountActionMethod: String, Sendable {
        case get = "GET"
        case post = "POST"
        case put = "PUT"
        case delete = "DELETE"
    }

    package func anonymousJSON<Response: Decodable & Sendable>(
        server: ServerEnvironment, method: AccountActionMethod, path: [String], codeQuery: String? = nil,
        deviceIdentifier: String? = nil, requestEmail: String? = nil,
        body: Data? = nil, as type: Response.Type = Response.self
    ) async throws -> Response {
        let data = try await anonymousAccountAction(
            server: server, method: method, path: path, codeQuery: codeQuery,
            deviceIdentifier: deviceIdentifier, requestEmail: requestEmail, body: body
        )
        do { return try decoder.decode(type, from: data) }
        catch { throw NetworkingError.decoding("Invalid device login response") }
    }

    private func anonymousAccountAction(server: ServerEnvironment, method: AccountActionMethod, path: [String],
                                        codeQuery: String? = nil, deviceIdentifier: String? = nil,
                                        requestEmail: String? = nil, body: Data? = nil) async throws -> Data {
        try Task.checkCancellation()
        guard HTTPOrigin(server.apiBase) == HTTPOrigin(server.base) else {
            throw TransportDestinationPolicy.denied
        }
        let endpoint = path.reduce(server.apiBase) { $0.appendingPathComponent($1) }
        let url: URL
        if let codeQuery {
            guard var components = URLComponents(url: endpoint, resolvingAgainstBaseURL: false) else {
                throw TransportDestinationPolicy.denied
            }
            components.queryItems = [URLQueryItem(name: "code", value: codeQuery)]
            guard let withQuery = components.url else { throw TransportDestinationPolicy.denied }
            url = withQuery
        } else {
            url = endpoint
        }
        var request = baseRequest(url: url, method: method.rawValue)
        if let deviceIdentifier { request.setValue(deviceIdentifier, forHTTPHeaderField: "X-Device-Identifier") }
        if let requestEmail { request.setValue(requestEmail, forHTTPHeaderField: "X-Request-Email") }
        Self.configureAccountRequest(&request, body: body)
        let (data, _) = try await perform(request, server: server, redactErrors: true)
        try Task.checkCancellation()
        return data
    }

    package func authenticatedJSON<Response: Decodable & Sendable>(
        accountID: String, contextID: UUID, method: AccountActionMethod, path: [String], body: Data? = nil,
        as type: Response.Type = Response.self
    ) async throws -> Response {
        let data = try await accountAction(accountID: accountID, contextID: contextID, method: method, path: path, body: body)
        do { return try decoder.decode(type, from: data) }
        catch { throw NetworkingError.decoding("Invalid account action response") }
    }

    package func authenticatedEmpty(accountID: String, contextID: UUID, method: AccountActionMethod,
                                    path: [String], body: Data? = nil) async throws {
        _ = try await accountAction(accountID: accountID, contextID: contextID, method: method, path: path, body: body)
    }

    private func accountAction(accountID: String, contextID: UUID, method: AccountActionMethod,
                               path: [String], body: Data?) async throws -> Data {
        try Task.checkCancellation()
        let lease = try accountLease(for: accountID, contextID: contextID)
        guard HTTPOrigin(environment.apiBase) == HTTPOrigin(environment.base) else {
            throw TransportDestinationPolicy.denied
        }
        let url = path.reduce(environment.apiBase) { $0.appendingPathComponent($1) }
        var request = authedRequest(url: url, method: method.rawValue)
        Self.configureAccountRequest(&request, body: body)
        let data: Data
        do { (data, _) = try await perform(request, redactErrors: true) }
        catch {
            try requireAccountLease(lease)
            throw error
        }
        try requireAccountLease(lease)
        try Task.checkCancellation()
        return data
    }

    private static func configureAccountRequest(_ request: inout URLRequest, body: Data?) {
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.httpShouldHandleCookies = false
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = body
        }
    }

    // MARK: - Transport

    private func requireAllowedDestination(_ request: URLRequest, server: ServerEnvironment? = nil) throws -> URL {
        guard allowsServer(server ?? environment), let url = request.url, destinationPolicy.allows(url) else {
            throw TransportDestinationPolicy.denied
        }
        return url
    }

    private func performSend(_ request: URLRequest, uploading file: URL? = nil,
                             expectsEmptyBody: Bool = false) async throws -> Data {
        let expectedURL = try requireAllowedDestination(request)
        return try await SendHTTPTransport(session: session).perform(
            request, expectedURL: expectedURL, uploading: file, expectsEmptyBody: expectsEmptyBody
        )
    }

    /// Performs the request, mapping transport/HTTP failures to `NetworkingError`.
    /// Returns the body data and the HTTP response for any 2xx status.
    @discardableResult
    private func perform(_ request: URLRequest, server: ServerEnvironment? = nil,
                         isCipherCreate: Bool = false, redactErrors: Bool = false) async throws -> (Data, HTTPURLResponse) {
        let expectedURL = try requireAllowedDestination(request, server: server)
        guard session.configuration.identifier == nil else {
            throw NetworkingError.transport("API requests require a foreground URL session")
        }
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request, delegate: DirectHTTPDelegate.shared)
        } catch let urlError as URLError {
            switch urlError.code {
            case .cannotFindHost, .cannotConnectToHost, .dnsLookupFailed,
                 .notConnectedToInternet:
                throw NetworkingError.serverUnreachable
            case .timedOut where !isCipherCreate:
                throw NetworkingError.serverUnreachable
            default:
                if isCipherCreate { throw NetworkingError.cipherCreateUnconfirmed }
                if urlError.code == .cancelled { throw CancellationError() }
                throw NetworkingError.transport(redactErrors ? "Account action could not reach the server" : urlError.localizedDescription)
            }
        } catch {
            if isCipherCreate { throw NetworkingError.cipherCreateUnconfirmed }
            if error is CancellationError { throw error }
            throw NetworkingError.transport(redactErrors ? "Account action could not reach the server" : error.localizedDescription)
        }

        guard let http = response as? HTTPURLResponse else {
            if isCipherCreate { throw NetworkingError.cipherCreateUnconfirmed }
            throw NetworkingError.serverUnreachable
        }
        if isCipherCreate,
           http.url != expectedURL || (300..<400).contains(http.statusCode)
               || http.statusCode == 400 || http.statusCode == 408 || (500..<600).contains(http.statusCode) {
            throw NetworkingError.cipherCreateUnconfirmed
        }
        guard http.url == expectedURL else { throw NetworkingError.decoding("Unexpected response URL") }

        switch http.statusCode {
        case 200...299:
            return (data, http)
        case 300..<400:
            throw NetworkingError.http(status: http.statusCode, body: "Redirects are not allowed")
        case 401:
            throw NetworkingError.unauthorized
        default:
            let body = redactErrors ? "Account action failed" : (String(data: data, encoding: .utf8) ?? "")
            throw NetworkingError.http(status: http.statusCode, body: body)
        }
    }

    /// Performs the request and decodes the 2xx body as `T`.
    private func sendDecoding<T: Decodable>(_ request: URLRequest, as type: T.Type,
                                            server: ServerEnvironment? = nil) async throws -> T {
        let (data, _) = try await perform(request, server: server)
        return try decode(T.self, from: data)
    }

    /// Decodes with the shared VaultModels decoder, mapping failures to `.decoding`.
    private func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        do {
            return try decoder.decode(T.self, from: data)
        } catch {
            throw NetworkingError.decoding("\(error)")
        }
    }

    // MARK: - Encoding helpers

    /// Form-encodes key/value pairs. Both keys and values are
    /// percent-encoded with the application/x-www-form-urlencoded rules (space → `+`).
    static func formEncode(_ fields: [(String, String)]) -> String {
        fields.map { "\(formEscape($0.0))=\(formEscape($0.1))" }.joined(separator: "&")
    }

    private static func formEscape(_ s: String) -> String {
        // Unreserved set per RFC 3986; everything else percent-encoded. Space then
        // converted to `+` per form-urlencoding.
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._*")
        let escaped = s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
        return escaped.replacingOccurrences(of: "%20", with: "+")
    }

    /// Builds a minimal `multipart/form-data` body for a single file part.
    private func multipartBody(boundary: String, fieldName: String,
                               fileName: String, data: Data) -> Data {
        var body = Data()
        func append(_ s: String) { body.append(s.data(using: .utf8)!) }
        append("--\(boundary)\r\n")
        append("Content-Disposition: form-data; name=\"\(fieldName)\"; filename=\"\(fileName)\"\r\n")
        append("Content-Type: application/octet-stream\r\n\r\n")
        body.append(data)
        append("\r\n--\(boundary)--\r\n")
        return body
    }
}

/// Bitwarden list-endpoint envelope: `{ "object": "list", "data": [...] }`.
/// `continuationToken` is present on some paged endpoints; unused for folders.
struct ListResponse<Element: Decodable & Sendable>: Decodable, Sendable {
    let data: [Element]
    let continuationToken: String?

    enum CodingKeys: String, CodingKey { case data, continuationToken = "continuationtoken" }
}
