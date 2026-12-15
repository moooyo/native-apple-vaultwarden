import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

/// Dedicated actor owning ephemeral Login with Device requester sessions (RSA-2048 private keys)
/// and approver-side fingerprint verification + UserKey wrapping.
actor DeviceApprovalService {
    private static let sessionLifetime: TimeInterval = 15 * 60

    struct EphemeralSession {
        let requestID: String
        let serverURL: String
        let identityURL: String?
        let apiURL: String?
        let email: String
        let homelabConfig: HomelabNetworkConfigPatch?
        let accessCode: String
        let privateKeyPKCS8: ErasableBuffer
        let createdAt: Date

        func erase() {
            privateKeyPKCS8.erase()
        }
    }

    struct ApprovedLoginPayload: Sendable {
        let accountID: String
        let loginRequest: LoginRequest
        let normalizedEmail: String
        let environment: ServerEnvironment
        let client: BitwardenAPIClient
        let tokenResponse: TokenResponse
        let accessGrant: AccessGrant
        let profile: ProfileResponse?
        let protectedUserKey: EncString
        let protectedPrivateKey: EncString?
        let protectedOrgKeys: [String: EncString]
        let effectiveKdfType: Int
        let effectiveIterations: Int
        let effectiveMemory: Int?
        let effectiveParallelism: Int?
        let effectiveKdfParameters: KdfParameters
        let unwrappedUserKey: SymmetricCryptoKey
    }

    enum PollResult: Sendable {
        case pending
        case denied
        case expired
        case twoFactorRequired(providers: [TwoFactorProvider], details: [String: String])
        case approved(ApprovedLoginPayload)
    }

    private let database: VaultDatabase
    private let keyring: VaultKeyring
    private let authMiddleware: AuthMiddleware
    private let computePool: NonCooperativeWorkerPool
    private let deviceMetadata: DeviceMetadata
    private let apiClientFactory: VaultAPIClientFactory
    private let now: @Sendable () -> Date

    private var pendingLogins: [String: EphemeralSession] = [:]
    private var inFlightPolls: Set<String> = []

    init(
        database: VaultDatabase,
        keyring: VaultKeyring,
        authMiddleware: AuthMiddleware,
        computePool: NonCooperativeWorkerPool,
        deviceMetadata: DeviceMetadata,
        apiClientFactory: @escaping VaultAPIClientFactory,
        now: @escaping @Sendable () -> Date
    ) {
        self.database = database
        self.keyring = keyring
        self.authMiddleware = authMiddleware
        self.computePool = computePool
        self.deviceMetadata = deviceMetadata
        self.apiClientFactory = apiClientFactory
        self.now = now
    }

    deinit {
        for session in pendingLogins.values {
            session.erase()
        }
    }

    func eraseAllPendingLogins() {
        for session in pendingLogins.values {
            session.erase()
        }
        pendingLogins.removeAll(keepingCapacity: false)
        inFlightPolls.removeAll(keepingCapacity: false)
    }

    func cancelLogin(requestID: String) {
        if let removed = pendingLogins.removeValue(forKey: requestID) {
            removed.erase()
        }
    }

    // MARK: - Requester Side

    func requestLogin(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        homelabConfig: HomelabNetworkConfigPatch?,
        environment: ServerEnvironment,
        wireRefresh: @Sendable (BitwardenAPIClient) async -> Void
    ) async throws -> PendingDeviceLoginRequest {
        let normalizedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalizedEmail.isEmpty, normalizedEmail.contains("@") else {
            throw VaultCoreError.invalidInput("A valid email address is required.")
        }

        let client = apiClientFactory(environment, authMiddleware)
        await wireRefresh(client)

        let (publicKeySPKI, privateKeyBuffer, accessCode, fingerprintPhrase): (Data, ErasableBuffer, String, String)
        do {
            (publicKeySPKI, privateKeyBuffer, accessCode, fingerprintPhrase) = try await computePool.run {
                let keyPair = try RSACrypto.generateKeyPair()
                let privBuffer = ErasableBuffer(copying: keyPair.privateKeyPKCS8)
                let code = try Self.generateAccessCode(length: 25)
                let wordList = try PassphraseGenerator.wordlist()
                let phrase = RSACrypto.fingerprintPhrase(
                    publicKeySPKI: keyPair.publicKeySPKI,
                    material: normalizedEmail,
                    wordlist: wordList
                ).joined(separator: "-")
                return (keyPair.publicKeySPKI, privBuffer, code, phrase)
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        let createReq = DeviceApprovalCreateRequest(
            email: normalizedEmail,
            deviceIdentifier: deviceMetadata.identifier,
            publicKey: publicKeySPKI.base64EncodedString(),
            accessCode: accessCode,
            type: 0
        )

        let response: DeviceApprovalResponse
        do {
            response = try await client.createDeviceApprovalRequest(
                createReq,
                deviceType: deviceMetadata.type
            )
        } catch {
            privateKeyBuffer.erase()
            throw VaultCoreError.map(error)
        }

        purgeExpiredSessions()
        let createdAt = now()
        if let prior = pendingLogins.removeValue(forKey: response.id) {
            prior.erase()
        }
        pendingLogins[response.id] = EphemeralSession(
            requestID: response.id,
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            email: normalizedEmail,
            homelabConfig: homelabConfig,
            accessCode: accessCode,
            privateKeyPKCS8: privateKeyBuffer,
            createdAt: createdAt
        )

        return PendingDeviceLoginRequest(
            requestID: response.id,
            email: normalizedEmail,
            fingerprintPhrase: fingerprintPhrase,
            createdAt: createdAt
        )
    }

    func pollLogin(
        requestID: String,
        twoFactorProvider: TwoFactorProvider?,
        twoFactorToken: String?,
        rememberTwoFactor: Bool,
        resolveEnvironment: @Sendable (String, String?, String?, HomelabNetworkConfigPatch?) async throws -> ServerEnvironment,
        wireRefresh: @Sendable (BitwardenAPIClient) async -> Void
    ) async throws -> PollResult {
        purgeExpiredSessions()
        guard let session = pendingLogins[requestID] else {
            return .expired
        }
        guard !inFlightPolls.contains(requestID) else {
            return .pending
        }
        inFlightPolls.insert(requestID)
        defer { inFlightPolls.remove(requestID) }

        let environment = try await resolveEnvironment(
            session.serverURL, session.identityURL, session.apiURL, session.homelabConfig
        )
        let client = apiClientFactory(environment, authMiddleware)
        await wireRefresh(client)

        let approval: DeviceApprovalResponse
        do {
            approval = try await client.deviceApprovalResponse(
                id: requestID,
                accessCode: session.accessCode,
                device: deviceMetadata
            )
        } catch let error as NetworkingError {
            if case .httpStatus(let statusCode, let message, _) = error {
                let lower = (message ?? "").lowercased()
                if statusCode == 404 || statusCode == 410
                    || (statusCode == 400 && lower.contains("expired")) {
                    if let removed = pendingLogins.removeValue(forKey: requestID) {
                        removed.erase()
                    }
                    return .expired
                }
                let mentionsAuthRequest = lower.contains("authrequest") || lower.contains("auth request")
                let mentionsMissing = lower.contains("doesn't exist")
                    || lower.contains("does not exist")
                    || lower.contains("not found")
                if statusCode == 400, mentionsAuthRequest, mentionsMissing {
                    if let removed = pendingLogins.removeValue(forKey: requestID) {
                        removed.erase()
                    }
                    return .denied
                }
            }
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        guard let approved = approval.requestApproved else {
            return .pending
        }
        if !approved {
            if let removed = pendingLogins.removeValue(forKey: requestID) {
                removed.erase()
            }
            return .denied
        }

        guard let wrappedKeyRaw = approval.key, !wrappedKeyRaw.isEmpty else {
            throw VaultCoreError.crypto("Approved device login response is missing the wrapped user key.")
        }
        let wrappedKey: EncString
        do {
            wrappedKey = try EncString(parsing: wrappedKeyRaw)
        } catch {
            throw VaultCoreError.map(error)
        }

        let twoFactorRequest: TwoFactorLoginRequest?
        if let provider = twoFactorProvider,
           let token = twoFactorToken?.trimmingCharacters(in: .whitespacesAndNewlines),
           !token.isEmpty {
            twoFactorRequest = TwoFactorLoginRequest(
                provider: provider,
                token: token,
                remember: rememberTwoFactor
            )
        } else {
            twoFactorRequest = nil
        }

        let tokenResponse: TokenResponse
        do {
            tokenResponse = try await client.deviceLoginToken(
                email: session.email,
                requestID: requestID,
                accessCode: session.accessCode,
                device: deviceMetadata,
                twoFactor: twoFactorRequest
            )
        } catch let error as NetworkingError {
            switch error {
            case .twoFactorRequired(let providers, let details):
                return .twoFactorRequired(providers: providers, details: details)
            case .unauthorized:
                throw VaultCoreError.invalidCredentials
            default:
                throw VaultCoreError.mapNetworkingError(error)
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        let jwtSubject = VaultCoreHelpers.extractJWTSubject(from: tokenResponse.accessToken)
        let provisionalAuthKey = "__devicelogin__.\(UUID().uuidString.lowercased())"
        let provisionalLease = AccountSessionLease(
            accountID: provisionalAuthKey,
            sessionID: UUID(),
            generation: 0,
            issuedAt: now()
        )
        let accessGrant = AccessGrant(
            token: tokenResponse.accessToken,
            expiresIn: TimeInterval(tokenResponse.expiresIn)
        )
        await authMiddleware.installGrant(
            accountID: provisionalAuthKey,
            lease: provisionalLease,
            grant: accessGrant
        )

        let profile: ProfileResponse?
        do {
            profile = try await client.profile(accountID: provisionalAuthKey, lease: provisionalLease)
        } catch let error as NetworkingError {
            await authMiddleware.revoke(accountID: provisionalAuthKey)
            if case .httpStatus(404, _, _) = error {
                profile = nil
            } else {
                throw VaultCoreError.mapNetworkingError(error)
            }
        } catch {
            await authMiddleware.revoke(accountID: provisionalAuthKey)
            throw VaultCoreError.map(error)
        }
        await authMiddleware.revoke(accountID: provisionalAuthKey)

        guard let subject = profile?.id ?? jwtSubject, !subject.isEmpty else {
            throw VaultCoreError.invalidCredentials
        }
        let accountID = try await database.resolveAccount(
            environment: environment,
            subject: RemoteUserID(rawValue: subject)
        ).rawValue
        guard let protectedUserKey = tokenResponse.key ?? profile?.key else {
            throw VaultCoreError.crypto("Server did not return a protected user key.")
        }
        let protectedPrivateKey = tokenResponse.privateKey ?? profile?.privateKey

        let effectiveKdfType = tokenResponse.kdf ?? 0
        let effectiveIterations = tokenResponse.kdfIterations ?? 600_000
        let effectiveMemory = tokenResponse.kdfMemory
        let effectiveParallelism = tokenResponse.kdfParallelism
        let effectiveKdfParameters = try VaultCoreHelpers.makeKdfParameters(
            kdfTypeRaw: effectiveKdfType,
            iterations: effectiveIterations,
            memory: effectiveMemory,
            parallelism: effectiveParallelism
        )

        let unwrappedUserKey: SymmetricCryptoKey
        do {
            var rawUnwrapped = try session.privateKeyPKCS8.withLiveBytes { privBytes -> Data in
                var box = SecretBox(count: privBytes.count)
                box.withUnsafeMutableBytes { dest in
                    if !privBytes.isEmpty {
                        dest.copyMemory(from: privBytes)
                    }
                }
                return try RSACrypto.decrypt(wrappedKey, privateKeyPKCS8: box)
            }
            defer { rawUnwrapped.withUnsafeMutableBytes(SecureBytes.erase) }

            if rawUnwrapped.count == 64 {
                unwrappedUserKey = try SymmetricCryptoKey(combined: rawUnwrapped)
            } else if rawUnwrapped.count == 32 {
                var masterBox = SecretBox(count: 32)
                masterBox.withUnsafeMutableBytes { dest in
                    rawUnwrapped.withUnsafeBytes { src in
                        dest.copyMemory(from: src)
                    }
                }
                let stretched = KeyStretch.stretchMasterKey(masterBox)
                defer { stretched.erase() }
                var userKeyBytes = try SymmetricCrypto.decrypt(protectedUserKey, using: stretched)
                defer { userKeyBytes.withUnsafeMutableBytes(SecureBytes.erase) }
                unwrappedUserKey = try SymmetricCryptoKey(combined: userKeyBytes)
            } else {
                throw VaultCoreError.crypto("Unwrapped device approval key has invalid length (\(rawUnwrapped.count)).")
            }
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }

        if let finished = pendingLogins.removeValue(forKey: requestID) {
            finished.erase()
        }

        var protectedOrgKeys: [String: EncString] = [:]
        if let profile {
            for org in profile.organizations where org.enabled && org.status == 2 {
                if let orgKey = org.key {
                    protectedOrgKeys[org.id] = orgKey
                }
            }
        }

        let loginRequest = LoginRequest(
            serverURL: session.serverURL,
            identityURL: session.identityURL,
            apiURL: session.apiURL,
            email: session.email,
            password: "",
            twoFactorProvider: twoFactorProvider,
            twoFactorToken: twoFactorToken,
            rememberTwoFactor: rememberTwoFactor,
            homelabConfig: session.homelabConfig
        )

        return .approved(
            ApprovedLoginPayload(
                accountID: accountID,
                loginRequest: loginRequest,
                normalizedEmail: session.email,
                environment: environment,
                client: client,
                tokenResponse: tokenResponse,
                accessGrant: accessGrant,
                profile: profile,
                protectedUserKey: protectedUserKey,
                protectedPrivateKey: protectedPrivateKey,
                protectedOrgKeys: protectedOrgKeys,
                effectiveKdfType: effectiveKdfType,
                effectiveIterations: effectiveIterations,
                effectiveMemory: effectiveMemory,
                effectiveParallelism: effectiveParallelism,
                effectiveKdfParameters: effectiveKdfParameters,
                unwrappedUserKey: unwrappedUserKey
            )
        )
    }

    // MARK: - Approver Side

    func pendingApprovals(context: AccountExecutionContext) async throws -> [PendingDeviceApproval] {
        let accountRow = try await context.accountRow()
        let client = try await context.apiClient()
        let email = accountRow.email ?? ""

        let pending: [DeviceApprovalResponse]
        do {
            pending = try await client.deviceApprovalPending(accountID: context.accountID, lease: context.lease)
        } catch {
            throw VaultCoreError.map(error)
        }

        let wordList: [String]
        do {
            wordList = try PassphraseGenerator.wordlist()
        } catch {
            throw VaultCoreError.map(error)
        }
        let emailMaterial = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        return pending.compactMap { item -> PendingDeviceApproval? in
            guard item.requestApproved == nil,
                  let spki = Data(base64Encoded: item.publicKey),
                  !spki.isEmpty else {
                return nil
            }
            let phrase = RSACrypto.fingerprintPhrase(
                publicKeySPKI: spki,
                material: emailMaterial,
                wordlist: wordList
            ).joined(separator: "-")
            return PendingDeviceApproval(
                id: item.id,
                fingerprintPhrase: phrase,
                requestDeviceType: item.requestDeviceType,
                requestIPAddress: item.requestIpAddress,
                origin: item.origin,
                creationDate: item.creationDate
            )
        }
    }

    func respondToApproval(
        context: AccountExecutionContext,
        requestID: String,
        approve: Bool,
        expectedFingerprintPhrase: String?
    ) async throws {
        let accountRow = try await context.accountRow()
        let client = try await context.apiClient()
        let email = accountRow.email ?? ""

        let responseBody: DeviceApprovalResponseRequest
        if approve {
            guard let expectedPhrase = expectedFingerprintPhrase?
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased(),
                  !expectedPhrase.isEmpty else {
                throw VaultCoreError.invalidInput(
                    "Fingerprint phrase confirmation is required to approve a device login request."
                )
            }

            let pending: [DeviceApprovalResponse]
            do {
                pending = try await client.deviceApprovalPending(accountID: context.accountID, lease: context.lease)
            } catch {
                throw VaultCoreError.map(error)
            }
            guard let target = pending.first(where: { $0.id == requestID && $0.requestApproved == nil }),
                  let spki = Data(base64Encoded: target.publicKey),
                  !spki.isEmpty else {
                throw VaultCoreError.invalidInput("Pending login request was not found or has expired.")
            }

            let wordList: [String]
            do {
                wordList = try PassphraseGenerator.wordlist()
            } catch {
                throw VaultCoreError.map(error)
            }
            let emailMaterial = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let actualPhrase = RSACrypto.fingerprintPhrase(
                publicKeySPKI: spki,
                material: emailMaterial,
                wordlist: wordList
            ).joined(separator: "-").lowercased()
            let phrasesMatch = Data(actualPhrase.utf8).withUnsafeBytes { lhs in
                Data(expectedPhrase.utf8).withUnsafeBytes { rhs in
                    SecureBytes.constantTimeEqual(lhs, rhs)
                }
            }
            guard phrasesMatch else {
                throw VaultCoreError.crypto(
                    "Device public key fingerprint changed since review. Approval aborted."
                )
            }

            let wrappedUserKey: EncString
            do {
                wrappedUserKey = try await keyring.wrapUserKeyForDeviceApproval(
                    accountID: context.accountID,
                    recipientPublicKeySPKI: spki
                )
            } catch {
                throw VaultCoreError.map(error)
            }

            responseBody = .approve(
                deviceIdentifier: deviceMetadata.identifier,
                wrappedKey: wrappedUserKey
            )
        } else {
            responseBody = .deny(deviceIdentifier: deviceMetadata.identifier)
        }

        do {
            _ = try await client.respondDeviceApproval(
                id: requestID,
                request: responseBody,
                accountID: context.accountID,
                lease: context.lease
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    private func purgeExpiredSessions() {
        let cutoff = now().addingTimeInterval(-Self.sessionLifetime)
        for (id, session) in pendingLogins where session.createdAt < cutoff {
            session.erase()
            pendingLogins.removeValue(forKey: id)
        }
    }

    private static func generateAccessCode(length: Int) throws -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        let randomBytes = try SecureRandom.bytes(length * 2)
        var chars: [Character] = []
        chars.reserveCapacity(length)
        let limit = 256 - (256 % alphabet.count)
        for byte in randomBytes {
            if Int(byte) < limit {
                chars.append(alphabet[Int(byte) % alphabet.count])
                if chars.count == length { break }
            }
        }
        while chars.count < length {
            let extra = try SecureRandom.bytes(1)[0]
            if Int(extra) < limit {
                chars.append(alphabet[Int(extra) % alphabet.count])
            }
        }
        return String(chars)
    }
}
