import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
    private static let deviceLoginSessionLifetime: TimeInterval = 15 * 60

    // MARK: - Login with Device (Requester Side)

    /// Initiates a Login with Device request (`POST /api/auth-requests`).
    ///
    /// Generates an ephemeral RSA-2048 keypair and 25-character CSPRNG access code inside Core,
    /// retains the private key exclusively in memory, and returns the redacted request handle
    /// plus the 5-word Bitwarden fingerprint phrase for visual verification on an existing device.
    public func requestDeviceLogin(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        homelabConfig: HomelabNetworkConfigPatch? = nil
    ) async throws -> PendingDeviceLoginRequest {
        let normalizedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalizedEmail.isEmpty, normalizedEmail.contains("@") else {
            throw VaultCoreError.invalidInput("A valid email address is required.")
        }

        let environment = try loginEnvironment(
            serverURL: serverURL, identityURL: identityURL, apiURL: apiURL, homelab: homelabConfig
        )
        let client = apiClientFactory(environment, authMiddleware)
        await wireRefreshHandler(on: client)

        let (publicKeySPKI, privateKeyBuffer, accessCode, fingerprintPhrase): (Data, ErasableBuffer, String, String)
        do {
            (publicKeySPKI, privateKeyBuffer, accessCode, fingerprintPhrase) = try await computePool.run {
                let keyPair = try RSACrypto.generateKeyPair()
                let privBuffer = ErasableBuffer(copying: keyPair.privateKeyPKCS8)
                let code = try Self.generateDeviceAccessCode(length: 25)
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
            deviceIdentifier: configuration.deviceMetadata.identifier,
            publicKey: publicKeySPKI.base64EncodedString(),
            accessCode: accessCode,
            type: 0
        )

        let response: DeviceApprovalResponse
        do {
            response = try await client.createDeviceApprovalRequest(
                createReq,
                deviceType: configuration.deviceMetadata.type
            )
        } catch {
            privateKeyBuffer.erase()
            throw VaultCoreError.map(error)
        }

        purgeExpiredDeviceLoginSessions()
        let createdAt = now()
        if let prior = pendingDeviceLogins.removeValue(forKey: response.id) {
            prior.erase()
        }
        pendingDeviceLogins[response.id] = EphemeralDeviceLoginSession(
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

    /// Polls an active Login with Device request and, once approved, exchanges the OAuth token,
    /// unwraps the RSA-encrypted user key, unlocks `VaultKeyring`, and completes sign-in.
    public func pollDeviceLogin(
        requestID: String,
        twoFactorProvider: TwoFactorProvider? = nil,
        twoFactorToken: String? = nil,
        rememberTwoFactor: Bool = false
    ) async throws -> DeviceLoginPollOutcome {
        purgeExpiredDeviceLoginSessions()
        guard let session = pendingDeviceLogins[requestID] else {
            return .expired
        }
        guard !inFlightDeviceLoginPolls.contains(requestID) else {
            return .pending
        }
        inFlightDeviceLoginPolls.insert(requestID)
        defer { inFlightDeviceLoginPolls.remove(requestID) }

        let environment = try loginEnvironment(
            serverURL: session.serverURL, identityURL: session.identityURL,
            apiURL: session.apiURL, homelab: session.homelabConfig
        )
        let client = apiClientFactory(environment, authMiddleware)
        await wireRefreshHandler(on: client)

        let approval: DeviceApprovalResponse
        do {
            approval = try await client.deviceApprovalResponse(
                id: requestID,
                accessCode: session.accessCode,
                device: configuration.deviceMetadata
            )
        } catch let error as NetworkingError {
            if case .httpStatus(let statusCode, let message, _) = error {
                let lower = (message ?? "").lowercased()
                if statusCode == 404 || statusCode == 410
                    || (statusCode == 400 && lower.contains("expired")) {
                    if let removed = pendingDeviceLogins.removeValue(forKey: requestID) {
                        removed.erase()
                    }
                    return .expired
                }
                // Vaultwarden deletes the AuthRequest row immediately upon denial (`requestApproved: false`)
                // and returns HTTP 400 "AuthRequest doesn't exist" on subsequent response polls.
                let mentionsAuthRequest = lower.contains("authrequest") || lower.contains("auth request")
                let mentionsMissing = lower.contains("doesn't exist")
                    || lower.contains("does not exist")
                    || lower.contains("not found")
                if statusCode == 400, mentionsAuthRequest, mentionsMissing {
                    if let removed = pendingDeviceLogins.removeValue(forKey: requestID) {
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
            if let removed = pendingDeviceLogins.removeValue(forKey: requestID) {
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
                device: configuration.deviceMetadata,
                twoFactor: twoFactorRequest
            )
        } catch let error as NetworkingError {
            switch error {
            case .twoFactorRequired(let providers, let details):
                // Keep ephemeral RSA private key alive so the user can complete 2FA.
                return .twoFactorRequired(providers: providers, details: details)
            case .unauthorized:
                throw VaultCoreError.invalidCredentials
            default:
                throw VaultCoreError.mapNetworkingError(error)
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        let jwtSubject = Self.extractJWTSubject(from: tokenResponse.accessToken)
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
            environment: environment, subject: RemoteUserID(rawValue: subject)
        ).rawValue
        guard let protectedUserKey = tokenResponse.key ?? profile?.key else {
            throw VaultCoreError.crypto("Server did not return a protected user key.")
        }
        let protectedPrivateKey = tokenResponse.privateKey ?? profile?.privateKey

        let effectiveKdfType = tokenResponse.kdf ?? 0
        let effectiveIterations = tokenResponse.kdfIterations ?? 600_000
        let effectiveMemory = tokenResponse.kdfMemory
        let effectiveParallelism = tokenResponse.kdfParallelism
        let effectiveKdfParameters = try Self.makeKdfParameters(
            kdfTypeRaw: effectiveKdfType,
            iterations: effectiveIterations,
            memory: effectiveMemory,
            parallelism: effectiveParallelism
        )

        // Unwrap the RSA-encrypted user key (64 bytes) or master key (32 bytes -> stretch -> unwrap).
        let unwrappedUserKey: SymmetricCryptoKey
        do {
            var rawUnwrapped = try session.privateKeyPKCS8.withLiveBytes { privBytes -> Data in
                var box = SecretBox(count: privBytes.count)
                box.withUnsafeMutableBytes { dest in
                    if !privBytes.isEmpty {
                        dest.copyMemory(from: privBytes)
                    }
                }
                return try CipherEnvelope.decryptRSA(wrappedKey, privateKeyPKCS8: box)
            }
            defer { rawUnwrapped.withUnsafeMutableBytes(SecureBytes.erase) }

            if rawUnwrapped.count == 64 {
                unwrappedUserKey = try SymmetricCryptoKey(combined: rawUnwrapped)
            } else if rawUnwrapped.count == 32 {
                // Interop with clients that wrap the 32-byte Master Key in auth-requests.
                var masterBox = SecretBox(count: 32)
                masterBox.withUnsafeMutableBytes { dest in
                    rawUnwrapped.withUnsafeBytes { src in
                        dest.copyMemory(from: src)
                    }
                }
                let stretched = KeyStretch.stretchMasterKey(masterBox)
                defer { stretched.erase() }
                var userKeyBytes = try CipherEnvelope.decrypt(protectedUserKey, using: stretched)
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
        defer { unwrappedUserKey.erase() }

        // Erase ephemeral RSA private key immediately once user key is unwrapped.
        if let finished = pendingDeviceLogins.removeValue(forKey: requestID) {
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
        let immutableOrgKeys = protectedOrgKeys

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
        let actor = sessionActor(for: accountID)
        let outcome = try await actor.runSerializedTransition { [self] _ in
            try await self.performSignInCommit(
                accountID: accountID,
                request: loginRequest,
                normalizedEmail: session.email,
                environment: environment,
                client: client,
                tokenResponse: tokenResponse,
                accessGrant: accessGrant,
                profile: profile,
                protectedUserKey: protectedUserKey,
                protectedPrivateKey: protectedPrivateKey,
                protectedOrgKeys: immutableOrgKeys,
                effectiveKdfType: effectiveKdfType,
                effectiveIterations: effectiveIterations,
                effectiveMemory: effectiveMemory,
                effectiveParallelism: effectiveParallelism,
                effectiveKdfParameters: effectiveKdfParameters,
                sessionActor: actor,
                preUnwrappedUserKey: unwrappedUserKey
            )
        }

        switch outcome {
        case .authenticated(let info):
            return .authenticated(info)
        case .twoFactorRequired(let providers, let details):
            return .twoFactorRequired(providers: providers, details: details)
        }
    }

    /// Cancels an active Login with Device request and erases its ephemeral RSA private key.
    public func cancelDeviceLogin(requestID: String) async {
        if let removed = pendingDeviceLogins.removeValue(forKey: requestID) {
            removed.erase()
        }
    }

    // MARK: - Login with Device (Approver Side)

    /// Fetches all pending Login with Device requests awaiting approval on `accountID`,
    /// deriving the 5-word Bitwarden fingerprint phrase for each request's public key.
    public func pendingDeviceApprovals(accountID: String) async throws -> [PendingDeviceApproval] {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        let pending: [DeviceApprovalResponse]
        do {
            pending = try await client.deviceApprovalPending(accountID: accountID, lease: lease)
        } catch {
            throw VaultCoreError.map(error)
        }

        let wordList: [String]
        do {
            wordList = try PassphraseGenerator.wordlist()
        } catch {
            throw VaultCoreError.map(error)
        }
        let emailMaterial = (accountRow.email ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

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

    /// Approves or denies a pending Login with Device request for an unlocked `accountID`.
    ///
    /// Security invariant: on approval, the recipient's RSA-2048 public key SPKI is ALWAYS
    /// re-fetched from the authoritative server listing (never accepted from the UI over XPC),
    /// and the account's user key is wrapped inside `VaultKeyring` without leaving Core.
    public func respondToDeviceApproval(
        accountID: String,
        requestID: String,
        approve: Bool,
        expectedFingerprintPhrase: String?
    ) async throws {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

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
                pending = try await client.deviceApprovalPending(accountID: accountID, lease: lease)
            } catch {
                throw VaultCoreError.map(error)
            }
            guard let target = pending.first(where: { $0.id == requestID && $0.requestApproved == nil }),
                  let spki = Data(base64Encoded: target.publicKey),
                  !spki.isEmpty else {
                throw VaultCoreError.invalidInput("Pending login request was not found or has expired.")
            }

            // Defeat TOCTOU public-key substitution: verify the server-returned SPKI still
            // hashes to the exact 5-word fingerprint phrase the user confirmed before wrapping UserKey.
            let wordList: [String]
            do {
                wordList = try PassphraseGenerator.wordlist()
            } catch {
                throw VaultCoreError.map(error)
            }
            let emailMaterial = (accountRow.email ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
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
                    accountID: accountID,
                    recipientPublicKeySPKI: spki
                )
            } catch {
                throw VaultCoreError.map(error)
            }

            responseBody = .approve(
                deviceIdentifier: configuration.deviceMetadata.identifier,
                wrappedKey: wrappedUserKey
            )
        } else {
            responseBody = .deny(deviceIdentifier: configuration.deviceMetadata.identifier)
        }

        do {
            _ = try await client.respondDeviceApproval(
                id: requestID,
                request: responseBody,
                accountID: accountID,
                lease: lease
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    // MARK: - Helpers

    private func purgeExpiredDeviceLoginSessions() {
        let cutoff = now().addingTimeInterval(-Self.deviceLoginSessionLifetime)
        for (id, session) in pendingDeviceLogins where session.createdAt < cutoff {
            session.erase()
            pendingDeviceLogins.removeValue(forKey: id)
        }
    }

    private static func generateDeviceAccessCode(length: Int) throws -> String {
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
