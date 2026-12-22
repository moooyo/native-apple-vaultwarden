import Foundation

// MARK: - Registration & Assertion Requests / Results

/// Parameters for a WebAuthn credential registration ceremony.
public struct RegistrationRequest: Sendable, Equatable {
    /// Relying Party ID (for example `"example.com"`).
    public let rpId: String
    /// SHA-256 hash of `clientDataJSON` (must be 32 bytes).
    public let clientDataHash: Data
    /// Newly allocated credential identifier (1 ... 65,535 bytes).
    public let credentialId: Data
    /// COSE algorithm to generate for the credential key.
    public let algorithm: COSEAlgorithm
    /// Sets the User Verified (`UV`) flag when `true`.
    public let userVerified: Bool
    /// Sets the Backup Eligibility (`BE`) flag (defaults to `true` for synced passkeys).
    public let backupEligible: Bool
    /// Sets the Backup State (`BS`) flag (defaults to `true` for synced passkeys).
    public let backupState: Bool
    /// 16-byte Authenticator Attestation GUID (defaults to 16 zero bytes).
    public let aaguid: Data
    /// Initial signature counter value (defaults to `0` for synced passkeys).
    public let signCount: UInt32

    public init(
        rpId: String,
        clientDataHash: Data,
        credentialId: Data,
        algorithm: COSEAlgorithm = .es256,
        userVerified: Bool = true,
        backupEligible: Bool = true,
        backupState: Bool = true,
        aaguid: Data = Data(repeating: 0, count: 16),
        signCount: UInt32 = 0
    ) {
        self.rpId = rpId
        self.clientDataHash = clientDataHash
        self.credentialId = credentialId
        self.algorithm = algorithm
        self.userVerified = userVerified
        self.backupEligible = backupEligible
        self.backupState = backupState
        self.aaguid = aaguid
        self.signCount = signCount
    }
}

/// Output of a WebAuthn credential registration ceremony.
public struct RegistrationResult: Sendable {
    /// Credential identifier bound into attested credential data.
    public let credentialId: Data
    /// Generated (or supplied) credential private key for persistent vault storage.
    public let credentialKey: CredentialKey
    /// Canonical CBOR encoding of the COSE public key.
    public let cosePublicKey: Data
    /// Binary WebAuthn `authenticatorData` embedded inside `attestationObject`.
    public let authenticatorData: Data
    /// Canonical CBOR WebAuthn `attestationObject` (`fmt = "none"`).
    public let attestationObject: Data
    /// Signature counter encoded in `authenticatorData`.
    public let signCount: UInt32

    public init(
        credentialId: Data,
        credentialKey: CredentialKey,
        cosePublicKey: Data,
        authenticatorData: Data,
        attestationObject: Data,
        signCount: UInt32
    ) {
        self.credentialId = credentialId
        self.credentialKey = credentialKey
        self.cosePublicKey = cosePublicKey
        self.authenticatorData = authenticatorData
        self.attestationObject = attestationObject
        self.signCount = signCount
    }
}

/// Parameters for a WebAuthn authentication assertion ceremony.
public struct AssertionRequest: Sendable {
    /// Relying Party ID (for example `"example.com"`).
    public let rpId: String
    /// SHA-256 hash of `clientDataJSON` (must be 32 bytes).
    public let clientDataHash: Data
    /// Stored credential private key used to sign the assertion.
    public let credentialKey: CredentialKey
    /// Previously stored signature counter (`0` remains `0`; non-zero increments by 1).
    public let storedSignCount: UInt32
    /// Sets the User Verified (`UV`) flag when `true`.
    public let userVerified: Bool
    /// Sets the Backup Eligibility (`BE`) flag (defaults to `true` for synced passkeys).
    public let backupEligible: Bool
    /// Sets the Backup State (`BS`) flag (defaults to `true` for synced passkeys).
    public let backupState: Bool

    public init(
        rpId: String,
        clientDataHash: Data,
        credentialKey: CredentialKey,
        storedSignCount: UInt32 = 0,
        userVerified: Bool = true,
        backupEligible: Bool = true,
        backupState: Bool = true
    ) {
        self.rpId = rpId
        self.clientDataHash = clientDataHash
        self.credentialKey = credentialKey
        self.storedSignCount = storedSignCount
        self.userVerified = userVerified
        self.backupEligible = backupEligible
        self.backupState = backupState
    }
}

/// Output of a WebAuthn authentication assertion ceremony.
public struct AssertionResult: Sendable, Equatable {
    /// Binary WebAuthn `authenticatorData` signed in the assertion.
    public let authenticatorData: Data
    /// Cryptographic signature over `authenticatorData || clientDataHash`.
    public let signature: Data
    /// Signature counter encoded in `authenticatorData` (persist this when non-zero).
    public let signCount: UInt32

    public init(
        authenticatorData: Data,
        signature: Data,
        signCount: UInt32
    ) {
        self.authenticatorData = authenticatorData
        self.signature = signature
        self.signCount = signCount
    }
}

// MARK: - Stateless Software WebAuthn Authenticator

/// Stateless WebAuthn Level 3 software authenticator supporting ES256 and EdDSA.
public enum Fido2Authenticator {
    /// Computes the next signature counter according to WebAuthn Level 3 semantics:
    /// - If `storedSignCount == 0`, returns `0` (counter unsupported / synced passkey).
    /// - If `storedSignCount > 0`, returns `storedSignCount + 1`, throwing
    ///   `Fido2Error.signCountOverflow` if `storedSignCount == UInt32.max`.
    public static func nextSignCount(from storedSignCount: UInt32) throws -> UInt32 {
        guard storedSignCount > 0 else {
            return 0
        }
        let (next, overflow) = storedSignCount.addingReportingOverflow(1)
        guard !overflow else {
            throw Fido2Error.signCountOverflow
        }
        return next
    }

    /// Performs a WebAuthn registration ceremony, generating a fresh key for `request.algorithm`
    /// and returning a `fmt = "none"` CBOR attestation object.
    public static func register(_ request: RegistrationRequest) throws -> RegistrationResult {
        let normalizedRPID = try validateRegistrationInputs(request)
        let key = try CredentialKey.generate(algorithm: request.algorithm)
        return try registerValidated(request, normalizedRPID: normalizedRPID, key: key)
    }

    /// Performs a WebAuthn registration ceremony using a caller-provided `CredentialKey`.
    public static func register(
        _ request: RegistrationRequest,
        key: CredentialKey
    ) throws -> RegistrationResult {
        let normalizedRPID = try validateRegistrationInputs(request)
        guard key.algorithm == request.algorithm else {
            throw Fido2Error.algorithmMismatch(expected: request.algorithm, actual: key.algorithm)
        }
        return try registerValidated(request, normalizedRPID: normalizedRPID, key: key)
    }

    private static func registerValidated(
        _ request: RegistrationRequest,
        normalizedRPID: String,
        key: CredentialKey
    ) throws -> RegistrationResult {
        let coseKey = key.cosePublicKey
        let cosePublicKeyBytes = try coseKey.encoded()

        let attestedCredentialData = AuthenticatorData.AttestedCredentialData(
            validatedAAGUID: request.aaguid,
            credentialId: request.credentialId,
            cosePublicKey: coseKey
        )

        var flags: AuthenticatorData.Flags = [.userPresent, .attestedCredentialData]
        if request.userVerified {
            flags.insert(.userVerified)
        }
        if request.backupEligible {
            flags.insert(.backupEligible)
        }
        if request.backupState {
            flags.insert(.backupState)
        }

        let authData = try AuthenticatorData(
            rpId: normalizedRPID,
            flags: flags,
            signCount: request.signCount,
            attestedCredentialData: attestedCredentialData
        )
        let authDataBytes = authData.encoded(preencodedCOSEKey: cosePublicKeyBytes)

        let attestationObject = CBOR.map([
            .text("fmt"): .text("none"),
            .text("attStmt"): .map([:]),
            .text("authData"): .bytes(authDataBytes),
        ]).encoded()

        return RegistrationResult(
            credentialId: request.credentialId,
            credentialKey: key,
            cosePublicKey: cosePublicKeyBytes,
            authenticatorData: authDataBytes,
            attestationObject: attestationObject,
            signCount: request.signCount
        )
    }

    /// Performs a WebAuthn assertion ceremony, computing the next signature counter,
    /// building `authenticatorData`, and signing `authenticatorData || clientDataHash`.
    public static func assert(_ request: AssertionRequest) throws -> AssertionResult {
        guard let normalizedRPID = DomainNormalizer.normalizeRPID(request.rpId) else {
            throw Fido2Error.invalidRelyingPartyID
        }
        guard request.clientDataHash.count == 32 else {
            throw Fido2Error.invalidClientDataHashLength(request.clientDataHash.count)
        }

        let signCount = try nextSignCount(from: request.storedSignCount)

        var flags: AuthenticatorData.Flags = [.userPresent]
        if request.userVerified {
            flags.insert(.userVerified)
        }
        if request.backupEligible {
            flags.insert(.backupEligible)
        }
        if request.backupState {
            flags.insert(.backupState)
        }

        let authData = try AuthenticatorData(
            rpId: normalizedRPID,
            flags: flags,
            signCount: signCount,
            attestedCredentialData: nil
        )
        let authDataBytes = try authData.encoded()

        var signedPayload = Data()
        signedPayload.reserveCapacity(authDataBytes.count + request.clientDataHash.count)
        signedPayload.append(authDataBytes)
        signedPayload.append(request.clientDataHash)

        let signature = try request.credentialKey.sign(signedPayload)

        return AssertionResult(
            authenticatorData: authDataBytes,
            signature: signature,
            signCount: signCount
        )
    }

    private static func validateRegistrationInputs(_ request: RegistrationRequest) throws -> String {
        guard let normalizedRPID = DomainNormalizer.normalizeRPID(request.rpId) else {
            throw Fido2Error.invalidRelyingPartyID
        }
        guard request.clientDataHash.count == 32 else {
            throw Fido2Error.invalidClientDataHashLength(request.clientDataHash.count)
        }
        guard request.aaguid.count == 16 else {
            throw Fido2Error.invalidAAGUIDLength(request.aaguid.count)
        }
        guard !request.credentialId.isEmpty, request.credentialId.count <= Int(UInt16.max) else {
            throw Fido2Error.invalidCredentialIDLength(request.credentialId.count)
        }
        if request.backupState && !request.backupEligible {
            throw Fido2Error.invalidFlags
        }
        return normalizedRPID
    }
}
