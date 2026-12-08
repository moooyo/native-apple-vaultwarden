import Foundation

// MARK: - WebAuthn Extension Framing

/// WebAuthn `credProps` client extension output (WebAuthn Level 2/3 Section 10.4).
public struct CredPropsOutput: Sendable, Equatable {
    /// Indicates whether the credential is a discoverable (resident) key.
    public let rk: Bool

    public init(rk: Bool) {
        self.rk = rk
    }

    /// Encodes this output as a canonical CBOR map `{"rk": <bool>}`.
    public func cbor() -> CBOR {
        .map([.text("rk"): .bool(rk)])
    }
}

/// WebAuthn `prf` extension evaluated outputs (WebAuthn Level 3 Section 10.1).
public struct PRFValues: Sendable, Equatable {
    /// First PRF output value.
    public let first: Data
    /// Optional second PRF output value.
    public let second: Data?

    public init(first: Data, second: Data? = nil) {
        self.first = first
        self.second = second
    }

    /// Encodes these values as a canonical CBOR map `{"first": <bytes>[, "second": <bytes>]}`.
    public func cbor() -> CBOR {
        var map: [CBOR: CBOR] = [.text("first"): .bytes(first)]
        if let second {
            map[.text("second")] = .bytes(second)
        }
        return .map(map)
    }
}

/// WebAuthn `prf` client extension output for credential registration.
public struct PRFRegistrationOutput: Sendable, Equatable {
    /// Indicates whether the authenticator supports PRF evaluation for this credential.
    public let enabled: Bool
    /// Optional PRF outputs evaluated during registration.
    public let results: PRFValues?

    public init(enabled: Bool, results: PRFValues? = nil) {
        self.enabled = enabled
        self.results = results
    }

    /// Encodes this output as a canonical CBOR map `{"enabled": <bool>[, "results": {...}]}`.
    public func cbor() -> CBOR {
        var map: [CBOR: CBOR] = [.text("enabled"): .bool(enabled)]
        if let results {
            map[.text("results")] = results.cbor()
        }
        return .map(map)
    }
}

/// WebAuthn `prf` client extension output for credential assertion.
public struct PRFAssertionOutput: Sendable, Equatable {
    /// PRF outputs evaluated during assertion.
    public let results: PRFValues

    public init(results: PRFValues) {
        self.results = results
    }

    /// Encodes this output as a canonical CBOR map `{"results": {...}}`.
    public func cbor() -> CBOR {
        .map([.text("results"): results.cbor()])
    }
}

/// Optional extension inputs provided to a WebAuthn registration ceremony.
public struct RegistrationExtensionInputs: Sendable, Equatable {
    /// When `true`, frames a `credProps` client extension output with `rk = discoverable`.
    public let includeCredProps: Bool
    /// Value reported in `credProps.rk` when `includeCredProps` is `true`.
    public let discoverable: Bool
    /// Optional `prf` client extension output to frame on the registration result.
    public let prf: PRFRegistrationOutput?
    /// Optional authenticator-level CBOR extensions embedded in `authenticatorData` (sets `ED`).
    public let authenticatorExtensions: [CBOR: CBOR]?

    public init(
        includeCredProps: Bool = false,
        discoverable: Bool = true,
        prf: PRFRegistrationOutput? = nil,
        authenticatorExtensions: [CBOR: CBOR]? = nil
    ) {
        self.includeCredProps = includeCredProps
        self.discoverable = discoverable
        self.prf = prf
        self.authenticatorExtensions = authenticatorExtensions
    }
}

/// Client extension outputs framed for a WebAuthn registration ceremony.
public struct RegistrationExtensionOutputs: Sendable, Equatable {
    public let credProps: CredPropsOutput?
    public let prf: PRFRegistrationOutput?

    public init(credProps: CredPropsOutput? = nil, prf: PRFRegistrationOutput? = nil) {
        self.credProps = credProps
        self.prf = prf
    }

    public var isEmpty: Bool {
        credProps == nil && prf == nil
    }

    /// Encodes non-nil client extension outputs into a canonical CBOR map.
    public func cbor() -> CBOR {
        var map: [CBOR: CBOR] = [:]
        if let credProps {
            map[.text("credProps")] = credProps.cbor()
        }
        if let prf {
            map[.text("prf")] = prf.cbor()
        }
        return .map(map)
    }
}

/// Optional extension inputs provided to a WebAuthn assertion ceremony.
public struct AssertionExtensionInputs: Sendable, Equatable {
    /// Optional `prf` client extension output to frame on the assertion result.
    public let prf: PRFAssertionOutput?
    /// Optional authenticator-level CBOR extensions embedded in `authenticatorData` (sets `ED`).
    public let authenticatorExtensions: [CBOR: CBOR]?

    public init(
        prf: PRFAssertionOutput? = nil,
        authenticatorExtensions: [CBOR: CBOR]? = nil
    ) {
        self.prf = prf
        self.authenticatorExtensions = authenticatorExtensions
    }
}

/// Client extension outputs framed for a WebAuthn assertion ceremony.
public struct AssertionExtensionOutputs: Sendable, Equatable {
    public let prf: PRFAssertionOutput?

    public init(prf: PRFAssertionOutput? = nil) {
        self.prf = prf
    }

    public var isEmpty: Bool {
        prf == nil
    }

    /// Encodes non-nil client extension outputs into a canonical CBOR map.
    public func cbor() -> CBOR {
        var map: [CBOR: CBOR] = [:]
        if let prf {
            map[.text("prf")] = prf.cbor()
        }
        return .map(map)
    }
}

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
    /// Optional registration extensions (`credProps`, `prf`, authenticator CBOR extensions).
    public let extensions: RegistrationExtensionInputs?

    public init(
        rpId: String,
        clientDataHash: Data,
        credentialId: Data,
        algorithm: COSEAlgorithm = .es256,
        userVerified: Bool = true,
        backupEligible: Bool = true,
        backupState: Bool = true,
        aaguid: Data = Data(repeating: 0, count: 16),
        signCount: UInt32 = 0,
        extensions: RegistrationExtensionInputs? = nil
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
        self.extensions = extensions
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
    /// Framed client extension outputs (`credProps`, `prf`), if requested.
    public let extensionOutputs: RegistrationExtensionOutputs?

    public init(
        credentialId: Data,
        credentialKey: CredentialKey,
        cosePublicKey: Data,
        authenticatorData: Data,
        attestationObject: Data,
        signCount: UInt32,
        extensionOutputs: RegistrationExtensionOutputs?
    ) {
        self.credentialId = credentialId
        self.credentialKey = credentialKey
        self.cosePublicKey = cosePublicKey
        self.authenticatorData = authenticatorData
        self.attestationObject = attestationObject
        self.signCount = signCount
        self.extensionOutputs = extensionOutputs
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
    /// Optional assertion extensions (`prf`, authenticator CBOR extensions).
    public let extensions: AssertionExtensionInputs?

    public init(
        rpId: String,
        clientDataHash: Data,
        credentialKey: CredentialKey,
        storedSignCount: UInt32 = 0,
        userVerified: Bool = true,
        backupEligible: Bool = true,
        backupState: Bool = true,
        extensions: AssertionExtensionInputs? = nil
    ) {
        self.rpId = rpId
        self.clientDataHash = clientDataHash
        self.credentialKey = credentialKey
        self.storedSignCount = storedSignCount
        self.userVerified = userVerified
        self.backupEligible = backupEligible
        self.backupState = backupState
        self.extensions = extensions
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
    /// Framed client extension outputs (`prf`), if requested.
    public let extensionOutputs: AssertionExtensionOutputs?

    public init(
        authenticatorData: Data,
        signature: Data,
        signCount: UInt32,
        extensionOutputs: AssertionExtensionOutputs?
    ) {
        self.authenticatorData = authenticatorData
        self.signature = signature
        self.signCount = signCount
        self.extensionOutputs = extensionOutputs
    }
}

// MARK: - Stateless Software WebAuthn Authenticator

/// Stateless WebAuthn Level 3 software authenticator supporting ES256, EdDSA, and RS256.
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
        try validateRegistrationInputs(request)
        let key = try CredentialKey.generate(algorithm: request.algorithm)
        return try register(request, key: key)
    }

    /// Performs a WebAuthn registration ceremony using a caller-provided `CredentialKey`.
    public static func register(
        _ request: RegistrationRequest,
        key: CredentialKey
    ) throws -> RegistrationResult {
        try validateRegistrationInputs(request)
        guard key.algorithm == request.algorithm else {
            throw Fido2Error.algorithmMismatch(expected: request.algorithm, actual: key.algorithm)
        }

        let coseKey = key.cosePublicKey
        let cosePublicKeyBytes = try coseKey.encoded()

        let attestedCredentialData = try AuthenticatorData.AttestedCredentialData(
            aaguid: request.aaguid,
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
            rpId: request.rpId,
            flags: flags,
            signCount: request.signCount,
            attestedCredentialData: attestedCredentialData,
            extensions: request.extensions?.authenticatorExtensions
        )
        let authDataBytes = try authData.encoded()

        let attestationObject = CBOR.map([
            .text("fmt"): .text("none"),
            .text("attStmt"): .map([:]),
            .text("authData"): .bytes(authDataBytes),
        ]).encoded()

        let extensionOutputs: RegistrationExtensionOutputs?
        if let extInputs = request.extensions {
            let credProps = extInputs.includeCredProps
                ? CredPropsOutput(rk: extInputs.discoverable)
                : nil
            let framed = RegistrationExtensionOutputs(credProps: credProps, prf: extInputs.prf)
            extensionOutputs = framed.isEmpty ? nil : framed
        } else {
            extensionOutputs = nil
        }

        return RegistrationResult(
            credentialId: request.credentialId,
            credentialKey: key,
            cosePublicKey: cosePublicKeyBytes,
            authenticatorData: authDataBytes,
            attestationObject: attestationObject,
            signCount: request.signCount,
            extensionOutputs: extensionOutputs
        )
    }

    /// Performs a WebAuthn assertion ceremony, computing the next signature counter,
    /// building `authenticatorData`, and signing `authenticatorData || clientDataHash`.
    public static func assert(_ request: AssertionRequest) throws -> AssertionResult {
        guard !request.rpId.isEmpty else {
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
            rpId: request.rpId,
            flags: flags,
            signCount: signCount,
            attestedCredentialData: nil,
            extensions: request.extensions?.authenticatorExtensions
        )
        let authDataBytes = try authData.encoded()

        var signedPayload = Data()
        signedPayload.reserveCapacity(authDataBytes.count + request.clientDataHash.count)
        signedPayload.append(authDataBytes)
        signedPayload.append(request.clientDataHash)

        let signature = try request.credentialKey.sign(signedPayload)

        let extensionOutputs: AssertionExtensionOutputs?
        if let prf = request.extensions?.prf {
            extensionOutputs = AssertionExtensionOutputs(prf: prf)
        } else {
            extensionOutputs = nil
        }

        return AssertionResult(
            authenticatorData: authDataBytes,
            signature: signature,
            signCount: signCount,
            extensionOutputs: extensionOutputs
        )
    }

    private static func validateRegistrationInputs(_ request: RegistrationRequest) throws {
        guard !request.rpId.isEmpty else {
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
    }
}
