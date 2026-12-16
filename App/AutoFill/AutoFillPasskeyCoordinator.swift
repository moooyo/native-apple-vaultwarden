@preconcurrency import AuthenticationServices
import Foundation
import VaultBase
import VaultCore

/// Coordinates interactive FIDO2/WebAuthn passkey registration (direct Vaultwarden API commit)
/// and silent background conditional passkey upgrades (`SupportsConditionalPasskeyRegistration`
/// via the minimal write-only X25519 `HeadlessEventQueue`).
@MainActor
final class AutoFillPasskeyCoordinator {
    private unowned let host: any AutoFillExtensionHost

    init(host: any AutoFillExtensionHost) {
        self.host = host
    }

    // MARK: - Interactive Passkey Registration (Direct Online Commit)

    func prepareInterface(
        forPasskeyRegistration registrationRequest: any ASCredentialRequest
    ) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest else {
            host.taskTracker.runInteractive { [weak self] in
                guard let self else { return }
                await self.host.cancelRequest(for: AutoFillError.invalidCredentialMaterial)
            }
            return
        }

        host.taskTracker.runInteractive { [weak self] in
            guard let self else { return }
            do {
                let engine = try await self.host.environment.ensureUnlocked(
                    reason: String(localized: "Authenticate to save a new passkey in OpenVault.")
                )
                guard !Task.isCancelled else { return }

                guard let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
                    throw AutoFillError.invalidCredentialMaterial
                }
                let algorithms = request.supportedAlgorithms.compactMap {
                    COSEAlgorithm(rawValue: $0.rawValue)
                }
                if !request.supportedAlgorithms.isEmpty && algorithms.isEmpty {
                    throw AutoFillError.unsupportedAlgorithm
                }
                let excluded = (request.excludedCredentials ?? []).map(\.credentialID)

                let output = try await engine.registerPasskey(
                    rpID: identity.relyingPartyIdentifier,
                    rpName: identity.relyingPartyIdentifier,
                    userHandle: identity.userHandle,
                    userName: identity.userName,
                    userDisplayName: identity.userName,
                    clientDataHash: request.clientDataHash,
                    supportedAlgorithms: algorithms.isEmpty ? [.es256, .edDSA] : algorithms,
                    excludedCredentialIDs: excluded
                )
                guard !Task.isCancelled else { return }

                let normalizedRPID = DomainNormalizer.normalizeRPID(identity.relyingPartyIdentifier)
                    ?? identity.relyingPartyIdentifier
                await AutoFillDirectFillCoordinator.publishSavedPasskeyIdentityBestEffort(
                    relyingParty: normalizedRPID,
                    userName: identity.userName,
                    userHandle: identity.userHandle,
                    credentialID: output.credentialID,
                    recordIdentifier: output.cipherID
                )
                let credential = ASPasskeyRegistrationCredential(
                    relyingParty: identity.relyingPartyIdentifier,
                    clientDataHash: request.clientDataHash,
                    credentialID: output.credentialID,
                    attestationObject: output.attestationObject
                )
                await self.host.completePasskeyRegistrationRequest(with: credential)
            } catch {
                guard !Task.isCancelled else { return }
                await self.host.cancelRequest(for: error)
            }
        }
    }

    // MARK: - Headless Conditional Passkey Upgrade (No UI / Minimal X25519 Queue)

    func performWithoutUserInteractionIfPossible(
        passkeyRegistration registrationRequest: ASPasskeyCredentialRequest
    ) {
        guard registrationRequest.userVerificationPreference != .required,
              let identity = registrationRequest.credentialIdentity as? ASPasskeyCredentialIdentity,
              let normalizedRPID = DomainNormalizer.normalizeRPID(identity.relyingPartyIdentifier),
              registrationRequest.clientDataHash.count == 32,
              !identity.userName.isEmpty,
              !identity.userHandle.isEmpty else {
            let host = self.host
            host.taskTracker.runBackground(priority: .userInitiated) {
                await host.cancelRequest(withCode: .failed)
            }
            return
        }

        let rawRPID = identity.relyingPartyIdentifier
        let userName = identity.userName
        let userHandle = identity.userHandle
        let clientDataHash = registrationRequest.clientDataHash
        let excludedIDs = (registrationRequest.excludedCredentials ?? []).map(\.credentialID)
        let host = self.host
        let env = host.environment

        host.taskTracker.runBackground(priority: .userInitiated) {
            do {
                let engine = try await env.makeEngine()
                let result = try await engine.registerConditionalPasskeyHeadless(
                    rpID: normalizedRPID,
                    rpName: normalizedRPID,
                    userHandle: userHandle,
                    userName: userName,
                    userDisplayName: userName,
                    clientDataHash: clientDataHash,
                    excludedCredentialIDs: excludedIDs
                )
                guard !Task.isCancelled else { return }

                await AutoFillDirectFillCoordinator.publishSavedPasskeyIdentityBestEffort(
                    relyingParty: normalizedRPID,
                    userName: userName,
                    userHandle: userHandle,
                    credentialID: result.credentialID,
                    recordIdentifier: result.cipherID
                )
                let credential = ASPasskeyRegistrationCredential(
                    relyingParty: rawRPID,
                    clientDataHash: clientDataHash,
                    credentialID: result.credentialID,
                    attestationObject: result.attestationObject
                )
                await host.completePasskeyRegistrationRequest(with: credential)
            } catch let error as AutoFillError where error == .excludedCredentialMatch {
                await host.cancelRequest(withCode: .matchedExcludedCredential)
            } catch {
                await host.cancelRequest(withCode: .failed)
            }
        }
    }
}
