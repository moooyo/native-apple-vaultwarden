@preconcurrency import AuthenticationServices
import Foundation
import VaultPrimitives
import VaultAutoFillEngine

/// Coordinates interactive FIDO2/WebAuthn passkey registration and silent background
/// conditional passkey upgrades (`SupportsConditionalPasskeyRegistration`).
@MainActor
final class AutoFillPasskeyCoordinator {
    private unowned let host: any AutoFillExtensionHost

    init(host: any AutoFillExtensionHost) {
        self.host = host
    }

    // MARK: - Interactive Passkey Registration

    func prepareInterface(
        forPasskeyRegistration registrationRequest: any ASCredentialRequest
    ) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest else {
            host.taskTracker.runInteractive { [weak self] in
                guard let self else { return }
                await self.host.cancelRequest(for: VaultReaderError.invalidCredentialMaterial)
            }
            return
        }

        host.taskTracker.runInteractive { [weak self] in
            guard let self else { return }
            do {
                let reader = try await self.host.environment.ensureUnlocked(
                    reason: String(localized: "Authenticate to save a new passkey in OpenVault.")
                )
                guard !Task.isCancelled else { return }

                guard let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
                    throw VaultReaderError.invalidCredentialMaterial
                }
                let algorithms = request.supportedAlgorithms.compactMap {
                    COSEAlgorithm(rawValue: $0.rawValue)
                }
                if !request.supportedAlgorithms.isEmpty && algorithms.isEmpty {
                    throw VaultReaderError.unsupportedAlgorithm
                }
                let excluded = (request.excludedCredentials ?? []).map(\.credentialID)

                let output = try await reader.registerPasskey(
                    rpID: identity.relyingPartyIdentifier,
                    rpName: identity.relyingPartyIdentifier,
                    userName: identity.userName,
                    userHandle: identity.userHandle,
                    userDisplayName: identity.userName,
                    clientDataHash: request.clientDataHash,
                    supportedAlgorithms: algorithms.isEmpty ? [.es256] : algorithms,
                    excludedCredentialIDs: excluded
                )
                guard !Task.isCancelled else { return }

                let normalizedRPID = BlindIndex.normalizeRPID(identity.relyingPartyIdentifier)
                    ?? identity.relyingPartyIdentifier
                await AutoFillDirectFillCoordinator.publishSavedPasskeyIdentityBestEffort(
                    relyingParty: normalizedRPID,
                    userName: identity.userName,
                    userHandle: identity.userHandle,
                    credentialID: output.credentialID,
                    recordIdentifier: output.recordIdentifier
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

    // MARK: - Background Conditional Passkey Registration (No UI)

    func performWithoutUserInteractionIfPossible(
        passkeyRegistration registrationRequest: ASPasskeyCredentialRequest
    ) {
        guard OpenVaultConstants.Preference.isConditionalPasskeyUpgradeEnabled(),
              registrationRequest.userVerificationPreference != .required,
              let identity = registrationRequest.credentialIdentity as? ASPasskeyCredentialIdentity,
              let normalizedRPID = BlindIndex.normalizeRPID(identity.relyingPartyIdentifier),
              registrationRequest.clientDataHash.count == 32,
              !identity.userName.isEmpty,
              !identity.userHandle.isEmpty else {
            let host = self.host
            host.taskTracker.runBackground(priority: .userInitiated) {
                await host.cancelRequest(withCode: .failed)
            }
            return
        }

        let input = ConditionalPasskeyInput(
            rawRelyingPartyIdentifier: identity.relyingPartyIdentifier,
            normalizedRPID: normalizedRPID,
            userName: identity.userName,
            userHandle: identity.userHandle,
            clientDataHash: registrationRequest.clientDataHash,
            supportedAlgorithmRawValues: registrationRequest.supportedAlgorithms.map(\.rawValue),
            excludedCredentialIDs: (registrationRequest.excludedCredentials ?? []).map(\.credentialID)
        )
        let host = self.host
        let env = host.environment

        host.taskTracker.runBackground(priority: .userInitiated) {
            let outcome = await Self.executeConditionalPasskeyUpgrade(
                input: input,
                environment: env
            )
            guard !Task.isCancelled else { return }

            switch outcome {
            case .registered(let result):
                await AutoFillDirectFillCoordinator.publishSavedPasskeyIdentityBestEffort(
                    relyingParty: input.normalizedRPID,
                    userName: input.userName,
                    userHandle: input.userHandle,
                    credentialID: result.credentialID,
                    recordIdentifier: result.recordIdentifier
                )
                let credential = ASPasskeyRegistrationCredential(
                    relyingParty: input.rawRelyingPartyIdentifier,
                    clientDataHash: input.clientDataHash,
                    credentialID: result.credentialID,
                    attestationObject: result.attestationObject
                )
                await host.completePasskeyRegistrationRequest(with: credential)

            case .cancelled(let code):
                await host.cancelRequest(withCode: code)
            }
        }
    }

    // MARK: - Pure FIDO2 Conditional Upgrade Orchestration

    private struct ConditionalPasskeyInput: Sendable {
        let rawRelyingPartyIdentifier: String
        let normalizedRPID: String
        let userName: String
        let userHandle: Data
        let clientDataHash: Data
        let supportedAlgorithmRawValues: [Int]
        let excludedCredentialIDs: [Data]
    }

    private struct ConditionalPasskeyResult: Sendable {
        let credentialID: Data
        let attestationObject: Data
        let recordIdentifier: String
    }

    private enum ConditionalPasskeyOutcome: Sendable {
        case registered(ConditionalPasskeyResult)
        case cancelled(ASExtensionError.Code)
    }

    private nonisolated static func executeConditionalPasskeyUpgrade(
        input: ConditionalPasskeyInput,
        environment: AutoFillExtensionEnvironment
    ) async -> ConditionalPasskeyOutcome {
        do {
            guard !Task.isCancelled else { return .cancelled(.failed) }
            let lease = await environment.makeLease()
            let activeLeases = try await lease.allActiveLeases()
            guard !activeLeases.isEmpty, !Task.isCancelled else {
                return .cancelled(.failed)
            }

            let ticketStore = await environment.makeConditionalTicketStore()
            guard let matched = await ticketStore.claimMatchingAcrossLeases(
                leases: activeLeases,
                rpID: input.normalizedRPID,
                userName: input.userName,
                excludedCredentialIDs: input.excludedCredentialIDs
            ) else {
                return .cancelled(.failed)
            }

            let activeLease = matched.lease
            let ticket: ConditionalPasskeyUpgradeTicket
            switch matched.consumption {
            case .matched(let matchedTicket):
                ticket = matchedTicket
            case .matchedExcludedCredential:
                return .cancelled(.matchedExcludedCredential)
            case .rejected:
                return .cancelled(.failed)
            }

            do {
                let supportedByAuthenticator: Set<COSEAlgorithm> = [.es256, .edDSA, .rs256]
                let requestedAlgorithms = input.supportedAlgorithmRawValues
                    .compactMap { COSEAlgorithm(rawValue: $0) }
                    .filter { supportedByAuthenticator.contains($0) }
                if !input.supportedAlgorithmRawValues.isEmpty && requestedAlgorithms.isEmpty {
                    await ticketStore.releaseClaim(ticketID: ticket.id)
                    return .cancelled(.failed)
                }
                let selectedAlgorithm = requestedAlgorithms.first ?? .es256

                let credentialID = try SecureRandom.bytes(32)
                let regResult = try Fido2Authenticator.register(
                    RegistrationRequest(
                        rpId: input.normalizedRPID,
                        clientDataHash: input.clientDataHash,
                        credentialId: credentialID,
                        algorithm: selectedAlgorithm,
                        userVerified: false,
                        backupEligible: true,
                        backupState: true,
                        signCount: 0
                    )
                )

                var pkcs8Bytes = regResult.credentialKey.pkcs8Representation
                defer { pkcs8Bytes.withUnsafeMutableBytes(SecureBytes.erase) }

                let staged = StagedPasskeyRegistration(
                    id: UUID().uuidString.lowercased(),
                    accountID: activeLease.accountID,
                    cipherID: ticket.cipherID,
                    rpId: input.normalizedRPID,
                    rpName: input.normalizedRPID,
                    userName: input.userName,
                    userHandle: input.userHandle,
                    userDisplayName: input.userName,
                    credentialID: regResult.credentialId,
                    algorithm: selectedAlgorithm.rawValue,
                    pkcs8PrivateKeyBase64URL: Base64URL.encode(pkcs8Bytes),
                    creationDate: Date()
                )

                guard !Task.isCancelled else {
                    await ticketStore.releaseClaim(ticketID: ticket.id)
                    return .cancelled(.failed)
                }

                // Durably stage via write-only ECIES public key BEFORE finalizing the atomic
                // claim or returning attestationObject; release the claim on transient failure.
                let inbox = try await environment.makeEventInbox()
                try await inbox.append(
                    .passkeyRegistered(staged),
                    lease: lease,
                    expectedSessionID: activeLease.sessionID
                )
                await ticketStore.finalizeClaim(ticket: ticket)

                let passkeyRecordID = CredentialRecordIdentifier.encode(
                    accountID: activeLease.accountID,
                    cipherID: ticket.cipherID,
                    kind: .passkey,
                    serviceIdentifier: input.normalizedRPID,
                    user: input.userName
                )
                return .registered(
                    ConditionalPasskeyResult(
                        credentialID: regResult.credentialId,
                        attestationObject: regResult.attestationObject,
                        recordIdentifier: passkeyRecordID
                    )
                )
            } catch {
                await ticketStore.releaseClaim(ticketID: ticket.id)
                return .cancelled(.failed)
            }
        } catch {
            return .cancelled(.failed)
        }
    }
}
