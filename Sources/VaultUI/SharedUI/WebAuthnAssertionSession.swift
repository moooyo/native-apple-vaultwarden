import AuthenticationServices
import Foundation
import VaultBase
import VaultCore
#if canImport(AppKit)
import AppKit
#elseif canImport(UIKit)
import UIKit
#endif

/// Shared `ASAuthorizationController` session handling WebAuthn security-key 2FA assertions
/// across macOS and iOS/iPadOS.
@MainActor
public final class WebAuthnTwoFactorAssertionSession: NSObject,
    ASAuthorizationControllerDelegate,
    ASAuthorizationControllerPresentationContextProviding {
    private let anchorProvider: @MainActor () -> ASPresentationAnchor?
    private let initialAnchor: ASPresentationAnchor
    private var controller: ASAuthorizationController?
    private var completion: ((Result<String?, Error>) -> Void)?

    public init(
        challenge: WebAuthnTwoFactorChallenge,
        anchorProvider: @escaping @MainActor () -> ASPresentationAnchor?,
        completion: @escaping (Result<String?, Error>) -> Void
    ) throws {
        guard let initialAnchor = anchorProvider() else {
            throw VaultCoreError.invalidInput("No active window available for WebAuthn verification.")
        }
        self.anchorProvider = anchorProvider
        self.initialAnchor = initialAnchor
        self.completion = completion
        super.init()

        let provider = ASAuthorizationSecurityKeyPublicKeyCredentialProvider(
            relyingPartyIdentifier: challenge.relyingPartyID
        )
        let request = provider.createCredentialAssertionRequest(challenge: challenge.challenge)
        request.userVerificationPreference = Self.mapUserVerification(challenge.userVerification)
        if !challenge.allowCredentials.isEmpty {
            request.allowedCredentials = challenge.allowCredentials.map { cred in
                ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor(
                    credentialID: cred.id,
                    transports: Self.mapTransports(cred.transports)
                )
            }
        }

        let controller = ASAuthorizationController(authorizationRequests: [request])
        controller.delegate = self
        controller.presentationContextProvider = self
        self.controller = controller
    }

    public func start() {
        controller?.performRequests()
    }

    public func cancel() {
        controller?.cancel()
        finish(.success(nil))
    }

    public func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        anchorProvider() ?? initialAnchor
    }

    public func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        guard let credential = authorization.credential as? any ASAuthorizationPublicKeyCredentialAssertion else {
            finish(.failure(VaultCoreError.invalidInput("Unexpected WebAuthn credential response.")))
            return
        }
        let assertion = WebAuthnTwoFactorAssertion(
            credentialID: credential.credentialID,
            authenticatorData: credential.rawAuthenticatorData,
            clientDataJSON: credential.rawClientDataJSON,
            signature: credential.signature,
            userHandle: credential.userID
        )
        do {
            finish(.success(try assertion.encodedBitwardenToken()))
        } catch {
            finish(.failure(error))
        }
    }

    public func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithError error: any Error
    ) {
        if let authError = error as? ASAuthorizationError, authError.code == .canceled {
            finish(.success(nil))
            return
        }
        finish(.failure(error))
    }

    private func finish(_ result: Result<String?, Error>) {
        guard let completion else { return }
        self.completion = nil
        self.controller = nil
        completion(result)
    }

    private static func mapUserVerification(
        _ raw: String?
    ) -> ASAuthorizationPublicKeyCredentialUserVerificationPreference {
        switch raw?.lowercased() {
        case "required":
            return .required
        case "discouraged":
            return .discouraged
        default:
            return .preferred
        }
    }

    private static func mapTransports(
        _ raw: [String]
    ) -> [ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor.Transport] {
        let mapped: [ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor.Transport] = raw.compactMap { t in
            switch t.lowercased() {
            case "usb": return .usb
            case "nfc": return .nfc
            case "ble": return .bluetooth
            default: return nil
            }
        }
        return mapped.isEmpty
            ? ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor.Transport.allSupported
            : mapped
    }

    private static var activeSession: WebAuthnTwoFactorAssertionSession?

    public static func perform(challenge: WebAuthnTwoFactorChallenge) async throws -> String? {
        try await perform(
            challenge: challenge,
            anchorProvider: { defaultPresentationAnchor() },
            onSessionChanged: { activeSession = $0 }
        )
    }

    static func defaultPresentationAnchor() -> ASPresentationAnchor? {
        #if os(macOS)
        NSApp.keyWindow ?? NSApp.mainWindow ?? NSApp.windows.first(where: \.isVisible)
        #elseif os(iOS)
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .first(where: \.isKeyWindow)
        #else
        nil
        #endif
    }

    public static func perform(
        challenge: WebAuthnTwoFactorChallenge,
        anchorProvider: @escaping @MainActor () -> ASPresentationAnchor?,
        onSessionChanged: @escaping @MainActor (WebAuthnTwoFactorAssertionSession?) -> Void
    ) async throws -> String? {
        final class SessionHolder: @unchecked Sendable {
            var session: WebAuthnTwoFactorAssertionSession?
            var cancelledBeforeStart = false
        }
        let holder = SessionHolder()
        onSessionChanged(nil)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                if holder.cancelledBeforeStart || Task.isCancelled {
                    continuation.resume(returning: nil)
                    return
                }
                do {
                    let session = try WebAuthnTwoFactorAssertionSession(
                        challenge: challenge,
                        anchorProvider: anchorProvider
                    ) { result in
                        holder.session = nil
                        onSessionChanged(nil)
                        continuation.resume(with: result)
                    }
                    holder.session = session
                    onSessionChanged(session)
                    session.start()
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        } onCancel: {
            Task { @MainActor in
                holder.cancelledBeforeStart = true
                let active = holder.session
                holder.session = nil
                onSessionChanged(nil)
                active?.cancel()
            }
        }
    }
}
