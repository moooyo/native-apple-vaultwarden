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
    private var initialAnchor: ASPresentationAnchor?
    private let timeoutMilliseconds: Int?
    private var timeoutTask: Task<Void, Never>?
    private var controller: ASAuthorizationController?
    private var completion: ((Result<String?, Error>) -> Void)?

    public init(
        challenge: WebAuthnTwoFactorChallenge,
        anchorProvider: @escaping @MainActor () -> ASPresentationAnchor?,
        completion: @escaping (Result<String?, Error>) -> Void
    ) throws {
        guard !challenge.challenge.isEmpty,
              !challenge.relyingPartyID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VaultCoreError.invalidInput("Invalid WebAuthn challenge.")
        }
        guard let initialAnchor = anchorProvider() else {
            throw VaultCoreError.invalidInput("No active window available for WebAuthn verification.")
        }
        self.anchorProvider = anchorProvider
        self.initialAnchor = initialAnchor
        self.timeoutMilliseconds = challenge.timeoutMilliseconds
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
        if let timeoutMs = timeoutMilliseconds, timeoutMs > 0 {
            let clampedMs = min(timeoutMs, 600_000)
            timeoutTask?.cancel()
            timeoutTask = Task { [weak self] in
                try? await Task.sleep(for: .milliseconds(clampedMs))
                guard !Task.isCancelled, let self, self.completion != nil else { return }
                self.controller?.cancel()
                self.finish(.failure(VaultCoreError.network("WebAuthn verification timed out. Please try again.")))
            }
        }
        controller?.performRequests()
    }

    public func cancel() {
        timeoutTask?.cancel()
        timeoutTask = nil
        controller?.cancel()
        finish(.success(nil))
    }

    public func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        if let anchor = anchorProvider() ?? initialAnchor {
            return anchor
        }
        #if os(macOS)
        return NSWindow()
        #else
        return UIWindow()
        #endif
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
        timeoutTask?.cancel()
        timeoutTask = nil
        guard let completion else { return }
        self.completion = nil
        self.controller = nil
        self.initialAnchor = nil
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

    static func defaultPresentationAnchor() -> ASPresentationAnchor? {
        #if os(macOS)
        NSApp.keyWindow ?? NSApp.mainWindow ?? NSApp.windows.first(where: \.isVisible)
        #elseif os(iOS)
        let windowScenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        let activeScenes = windowScenes.filter { $0.activationState == .foregroundActive }
        let inactiveScenes = windowScenes.filter { $0.activationState == .foregroundInactive }
        for scenes in [activeScenes, inactiveScenes, windowScenes] {
            if let key = scenes.flatMap(\.windows).first(where: \.isKeyWindow) {
                return key
            }
            if let visible = scenes.flatMap(\.windows).first(where: { !$0.isHidden }) {
                return visible
            }
        }
        return windowScenes.flatMap(\.windows).first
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
