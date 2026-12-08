import Foundation
import Observation
import VaultCoreAPI
import VaultProtocol

/// Single-item just-in-time (JIT) detail ViewModel.
///
/// Decrypts one cipher on demand and tracks revealed secret fields separately so
/// backgrounding or switching items clears all revealed state immediately.
@MainActor
@Observable
public final class ItemDetailViewModel {
    public private(set) var accountID: String?
    public private(set) var cipherID: String?
    public private(set) var cipher: PlaintextCipher?
    public private(set) var isLoading: Bool = false
    public var errorMessage: String?
    public private(set) var revealedFields: Set<SecretFieldKind> = []
    public private(set) var revealedValues: [SecretFieldKind: String] = [:]
    public private(set) var currentTOTP: TOTPCodeSnapshot?

    private let core: any VaultCoreServicing
    private var loadRequestID: UInt64 = 0

    public init(core: any VaultCoreServicing) {
        self.core = core
    }

    /// Loads a single cipher JIT, immediately hiding any previously revealed secrets.
    @discardableResult
    public func load(
        accountID: String,
        cipherID: String,
        at date: Date = Date()
    ) async -> PlaintextCipher? {
        hideAllSecrets()
        loadRequestID &+= 1
        let currentRequestID = loadRequestID

        self.accountID = accountID
        self.cipherID = cipherID
        self.cipher = nil
        self.currentTOTP = nil
        self.isLoading = true
        self.errorMessage = nil

        do {
            let detail = try await core.cipherDetail(accountID: accountID, cipherID: cipherID)
            guard currentRequestID == loadRequestID else { return nil }

            self.cipher = detail
            self.isLoading = false

            if detail.type == .login,
               let totp = detail.login?.totp?.trimmingCharacters(in: .whitespacesAndNewlines),
               !totp.isEmpty {
                await refreshTOTP(at: date)
            }
            return detail
        } catch {
            guard currentRequestID == loadRequestID else { return nil }
            self.isLoading = false
            self.errorMessage = error.localizedDescription
            return nil
        }
    }

    /// Returns whether `field` is currently marked revealed in the detail view.
    public func isRevealed(_ field: SecretFieldKind) -> Bool {
        revealedFields.contains(field)
    }

    /// Toggles the revealed state for `field`. Hiding discards any cached revealed value.
    public func toggleReveal(_ field: SecretFieldKind) {
        if revealedFields.contains(field) {
            revealedFields.remove(field)
            revealedValues.removeValue(forKey: field)
        } else {
            revealedFields.insert(field)
        }
    }

    /// Hides all currently revealed fields and purges cached revealed values.
    /// Call on app backgrounding, lock, and item switches.
    public func hideAllSecrets() {
        revealedFields.removeAll()
        revealedValues.removeAll()
    }

    /// Fetches a single secret field JIT via `core.revealSecret(...)`, marking it revealed.
    @discardableResult
    public func revealSecret(_ field: SecretFieldKind) async throws -> String {
        guard let accountID, let cipherID else {
            let error = VaultCoreError.invalidInput("No cipher is currently loaded.")
            errorMessage = error.localizedDescription
            throw error
        }

        let currentRequestID = loadRequestID
        errorMessage = nil

        do {
            let secret = try await core.revealSecret(
                accountID: accountID,
                cipherID: cipherID,
                field: field
            )
            guard currentRequestID == loadRequestID else {
                return secret
            }
            revealedFields.insert(field)
            revealedValues[field] = secret
            return secret
        } catch {
            if currentRequestID == loadRequestID {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Refreshes the live TOTP snapshot for the currently loaded login cipher at `date`.
    public func refreshTOTP(at date: Date = Date()) async {
        guard let accountID,
              let cipherID,
              let cipher,
              cipher.type == .login,
              let totp = cipher.login?.totp?.trimmingCharacters(in: .whitespacesAndNewlines),
              !totp.isEmpty else {
            currentTOTP = nil
            return
        }

        let currentRequestID = loadRequestID
        do {
            let snapshot = try await core.totpCode(accountID: accountID, cipherID: cipherID, at: date)
            guard currentRequestID == loadRequestID else { return }
            currentTOTP = snapshot
        } catch {
            guard currentRequestID == loadRequestID else { return }
            currentTOTP = nil
        }
    }

    /// Best-effort audit/recency usage recording when the user copies or uses a field.
    public func recordUse(context: String = "detail") async {
        guard let accountID, let cipherID else { return }
        try? await core.recordUse(accountID: accountID, cipherID: cipherID, context: context)
    }

    /// Purges the loaded cipher, TOTP snapshot, and all revealed secrets.
    public func clear() {
        loadRequestID &+= 1
        hideAllSecrets()
        accountID = nil
        cipherID = nil
        cipher = nil
        currentTOTP = nil
        isLoading = false
        errorMessage = nil
    }
}
