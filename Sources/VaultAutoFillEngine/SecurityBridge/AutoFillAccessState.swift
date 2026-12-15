import Foundation
import VaultPrimitives

/// Access policy controlling whether AutoFill requires an unlocked host app session
/// or allows independent biometric unlock while the host app is locked or suspended.
public enum AutoFillAccessMode: String, Codable, Sendable, Equatable, Hashable {
    case activeAppSession
    case independentBiometric
}

/// Active single-account AutoFill state stored in the shared Data Protection Keychain.
public struct AutoFillAccessState: Codable, Sendable, Equatable {
    public let accountID: String
    public let mode: AutoFillAccessMode
    public let hostUnlocked: Bool
    public let updatedAt: Date

    public init(
        accountID: String,
        mode: AutoFillAccessMode,
        hostUnlocked: Bool,
        updatedAt: Date = Date()
    ) {
        self.accountID = accountID
        self.mode = mode
        self.hostUnlocked = hostUnlocked
        self.updatedAt = updatedAt
    }

    public var isFillingAllowed: Bool {
        mode == .independentBiometric || hostUnlocked
    }
}

/// Lightweight shared-Keychain store tracking the single active AutoFill account and
/// whether host-session unlock is currently active.
public actor AutoFillAccessStateStore {
    public static let stateKey = "ov.af.active-account"

    private let keychain: KeychainBridge
    private let now: @Sendable () -> Date

    public init(
        keychain: KeychainBridge,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.keychain = keychain
        self.now = now
    }

    /// Publishes or updates the active account's AutoFill state.
    @discardableResult
    public func publish(
        accountID: String,
        mode: AutoFillAccessMode,
        hostUnlocked: Bool = true
    ) async throws -> AutoFillAccessState {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let state = AutoFillAccessState(
            accountID: accountID,
            mode: mode,
            hostUnlocked: hostUnlocked,
            updatedAt: now()
        )
        let data = try JSONEncoder().encode(state)
        try await keychain.setSecret(data, account: Self.stateKey, biometryGated: false)
        return state
    }

    /// Marks the host app as locked for `accountID` (no-op if another account is active).
    /// When `mode == .independentBiometric`, AutoFill continues working via Face ID / Touch ID.
    public func markHostLocked(accountID: String) async {
        guard !accountID.isEmpty,
              let current = try? await currentState(),
              current.accountID == accountID else {
            return
        }
        let updated = AutoFillAccessState(
            accountID: current.accountID,
            mode: current.mode,
            hostUnlocked: false,
            updatedAt: now()
        )
        if let data = try? JSONEncoder().encode(updated) {
            try? await keychain.setSecret(data, account: Self.stateKey, biometryGated: false)
        }
    }

    /// Marks the host app as locked for whichever account is currently active.
    public func markHostLocked() async {
        guard let current = try? await currentState() else { return }
        await markHostLocked(accountID: current.accountID)
    }

    /// Removes the stored AutoFill state if it belongs to `accountID` (or unconditionally when `nil`).
    public func clear(accountID: String? = nil) async {
        if let accountID {
            guard !accountID.isEmpty,
                  let current = try? await currentState(),
                  current.accountID == accountID else {
                return
            }
        }
        try? await keychain.removeSecret(account: Self.stateKey)
    }

    /// Returns the stored AutoFill state, or `nil` if no account is currently configured.
    public func currentState() async throws -> AutoFillAccessState? {
        let raw: Data?
        do {
            raw = try await keychain.getSecret(account: Self.stateKey)
        } catch SecurityBridgeError.notFound {
            return nil
        }
        guard let raw else { return nil }
        guard let decoded = try? JSONDecoder().decode(AutoFillAccessState.self, from: raw),
              !decoded.accountID.isEmpty else {
            return nil
        }
        return decoded
    }

    /// Validates that AutoFill is currently permitted for `expectedAccountID` (or the active account
    /// when `nil`), throwing `SecurityBridgeError.authenticationFailed` when locked or mismatched.
    public func requireFillAuthorized(expectedAccountID: String? = nil) async throws -> AutoFillAccessState {
        guard let state = try await currentState() else {
            throw SecurityBridgeError.authenticationFailed
        }
        if let expectedAccountID, state.accountID != expectedAccountID {
            throw SecurityBridgeError.authenticationFailed
        }
        guard state.isFillingAllowed else {
            throw SecurityBridgeError.authenticationFailed
        }
        return state
    }
}
