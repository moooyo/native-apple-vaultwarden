import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// Unified `@MainActor @Observable` ViewModel managing both post-login account custom HTTP
/// headers (persisted in Core's private Keychain) and pre-login staged overrides (split endpoints
/// and custom HTTP headers such as Cloudflare Access service tokens).
///
/// Security: Sensitive pre-login custom header values are held privately (`@ObservationIgnored`)
/// and never exposed back into observable UI state.
@MainActor
@Observable
public final class HomelabNetworkViewModel {
    // MARK: - Post-Login Account Configuration State

    public private(set) var homelabConfig: HomelabNetworkConfig = HomelabNetworkConfig()
    public private(set) var isUpdatingHomelabConfig: Bool = false
    public var homelabConfigErrorMessage: String?

    // MARK: - Pre-Login Staged Override State

    public var identityURL: String = ""
    public var apiURL: String = ""
    public var customHeadersText: String = ""
    /// Sorted names of staged custom HTTP headers (values are stored privately and never exposed back).
    public private(set) var configuredCustomHeaderNames: [String] = []

    @ObservationIgnored private let core: (any VaultToolsServicing)?
    @ObservationIgnored private var loadGeneration: UInt64 = 0
    @ObservationIgnored private var pendingTwoFactorHomelabConfig: HomelabNetworkConfigPatch?
    @ObservationIgnored private var stagedCustomHeaders: [String: String] = [:]

    public init(core: (any VaultToolsServicing)? = nil) {
        self.core = core
    }

    // MARK: - Post-Login Account Configuration Actions

    /// Loads the redacted per-account Homelab networking configuration from Core.
    public func loadHomelabConfig(accountID: String) async {
        guard let core else { return }
        loadGeneration &+= 1
        let capturedGeneration = loadGeneration
        do {
            let loaded = try await core.homelabNetworkConfig(accountID: accountID)
            guard loadGeneration == capturedGeneration else { return }
            homelabConfig = loaded
            homelabConfigErrorMessage = nil
        } catch {
            guard loadGeneration == capturedGeneration else { return }
            homelabConfigErrorMessage = error.localizedDescription
        }
    }

    /// Validates, persists, and live-applies per-account Homelab networking overrides.
    @discardableResult
    public func updateHomelabConfig(
        accountID: String,
        patch: HomelabNetworkConfigPatch
    ) async throws -> HomelabNetworkConfig {
        guard let core else {
            throw VaultCoreError.invalidInput("Account Homelab service is unavailable.")
        }
        loadGeneration &+= 1
        let capturedGeneration = loadGeneration
        isUpdatingHomelabConfig = true
        homelabConfigErrorMessage = nil
        defer {
            if loadGeneration == capturedGeneration {
                isUpdatingHomelabConfig = false
            }
        }
        do {
            let updated = try await core.updateHomelabNetworkConfig(accountID: accountID, patch: patch)
            guard loadGeneration == capturedGeneration else { return updated }
            homelabConfig = updated
            return updated
        } catch {
            if loadGeneration == capturedGeneration {
                homelabConfigErrorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Resets the loaded post-login account configuration snapshot (e.g. when signed out).
    public func resetLoadedConfig() {
        loadGeneration &+= 1
        homelabConfig = HomelabNetworkConfig()
        homelabConfigErrorMessage = nil
        isUpdatingHomelabConfig = false
    }

    // MARK: - Pre-Login Staged Override Projections & Actions

    /// Redacted view of the staged pre-login custom header overrides safe for UI display.
    public var stagedNetworkConfig: HomelabNetworkConfig {
        let inlineHeaderNames = Self.parseCustomHeaders(customHeadersText).keys.sorted()
        let headerNames = inlineHeaderNames.isEmpty ? configuredCustomHeaderNames : inlineHeaderNames
        return HomelabNetworkConfig(customHeaderNames: headerNames)
    }

    /// `true` when any pre-login split endpoint or custom HTTP header override is staged.
    public var hasCustomNetworkConfiguration: Bool {
        !identityURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !apiURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || stagedNetworkConfig.hasCustomConfiguration
    }

    /// Applies pre-login split-endpoint and custom header overrides staged by the UI sheet.
    /// Omitted (`nil`) properties on `patch` preserve existing staged values.
    public func applyHomelabNetworkConfiguration(
        identityURL: String? = nil,
        apiURL: String? = nil,
        patch: HomelabNetworkConfigPatch
    ) {
        if let identityURL {
            self.identityURL = identityURL.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let apiURL {
            self.apiURL = apiURL.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let nextHeaders = patch.customHeaders {
            var sanitized: [String: String] = [:]
            for (rawKey, rawValue) in nextHeaders {
                let key = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
                let value = rawValue.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !key.isEmpty else { continue }
                sanitized[key] = value
            }
            self.stagedCustomHeaders = sanitized
            self.configuredCustomHeaderNames = sanitized.keys.sorted()
            self.customHeadersText = ""
            pendingTwoFactorHomelabConfig = effectiveHomelabConfigPatch(forTwoFactorContinuation: false)
        }
    }

    /// Clears all pre-login split-endpoint and custom header overrides, including staged secrets.
    public func clearHomelabNetworkConfiguration() {
        identityURL = ""
        apiURL = ""
        wipeStagedHomelabSecrets()
        pendingTwoFactorHomelabConfig = nil
    }

    /// Wipes staged pre-login header values from memory.
    public func wipeStagedHomelabSecrets() {
        customHeadersText = ""
        stagedCustomHeaders = [:]
        configuredCustomHeaderNames = []
    }

    /// Retains a captured Homelab patch across an active two-factor authentication step.
    public func retainPendingTwoFactorConfig(_ patch: HomelabNetworkConfigPatch?) {
        pendingTwoFactorHomelabConfig = patch
    }

    /// Discards any retained two-factor continuation Homelab patch.
    public func clearPendingTwoFactorConfig() {
        pendingTwoFactorHomelabConfig = nil
    }

    /// Builds the effective `HomelabNetworkConfigPatch` for an outbound pre-login network call.
    public func effectiveHomelabConfigPatch(
        forTwoFactorContinuation: Bool = false
    ) -> HomelabNetworkConfigPatch? {
        let inlineHeaders = Self.parseCustomHeaders(customHeadersText)
        let effectiveHeaders: [String: String]
        if !inlineHeaders.isEmpty {
            effectiveHeaders = inlineHeaders
        } else if !stagedCustomHeaders.isEmpty {
            effectiveHeaders = stagedCustomHeaders
        } else if forTwoFactorContinuation,
                  let retainedHeaders = pendingTwoFactorHomelabConfig?.customHeaders,
                  !retainedHeaders.isEmpty {
            effectiveHeaders = retainedHeaders
        } else {
            effectiveHeaders = [:]
        }

        guard !effectiveHeaders.isEmpty else {
            return nil
        }
        return HomelabNetworkConfigPatch(customHeaders: effectiveHeaders)
    }

    /// Resolves the effective identity URL override, falling back to `preferences` if unset.
    public func resolvedIdentityURL(fallbackPreferences: (any PreferencesStoring)? = nil) -> String? {
        let explicit = identityURL.trimmingCharacters(in: .whitespacesAndNewlines)
        if !explicit.isEmpty {
            return explicit
        }
        let configured = fallbackPreferences?.string(forKey: OpenVaultConstants.Preference.customIdentityURL)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return configured.isEmpty ? nil : configured
    }

    /// Resolves the effective API URL override, falling back to `preferences` if unset.
    public func resolvedAPIURL(fallbackPreferences: (any PreferencesStoring)? = nil) -> String? {
        let explicit = apiURL.trimmingCharacters(in: .whitespacesAndNewlines)
        if !explicit.isEmpty {
            return explicit
        }
        let configured = fallbackPreferences?.string(forKey: OpenVaultConstants.Preference.customAPIURL)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return configured.isEmpty ? nil : configured
    }

    // MARK: - Parsing & Validation Helpers

    /// Parses newline-delimited `Header-Name: Header-Value` pairs.
    public static func parseCustomHeaders(_ raw: String) -> [String: String] {
        var parsed: [String: String] = [:]
        for line in raw.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, let colon = trimmed.firstIndex(of: ":") else { continue }
            let key = String(trimmed[..<colon]).trimmingCharacters(in: .whitespacesAndNewlines)
            let value = String(trimmed[trimmed.index(after: colon)...]).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !key.isEmpty else { continue }
            parsed[key] = value
        }
        return parsed
    }

    /// Returns `true` when `raw` is empty (no override) or a valid `https://` URL with a host
    /// and without embedded credentials, query strings, or fragments.
    public static func isValidCustomEndpointURL(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return true }
        guard let components = URLComponents(string: trimmed),
              components.scheme?.lowercased() == "https",
              let host = components.host,
              !host.isEmpty,
              components.user == nil,
              components.password == nil,
              components.query == nil,
              components.fragment == nil else {
            return false
        }
        return true
    }
}
