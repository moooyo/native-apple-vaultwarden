import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// Unified `@MainActor @Observable` ViewModel managing both post-login account Homelab
/// networking overrides (persisted in Core) and pre-login staged overrides (split endpoints,
/// SPKI pins, custom Root CAs, custom HTTP headers, and mTLS PKCS#12 certificates).
///
/// Security: Sensitive pre-login custom header values, PKCS#12 bytes, and passphrases are held
/// privately (`@ObservationIgnored`) and never exposed back into observable UI state.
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
    public var pinnedSPKISHA256Text: String = ""
    public var customRootCADER: [Data] = []
    public var customHeadersText: String = ""
    /// Sorted names of staged custom HTTP headers (values are stored privately and never exposed back).
    public private(set) var configuredCustomHeaderNames: [String] = []
    /// `true` when an mTLS PKCS#12 client certificate has been staged for first login.
    public private(set) var hasClientCertificate: Bool = false

    @ObservationIgnored private let core: (any VaultToolsServicing)?
    @ObservationIgnored private var loadGeneration: UInt64 = 0
    @ObservationIgnored private var pendingTwoFactorHomelabConfig: HomelabNetworkConfigPatch?
    @ObservationIgnored private var stagedCustomHeaders: [String: String] = [:]
    @ObservationIgnored private var stagedClientCertificatePKCS12: Data?
    @ObservationIgnored private var stagedClientCertificatePassword: String?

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

    /// Redacted view of the staged pre-login Homelab networking overrides safe for UI display.
    public var stagedNetworkConfig: HomelabNetworkConfig {
        let pins = Self.parseSPKIPins(pinnedSPKISHA256Text)
        let inlineHeaderNames = Self.parseCustomHeaders(customHeadersText).keys.sorted()
        let headerNames = inlineHeaderNames.isEmpty ? configuredCustomHeaderNames : inlineHeaderNames
        return HomelabNetworkConfig(
            pinnedSPKISHA256: pins,
            customRootCADER: customRootCADER,
            customHeaderNames: headerNames,
            hasClientCertificate: hasClientCertificate
        )
    }

    /// `true` when any pre-login split endpoint or Homelab TLS/header/mTLS override is staged.
    public var hasCustomNetworkConfiguration: Bool {
        !identityURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !apiURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || stagedNetworkConfig.hasCustomConfiguration
    }

    /// Applies pre-login split-endpoint and Homelab networking overrides staged by the UI sheet.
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
        if let nextPins = patch.pinnedSPKISHA256 {
            let cleaned = nextPins
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            self.pinnedSPKISHA256Text = cleaned.joined(separator: "\n")
        }
        if let nextCAs = patch.customRootCADER {
            self.customRootCADER = nextCAs.filter { !$0.isEmpty }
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
        }
        if let nextP12 = patch.clientCertificatePKCS12 {
            if let data = nextP12, !data.isEmpty {
                self.stagedClientCertificatePKCS12 = data
                self.hasClientCertificate = true
            } else {
                self.stagedClientCertificatePKCS12 = nil
                self.stagedClientCertificatePassword = nil
                self.hasClientCertificate = false
            }
        }
        if let nextP12Password = patch.clientCertificatePassword {
            if self.stagedClientCertificatePKCS12 != nil {
                self.stagedClientCertificatePassword = nextP12Password.flatMap { $0.isEmpty ? nil : $0 }
            } else {
                self.stagedClientCertificatePassword = nil
            }
        }
        if patch.customHeaders != nil
            || patch.clientCertificatePKCS12 != nil
            || patch.clientCertificatePassword != nil {
            pendingTwoFactorHomelabConfig = effectiveHomelabConfigPatch(forTwoFactorContinuation: false)
        }
    }

    /// Clears all pre-login split-endpoint and Homelab networking overrides, including staged secrets.
    public func clearHomelabNetworkConfiguration() {
        identityURL = ""
        apiURL = ""
        pinnedSPKISHA256Text = ""
        customRootCADER = []
        wipeStagedHomelabSecrets()
        pendingTwoFactorHomelabConfig = nil
    }

    /// Wipes staged pre-login header values and mTLS PKCS#12 credentials from memory.
    public func wipeStagedHomelabSecrets() {
        customHeadersText = ""
        stagedCustomHeaders = [:]
        configuredCustomHeaderNames = []
        stagedClientCertificatePKCS12 = nil
        stagedClientCertificatePassword = nil
        hasClientCertificate = false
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
        let pins = Self.parseSPKIPins(pinnedSPKISHA256Text)
        let rootCAs = customRootCADER.filter { !$0.isEmpty }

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

        let effectiveClientCert: Data??
        let effectiveClientCertPassword: String??
        if let p12 = stagedClientCertificatePKCS12, !p12.isEmpty {
            effectiveClientCert = .some(p12)
            effectiveClientCertPassword = .some(stagedClientCertificatePassword)
        } else if forTwoFactorContinuation,
                  let retainedP12 = pendingTwoFactorHomelabConfig?.clientCertificatePKCS12 {
            effectiveClientCert = retainedP12
            effectiveClientCertPassword = pendingTwoFactorHomelabConfig?.clientCertificatePassword
        } else {
            effectiveClientCert = nil
            effectiveClientCertPassword = nil
        }

        let hasClientCert: Bool
        if case .some(.some) = effectiveClientCert {
            hasClientCert = true
        } else {
            hasClientCert = false
        }

        guard !pins.isEmpty
            || !rootCAs.isEmpty
            || !effectiveHeaders.isEmpty
            || hasClientCert else {
            return nil
        }
        return HomelabNetworkConfigPatch(
            pinnedSPKISHA256: pins.isEmpty ? nil : pins,
            customRootCADER: rootCAs.isEmpty ? nil : rootCAs,
            customHeaders: effectiveHeaders.isEmpty ? nil : effectiveHeaders,
            clientCertificatePKCS12: effectiveClientCert,
            clientCertificatePassword: effectiveClientCertPassword
        )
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

    /// Parses newline- or comma-delimited SPKI SHA-256 certificate pins.
    public static func parseSPKIPins(_ raw: String) -> [String] {
        raw
            .components(separatedBy: CharacterSet.newlines.union(CharacterSet(charactersIn: ",")))
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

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
