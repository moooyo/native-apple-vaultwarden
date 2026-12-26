import Foundation
import Observation
import VaultBase
import VaultCore

public enum GeneratorMode: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case password
    case passphrase
    case username
}

public enum UsernameAliasMode: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case plusAddress
    case catchAll
}

@MainActor
@Observable
public final class GeneratorViewModel {
    public static let passphraseWordCountRange: ClosedRange<Int> = PassphraseGenerator.validWordCountRange

    public var mode: GeneratorMode = .password {
        didSet { if !suppressAutoRegenerate, mode != oldValue { _ = generate() } }
    }
    public var passwordOptions: PasswordOptions = PasswordOptions(length: 20) {
        didSet {
            var clamped = passwordOptions
            let length = max(0, clamped.length)
            if clamped.includeDigits {
                clamped.minDigits = min(max(0, clamped.minDigits), length)
            }
            if clamped.includeSymbols {
                let usedByDigits = clamped.includeDigits ? clamped.minDigits : 0
                clamped.minSymbols = min(max(0, clamped.minSymbols), max(0, length - usedByDigits))
            }
            if clamped != passwordOptions {
                let wasSuppressed = suppressAutoRegenerate
                if clamped == oldValue {
                    suppressAutoRegenerate = true
                }
                passwordOptions = clamped
                suppressAutoRegenerate = wasSuppressed
                return
            }
            if !suppressAutoRegenerate, passwordOptions != oldValue, mode == .password { _ = generate() }
        }
    }
    public var passphraseOptions: PassphraseOptions = PassphraseOptions() {
        didSet { if !suppressAutoRegenerate, passphraseOptions != oldValue, mode == .passphrase { _ = generate() } }
    }

    public var aliasMode: UsernameAliasMode = .plusAddress {
        didSet { if !suppressAutoRegenerate, aliasMode != oldValue, mode == .username { refreshAliasPreservingSuffix() } }
    }
    public var aliasBaseName: String = "" {
        didSet {
            let sanitized = Self.sanitizeBaseName(aliasBaseName)
            if sanitized != aliasBaseName {
                let wasSuppressed = suppressAutoRegenerate
                if sanitized == oldValue { suppressAutoRegenerate = true }
                aliasBaseName = sanitized
                suppressAutoRegenerate = wasSuppressed
                return
            }
            if !suppressAutoRegenerate, aliasBaseName != oldValue, mode == .username { refreshAliasPreservingSuffix() }
        }
    }
    public var aliasDomain: String = "" {
        didSet { if !suppressAutoRegenerate, aliasDomain != oldValue, mode == .username { refreshAliasPreservingSuffix() } }
    }
    public var aliasSuffixLength: Int = 4 {
        didSet {
            let clamped = min(max(aliasSuffixLength, 2), 12)
            if clamped != aliasSuffixLength {
                let wasSuppressed = suppressAutoRegenerate
                if clamped == oldValue {
                    suppressAutoRegenerate = true
                }
                aliasSuffixLength = clamped
                suppressAutoRegenerate = wasSuppressed
                return
            }
            if !suppressAutoRegenerate, aliasSuffixLength != oldValue, mode == .username { _ = generate() }
        }
    }

    public private(set) var generatedValue: String = ""
    public private(set) var entropyBits: Double = 0
    public private(set) var strengthLevel: PasswordStrengthLevel = .veryWeak
    public private(set) var history: [GeneratorHistoryItem] = []
    public private(set) var isLoadingHistory: Bool = false
    public var errorMessage: String?

    @ObservationIgnored private let engine: VaultEngine?
    @ObservationIgnored private var lastAliasSuffix: String?
    @ObservationIgnored private var suppressAutoRegenerate = false
    @ObservationIgnored private var historyGeneration: UInt64 = 0

    public init(engine: VaultEngine? = nil, defaultEmail: String? = nil) {
        self.engine = engine
        if let defaultEmail, let at = defaultEmail.firstIndex(of: "@") {
            let local = String(defaultEmail[..<at]).trimmingCharacters(in: .whitespacesAndNewlines)
            let domain = String(defaultEmail[defaultEmail.index(after: at)...]).trimmingCharacters(in: .whitespacesAndNewlines)
            if !local.isEmpty { self.aliasBaseName = local }
            if !domain.isEmpty { self.aliasDomain = domain }
        }
    }

    public func configureDefaultAlias(fromEmail email: String?) {
        guard aliasBaseName.isEmpty, aliasDomain.isEmpty, let email, let at = email.firstIndex(of: "@") else { return }
        suppressAutoRegenerate = true
        aliasBaseName = String(email[..<at]).trimmingCharacters(in: .whitespacesAndNewlines)
        aliasDomain = String(email[email.index(after: at)...]).trimmingCharacters(in: .whitespacesAndNewlines)
        suppressAutoRegenerate = false
        if mode == .username { refreshAliasPreservingSuffix() }
    }

    public func refreshAliasPreservingSuffix() {
        guard mode == .username else { return }
        errorMessage = nil
        let suffix = lastAliasSuffix ?? randomAliasSuffix(length: aliasSuffixLength)
        lastAliasSuffix = suffix
        generatedValue = formatAlias(suffix: suffix)
    }

    private static func sanitizeBaseName(_ raw: String) -> String {
        let trimmed = raw.filter { !$0.isWhitespace }
        if let at = trimmed.firstIndex(of: "@") {
            return String(trimmed[..<at])
        }
        return trimmed
    }

    private func formatAlias(suffix: String) -> String {
        let base = Self.sanitizeBaseName(aliasBaseName).lowercased()
        let domain = aliasDomain
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "@"))
            .filter { !$0.isWhitespace }
            .lowercased()
        let effectiveDomain = domain.isEmpty ? "example.com" : domain
        switch aliasMode {
        case .plusAddress:
            let effectiveBase = base.isEmpty ? "user" : base
            return "\(effectiveBase)+\(suffix)@\(effectiveDomain)"
        case .catchAll:
            let local = base.isEmpty ? suffix : "\(base)-\(suffix)"
            return "\(local)@\(effectiveDomain)"
        }
    }

    private func randomAliasSuffix(length: Int) -> String {
        let alphabet = Array("abcdefghjkmnpqrstuvwxyz23456789")
        let count = max(2, min(12, length))
        var rng = SystemRandomNumberGenerator()
        return String((0..<count).map { _ in alphabet[Int.random(in: 0..<alphabet.count, using: &rng)] })
    }

    @discardableResult
    public func generate() -> String {
        errorMessage = nil
        do {
            switch mode {
            case .password:
                let value = try PasswordGenerator.generate(options: passwordOptions)
                generatedValue = value
                let bits = PasswordGenerator.entropyBits(for: value)
                entropyBits = bits
                strengthLevel = PasswordGenerator.strengthLevel(forEntropyBits: bits)
                return value

            case .passphrase:
                let value = try PassphraseGenerator.generate(options: passphraseOptions)
                generatedValue = value
                let bits = (try? PassphraseGenerator.entropyBits(for: passphraseOptions))
                    ?? PasswordGenerator.entropyBits(for: value)
                entropyBits = bits
                strengthLevel = PasswordGenerator.strengthLevel(forEntropyBits: bits)
                return value

            case .username:
                let suffix = randomAliasSuffix(length: aliasSuffixLength)
                lastAliasSuffix = suffix
                let value = formatAlias(suffix: suffix)
                generatedValue = value
                entropyBits = 0
                strengthLevel = .veryWeak
                return value
            }
        } catch {
            generatedValue = ""
            entropyBits = 0
            strengthLevel = .veryWeak
            errorMessage = error.localizedDescription
            return ""
        }
    }

    public func loadHistory() async {
        guard let engine else { return }
        historyGeneration &+= 1
        let startGeneration = historyGeneration
        isLoadingHistory = true
        errorMessage = nil
        do {
            let loaded = try await engine.generatorHistory()
            guard historyGeneration == startGeneration else { return }
            history = loaded
        } catch {
            guard historyGeneration == startGeneration else { return }
            errorMessage = error.localizedDescription
        }
        if historyGeneration == startGeneration {
            isLoadingHistory = false
        }
    }

    public func recordCurrentSecret() async {
        guard !generatedValue.isEmpty else { return }
        await recordSecret(generatedValue)
    }

    public func recordSecret(_ value: String, mode overrideMode: GeneratorMode? = nil) async {
        guard let engine, !value.isEmpty else { return }
        historyGeneration &+= 1
        let startGeneration = historyGeneration
        errorMessage = nil
        do {
            let updated = try await engine.recordGeneratedPassword(value, mode: (overrideMode ?? mode).rawValue)
            guard historyGeneration == startGeneration else { return }
            history = updated
        } catch {
            guard historyGeneration == startGeneration else { return }
            errorMessage = error.localizedDescription
        }
    }

    public func clearHistory() async {
        historyGeneration &+= 1
        let startGeneration = historyGeneration
        guard let engine else { history = []; return }
        errorMessage = nil
        do {
            try await engine.clearGeneratorHistory()
            guard historyGeneration == startGeneration else { return }
            history = []
        } catch {
            guard historyGeneration == startGeneration else { return }
            errorMessage = error.localizedDescription
        }
    }

    /// Clears transient generated output and cached history on tab switch or backgrounding while
    /// preserving the user's configured alias prefix/domain preferences while unlocked.
    public func clearTransientSecrets() {
        historyGeneration &+= 1
        suppressAutoRegenerate = true
        defer { suppressAutoRegenerate = false }
        generatedValue = ""
        entropyBits = 0
        strengthLevel = .veryWeak
        history = []
        isLoadingHistory = false
        errorMessage = nil
        lastAliasSuffix = nil
    }

    public func clear() {
        historyGeneration &+= 1
        suppressAutoRegenerate = true
        defer { suppressAutoRegenerate = false }
        aliasBaseName = ""
        aliasDomain = ""
        generatedValue = ""
        entropyBits = 0
        strengthLevel = .veryWeak
        history = []
        isLoadingHistory = false
        errorMessage = nil
        lastAliasSuffix = nil
    }
}
