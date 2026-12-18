import Foundation
import Observation
import VaultBase
import VaultCore

public enum GeneratorMode: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case password
    case passphrase
    case username
}

public enum UsernameStrategy: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case plusAddressedEmail
    case catchAllEmail
    case randomWord
}

@MainActor
@Observable
public final class GeneratorViewModel {
    public static let passwordLengthRange: ClosedRange<Int> = PasswordGenerator.validLengthRange.lowerBound...64
    public static let passphraseWordCountRange: ClosedRange<Int> = PassphraseGenerator.validWordCountRange
    public static let usernameRandomLengthRange: ClosedRange<Int> = UsernameGenerator.validRandomLengthRange
    public static let usernameDigitCountRange: ClosedRange<Int> = UsernameGenerator.validDigitCountRange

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
                passwordOptions = clamped
                return
            }
            if !suppressAutoRegenerate, passwordOptions != oldValue, mode == .password { _ = generate() }
        }
    }
    public var passphraseOptions: PassphraseOptions = PassphraseOptions() {
        didSet { if !suppressAutoRegenerate, passphraseOptions != oldValue, mode == .passphrase { _ = generate() } }
    }

    public var usernameStrategy: UsernameStrategy = .plusAddressedEmail {
        didSet { if !suppressAutoRegenerate, usernameStrategy != oldValue, mode == .username { _ = generate() } }
    }
    public var aliasBaseName: String = "" {
        didSet { if !suppressAutoRegenerate, aliasBaseName != oldValue, mode == .username { refreshAliasPreservingSuffix() } }
    }
    public var aliasDomain: String = "" {
        didSet { if !suppressAutoRegenerate, aliasDomain != oldValue, mode == .username { refreshAliasPreservingSuffix() } }
    }
    public var aliasSuffixLength: Int = 4 {
        didSet {
            let clamped = min(max(aliasSuffixLength, 2), 12)
            if clamped != aliasSuffixLength { aliasSuffixLength = clamped; return }
            if !suppressAutoRegenerate, aliasSuffixLength != oldValue, mode == .username { _ = generate() }
        }
    }
    public var usernameBaseEmail: String = "" {
        didSet { if !suppressAutoRegenerate, usernameBaseEmail != oldValue, mode == .username { refreshUsernamePreservingRandomPart() } }
    }
    public var usernameRandomLength: Int = 8 {
        didSet { if !suppressAutoRegenerate, usernameRandomLength != oldValue, mode == .username { _ = generate() } }
    }
    public var usernameCatchAllDomain: String = "" {
        didSet { if !suppressAutoRegenerate, usernameCatchAllDomain != oldValue, mode == .username { refreshUsernamePreservingRandomPart() } }
    }
    public var usernameCapitalize: Bool = false {
        didSet { if !suppressAutoRegenerate, usernameCapitalize != oldValue, mode == .username { _ = generate() } }
    }
    public var usernameIncludeNumber: Bool = true {
        didSet { if !suppressAutoRegenerate, usernameIncludeNumber != oldValue, mode == .username { _ = generate() } }
    }
    public var usernameDigitCount: Int = 4 {
        didSet { if !suppressAutoRegenerate, usernameDigitCount != oldValue, mode == .username { _ = generate() } }
    }

    public private(set) var generatedValue: String = ""
    public private(set) var entropyBits: Double = 0
    public private(set) var strengthLevel: PasswordStrengthLevel = .veryWeak
    public private(set) var history: [GeneratorHistoryItem] = []
    public private(set) var isLoadingHistory: Bool = false
    public var errorMessage: String?

    @ObservationIgnored private let engine: VaultEngine?
    @ObservationIgnored private var lastAliasSuffix: String?
    @ObservationIgnored private var lastPlusTag: String?
    @ObservationIgnored private var lastCatchAllLocalPart: String?
    @ObservationIgnored private var suppressAutoRegenerate = false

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
        let previousValue = generatedValue
        let suffix = lastAliasSuffix ?? randomAliasSuffix(length: aliasSuffixLength)
        lastAliasSuffix = suffix
        generatedValue = formatAlias(suffix: suffix)
        if !generatedValue.isEmpty, !previousValue.isEmpty, generatedValue != previousValue,
           let first = history.first, first.value == previousValue {
            history[0] = GeneratorHistoryItem(id: first.id, value: generatedValue, createdAt: first.createdAt, mode: first.mode)
        }
    }

    private func formatAlias(suffix: String) -> String {
        let base = aliasBaseName
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .filter { !$0.isWhitespace }
            .lowercased()
        let domain = aliasDomain
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "@"))
            .lowercased()
        let effectiveBase = base.isEmpty ? "user" : base
        let effectiveDomain = domain.isEmpty ? "example.com" : domain
        return "\(effectiveBase).\(suffix)@\(effectiveDomain)"
    }

    private func randomAliasSuffix(length: Int) -> String {
        let alphabet = Array("abcdefghjkmnpqrstuvwxyz23456789")
        let count = max(2, min(12, length))
        let bytes = (try? SecureRandom.bytes(count)) ?? Data((0..<count).map { _ in UInt8.random(in: 0...255) })
        return String(bytes.map { alphabet[Int($0) % alphabet.count] })
    }

    public func refreshUsernamePreservingRandomPart() {
        guard mode == .username else { return }
        errorMessage = nil
        let previousValue = generatedValue

        switch usernameStrategy {
        case .plusAddressedEmail:
            let trimmed = usernameBaseEmail.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let atIndex = trimmed.firstIndex(of: "@") else { generatedValue = ""; return }
            let local = String(trimmed[..<atIndex])
            let domain = String(trimmed[trimmed.index(after: atIndex)...])
            guard !local.isEmpty, !domain.isEmpty else { generatedValue = ""; return }
            if let tag = lastPlusTag, !tag.isEmpty { generatedValue = "\(local)+\(tag)@\(domain)" }
            else if domain.contains(".") { _ = generate() }
            else { generatedValue = "\(local)@\(domain)" }

        case .catchAllEmail:
            let domain = usernameCatchAllDomain
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .trimmingCharacters(in: CharacterSet(charactersIn: "@"))
            guard !domain.isEmpty else { generatedValue = ""; return }
            if let local = lastCatchAllLocalPart, !local.isEmpty { generatedValue = "\(local)@\(domain)" }
            else if domain.contains(".") { _ = generate() }
            else { generatedValue = "" }

        case .randomWord:
            break
        }

        if !generatedValue.isEmpty, !previousValue.isEmpty, generatedValue != previousValue,
           let first = history.first, first.value == previousValue {
            history[0] = GeneratorHistoryItem(id: first.id, value: generatedValue, createdAt: first.createdAt)
        }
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

    private func captureUsernameRandomPart(from value: String) {
        switch usernameStrategy {
        case .plusAddressedEmail:
            if let plus = value.firstIndex(of: "+"), let at = value.firstIndex(of: "@"), plus < at {
                lastPlusTag = String(value[value.index(after: plus)..<at])
            }
        case .catchAllEmail:
            if let at = value.firstIndex(of: "@") { lastCatchAllLocalPart = String(value[..<at]) }
        case .randomWord:
            break
        }
    }

    public func loadHistory() async {
        guard let engine else { return }
        isLoadingHistory = true
        errorMessage = nil
        do { history = try await engine.generatorHistory() }
        catch { errorMessage = error.localizedDescription }
        isLoadingHistory = false
    }

    public func recordCurrentSecret() async {
        guard !generatedValue.isEmpty else { return }
        await recordSecret(generatedValue)
    }

    public func recordSecret(_ value: String, mode overrideMode: GeneratorMode? = nil) async {
        guard let engine, !value.isEmpty else { return }
        errorMessage = nil
        do { history = try await engine.recordGeneratedPassword(value, mode: (overrideMode ?? mode).rawValue) }
        catch { errorMessage = error.localizedDescription }
    }

    public func clearHistory() async {
        guard let engine else { history = []; return }
        errorMessage = nil
        do {
            try await engine.clearGeneratorHistory()
            history = []
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func clear() {
        suppressAutoRegenerate = true
        defer { suppressAutoRegenerate = false }
        generatedValue = ""
        entropyBits = 0
        strengthLevel = .veryWeak
        history = []
        isLoadingHistory = false
        errorMessage = nil
        usernameBaseEmail = ""
        usernameCatchAllDomain = ""
        lastPlusTag = nil
        lastCatchAllLocalPart = nil
    }

    private func buildUsernameMode() -> UsernameMode {
        switch usernameStrategy {
        case .plusAddressedEmail:
            return .plusAddressedEmail(baseEmail: usernameBaseEmail, randomLength: usernameRandomLength)
        case .catchAllEmail:
            return .catchAllEmail(domain: usernameCatchAllDomain, capitalize: usernameCapitalize, includeNumber: usernameIncludeNumber)
        case .randomWord:
            return .randomWord(capitalize: usernameCapitalize, includeNumber: usernameIncludeNumber, digitCount: usernameDigitCount)
        }
    }
}
