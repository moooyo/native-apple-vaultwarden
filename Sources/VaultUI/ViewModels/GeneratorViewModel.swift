import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// Generator workspace mode.
public enum GeneratorMode: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case password
    case passphrase
    case username
}

/// Username generation strategy presented in `GeneratorViewModel`.
public enum UsernameStrategy: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case plusAddressedEmail
    case catchAllEmail
    case randomWord
}

/// Password, passphrase, and username generator ViewModel backed by `VaultGenerators`
/// with an injectable `RandomSource` for deterministic testing and encrypted core history.
@MainActor
@Observable
public final class GeneratorViewModel {
    public static let passwordLengthRange: ClosedRange<Int> = PasswordGenerator.validLengthRange.lowerBound...64
    public static let passphraseWordCountRange: ClosedRange<Int> = PassphraseGenerator.validWordCountRange
    public static let usernameRandomLengthRange: ClosedRange<Int> = UsernameGenerator.validRandomLengthRange
    public static let usernameDigitCountRange: ClosedRange<Int> = UsernameGenerator.validDigitCountRange

    public var mode: GeneratorMode = .password
    public var passwordOptions: PasswordOptions = PasswordOptions() {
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
            }
        }
    }
    public var passphraseOptions: PassphraseOptions = PassphraseOptions()

    public var usernameStrategy: UsernameStrategy = .randomWord
    public var usernameBaseEmail: String = ""
    public var usernameRandomLength: Int = 8
    public var usernameCatchAllDomain: String = ""
    public var usernameCapitalize: Bool = false
    public var usernameIncludeNumber: Bool = true
    public var usernameDigitCount: Int = 4

    public private(set) var generatedValue: String = ""
    public private(set) var entropyBits: Double = 0
    public private(set) var strengthLevel: PasswordStrengthLevel = .veryWeak
    public private(set) var history: [GeneratorHistoryItem] = []
    public private(set) var isLoadingHistory: Bool = false
    public var errorMessage: String?

    @ObservationIgnored private let historyService: (any VaultToolsServicing)?
    @ObservationIgnored private let random: any RandomSource
    @ObservationIgnored private var lastPlusTag: String?
    @ObservationIgnored private var lastCatchAllLocalPart: String?
    @ObservationIgnored private var requestID: UInt64 = 0

    public init(
        core: (any VaultToolsServicing)? = nil,
        random: any RandomSource = SystemRandomSource()
    ) {
        self.historyService = core
        self.random = random
    }

    /// Updates the rendered username live when editing the base email or catch-all domain
    /// while preserving the previously generated random suffix/local part (§5.9, §7.7).
    /// Also rewrites the latest matching history entry in place without adding duplicates.
    public func refreshUsernamePreservingRandomPart() {
        guard mode == .username else { return }
        errorMessage = nil
        let previousValue = generatedValue

        switch usernameStrategy {
        case .plusAddressedEmail:
            let trimmed = usernameBaseEmail.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let atIndex = trimmed.firstIndex(of: "@") else {
                generatedValue = ""
                return
            }
            let local = String(trimmed[..<atIndex])
            let domain = String(trimmed[trimmed.index(after: atIndex)...])
            guard !local.isEmpty, !domain.isEmpty else {
                generatedValue = ""
                return
            }
            if let tag = lastPlusTag, !tag.isEmpty {
                generatedValue = "\(local)+\(tag)@\(domain)"
            } else if domain.contains(".") {
                _ = generate()
            } else {
                generatedValue = "\(local)@\(domain)"
            }

        case .catchAllEmail:
            let domain = usernameCatchAllDomain
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .trimmingCharacters(in: CharacterSet(charactersIn: "@"))
            guard !domain.isEmpty else {
                generatedValue = ""
                return
            }
            if let local = lastCatchAllLocalPart, !local.isEmpty {
                generatedValue = "\(local)@\(domain)"
            } else if domain.contains(".") {
                _ = generate()
            } else {
                generatedValue = ""
            }

        case .randomWord:
            break
        }

        if !generatedValue.isEmpty,
           !previousValue.isEmpty,
           generatedValue != previousValue,
           let first = history.first,
           first.value == previousValue {
            history[0] = GeneratorHistoryItem(
                id: first.id,
                value: generatedValue,
                createdAt: first.createdAt
            )
        }
    }

    /// Generates a password using the current `passwordOptions` without mutating `mode` or
    /// overwriting the currently displayed `generatedValue` (for quick-generate commands).
    public func generatePasswordWithoutMutatingMode() -> String {
        (try? PasswordGenerator.generate(options: passwordOptions, random: random)) ?? ""
    }

    /// Generates a new value for the active `mode` and updates live `entropyBits` and `strengthLevel`.
    @discardableResult
    public func generate() -> String {
        errorMessage = nil

        do {
            switch mode {
            case .password:
                let value = try PasswordGenerator.generate(options: passwordOptions, random: random)
                generatedValue = value
                let bits = PasswordGenerator.entropyBits(for: value)
                entropyBits = bits
                strengthLevel = PasswordGenerator.strengthLevel(forEntropyBits: bits)
                return value

            case .passphrase:
                let value = try PassphraseGenerator.generate(options: passphraseOptions, random: random)
                generatedValue = value
                let bits = (try? PassphraseGenerator.entropyBits(for: passphraseOptions))
                    ?? PasswordGenerator.entropyBits(for: value)
                entropyBits = bits
                strengthLevel = PasswordGenerator.strengthLevel(forEntropyBits: bits)
                return value

            case .username:
                // Gracefully avoid throwing raw enum errors before the user enters a base email/domain.
                if usernameStrategy == .plusAddressedEmail,
                   usernameBaseEmail.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    generatedValue = ""
                    entropyBits = 0
                    strengthLevel = .veryWeak
                    return ""
                }
                if usernameStrategy == .catchAllEmail,
                   usernameCatchAllDomain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    generatedValue = ""
                    entropyBits = 0
                    strengthLevel = .veryWeak
                    return ""
                }
                let usernameMode = buildUsernameMode()
                let value = try UsernameGenerator.generate(usernameMode, random: random)
                generatedValue = value
                entropyBits = 0
                strengthLevel = .veryWeak
                captureUsernameRandomPart(from: value)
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
            if let plus = value.firstIndex(of: "+"),
               let at = value.firstIndex(of: "@"),
               plus < at {
                lastPlusTag = String(value[value.index(after: plus)..<at])
            }
        case .catchAllEmail:
            if let at = value.firstIndex(of: "@") {
                lastCatchAllLocalPart = String(value[..<at])
            }
        case .randomWord:
            break
        }
    }

    /// Loads encrypted generator history for `accountID`.
    public func loadHistory(accountID: String) async {
        guard let historyService else { return }
        requestID &+= 1
        let currentRequestID = requestID
        isLoadingHistory = true
        errorMessage = nil
        do {
            let loaded = try await historyService.generatorHistory(accountID: accountID)
            guard currentRequestID == requestID else { return }
            history = loaded
            isLoadingHistory = false
        } catch {
            guard currentRequestID == requestID else { return }
            isLoadingHistory = false
            errorMessage = error.localizedDescription
        }
    }

    /// Persists the current `generatedValue` (when non-empty) into encrypted generator history.
    public func recordCurrentSecret(accountID: String) async {
        guard !generatedValue.isEmpty else { return }
        await recordSecret(generatedValue, accountID: accountID)
    }

    /// Persists `value` into encrypted generator history and refreshes `history`.
    public func recordSecret(_ value: String, accountID: String) async {
        guard let historyService, !value.isEmpty else { return }
        requestID &+= 1
        let currentRequestID = requestID
        errorMessage = nil
        do {
            try await historyService.recordGeneratedSecret(accountID: accountID, value: value)
            guard currentRequestID == requestID else { return }
            let loaded = try await historyService.generatorHistory(accountID: accountID)
            guard currentRequestID == requestID else { return }
            history = loaded
        } catch {
            guard currentRequestID == requestID else { return }
            errorMessage = error.localizedDescription
        }
    }

    /// Clears all persisted generator history entries for `accountID`.
    public func clearHistory(accountID: String) async {
        requestID &+= 1
        let currentRequestID = requestID
        guard let historyService else {
            history = []
            return
        }
        errorMessage = nil
        do {
            try await historyService.clearGeneratorHistory(accountID: accountID)
            guard currentRequestID == requestID else { return }
            history = []
        } catch {
            guard currentRequestID == requestID else { return }
            errorMessage = error.localizedDescription
        }
    }

    /// Clears transient generated output, username inputs, and cached history (e.g. on vault lock/account switch).
    public func clear() {
        requestID &+= 1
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

    // MARK: - Private Helpers

    private func buildUsernameMode() -> UsernameMode {
        switch usernameStrategy {
        case .plusAddressedEmail:
            return .plusAddressedEmail(
                baseEmail: usernameBaseEmail,
                randomLength: usernameRandomLength
            )
        case .catchAllEmail:
            return .catchAllEmail(
                domain: usernameCatchAllDomain,
                capitalize: usernameCapitalize,
                includeNumber: usernameIncludeNumber
            )
        case .randomWord:
            return .randomWord(
                capitalize: usernameCapitalize,
                includeNumber: usernameIncludeNumber,
                digitCount: usernameDigitCount
            )
        }
    }
}
