import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
    public nonisolated func healthReport(accountID: String) async throws -> VaultHealthReport {
        try await accountEngine(for: accountID).run { _ in
            try await self.requireUnlocked(accountID: accountID)
            do {
                return try await VaultHealthAnalyzer.analyze(
                    accountID: accountID,
                    database: self.database,
                    keyring: self.keyring
                )
            } catch {
                throw VaultCoreError.map(error)
            }
        }
    }

    /// Runs an opt-in Have I Been Pwned k-anonymity password breach check across all active,
    /// readable, non-reprompted login ciphers in `accountID`.
    ///
    /// Decrypts only `login.password` into a short-lived wipeable byte buffer, computes its
    /// `(5-char prefix, 35-char suffix)` SHA-1 split, immediately zeroes the plaintext bytes
    /// before moving on, and deduplicates network queries by 5-char prefix.
    public func checkVaultBreaches(accountID: String) async throws -> VaultBreachReport {
        try await requireUnlocked(accountID: accountID)

        let rows: [CipherRow]
        do {
            rows = try await database.ciphers(accountID: accountID, scope: .active)
        } catch {
            throw VaultCoreError.map(error)
        }

        struct CandidateItem: Sendable {
            let cipherID: String
            let cipherName: String
            let username: String?
            let fullSHA1: String
        }

        var scannedLoginCount = 0
        var skippedCount = 0
        var candidates: [CandidateItem] = []
        var suffixesByPrefix: [String: Set<String>] = [:]
        var uniqueFullHashes = Set<String>()

        for row in rows where row.type == CipherType.login.rawValue {
            try Task.checkCancellation()
            try await requireUnlocked(accountID: accountID)

            // Match VaultHealthAnalyzer: never act as an unauthenticated password oracle for
            // viewPassword-restricted or master-password-reprompted items.
            guard row.viewPassword && row.reprompt == 0 else {
                skippedCount += 1
                continue
            }

            guard let rawBlob = row.encBlob,
                  let payload = try? CipherPayload.decode(from: rawBlob),
                  let login = payload.login,
                  let encPassword = login.password else {
                continue
            }

            let organizationID = row.organizationID
            let itemKey: SymmetricCryptoKey?
            if let rawCipherKey = row.encCipherKey, !rawCipherKey.isEmpty {
                do {
                    let encKey = try EncString(parsing: rawCipherKey)
                    itemKey = try await keyring.unwrapCipherKey(
                        encKey,
                        accountID: accountID,
                        organizationID: organizationID
                    )
                } catch VaultKeyringError.locked {
                    throw VaultCoreError.locked
                } catch {
                    skippedCount += 1
                    continue
                }
            } else {
                itemKey = nil
            }
            defer { itemKey?.erase() }

            var passwordBytes: Data
            do {
                passwordBytes = try await keyring.decrypt(
                    encPassword,
                    accountID: accountID,
                    organizationID: organizationID,
                    cipherKey: itemKey
                )
            } catch VaultKeyringError.locked {
                throw VaultCoreError.locked
            } catch {
                skippedCount += 1
                continue
            }

            let prefixAndSuffix: (prefix: String, suffix: String)? = {
                defer { passwordBytes.withUnsafeMutableBytes(SecureBytes.erase) }
                guard !passwordBytes.isEmpty else { return nil }
                return HIBPBreachChecker.sha1PrefixAndSuffix(for: passwordBytes)
            }()

            guard let (prefix, suffix) = prefixAndSuffix else {
                continue
            }

            let cipherName: String
            if let rawName = row.encName,
               let encName = try? EncString(parsing: rawName),
               let decryptedName = try? await keyring.decryptString(
                   encName,
                   accountID: accountID,
                   organizationID: organizationID,
                   cipherKey: itemKey
               ) {
                cipherName = decryptedName
            } else {
                cipherName = "Item"
            }

            let username: String?
            if let encUsername = login.username {
                username = try? await keyring.decryptString(
                    encUsername,
                    accountID: accountID,
                    organizationID: organizationID,
                    cipherKey: itemKey
                )
            } else {
                username = nil
            }

            scannedLoginCount += 1
            let fullSHA1 = prefix + suffix
            uniqueFullHashes.insert(fullSHA1)
            suffixesByPrefix[prefix, default: []].insert(suffix)
            candidates.append(
                CandidateItem(
                    cipherID: row.id,
                    cipherName: cipherName,
                    username: username,
                    fullSHA1: fullSHA1
                )
            )
        }

        try Task.checkCancellation()
        try await requireUnlocked(accountID: accountID)

        let checker = hibpChecker
        let prefixBuckets = Array(suffixesByPrefix)
        let maxConcurrency = 4
        var exposureBySHA1: [String: Int] = [:]
        exposureBySHA1.reserveCapacity(uniqueFullHashes.count)

        do {
            try await withThrowingTaskGroup(of: (String, [String: Int]).self) { group in
                var nextIndex = 0
                let initialBatch = min(maxConcurrency, prefixBuckets.count)
                while nextIndex < initialBatch {
                    let (prefix, suffixes) = prefixBuckets[nextIndex]
                    nextIndex += 1
                    group.addTask {
                        let matches = try await checker.queryPrefix(prefix, matchingSuffixes: suffixes)
                        return (prefix, matches)
                    }
                }

                while let (prefix, matches) = try await group.next() {
                    for (suffix, count) in matches where count > 0 {
                        exposureBySHA1[prefix + suffix] = count
                    }
                    let stillUnlocked = await keyring.isUnlocked(accountID: accountID)
                    if Task.isCancelled || !stillUnlocked {
                        group.cancelAll()
                        try Task.checkCancellation()
                        throw VaultCoreError.locked
                    }
                    if nextIndex < prefixBuckets.count {
                        let (nextPrefix, nextSuffixes) = prefixBuckets[nextIndex]
                        nextIndex += 1
                        group.addTask {
                            let nextMatches = try await checker.queryPrefix(
                                nextPrefix,
                                matchingSuffixes: nextSuffixes
                            )
                            return (nextPrefix, nextMatches)
                        }
                    }
                }
            }
        } catch is CancellationError {
            throw CancellationError()
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw Self.mapHIBPError(error)
        }

        try Task.checkCancellation()
        try await requireUnlocked(accountID: accountID)

        let findings: [BreachFinding] = candidates.compactMap { item in
            guard let count = exposureBySHA1[item.fullSHA1], count > 0 else { return nil }
            return BreachFinding(
                cipherID: item.cipherID,
                cipherName: item.cipherName,
                username: item.username,
                exposureCount: count
            )
        }
        .sorted { lhs, rhs in
            if lhs.exposureCount != rhs.exposureCount {
                return lhs.exposureCount > rhs.exposureCount
            }
            return lhs.cipherName.localizedStandardCompare(rhs.cipherName) == .orderedAscending
        }

        return VaultBreachReport(
            scannedLoginCount: scannedLoginCount,
            checkedUniquePasswords: uniqueFullHashes.count,
            findings: findings,
            skippedCount: skippedCount,
            generatedAt: now()
        )
    }

    /// Runs an opt-in single-item HIBP k-anonymity check for `cipherID`'s login password inside Core.
    /// Decrypts only the password field into a wipeable byte buffer and erases it before any network I/O.
    public func checkCipherPasswordBreach(
        accountID: String,
        cipherID: String,
        repromptPassword: String? = nil
    ) async throws -> PasswordBreachCheckResult {
        try await requireUnlocked(accountID: accountID)
        let initialRow = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard initialRow.type == CipherType.login.rawValue else {
            throw VaultCoreError.invalidInput("Breach check only applies to login items.")
        }
        guard initialRow.viewPassword else {
            throw VaultCoreError.invalidInput("Password cannot be checked due to organization permissions.")
        }
        try await requireRepromptVerificationIfNeeded(
            accountID: accountID,
            reprompt: initialRow.reprompt,
            repromptPassword: repromptPassword
        )

        // Re-verify unlocked state and reload latest row after slow KDF await (TOCTOU fence).
        try await requireUnlocked(accountID: accountID)
        let row = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard row.type == CipherType.login.rawValue else {
            throw VaultCoreError.invalidInput("Breach check only applies to login items.")
        }
        guard row.viewPassword else {
            throw VaultCoreError.invalidInput("Password cannot be checked due to organization permissions.")
        }

        guard let rawBlob = row.encBlob,
              let payload = try? CipherPayload.decode(from: rawBlob),
              let encPassword = payload.login?.password else {
            throw VaultCoreError.invalidInput("This login item has no password to check.")
        }

        let organizationID = row.organizationID
        let itemKey: SymmetricCryptoKey?
        if let rawCipherKey = row.encCipherKey, !rawCipherKey.isEmpty {
            do {
                let encKey = try EncString(parsing: rawCipherKey)
                itemKey = try await keyring.unwrapCipherKey(
                    encKey,
                    accountID: accountID,
                    organizationID: organizationID
                )
            } catch {
                throw VaultCoreError.map(error)
            }
        } else {
            itemKey = nil
        }
        defer { itemKey?.erase() }

        var passwordBytes: Data
        do {
            passwordBytes = try await keyring.decrypt(
                encPassword,
                accountID: accountID,
                organizationID: organizationID,
                cipherKey: itemKey
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        let (prefix, suffix): (String, String) = try {
            defer { passwordBytes.withUnsafeMutableBytes(SecureBytes.erase) }
            guard !passwordBytes.isEmpty else {
                throw VaultCoreError.invalidInput("This login item has no password to check.")
            }
            return HIBPBreachChecker.sha1PrefixAndSuffix(for: passwordBytes)
        }()

        let matches: [String: Int]
        do {
            matches = try await hibpChecker.queryPrefix(prefix, matchingSuffixes: [suffix])
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw Self.mapHIBPError(error)
        }
        try await requireUnlocked(accountID: accountID)

        let exposureCount = matches[suffix] ?? 0
        return PasswordBreachCheckResult(
            isBreached: exposureCount > 0,
            exposureCount: exposureCount,
            checkedAt: now()
        )
    }

    private static func mapHIBPError(_ error: Error) -> VaultCoreError {
        if let coreError = error as? VaultCoreError {
            return coreError
        }
        if let netError = error as? NetworkingError {
            return VaultCoreError.mapNetworkingError(netError)
        }
        if let hibpError = error as? HIBPBreachCheckerError {
            switch hibpError {
            case .unexpectedHTTPStatus(let statusCode):
                return .network(
                    statusCode: statusCode,
                    message: "Have I Been Pwned returned HTTP \(statusCode)."
                )
            case .invalidEndpoint:
                return .network(statusCode: nil, message: "Invalid Have I Been Pwned endpoint.")
            case .invalidResponseEncoding:
                return .network(statusCode: nil, message: "Invalid Have I Been Pwned response encoding.")
            }
        }
        if let urlError = error as? URLError,
           urlError.code == .notConnectedToInternet || urlError.code == .networkConnectionLost || urlError.code == .dataNotAllowed {
            return .offline
        }
        return .network(statusCode: nil, message: LogRedaction.redact(error.localizedDescription))
    }
}
