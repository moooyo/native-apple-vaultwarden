import CryptoKit
import Foundation
import VaultPrimitives
import VaultAutoFillEngine

/// Performs local offline password health analysis without ever retaining plaintext
/// passwords in findings, caches, or cross-item collections.
public enum VaultHealthAnalyzer {
    private struct ReusedCipherEntry: Sendable {
        let cipherID: String
        let cipherName: String
    }

    /// Analyzes active ciphers for `accountID` stored in `database`, decrypting login
    /// password fields transiently one item at a time.
    ///
    /// - Reused passwords are grouped using an ephemeral per-run 32-byte random salt
    ///   combined with SHA-256; decrypted password bytes are wiped with `SecureBytes.erase`
    ///   immediately after evaluating each item, and the per-run salt is wiped before return.
    /// - Archived and trashed ciphers are excluded.
    /// - Active personal ciphers (of any type) lacking an `encCipherKey` are counted in
    ///   `VaultHealthReport.legacyUserKeyedCount`.
    public static func analyze(
        accountID: String,
        database: VaultDatabase,
        keyring: VaultKeyring,
        referenceDate: Date = Date()
    ) async throws -> VaultHealthReport {
        guard await keyring.isUnlocked(accountID: accountID) else {
            throw VaultKeyringError.locked
        }

        let activeRows = try await database.ciphers(accountID: accountID, scope: .active)

        let runSalt = try makeEphemeralSaltBuffer()
        defer { runSalt.erase() }

        var scannedLoginCount = 0
        var legacyUserKeyedCount = 0
        var weakFindings: [WeakPasswordFinding] = []
        var insecureURLFindings: [UnprotectedLoginFinding] = []
        var missingTwoFactorItems: [MissingTwoFactorFinding] = []
        var expiringCardItems: [ExpiringCardFinding] = []
        var passwordDigestGroups: [Data: [ReusedCipherEntry]] = [:]

        let aliases = try await database.allCipherIDAliases(accountID: accountID)
        let localIDs = Dictionary(uniqueKeysWithValues: aliases.map { ($0.value, $0.key) })
        for row in activeRows {
            let localID = localIDs[row.id] ?? row.id
            let isPersonal = (row.organizationID == nil || row.organizationID?.isEmpty == true)
            let hasPerItemKey = (row.encCipherKey != nil && row.encCipherKey?.isEmpty == false)
            if isPersonal && !hasPerItemKey {
                legacyUserKeyedCount += 1
            }

            let cipherType = CipherType(rawValue: row.type)
            guard cipherType == .login || cipherType == .card else {
                continue
            }

            let organizationID = isPersonal ? nil : row.organizationID

            let itemKey: SymmetricCryptoKey?
            if let rawEncCipherKey = row.encCipherKey, !rawEncCipherKey.isEmpty {
                do {
                    let parsedKey = try EncString(parsing: rawEncCipherKey)
                    itemKey = try await keyring.unwrapCipherKey(
                        parsedKey,
                        accountID: accountID,
                        organizationID: organizationID
                    )
                } catch VaultKeyringError.locked {
                    throw VaultKeyringError.locked
                } catch VaultKeyringError.organizationKeyUnavailable {
                    // Skip unreadable organization items whose key is not installed.
                    continue
                } catch {
                    continue
                }
            } else {
                itemKey = nil
            }
            defer { itemKey?.erase() }

            let cipherName: String
            if let rawEncName = row.encName, !rawEncName.isEmpty {
                do {
                    let parsedName = try EncString(parsing: rawEncName)
                    cipherName = try await keyring.decryptString(
                        parsedName,
                        accountID: accountID,
                        organizationID: organizationID,
                        cipherKey: itemKey
                    )
                } catch VaultKeyringError.locked {
                    throw VaultKeyringError.locked
                } catch VaultKeyringError.organizationKeyUnavailable {
                    continue
                } catch {
                    continue
                }
            } else {
                cipherName = ""
            }

            if cipherType == .card {
                guard let encBlob = row.encBlob, !encBlob.isEmpty,
                      let payload = try? CipherPayload.decode(from: encBlob),
                      let card = payload.card else {
                    continue
                }

                // Decrypt only expiration metadata and optional brand; never decrypt PAN or CVV.
                let rawMonth = try await decryptOptionalString(
                    card.expMonth,
                    accountID: accountID,
                    organizationID: organizationID,
                    cipherKey: itemKey,
                    keyring: keyring
                )
                let rawYear = try await decryptOptionalString(
                    card.expYear,
                    accountID: accountID,
                    organizationID: organizationID,
                    cipherKey: itemKey,
                    keyring: keyring
                )
                guard let (expMonth, expYear) = parseCardExpiration(month: rawMonth, year: rawYear),
                      let expiryStatus = evaluateCardExpiration(
                          expMonth: expMonth,
                          expYear: expYear,
                          referenceDate: referenceDate
                      ),
                      expiryStatus.isExpired || expiryStatus.daysUntilExpiration <= 60 else {
                    continue
                }

                let brand = try await decryptOptionalString(
                    card.brand,
                    accountID: accountID,
                    organizationID: organizationID,
                    cipherKey: itemKey,
                    keyring: keyring
                )

                expiringCardItems.append(
                    ExpiringCardFinding(
                        cipherID: localID,
                        cipherName: cipherName,
                        brand: brand,
                        expMonth: expMonth,
                        expYear: expYear,
                        isExpired: expiryStatus.isExpired,
                        daysUntilExpiration: expiryStatus.daysUntilExpiration
                    )
                )
                continue
            }

            scannedLoginCount += 1

            guard let encBlob = row.encBlob, !encBlob.isEmpty,
                  let payload = try? CipherPayload.decode(from: encBlob),
                  let login = payload.login else {
                continue
            }

            let username: String? = try await decryptOptionalString(
                login.username,
                accountID: accountID,
                organizationID: organizationID,
                cipherKey: itemKey,
                keyring: keyring
            )

            // Presence checks only: never decrypt TOTP seeds or passkey keys during health audits.
            let missingTOTP = (login.totp == nil)
            let hasPasskeys = !(login.fido2Credentials?.isEmpty ?? true)

            // Inspect login URIs for cleartext http:// and HTTPS endpoints.
            var insecureHTTPURLs: [String] = []
            var httpsURLs: [String] = []
            if let uris = login.uris, !uris.isEmpty {
                var seenInsecureURLs = Set<String>()
                var seenHTTPSURLs = Set<String>()
                for uriEntry in uris {
                    guard let encURI = uriEntry.uri else { continue }
                    let rawURI: String
                    do {
                        rawURI = try await keyring.decryptString(
                            encURI,
                            accountID: accountID,
                            organizationID: organizationID,
                            cipherKey: itemKey
                        )
                    } catch VaultKeyringError.locked {
                        throw VaultKeyringError.locked
                    } catch {
                        continue
                    }

                    if let flagged = LoginURIInspector.insecureHTTPURI(from: rawURI),
                       seenInsecureURLs.insert(flagged).inserted {
                        insecureHTTPURLs.append(flagged)
                    }
                    if let secureURI = LoginURIInspector.httpsURI(from: rawURI),
                       seenHTTPSURLs.insert(secureURI).inserted {
                        httpsURLs.append(secureURI)
                    }
                }
            }

            if !insecureHTTPURLs.isEmpty {
                insecureURLFindings.append(
                    UnprotectedLoginFinding(
                        cipherID: localID,
                        cipherName: cipherName,
                        missingTOTP: missingTOTP,
                        insecureHTTPURLs: insecureHTTPURLs
                    )
                )
            }

            if missingTOTP && !hasPasskeys && !httpsURLs.isEmpty {
                missingTwoFactorItems.append(
                    MissingTwoFactorFinding(
                        cipherID: localID,
                        cipherName: cipherName,
                        username: username,
                        httpsURLs: httpsURLs
                    )
                )
            }

            // Skip password decryption, strength evaluation, and reuse clustering for
            // viewPassword-restricted or master-password-reprompted items so health reports
            // cannot serve as a password equality or strength oracle for restricted secrets.
            guard row.viewPassword && row.reprompt == 0 else {
                continue
            }

            // Decrypt password transiently into a wipeable byte buffer, evaluate strength,
            // fold into the ephemeral salted SHA-256 reuse index, and erase immediately.
            if let encPassword = login.password {
                var passwordBytes: Data
                do {
                    passwordBytes = try await keyring.decrypt(
                        encPassword,
                        accountID: accountID,
                        organizationID: organizationID,
                        cipherKey: itemKey
                    )
                } catch VaultKeyringError.locked {
                    throw VaultKeyringError.locked
                } catch {
                    continue
                }
                defer {
                    passwordBytes.withUnsafeMutableBytes(SecureBytes.erase)
                }

                guard !passwordBytes.isEmpty else {
                    continue
                }

                let digest = saltedPasswordDigest(salt: runSalt, passwordBytes: passwordBytes)
                passwordDigestGroups[digest, default: []].append(
                    ReusedCipherEntry(cipherID: localID, cipherName: cipherName)
                )

                if let evaluation = PasswordStrengthEvaluator.evaluate(
                    passwordBytes: passwordBytes,
                    username: username
                ), evaluation.isWeak {
                    weakFindings.append(
                        WeakPasswordFinding(
                            cipherID: localID,
                            cipherName: cipherName,
                            username: username,
                            score: evaluation.score,
                            reasons: evaluation.reasons
                        )
                    )
                }
            }
        }

        // Convert multi-item digest buckets into opaque ReusedPasswordGroups.
        var reusedGroups: [ReusedPasswordGroup] = []
        for entries in passwordDigestGroups.values where entries.count >= 2 {
            let sortedEntries = entries.sorted { lhs, rhs in
                let nameOrder = lhs.cipherName.localizedCaseInsensitiveCompare(rhs.cipherName)
                if nameOrder != .orderedSame {
                    return nameOrder == .orderedAscending
                }
                return lhs.cipherID < rhs.cipherID
            }
            reusedGroups.append(
                ReusedPasswordGroup(
                    id: UUID().uuidString,
                    cipherIDs: sortedEntries.map(\.cipherID),
                    cipherNames: sortedEntries.map(\.cipherName),
                    count: sortedEntries.count
                )
            )
        }

        reusedGroups.sort { lhs, rhs in
            if lhs.count != rhs.count {
                return lhs.count > rhs.count
            }
            let lhsName = lhs.cipherNames.first ?? ""
            let rhsName = rhs.cipherNames.first ?? ""
            let nameOrder = lhsName.localizedCaseInsensitiveCompare(rhsName)
            if nameOrder != .orderedSame {
                return nameOrder == .orderedAscending
            }
            return (lhs.cipherIDs.first ?? "") < (rhs.cipherIDs.first ?? "")
        }

        weakFindings.sort { lhs, rhs in
            if lhs.score != rhs.score {
                return lhs.score < rhs.score
            }
            let nameOrder = lhs.cipherName.localizedCaseInsensitiveCompare(rhs.cipherName)
            if nameOrder != .orderedSame {
                return nameOrder == .orderedAscending
            }
            return lhs.cipherID < rhs.cipherID
        }

        insecureURLFindings.sort { lhs, rhs in
            let nameOrder = lhs.cipherName.localizedCaseInsensitiveCompare(rhs.cipherName)
            if nameOrder != .orderedSame {
                return nameOrder == .orderedAscending
            }
            return lhs.cipherID < rhs.cipherID
        }

        missingTwoFactorItems.sort { lhs, rhs in
            let nameOrder = lhs.cipherName.localizedCaseInsensitiveCompare(rhs.cipherName)
            if nameOrder != .orderedSame {
                return nameOrder == .orderedAscending
            }
            return lhs.cipherID < rhs.cipherID
        }

        expiringCardItems.sort { lhs, rhs in
            if lhs.daysUntilExpiration != rhs.daysUntilExpiration {
                return lhs.daysUntilExpiration < rhs.daysUntilExpiration
            }
            let nameOrder = lhs.cipherName.localizedCaseInsensitiveCompare(rhs.cipherName)
            if nameOrder != .orderedSame {
                return nameOrder == .orderedAscending
            }
            return lhs.cipherID < rhs.cipherID
        }

        return VaultHealthReport(
            accountID: accountID,
            scannedLoginCount: scannedLoginCount,
            weakFindings: weakFindings,
            reusedGroups: reusedGroups,
            insecureURLFindings: insecureURLFindings,
            legacyUserKeyedCount: legacyUserKeyedCount,
            generatedAt: referenceDate,
            missingTwoFactorItems: missingTwoFactorItems,
            expiringCardItems: expiringCardItems
        )
    }

    private static func decryptOptionalString(
        _ encrypted: EncString?,
        accountID: String,
        organizationID: String?,
        cipherKey: SymmetricCryptoKey?,
        keyring: VaultKeyring
    ) async throws -> String? {
        guard let encrypted else { return nil }
        do {
            let decrypted = try await keyring.decryptString(
                encrypted,
                accountID: accountID,
                organizationID: organizationID,
                cipherKey: cipherKey
            )
            let trimmed = decrypted.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : trimmed
        } catch VaultKeyringError.locked {
            throw VaultKeyringError.locked
        } catch {
            return nil
        }
    }

    private static func parseCardExpiration(month: String?, year: String?) -> (Int, Int)? {
        guard let monthStr = month?.trimmingCharacters(in: .whitespacesAndNewlines),
              let yearStr = year?.trimmingCharacters(in: .whitespacesAndNewlines),
              let parsedMonth = Int(monthStr),
              (1...12).contains(parsedMonth),
              let rawYear = Int(yearStr) else {
            return nil
        }
        let parsedYear: Int
        if (0...99).contains(rawYear) {
            parsedYear = 2000 + rawYear
        } else if (1900...2200).contains(rawYear) {
            parsedYear = rawYear
        } else {
            return nil
        }
        return (parsedMonth, parsedYear)
    }

    private static func evaluateCardExpiration(
        expMonth: Int,
        expYear: Int,
        referenceDate: Date
    ) -> (isExpired: Bool, daysUntilExpiration: Int)? {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0) ?? .gmt

        var expStartComponents = DateComponents()
        expStartComponents.year = expYear
        expStartComponents.month = expMonth
        expStartComponents.day = 1
        guard let monthStart = calendar.date(from: expStartComponents),
              let firstDayOfNextMonth = calendar.date(byAdding: .month, value: 1, to: monthStart) else {
            return nil
        }

        let referenceDayStart = calendar.startOfDay(for: referenceDate)
        let days = calendar.dateComponents([.day], from: referenceDayStart, to: firstDayOfNextMonth).day ?? 0
        let isExpired = referenceDate >= firstDayOfNextMonth
        return (isExpired: isExpired, daysUntilExpiration: days)
    }

    private static func makeEphemeralSaltBuffer() throws -> ErasableBuffer {
        var rawSalt = try SecureRandom.bytes(32)
        defer { rawSalt.withUnsafeMutableBytes(SecureBytes.erase) }
        return ErasableBuffer(copying: rawSalt)
    }

    private static func saltedPasswordDigest(
        salt: ErasableBuffer,
        passwordBytes: Data
    ) -> Data {
        var hasher = SHA256()
        salt.withUnsafeBytes { saltBytes in
            hasher.update(bufferPointer: saltBytes)
        }
        let separator: UInt8 = 0x00
        withUnsafeBytes(of: separator) { sepBytes in
            hasher.update(bufferPointer: sepBytes)
        }
        passwordBytes.withUnsafeBytes { pwBytes in
            hasher.update(bufferPointer: pwBytes)
        }
        return Data(hasher.finalize())
    }
}
