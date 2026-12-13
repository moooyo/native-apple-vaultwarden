import CryptoKit
import Foundation
import VaultCrypto
import VaultKeyring
import VaultProtocol
import VaultStorage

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
        keyring: VaultKeyring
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
        var passwordDigestGroups: [Data: [ReusedCipherEntry]] = [:]

        for row in activeRows {
            let isPersonal = (row.organizationID == nil || row.organizationID?.isEmpty == true)
            let hasPerItemKey = (row.encCipherKey != nil && row.encCipherKey?.isEmpty == false)
            if isPersonal && !hasPerItemKey {
                legacyUserKeyedCount += 1
            }

            guard CipherType(rawValue: row.type) == .login else {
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
                    // Skip unreadable organization logins whose key is not installed.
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

            scannedLoginCount += 1

            guard let encBlob = row.encBlob, !encBlob.isEmpty,
                  let payload = try? CipherPayload.decode(from: encBlob),
                  let login = payload.login else {
                continue
            }

            let username: String?
            if let encUsername = login.username {
                do {
                    let decryptedUsername = try await keyring.decryptString(
                        encUsername,
                        accountID: accountID,
                        organizationID: organizationID,
                        cipherKey: itemKey
                    )
                    username = decryptedUsername.isEmpty ? nil : decryptedUsername
                } catch VaultKeyringError.locked {
                    throw VaultKeyringError.locked
                } catch {
                    username = nil
                }
            } else {
                username = nil
            }

            // Presence check only: never decrypt TOTP seeds during health audits.
            let missingTOTP = (login.totp == nil)

            // Inspect login URIs for cleartext non-localhost http:// endpoints.
            var insecureHTTPURLs: [String] = []
            if let uris = login.uris, !uris.isEmpty {
                var seenURLs = Set<String>()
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
                       seenURLs.insert(flagged).inserted {
                        insecureHTTPURLs.append(flagged)
                    }
                }
            }

            if !insecureHTTPURLs.isEmpty {
                insecureURLFindings.append(
                    UnprotectedLoginFinding(
                        cipherID: row.id,
                        cipherName: cipherName,
                        missingTOTP: missingTOTP,
                        insecureHTTPURLs: insecureHTTPURLs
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
                    ReusedCipherEntry(cipherID: row.id, cipherName: cipherName)
                )

                if let evaluation = PasswordStrengthEvaluator.evaluate(
                    passwordBytes: passwordBytes,
                    username: username
                ), evaluation.isWeak {
                    weakFindings.append(
                        WeakPasswordFinding(
                            cipherID: row.id,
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

        return VaultHealthReport(
            accountID: accountID,
            scannedLoginCount: scannedLoginCount,
            weakFindings: weakFindings,
            reusedGroups: reusedGroups,
            insecureURLFindings: insecureURLFindings,
            legacyUserKeyedCount: legacyUserKeyedCount,
            generatedAt: Date()
        )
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
