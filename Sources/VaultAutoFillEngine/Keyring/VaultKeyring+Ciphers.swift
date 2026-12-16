import Foundation
import VaultPrimitives

extension VaultKeyring {
    /// Performs full just-in-time decryption of a single cipher record, including all secret fields.
    public func decryptDetail(
        accountID: String,
        record: CipherRecordInput
    ) throws -> PlaintextCipher {
        let context = try requireContext(for: accountID)
        let baseKey = context.userKey
        let itemKey = try record.encCipherKey.map { try Self.unwrapSymmetricKey($0, using: baseKey) }
        defer { itemKey?.erase() }
        let effectiveKey = itemKey ?? baseKey

        let payload: CipherPayload
        do {
            payload = try record.resolvedPayload() ?? CipherPayload()
        } catch {
            throw VaultKeyringError.decryptionFailed
        }

        let name = try Self.decryptText(record.encName, using: effectiveKey)
        let notes = try record.encNotes.map { try Self.decryptText($0, using: effectiveKey) }

        let plaintextLogin: PlaintextLogin? = try payload.login.map { login in
            let uris: [PlaintextUri] = try (login.uris ?? []).compactMap { entry in
                guard let encURI = entry.uri else { return nil }
                return PlaintextUri(
                    uri: try Self.decryptText(encURI, using: effectiveKey),
                    match: entry.match
                )
            }
            let passkeys: [PlaintextPasskey] = try (login.fido2Credentials ?? []).map { cred in
                PlaintextPasskey(
                    credentialID: try cred.credentialId.map { try Self.decryptText($0, using: effectiveKey) },
                    keyType: try cred.keyType.map { try Self.decryptText($0, using: effectiveKey) },
                    keyAlgorithm: try cred.keyAlgorithm.map { try Self.decryptText($0, using: effectiveKey) },
                    keyCurve: try cred.keyCurve.map { try Self.decryptText($0, using: effectiveKey) },
                    keyValue: try cred.keyValue.map { try Self.decryptText($0, using: effectiveKey) },
                    rpID: try cred.rpId.map { try Self.decryptText($0, using: effectiveKey) },
                    rpName: try cred.rpName.map { try Self.decryptText($0, using: effectiveKey) },
                    userHandle: try cred.userHandle.map { try Self.decryptText($0, using: effectiveKey) },
                    userName: try cred.userName.map { try Self.decryptText($0, using: effectiveKey) },
                    userDisplayName: try cred.userDisplayName.map { try Self.decryptText($0, using: effectiveKey) },
                    counter: try cred.counter.map { try Self.decryptText($0, using: effectiveKey) },
                    discoverable: try cred.discoverable.map { try Self.decryptText($0, using: effectiveKey) },
                    creationDate: cred.creationDate
                )
            }
            return PlaintextLogin(
                username: try login.username.map { try Self.decryptText($0, using: effectiveKey) },
                password: try login.password.map { try Self.decryptText($0, using: effectiveKey) },
                totp: try login.totp.map { try Self.decryptText($0, using: effectiveKey) },
                uris: uris,
                passkeys: passkeys,
                passwordRevisionDate: login.passwordRevisionDate
            )
        }

        let plaintextCard: PlaintextCard? = try payload.card.map { card in
            PlaintextCard(
                cardholderName: try card.cardholderName.map { try Self.decryptText($0, using: effectiveKey) },
                brand: try card.brand.map { try Self.decryptText($0, using: effectiveKey) },
                number: try card.number.map { try Self.decryptText($0, using: effectiveKey) },
                expMonth: try card.expMonth.map { try Self.decryptText($0, using: effectiveKey) },
                expYear: try card.expYear.map { try Self.decryptText($0, using: effectiveKey) },
                code: try card.code.map { try Self.decryptText($0, using: effectiveKey) }
            )
        }

        let plaintextIdentity: PlaintextIdentity? = try payload.identity.map { identity in
            PlaintextIdentity(
                title: try identity.title.map { try Self.decryptText($0, using: effectiveKey) },
                firstName: try identity.firstName.map { try Self.decryptText($0, using: effectiveKey) },
                middleName: try identity.middleName.map { try Self.decryptText($0, using: effectiveKey) },
                lastName: try identity.lastName.map { try Self.decryptText($0, using: effectiveKey) },
                address1: try identity.address1.map { try Self.decryptText($0, using: effectiveKey) },
                address2: try identity.address2.map { try Self.decryptText($0, using: effectiveKey) },
                address3: try identity.address3.map { try Self.decryptText($0, using: effectiveKey) },
                city: try identity.city.map { try Self.decryptText($0, using: effectiveKey) },
                state: try identity.state.map { try Self.decryptText($0, using: effectiveKey) },
                postalCode: try identity.postalCode.map { try Self.decryptText($0, using: effectiveKey) },
                country: try identity.country.map { try Self.decryptText($0, using: effectiveKey) },
                company: try identity.company.map { try Self.decryptText($0, using: effectiveKey) },
                email: try identity.email.map { try Self.decryptText($0, using: effectiveKey) },
                phone: try identity.phone.map { try Self.decryptText($0, using: effectiveKey) },
                ssn: try identity.ssn.map { try Self.decryptText($0, using: effectiveKey) },
                username: try identity.username.map { try Self.decryptText($0, using: effectiveKey) },
                passportNumber: try identity.passportNumber.map { try Self.decryptText($0, using: effectiveKey) },
                licenseNumber: try identity.licenseNumber.map { try Self.decryptText($0, using: effectiveKey) }
            )
        }

        let plaintextSecureNote: PlaintextSecureNote? = payload.secureNote.map { PlaintextSecureNote(type: $0.type) }

        let plaintextSshKey: PlaintextSshKey? = try payload.sshKey.map { ssh in
            PlaintextSshKey(
                privateKey: try ssh.privateKey.map { try Self.decryptText($0, using: effectiveKey) },
                publicKey: try ssh.publicKey.map { try Self.decryptText($0, using: effectiveKey) },
                keyFingerprint: try ssh.keyFingerprint.map { try Self.decryptText($0, using: effectiveKey) }
            )
        }

        let plaintextFields: [PlaintextField] = try (payload.fields ?? []).map { field in
            PlaintextField(
                type: field.type,
                name: try field.name.map { try Self.decryptText($0, using: effectiveKey) },
                value: try field.value.map { try Self.decryptText($0, using: effectiveKey) },
                linkedID: field.linkedId
            )
        }

        let plaintextAttachments: [PlaintextAttachment] = try (payload.attachments ?? []).map { att in
            let fileName = try att.fileName.map { try Self.decryptText($0, using: effectiveKey) } ?? ""
            return PlaintextAttachment(
                id: att.id ?? "",
                fileName: fileName,
                size: att.size,
                sizeName: att.sizeName,
                url: att.url,
                hasEncryptionKey: att.key != nil
            )
        }

        let plaintextHistory: [PlaintextPasswordHistory] = try (payload.passwordHistory ?? []).map { entry in
            PlaintextPasswordHistory(
                password: try Self.decryptText(entry.password, using: effectiveKey),
                lastUsedDate: entry.lastUsedDate
            )
        }

        return PlaintextCipher(
            id: record.id,
            type: record.type,
            name: name,
            notes: notes,
            folderID: record.folderID,
            favorite: record.favorite,
            reprompt: record.reprompt,
            usesPerItemKey: record.encCipherKey != nil,
            login: plaintextLogin,
            card: plaintextCard,
            identity: plaintextIdentity,
            secureNote: plaintextSecureNote,
            sshKey: plaintextSshKey,
            fields: plaintextFields,
            attachments: plaintextAttachments,
            passwordHistory: plaintextHistory,
            revision: record.revision,
            revisionDate: record.revisionDate,
            creationDate: record.creationDate,
            deletedDate: record.deletedDate,
            archivedDate: record.archivedDate
        )
    }

    // MARK: - Cipher Encryption

    public func encryptCipher(
        accountID: String,
        plaintext: PlaintextCipher,
        generatePerItemKey: Bool = true,
        existingEncCipherKey: EncString? = nil,
        existingAttachments: [AttachmentModel]? = nil
    ) throws -> EncryptedCipherResult {
        let context = try requireContext(for: accountID)
        let baseKey = context.userKey

        let itemKey: SymmetricCryptoKey?
        let encCipherKey: EncString?
        if let existingEncCipherKey {
            itemKey = try Self.unwrapSymmetricKey(existingEncCipherKey, using: baseKey)
            encCipherKey = existingEncCipherKey
        } else if generatePerItemKey && (existingAttachments?.isEmpty ?? true) {
            let generated: SymmetricCryptoKey
            do { generated = try SymmetricCryptoKey.random() }
            catch { throw VaultKeyringError.encryptionFailed }
            itemKey = generated
            encCipherKey = try Self.wrapSymmetricKey(generated, using: baseKey)
        } else {
            itemKey = nil
            encCipherKey = nil
        }
        defer { itemKey?.erase() }

        let key = itemKey ?? baseKey
        func enc(_ s: String?) throws -> EncString? { try s.map { try Self.encryptText($0, using: key) } }

        let encName = try Self.encryptText(plaintext.name, using: key)
        let encNotes = try enc(plaintext.notes)

        let encLogin: LoginModel? = try plaintext.login.map { login in
            let uris: [LoginUriModel]? = try login.uris.isEmpty ? nil : login.uris.map { entry in
                LoginUriModel(
                    uri: try Self.encryptText(entry.uri, using: key),
                    match: entry.match,
                    uriChecksum: try Self.encryptText(LoginURIChecksum.encoded(entry.uri), using: key)
                )
            }
            let passkeys: [Fido2CredentialModel]? = try login.passkeys.isEmpty ? nil : login.passkeys.map { pk in
                Fido2CredentialModel(
                    credentialId: try enc(pk.credentialID),
                    keyType: try enc(pk.keyType),
                    keyAlgorithm: try enc(pk.keyAlgorithm),
                    keyCurve: try enc(pk.keyCurve),
                    keyValue: try enc(pk.keyValue),
                    rpId: try enc(pk.rpID),
                    rpName: try enc(pk.rpName),
                    userHandle: try enc(pk.userHandle),
                    userName: try enc(pk.userName),
                    userDisplayName: try enc(pk.userDisplayName),
                    counter: try enc(pk.counter),
                    discoverable: try enc(pk.discoverable),
                    creationDate: pk.creationDate
                )
            }
            return LoginModel(
                username: try enc(login.username),
                password: try enc(login.password),
                totp: try enc(login.totp),
                uris: uris,
                fido2Credentials: passkeys,
                passwordRevisionDate: login.passwordRevisionDate
            )
        }

        let encCard: CardModel? = try plaintext.card.map { card in
            CardModel(
                cardholderName: try enc(card.cardholderName),
                brand: try enc(card.brand),
                number: try enc(card.number),
                expMonth: try enc(card.expMonth),
                expYear: try enc(card.expYear),
                code: try enc(card.code)
            )
        }

        let encIdentity: IdentityModel? = try plaintext.identity.map { id in
            IdentityModel(
                title: try enc(id.title), firstName: try enc(id.firstName), middleName: try enc(id.middleName),
                lastName: try enc(id.lastName), address1: try enc(id.address1), address2: try enc(id.address2),
                address3: try enc(id.address3), city: try enc(id.city), state: try enc(id.state),
                postalCode: try enc(id.postalCode), country: try enc(id.country), company: try enc(id.company),
                email: try enc(id.email), phone: try enc(id.phone), ssn: try enc(id.ssn),
                username: try enc(id.username), passportNumber: try enc(id.passportNumber),
                licenseNumber: try enc(id.licenseNumber)
            )
        }

        let encSecureNote = plaintext.secureNote.map { SecureNoteModel(type: $0.type) }
        let encSshKey: SshKeyModel? = try plaintext.sshKey.map { ssh in
            SshKeyModel(
                privateKey: try enc(ssh.privateKey),
                publicKey: try enc(ssh.publicKey),
                keyFingerprint: try enc(ssh.keyFingerprint)
            )
        }
        let encFields: [FieldModel]? = try plaintext.fields.isEmpty ? nil : plaintext.fields.map { f in
            FieldModel(type: f.type, name: try enc(f.name), value: try enc(f.value), linkedId: f.linkedID)
        }
        let encHistory: [PasswordHistoryModel]? = try plaintext.passwordHistory.isEmpty ? nil : plaintext.passwordHistory.map { h in
            PasswordHistoryModel(password: try Self.encryptText(h.password, using: key), lastUsedDate: h.lastUsedDate)
        }

        return EncryptedCipherResult(
            encName: encName,
            encNotes: encNotes,
            payload: CipherPayload(
                login: encLogin,
                card: encCard,
                identity: encIdentity,
                secureNote: encSecureNote,
                sshKey: encSshKey,
                fields: encFields,
                attachments: existingAttachments?.isEmpty == false ? existingAttachments : nil,
                passwordHistory: encHistory
            ),
            encCipherKey: encCipherKey
        )
    }
}

public struct EncryptedCipherResult: Sendable, Equatable {
    public let encName: EncString
    public let encNotes: EncString?
    public let payload: CipherPayload
    public let encCipherKey: EncString?

    public init(
        encName: EncString,
        encNotes: EncString?,
        payload: CipherPayload,
        encCipherKey: EncString?
    ) {
        self.encName = encName
        self.encNotes = encNotes
        self.payload = payload
        self.encCipherKey = encCipherKey
    }
}
