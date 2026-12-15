import Foundation
import VaultPrimitives

extension VaultKeyring {
    /// Performs full just-in-time decryption of a single cipher record, including all secret fields.
    public func decryptDetail(
        accountID: String,
        record: CipherRecordInput
    ) throws -> PlaintextCipher {
        let context = try requireContext(for: accountID)
        let baseKey = try resolveBaseKey(in: context, organizationID: record.organizationID)
        let itemKey = try record.encCipherKey.map { try Self.unwrapSymmetricKey($0, using: baseKey) }
        defer { itemKey?.erase() }
        let effectiveKey = itemKey ?? baseKey

        let payload: CipherPayload
        if let blob = record.encBlob, !blob.isEmpty {
            do {
                payload = try CipherPayload.decode(from: blob)
            } catch {
                throw VaultKeyringError.decryptionFailed
            }
        } else {
            payload = CipherPayload()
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
            organizationID: record.organizationID,
            collectionIDs: payload.collectionIds ?? [],
            favorite: record.favorite,
            reprompt: record.reprompt,
            edit: record.edit,
            viewPassword: record.viewPassword,
            usesPerItemKey: record.encCipherKey != nil,
            login: plaintextLogin,
            card: plaintextCard,
            identity: plaintextIdentity,
            secureNote: plaintextSecureNote,
            sshKey: plaintextSshKey,
            fields: plaintextFields,
            attachments: plaintextAttachments,
            passwordHistory: plaintextHistory,
            revisionDate: record.revisionDate,
            creationDate: record.creationDate,
            deletedDate: record.deletedDate,
            archivedDate: record.archivedDate
        )
    }
}
