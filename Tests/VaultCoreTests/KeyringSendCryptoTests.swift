import Foundation
import Testing
import VaultPrimitives
import VaultAutoFillEngine
@testable import VaultCore

@Suite("Host VaultKeyring Send Cryptography")
struct KeyringSendCryptoTests {
    @Test("encryptSend and decryptSend round-trip for text and file Sends including key reuse")
    func sendEncryptDecryptRoundTrip() async throws {
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let keyring = VaultKeyring()
        _ = try await keyring.unlock(accountID: "acct-1", userKey: userKey)

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let deletion = Date(timeIntervalSince1970: 1_700_600_000)

        let textDraft = SendDraft(
            type: .text,
            name: "API Token Handoff",
            notes: "Internal note",
            text: "tok_live_1234567890",
            textHidden: true,
            password: "send-password-42",
            maxAccessCount: 3,
            expirationDate: deletion,
            deletionDate: deletion,
            hideEmail: true,
            disabled: false
        )

        let encryptedText = try await keyring.encryptSend(accountID: "acct-1", draft: textDraft)
        defer { encryptedText.contentKey.erase() }
        #expect(encryptedText.request.password != nil)
        #expect(encryptedText.request.password != "send-password-42")
        #expect(!encryptedText.shareKeyBase64URL.isEmpty)

        let textResponse = SendResponse(
            id: "send-text-1",
            accessId: "access-abc",
            type: encryptedText.request.type,
            key: encryptedText.request.key,
            name: encryptedText.request.name,
            notes: encryptedText.request.notes,
            text: encryptedText.request.text,
            file: nil,
            password: encryptedText.request.password,
            maxAccessCount: encryptedText.request.maxAccessCount,
            accessCount: 1,
            disabled: encryptedText.request.disabled,
            hideEmail: encryptedText.request.hideEmail,
            revisionDate: now,
            expirationDate: encryptedText.request.expirationDate,
            deletionDate: encryptedText.request.deletionDate
        )

        let baseURL = try #require(URL(string: "https://vault.example.com/"))
        let decryptedText = try await keyring.decryptSend(
            accountID: "acct-1",
            send: textResponse,
            vaultBaseURL: baseURL
        )

        #expect(decryptedText.id == "send-text-1")
        #expect(decryptedText.accessID == "access-abc")
        #expect(decryptedText.name == "API Token Handoff")
        #expect(decryptedText.notes == "Internal note")
        #expect(decryptedText.text == "tok_live_1234567890")
        #expect(decryptedText.textHidden == true)
        #expect(decryptedText.hasPassword == true)
        #expect(decryptedText.maxAccessCount == 3)
        #expect(decryptedText.accessCount == 1)
        #expect(decryptedText.hideEmail == true)
        #expect(decryptedText.shareURL == "https://vault.example.com/#/send/access-abc/\(encryptedText.shareKeyBase64URL)")

        var updatedDraft = textDraft
        updatedDraft.name = "API Token Handoff (Updated)"
        let reEncrypted = try await keyring.encryptSend(
            accountID: "acct-1",
            draft: updatedDraft,
            existingEncryptedKey: encryptedText.request.key
        )
        defer { reEncrypted.contentKey.erase() }
        #expect(reEncrypted.request.key == encryptedText.request.key)
        #expect(reEncrypted.shareKeyBase64URL == encryptedText.shareKeyBase64URL)
        #expect(reEncrypted.contentKey == encryptedText.contentKey)

        let fileDraft = SendDraft(
            type: .file,
            name: "Quarterly Report",
            fileName: "report-q4.pdf",
            fileLength: 4096,
            deletionDate: deletion
        )
        let encryptedFile = try await keyring.encryptSend(accountID: "acct-1", draft: fileDraft)
        defer { encryptedFile.contentKey.erase() }
        let fileReq = try #require(encryptedFile.request.file)

        let fileResponse = SendResponse(
            id: "send-file-1",
            accessId: "access-file",
            type: .file,
            key: encryptedFile.request.key,
            name: encryptedFile.request.name,
            notes: nil,
            text: nil,
            file: SendFileModel(id: "f-99", fileName: fileReq.fileName, size: "4096", sizeName: "4 KB"),
            revisionDate: now,
            deletionDate: deletion
        )
        let decryptedFile = try await keyring.decryptSend(accountID: "acct-1", send: fileResponse)
        #expect(decryptedFile.type == .file)
        #expect(decryptedFile.name == "Quarterly Report")
        #expect(decryptedFile.fileID == "f-99")
        #expect(decryptedFile.fileName == "report-q4.pdf")
        #expect(decryptedFile.fileSize == "4096")
        #expect(decryptedFile.fileSizeName == "4 KB")
        #expect(decryptedFile.shareURL == nil)
    }

    @Test("Send v2 authType and emails round-trip via VaultKeyring.encryptSend")
    func sendV2AuthTypeAndEmailsRoundTrip() async throws {
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        try await keyring.unlock(accountID: "acct-send", userKey: userKey)

        let draft = SendDraft(
            type: .text,
            name: "Email OTP Send",
            text: "secret-payload",
            authType: 2,
            emails: "bob@example.com,carol@example.com",
            deletionDate: Date(timeIntervalSince1970: 1_800_000_000)
        )
        let encSend = try await keyring.encryptSend(accountID: "acct-send", draft: draft)
        defer { encSend.contentKey.erase() }
        #expect(encSend.request.authType == 2)
        #expect(encSend.request.emails == "bob@example.com,carol@example.com")

        let encodedSendReq = try BitwardenJSON.encoder().encode(encSend.request)
        let decodedSendReq = try BitwardenJSON.decoder().decode(SendRequest.self, from: encodedSendReq)
        #expect(decodedSendReq.authType == 2)
        #expect(decodedSendReq.emails == "bob@example.com,carol@example.com")
    }
}
