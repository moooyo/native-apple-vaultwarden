import Foundation
import Testing
@testable import VaultCore
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives

@Suite("Step 4: End-to-End Cipher Attachments")
struct AttachmentEndToEndTests {
    @Test("Upload, summary projection update, download with HMAC verification, and delete")
    func fullAttachmentUploadDownloadDeleteFlow() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "attach@example.com",
            password: "AttachmentStrongPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let account) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        let created = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .secureNote,
                name: "Recovery Bundle",
                notes: "Contains backup codes",
                secureNote: PlaintextSecureNote(type: .generic)
            )
        )
        #expect(created.hasAttachments == false)

        let plaintext = Data("SUPER-SECRET-RECOVERY-CODES-2026-OPENVAULT\nline2\n".utf8)
        let sourceURL = harness.tempDirectory.appendingPathComponent("recovery-codes.txt")
        try plaintext.write(to: sourceURL)

        let afterUpload = try await harness.container.uploadAttachment(
            accountID: account.id,
            cipherID: created.id,
            fileURL: sourceURL,
            fileName: nil,
            repromptPassword: nil
        )
        #expect(afterUpload.attachments.count == 1)
        let attachment = try #require(afterUpload.attachments.first)
        #expect(attachment.fileName == "recovery-codes.txt")
        #expect(attachment.hasEncryptionKey == true)

        let serverCiphertext = try #require(
            harness.server.uploadedAttachmentBytes(cipherID: created.id, attachmentID: attachment.id)
        )
        #expect(serverCiphertext.first == 0x02)
        #expect(serverCiphertext.range(of: Data("RECOVERY-CODES".utf8)) == nil)

        let pageAfterUpload = try await harness.container.querySummaries(
            accountID: account.id,
            request: SummaryQueryRequest(scope: .active)
        )
        let summaryAfterUpload = try #require(pageAfterUpload.items.first { $0.id == created.id })
        #expect(summaryAfterUpload.hasAttachments == true)

        let downloaded = try await harness.container.downloadAttachment(
            accountID: account.id,
            cipherID: created.id,
            attachmentID: attachment.id,
            repromptPassword: nil
        )
        #expect(downloaded.id == attachment.id)
        #expect(downloaded.fileName == "recovery-codes.txt")
        #expect(downloaded.data == plaintext)

        let afterDelete = try await harness.container.deleteAttachment(
            accountID: account.id,
            cipherID: created.id,
            attachmentID: attachment.id,
            repromptPassword: nil
        )
        #expect(afterDelete.attachments.isEmpty)
        let pageAfterDelete = try await harness.container.querySummaries(
            accountID: account.id,
            request: SummaryQueryRequest(scope: .active)
        )
        let summaryAfterDelete = try #require(pageAfterDelete.items.first { $0.id == created.id })
        #expect(summaryAfterDelete.hasAttachments == false)
    }

    @Test("Tampered server ciphertext fails HMAC verification during download")
    func tamperedCiphertextRejectedOnDownload() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "tamper@example.com",
            password: "TamperStrongPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let account) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        let created = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(type: .secureNote, name: "Tamper Target")
        )
        let sourceURL = harness.tempDirectory.appendingPathComponent("secret.bin")
        try Data(repeating: 0x5A, count: 4096).write(to: sourceURL)

        let detail = try await harness.container.uploadAttachment(
            accountID: account.id,
            cipherID: created.id,
            fileURL: sourceURL,
            fileName: "secret.bin",
            repromptPassword: nil
        )
        let attachmentID = try #require(detail.attachments.first?.id)

        var tampered = try #require(
            harness.server.uploadedAttachmentBytes(cipherID: created.id, attachmentID: attachmentID)
        )
        tampered[tampered.count - 5] ^= 0xFF
        harness.server.setUploadedAttachmentBytes(tampered, cipherID: created.id, attachmentID: attachmentID)

        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.downloadAttachment(
                accountID: account.id,
                cipherID: created.id,
                attachmentID: attachmentID,
                repromptPassword: nil
            )
        }

        var downgradedType0 = Data([0x00])
        downgradedType0.append(Data(repeating: 0xAA, count: 16))
        downgradedType0.append(Data(repeating: 0xBB, count: 32))
        harness.server.setUploadedAttachmentBytes(downgradedType0, cipherID: created.id, attachmentID: attachmentID)
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.downloadAttachment(
                accountID: account.id,
                cipherID: created.id,
                attachmentID: attachmentID,
                repromptPassword: nil
            )
        }
    }

    @Test("Reprompt, read-only, trashed guards, filename sanitization, and upload error handling")
    func securityGuardsSanitizationAndUploadRetention() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "guards@example.com",
            password: "GuardsStrongPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let account) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        let repromptCipher = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .secureNote,
                name: "Protected Vault Item",
                reprompt: 1
            )
        )
        let sourceURL = harness.tempDirectory.appendingPathComponent("doc.pdf")
        let payload = Data("%PDF-1.7-test".utf8)
        try payload.write(to: sourceURL)

        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.uploadAttachment(
                accountID: account.id,
                cipherID: repromptCipher.id,
                fileURL: sourceURL,
                fileName: "../../evil/path/doc.pdf",
                repromptPassword: nil
            )
        }

        let uploaded = try await harness.container.uploadAttachment(
            accountID: account.id,
            cipherID: repromptCipher.id,
            fileURL: sourceURL,
            fileName: "../../evil/path/doc.pdf",
            repromptPassword: fixture.password
        )
        let attID = try #require(uploaded.attachments.first?.id)
        #expect(uploaded.attachments.first?.fileName == "doc.pdf")

        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.downloadAttachment(
                accountID: account.id,
                cipherID: repromptCipher.id,
                attachmentID: attID,
                repromptPassword: nil
            )
        }
        let downloaded = try await harness.container.downloadAttachment(
            accountID: account.id,
            cipherID: repromptCipher.id,
            attachmentID: attID,
            repromptPassword: fixture.password
        )
        #expect(downloaded.fileName == "doc.pdf")
        #expect(downloaded.data == payload)

        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.deleteAttachment(
                accountID: account.id,
                cipherID: repromptCipher.id,
                attachmentID: attID,
                repromptPassword: nil
            )
        }
        _ = try await harness.container.deleteAttachment(
            accountID: account.id,
            cipherID: repromptCipher.id,
            attachmentID: attID,
            repromptPassword: fixture.password
        )

        let normalCipher = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(type: .secureNote, name: "Cleanup Item")
        )
        harness.server.setFailNextAttachmentUpload(true)
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.uploadAttachment(
                accountID: account.id,
                cipherID: normalCipher.id,
                fileURL: sourceURL,
                fileName: "orphan.pdf",
                repromptPassword: nil
            )
        }

        let detailBeforeTrash = try await harness.container.uploadAttachment(
            accountID: account.id,
            cipherID: normalCipher.id,
            fileURL: sourceURL,
            fileName: "kept.pdf",
            repromptPassword: nil
        )
        let keptAttID = try #require(detailBeforeTrash.attachments.first { $0.fileName == "kept.pdf" }?.id)
        try await harness.container.trashCipher(accountID: account.id, cipherID: normalCipher.id)

        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.uploadAttachment(
                accountID: account.id,
                cipherID: normalCipher.id,
                fileURL: sourceURL,
                fileName: "blocked.pdf",
                repromptPassword: nil
            )
        }
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.deleteAttachment(
                accountID: account.id,
                cipherID: normalCipher.id,
                attachmentID: keptAttID,
                repromptPassword: nil
            )
        }
        let recoveredFromTrash = try await harness.container.downloadAttachment(
            accountID: account.id,
            cipherID: normalCipher.id,
            attachmentID: keptAttID,
            repromptPassword: nil
        )
        #expect(recoveredFromTrash.data == payload)
    }

    @Test("ServerEnvironment.validateDownloadURL allows same-origin homelab/relative URLs and blocks cross-origin SSRF")
    func downloadURLValidationAndSSRFProtection() throws {
        let homelabEnv = try ServerEnvironment(
            baseURL: URL(string: "https://vault.lan")!
        )
        let rel = try homelabEnv.validateDownloadURL(URL(string: "/attachments/c1/a1?t=abc")!)
        #expect(rel.isSameOrigin == true)
        #expect(rel.url.absoluteString == "https://vault.lan/attachments/c1/a1?t=abc")

        let same = try homelabEnv.validateDownloadURL(URL(string: "https://vault.lan/attachments/c1/a1")!)
        #expect(same.isSameOrigin == true)

        let azure = try homelabEnv.validateDownloadURL(URL(string: "https://storage.blob.core.windows.net/att/1?sig=x")!)
        #expect(azure.isSameOrigin == false)

        #expect(throws: NetworkingError.invalidServerURL) {
            _ = try homelabEnv.validateDownloadURL(URL(string: "https://169.254.169.254/latest/meta-data")!)
        }

        #expect(throws: NetworkingError.invalidServerURL) {
            _ = try homelabEnv.validateDownloadURL(URL(string: "https://router.lan/admin")!)
        }

        #expect(throws: NetworkingError.insecureScheme) {
            _ = try homelabEnv.validateDownloadURL(URL(string: "http://storage.blob.core.windows.net/att/1")!)
        }
    }
}
