import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

@Suite("v5 R5 — SendWorkspaceViewModel Truthful Publication & Redacted Boundary")
@MainActor
struct R5SendWorkspaceViewModelTests {
    @Test("SendSummary and SendWorkspaceViewModel never permit sharing for unconfirmed or disabled Sends")
    func shareEligibilityGatedByPublicationState() throws {
        let mock = MockVaultCoreService()
        let vm = SendWorkspaceViewModel(core: mock)
        let now = Date()
        let future = now.addingTimeInterval(3600)

        let uncertain = SendSummary(
            id: "id-uncertain",
            type: .file,
            name: "Uncertain File Send",
            revisionDate: now,
            deletionDate: future,
            publicationState: .publishUncertain,
            hasConfirmedShareLink: true
        )
        #expect(uncertain.hasConfirmedShareLink == false)
        #expect(vm.canShare(uncertain, now: now) == false)

        // Empty accessID / missing link is never shareable even if state is `.published`.
        let noLink = SendSummary(
            id: "empty-access",
            type: .text,
            name: "No Access ID",
            hasText: true,
            revisionDate: now,
            deletionDate: future,
            publicationState: .published,
            hasConfirmedShareLink: false
        )
        #expect(noLink.hasConfirmedShareLink == false)
        #expect(vm.canShare(noLink, now: now) == false)

        // Published Send with server-confirmed link IS shareable when active, not when disabled or expired.
        let published = SendSummary(
            id: "pub-1",
            type: .text,
            name: "Published",
            hasText: true,
            revisionDate: now,
            deletionDate: future,
            publicationState: .published,
            hasConfirmedShareLink: true
        )
        #expect(published.hasConfirmedShareLink == true)
        #expect(vm.canShare(published, now: now) == true)

        let disabledSend = SendSummary(
            id: "pub-disabled",
            type: .text,
            name: "Disabled",
            hasText: true,
            disabled: true,
            revisionDate: now,
            deletionDate: future,
            publicationState: .published,
            hasConfirmedShareLink: true
        )
        #expect(vm.canShare(disabledSend, now: now) == false)

        // Codable round-trip preserves publicationState and enforces hasConfirmedShareLink stripping.
        let encoded = try JSONEncoder().encode(uncertain)
        let decoded = try JSONDecoder().decode(SendSummary.self, from: encoded)
        #expect(decoded.publicationState == .publishUncertain)
        #expect(decoded.hasConfirmedShareLink == false)
    }

    @Test("SendWorkspaceViewModel exposes truthful status notice for uncertain file Send and clears on published")
    func viewModelSurfacesUncertainPublicationNotice() async throws {
        let mock = MockVaultCoreService()
        let vm = SendWorkspaceViewModel(core: mock)
        let now = Date()
        let future = now.addingTimeInterval(3600)

        await mock.setCreateSendHandler { _, draft, _ in
            SendSummary(
                id: "file-send-1",
                type: draft.type,
                name: draft.name,
                revisionDate: now,
                deletionDate: draft.deletionDate,
                publicationState: .publishUncertain,
                hasConfirmedShareLink: false
            )
        }
        let uncertain = try await vm.createSend(
            accountID: "acct-1",
            draft: SendDraftInput(
                type: .file,
                name: "Pending File",
                deletionDate: future
            ),
            fileURL: URL(fileURLWithPath: "/tmp/sample.bin")
        )
        #expect(uncertain.hasConfirmedShareLink == false)
        #expect(vm.statusMessage?.contains("Waiting for server confirmation") == true)
    }

    @Test("SendWorkspaceViewModel loads redacted detail, reveals JIT secrets, keeps copy-only secrets out of state, and hides on selection/clear")
    func redactedDetailAndJITSecretLifecycle() async throws {
        let mock = MockVaultCoreService()
        let now = Date()
        let future = now.addingTimeInterval(3600)
        await mock.setSends([
            PlaintextSend(
                id: "send-1",
                accessID: "acc-1",
                type: .text,
                name: "Secret Payload",
                notes: "Private note body",
                text: "Top secret text",
                hasPassword: false,
                revisionDate: now,
                deletionDate: future,
                shareURL: "https://vault.example.com/#/send/acc-1/secretkey"
            ),
            PlaintextSend(
                id: "send-2",
                accessID: "acc-2",
                type: .file,
                name: "Attachment",
                fileName: "report.pdf",
                revisionDate: now.addingTimeInterval(-60),
                deletionDate: future,
                shareURL: "https://vault.example.com/#/send/acc-2/filekey"
            ),
        ])

        let vm = SendWorkspaceViewModel(core: mock)
        await vm.load(accountID: "acct-1")
        #expect(vm.sends.count == 2)
        #expect(vm.revealedSecrets.isEmpty)

        // Search must only match name & fileName, never secret text or notes.
        vm.searchQuery = "Top secret"
        #expect(vm.filteredSends.isEmpty)
        vm.searchQuery = "Private note"
        #expect(vm.filteredSends.isEmpty)
        vm.searchQuery = "report.pdf"
        #expect(vm.filteredSends.map(\.id) == ["send-2"])
        vm.searchQuery = ""

        // Load detail and reveal text JIT.
        await vm.loadDetail(accountID: "acct-1", sendID: "send-1")
        #expect(vm.selectedDetail?.id == "send-1")
        #expect(vm.selectedDetail?.textLength == "Top secret text".count)
        #expect(vm.revealedSecrets.isEmpty)

        let copiedURL = try await vm.fetchSecretForCopy(accountID: "acct-1", sendID: "send-1", field: .shareURL)
        #expect(copiedURL == "https://vault.example.com/#/send/acc-1/secretkey")
        #expect(vm.revealedSecrets[.shareURL] == nil)

        let revealedText = try await vm.revealSecret(accountID: "acct-1", sendID: "send-1", field: .text)
        #expect(revealedText == "Top secret text")
        #expect(vm.revealedSecrets[.text] == "Top secret text")

        let draft = try await vm.loadEditDraft(accountID: "acct-1", sendID: "send-1")
        #expect(draft.text == "Top secret text")
        #expect(draft.notes == "Private note body")

        // Switching detail immediately purges revealed secrets.
        await vm.loadDetail(accountID: "acct-1", sendID: "send-2")
        #expect(vm.selectedDetail?.id == "send-2")
        #expect(vm.revealedSecrets.isEmpty)

        // hideAllSecrets clears revealed values.
        _ = try await vm.revealSecret(accountID: "acct-1", sendID: "send-2", field: .shareURL)
        #expect(vm.revealedSecrets[.shareURL] != nil)
        vm.hideAllSecrets()
        #expect(vm.revealedSecrets.isEmpty)
    }
}
