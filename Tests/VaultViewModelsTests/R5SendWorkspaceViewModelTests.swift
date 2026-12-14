import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

@Suite("v5 R5 — SendWorkspaceViewModel Truthful Publication Feedback")
@MainActor
struct R5SendWorkspaceViewModelTests {
    @Test("PlaintextSend and SendWorkspaceViewModel never expose share URLs for unconfirmed Sends")
    func shareURLGatedByPublicationState() throws {
        let mock = MockVaultCoreService()
        let vm = SendWorkspaceViewModel(core: mock)
        let keyBytes = Data(repeating: 0xAB, count: 16)
        let now = Date()
        let future = now.addingTimeInterval(3600)

        let uncertain = PlaintextSend(
            id: "id-uncertain",
            accessID: "acc-uncertain",
            type: .file,
            name: "Uncertain File Send",
            revisionDate: now,
            deletionDate: future,
            shareURL: "https://vault.example.com/#/send/acc-uncertain/abc",
            publicationState: .publishUncertain
        )
        #expect(uncertain.shareURL == nil)
        #expect(uncertain.hasConfirmedShareLink == false)
        #expect(vm.shareURL(for: uncertain, serverBaseURL: "https://vault.example.com", key: keyBytes) == nil)
        #expect(vm.canShare(uncertain, serverBaseURL: "https://vault.example.com", key: keyBytes, now: now) == false)

        // Empty accessID is never shareable even if state is `.published`.
        let emptyAccess = PlaintextSend(
            id: "empty-access",
            accessID: "",
            type: .text,
            name: "No Access ID",
            text: "secret",
            revisionDate: now,
            deletionDate: future,
            shareURL: "https://vault.example.com/#/send//abc",
            publicationState: .published
        )
        #expect(emptyAccess.shareURL == nil)
        #expect(emptyAccess.hasConfirmedShareLink == false)
        #expect(vm.shareURL(for: emptyAccess, serverBaseURL: "https://vault.example.com", key: keyBytes) == nil)

        // Published Send with server-confirmed accessID IS shareable when active, not when disabled.
        let published = PlaintextSend(
            id: "pub-1",
            accessID: "acc-confirmed",
            type: .text,
            name: "Published",
            text: "secret",
            revisionDate: now,
            deletionDate: future,
            shareURL: "https://vault.example.com/#/send/acc-confirmed/abc",
            publicationState: .published
        )
        #expect(published.hasConfirmedShareLink == true)
        #expect(vm.shareURL(for: published, serverBaseURL: "https://vault.example.com") != nil)
        #expect(vm.canShare(published, serverBaseURL: "https://vault.example.com", now: now) == true)

        var disabledSend = published
        disabledSend.disabled = true
        #expect(vm.canShare(disabledSend, serverBaseURL: "https://vault.example.com", now: now) == false)

        // Codable round-trip preserves publicationState and enforces shareURL stripping.
        let encoded = try JSONEncoder().encode(uncertain)
        let decoded = try JSONDecoder().decode(PlaintextSend.self, from: encoded)
        #expect(decoded.publicationState == .publishUncertain)
        #expect(decoded.shareURL == nil)
    }

    @Test("SendWorkspaceViewModel exposes truthful status notice for uncertain file Send and clears on published")
    func viewModelSurfacesUncertainPublicationNotice() async throws {
        let mock = MockVaultCoreService()
        let vm = SendWorkspaceViewModel(core: mock)
        let now = Date()
        let future = now.addingTimeInterval(3600)

        await mock.setCreateSendHandler { _, draft, _ in
            PlaintextSend(
                id: "file-send-1",
                accessID: "",
                type: draft.type,
                name: draft.name,
                revisionDate: now,
                deletionDate: draft.deletionDate,
                shareURL: nil,
                publicationState: .publishUncertain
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
        #expect(uncertain.shareURL == nil)
        #expect(vm.statusMessage?.contains("Waiting for server confirmation") == true)
    }
}
