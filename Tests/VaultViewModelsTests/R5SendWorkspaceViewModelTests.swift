import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

@Suite("v5 R5 — SendWorkspaceViewModel Truthful Publication & Revocation Feedback")
@MainActor
struct R5SendWorkspaceViewModelTests {
    @Test("PlaintextSend and SendWorkspaceViewModel never expose share URLs for unconfirmed or revoking Sends")
    func shareURLGatedByPublicationState() throws {
        let mock = MockVaultCoreService()
        let vm = SendWorkspaceViewModel(core: mock)
        let keyBytes = Data(repeating: 0xAB, count: 16)
        let now = Date()
        let future = now.addingTimeInterval(3600)

        let blockedStates: [SendPublicationState] = [
            .draftPendingPublish,
            .publishUncertain,
            .publishFailed,
            .revocationPending,
            .revocationFailed,
        ]
        for state in blockedStates {
            let send = PlaintextSend(
                id: "id-\(state.rawValue)",
                accessID: "acc-\(state.rawValue)",
                type: .text,
                name: "Blocked \(state.rawValue)",
                text: "secret",
                revisionDate: now,
                deletionDate: future,
                shareURL: "https://vault.example.com/#/send/acc-\(state.rawValue)/abc",
                publicationState: state
            )
            #expect(send.shareURL == nil)
            #expect(send.hasConfirmedShareLink == false)
            #expect(vm.shareURL(for: send, serverBaseURL: "https://vault.example.com", key: keyBytes) == nil)
            #expect(vm.canShare(send, serverBaseURL: "https://vault.example.com", key: keyBytes, now: now) == false)
        }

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

        // Published Send with server-confirmed accessID IS shareable when active, not when disabled or expired.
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
        let draftData = try JSONEncoder().encode(PlaintextSend(
            id: "draft-1",
            accessID: "",
            type: .text,
            name: "Draft",
            text: "body",
            revisionDate: now,
            deletionDate: future,
            publicationState: .draftPendingPublish
        ))
        let decodedDraft = try JSONDecoder().decode(PlaintextSend.self, from: draftData)
        #expect(decodedDraft.publicationState == .draftPendingPublish)
        #expect(decodedDraft.shareURL == nil)
    }

    @Test("SendWorkspaceViewModel keeps revocation-pending Send visible and exposes truthful status messages")
    func viewModelSurfacesPendingPublicationUpdateAndRevocationStatus() async throws {
        let mock = MockVaultCoreService()
        let vm = SendWorkspaceViewModel(core: mock)
        let now = Date()
        let future = now.addingTimeInterval(3600)

        // Offline create -> draftPendingPublish status notice, no share URL.
        await mock.setCreateSendHandler { _, draft, _ in
            PlaintextSend(
                id: "local-draft-1",
                accessID: "",
                type: draft.type,
                name: draft.name,
                text: draft.text,
                revisionDate: now,
                deletionDate: draft.deletionDate,
                shareURL: nil,
                publicationState: .draftPendingPublish
            )
        }
        let draft = try await vm.createSend(
            accountID: "acct-1",
            draft: SendDraftInput(
                type: .text,
                name: "Offline Draft",
                text: "body",
                deletionDate: future
            )
        )
        #expect(draft.shareURL == nil)
        #expect(vm.statusMessage?.contains("Saved on this device") == true)

        // Offline delete on a published Send -> core retains it as `.revocationPending`.
        let publishedSend = PlaintextSend(
            id: "srv-1",
            accessID: "acc-1",
            type: .text,
            name: "Published Send",
            text: "live",
            revisionDate: now,
            deletionDate: future,
            shareURL: "https://vault.example.com/#/send/acc-1/key",
            publicationState: .published
        )
        let revokingSend = PlaintextSend(
            id: "srv-1",
            accessID: "acc-1",
            type: .text,
            name: "Published Send",
            text: "live",
            revisionDate: now,
            deletionDate: future,
            shareURL: nil,
            publicationState: .revocationPending
        )
        await mock.setSends([publishedSend])
        await vm.load(accountID: "acct-1")
        #expect(vm.sends.count == 1)
        #expect(vm.sends[0].publicationState == .published)

        await mock.setDeleteSendHandler { _, _ in
            await mock.setSends([revokingSend])
        }
        try await vm.deleteSend(accountID: "acct-1", sendID: "srv-1")
        #expect(vm.sends.count == 1)
        #expect(vm.sends[0].publicationState == .revocationPending)
        #expect(vm.sends[0].shareURL == nil)
        #expect(vm.statusMessage == "Revocation pending; the link may still work.")
    }
}
