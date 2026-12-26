import SwiftUI
import VaultBase

/// Shared sheet-presentation token wrapping an `ItemEditViewModel` across iOS and macOS.
public struct EditSheetToken: Identifiable {
    public let viewModel: ItemEditViewModel
    public var id: ObjectIdentifier { ObjectIdentifier(viewModel) }

    public init(viewModel: ItemEditViewModel) {
        self.viewModel = viewModel
    }
}

public extension View {
    /// Unified `ItemEditSheet` hosting modifier shared across macOS and iOS workspaces.
    func vaultItemEditSheet(
        token: Binding<EditSheetToken?>,
        store: VaultStore,
        onSaved: @escaping @MainActor (PlaintextCipher) -> Void = { _ in }
    ) -> some View {
        sheet(item: token) { active in
            ItemEditSheet(
                viewModel: active.viewModel,
                onSaved: { saved in
                    active.viewModel.clear()
                    if token.wrappedValue?.id == active.id {
                        token.wrappedValue = nil
                    }
                    if let savedID = saved.id {
                        store.selectedCipherID = savedID
                    }
                    store.toastCoordinator.show(message: String(localized: "Saved", bundle: .module))
                    onSaved(saved)
                },
                onCancel: {
                    active.viewModel.clear()
                    if token.wrappedValue?.id == active.id {
                        token.wrappedValue = nil
                    }
                }
            )
            .onDisappear {
                if !active.viewModel.isSaving {
                    active.viewModel.clear()
                }
            }
        }
    }
}
