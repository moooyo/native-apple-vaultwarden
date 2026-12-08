import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultProtocol
import VaultTransfer
import VaultViewModels

/// Vault import and master-password-gated export screen supporting all 6 import formats
/// and explicit cleartext & exclusion disclosures before writing export files.
public struct TransferScreen: View {
    @Environment(\.platformBridge) private var platformBridge

    private let viewModel: TransferViewModel
    private let accountID: String
    private let folders: [FolderSummary]

    @State private var lastExportSaved: Bool?
    @State private var lastPickedFileName: String?
    @State private var fileOperationError: String?

    public init(
        viewModel: TransferViewModel,
        accountID: String,
        folders: [FolderSummary]
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.folders = folders
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        Form {
            if let error = fileOperationError ?? viewModel.errorMessage {
                Section {
                    ErrorBannerView(message: error)
                }
            }

            importSection(viewModel: viewModel)
            exportSection(viewModel: viewModel)
        }
        .formStyle(.grouped)
        .navigationTitle(Text("Import & Export", bundle: .module))
    }

    // MARK: - Import Section

    @ViewBuilder
    private func importSection(viewModel: TransferViewModel) -> some View {
        @Bindable var viewModel = viewModel

        Section {
            Picker(selection: $viewModel.selectedImportFormat) {
                ForEach(TransferImportFormat.allCases, id: \.self) { format in
                    format.labelText.tag(format)
                }
            } label: {
                Text("Source Format", bundle: .module)
            }

            if viewModel.selectedImportFormat == .bitwardenEncryptedJSON {
                SecureField(
                    text: $viewModel.importPassword,
                    prompt: Text("File decryption password", bundle: .module)
                ) {
                    Text("Import Password", bundle: .module)
                }
            }

            Picker(selection: $viewModel.destinationFolderID) {
                Text("Keep Original Folders", bundle: .module)
                    .tag(Optional<String>.none)
                ForEach(folders) { folder in
                    Text(folder.name)
                        .tag(Optional(folder.id))
                }
            } label: {
                Text("Destination Folder", bundle: .module)
            }

            ProminentActionButton(
                "Choose File & Import",
                bundle: .module,
                systemImage: "square.and.arrow.down",
                isLoading: viewModel.isImporting
            ) {
                runImport()
            }
            .disabled(
                viewModel.isImporting
                    || (viewModel.selectedImportFormat == .bitwardenEncryptedJSON
                        && viewModel.importPassword.isEmpty)
            )

            if let result = viewModel.lastImportResult {
                importResultCard(result: result)
            }
        } header: {
            Text("Import Vault", bundle: .module)
        } footer: {
            Text(
                "Imported items are encrypted locally before syncing to your server.",
                bundle: .module
            )
        }
    }

    private func importResultCard(result: TransferImportResult) -> some View {
        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
            HStack(spacing: VaultTokens.Spacing.xs) {
                Image(systemName: "checkmark.circle.fill")
                    .foregroundStyle(VaultTokens.Colors.strong)
                if let fileName = lastPickedFileName {
                    Text("Imported from \(fileName)", bundle: .module)
                        .font(VaultTokens.Typography.subheadline.weight(.semibold))
                } else {
                    Text("Import Complete", bundle: .module)
                        .font(VaultTokens.Typography.subheadline.weight(.semibold))
                }
            }

            Text(
                "Items: \(result.ciphers.count) · Folders: \(result.folders.count) · Skipped: \(result.skippedCount)",
                bundle: .module
            )
            .font(VaultTokens.Typography.footnote)
            .foregroundStyle(.secondary)

            if !result.warnings.isEmpty {
                ForEach(Array(result.warnings.prefix(5).enumerated()), id: \.offset) { _, warning in
                    Text(warning)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(VaultTokens.Colors.fair)
                }
            }
        }
        .padding(.vertical, VaultTokens.Spacing.xs)
    }

    // MARK: - Export Section

    @ViewBuilder
    private func exportSection(viewModel: TransferViewModel) -> some View {
        @Bindable var viewModel = viewModel

        Section {
            Picker(selection: $viewModel.selectedExportFormat) {
                ForEach(TransferExportFormat.allCases, id: \.self) { format in
                    format.labelText.tag(format)
                }
            } label: {
                Text("Export Format", bundle: .module)
            }

            if viewModel.selectedExportFormat.isUnencrypted {
                HStack(alignment: .top, spacing: VaultTokens.Spacing.sm) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(VaultTokens.Colors.fair)
                    Text(
                        "Warning: This format exports your vault in unencrypted plaintext. Anyone with access to the file can read your passwords.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(.primary)
                }
                .padding(.vertical, VaultTokens.Spacing.xxs)
            }

            HStack(alignment: .top, spacing: VaultTokens.Spacing.sm) {
                Image(systemName: "info.circle")
                    .foregroundStyle(.secondary)
                Text(
                    "Exports exclude file attachments, Sends, and items in Trash. CSV exports contain only login and secure note fields.",
                    bundle: .module
                )
                .font(VaultTokens.Typography.caption)
                .foregroundStyle(.secondary)
            }
            .padding(.vertical, VaultTokens.Spacing.xxs)

            SecureField(
                text: $viewModel.exportMasterPassword,
                prompt: Text("Confirm master password", bundle: .module)
            ) {
                Text("Master Password", bundle: .module)
            }

            if viewModel.selectedExportFormat == .bitwardenEncryptedJSON {
                SecureField(
                    text: $viewModel.exportEncryptionPassword,
                    prompt: Text("Password to encrypt export file", bundle: .module)
                ) {
                    Text("Export Password", bundle: .module)
                }
            }

            ProminentActionButton(
                "Export Vault",
                bundle: .module,
                systemImage: "square.and.arrow.up",
                isLoading: viewModel.isExporting
            ) {
                runExport()
            }
            .disabled(!canExport(viewModel: viewModel))

            if let payload = viewModel.lastExportPayload, lastExportSaved == true {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                    Label {
                        Text("Vault Export Saved", bundle: .module)
                            .font(VaultTokens.Typography.subheadline.weight(.semibold))
                    } icon: {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(VaultTokens.Colors.strong)
                    }

                    Text(
                        "Excluded attachments: \(payload.excludedAttachmentsCount) · Excluded trashed items: \(payload.excludedTrashCount)",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
                }
                .padding(.vertical, VaultTokens.Spacing.xs)
            }
        } header: {
            Text("Export Vault", bundle: .module)
        }
    }

    // MARK: - Actions

    private func canExport(viewModel: TransferViewModel) -> Bool {
        guard !viewModel.isExporting else { return false }
        guard !viewModel.exportMasterPassword.isEmpty else { return false }
        if viewModel.selectedExportFormat == .bitwardenEncryptedJSON {
            return !viewModel.exportEncryptionPassword.isEmpty
        }
        return true
    }

    private func runImport() {
        fileOperationError = nil
        Task {
            do {
                guard let picked = try await platformBridge.pickImportFile() else {
                    return
                }
                lastPickedFileName = picked.fileName
                _ = try await viewModel.importVault(accountID: accountID, data: picked.data)
            } catch {
                if viewModel.errorMessage == nil {
                    fileOperationError = error.localizedDescription
                }
            }
        }
    }

    private func runExport() {
        fileOperationError = nil
        lastExportSaved = nil
        Task {
            do {
                let payload = try await viewModel.exportVault(accountID: accountID)
                let suggestedName = "openvault-export.\(payload.suggestedFileExtension)"
                lastExportSaved = try await platformBridge.saveExportFile(
                    payload.data,
                    suggestedName: suggestedName
                )
            } catch {
                if viewModel.errorMessage == nil {
                    fileOperationError = error.localizedDescription
                }
            }
        }
    }
}
