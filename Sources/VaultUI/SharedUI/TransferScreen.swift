import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Active pane in `TransferScreen`.
public enum TransferWorkspaceMode: String, CaseIterable, Sendable, Equatable, Hashable {
    case importVault
    case exportVault
}

/// Vault import and master-password-gated export screen supporting all 6 import formats
/// and explicit cleartext & exclusion disclosures before writing export files (§5.16, §7.10).
public struct TransferScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.scenePhase) private var scenePhase

    private let viewModel: TransferViewModel
    private let accountID: String
    private let folders: [FolderSummary]
    private let lockedMode: TransferWorkspaceMode?
    private let accountEmail: String?
    private let itemCount: Int?

    @State private var selectedMode: TransferWorkspaceMode
    @State private var confirmExportPassword: String = ""
    @State private var lastExportSaved: Bool?
    @State private var lastExportSummary: (excludedAttachments: Int, excludedTrash: Int)?
    @State private var lastPickedFileName: String?
    @State private var fileOperationError: String?
    @State private var discardJob: UnfinishedImport?
    @State private var showReview = false

    public init(
        viewModel: TransferViewModel,
        accountID: String,
        folders: [FolderSummary],
        lockedMode: TransferWorkspaceMode? = nil,
        accountEmail: String? = nil,
        itemCount: Int? = nil
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.folders = folders
        self.lockedMode = lockedMode
        self.accountEmail = accountEmail
        self.itemCount = itemCount
        self._selectedMode = State(initialValue: lockedMode ?? .importVault)
    }

    private var activeMode: TransferWorkspaceMode {
        lockedMode ?? selectedMode
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        VStack(spacing: 0) {
            #if os(macOS)
            if lockedMode == nil {
                Picker(selection: $selectedMode) {
                    Text("Import", bundle: .module).tag(TransferWorkspaceMode.importVault)
                    Text("Export", bundle: .module).tag(TransferWorkspaceMode.exportVault)
                } label: {
                    Text("Transfer Mode", bundle: .module)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(maxWidth: 260)
                .padding(.top, VaultTokens.Spacing.lg)
                .padding(.bottom, VaultTokens.Spacing.xs)
            }
            #endif

            Form {
                #if !os(macOS)
                if lockedMode == nil {
                    Section {
                        Picker(selection: $selectedMode) {
                            Text("Import", bundle: .module).tag(TransferWorkspaceMode.importVault)
                            Text("Export", bundle: .module).tag(TransferWorkspaceMode.exportVault)
                        } label: {
                            Text("Transfer Mode", bundle: .module)
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                        .listRowBackground(Color.clear)
                        .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                    }
                    .vaultHaptic(.selection, trigger: selectedMode)
                }
                #endif

                if let error = fileOperationError ?? viewModel.errorMessage {
                    Section {
                        ErrorBannerView(message: error)
                    }
                }

                switch activeMode {
                case .importVault:
                    importSection(viewModel: viewModel)
                case .exportVault:
                    exportSection(viewModel: viewModel)
                }
            }
            .formStyle(.grouped)
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .navigationTitle(navigationTitleText)
        .task(id: accountID) { await viewModel.refreshJobs(accountID: accountID) }
        .alert(Text("Review Import", bundle: .module), isPresented: $showReview, presenting: viewModel.review) { _ in
            Button(role: .cancel) { viewModel.cancelReview() } label: { Text("Cancel", bundle: .module) }
            Button { Task { await viewModel.confirmReview(accountID: accountID) } } label: { Text("Import", bundle: .module) }
        } message: { review in
            Text("Items: \(review.items). Folders: \(review.folders). Skipped: \(review.skipped). Previously imported: \(review.previouslyCommitted). Organization bindings removed: \(review.organizationBindingsRemoved).", bundle: .module)
        }
        .alert(item: $discardJob) { job in
            Alert(
                title: Text("Forget Import Progress?", bundle: .module),
                message: Text("Already imported items will remain. Importing the file again may create duplicates.", bundle: .module),
                primaryButton: .destructive(Text("Forget Progress", bundle: .module)) {
                    Task { await viewModel.forgetJob(accountID: accountID, jobID: job.id) }
                },
                secondaryButton: .cancel(Text("Cancel", bundle: .module))
            )
        }
        .onChange(of: selectedMode) { _, _ in
            fileOperationError = nil
            viewModel.errorMessage = nil
        }
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase != .active {
                confirmExportPassword = ""
                viewModel.handleSceneDeactivation()
            }
        }
        .onDisappear {
            // Release any imported plaintext ciphers or export bytes from UI memory once dismissed.
            confirmExportPassword = ""
            viewModel.clear()
        }
    }

    private var navigationTitleText: Text {
        switch lockedMode {
        case .importVault:
            return Text("Import Vault", bundle: .module)
        case .exportVault:
            return Text("Export Vault", bundle: .module)
        case nil:
            return Text("Import & Export", bundle: .module)
        }
    }

    // MARK: - Import Section

    @ViewBuilder
    private func importSection(viewModel: TransferViewModel) -> some View {
        @Bindable var viewModel = viewModel

        if !viewModel.unfinished.isEmpty {
            Section {
                ForEach(viewModel.unfinished) { job in
                    VStack(alignment: .leading) {
                        job.format.labelText
                        Text(job.updatedAt, style: .date).font(.caption)
                        Text("\(job.remaining) items remaining", bundle: .module)
                        Button(role: .destructive) { discardJob = job } label: { Text("Forget Progress", bundle: .module) }
                            .disabled(viewModel.isImporting)
                    }
                }
            } header: { Text("Unfinished Imports", bundle: .module) }
            footer: { Text("Select the same file, format, and destination to resume.", bundle: .module) }
        }
        Section {
            Picker(selection: $viewModel.selectedImportFormat) {
                ForEach(TransferImportFormat.allCases, id: \.self) { format in
                    format.labelText.tag(format)
                }
            } label: {
                Text("Source Format", bundle: .module)
            }
            .pickerStyle(.menu)

            if viewModel.selectedImportFormat == .bitwardenEncryptedJSON {
                SecureField(
                    text: $viewModel.importPassword,
                    prompt: Text("File decryption password", bundle: .module)
                ) {
                    Text("Import Password", bundle: .module)
                }
                .privacySensitive()
            }

            Picker(selection: $viewModel.destinationFolderID) {
                Text("Keep Original", bundle: .module)
                    .tag(Optional<String>.none)
                ForEach(folders) { folder in
                    Text(folder.name)
                        .tag(Optional(folder.id))
                }
            } label: {
                Text("Folder", bundle: .module)
            }
            .pickerStyle(.menu)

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

            if viewModel.isImporting {
                if let progress = viewModel.progress {
                    Text("Imported \(progress.completed) of \(progress.total) items", bundle: .module)
                }
                Button(role: .cancel) {
                    viewModel.cancelImport()
                } label: {
                    Text("Cancel", bundle: .module)
                }
            }

            if let result = viewModel.lastImportResult {
                importResultCard(result: result)
            }
        } header: {
            Text("Import Vault", bundle: .module)
        } footer: {
            Text(
                "Duplicate items will not be merged automatically.",
                bundle: .module
            )
        }
    }

    private func importResultCard(result: TransferImportSummary) -> some View {
        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
            HStack(spacing: VaultTokens.Spacing.xs) {
                Image(systemName: "checkmark.circle.fill")
                    .foregroundStyle(VaultTokens.Colors.strong)
                    .accessibilityHidden(true)
                if let fileName = lastPickedFileName {
                    Text("Imported from \(fileName)", bundle: .module)
                        .font(VaultTokens.Typography.subheadline.weight(.semibold))
                } else {
                    Text("Import Complete", bundle: .module)
                        .font(VaultTokens.Typography.subheadline.weight(.semibold))
                }
            }

            Text(
                "Items: \(result.importedCipherCount) · Folders: \(result.importedFolderCount) · Skipped: \(result.skippedCount)",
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
        .accessibilityElement(children: .combine)
    }

    // MARK: - Export Section

    @ViewBuilder
    private func exportSection(viewModel: TransferViewModel) -> some View {
        @Bindable var viewModel = viewModel

        Section {
            if let accountEmail, let itemCount {
                Text(
                    "Exporting \(accountEmail)'s personal vault (\(itemCount) items, \(folders.count) folders).",
                    bundle: .module
                )
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(.secondary)
            }

            Picker(selection: $viewModel.selectedExportFormat) {
                ForEach(TransferExportFormat.allCases, id: \.self) { format in
                    format.labelText.tag(format)
                }
            } label: {
                Text("Export Format", bundle: .module)
            }
            .pickerStyle(.menu)

            Text(exportFormatDescription(for: viewModel.selectedExportFormat), bundle: .module)
                .font(VaultTokens.Typography.caption)
                .foregroundStyle(.secondary)

            if viewModel.selectedExportFormat.requiresFullMaterialization {
                Text(
                    "Encrypted JSON exports must fit within 24 MiB of plaintext (32 MiB encrypted).",
                    bundle: .module
                )
                .font(VaultTokens.Typography.caption)
                .foregroundStyle(.secondary)
            }

            if viewModel.selectedExportFormat.isUnencrypted {
                HStack(alignment: .top, spacing: VaultTokens.Spacing.sm) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(VaultTokens.Colors.weak)
                        .accessibilityHidden(true)
                    Text(
                        "Warning: This format exports your vault in unencrypted plaintext. Anyone with access to the file can read your passwords.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(VaultTokens.Colors.weak)
                }
                .padding(.vertical, VaultTokens.Spacing.xxs)
                .accessibilityElement(children: .combine)
            }

            if viewModel.selectedExportFormat == .bitwardenEncryptedJSON {
                SecureField(
                    text: $viewModel.exportEncryptionPassword,
                    prompt: Text("Password to encrypt export file", bundle: .module)
                ) {
                    Text("File Password", bundle: .module)
                }
                .privacySensitive()

                SecureField(
                    text: $confirmExportPassword,
                    prompt: Text("Re-enter file password", bundle: .module)
                ) {
                    Text("Confirm File Password", bundle: .module)
                }
                .privacySensitive()

                if !confirmExportPassword.isEmpty && confirmExportPassword != viewModel.exportEncryptionPassword {
                    Text("File passwords do not match.", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(VaultTokens.Colors.weak)
                }
            }

            SecureField(
                text: $viewModel.exportMasterPassword,
                prompt: Text("Enter master password", bundle: .module)
            ) {
                Text("Master Password", bundle: .module)
            }
            .privacySensitive()
            .onSubmit {
                if canExport(viewModel: viewModel) {
                    runExport()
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

            if viewModel.isExporting {
                Button(role: .cancel) {
                    confirmExportPassword = ""
                    viewModel.cancelExport()
                } label: {
                    Text("Cancel", bundle: .module)
                }
            }

            if let summary = lastExportSummary, lastExportSaved == true {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                    Label {
                        Text("Vault Export Saved", bundle: .module)
                            .font(VaultTokens.Typography.subheadline.weight(.semibold))
                    } icon: {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(VaultTokens.Colors.strong)
                    }

                    Text(
                        "Excluded attachments: \(summary.excludedAttachments) · Excluded trashed items: \(summary.excludedTrash)",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
                }
                .padding(.vertical, VaultTokens.Spacing.xs)
                .accessibilityElement(children: .combine)
            }
        } header: {
            Text("Export Vault", bundle: .module)
        } footer: {
            Text("Attachments, Sends, and items in Trash are not exported.", bundle: .module)
        }
    }

    private func exportFormatDescription(for format: TransferExportFormat) -> LocalizedStringKey {
        switch format {
        case .bitwardenEncryptedJSON:
            return "Encrypted with a password you choose. Compatible with Bitwarden and Vaultwarden."
        case .bitwardenJSON:
            return "Complete vault structure including folders, cards, identities, and SSH keys in plaintext JSON."
        case .bitwardenCSV:
            return "Plaintext spreadsheet containing only login and secure note fields."
        }
    }

    // MARK: - Actions

    private func canExport(viewModel: TransferViewModel) -> Bool {
        guard !viewModel.isExporting else { return false }
        guard !viewModel.exportMasterPassword.isEmpty else { return false }
        if viewModel.selectedExportFormat == .bitwardenEncryptedJSON {
            return !viewModel.exportEncryptionPassword.isEmpty
                && confirmExportPassword == viewModel.exportEncryptionPassword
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
                try await viewModel.prepareReview(accountID: accountID, data: picked.data)
                showReview = true
            } catch is CancellationError {
                // Cooperative cancellation leaves already-committed batches persisted and resumable.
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
        lastExportSummary = nil
        Task {
            defer {
                confirmExportPassword = ""
                viewModel.clearExportPayload()
            }
            do {
                let staged = try await viewModel.exportVaultToFile(accountID: accountID)
                defer { viewModel.releaseExportFile(staged) }
                let suggestedName = "openvault-export.\(staged.suggestedFileExtension)"
                let saved = try await platformBridge.saveExportFile(
                    at: staged.fileURL,
                    suggestedName: suggestedName
                )
                lastExportSaved = saved
                if saved {
                    lastExportSummary = (
                        excludedAttachments: staged.excludedAttachmentsCount,
                        excludedTrash: staged.excludedTrashCount
                    )
                }
            } catch is CancellationError {
                // Export cancelled before completion; staged temporary file is securely removed.
            } catch {
                if viewModel.errorMessage == nil {
                    fileOperationError = error.localizedDescription
                }
            }
        }
    }
}
