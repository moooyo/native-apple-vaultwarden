import SwiftUI
import UniformTypeIdentifiers
import VaultBase
import VaultCore

/// Cross-platform Import & Export screen for iPhone (`iPhone-ImportExport`) and iPad Settings (`iPad-Settings`),
/// plus dedicated macOS Import (`560×264`, `CHANGES §4`) and Export (`560×336`, `CHANGES §3`) sheets.
public struct ImportExportScreen: View {
    public enum Mode: String, CaseIterable, Identifiable {
        case importVault
        case exportVault
        public var id: String { rawValue }
    }

    private let store: VaultStore
    private let embedded: Bool
    @State private var mode: Mode = .importVault
    @State private var importSource: VaultImportSource = .bitwardenJSON
    @State private var importTargetSelection: String = "__preserve__"
    @State private var exportFormat: VaultExportFormat = .json
    @State private var filePassword = ""
    @State private var masterPassword = ""
    @State private var isPickingImportFile = false
    @State private var exportDocument: ExportBinaryDocument?
    @State private var exportFilename = "openvault-export.json"
    @State private var isExportingFile = false
    @State private var isBusy = false
    @State private var statusMessage: String?
    @State private var errorMessage: String?

    public init(store: VaultStore, embedded: Bool = false) {
        self.store = store
        self.embedded = embedded
    }

    public var body: some View {
        Group {
            if embedded {
                contentBody
            } else {
                ScrollView {
                    contentBody
                        .padding(.horizontal, 16)
                        .padding(.top, 12)
                        .padding(.bottom, 32)
                }
                #if !os(macOS)
                .background(VaultTokens.Colors.groupedBackground)
                #endif
                .navigationTitle(Text("Import & Export", bundle: .module))
            }
        }
        .fileImporter(isPresented: $isPickingImportFile, allowedContentTypes: [.json, .commaSeparatedText, .data, .item]) { result in
            if case .success(let url) = result {
                Task { await performImport(fileURL: url) }
            }
        }
        .fileExporter(
            isPresented: $isExportingFile,
            document: exportDocument,
            contentType: exportFormat == .csv ? .commaSeparatedText : .json,
            defaultFilename: exportFilename
        ) { result in
            exportDocument = nil
            if case .success = result {
                statusMessage = String(localized: "Saved to Files", bundle: .module)
                masterPassword = ""
                filePassword = ""
            }
        }
    }

    private var contentBody: some View {
        VStack(alignment: .leading, spacing: 18) {
            Picker(String(localized: "Import or Export", bundle: .module), selection: $mode) {
                Text("Import", bundle: .module).tag(Mode.importVault)
                Text("Export", bundle: .module).tag(Mode.exportVault)
            }
            .pickerStyle(.segmented)
            .labelsHidden()

            if let errorMessage {
                ErrorBannerView(message: errorMessage)
            }
            if let statusMessage {
                StatusNoticeBannerView(message: statusMessage)
            }

            if mode == .importVault {
                importSection
            } else {
                exportSection
            }
        }
    }

    private var importSection: some View {
        let shape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)
        return VStack(alignment: .leading, spacing: 10) {
            VStack(spacing: 0) {
                HStack(spacing: 12) {
                    Text("Source", bundle: .module)
                        .font(.body)
                        .foregroundStyle(.primary)
                    Spacer(minLength: 8)
                    Menu {
                        ForEach(VaultImportSource.allCases) { src in
                            Button { importSource = src } label: {
                                if importSource == src {
                                    Label(src.localizedTitle, systemImage: "checkmark")
                                } else {
                                    Text(src.localizedTitle)
                                }
                            }
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Text(importSource.localizedTitle)
                                .font(.body)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                            Image(systemName: "chevron.up.chevron.down")
                                .imageScale(.small)
                                .foregroundStyle(Color.secondary.opacity(0.6))
                        }
                    }
                    .tint(.primary)
                    .menuIndicator(.hidden)
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)

                Divider().padding(.leading, 16)

                HStack(spacing: 12) {
                    Text("Destination Folder", bundle: .module)
                        .font(.body)
                        .foregroundStyle(.primary)
                    Spacer(minLength: 8)
                    let targetLabel: String = {
                        if importTargetSelection == "__preserve__" {
                            return String(localized: "Keep Original Folders", bundle: .module)
                        }
                        if importTargetSelection == "__new__" {
                            return String(localized: "New \"Imported Items\"", bundle: .module)
                        }
                        return store.folders.first(where: { $0.id == importTargetSelection })?.name
                            ?? String(localized: "Keep Original Folders", bundle: .module)
                    }()
                    Menu {
                        Button { importTargetSelection = "__preserve__" } label: {
                            if importTargetSelection == "__preserve__" {
                                Label(String(localized: "Keep Original Folders", bundle: .module), systemImage: "checkmark")
                            } else {
                                Text("Keep Original Folders", bundle: .module)
                            }
                        }
                        ForEach(store.folders) { f in
                            Button { importTargetSelection = f.id } label: {
                                if importTargetSelection == f.id {
                                    Label(f.name, systemImage: "checkmark")
                                } else {
                                    Text(f.name)
                                }
                            }
                        }
                        Button { importTargetSelection = "__new__" } label: {
                            if importTargetSelection == "__new__" {
                                Label(String(localized: "New \"Imported Items\"", bundle: .module), systemImage: "checkmark")
                            } else {
                                Text("New \"Imported Items\"", bundle: .module)
                            }
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Text(targetLabel)
                                .font(.body)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                            Image(systemName: "chevron.up.chevron.down")
                                .imageScale(.small)
                                .foregroundStyle(Color.secondary.opacity(0.6))
                        }
                    }
                    .tint(.primary)
                    .menuIndicator(.hidden)
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)
            }
            .background(VaultTokens.Colors.cardBackground, in: shape)

            Text(importSource.localizedDescription)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 16)

            Button {
                isPickingImportFile = true
            } label: {
                HStack(spacing: 8) {
                    if isBusy { ProgressView().controlSize(.small) }
                    Text("Choose File and Import…", bundle: .module)
                }
                .font(.body.weight(.semibold))
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .controlSize(.extraLarge)
            .disabled(isBusy)
            .padding(.top, 12)
        }
    }

    private var exportSection: some View {
        let shape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)
        let canExport = !isBusy && !masterPassword.isEmpty && (exportFormat != .encryptedJSON || !filePassword.isEmpty)

        return VStack(alignment: .leading, spacing: 10) {
            VStack(spacing: 0) {
                HStack {
                    Text("Format", bundle: .module).font(.body)
                    Spacer()
                    Picker(String(localized: "Format", bundle: .module), selection: $exportFormat) {
                        ForEach(VaultExportFormat.allCases) { fmt in
                            Text(fmt.localizedTitle).tag(fmt)
                        }
                    }
                    .labelsHidden()
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)

                if exportFormat == .encryptedJSON {
                    Divider().padding(.leading, 16)
                    HStack(spacing: 12) {
                        Text("File Password", bundle: .module)
                            .font(.body)
                            .frame(width: 96, alignment: .leading)
                        SecureField(String(localized: "Required", bundle: .module), text: $filePassword)
                            .textFieldStyle(.plain)
                    }
                    .padding(.horizontal, 16)
                    .frame(minHeight: 52)
                }

                Divider().padding(.leading, 16)
                HStack(spacing: 12) {
                    Text("Master Password", bundle: .module)
                        .font(.body)
                        .frame(width: 96, alignment: .leading)
                    SecureField(String(localized: "Re-enter to confirm", bundle: .module), text: $masterPassword)
                        .textFieldStyle(.plain)
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)
            }
            .background(VaultTokens.Colors.cardBackground, in: shape)

            Text(exportFooterText)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 16)

            Button {
                Task { await performExport() }
            } label: {
                HStack(spacing: 8) {
                    if isBusy { ProgressView().controlSize(.small) }
                    Text("Export…", bundle: .module)
                }
                .font(.body.weight(.semibold))
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .controlSize(.extraLarge)
            .disabled(!canExport)
            .padding(.top, 12)
        }
    }

    private var exportFooterText: String {
        let base = exportFormat.localizedDescription
        let unencryptedNote = exportFormat == .encryptedJSON
            ? ""
            : " " + String(localized: "This file is unencrypted. Delete it immediately after importing elsewhere.", bundle: .module)
        let excludedNote = " " + String(localized: "Attachments, Sends, and items in Trash are not exported.", bundle: .module)
        return base + unencryptedNote + excludedNote
    }

    private func resolvedTargetFolder() -> ImportTargetFolder {
        if importTargetSelection == "__preserve__" { return .preserveOriginal }
        if importTargetSelection == "__new__" { return .createNew(name: String(localized: "Imported Items", bundle: .module)) }
        return .existing(id: importTargetSelection)
    }

    private func performImport(fileURL: URL) async {
        isBusy = true
        errorMessage = nil
        statusMessage = nil
        defer { isBusy = false }

        let scoped = fileURL.startAccessingSecurityScopedResource()
        defer { if scoped { fileURL.stopAccessingSecurityScopedResource() } }
        do {
            let data = try Data(contentsOf: fileURL)
            let outcome = try await store.importVault(from: data, source: importSource, targetFolder: resolvedTargetFolder())
            statusMessage = String(localized: "Imported \(outcome.importedCount) items", bundle: .module)
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    private func performExport() async {
        isBusy = true
        errorMessage = nil
        statusMessage = nil
        defer { isBusy = false }
        do {
            let artifact = try await store.exportVault(
                format: exportFormat,
                masterPassword: masterPassword,
                filePassword: exportFormat == .encryptedJSON ? filePassword : nil
            )
            exportDocument = ExportBinaryDocument(data: artifact.data)
            exportFilename = artifact.suggestedFilename
            isExportingFile = true
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }
}

// MARK: - macOS Dedicated Import Sheet (`Mac-Import.dc.html`, `560×264`, `CHANGES-2026-12-18.md §4`)

#if os(macOS)
public struct MacImportSheet: View {
    private let store: VaultStore
    private let onDismiss: () -> Void

    @State private var source: VaultImportSource = .bitwardenJSON
    @State private var selectedFileURL: URL?
    @State private var targetSelection: String = "__preserve__"
    @State private var isPickingFile = false
    @State private var isImporting = false
    @State private var errorMessage: String?

    public init(store: VaultStore, onDismiss: @escaping () -> Void) {
        self.store = store
        self.onDismiss = onDismiss
    }

    public var body: some View {
        let cardShape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        VStack(alignment: .leading, spacing: 14) {
            Text("Import Items", bundle: .module)
                .font(.system(size: 16, weight: .bold))

            if let errorMessage {
                ErrorBannerView(message: errorMessage)
            }

            VStack(spacing: 0) {
                HStack {
                    Text("Source", bundle: .module).font(VaultTokens.Typography.macBody)
                    Spacer()
                    Picker(String(localized: "Source", bundle: .module), selection: $source) {
                        ForEach(VaultImportSource.allCases) { s in
                            Text(s.localizedTitle).tag(s)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 240)
                }
                .padding(.horizontal, 12)
                .frame(height: 38)

                Divider().padding(.leading, 12)

                HStack {
                    Text("File", bundle: .module).font(VaultTokens.Typography.macBody)
                    Spacer()
                    if let url = selectedFileURL {
                        Text(url.lastPathComponent)
                            .font(VaultTokens.Typography.macBody)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    Button { isPickingFile = true } label: {
                        Text("Choose File…", bundle: .module)
                    }
                    .buttonStyle(.bordered)
                    .buttonBorderShape(.capsule)
                    .controlSize(.small)
                }
                .padding(.horizontal, 12)
                .frame(height: 38)

                Divider().padding(.leading, 12)

                HStack {
                    Text("Destination Folder", bundle: .module).font(VaultTokens.Typography.macBody)
                    Spacer()
                    Picker(String(localized: "Destination Folder", bundle: .module), selection: $targetSelection) {
                        Text("Keep Original Folders", bundle: .module).tag("__preserve__")
                        ForEach(store.folders) { f in
                            Text(f.name).tag(f.id)
                        }
                        Text("New \"Imported Items\"", bundle: .module).tag("__new__")
                    }
                    .labelsHidden()
                    .frame(width: 240)
                }
                .padding(.horizontal, 12)
                .frame(height: 38)
            }
            .background(VaultTokens.Colors.cardBackground, in: cardShape)
            .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))

            // Single concise sentence for the selected source only (`CHANGES-2026-12-18.md §4`)
            Text(source.localizedDescription)
                .font(VaultTokens.Typography.macFootnote)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)

            Spacer(minLength: 0)

            HStack {
                Spacer()
                Button(role: .cancel, action: onDismiss) {
                    Text("Cancel", bundle: .module)
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .keyboardShortcut(.cancelAction)

                Button { Task { await runImport() } } label: {
                    if isImporting { ProgressView().controlSize(.small) }
                    else { Text("Import", bundle: .module) }
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .disabled(selectedFileURL == nil || isImporting)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 560, height: 264)
        .background(VaultTokens.Colors.groupedBackground)
        .macScreenCaptureProtected()
        .fileImporter(isPresented: $isPickingFile, allowedContentTypes: [.json, .commaSeparatedText, .data, .item]) { result in
            if case .success(let url) = result { selectedFileURL = url }
        }
    }

    private func runImport() async {
        guard let url = selectedFileURL else { return }
        isImporting = true
        errorMessage = nil
        defer { isImporting = false }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let target: ImportTargetFolder = if targetSelection == "__preserve__" {
            .preserveOriginal
        } else if targetSelection == "__new__" {
            .createNew(name: String(localized: "Imported Items", bundle: .module))
        } else {
            .existing(id: targetSelection)
        }
        do {
            let data = try Data(contentsOf: url)
            _ = try await store.importVault(from: data, source: source, targetFolder: target)
            onDismiss()
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }
}

// MARK: - macOS Dedicated Export Sheet (`Mac-Export.dc.html`, `560×336`, `CHANGES-2026-12-18.md §3`)

public struct MacExportSheet: View {
    private let store: VaultStore
    private let onDismiss: () -> Void

    @State private var format: VaultExportFormat = .json
    @State private var filePassword = ""
    @State private var confirmFilePassword = ""
    @State private var masterPassword = ""
    @State private var isExporting = false
    @State private var exportDocument: ExportBinaryDocument?
    @State private var exportFilename = "openvault-export.json"
    @State private var showExporter = false
    @State private var errorMessage: String?

    public init(store: VaultStore, onDismiss: @escaping () -> Void) {
        self.store = store
        self.onDismiss = onDismiss
    }

    private var canExport: Bool {
        guard !isExporting, !masterPassword.isEmpty else { return false }
        if format == .encryptedJSON {
            return !filePassword.isEmpty && filePassword == confirmFilePassword
        }
        return true
    }

    public var body: some View {
        let cardShape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        let itemCount = store.activeCount() + store.archivedCount
        let folderCount = store.folders.count

        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Export Vault", bundle: .module)
                    .font(.system(size: 16, weight: .bold))
                Text("\(itemCount) items · \(folderCount) folders", bundle: .module)
                    .font(VaultTokens.Typography.macSubheadline)
                    .foregroundStyle(.secondary)
            }

            if let errorMessage {
                ErrorBannerView(message: errorMessage)
            }

            // Card 1: Format (+ File Password when Encrypted JSON)
            VStack(spacing: 0) {
                HStack {
                    Text("Format", bundle: .module).font(VaultTokens.Typography.macBody)
                    Spacer()
                    Picker(String(localized: "Export Format", bundle: .module), selection: $format) {
                        ForEach(VaultExportFormat.allCases) { f in
                            Text(f.macLocalizedTitle).tag(f)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 240)
                }
                .padding(.horizontal, 12)
                .frame(height: 38)

                if format == .encryptedJSON {
                    Divider().padding(.leading, 12)
                    HStack {
                        Text("File Password", bundle: .module).font(VaultTokens.Typography.macBody)
                        Spacer()
                        SecureField("", text: $filePassword)
                            .textFieldStyle(.plain)
                            .multilineTextAlignment(.trailing)
                            .frame(width: 240)
                    }
                    .padding(.horizontal, 12)
                    .frame(height: 38)

                    Divider().padding(.leading, 12)
                    HStack {
                        Text("Confirm File Password", bundle: .module).font(VaultTokens.Typography.macBody)
                        Spacer()
                        SecureField("", text: $confirmFilePassword)
                            .textFieldStyle(.plain)
                            .multilineTextAlignment(.trailing)
                            .frame(width: 240)
                    }
                    .padding(.horizontal, 12)
                    .frame(height: 38)
                }
            }
            .background(VaultTokens.Colors.cardBackground, in: cardShape)
            .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))

            Text(format.localizedDescription)
                .font(VaultTokens.Typography.macFootnote)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)

            // Card 2 (plaintext only): Dedicated 1-line unencrypted warning card (`Mac-Export.dc.html` + `CHANGES §3`)
            if format != .encryptedJSON {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 13))
                        .foregroundStyle(.orange)
                    (Text("File is unencrypted", bundle: .module).fontWeight(.semibold).foregroundStyle(.primary)
                        + Text(" — ", bundle: .module).foregroundStyle(.secondary)
                        + Text("delete it immediately after importing elsewhere.", bundle: .module).foregroundStyle(.secondary))
                        .font(VaultTokens.Typography.macFootnote)
                        .lineLimit(1)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 12)
                .frame(height: 36)
                .background(VaultTokens.Colors.cardBackground, in: cardShape)
                .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))
            }

            // Card 3: Master Password confirmation (`Mac-Export.dc.html:38-45`)
            VStack(spacing: 0) {
                HStack {
                    Text("Master Password", bundle: .module).font(VaultTokens.Typography.macBody)
                    Spacer()
                    SecureField(String(localized: "Re-enter to confirm", bundle: .module), text: $masterPassword)
                        .textFieldStyle(.plain)
                        .multilineTextAlignment(.trailing)
                        .frame(width: 240)
                }
                .padding(.horizontal, 12)
                .frame(height: 38)
            }
            .background(VaultTokens.Colors.cardBackground, in: cardShape)
            .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))

            Text("Attachments, Sends, and items in Trash are not exported.", bundle: .module)
                .font(VaultTokens.Typography.macFootnote)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)

            Spacer(minLength: 0)

            HStack {
                Spacer()
                Button(role: .cancel, action: onDismiss) {
                    Text("Cancel", bundle: .module)
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .keyboardShortcut(.cancelAction)

                Button { Task { await runExport() } } label: {
                    if isExporting { ProgressView().controlSize(.small) }
                    else { Text("Export…", bundle: .module) }
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .disabled(!canExport)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 560, height: format == .encryptedJSON ? 412 : 336)
        .background(VaultTokens.Colors.groupedBackground)
        .macScreenCaptureProtected()
        .fileExporter(
            isPresented: $showExporter,
            document: exportDocument,
            contentType: format == .csv ? .commaSeparatedText : .json,
            defaultFilename: exportFilename
        ) { result in
            exportDocument = nil
            if case .success = result {
                store.toastCoordinator.show(message: String(localized: "Vault exported", bundle: .module))
                onDismiss()
            }
        }
    }

    private func runExport() async {
        isExporting = true
        errorMessage = nil
        defer { isExporting = false }
        do {
            let artifact = try await store.exportVault(
                format: format,
                masterPassword: masterPassword,
                filePassword: format == .encryptedJSON ? filePassword : nil
            )
            exportDocument = ExportBinaryDocument(data: artifact.data)
            exportFilename = artifact.suggestedFilename
            showExporter = true
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }
}
#endif

// MARK: - Localized Labels (`CHANGES-2026-12-18.md §3 & §4`)

extension VaultImportSource {
    var localizedTitle: String {
        switch self {
        case .bitwardenJSON: String(localized: "Bitwarden (JSON)", bundle: .module)
        case .bitwardenCSV: String(localized: "Bitwarden (CSV)", bundle: .module)
        case .applePasswordsCSV: String(localized: "Apple Passwords (CSV)", bundle: .module)
        case .chromeEdgeCSV: String(localized: "Chrome or Edge (CSV)", bundle: .module)
        case .onePassword1PUX: String(localized: "1Password (1PUX)", bundle: .module)
        }
    }

    var localizedDescription: String {
        switch self {
        case .bitwardenJSON:
            String(localized: "Includes all items and folders.", bundle: .module)
        case .bitwardenCSV:
            String(localized: "Includes only logins and secure notes.", bundle: .module)
        case .applePasswordsCSV:
            String(localized: "Includes websites, usernames, passwords, notes, and verification keys.", bundle: .module)
        case .chromeEdgeCSV:
            String(localized: "Includes only websites, usernames, and passwords.", bundle: .module)
        case .onePassword1PUX:
            String(localized: "Other types are converted to secure notes.", bundle: .module)
        }
    }
}

extension VaultExportFormat {
    var localizedTitle: String {
        switch self {
        case .json: "JSON"
        case .encryptedJSON: String(localized: "Encrypted JSON", bundle: .module)
        case .csv: "CSV"
        }
    }

    var macLocalizedTitle: String {
        switch self {
        case .json: "JSON"
        case .encryptedJSON: String(localized: "Encrypted JSON (File Password)", bundle: .module)
        case .csv: "CSV"
        }
    }

    var localizedDescription: String {
        switch self {
        case .json:
            String(localized: "Includes all items and folders.", bundle: .module)
        case .encryptedJSON:
            String(localized: "Requires the file password when importing; can be imported into any account.", bundle: .module)
        case .csv:
            String(localized: "Includes only logins and secure notes.", bundle: .module)
        }
    }
}

struct ExportBinaryDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.json, .commaSeparatedText, .data] }
    let data: Data

    init(data: Data) { self.data = data }
    init(configuration: ReadConfiguration) throws {
        self.data = configuration.file.regularFileContents ?? Data()
    }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}
