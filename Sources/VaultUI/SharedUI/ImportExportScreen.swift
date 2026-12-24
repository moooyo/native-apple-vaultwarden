import Darwin
import SwiftUI
import UniformTypeIdentifiers
import VaultBase
import VaultCore

/// Reads a local regular file with symlink rejection (`O_NOFOLLOW`), FIFO/device/directory rejection (`S_ISREG`),
/// and a hard byte cap to prevent OOM DoS during import or QR image decoding.
enum VaultBoundedFileReader {
    static func readRegularFile(at url: URL, maxBytes: Int) throws -> Data {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }

        guard url.isFileURL else {
            throw VaultCoreError.invalidInput(
                String(localized: "The selected item is not a local file.", bundle: .module)
            )
        }

        let fd = url.withUnsafeFileSystemRepresentation { fsPath -> Int32 in
            guard let fsPath else { return -1 }
            return Darwin.open(fsPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        }
        if fd < 0 {
            let err = errno
            if err == ELOOP {
                throw VaultCoreError.invalidInput(
                    String(localized: "Symbolic links cannot be imported.", bundle: .module)
                )
            }
            throw POSIXError(POSIXErrorCode(rawValue: err) ?? .EIO)
        }
        defer { Darwin.close(fd) }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw VaultCoreError.invalidInput(
                String(localized: "Only regular files can be imported.", bundle: .module)
            )
        }

        let maxMB = max(1, maxBytes / (1024 * 1024))
        if st.st_size > Int64(maxBytes) {
            throw VaultCoreError.invalidInput(
                String(localized: "The selected file exceeds the \(maxMB) MB limit.", bundle: .module)
            )
        }

        let initialCapacity = min(max(0, Int(st.st_size)), maxBytes)
        var data = Data()
        data.reserveCapacity(initialCapacity)

        let chunkSize = 64 * 1024
        var buffer = [UInt8](repeating: 0, count: chunkSize)
        var totalRead = 0
        let readLimit = maxBytes + 1

        while true {
            let remaining = readLimit - totalRead
            if remaining <= 0 {
                throw VaultCoreError.invalidInput(
                    String(localized: "The selected file exceeds the \(maxMB) MB limit.", bundle: .module)
                )
            }
            let toRead = min(chunkSize, remaining)
            let bytesRead = buffer.withUnsafeMutableBytes { rawBuf -> Int in
                guard let base = rawBuf.baseAddress else { return -1 }
                return Darwin.read(fd, base, toRead)
            }
            if bytesRead < 0 {
                let err = errno
                if err == EINTR { continue }
                throw POSIXError(POSIXErrorCode(rawValue: err) ?? .EIO)
            }
            if bytesRead == 0 {
                break
            }
            totalRead += bytesRead
            if totalRead > maxBytes {
                throw VaultCoreError.invalidInput(
                    String(localized: "The selected file exceeds the \(maxMB) MB limit.", bundle: .module)
                )
            }
            data.append(buffer, count: bytesRead)
        }

        return data
    }
}

/// Cross-platform Import & Export screen for iPhone (`iPhone-ImportExport`) and iPad Settings (`iPad-Settings`),
/// plus dedicated macOS Import (`560×264`, `CHANGES §4`) and Export (`560×336`, `CHANGES §3`) sheets.
public struct ImportExportScreen: View {
    public enum Mode: String, CaseIterable, Identifiable {
        case importVault
        case exportVault
        public var id: String { rawValue }
    }

    private static let maxImportFileBytes = 50 * 1024 * 1024

    @Environment(\.scenePhase) private var scenePhase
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
                .navigationTitle(String(localized: "Import & Export", bundle: .module))
            }
        }
        .fileImporter(isPresented: $isPickingImportFile, allowedContentTypes: [.json, .commaSeparatedText, .data, .item]) { result in
            switch result {
            case .success(let url):
                Task { await performImport(fileURL: url) }
            case .failure(let error):
                errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
        .fileExporter(
            isPresented: $isExportingFile,
            document: exportDocument,
            contentType: exportFormat == .csv ? .commaSeparatedText : .json,
            defaultFilename: exportFilename
        ) { result in
            exportDocument = nil
            masterPassword = ""
            filePassword = ""
            switch result {
            case .success:
                statusMessage = String(localized: "Saved to Files", bundle: .module)
            case .failure(let error):
                errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
        .onChange(of: mode) { _, _ in
            masterPassword = ""
            filePassword = ""
            errorMessage = nil
            statusMessage = nil
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                masterPassword = ""
                filePassword = ""
            }
            if phase == .background {
                isExportingFile = false
                exportDocument = nil
            } else if phase == .inactive && !isExportingFile {
                exportDocument = nil
            }
        }
        .onDisappear {
            masterPassword = ""
            filePassword = ""
            isExportingFile = false
            exportDocument = nil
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
                                    Label { Text(src.titleKey, bundle: .module) } icon: { Image(systemName: "checkmark") }
                                } else {
                                    Text(src.titleKey, bundle: .module)
                                }
                            }
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Text(importSource.titleKey, bundle: .module)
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

            Text(importSource.descriptionKey, bundle: .module)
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
                    Picker(selection: $exportFormat) {
                        ForEach(VaultExportFormat.allCases) { fmt in
                            Text(fmt.titleKey, bundle: .module).tag(fmt)
                        }
                    } label: {
                        Text("Format", bundle: .module)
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
                        SecureField("", text: $filePassword, prompt: Text("Required", bundle: .module))
                            .labelsHidden()
                            .textFieldStyle(.plain)
                            .disablePasswordAutoFill()
                            .privacySensitive()
                    }
                    .padding(.horizontal, 16)
                    .frame(minHeight: 52)
                }

                Divider().padding(.leading, 16)
                HStack(spacing: 12) {
                    Text("Master Password", bundle: .module)
                        .font(.body)
                        .frame(width: 96, alignment: .leading)
                    SecureField("", text: $masterPassword, prompt: Text("Re-enter to confirm", bundle: .module))
                        .labelsHidden()
                        .textFieldStyle(.plain)
                        .disablePasswordAutoFill()
                        .privacySensitive()
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)
            }
            .background(VaultTokens.Colors.cardBackground, in: shape)

            exportFooterText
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

    private var exportFooterText: Text {
        if exportFormat == .encryptedJSON {
            return Text("\(Text(exportFormat.descriptionKey, bundle: .module)) \(Text("Attachments, Sends, and items in Trash are not exported.", bundle: .module))")
        }
        return Text("\(Text(exportFormat.descriptionKey, bundle: .module)) \(Text("This file is unencrypted. Delete it immediately after importing elsewhere.", bundle: .module)) \(Text("Attachments, Sends, and items in Trash are not exported.", bundle: .module))")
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

        do {
            let maxBytes = Self.maxImportFileBytes
            let data = try await Task.detached(priority: .userInitiated) {
                try VaultBoundedFileReader.readRegularFile(at: fileURL, maxBytes: maxBytes)
            }.value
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
            masterPassword = ""
            filePassword = ""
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
                    Picker(selection: $source) {
                        ForEach(VaultImportSource.allCases) { s in
                            Text(s.titleKey, bundle: .module).tag(s)
                        }
                    } label: {
                        Text("Source", bundle: .module)
                    }
                    .labelsHidden()
                    .fixedSize()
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
                    Picker(selection: $targetSelection) {
                        Text("Keep Original Folders", bundle: .module).tag("__preserve__")
                        ForEach(store.folders) { f in
                            Text(f.name).tag(f.id)
                        }
                        Text("New \"Imported Items\"", bundle: .module).tag("__new__")
                    } label: {
                        Text("Destination Folder", bundle: .module)
                    }
                    .labelsHidden()
                    .fixedSize()
                }
                .padding(.horizontal, 12)
                .frame(height: 38)
            }
            .background(VaultTokens.Colors.cardBackground, in: cardShape)
            .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))

            // Single concise sentence for the selected source only (`CHANGES-2026-12-18.md §4`)
            Text(source.descriptionKey, bundle: .module)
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
        .fileImporter(isPresented: $isPickingFile, allowedContentTypes: [.json, .commaSeparatedText, .data, .item]) { result in
            switch result {
            case .success(let url):
                selectedFileURL = url
                errorMessage = nil
            case .failure(let error):
                errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
    }

    private func runImport() async {
        guard let url = selectedFileURL else { return }
        isImporting = true
        errorMessage = nil
        defer { isImporting = false }
        let target: ImportTargetFolder = if targetSelection == "__preserve__" {
            .preserveOriginal
        } else if targetSelection == "__new__" {
            .createNew(name: String(localized: "Imported Items", bundle: .module))
        } else {
            .existing(id: targetSelection)
        }
        do {
            let maxBytes = 50 * 1024 * 1024
            let data = try await Task.detached(priority: .userInitiated) {
                try VaultBoundedFileReader.readRegularFile(at: url, maxBytes: maxBytes)
            }.value
            _ = try await store.importVault(from: data, source: source, targetFolder: target)
            onDismiss()
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }
}

// MARK: - macOS Dedicated Export Sheet (`Mac-Export.dc.html`, `560×336`, `CHANGES-2026-12-18.md §3`)

public struct MacExportSheet: View {
    @Environment(\.scenePhase) private var scenePhase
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
                    Picker(selection: $format) {
                        ForEach(VaultExportFormat.allCases) { f in
                            Text(f.macTitleKey, bundle: .module).tag(f)
                        }
                    } label: {
                        Text("Export Format", bundle: .module)
                    }
                    .labelsHidden()
                    .fixedSize()
                }
                .padding(.horizontal, 12)
                .frame(height: 38)

                if format == .encryptedJSON {
                    Divider().padding(.leading, 12)
                    HStack {
                        Text("File Password", bundle: .module).font(VaultTokens.Typography.macBody)
                        Spacer()
                        SecureField("", text: $filePassword)
                            .labelsHidden()
                            .textFieldStyle(.plain)
                            .disablePasswordAutoFill()
                            .privacySensitive()
                            .multilineTextAlignment(.trailing)
                            .macPlaceholder(when: filePassword.isEmpty, alignment: .trailing) {
                                Text("Required", bundle: .module).font(VaultTokens.Typography.macBody)
                            }
                            .accessibilityLabel(Text("File Password", bundle: .module))
                            .frame(width: 240)
                    }
                    .padding(.horizontal, 12)
                    .frame(height: 38)

                    Divider().padding(.leading, 12)
                    HStack {
                        Text("Confirm File Password", bundle: .module).font(VaultTokens.Typography.macBody)
                        Spacer()
                        SecureField("", text: $confirmFilePassword)
                            .labelsHidden()
                            .textFieldStyle(.plain)
                            .disablePasswordAutoFill()
                            .privacySensitive()
                            .multilineTextAlignment(.trailing)
                            .macPlaceholder(when: confirmFilePassword.isEmpty, alignment: .trailing) {
                                Text("Re-enter to confirm", bundle: .module).font(VaultTokens.Typography.macBody)
                            }
                            .accessibilityLabel(Text("Confirm File Password", bundle: .module))
                            .frame(width: 240)
                    }
                    .padding(.horizontal, 12)
                    .frame(height: 38)
                }
            }
            .background(VaultTokens.Colors.cardBackground, in: cardShape)
            .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))

            Text(format.descriptionKey, bundle: .module)
                .font(VaultTokens.Typography.macFootnote)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)

            // Card 2 (plaintext only): Dedicated 1-line unencrypted warning card (`Mac-Export.dc.html` + `CHANGES §3`)
            if format != .encryptedJSON {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 13))
                        .foregroundStyle(.orange)
                    Text("\(Text("File is unencrypted", bundle: .module).fontWeight(.semibold).foregroundStyle(.primary))\(Text(" — ", bundle: .module).foregroundStyle(.secondary))\(Text("delete it immediately after importing elsewhere.", bundle: .module).foregroundStyle(.secondary))")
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
                    SecureField("", text: $masterPassword)
                        .labelsHidden()
                        .textFieldStyle(.plain)
                        .disablePasswordAutoFill()
                        .privacySensitive()
                        .multilineTextAlignment(.trailing)
                        .macPlaceholder(when: masterPassword.isEmpty, alignment: .trailing) {
                            Text("Re-enter to confirm", bundle: .module).font(VaultTokens.Typography.macBody)
                        }
                        .accessibilityLabel(Text("Master Password", bundle: .module))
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
        .fileExporter(
            isPresented: $showExporter,
            document: exportDocument,
            contentType: format == .csv ? .commaSeparatedText : .json,
            defaultFilename: exportFilename
        ) { result in
            exportDocument = nil
            clearPasswords()
            switch result {
            case .success:
                store.toastCoordinator.show(message: String(localized: "Vault exported", bundle: .module))
                onDismiss()
            case .failure(let error):
                errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                clearPasswords()
            }
            if phase == .background {
                showExporter = false
                exportDocument = nil
            } else if phase == .inactive && !showExporter {
                exportDocument = nil
            }
        }
        .onDisappear {
            clearPasswords()
            showExporter = false
            exportDocument = nil
        }
    }

    private func clearPasswords() {
        masterPassword = ""
        filePassword = ""
        confirmFilePassword = ""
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
            clearPasswords()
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
    var titleKey: LocalizedStringKey {
        switch self {
        case .bitwardenJSON: "Bitwarden (JSON)"
        case .bitwardenCSV: "Bitwarden (CSV)"
        case .applePasswordsCSV: "Apple Passwords (CSV)"
        case .chromeEdgeCSV: "Chrome or Edge (CSV)"
        case .onePassword1PUX: "1Password (1PUX)"
        }
    }

    var descriptionKey: LocalizedStringKey {
        switch self {
        case .bitwardenJSON:
            "Includes all items and folders."
        case .bitwardenCSV:
            "Includes only logins and secure notes."
        case .applePasswordsCSV:
            "Includes websites, usernames, passwords, notes, and verification keys."
        case .chromeEdgeCSV:
            "Includes only websites, usernames, and passwords."
        case .onePassword1PUX:
            "Other types are converted to secure notes."
        }
    }
}

extension VaultExportFormat {
    var titleKey: LocalizedStringKey {
        switch self {
        case .json: "JSON"
        case .encryptedJSON: "Encrypted JSON"
        case .csv: "CSV"
        }
    }

    var macTitleKey: LocalizedStringKey {
        switch self {
        case .json: "JSON"
        case .encryptedJSON: "Encrypted JSON (File Password)"
        case .csv: "CSV"
        }
    }

    var descriptionKey: LocalizedStringKey {
        switch self {
        case .json:
            "Includes all items and folders."
        case .encryptedJSON:
            "Requires the file password when importing; can be imported into any account."
        case .csv:
            "Includes only logins and secure notes."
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
