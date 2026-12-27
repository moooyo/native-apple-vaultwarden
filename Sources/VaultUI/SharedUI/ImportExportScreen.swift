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

private struct PendingVaultImportPreview: Sendable {
    let data: Data
    let source: VaultImportSource
    let targetFolder: ImportTargetFolder
    let filename: String
    let itemCount: Int
    let folderCount: Int
}

private enum VaultImportPreviewLoader {
    static let maxImportFileBytes = 50 * 1024 * 1024

    static func load(
        fileURL: URL,
        source: VaultImportSource,
        targetFolder: ImportTargetFolder
    ) async throws -> PendingVaultImportPreview {
        let filename = fileURL.lastPathComponent
        let maxBytes = maxImportFileBytes
        return try await Task.detached(priority: .userInitiated) {
            let data = try VaultBoundedFileReader.readRegularFile(at: fileURL, maxBytes: maxBytes)
            let parseData: Data
            if source == .onePassword1PUX, VaultEngine.looksLikeZipArchive(data) {
                parseData = try VaultEngine.extractOnePasswordExportData(fromZip: data)
            } else {
                parseData = data
            }
            let parsed = try VaultImporter.parse(data: parseData, source: source)
            let folderCount: Int
            switch targetFolder {
            case .preserveOriginal:
                folderCount = parsed.folderNames.count
            case .existing:
                folderCount = 0
            case .createNew:
                folderCount = 1
            }
            return PendingVaultImportPreview(
                data: data,
                source: source,
                targetFolder: targetFolder,
                filename: filename,
                itemCount: parsed.items.count,
                folderCount: folderCount
            )
        }.value
    }
}

/// Cross-platform Import & Export screen for iPhone (`iPhone-ImportExport`) and iPad Settings (`iPad-Settings`),
/// plus dedicated macOS Import (`CHANGES §4`) and Export (`CHANGES §3`) sheets.
public struct ImportExportScreen: View {
    public enum Mode: String, CaseIterable, Identifiable {
        case importVault
        case exportVault
        public var id: String { rawValue }
    }

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.scenePhase) private var scenePhase
    private let store: VaultStore
    private let embedded: Bool
    @State private var mode: Mode = .importVault
    @State private var importSource: VaultImportSource = .bitwardenJSON
    @State private var importTargetSelection: String = "__preserve__"
    @State private var exportFormat: VaultExportFormat = .json
    @State private var filePassword = ""
    @State private var confirmFilePassword = ""
    @State private var masterPassword = ""
    @State private var isPickingImportFile = false
    @State private var pendingImportPreview: PendingVaultImportPreview?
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

    private var filePasswordsMismatch: Bool {
        exportFormat == .encryptedJSON
            && !filePassword.isEmpty
            && !confirmFilePassword.isEmpty
            && filePassword != confirmFilePassword
    }

    private var isVaultEmptyForExport: Bool {
        store.activeCount() + store.archivedCount == 0 && store.folders.isEmpty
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
        .fileImporter(isPresented: $isPickingImportFile, allowedContentTypes: importSource.allowedContentTypes) { result in
            switch result {
            case .success(let url):
                Task { await prepareImportPreview(fileURL: url) }
            case .failure(let error):
                errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
        .alert(
            Text("Confirm Import", bundle: .module),
            isPresented: Binding(
                get: { pendingImportPreview != nil },
                set: { if !$0 { pendingImportPreview = nil } }
            )
        ) {
            Button(role: .cancel) { pendingImportPreview = nil } label: {
                Text("Cancel", bundle: .module)
            }
            if let preview = pendingImportPreview {
                Button {
                    pendingImportPreview = nil
                    Task { await commitImport(preview) }
                } label: {
                    Text("Import", bundle: .module)
                }
            }
        } message: {
            if let preview = pendingImportPreview {
                Text(
                    "Import \(preview.itemCount) items and \(preview.folderCount) folders from \(preview.filename)? Existing items will not be deduplicated.",
                    bundle: .module
                )
            }
        }
        .fileExporter(
            isPresented: $isExportingFile,
            document: exportDocument,
            contentType: exportFormat == .csv ? .commaSeparatedText : .json,
            defaultFilename: exportFilename
        ) { result in
            exportDocument = nil
            clearPasswords()
            switch result {
            case .success:
                statusMessage = String(localized: "Saved to Files", bundle: .module)
            case .failure(let error):
                errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
        .onChange(of: mode) { _, _ in
            clearPasswords()
            pendingImportPreview = nil
            errorMessage = nil
            statusMessage = nil
        }
        .onChange(of: exportFormat) { _, newFormat in
            if newFormat != .encryptedJSON {
                filePassword = ""
                confirmFilePassword = ""
            }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                clearPasswords()
            }
            if phase == .background {
                pendingImportPreview = nil
                isExportingFile = false
                exportDocument = nil
            } else if phase == .inactive && !isExportingFile {
                exportDocument = nil
            }
        }
        .onDisappear {
            clearPasswords()
            pendingImportPreview = nil
            isExportingFile = false
            exportDocument = nil
        }
    }

    private func clearPasswords() {
        masterPassword = ""
        filePassword = ""
        confirmFilePassword = ""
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
                successNoticeBanner(message: statusMessage)
            }

            if mode == .importVault {
                importSection
            } else {
                exportSection
            }
        }
    }

    private func successNoticeBanner(message: String) -> some View {
        let green = VaultTokens.Colors.accessibleGreen(colorScheme: colorScheme)
        let shape = ConcentricRectangle(corners: .concentric(minimum: .fixed(VaultTokens.compactRadius)), isUniform: true)
        return HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
            Image(systemName: "checkmark.circle.fill")
                .foregroundStyle(green)
                .accessibilityHidden(true)
            Text(verbatim: message)
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: VaultTokens.Spacing.xs)
        }
        .padding(VaultTokens.Spacing.md)
        .background(green.opacity(contrast == .increased ? 0.18 : 0.12), in: shape)
        .overlay {
            if contrast == .increased {
                shape.stroke(green.opacity(0.6), lineWidth: 1)
            }
        }
        .onAppear { VaultAccessibility.announce(message) }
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

    private func adaptivePasswordRow(
        labelKey: LocalizedStringKey,
        promptKey: LocalizedStringKey,
        text: Binding<String>
    ) -> some View {
        Group {
            if dynamicTypeSize.isAccessibilitySize {
                VStack(alignment: .leading, spacing: 6) {
                    Text(labelKey, bundle: .module)
                        .font(.body)
                    SecureField("", text: text, prompt: Text(promptKey, bundle: .module))
                        .labelsHidden()
                        .textFieldStyle(.plain)
                        .disablePasswordAutoFill()
                        .privacySensitive()
                }
            } else {
                HStack(spacing: 12) {
                    Text(labelKey, bundle: .module)
                        .font(.body)
                        .fixedSize(horizontal: true, vertical: false)
                        .frame(minWidth: 112, alignment: .leading)
                    SecureField("", text: text, prompt: Text(promptKey, bundle: .module))
                        .labelsHidden()
                        .textFieldStyle(.plain)
                        .disablePasswordAutoFill()
                        .privacySensitive()
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .frame(minHeight: 52)
    }

    private var exportSection: some View {
        let shape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)
        let warningShape = RoundedRectangle(cornerRadius: VaultTokens.compactRadius, style: .continuous)
        let accessibleOrange = VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme)
        let canExport = !isBusy
            && !isVaultEmptyForExport
            && !masterPassword.isEmpty
            && (exportFormat != .encryptedJSON || (!filePassword.isEmpty && filePassword == confirmFilePassword))

        return VStack(alignment: .leading, spacing: 10) {
            if isVaultEmptyForExport {
                StatusNoticeBannerView(
                    localizedKey: "Your vault has no items to export.",
                    bundle: .module
                )
            }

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
                    adaptivePasswordRow(
                        labelKey: "File Password",
                        promptKey: "Required",
                        text: $filePassword
                    )

                    Divider().padding(.leading, 16)
                    adaptivePasswordRow(
                        labelKey: "Confirm File Password",
                        promptKey: "Re-enter to confirm",
                        text: $confirmFilePassword
                    )
                }

                Divider().padding(.leading, 16)
                adaptivePasswordRow(
                    labelKey: "Master Password",
                    promptKey: "Re-enter to confirm",
                    text: $masterPassword
                )
            }
            .background(VaultTokens.Colors.cardBackground, in: shape)

            if filePasswordsMismatch {
                Text("File passwords do not match", bundle: .module)
                    .font(.footnote)
                    .foregroundStyle(VaultTokens.Colors.error)
                    .padding(.horizontal, 16)
            }

            if exportFormat != .encryptedJSON {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.footnote)
                        .foregroundStyle(accessibleOrange)
                        .padding(.top, 1)
                        .accessibilityHidden(true)
                    Text("\(Text("File is unencrypted", bundle: .module).fontWeight(.semibold).foregroundStyle(.primary))\(Text(" — ", bundle: .module).foregroundStyle(.secondary))\(Text("delete it immediately after importing elsewhere.", bundle: .module).foregroundStyle(.secondary))")
                        .font(.footnote)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                }
                .padding(12)
                .background(
                    VaultTokens.Colors.warning.opacity(colorScheme == .dark ? 0.14 : 0.10),
                    in: warningShape
                )
                .overlay(
                    warningShape.strokeBorder(
                        VaultTokens.Colors.warning.opacity(contrast == .increased ? 0.65 : 0.35),
                        lineWidth: contrast == .increased ? 1 : 0.75
                    )
                )
            }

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
        Text("\(Text(exportFormat.descriptionKey, bundle: .module)) \(Text("Attachments, Sends, and items in Trash are not exported.", bundle: .module))")
    }

    private func resolvedTargetFolder() -> ImportTargetFolder {
        if importTargetSelection == "__preserve__" { return .preserveOriginal }
        if importTargetSelection == "__new__" { return .createNew(name: String(localized: "Imported Items", bundle: .module)) }
        return .existing(id: importTargetSelection)
    }

    private func prepareImportPreview(fileURL: URL) async {
        isBusy = true
        errorMessage = nil
        statusMessage = nil
        defer { isBusy = false }

        do {
            pendingImportPreview = try await VaultImportPreviewLoader.load(
                fileURL: fileURL,
                source: importSource,
                targetFolder: resolvedTargetFolder()
            )
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    private func commitImport(_ preview: PendingVaultImportPreview) async {
        isBusy = true
        errorMessage = nil
        statusMessage = nil
        defer { isBusy = false }

        do {
            let outcome = try await store.engine.importVault(
                from: preview.data,
                source: preview.source,
                targetFolder: preview.targetFolder
            )
            await store.refreshAll()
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
            clearPasswords()
            exportDocument = ExportBinaryDocument(data: artifact.data)
            exportFilename = artifact.suggestedFilename
            isExportingFile = true
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }
}

// MARK: - macOS Dedicated Import Sheet (`Mac-Import.dc.html`, `CHANGES-2026-12-18.md §4`)

#if os(macOS)
public struct MacImportSheet: View {
    @Environment(\.scenePhase) private var scenePhase
    private let store: VaultStore
    private let onDismiss: () -> Void

    @State private var source: VaultImportSource = .bitwardenJSON
    @State private var selectedFileURL: URL?
    @State private var targetSelection: String = "__preserve__"
    @State private var isPickingFile = false
    @State private var isImporting = false
    @State private var pendingImportPreview: PendingVaultImportPreview?
    @State private var errorMessage: String?

    public init(store: VaultStore, onDismiss: @escaping () -> Void) {
        self.store = store
        self.onDismiss = onDismiss
    }

    public var body: some View {
        let cardShape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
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

                        Divider().padding(.horizontal, 12)

                        HStack {
                            Text("File", bundle: .module).font(VaultTokens.Typography.macBody)
                            Spacer()
                            if let url = selectedFileURL {
                                Text(url.lastPathComponent)
                                    .font(VaultTokens.Typography.macBody)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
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

                        Divider().padding(.horizontal, 12)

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
                }
                .padding(.horizontal, 20)
                .padding(.top, 18)
                .padding(.bottom, 12)
            }

            Divider()

            HStack {
                Spacer()
                Button(role: .cancel, action: onDismiss) {
                    Text("Cancel", bundle: .module)
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .keyboardShortcut(.cancelAction)

                Button { Task { await prepareImportPreview() } } label: {
                    if isImporting { ProgressView().controlSize(.small) }
                    else { Text("Import", bundle: .module) }
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .disabled(selectedFileURL == nil || isImporting)
                .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
        }
        .frame(width: 560)
        .frame(minHeight: 264, idealHeight: 280, maxHeight: 420)
        .background(VaultTokens.Colors.groupedBackground)
        .fileImporter(isPresented: $isPickingFile, allowedContentTypes: source.allowedContentTypes) { result in
            switch result {
            case .success(let url):
                selectedFileURL = url
                errorMessage = nil
                pendingImportPreview = nil
            case .failure(let error):
                errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
        .alert(
            Text("Confirm Import", bundle: .module),
            isPresented: Binding(
                get: { pendingImportPreview != nil },
                set: { if !$0 { pendingImportPreview = nil } }
            )
        ) {
            Button(role: .cancel) { pendingImportPreview = nil } label: {
                Text("Cancel", bundle: .module)
            }
            if let preview = pendingImportPreview {
                Button {
                    pendingImportPreview = nil
                    Task { await commitImport(preview) }
                } label: {
                    Text("Import", bundle: .module)
                }
            }
        } message: {
            if let preview = pendingImportPreview {
                Text(
                    "Import \(preview.itemCount) items and \(preview.folderCount) folders from \(preview.filename)? Existing items will not be deduplicated.",
                    bundle: .module
                )
            }
        }
        .onChange(of: source) { _, _ in
            errorMessage = nil
            pendingImportPreview = nil
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                pendingImportPreview = nil
            }
        }
        .onDisappear {
            pendingImportPreview = nil
        }
    }

    private func resolvedTargetFolder() -> ImportTargetFolder {
        if targetSelection == "__preserve__" {
            return .preserveOriginal
        }
        if targetSelection == "__new__" {
            return .createNew(name: String(localized: "Imported Items", bundle: .module))
        }
        return .existing(id: targetSelection)
    }

    private func prepareImportPreview() async {
        guard let url = selectedFileURL else { return }
        isImporting = true
        errorMessage = nil
        defer { isImporting = false }
        do {
            pendingImportPreview = try await VaultImportPreviewLoader.load(
                fileURL: url,
                source: source,
                targetFolder: resolvedTargetFolder()
            )
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    private func commitImport(_ preview: PendingVaultImportPreview) async {
        isImporting = true
        errorMessage = nil
        defer { isImporting = false }
        do {
            _ = try await store.importVault(
                from: preview.data,
                source: preview.source,
                targetFolder: preview.targetFolder
            )
            onDismiss()
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }
}

// MARK: - macOS Dedicated Export Sheet (`Mac-Export.dc.html`, `CHANGES-2026-12-18.md §3`)

public struct MacExportSheet: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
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

    private var isVaultEmptyForExport: Bool {
        store.activeCount() + store.archivedCount == 0 && store.folders.isEmpty
    }

    private var filePasswordsMismatch: Bool {
        format == .encryptedJSON
            && !filePassword.isEmpty
            && !confirmFilePassword.isEmpty
            && filePassword != confirmFilePassword
    }

    private var canExport: Bool {
        guard !isExporting, !isVaultEmptyForExport, !masterPassword.isEmpty else { return false }
        if format == .encryptedJSON {
            return !filePassword.isEmpty && filePassword == confirmFilePassword
        }
        return true
    }

    public var body: some View {
        let cardShape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        let itemCount = store.activeCount() + store.archivedCount
        let folderCount = store.folders.count
        let accessibleOrange = VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme)

        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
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

                    if isVaultEmptyForExport {
                        StatusNoticeBannerView(
                            localizedKey: "Your vault has no items to export.",
                            bundle: .module
                        )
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
                            Divider().padding(.horizontal, 12)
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

                            Divider().padding(.horizontal, 12)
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

                    if filePasswordsMismatch {
                        Text("File passwords do not match", bundle: .module)
                            .font(VaultTokens.Typography.macFootnote)
                            .foregroundStyle(VaultTokens.Colors.error)
                            .padding(.horizontal, 4)
                    }

                    Text(format.descriptionKey, bundle: .module)
                        .font(VaultTokens.Typography.macFootnote)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 4)

                    // Card 2 (plaintext only): Dedicated translucent orange unencrypted warning card (`Mac-Export.dc.html` + `CHANGES §3`)
                    if format != .encryptedJSON {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 13))
                                .foregroundStyle(accessibleOrange)
                                .accessibilityHidden(true)
                            Text("\(Text("File is unencrypted", bundle: .module).fontWeight(.semibold).foregroundStyle(.primary))\(Text(" — ", bundle: .module).foregroundStyle(.secondary))\(Text("delete it immediately after importing elsewhere.", bundle: .module).foregroundStyle(.secondary))")
                                .font(VaultTokens.Typography.macFootnote)
                                .lineLimit(2)
                            Spacer(minLength: 0)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .frame(minHeight: 34)
                        .background(
                            VaultTokens.Colors.warning.opacity(colorScheme == .dark ? 0.14 : 0.10),
                            in: cardShape
                        )
                        .overlay(
                            cardShape.strokeBorder(
                                VaultTokens.Colors.warning.opacity(contrast == .increased ? 0.65 : 0.35),
                                lineWidth: contrast == .increased ? 1 : 0.75
                            )
                        )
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
                }
                .padding(.horizontal, 20)
                .padding(.top, 16)
                .padding(.bottom, 12)
            }

            Divider()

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
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
        }
        .frame(width: 560)
        .frame(
            minHeight: (format == .encryptedJSON ? 412 : 336) + (isVaultEmptyForExport ? 54 : 0),
            idealHeight: (format == .encryptedJSON ? 430 : 356) + (isVaultEmptyForExport ? 54 : 0),
            maxHeight: 560
        )
        .background(VaultTokens.Colors.groupedBackground)
        .onChange(of: format) { _, newFormat in
            if newFormat != .encryptedJSON {
                filePassword = ""
                confirmFilePassword = ""
            }
        }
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
    var allowedContentTypes: [UTType] {
        switch self {
        case .bitwardenJSON:
            [.json]
        case .bitwardenCSV, .applePasswordsCSV, .chromeEdgeCSV:
            [.commaSeparatedText]
        case .onePassword1PUX:
            [.data, .json, .item]
        }
    }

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
            "Requires the file password when importing in Bitwarden Web or Desktop. OpenVault currently imports unencrypted JSON."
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
