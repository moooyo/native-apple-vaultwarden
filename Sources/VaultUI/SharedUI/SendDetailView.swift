import SwiftUI
import VaultCoreAPI
import VaultPrimitives

// MARK: - Send Detail Content & Sheet

struct SendDetailContent: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    let send: SendSummary
    let detail: SendDetailView?
    let revealedSecrets: [SendSecretFieldKind: String]
    let isSubmitting: Bool
    let onRevealSecret: (SendSecretFieldKind) -> Void
    let onHideSecret: (SendSecretFieldKind) -> Void
    let onCopySecret: (SendSecretFieldKind) -> Void
    let onEdit: () -> Void
    let onRemovePassword: () -> Void
    let onDelete: () -> Void

    @State private var copiedLink = false
    @State private var copyTrigger = 0
    @State private var copiedText = false
    @State private var textCopyTrigger = 0
    @State private var copiedNotes = false
    @State private var notesCopyTrigger = 0

    var body: some View {
        let isExpired = send.expirationDate.map { $0 <= Date() } ?? false
        let isUnavailable = isExpired || send.disabled || !send.publicationState.allowsSharing
        let canShareLink = send.hasConfirmedShareLink && !isUnavailable
        let canEdit = !isSubmitting
        let revealedShareURL = revealedSecrets[.shareURL]
        let revealedText = revealedSecrets[.text]
        let revealedNotes = revealedSecrets[.notes]
        let hasLeadingContentCard = canShareLink
            || (send.type == .text && send.hasText)
            || (send.type == .file && send.fileName != nil)

        ScrollView {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                if dynamicTypeSize.isAccessibilitySize {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                        HStack {
                            ItemTileBadge(
                                symbolName: send.type.symbolName,
                                monogram: send.name,
                                accentColor: isUnavailable ? .secondary : send.type.accentColor,
                                size: 40
                            )
                            Spacer()
                            Button(action: onEdit) {
                                Text("Edit", bundle: .module)
                            }
                            .buttonStyle(.bordered)
                            .disabled(!canEdit)
                            #if os(macOS)
                            .controlSize(.small)
                            #else
                            .controlSize(.regular)
                            .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                            #endif
                        }

                        Text(send.name)
                            .font(VaultTokens.Typography.title)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityAddTraits(.isHeader)

                        send.type.labelText
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    }
                } else {
                    HStack(spacing: VaultTokens.Spacing.md) {
                        ItemTileBadge(
                            symbolName: send.type.symbolName,
                            monogram: send.name,
                            accentColor: isUnavailable ? .secondary : send.type.accentColor,
                            size: 44
                        )
                        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                            Text(send.name)
                                .font(VaultTokens.Typography.title)
                                .accessibilityAddTraits(.isHeader)
                            // Invariant §9.6 #2: On macOS, expired tag stays inline on the subtitle row so header height never shifts;
                            // on iOS/iPadOS, expired notice appears only as the footer below the first card (§6.6).
                            HStack(spacing: VaultTokens.Spacing.xs) {
                                send.type.labelText
                                    .font(VaultTokens.Typography.footnote)
                                    .foregroundStyle(.secondary)
                                #if os(macOS)
                                Text("·")
                                    .font(VaultTokens.Typography.footnote)
                                    .foregroundStyle(.secondary)
                                    .accessibilityHidden(true)
                                Text(send.revisionDate, format: .dateTime.month(.abbreviated).day())
                                    .font(VaultTokens.Typography.footnote)
                                    .foregroundStyle(.secondary)
                                if isExpired {
                                    Text("·")
                                        .font(VaultTokens.Typography.footnote)
                                        .foregroundStyle(.secondary)
                                        .accessibilityHidden(true)
                                    Text("Expired · Recipients cannot open", bundle: .module)
                                        .font(VaultTokens.Typography.footnote.weight(.medium))
                                        .foregroundStyle(VaultTokens.Colors.fair)
                                }
                                #endif
                            }
                        }
                        Spacer()

                        Button(action: onEdit) {
                            Text("Edit", bundle: .module)
                        }
                        .buttonStyle(.bordered)
                        .disabled(!canEdit)
                        #if os(macOS)
                        .controlSize(.small)
                        #else
                        .controlSize(.regular)
                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                        #endif
                    }
                }

                if send.publicationState != .published {
                    publicationStatusCard
                }

                if canShareLink {
                    ConcentricRectangleCard {
                        VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                            HStack {
                                Text("Share Link", bundle: .module)
                                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .accessibilityAddTraits(.isHeader)
                                Spacer()
                                InlineCopyBadge(isPresented: $copiedLink, trigger: copyTrigger)
                                Button {
                                    if revealedShareURL != nil {
                                        onHideSecret(.shareURL)
                                    } else {
                                        onRevealSecret(.shareURL)
                                    }
                                } label: {
                                    Image(systemName: revealedShareURL != nil ? "eye.slash" : "eye")
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel(
                                    revealedShareURL != nil
                                        ? Text("Hide share link", bundle: .module)
                                        : Text("Reveal share link", bundle: .module)
                                )
                            }

                            if let revealedShareURL {
                                Text(revealedShareURL)
                                    .font(VaultTokens.Typography.monospacedSecret)
                                    .environment(\.layoutDirection, .leftToRight)
                                    .privacySensitive()
                                    .textSelection(.enabled)
                            } else {
                                Text("••••••••••••••••••••••••••••")
                                    .font(VaultTokens.Typography.monospacedSecret)
                                    .foregroundStyle(.secondary)
                                    .accessibilityLabel(Text("Hidden share link", bundle: .module))
                            }

                            HStack(spacing: VaultTokens.Spacing.sm) {
                                ProminentActionButton(
                                    "Copy Share Link",
                                    bundle: .module,
                                    systemImage: "link"
                                ) {
                                    onCopySecret(.shareURL)
                                    copyTrigger &+= 1
                                    copiedLink = true
                                }

                                if let revealedShareURL, let url = URL(string: revealedShareURL) {
                                    ShareLink(item: url) {
                                        Image(systemName: "square.and.arrow.up")
                                            #if !os(macOS)
                                            .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                                            #endif
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.large)
                                    .accessibilityLabel(Text("Share link", bundle: .module))
                                }
                            }
                        }
                    }
                }

                if send.type == .text, send.hasText {
                    ConcentricRectangleCard {
                        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                            HStack {
                                Text("Text Content", bundle: .module)
                                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .accessibilityAddTraits(.isHeader)
                                Spacer()
                                InlineCopyBadge(isPresented: $copiedText, trigger: textCopyTrigger)
                                Button {
                                    if revealedText != nil {
                                        onHideSecret(.text)
                                    } else {
                                        onRevealSecret(.text)
                                    }
                                } label: {
                                    Image(systemName: revealedText != nil ? "eye.slash" : "eye")
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel(
                                    revealedText != nil
                                        ? Text("Hide text content", bundle: .module)
                                        : Text("Reveal text content", bundle: .module)
                                )
                                Button {
                                    onCopySecret(.text)
                                    textCopyTrigger &+= 1
                                    copiedText = true
                                } label: {
                                    Image(systemName: "doc.on.doc")
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel(Text("Copy text content", bundle: .module))
                            }
                            if let revealedText {
                                Text(revealedText)
                                    .font(VaultTokens.Typography.body)
                                    .privacySensitive()
                                    .textSelection(.enabled)
                            } else if let length = detail?.textLength {
                                Text("Hidden (\(length) characters)", bundle: .module)
                                    .font(VaultTokens.Typography.body)
                                    .foregroundStyle(.secondary)
                            } else {
                                Text("••••••••••••••••")
                                    .font(VaultTokens.Typography.monospacedSecret)
                                    .foregroundStyle(.secondary)
                                    .accessibilityLabel(Text("Hidden text content", bundle: .module))
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                } else if send.type == .file, let fileName = send.fileName {
                    ConcentricRectangleCard {
                        LabeledContent {
                            Text(send.fileSizeName ?? detail?.fileSize ?? "")
                                .foregroundStyle(.secondary)
                        } label: {
                            Label(fileName, systemImage: "doc.fill")
                        }
                    }
                }

                // Invariant §9.6 #2: On iOS/iPadOS, expired explanation sits below the first card as a footer, never between header and first card.
                #if !os(macOS)
                if isExpired && hasLeadingContentCard {
                    Text("This Send has expired and recipients can no longer open it.", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, VaultTokens.Spacing.xs)
                }
                #endif

                ConcentricRectangleCard {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                        metadataRow(label: Text("Access Count", bundle: .module)) {
                            if let maxAccess = send.maxAccessCount {
                                Text("\(send.accessCount) / \(maxAccess)")
                                    .environment(\.layoutDirection, .leftToRight)
                            } else {
                                Text("\(send.accessCount)")
                            }
                        }

                        metadataRow(label: Text("Deletion Date", bundle: .module)) {
                            Text(send.deletionDate, format: .dateTime.year().month().day().hour().minute())
                        }

                        if let expiration = send.expirationDate {
                            metadataRow(label: Text("Expiration Date", bundle: .module)) {
                                if isExpired {
                                    Text("Expired", bundle: .module)
                                        .foregroundStyle(VaultTokens.Colors.fair)
                                } else {
                                    Text(expiration, format: .dateTime.year().month().day().hour().minute())
                                }
                            }
                        }

                        metadataRow(label: Text("Password", bundle: .module)) {
                            Text(send.hasPassword ? "Protected" : "None", bundle: .module)
                        }

                        if send.type == .text {
                            metadataRow(label: Text("Display Mode", bundle: .module)) {
                                Text(send.textHidden ? "Hidden by default" : "Visible", bundle: .module)
                            }
                        }

                        metadataRow(label: Text("My Email", bundle: .module)) {
                            Text(send.hideEmail ? "Hidden" : "Visible", bundle: .module)
                        }
                    }
                    .font(VaultTokens.Typography.subheadline)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                #if !os(macOS)
                if isExpired && !hasLeadingContentCard {
                    Text("This Send has expired and recipients can no longer open it.", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, VaultTokens.Spacing.xs)
                }
                #endif

                if send.hasNotes {
                    ConcentricRectangleCard {
                        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                            HStack {
                                Text("Private Notes", bundle: .module)
                                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .accessibilityAddTraits(.isHeader)
                                Spacer()
                                InlineCopyBadge(isPresented: $copiedNotes, trigger: notesCopyTrigger)
                                Button {
                                    if revealedNotes != nil {
                                        onHideSecret(.notes)
                                    } else {
                                        onRevealSecret(.notes)
                                    }
                                } label: {
                                    Image(systemName: revealedNotes != nil ? "eye.slash" : "eye")
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel(
                                    revealedNotes != nil
                                        ? Text("Hide private notes", bundle: .module)
                                        : Text("Reveal private notes", bundle: .module)
                                )
                                Button {
                                    onCopySecret(.notes)
                                    notesCopyTrigger &+= 1
                                    copiedNotes = true
                                } label: {
                                    Image(systemName: "doc.on.doc")
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel(Text("Copy private notes", bundle: .module))
                            }
                            if let revealedNotes {
                                Text(revealedNotes)
                                    .font(VaultTokens.Typography.body)
                                    .textSelection(.enabled)
                                    .privacySensitive()
                            } else {
                                Text("••••••••••••••••")
                                    .font(VaultTokens.Typography.monospacedSecret)
                                    .foregroundStyle(.secondary)
                                    .accessibilityLabel(Text("Hidden private notes", bundle: .module))
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                if send.hasPassword {
                    Button {
                        onRemovePassword()
                    } label: {
                        Label {
                            Text("Remove Password", bundle: .module)
                        } icon: {
                            Image(systemName: "lock.open")
                        }
                        .frame(maxWidth: .infinity)
                        #if !os(macOS)
                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                        #endif
                    }
                    .buttonStyle(.bordered)
                    #if !os(macOS)
                    .controlSize(.large)
                    #endif
                    .disabled(isSubmitting)
                }

                Button(role: .destructive) {
                    onDelete()
                } label: {
                    Label {
                        Text("Delete Send", bundle: .module)
                    } icon: {
                        Image(systemName: "trash")
                    }
                    .foregroundStyle(VaultTokens.Colors.weak)
                    .frame(maxWidth: .infinity)
                    #if !os(macOS)
                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                    #endif
                }
                .buttonStyle(.bordered)
                #if !os(macOS)
                .controlSize(.large)
                #endif
                .tint(VaultTokens.Colors.weak)
                .disabled(isSubmitting)
            }
            .frame(maxWidth: 540, alignment: .leading)
            .frame(maxWidth: .infinity)
            .padding(VaultTokens.Spacing.lg)
        }
        .onChange(of: send.id) { _, _ in
            copiedLink = false
            copiedText = false
            copiedNotes = false
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
    }

    @ViewBuilder
    private var publicationStatusCard: some View {
        let info = publicationStatusPresentation
        ConcentricRectangleCard {
            HStack(alignment: .top, spacing: VaultTokens.Spacing.sm) {
                Image(systemName: info.symbol)
                    .foregroundStyle(info.tint)
                    .font(.body.weight(.semibold))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                    Text(info.title, bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.semibold))
                        .foregroundStyle(info.tint)
                    Text(info.detail, bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .accessibilityElement(children: .combine)
        }
    }

    private var publicationStatusPresentation: (title: LocalizedStringKey, detail: LocalizedStringKey, symbol: String, tint: Color) {
        switch send.publicationState {
        case .published:
            return ("Synced to server", "Ready to share.", "checkmark.icloud", .green)
        case .publishUncertain:
            return (
                "Waiting for server confirmation",
                "Creation could not be confirmed with the server. Sync to verify status before sharing.",
                "exclamationmark.icloud",
                VaultTokens.Colors.fair
            )
        }
    }

    @ViewBuilder
    private func metadataRow<Value: View>(
        label: Text,
        @ViewBuilder value: () -> Value
    ) -> some View {
        #if os(macOS)
        HStack(alignment: .firstTextBaseline, spacing: VaultTokens.Spacing.md) {
            label
                .foregroundStyle(.secondary)
                .frame(width: 108, alignment: .leading)
            value()
                .foregroundStyle(.primary)
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .combine)
        #else
        LabeledContent {
            value()
        } label: {
            label
                .foregroundStyle(.secondary)
        }
        #endif
    }
}

struct SendDetailSheet: View {
    let send: SendSummary
    let detail: SendDetailView?
    let revealedSecrets: [SendSecretFieldKind: String]
    let isSubmitting: Bool
    let onRevealSecret: (SendSecretFieldKind) -> Void
    let onHideSecret: (SendSecretFieldKind) -> Void
    let onCopySecret: (SendSecretFieldKind) -> Void
    let onEdit: () -> Void
    let onRemovePassword: () -> Void
    let onDelete: () -> Void
    let onClose: () -> Void

    var body: some View {
        NavigationStack {
            SendDetailContent(
                send: send,
                detail: detail,
                revealedSecrets: revealedSecrets,
                isSubmitting: isSubmitting,
                onRevealSecret: onRevealSecret,
                onHideSecret: onHideSecret,
                onCopySecret: onCopySecret,
                onEdit: onEdit,
                onRemovePassword: onRemovePassword,
                onDelete: onDelete
            )
            .navigationTitle(Text("Send Details", bundle: .module))
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                #if os(iOS)
                ToolbarItem(placement: .topBarTrailing) {
                    Button(role: .close, action: onClose)
                }
                #else
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        onClose()
                    } label: {
                        Text("Done", bundle: .module)
                    }
                }
                #endif
            }
        }
        #if os(iOS)
        .presentationDragIndicator(.visible)
        .presentationSizing(.page)
        #endif
    }
}
