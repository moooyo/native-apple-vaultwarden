import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Offline password health diagnostics screen displaying weak passwords, reused password
/// clusters, insecure HTTP URLs, legacy user-keyed item counts, and manual per-item key upgrades.
public struct AuditScreen: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    private let viewModel: AuditViewModel
    private let accountID: String
    private let onSelectCipher: ((String) -> Void)?

    @State private var auditHapticTrigger = 0

    public init(
        viewModel: AuditViewModel,
        accountID: String,
        onSelectCipher: ((String) -> Void)? = nil
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.onSelectCipher = onSelectCipher
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                if let error = viewModel.errorMessage {
                    ErrorBannerView(message: error) {
                        Task { await viewModel.runAudit(accountID: accountID) }
                    }
                }

                if viewModel.isAnalyzing && viewModel.report == nil {
                    VStack(spacing: VaultTokens.Spacing.md) {
                        ProgressView()
                        Text("Analyzing vault security offline…", bundle: .module)
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, VaultTokens.Spacing.xxl)
                } else if let report = viewModel.report {
                    summaryCard(report: report)

                    if report.legacyUserKeyedCount > 0 || viewModel.lastUpgradeSummary != nil {
                        keyUpgradeCard(report: report)
                    }

                    breachCheckCard()

                    if !report.weakFindings.isEmpty {
                        weakPasswordsSection(findings: report.weakFindings)
                    }

                    if !report.reusedGroups.isEmpty {
                        reusedPasswordsSection(groups: report.reusedGroups)
                    }

                    if !report.insecureURLFindings.isEmpty {
                        insecureURLsSection(findings: report.insecureURLFindings)
                    }

                    if report.weakFindings.isEmpty
                        && report.reusedGroups.isEmpty
                        && report.insecureURLFindings.isEmpty {
                        ConcentricRectangleCard {
                            HStack(spacing: VaultTokens.Spacing.md) {
                                Image(systemName: "checkmark.shield.fill")
                                    .font(.title2)
                                    .foregroundStyle(VaultTokens.Colors.strong)
                                    .accessibilityHidden(true)
                                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                                    Text("No Password Health Issues Found", bundle: .module)
                                        .font(VaultTokens.Typography.headline)
                                    Text(
                                        "All scanned logins passed offline strength, reuse, and HTTPS checks.",
                                        bundle: .module
                                    )
                                    .font(VaultTokens.Typography.footnote)
                                    .foregroundStyle(.secondary)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .accessibilityElement(children: .combine)
                        }
                    }
                }
            }
            .frame(maxWidth: 600, alignment: .leading)
            .frame(maxWidth: .infinity)
            .padding(VaultTokens.Spacing.lg)
        }
        #if !os(macOS)
        .refreshable {
            auditHapticTrigger &+= 1
            await viewModel.runAudit(accountID: accountID)
        }
        #endif
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .navigationTitle(Text("Password Health", bundle: .module))
        .vaultHaptic(.lightImpact, trigger: auditHapticTrigger)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    auditHapticTrigger &+= 1
                    Task { await viewModel.runAudit(accountID: accountID) }
                } label: {
                    Label {
                        Text("Re-run Audit", bundle: .module)
                    } icon: {
                        Image(systemName: "arrow.clockwise")
                    }
                }
                .disabled(viewModel.isAnalyzing)
            }
        }
        .task(id: accountID) {
            if viewModel.report == nil || viewModel.auditedAccountID != accountID {
                await viewModel.runAudit(accountID: accountID)
            }
        }
    }

    // MARK: - Summary Card

    private func summaryCard(report: VaultHealthReport) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                HStack(spacing: VaultTokens.Spacing.md) {
                    Image(systemName: report.overallSeverity.symbolName)
                        .font(.title)
                        .foregroundStyle(report.overallSeverity.color)
                        .accessibilityHidden(true)

                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                        report.overallSeverity.labelText
                            .font(VaultTokens.Typography.sectionTitle)
                            .accessibilityAddTraits(.isHeader)
                        Text("Scanned \(report.scannedLoginCount) logins offline", bundle: .module)
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    Text(report.generatedAt, format: .dateTime.hour().minute())
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                }

                Divider()

                LazyVGrid(
                    columns: [GridItem(.flexible()), GridItem(.flexible())],
                    spacing: VaultTokens.Spacing.sm
                ) {
                    metricTile(
                        title: Text("Weak Passwords", bundle: .module),
                        count: report.weakFindings.count,
                        tint: report.weakFindings.isEmpty ? VaultTokens.Colors.strong : VaultTokens.Colors.weak
                    )
                    metricTile(
                        title: Text("Reused Groups", bundle: .module),
                        count: report.reusedGroups.count,
                        tint: report.reusedGroups.isEmpty ? VaultTokens.Colors.strong : VaultTokens.Colors.weak
                    )
                    metricTile(
                        title: Text("Insecure HTTP", bundle: .module),
                        count: report.insecureURLFindings.count,
                        tint: report.insecureURLFindings.isEmpty ? VaultTokens.Colors.strong : VaultTokens.Colors.fair
                    )
                    metricTile(
                        title: Text("Legacy Item Keys", bundle: .module),
                        count: report.legacyUserKeyedCount,
                        tint: report.legacyUserKeyedCount == 0 ? VaultTokens.Colors.strong : VaultTokens.Colors.good
                    )
                }
            }
        }
    }

    private func metricTile(title: Text, count: Int, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
            Text("\(count)")
                .font(VaultTokens.Typography.title)
                .foregroundStyle(tint)
                .monospacedDigit()
            title
                .font(VaultTokens.Typography.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(VaultTokens.Spacing.sm)
        .background(
            VaultTokens.Colors.subtleFill,
            in: RoundedRectangle(cornerRadius: VaultTokens.compactRadius, style: .continuous)
        )
        .accessibilityElement(children: .combine)
    }

    // MARK: - Key Upgrade Card

    private func keyUpgradeCard(report: VaultHealthReport) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                HStack {
                    Image(systemName: "key.radiowaves.forward.fill")
                        .foregroundStyle(Color.accentColor)
                        .accessibilityHidden(true)
                    Text("Per-Item Key Protection", bundle: .module)
                        .font(VaultTokens.Typography.headline)
                        .accessibilityAddTraits(.isHeader)
                    Spacer()
                }

                if report.legacyUserKeyedCount > 0 {
                    Group {
                        if report.legacyUserKeyedCount == 1 {
                            Text(
                                "1 personal item still uses the legacy user key. Upgrading assigns it its own encryption key.",
                                bundle: .module
                            )
                        } else {
                            Text(
                                "\(report.legacyUserKeyedCount) personal items still use the legacy user key. Upgrading assigns each item its own encryption key.",
                                bundle: .module
                            )
                        }
                    }
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(.secondary)

                    ProminentActionButton(
                        "Upgrade Legacy Item Keys",
                        bundle: .module,
                        systemImage: "arrow.up.circle.fill",
                        isLoading: viewModel.isUpgradingKeys
                    ) {
                        Task {
                            _ = try? await viewModel.upgradeLegacyCipherKeys(accountID: accountID)
                        }
                    }
                }

                if let summary = viewModel.lastUpgradeSummary {
                    Text(
                        "Upgraded: \(summary.upgradedCount) · Skipped: \(summary.skippedCount)",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(VaultTokens.Colors.strong)
                }
            }
        }
    }

    // MARK: - Opt-In HIBP Breach Check Card

    private func breachCheckCard() -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                HStack(spacing: VaultTokens.Spacing.sm) {
                    Image(systemName: "shield.lefthalf.filled.badge.checkmark")
                        .foregroundStyle(
                            (viewModel.breachReport?.findings.isEmpty ?? true)
                                ? Color.accentColor
                                : VaultTokens.Colors.weak
                        )
                        .accessibilityHidden(true)
                    Text("Data Breach Check (HIBP)", bundle: .module)
                        .font(VaultTokens.Typography.headline)
                        .accessibilityAddTraits(.isHeader)
                    Spacer()
                    if let breach = viewModel.breachReport {
                        StatusPillBadge(
                            text: breach.findings.isEmpty
                                ? Text("Safe", bundle: .module)
                                : Text("\(breach.findings.count) Exposed", bundle: .module),
                            tint: breach.findings.isEmpty ? VaultTokens.Colors.strong : VaultTokens.Colors.weak
                        )
                    }
                }

                Text(
                    "Checks your login passwords against Have I Been Pwned using k-anonymity. Only the first 5 characters of each SHA-1 hash are sent — your passwords never leave this device.",
                    bundle: .module
                )
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(.secondary)

                if let breachError = viewModel.breachErrorMessage {
                    ErrorBannerView(message: breachError) {
                        Task { await viewModel.runBreachCheck(accountID: accountID) }
                    }
                }

                ProminentActionButton(
                    viewModel.breachReport == nil ? "Check for Exposed Passwords" : "Re-check Exposed Passwords",
                    bundle: .module,
                    systemImage: "magnifyingglass.circle.fill",
                    isLoading: viewModel.isCheckingBreaches
                ) {
                    auditHapticTrigger &+= 1
                    Task { await viewModel.runBreachCheck(accountID: accountID) }
                }

                if let breach = viewModel.breachReport {
                    if breach.findings.isEmpty {
                        HStack(spacing: VaultTokens.Spacing.sm) {
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundStyle(VaultTokens.Colors.strong)
                                .accessibilityHidden(true)
                            Text(
                                "Checked \(breach.checkedUniquePasswords) unique passwords across \(breach.scannedLoginCount) logins. None appeared in known data breaches.",
                                bundle: .module
                            )
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                        }
                        .accessibilityElement(children: .combine)
                    } else {
                        Divider()
                        ForEach(Array(breach.findings.enumerated()), id: \.element.id) { index, finding in
                            if index > 0 {
                                Divider()
                            }
                            let rowContent = HStack(spacing: VaultTokens.Spacing.sm) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(finding.cipherName)
                                        .font(VaultTokens.Typography.body.weight(.medium))
                                        .foregroundStyle(.primary)
                                    if let username = finding.username, !username.isEmpty {
                                        Text(username)
                                            .font(VaultTokens.Typography.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                Spacer()
                                StatusPillBadge(
                                    text: Text(verbatim: "\(finding.exposureCount.formatted())×"),
                                    tint: VaultTokens.Colors.weak
                                )
                                if onSelectCipher != nil {
                                    Image(systemName: "chevron.right")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.tertiary)
                                        .accessibilityHidden(true)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(Rectangle())

                            if let onSelectCipher {
                                AuditInteractiveRowButton {
                                    onSelectCipher(finding.cipherID)
                                } label: {
                                    rowContent
                                }
                                .accessibilityElement(children: .combine)
                            } else {
                                rowContent
                                    .accessibilityElement(children: .combine)
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - Finding Sections

    private func weakPasswordsSection(findings: [WeakPasswordFinding]) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                Text("Weak Passwords", bundle: .module)
                    .font(VaultTokens.Typography.headline)
                    .accessibilityAddTraits(.isHeader)

                ForEach(Array(findings.enumerated()), id: \.element.id) { index, finding in
                    if index > 0 {
                        Divider()
                    }
                    let style = PasswordStrengthStyle(score: finding.score)
                    let isAccessibility = dynamicTypeSize.isAccessibilitySize
                    let headerLayout = isAccessibility
                        ? AnyLayout(VStackLayout(alignment: .leading, spacing: VaultTokens.Spacing.xs))
                        : AnyLayout(HStackLayout())

                    let rowContent = HStack(spacing: VaultTokens.Spacing.sm) {
                        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                            headerLayout {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(finding.cipherName)
                                        .font(VaultTokens.Typography.body.weight(.medium))
                                        .foregroundStyle(.primary)
                                    if let username = finding.username, !username.isEmpty {
                                        Text(username)
                                            .font(VaultTokens.Typography.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                if !isAccessibility {
                                    Spacer()
                                }
                                StatusPillBadge(text: style.labelText, tint: style.color)
                            }

                            if !finding.reasons.isEmpty {
                                HStack(spacing: VaultTokens.Spacing.xs) {
                                    ForEach(finding.reasons, id: \.self) { reason in
                                        reason.labelText
                                            .font(VaultTokens.Typography.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }

                        if onSelectCipher != nil {
                            Image(systemName: "chevron.right")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.tertiary)
                                .accessibilityHidden(true)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())

                    if let onSelectCipher {
                        AuditInteractiveRowButton {
                            onSelectCipher(finding.cipherID)
                        } label: {
                            rowContent
                        }
                        .accessibilityElement(children: .combine)
                    } else {
                        rowContent
                            .accessibilityElement(children: .combine)
                    }
                }
            }
        }
    }

    private func reusedPasswordsSection(groups: [ReusedPasswordGroup]) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                Text("Reused Passwords", bundle: .module)
                    .font(VaultTokens.Typography.headline)
                    .accessibilityAddTraits(.isHeader)

                ForEach(Array(groups.enumerated()), id: \.element.id) { index, group in
                    if index > 0 {
                        Divider()
                    }
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                        HStack {
                            Text("Shared across \(group.count) items", bundle: .module)
                                .font(VaultTokens.Typography.subheadline.weight(.semibold))
                                .foregroundStyle(VaultTokens.Colors.weak)
                            Spacer()
                        }

                        if let onSelectCipher, !group.cipherIDs.isEmpty {
                            let entries = Array(zip(group.cipherIDs, group.cipherNames))
                            VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                                ForEach(entries, id: \.0) { cipherID, cipherName in
                                    AuditInteractiveRowButton {
                                        onSelectCipher(cipherID)
                                    } label: {
                                        HStack(spacing: VaultTokens.Spacing.sm) {
                                            Text(cipherName)
                                                .font(VaultTokens.Typography.footnote.weight(.medium))
                                                .foregroundStyle(.primary)
                                            Spacer()
                                            Image(systemName: "chevron.right")
                                                .font(.caption2.weight(.semibold))
                                                .foregroundStyle(.tertiary)
                                                .accessibilityHidden(true)
                                        }
                                        .padding(.vertical, 6)
                                        #if !os(macOS)
                                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                                        #endif
                                        .contentShape(Rectangle())
                                    }
                                }
                            }
                        } else {
                            Text(group.cipherNames.joined(separator: ", "))
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(.secondary)
                                .accessibilityElement(children: .combine)
                        }
                    }
                }
            }
        }
    }

    private func insecureURLsSection(findings: [UnprotectedLoginFinding]) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                Text("Insecure HTTP Websites", bundle: .module)
                    .font(VaultTokens.Typography.headline)
                    .accessibilityAddTraits(.isHeader)

                ForEach(Array(findings.enumerated()), id: \.element.id) { index, finding in
                    if index > 0 {
                        Divider()
                    }
                    let isAccessibility = dynamicTypeSize.isAccessibilitySize
                    let headerLayout = isAccessibility
                        ? AnyLayout(VStackLayout(alignment: .leading, spacing: VaultTokens.Spacing.xs))
                        : AnyLayout(HStackLayout())

                    let rowContent = HStack(spacing: VaultTokens.Spacing.sm) {
                        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                            headerLayout {
                                Text(finding.cipherName)
                                    .font(VaultTokens.Typography.body.weight(.medium))
                                    .foregroundStyle(.primary)
                                if !isAccessibility {
                                    Spacer()
                                }
                                if finding.missingTOTP {
                                    StatusPillBadge(
                                        text: Text("No 2FA", bundle: .module),
                                        tint: VaultTokens.Colors.fair
                                    )
                                }
                            }

                            ForEach(finding.insecureHTTPURLs, id: \.self) { url in
                                Text(url)
                                    .font(VaultTokens.Typography.caption)
                                    .foregroundStyle(VaultTokens.Colors.fair)
                                    .environment(\.layoutDirection, .leftToRight)
                            }
                        }

                        if onSelectCipher != nil {
                            Image(systemName: "chevron.right")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.tertiary)
                                .accessibilityHidden(true)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())

                    if let onSelectCipher {
                        AuditInteractiveRowButton {
                            onSelectCipher(finding.cipherID)
                        } label: {
                            rowContent
                        }
                        .accessibilityElement(children: .combine)
                    } else {
                        rowContent
                            .accessibilityElement(children: .combine)
                    }
                }
            }
        }
    }
}

private struct AuditInteractiveRowButton<Label: View>: View {
    let action: () -> Void
    @ViewBuilder let label: () -> Label

    #if os(macOS)
    @State private var isHovering = false
    @FocusState private var isFocused: Bool
    #endif

    var body: some View {
        Button(action: action) {
            label()
                #if os(macOS)
                .padding(.horizontal, 6)
                .padding(.vertical, 4)
                .background(
                    isHovering ? VaultTokens.Colors.subtleFill.opacity(0.65) : Color.clear,
                    in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                )
                .overlay {
                    if isFocused {
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(Color.accentColor.opacity(0.85), lineWidth: 1.5)
                    }
                }
                #endif
        }
        .buttonStyle(.plain)
        #if os(macOS)
        .focused($isFocused)
        .onHover { hovering in
            isHovering = hovering
        }
        #endif
    }
}
