import SwiftUI
import VaultCoreAPI

/// Compact foreground vault status banner shown while the local derived search index
/// is rebuilding or unavailable and the list falls back to newest-first browsing.
public struct SearchRecoveryStatusBanner: View {
    public let status: SearchIndexStatus
    public let isRetrying: Bool
    public let showTemporaryOrderNote: Bool
    public var onRetry: (() -> Void)?

    public init(
        status: SearchIndexStatus,
        isRetrying: Bool = false,
        showTemporaryOrderNote: Bool = true,
        onRetry: (() -> Void)? = nil
    ) {
        self.status = status
        self.isRetrying = isRetrying
        self.showTemporaryOrderNote = showTemporaryOrderNote
        self.onRetry = onRetry
    }

    public var body: some View {
        switch status {
        case .ready:
            EmptyView()

        case .rebuilding(let completed, let total):
            let clampedCompleted = total > 0 ? min(max(completed, 0), total) : 0
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                HStack(spacing: VaultTokens.Spacing.sm) {
                    if total <= 0 {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: "arrow.triangle.2.circlepath")
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(Color.accentColor)
                            .accessibilityHidden(true)
                    }

                    Text("Rebuilding search index", bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.semibold))
                        .foregroundStyle(.primary)

                    Spacer(minLength: VaultTokens.Spacing.xs)

                    if total > 0 {
                        Text(verbatim: "\(clampedCompleted) / \(total)")
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                }

                if total > 0 {
                    ProgressView(value: Double(clampedCompleted), total: Double(total))
                        .progressViewStyle(.linear)
                } else {
                    Text("Preparing search index…", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                }

                if showTemporaryOrderNote {
                    Text("Showing items newest first while search is rebuilding.", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(VaultTokens.Spacing.sm)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                VaultTokens.Colors.subtleFill,
                in: RoundedRectangle(cornerRadius: VaultTokens.compactRadius, style: .continuous)
            )
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("search-recovery-rebuilding-banner")

        case .unavailable:
            HStack(alignment: .top, spacing: VaultTokens.Spacing.sm) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(VaultTokens.Colors.fair)
                    .accessibilityHidden(true)

                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                    Text("Search index unavailable", bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.semibold))
                        .foregroundStyle(.primary)

                    if showTemporaryOrderNote {
                        Text("Showing items newest first. Retry to rebuild local search.", bundle: .module)
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    } else {
                        Text("Retry to rebuild local search.", bundle: .module)
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }

                Spacer(minLength: VaultTokens.Spacing.xs)

                if let onRetry {
                    Button {
                        onRetry()
                    } label: {
                        if isRetrying {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Text("Retry", bundle: .module)
                                .font(VaultTokens.Typography.footnote.weight(.semibold))
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(isRetrying)
                    .accessibilityIdentifier("search-recovery-retry-button")
                }
            }
            .padding(VaultTokens.Spacing.sm)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                VaultTokens.Colors.fair.opacity(0.12),
                in: RoundedRectangle(cornerRadius: VaultTokens.compactRadius, style: .continuous)
            )
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("search-recovery-unavailable-banner")
        }
    }
}

/// Native empty-state view shown when a nonblank search query is deferred because the
/// derived search index is rebuilding or unavailable. Never implies zero matches.
public struct DeferredSearchStateView: View {
    public let status: SearchIndexStatus
    public let query: String
    public let isRetrying: Bool
    public let onClearSearch: () -> Void
    public var onRetry: (() -> Void)?

    public init(
        status: SearchIndexStatus,
        query: String,
        isRetrying: Bool = false,
        onClearSearch: @escaping () -> Void,
        onRetry: (() -> Void)? = nil
    ) {
        self.status = status
        self.query = query
        self.isRetrying = isRetrying
        self.onClearSearch = onClearSearch
        self.onRetry = onRetry
    }

    public var body: some View {
        switch status {
        case .unavailable:
            ContentUnavailableView {
                Label {
                    Text("Search Unavailable", bundle: .module)
                } icon: {
                    Image(systemName: "exclamationmark.magnifyingglass")
                }
            } description: {
                Text(
                    "Search for “\(query)” requires the local search index. Retry rebuilding search, or clear search to browse items newest first.",
                    bundle: .module
                )
            } actions: {
                if let onRetry {
                    Button {
                        onRetry()
                    } label: {
                        if isRetrying {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Text("Retry Search Index", bundle: .module)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(isRetrying)
                    .accessibilityIdentifier("search-recovery-retry-button")
                }

                Button {
                    onClearSearch()
                } label: {
                    Text("Clear Search to Browse", bundle: .module)
                }
                .buttonStyle(.bordered)
                .accessibilityIdentifier("search-recovery-clear-button")
            }
            .accessibilityIdentifier("search-recovery-deferred-view")

        case .rebuilding(let completed, let total):
            let clampedCompleted = total > 0 ? min(max(completed, 0), total) : 0
            ContentUnavailableView {
                Label {
                    Text("Search Paused While Rebuilding", bundle: .module)
                } icon: {
                    Image(systemName: "magnifyingglass.circle")
                }
            } description: {
                VStack(spacing: VaultTokens.Spacing.sm) {
                    if total > 0 {
                        Text(
                            "Search results for “\(query)” will load automatically once rebuilding finishes (\(clampedCompleted)/\(total)). Clear search to browse items newest first.",
                            bundle: .module
                        )
                        ProgressView(value: Double(clampedCompleted), total: Double(total))
                            .progressViewStyle(.linear)
                            .frame(maxWidth: 220)
                    } else {
                        Text(
                            "Search results for “\(query)” will load automatically once rebuilding finishes. Clear search to browse items newest first.",
                            bundle: .module
                        )
                        ProgressView()
                            .controlSize(.small)
                    }
                }
            } actions: {
                Button {
                    onClearSearch()
                } label: {
                    Text("Clear Search to Browse", bundle: .module)
                }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("search-recovery-clear-button")
            }
            .accessibilityIdentifier("search-recovery-deferred-view")

        case .ready:
            EmptyView()
        }
    }
}
