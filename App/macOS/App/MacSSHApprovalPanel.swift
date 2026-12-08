import AppKit
import SwiftUI
import VaultDesignSystem

// MARK: - Non-Activating Glass NSPanel

private final class SSHApprovalNSPanel: NSPanel {
    init(contentRect: NSRect) {
        super.init(
            contentRect: contentRect,
            styleMask: [.nonactivatingPanel, .titled, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )

        isFloatingPanel = true
        level = .floating
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient]
        hidesOnDeactivate = false
        isReleasedWhenClosed = false
        isOpaque = false
        backgroundColor = .clear
        hasShadow = true
        titleVisibility = .hidden
        titlebarAppearsTransparent = true
        isMovableByWindowBackground = true

        standardWindowButton(.closeButton)?.isHidden = true
        standardWindowButton(.miniaturizeButton)?.isHidden = true
        standardWindowButton(.zoomButton)?.isHidden = true
    }

    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
}

// MARK: - Presenter

/// Presents a non-activating 400 x 428 glass approval panel whenever `OpenVaultCore.xpc`
/// receives an SSH signing request, enforcing a 30-second countdown deadline and fresh
/// Touch ID / macOS login authentication before approving.
@MainActor
final class MacSSHApprovalPresenter {
    private static let panelSize = NSSize(width: 400, height: 428)
    private static let defaultTimeoutSeconds: TimeInterval = 30

    private var activePanel: NSPanel?
    private var activeTimeoutTask: Task<Void, Never>?
    private var activeResolution: ((XPCSSHApprovalDecisionDTO) -> Void)?
    private var pendingWaiters: [CheckedContinuation<Void, Never>] = []
    private var isPresenting: Bool = false

    func present(_ request: XPCSSHApprovalRequestDTO) async -> XPCSSHApprovalDecisionDTO {
        await acquirePresentationSlot()
        defer { releasePresentationSlot() }

        guard !Task.isCancelled else {
            return .denied
        }

        let effectiveTimeout: TimeInterval
        if request.remainingTimeoutSeconds > 0 {
            effectiveTimeout = min(request.remainingTimeoutSeconds, Self.defaultTimeoutSeconds)
        } else {
            effectiveTimeout = Self.defaultTimeoutSeconds
        }

        let deadline = Date().addingTimeInterval(effectiveTimeout)

        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<XPCSSHApprovalDecisionDTO, Never>) in
                var hasResumed = false
                let resolve: @MainActor (XPCSSHApprovalDecisionDTO) -> Void = { [weak self] decision in
                    guard !hasResumed else { return }
                    hasResumed = true
                    self?.tearDownActivePanel()
                    continuation.resume(returning: decision)
                }

                self.activeResolution = resolve

                let panel = SSHApprovalNSPanel(
                    contentRect: NSRect(origin: .zero, size: Self.panelSize)
                )

                let contentView = SSHApprovalPanelView(
                    request: request,
                    deadline: deadline,
                    totalDuration: effectiveTimeout,
                    onApprove: { duration in
                        resolve(.approved(duration: duration))
                    },
                    onDeny: {
                        resolve(.denied)
                    }
                )

                let hostingView = NSHostingView(rootView: contentView)
                hostingView.frame = NSRect(origin: .zero, size: Self.panelSize)
                panel.contentView = hostingView
                Self.positionPanel(panel)

                self.activePanel = panel
                panel.orderFrontRegardless()

                self.activeTimeoutTask = Task { [weak self] in
                    let clock = ContinuousClock()
                    do {
                        try await clock.sleep(for: .seconds(effectiveTimeout))
                    } catch {
                        return
                    }
                    guard !Task.isCancelled else { return }
                    self?.activeResolution?(.denied)
                }
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.activeResolution?(.denied)
            }
        }
    }

    private func tearDownActivePanel() {
        activeTimeoutTask?.cancel()
        activeTimeoutTask = nil
        activeResolution = nil

        if let panel = activePanel {
            panel.orderOut(nil)
            panel.close()
            activePanel = nil
        }
    }

    private func acquirePresentationSlot() async {
        if !isPresenting {
            isPresenting = true
            return
        }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            pendingWaiters.append(continuation)
        }
    }

    private func releasePresentationSlot() {
        if let next = pendingWaiters.first {
            pendingWaiters.removeFirst()
            next.resume()
        } else {
            isPresenting = false
        }
    }

    private static func positionPanel(_ panel: NSPanel) {
        let mouseLocation = NSEvent.mouseLocation
        let targetScreen = NSScreen.screens.first { NSMouseInRect(mouseLocation, $0.frame, false) }
            ?? NSScreen.main
            ?? NSScreen.screens.first

        guard let visibleFrame = targetScreen?.visibleFrame else {
            panel.center()
            return
        }

        let originX = visibleFrame.midX - (panelSize.width / 2)
        let originY = visibleFrame.midY - (panelSize.height / 2) + (visibleFrame.height * 0.08)
        panel.setFrameOrigin(NSPoint(x: round(originX), y: round(originY)))
    }
}

// MARK: - Approval Duration Option

private enum SSHDurationChoice: Int, CaseIterable, Identifiable {
    case once
    case fifteenMinutes
    case untilLock

    var id: Int { rawValue }

    var title: String {
        switch self {
        case .once:
            return "Once"
        case .fifteenMinutes:
            return "15 Minutes"
        case .untilLock:
            return "Until Lock"
        }
    }

    var dto: XPCSSHApprovalDurationDTO {
        switch self {
        case .once:
            return .once
        case .fifteenMinutes:
            return .minutes(15)
        case .untilLock:
            return .untilLock
        }
    }
}

// MARK: - SwiftUI Glass Panel Content

private struct SSHApprovalPanelView: View {
    let request: XPCSSHApprovalRequestDTO
    let deadline: Date
    let totalDuration: TimeInterval
    let onApprove: (XPCSSHApprovalDurationDTO) -> Void
    let onDeny: () -> Void

    @State private var selectedDuration: SSHDurationChoice = .once
    @State private var isAuthenticating: Bool = false
    @State private var authError: String?

    var body: some View {
        GlassScrim(cornerRadius: 20) {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                headerSection

                OTPCountdownBar(
                    expirationDate: deadline,
                    period: max(1, totalDuration)
                )

                ScrollView {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                        peerCard
                        keyCard
                        if hasVerifiedHost {
                            hostCard
                        }
                        if request.isVaultLocked {
                            lockedNotice
                        }
                    }
                }
                .scrollIndicators(.hidden)

                durationSection

                if let authError {
                    Text(authError)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(VaultTokens.Colors.weak)
                        .lineLimit(2)
                }

                actionButtons
            }
            .padding(VaultTokens.Spacing.lg)
            .frame(width: 400, height: 428)
        }
        .frame(width: 400, height: 428)
    }

    private var hasVerifiedHost: Bool {
        let hasName = !(request.verifiedHostName?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let hasFingerprint = !(request.verifiedHostKeyFingerprint?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        return hasName || hasFingerprint
    }

    private var headerSection: some View {
        HStack(spacing: VaultTokens.Spacing.md) {
            ItemTileBadge(
                symbolName: "key.horizontal.fill",
                accentColor: .accentColor,
                size: 36
            )

            VStack(alignment: .leading, spacing: 2) {
                Text("SSH Signing Request")
                    .font(VaultTokens.Typography.headline)
                Text("Verify client and key before signing")
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer(minLength: VaultTokens.Spacing.xs)

            TimelineView(.periodic(from: .now, by: 0.25)) { context in
                let remaining = max(0, Int(ceil(deadline.timeIntervalSince(context.date))))
                Text("\(remaining)s")
                    .font(.system(.caption, design: .monospaced).weight(.semibold))
                    .foregroundStyle(remaining <= 5 ? VaultTokens.Colors.expiring : .secondary)
                    .padding(.horizontal, VaultTokens.Spacing.sm)
                    .padding(.vertical, VaultTokens.Spacing.xxs)
                    .background(VaultTokens.Colors.subtleFill, in: Capsule())
            }
        }
    }

    private var peerCard: some View {
        ConcentricRectangleCard(cornerRadius: 10, padding: VaultTokens.Spacing.md) {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                HStack(alignment: .firstTextBaseline) {
                    Text("Requesting App")
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    codeSigningBadge
                }

                Text(request.peer.displayName)
                    .font(VaultTokens.Typography.headline)
                    .lineLimit(1)

                if let detail = peerMetadataLine {
                    Text(detail)
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
        }
    }

    private var codeSigningBadge: some View {
        HStack(spacing: 4) {
            Image(systemName: request.peer.isCodeSigned ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                .font(.caption2)
            Text(request.peer.isCodeSigned ? "Code Signed" : "Unsigned")
                .font(.caption2.weight(.semibold))
        }
        .foregroundStyle(request.peer.isCodeSigned ? VaultTokens.Colors.strong : VaultTokens.Colors.expiring)
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(
            (request.peer.isCodeSigned ? VaultTokens.Colors.strong : VaultTokens.Colors.expiring)
                .opacity(0.14),
            in: Capsule()
        )
    }

    private var peerMetadataLine: String? {
        var parts: [String] = ["PID \(request.peer.pid)"]
        if let signingID = request.peer.signingIdentifier, !signingID.isEmpty {
            parts.append(signingID)
        } else if let path = request.peer.executablePath, !path.isEmpty {
            parts.append(path)
        }
        return parts.joined(separator: " • ")
    }

    private var keyCard: some View {
        ConcentricRectangleCard(cornerRadius: 10, padding: VaultTokens.Spacing.md) {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                Text("SSH Key")
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)

                Text(request.itemName)
                    .font(VaultTokens.Typography.headline)
                    .lineLimit(1)

                Text(request.publicKeyFingerprint)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }
        }
    }

    private var hostCard: some View {
        ConcentricRectangleCard(cornerRadius: 10, padding: VaultTokens.Spacing.md) {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                Text("Verified Host")
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)

                if let hostName = request.verifiedHostName, !hostName.isEmpty {
                    Text(hostName)
                        .font(VaultTokens.Typography.subheadline.weight(.semibold))
                        .lineLimit(1)
                }

                if let hostFingerprint = request.verifiedHostKeyFingerprint, !hostFingerprint.isEmpty {
                    Text(hostFingerprint)
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
        }
    }

    private var lockedNotice: some View {
        HStack(spacing: VaultTokens.Spacing.xs) {
            Image(systemName: "lock.fill")
                .font(.caption)
            Text("Vault is currently locked. Approval requires fresh authentication.")
                .font(VaultTokens.Typography.caption)
        }
        .foregroundStyle(VaultTokens.Colors.expiring)
        .padding(.horizontal, VaultTokens.Spacing.sm)
        .padding(.vertical, VaultTokens.Spacing.xs)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(VaultTokens.Colors.expiring.opacity(0.12), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private var durationSection: some View {
        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
            Text("Approval Duration")
                .font(VaultTokens.Typography.caption)
                .foregroundStyle(.secondary)

            Picker("Approval Duration", selection: $selectedDuration) {
                ForEach(SSHDurationChoice.allCases) { choice in
                    Text(choice.title).tag(choice)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
        }
    }

    private var actionButtons: some View {
        HStack(spacing: VaultTokens.Spacing.sm) {
            Button(role: .cancel) {
                onDeny()
            } label: {
                Text("Deny")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .controlSize(.large)
            .keyboardShortcut(.cancelAction)
            .disabled(isAuthenticating)

            ProminentActionButton(
                title: "Approve",
                systemImage: "touchid",
                isLoading: isAuthenticating,
                fullWidth: true
            ) {
                authenticateAndApprove()
            }
            .keyboardShortcut(.defaultAction)
        }
    }

    private func authenticateAndApprove() {
        guard !isAuthenticating else { return }
        guard Date() < deadline else {
            onDeny()
            return
        }

        isAuthenticating = true
        authError = nil
        let chosenDuration = selectedDuration.dto
        let reason = "Approve SSH signing for \(request.peer.displayName) using \"\(request.itemName)\""

        Task { @MainActor in
            defer { isAuthenticating = false }
            do {
                try await MacBiometricAuth.evaluateForSSHApproval(reason: reason)
                guard Date() < deadline else {
                    onDeny()
                    return
                }
                onApprove(chosenDuration)
            } catch {
                authError = error.localizedDescription
            }
        }
    }
}
