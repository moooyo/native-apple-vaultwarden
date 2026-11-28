import Accessibility
import SwiftUI
import DesignSystem

@MainActor
@Observable
final class VaultOperationFeedback {
    struct Notice: Identifiable {
        let id = UUID()
        let message: String
        let expires = ContinuousClock.now.advanced(by: .seconds(4))
        let impact: Bool
        let undo: (@MainActor () async throws -> Void)?
    }

    private(set) var notice: Notice?

    func show(_ message: String, impact: Bool = false, undo: (@MainActor () async throws -> Void)? = nil) {
        notice = Notice(message: message, impact: impact || undo != nil, undo: undo)
        AccessibilityNotification.Announcement(message).post()
    }

    func clear(_ id: UUID) {
        if notice?.id == id { notice = nil }
    }
}

extension EnvironmentValues {
    @Entry var vaultFeedback: VaultOperationFeedback? = nil
}

extension View {
    func vaultOperationFeedback() -> some View { modifier(VaultFeedbackPresenter()) }
}

private struct VaultFeedbackPresenter: ViewModifier {
    @State private var feedback = VaultOperationFeedback()
    @State private var undoFailed = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        content
            .environment(\.vaultFeedback, feedback)
            .overlay(alignment: .bottom) {
                ZStack {
                    if let notice = feedback.notice { toast(notice) }
                }
                .animation(VaultMotion.toastAnimation(reduceMotion: reduceMotion), value: feedback.notice?.id)
            }
            .sensoryFeedback(trigger: feedback.notice?.id) { _, _ in
                feedback.notice?.impact == true ? .impact(weight: .medium) : nil
            }
            .alert("无法撤销操作", isPresented: $undoFailed) {
                Button("好", role: .cancel) {}
            } message: { Text("请刷新保险库后重试。") }
    }

    private func toast(_ notice: VaultOperationFeedback.Notice) -> some View {
        HStack(spacing: Spacing.md) {
            Label(notice.message, systemImage: "checkmark.circle")
                .fixedSize(horizontal: false, vertical: true)
            if let undo = notice.undo {
                Button("撤销") {
                    guard feedback.notice?.id == notice.id, .now < notice.expires else { return }
                    feedback.clear(notice.id)
                    Task {
                        do { try await undo() }
                        catch { undoFailed = true }
                    }
                }
                .fontWeight(.semibold)
                .frame(minHeight: 44)
                .accessibilityIdentifier("vault.undo")
            }
        }
        .font(.subheadline)
        .padding(.horizontal, Spacing.lg)
        .frame(minHeight: 44)
        .glassStyle(in: Capsule())
        .padding(.horizontal, Spacing.lg)
        .padding(.bottom, Spacing.sm)
        .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
        .task(id: notice.id) {
            do { try await Task.sleep(until: notice.expires, clock: .continuous) }
            catch { return }
            feedback.clear(notice.id)
        }
    }
}
