import Darwin
import Foundation

extension AutoFillEventInbox {
    /// The writer and retirement operations contend only at the final rename. Never
    /// hold the cross-process gate over an await, authentication or user interaction.
    func withAdmissionGate<T>(accountID: String, body: (URL) throws -> T) throws -> T {
        let tag = Self.accountTag(for: accountID)
        let gateURL = directoryURL.appendingPathComponent(".\(tag).admission")
        let fd = Darwin.open(gateURL.path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw SecurityBridgeError.storageUnavailable }
        defer { Darwin.close(fd) }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else { throw SecurityBridgeError.storageUnavailable }
        return try body(directoryURL.appendingPathComponent(".\(tag).retired"))
    }

    /// Called only after ending the local login; no writer can commit after this
    /// returns. A retired binding is never reused after removal.
    public func retireEmptyInbox(accountID: String) throws {
        _ = try prepareAccountDirectory(accountTag: Self.accountTag(for: accountID))
        try withAdmissionGate(accountID: accountID) { retired in
            let counts = try pendingFileCounts(accountID: accountID)
            guard !counts.hasPendingEvents, !counts.hasQuarantinedEvents else {
                throw SecurityBridgeError.storageUnavailable
            }
            try Data().write(to: retired, options: .atomic)
        }
    }

    public func reopenRetainedInbox(accountID: String) throws {
        _ = try prepareAccountDirectory(accountTag: Self.accountTag(for: accountID))
        try withAdmissionGate(accountID: accountID) { retired in
            if Darwin.unlink(retired.path) != 0, errno != ENOENT { throw SecurityBridgeError.storageUnavailable }
        }
    }
}
