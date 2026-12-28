import CryptoKit
import Darwin
import Foundation
import os
#if os(macOS)
import Security
#endif
import Synchronization
import VaultBase

/// Cross-process bridge allowing `OpenVaultAutoFill.appex` to reuse an active unlocked host session
/// without prompting a second OpenVault unlock while the main app is unlocked.
///
/// Platform strategy:
/// - **macOS**: Pure in-memory App Group Unix-domain socket IPC (`MacAutoFillSessionBridge`).
///   Zero Keychain or disk persistence; strictly authenticates the peer extension via kernel `LOCAL_PEERTOKEN`
///   and `SecCodeCheckValidity` (matching Team ID and `<hostBundleID>.autofill`).
/// - **iOS / iPadOS**: Short-lived shared Data Protection Keychain session (`KeychainAutoFillSessionBridge`),
///   protected by `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and bound to device boot time,
///   monotonic `CLOCK_MONOTONIC_RAW` auto-lock timeout, account ID, and `protectedUserKey` hash.
public protocol AutoFillSessionBridging: Sendable {
    func publishUnlockedSession(
        account: StoredAccount,
        userKey: SymmetricCryptoKey,
        policy: CorePolicySnapshot,
        epoch: UInt64
    ) async

    func updateUnlockedSessionPolicy(
        _ policy: CorePolicySnapshot,
        account: StoredAccount,
        userKey: SymmetricCryptoKey,
        epoch: UInt64
    ) async

    func refreshUnlockedSessionActivity(
        account: StoredAccount,
        userKey: SymmetricCryptoKey,
        policy: CorePolicySnapshot,
        epoch: UInt64
    ) async

    func clearUnlockedSession(epoch: UInt64) async

    func fetchUnlockedUserKey(
        for account: StoredAccount,
        policy: CorePolicySnapshot
    ) async -> SymmetricCryptoKey?

    func setClipboardClearHandler(_ handler: (@Sendable (Int, TimeInterval) -> Void)?)

    func scheduleClipboardClear(changeCount: Int, lifetimeSeconds: Int) async -> Bool

    func setRecentDomainHandler(_ handler: (@Sendable (String) -> Void)?)

    func reportRecentDomain(_ domain: String) async -> Bool

    func stopForTeardown() async
}

public extension AutoFillSessionBridging {
    func setClipboardClearHandler(_ handler: (@Sendable (Int, TimeInterval) -> Void)?) {
        _ = handler
    }

    func scheduleClipboardClear(changeCount: Int, lifetimeSeconds: Int) async -> Bool {
        _ = (changeCount, lifetimeSeconds)
        return false
    }

    func setRecentDomainHandler(_ handler: (@Sendable (String) -> Void)?) {
        _ = handler
    }

    func reportRecentDomain(_ domain: String) async -> Bool {
        _ = domain
        return false
    }
}

public struct NoopAutoFillSessionBridge: AutoFillSessionBridging {
    public init() {}

    public func publishUnlockedSession(
        account: StoredAccount,
        userKey: SymmetricCryptoKey,
        policy: CorePolicySnapshot,
        epoch: UInt64
    ) async {}

    public func updateUnlockedSessionPolicy(
        _ policy: CorePolicySnapshot,
        account: StoredAccount,
        userKey: SymmetricCryptoKey,
        epoch: UInt64
    ) async {}

    public func refreshUnlockedSessionActivity(
        account: StoredAccount,
        userKey: SymmetricCryptoKey,
        policy: CorePolicySnapshot,
        epoch: UInt64
    ) async {}

    public func clearUnlockedSession(epoch: UInt64) async {}

    public func fetchUnlockedUserKey(
        for account: StoredAccount,
        policy: CorePolicySnapshot
    ) async -> SymmetricCryptoKey? {
        nil
    }

    public func stopForTeardown() async {}
}

// MARK: - Shared Helpers

private enum AutoFillSessionCodec {
    static let maxAccountIDBytes = 512
    static let hashLength = 32
    static let userKeyLength = 64

    static func protectedUserKeyHash(for account: StoredAccount) -> Data {
        Data(SHA256.hash(data: Data(account.protectedUserKey.utf8)))
    }

    static func appendBigEndian<T: FixedWidthInteger>(_ value: T, to data: inout Data) {
        var big = value.bigEndian
        withUnsafeBytes(of: &big) { data.append(contentsOf: $0) }
    }

    static func readBigEndian<T: FixedWidthInteger>(_ type: T.Type, from data: Data, at offset: inout Int) -> T? {
        let size = MemoryLayout<T>.size
        guard offset >= 0, offset + size <= data.count else { return nil }
        var raw: T = 0
        withUnsafeMutableBytes(of: &raw) { dst in
            data.withUnsafeBytes { src in
                if let s = src.baseAddress, let d = dst.baseAddress {
                    d.copyMemory(from: s.advanced(by: offset), byteCount: size)
                }
            }
        }
        offset += size
        return T(bigEndian: raw)
    }

    static func readSlice(count: Int, from data: Data, at offset: inout Int) -> Data? {
        guard count >= 0, offset >= 0, offset + count <= data.count else { return nil }
        var copy = Data(count: count)
        copy.withUnsafeMutableBytes { dst in
            data.withUnsafeBytes { src in
                if let s = src.baseAddress, let d = dst.baseAddress, count > 0 {
                    d.copyMemory(from: s.advanced(by: offset), byteCount: count)
                }
            }
        }
        offset += count
        return copy
    }

    static func isNonZeroUserKey(_ data: Data) -> Bool {
        data.count == userKeyLength && !data.allSatisfy { $0 == 0 }
    }
}

// MARK: - iOS / iPadOS Data Protection Keychain Session Bridge

/// Bounded shared Data Protection Keychain session bridge used on iOS / iPadOS (where the host app
/// is suspended in the background and cannot serve live IPC to `OpenVaultAutoFill.appex`).
public actor KeychainAutoFillSessionBridge: AutoFillSessionBridging {
    public struct ClockSnapshot: Sendable, Equatable {
        public let bootTimeSec: Int64
        public let monotonicNanos: UInt64

        public init(bootTimeSec: Int64, monotonicNanos: UInt64) {
            self.bootTimeSec = bootTimeSec
            self.monotonicNanos = monotonicNanos
        }
    }

    private static let magic: [UInt8] = Array("OVAS".utf8)
    private static let version: UInt8 = 1
    private static let maxBootTimeDriftSeconds: Int64 = 10

    private let keychain: KeychainStore
    private let clockProvider: @Sendable () -> ClockSnapshot?
    private var latestEpoch: UInt64 = 0

    public init(
        keychain: KeychainStore,
        clock: (@Sendable () -> ClockSnapshot?)? = nil
    ) {
        self.keychain = keychain
        self.clockProvider = clock ?? Self.systemClockSnapshot
    }

    public func publishUnlockedSession(
        account: StoredAccount,
        userKey: SymmetricCryptoKey,
        policy: CorePolicySnapshot,
        epoch: UInt64
    ) async {
        guard epoch >= latestEpoch else { return }
        latestEpoch = epoch

        guard Self.isPolicyEligible(policy) else {
            await removePersistedSession()
            return
        }
        guard let now = clockProvider(),
              var envelope = Self.encodeEnvelope(account: account, userKey: userKey, clock: now) else {
            await removePersistedSession()
            return
        }
        defer { envelope.withUnsafeMutableBytes(SecureBytes.erase) }

        try? await keychain.setSecret(envelope, item: OpenVaultConstants.KeychainItem.autoFillSessionKey)

        // If a newer lock/clear raced while the Keychain write was awaiting, immediately wipe it.
        if latestEpoch > epoch {
            await removePersistedSession()
        }
    }

    public func updateUnlockedSessionPolicy(
        _ policy: CorePolicySnapshot,
        account: StoredAccount,
        userKey: SymmetricCryptoKey,
        epoch: UInt64
    ) async {
        await publishUnlockedSession(account: account, userKey: userKey, policy: policy, epoch: epoch)
    }

    public func refreshUnlockedSessionActivity(
        account: StoredAccount,
        userKey: SymmetricCryptoKey,
        policy: CorePolicySnapshot,
        epoch: UInt64
    ) async {
        await publishUnlockedSession(account: account, userKey: userKey, policy: policy, epoch: epoch)
    }

    public func clearUnlockedSession(epoch: UInt64) async {
        if epoch >= latestEpoch {
            latestEpoch = epoch
        }
        await removePersistedSession()
    }

    public func stopForTeardown() async {
        await removePersistedSession()
    }

    public func fetchUnlockedUserKey(
        for account: StoredAccount,
        policy: CorePolicySnapshot
    ) async -> SymmetricCryptoKey? {
        guard Self.isPolicyEligible(policy) else {
            await removePersistedSession()
            return nil
        }
        guard var raw = try? await keychain.getSecret(item: OpenVaultConstants.KeychainItem.autoFillSessionKey) else {
            return nil
        }
        defer { raw.withUnsafeMutableBytes(SecureBytes.erase) }

        guard let now = clockProvider(),
              var decoded = Self.decodeEnvelope(raw) else {
            await removePersistedSession()
            return nil
        }
        defer { decoded.userKeyBytes.withUnsafeMutableBytes(SecureBytes.erase) }

        // Detect reboots or monotonic/wall-clock tampering.
        guard now.monotonicNanos >= decoded.lastActivityMonotonicNanos else {
            await removePersistedSession()
            return nil
        }
        let bootDelta = now.bootTimeSec >= decoded.bootTimeSec
            ? now.bootTimeSec - decoded.bootTimeSec
            : decoded.bootTimeSec - now.bootTimeSec
        guard bootDelta <= Self.maxBootTimeDriftSeconds else {
            await removePersistedSession()
            return nil
        }

        // Enforce idle timeout using CLOCK_MONOTONIC_RAW (advances during sleep).
        if let timeoutNanos = Self.timeoutNanoseconds(for: policy.autoLockPolicy) {
            let elapsed = now.monotonicNanos - decoded.lastActivityMonotonicNanos
            guard elapsed < timeoutNanos else {
                await removePersistedSession()
                return nil
            }
        }

        // Bind strictly to current account ID and protectedUserKey generation.
        let expectedHash = AutoFillSessionCodec.protectedUserKeyHash(for: account)
        let hashMatches = decoded.protectedUserKeyHash.withUnsafeBytes { lhs in
            expectedHash.withUnsafeBytes { rhs in
                SecureBytes.constantTimeEqual(lhs, rhs)
            }
        }
        guard decoded.accountID == account.id,
              hashMatches,
              AutoFillSessionCodec.isNonZeroUserKey(decoded.userKeyBytes) else {
            await removePersistedSession()
            return nil
        }

        return try? SymmetricCryptoKey(combined: decoded.userKeyBytes)
    }

    // MARK: - Policy & Clock Helpers

    private static func isPolicyEligible(_ policy: CorePolicySnapshot) -> Bool {
        switch policy.autoLockPolicy {
        case .immediately:
            return false
        case .minutes(let m), .onSystemIdle(let m):
            return m > 0
        case .onSleep, .onScreenLock, .onRestart, .never:
            return true
        }
    }

    private static func timeoutNanoseconds(for policy: AutoLockPolicy) -> UInt64? {
        switch policy {
        case .minutes(let minutes), .onSystemIdle(let minutes):
            guard minutes > 0 else { return 0 }
            let seconds = UInt64(minutes).multipliedReportingOverflow(by: 60)
            guard !seconds.overflow else { return nil }
            let nanos = seconds.partialValue.multipliedReportingOverflow(by: 1_000_000_000)
            return nanos.overflow ? nil : nanos.partialValue
        case .immediately:
            return 0
        case .onSleep, .onScreenLock, .onRestart, .never:
            return nil
        }
    }

    public static func systemClockSnapshot() -> ClockSnapshot? {
        var tv = timeval()
        var size = MemoryLayout<timeval>.size
        var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
        guard sysctl(&mib, u_int(mib.count), &tv, &size, nil, 0) == 0,
              size == MemoryLayout<timeval>.size else {
            return nil
        }
        let mono = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)
        guard mono > 0 else { return nil }
        return ClockSnapshot(bootTimeSec: Int64(tv.tv_sec), monotonicNanos: mono)
    }

    private func removePersistedSession() async {
        try? await keychain.removeSecret(item: OpenVaultConstants.KeychainItem.autoFillSessionKey)
    }

    // MARK: - Compact Binary Envelope

    private struct DecodedEnvelope {
        let bootTimeSec: Int64
        let lastActivityMonotonicNanos: UInt64
        let accountID: String
        let protectedUserKeyHash: Data
        var userKeyBytes: Data
    }

    private static func encodeEnvelope(
        account: StoredAccount,
        userKey: SymmetricCryptoKey,
        clock: ClockSnapshot
    ) -> Data? {
        let accountIDBytes = Data(account.id.utf8)
        guard !accountIDBytes.isEmpty, accountIDBytes.count <= AutoFillSessionCodec.maxAccountIDBytes else {
            return nil
        }
        var keyBytes: Data
        do {
            keyBytes = try userKey.withLiveCombinedBytes { Data($0) }
        } catch {
            return nil
        }
        defer { keyBytes.withUnsafeMutableBytes(SecureBytes.erase) }
        guard AutoFillSessionCodec.isNonZeroUserKey(keyBytes) else { return nil }

        let hash = AutoFillSessionCodec.protectedUserKeyHash(for: account)
        var out = Data()
        out.reserveCapacity(4 + 1 + 8 + 8 + 2 + accountIDBytes.count + AutoFillSessionCodec.hashLength + AutoFillSessionCodec.userKeyLength)
        out.append(contentsOf: magic)
        out.append(version)
        AutoFillSessionCodec.appendBigEndian(clock.bootTimeSec, to: &out)
        AutoFillSessionCodec.appendBigEndian(clock.monotonicNanos, to: &out)
        AutoFillSessionCodec.appendBigEndian(UInt16(accountIDBytes.count), to: &out)
        out.append(accountIDBytes)
        out.append(hash)
        out.append(keyBytes)
        return out
    }

    private static func decodeEnvelope(_ data: Data) -> DecodedEnvelope? {
        let minSize = 4 + 1 + 8 + 8 + 2 + AutoFillSessionCodec.hashLength + AutoFillSessionCodec.userKeyLength
        guard data.count >= minSize else { return nil }
        var offset = 0
        guard let header = AutoFillSessionCodec.readSlice(count: 4, from: data, at: &offset),
              Array(header) == magic,
              let ver = AutoFillSessionCodec.readBigEndian(UInt8.self, from: data, at: &offset),
              ver == version,
              let bootTimeSec = AutoFillSessionCodec.readBigEndian(Int64.self, from: data, at: &offset),
              let monoNanos = AutoFillSessionCodec.readBigEndian(UInt64.self, from: data, at: &offset),
              let idLen = AutoFillSessionCodec.readBigEndian(UInt16.self, from: data, at: &offset),
              idLen > 0,
              Int(idLen) <= AutoFillSessionCodec.maxAccountIDBytes,
              let idBytes = AutoFillSessionCodec.readSlice(count: Int(idLen), from: data, at: &offset),
              let accountID = String(data: idBytes, encoding: .utf8),
              let hash = AutoFillSessionCodec.readSlice(count: AutoFillSessionCodec.hashLength, from: data, at: &offset),
              let keyBytes = AutoFillSessionCodec.readSlice(count: AutoFillSessionCodec.userKeyLength, from: data, at: &offset),
              offset == data.count else {
            return nil
        }
        return DecodedEnvelope(
            bootTimeSec: bootTimeSec,
            lastActivityMonotonicNanos: monoNanos,
            accountID: accountID,
            protectedUserKeyHash: hash,
            userKeyBytes: keyBytes
        )
    }
}

// MARK: - macOS In-Memory App Group Unix Socket IPC Bridge

#if os(macOS)
/// Pure in-memory macOS AutoFill host session bridge using a `0o600` Unix-domain socket inside the
/// shared App Group container (`af.sock`). Zero Keychain or disk persistence: when the host app locks,
/// terminates, crashes, or receives `SIGKILL`, the socket closes immediately and AutoFill falls back
/// to Secure Enclave Touch ID / Master Password.
public final class MacAutoFillSessionBridge: AutoFillSessionBridging, Sendable {
    private static let logger = Logger(subsystem: "dev.moooyo.openvault", category: "MacAutoFillSessionBridge")
    private static let magic: [UInt8] = Array("OVAF".utf8)
    private static let version: UInt8 = 1
    private static let opcodeFetchUserKey: UInt8 = 0x01
    private static let opcodeScheduleClipboardClear: UInt8 = 0x02
    private static let opcodeReportRecentDomain: UInt8 = 0x03
    private static let statusOK: UInt8 = 0x00
    private static let statusDenied: UInt8 = 0x01
    private static let ioTimeoutMilliseconds: Int32 = 500
    private static let maxClipboardLifetimeSeconds: UInt32 = 86_400
    private static let maxRecentDomainBytes = 512

    private struct ActiveSession: Sendable {
        let accountID: String
        let protectedUserKeyHash: Data
        let userKey: SymmetricCryptoKey
    }

    private struct SessionState: Sendable {
        var latestEpoch: UInt64 = 0
        var activeSession: ActiveSession?
        var clipboardClearHandler: (@Sendable (Int, TimeInterval) -> Void)?
        var recentDomainHandler: (@Sendable (String) -> Void)?
    }

    private struct BoundSocketIdentity: Equatable, Sendable {
        let path: String
        let dev: dev_t
        let ino: ino_t
    }

    private struct ListenerHandle: @unchecked Sendable {
        var acceptSource: (any DispatchSourceRead)?
        var boundSocket: BoundSocketIdentity?
    }

    public let socketPath: String
    private let peerAuthorizer: @Sendable (Int32) -> Bool
    private let sessionState = Mutex(SessionState())
    private let listenerHandle = Mutex(ListenerHandle())
    private let listenerQueue = DispatchQueue(
        label: "dev.moooyo.openvault.autofill-bridge.listener",
        qos: .userInitiated
    )
    private let ioQueue = DispatchQueue(
        label: "dev.moooyo.openvault.autofill-bridge.io",
        qos: .userInitiated,
        attributes: .concurrent
    )

    public init(socketPath: String) {
        self.socketPath = socketPath
        self.peerAuthorizer = Self.verifySignedAutoFillPeer(socketFD:)
    }

    internal init(
        socketPath: String,
        peerAuthorizer: @escaping @Sendable (Int32) -> Bool
    ) {
        self.socketPath = socketPath
        self.peerAuthorizer = peerAuthorizer
    }

    deinit {
        sessionState.withLock { state in
            state.activeSession?.userKey.erase()
            state.activeSession = nil
        }
        detachAndCloseListener()
    }

    // MARK: - Host App Lifecycle

    public func publishUnlockedSession(
        account: StoredAccount,
        userKey: SymmetricCryptoKey,
        policy: CorePolicySnapshot,
        epoch: UInt64
    ) async {
        _ = policy
        let keyCopy = userKey.isolatedCopy()
        let hash = AutoFillSessionCodec.protectedUserKeyHash(for: account)
        let shouldStart = sessionState.withLock { state -> Bool in
            guard epoch >= state.latestEpoch else {
                keyCopy.erase()
                return false
            }
            state.latestEpoch = epoch
            state.activeSession?.userKey.erase()
            state.activeSession = ActiveSession(
                accountID: account.id,
                protectedUserKeyHash: hash,
                userKey: keyCopy
            )
            return true
        }
        guard shouldStart else { return }

        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            listenerQueue.async { [weak self] in
                defer { continuation.resume() }
                guard let self else { return }
                let stillActive = self.sessionState.withLock { $0.activeSession != nil }
                guard stillActive else {
                    self.detachAndCloseListener()
                    return
                }
                self.ensureListeningOnListenerQueue()
            }
        }
    }

    public func updateUnlockedSessionPolicy(
        _ policy: CorePolicySnapshot,
        account: StoredAccount,
        userKey: SymmetricCryptoKey,
        epoch: UInt64
    ) async {
        // On macOS, host auto-lock events directly call `VaultEngine.lock()`, which tears down the socket.
        _ = (policy, account, userKey, epoch)
    }

    public func refreshUnlockedSessionActivity(
        account: StoredAccount,
        userKey: SymmetricCryptoKey,
        policy: CorePolicySnapshot,
        epoch: UInt64
    ) async {
        _ = (account, userKey, policy, epoch)
    }

    public func clearUnlockedSession(epoch: UInt64) async {
        sessionState.withLock { state in
            if epoch >= state.latestEpoch {
                state.latestEpoch = epoch
                state.activeSession?.userKey.erase()
                state.activeSession = nil
            }
        }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            listenerQueue.async { [weak self] in
                defer { continuation.resume() }
                guard let self else { return }
                let hasSession = self.sessionState.withLock { $0.activeSession != nil }
                guard !hasSession else { return }
                self.detachAndCloseListener()
                Self.removeStaleUnownedSocket(at: self.socketPath)
            }
        }
    }

    public func stopForTeardown() async {
        sessionState.withLock { state in
            state.latestEpoch = UInt64.max
            state.activeSession?.userKey.erase()
            state.activeSession = nil
        }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            listenerQueue.async { [weak self] in
                defer { continuation.resume() }
                guard let self else { return }
                self.detachAndCloseListener()
                Self.removeStaleUnownedSocket(at: self.socketPath)
            }
        }
    }

    public func setClipboardClearHandler(_ handler: (@Sendable (Int, TimeInterval) -> Void)?) {
        sessionState.withLock { state in
            state.clipboardClearHandler = handler
        }
    }

    public func scheduleClipboardClear(changeCount: Int, lifetimeSeconds: Int) async -> Bool {
        guard lifetimeSeconds > 0 else { return false }
        let clampedLifetime = UInt32(min(UInt64(lifetimeSeconds), UInt64(Self.maxClipboardLifetimeSeconds)))
        let path = self.socketPath
        return await withCheckedContinuation { continuation in
            ioQueue.async {
                let ok = Self.performClientScheduleClipboardClear(
                    socketPath: path,
                    changeCount: Int64(changeCount),
                    lifetimeSeconds: clampedLifetime
                )
                continuation.resume(returning: ok)
            }
        }
    }

    public func setRecentDomainHandler(_ handler: (@Sendable (String) -> Void)?) {
        sessionState.withLock { state in
            state.recentDomainHandler = handler
        }
    }

    public func reportRecentDomain(_ domain: String) async -> Bool {
        let trimmed = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        let bytes = Data(trimmed.utf8)
        guard !bytes.isEmpty, bytes.count <= Self.maxRecentDomainBytes else { return false }
        let path = self.socketPath
        return await withCheckedContinuation { continuation in
            ioQueue.async {
                let ok = Self.performClientReportRecentDomain(socketPath: path, domainBytes: bytes)
                continuation.resume(returning: ok)
            }
        }
    }

    // MARK: - Extension Client

    public func fetchUnlockedUserKey(
        for account: StoredAccount,
        policy: CorePolicySnapshot
    ) async -> SymmetricCryptoKey? {
        _ = policy
        let accountIDBytes = Data(account.id.utf8)
        guard !accountIDBytes.isEmpty, accountIDBytes.count <= AutoFillSessionCodec.maxAccountIDBytes else {
            return nil
        }
        let protectedHash = AutoFillSessionCodec.protectedUserKeyHash(for: account)
        let path = self.socketPath

        return await withCheckedContinuation { continuation in
            ioQueue.async {
                let key = Self.performClientFetch(
                    socketPath: path,
                    accountIDBytes: accountIDBytes,
                    protectedUserKeyHash: protectedHash
                )
                continuation.resume(returning: key)
            }
        }
    }

    // MARK: - Listener Setup & Teardown (Serialized on `listenerQueue`)

    private func ensureListeningOnListenerQueue() {
        let alreadyListening = listenerHandle.withLock { $0.acceptSource != nil }
        if alreadyListening { return }

        guard let created = createListeningSocket(at: socketPath) else { return }
        let fd = created.fd
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: listenerQueue)
        source.setEventHandler { [weak self] in
            guard let self else { return }
            while true {
                var addr = sockaddr_un()
                var addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
                let clientFD = withUnsafeMutablePointer(to: &addr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.accept(fd, $0, &addrLen)
                    }
                }
                if clientFD < 0 { break }
                self.ioQueue.async { [weak self] in
                    guard let self else {
                        Darwin.close(clientFD)
                        return
                    }
                    self.handleClientConnection(clientFD)
                }
            }
        }
        source.setCancelHandler {
            Darwin.close(fd)
        }

        let installed = listenerHandle.withLock { handle -> Bool in
            guard handle.acceptSource == nil else { return false }
            handle.acceptSource = source
            handle.boundSocket = created.identity
            return true
        }
        if installed {
            source.resume()
        } else {
            // Must resume before canceling a DispatchSource on Darwin to avoid a suspended-source SIGTRAP.
            source.resume()
            source.cancel()
            Self.unlinkIfMatching(created.identity)
        }
    }

    private func detachAndCloseListener() {
        let detached = listenerHandle.withLock { handle -> (source: (any DispatchSourceRead)?, bound: BoundSocketIdentity?) in
            let current = (handle.acceptSource, handle.boundSocket)
            handle.acceptSource = nil
            handle.boundSocket = nil
            return current
        }
        detached.source?.cancel()
        Self.unlinkIfMatching(detached.bound)
    }

    // MARK: - Server Request Handling

    private func handleClientConnection(_ clientFD: Int32) {
        defer { Darwin.close(clientFD) }
        Self.configureBlockingSocket(clientFD, timeoutMilliseconds: Self.ioTimeoutMilliseconds)

        guard peerAuthorizer(clientFD) else {
            return
        }

        // Common request prefix: magic(4) + version(1) + opcode(1) = 6 bytes.
        guard let prefix = Self.readExact(6, from: clientFD) else { return }
        var prefixOffset = 0
        guard let magicBytes = AutoFillSessionCodec.readSlice(count: 4, from: prefix, at: &prefixOffset),
              Array(magicBytes) == Self.magic,
              let ver = AutoFillSessionCodec.readBigEndian(UInt8.self, from: prefix, at: &prefixOffset),
              ver == Self.version,
              let opcode = AutoFillSessionCodec.readBigEndian(UInt8.self, from: prefix, at: &prefixOffset) else {
            return
        }

        switch opcode {
        case Self.opcodeFetchUserKey:
            handleFetchUserKey(on: clientFD)
        case Self.opcodeScheduleClipboardClear:
            handleScheduleClipboardClear(on: clientFD)
        case Self.opcodeReportRecentDomain:
            handleReportRecentDomain(on: clientFD)
        default:
            _ = Self.writeExact(Data([Self.statusDenied]), to: clientFD)
        }
    }

    private func handleFetchUserKey(on clientFD: Int32) {
        guard let lenBytes = Self.readExact(2, from: clientFD) else { return }
        var lenOffset = 0
        guard let idLen = AutoFillSessionCodec.readBigEndian(UInt16.self, from: lenBytes, at: &lenOffset),
              idLen > 0,
              Int(idLen) <= AutoFillSessionCodec.maxAccountIDBytes else {
            return
        }

        let bodyLen = Int(idLen) + AutoFillSessionCodec.hashLength
        guard let body = Self.readExact(bodyLen, from: clientFD) else { return }
        var bodyOffset = 0
        guard let idBytes = AutoFillSessionCodec.readSlice(count: Int(idLen), from: body, at: &bodyOffset),
              let requestedAccountID = String(data: idBytes, encoding: .utf8),
              let requestedHash = AutoFillSessionCodec.readSlice(count: AutoFillSessionCodec.hashLength, from: body, at: &bodyOffset) else {
            return
        }

        var response = sessionState.withLock { state -> Data in
            guard let session = state.activeSession,
                  session.accountID == requestedAccountID else {
                return Data([Self.statusDenied])
            }
            let hashMatches = session.protectedUserKeyHash.withUnsafeBytes { lhs in
                requestedHash.withUnsafeBytes { rhs in
                    SecureBytes.constantTimeEqual(lhs, rhs)
                }
            }
            guard hashMatches else {
                return Data([Self.statusDenied])
            }
            do {
                return try session.userKey.withLiveCombinedBytes { bytes in
                    guard bytes.count == AutoFillSessionCodec.userKeyLength else {
                        return Data([Self.statusDenied])
                    }
                    var frame = Data(capacity: 1 + AutoFillSessionCodec.userKeyLength)
                    frame.append(Self.statusOK)
                    frame.append(contentsOf: bytes)
                    return frame
                }
            } catch {
                return Data([Self.statusDenied])
            }
        }
        defer { response.withUnsafeMutableBytes(SecureBytes.erase) }

        _ = Self.writeExact(response, to: clientFD)
    }

    private func handleScheduleClipboardClear(on clientFD: Int32) {
        // Payload: changeCount(Int64, 8B) + lifetimeSeconds(UInt32, 4B) = 12 bytes.
        guard let payload = Self.readExact(12, from: clientFD) else { return }
        var offset = 0
        guard let changeCount = AutoFillSessionCodec.readBigEndian(Int64.self, from: payload, at: &offset),
              let lifetimeSeconds = AutoFillSessionCodec.readBigEndian(UInt32.self, from: payload, at: &offset),
              lifetimeSeconds > 0,
              lifetimeSeconds <= Self.maxClipboardLifetimeSeconds else {
            _ = Self.writeExact(Data([Self.statusDenied]), to: clientFD)
            return
        }
        let handler = sessionState.withLock { state -> (@Sendable (Int, TimeInterval) -> Void)? in
            guard state.activeSession != nil else { return nil }
            return state.clipboardClearHandler
        }
        guard let handler else {
            _ = Self.writeExact(Data([Self.statusDenied]), to: clientFD)
            return
        }
        handler(Int(changeCount), TimeInterval(lifetimeSeconds))
        _ = Self.writeExact(Data([Self.statusOK]), to: clientFD)
    }

    private func handleReportRecentDomain(on clientFD: Int32) {
        guard let lenBytes = Self.readExact(2, from: clientFD) else { return }
        var lenOffset = 0
        guard let domainLen = AutoFillSessionCodec.readBigEndian(UInt16.self, from: lenBytes, at: &lenOffset),
              domainLen > 0,
              Int(domainLen) <= Self.maxRecentDomainBytes,
              let domainBytes = Self.readExact(Int(domainLen), from: clientFD),
              let domain = String(data: domainBytes, encoding: .utf8)?
                  .trimmingCharacters(in: .whitespacesAndNewlines),
              !domain.isEmpty else {
            _ = Self.writeExact(Data([Self.statusDenied]), to: clientFD)
            return
        }
        let handler = sessionState.withLock { state -> (@Sendable (String) -> Void)? in
            guard state.activeSession != nil else { return nil }
            return state.recentDomainHandler
        }
        guard let handler else {
            _ = Self.writeExact(Data([Self.statusDenied]), to: clientFD)
            return
        }
        handler(domain)
        _ = Self.writeExact(Data([Self.statusOK]), to: clientFD)
    }

    // MARK: - Client Fetch Implementation

    private static func connectVerifiedClientSocket(at socketPath: String) -> Int32? {
        var st = stat()
        guard Darwin.lstat(socketPath, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFSOCK,
              st.st_uid == geteuid(),
              var addr = makeUnixAddress(for: socketPath) else {
            return nil
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        configureBlockingSocket(fd, timeoutMilliseconds: ioTimeoutMilliseconds)

        let connectRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connectRC == 0 else {
            Darwin.close(fd)
            return nil
        }

        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        guard getpeereid(fd, &peerUID, &peerGID) == 0,
              peerUID == geteuid() else {
            Darwin.close(fd)
            return nil
        }
        return fd
    }

    private static func performClientFetch(
        socketPath: String,
        accountIDBytes: Data,
        protectedUserKeyHash: Data
    ) -> SymmetricCryptoKey? {
        guard let fd = connectVerifiedClientSocket(at: socketPath) else { return nil }
        defer { Darwin.close(fd) }

        var request = Data()
        request.reserveCapacity(8 + accountIDBytes.count + AutoFillSessionCodec.hashLength)
        request.append(contentsOf: magic)
        request.append(version)
        request.append(opcodeFetchUserKey)
        AutoFillSessionCodec.appendBigEndian(UInt16(accountIDBytes.count), to: &request)
        request.append(accountIDBytes)
        request.append(protectedUserKeyHash)

        guard writeExact(request, to: fd),
              let statusFrame = readExact(1, from: fd),
              statusFrame.first == statusOK,
              var keyBytes = readExact(AutoFillSessionCodec.userKeyLength, from: fd) else {
            return nil
        }
        defer { keyBytes.withUnsafeMutableBytes(SecureBytes.erase) }

        guard AutoFillSessionCodec.isNonZeroUserKey(keyBytes) else { return nil }
        return try? SymmetricCryptoKey(combined: keyBytes)
    }

    private static func performClientScheduleClipboardClear(
        socketPath: String,
        changeCount: Int64,
        lifetimeSeconds: UInt32
    ) -> Bool {
        guard let fd = connectVerifiedClientSocket(at: socketPath) else { return false }
        defer { Darwin.close(fd) }

        var request = Data()
        request.reserveCapacity(18)
        request.append(contentsOf: magic)
        request.append(version)
        request.append(opcodeScheduleClipboardClear)
        AutoFillSessionCodec.appendBigEndian(changeCount, to: &request)
        AutoFillSessionCodec.appendBigEndian(lifetimeSeconds, to: &request)

        guard writeExact(request, to: fd),
              let statusFrame = readExact(1, from: fd),
              statusFrame.first == statusOK else {
            return false
        }
        return true
    }

    private static func performClientReportRecentDomain(
        socketPath: String,
        domainBytes: Data
    ) -> Bool {
        guard let fd = connectVerifiedClientSocket(at: socketPath) else { return false }
        defer { Darwin.close(fd) }

        var request = Data()
        request.reserveCapacity(8 + domainBytes.count)
        request.append(contentsOf: magic)
        request.append(version)
        request.append(opcodeReportRecentDomain)
        AutoFillSessionCodec.appendBigEndian(UInt16(domainBytes.count), to: &request)
        request.append(domainBytes)

        guard writeExact(request, to: fd),
              let statusFrame = readExact(1, from: fd),
              statusFrame.first == statusOK else {
            return false
        }
        return true
    }

    // MARK: - Kernel Audit-Token & Code-Signing Peer Authentication

    /// Strictly authenticates the connecting client using kernel `LOCAL_PEERTOKEN` (immune to PID reuse)
    /// and verifies its live code signature (`SecCodeCheckValidity`), Team ID, and exact `<host>.autofill`
    /// bundle identifier.
    private static func verifySignedAutoFillPeer(socketFD: Int32) -> Bool {
        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        guard getpeereid(socketFD, &peerUID, &peerGID) == 0,
              peerUID == geteuid() else {
            return false
        }

        var token = audit_token_t()
        var tokenSize = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tokenSize) == 0,
              tokenSize == socklen_t(MemoryLayout<audit_token_t>.size),
              uid_t(token.val.1) == peerUID else {
            return false
        }

        var selfCode: SecCode?
        guard SecCodeCopySelf([], &selfCode) == errSecSuccess, let selfCode else { return false }
        var selfStatic: SecStaticCode?
        guard SecCodeCopyStaticCode(selfCode, [], &selfStatic) == errSecSuccess, let selfStatic else { return false }
        var selfInfoCF: CFDictionary?
        guard SecCodeCopySigningInformation(selfStatic, SecCSFlags(rawValue: kSecCSSigningInformation), &selfInfoCF) == errSecSuccess,
              let selfInfo = selfInfoCF as? [String: Any],
              let selfTeam = selfInfo[kSecCodeInfoTeamIdentifier as String] as? String, !selfTeam.isEmpty,
              let selfID = selfInfo[kSecCodeInfoIdentifier as String] as? String, !selfID.isEmpty else {
            return false
        }

        let tokenData = withUnsafeBytes(of: token) { Data($0) }
        var peerCode: SecCode?
        let attrs: [String: Any] = [kSecGuestAttributeAudit as String: tokenData]
        guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &peerCode) == errSecSuccess,
              let peerCode else {
            return false
        }
        guard SecCodeCheckValidity(peerCode, [], nil) == errSecSuccess else {
            return false
        }
        var peerStatic: SecStaticCode?
        guard SecCodeCopyStaticCode(peerCode, [], &peerStatic) == errSecSuccess, let peerStatic else {
            return false
        }
        var peerInfoCF: CFDictionary?
        guard SecCodeCopySigningInformation(peerStatic, SecCSFlags(rawValue: kSecCSSigningInformation), &peerInfoCF) == errSecSuccess,
              let peerInfo = peerInfoCF as? [String: Any],
              let peerTeam = peerInfo[kSecCodeInfoTeamIdentifier as String] as? String,
              let peerID = peerInfo[kSecCodeInfoIdentifier as String] as? String else {
            return false
        }

        return peerTeam == selfTeam && peerID == "\(selfID).autofill"
    }

    // MARK: - Low-Level Unix Socket Utilities

    private enum ExistingSocketState {
        case absent
        case staleSocket
        case activeListener
        case occupiedByOther
    }

    private static func makeUnixAddress(for path: String) -> sockaddr_un? {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let utf8 = Array(path.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard !utf8.isEmpty, utf8.count < maxLen else { return nil }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            buf.initializeMemory(as: UInt8.self, repeating: 0)
            for (index, byte) in utf8.enumerated() {
                buf[index] = byte
            }
        }
        return addr
    }

    private static func probeExistingSocket(at path: String) -> ExistingSocketState {
        var st = stat()
        if Darwin.lstat(path, &st) != 0 {
            return errno == ENOENT ? .absent : .occupiedByOther
        }
        guard (st.st_mode & S_IFMT) == S_IFSOCK, st.st_uid == geteuid() else {
            return .occupiedByOther
        }
        guard var addr = makeUnixAddress(for: path) else { return .occupiedByOther }

        let probeFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard probeFD >= 0 else { return .occupiedByOther }
        defer { Darwin.close(probeFD) }
        _ = fcntl(probeFD, F_SETFD, FD_CLOEXEC)
        let flags = fcntl(probeFD, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(probeFD, F_SETFL, flags | O_NONBLOCK) }

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(probeFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if rc == 0 { return .activeListener }
        switch errno {
        case EINPROGRESS, EAGAIN, EISCONN:
            return .activeListener
        case ECONNREFUSED, ENOENT:
            return .staleSocket
        default:
            return .occupiedByOther
        }
    }

    private static func removeStaleUnownedSocket(at path: String) {
        if probeExistingSocket(at: path) == .staleSocket {
            _ = Darwin.unlink(path)
        }
    }

    private func createListeningSocket(at path: String) -> (fd: Int32, identity: BoundSocketIdentity)? {
        let dir = URL(fileURLWithPath: path).deletingLastPathComponent()
        let dirFD = Darwin.open(dir.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFD >= 0 else {
            Self.logger.error("AutoFill bridge socket directory unavailable (errno=\(errno)).")
            return nil
        }
        defer { Darwin.close(dirFD) }

        var dirSt = stat()
        let currentUID = geteuid()
        guard Darwin.fstat(dirFD, &dirSt) == 0,
              (dirSt.st_mode & S_IFMT) == S_IFDIR,
              dirSt.st_uid == currentUID else {
            Self.logger.error("AutoFill bridge socket directory failed ownership verification.")
            return nil
        }

        guard var addr = Self.makeUnixAddress(for: path) else {
            Self.logger.error("AutoFill bridge socket path exceeds sockaddr_un.sun_path limit.")
            return nil
        }

        switch Self.probeExistingSocket(at: path) {
        case .absent:
            break
        case .staleSocket:
            _ = Darwin.unlink(path)
        case .activeListener, .occupiedByOther:
            Self.logger.warning("Refusing to overwrite occupied AutoFill bridge socket path.")
            return nil
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)

        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRC == 0 else {
            Darwin.close(fd)
            return nil
        }

        var sockSt = stat()
        guard Darwin.lstat(path, &sockSt) == 0,
              (sockSt.st_mode & S_IFMT) == S_IFSOCK,
              sockSt.st_uid == currentUID else {
            Darwin.close(fd)
            return nil
        }
        let identity = BoundSocketIdentity(path: path, dev: sockSt.st_dev, ino: sockSt.st_ino)

        guard Darwin.chmod(path, 0o600) == 0 else {
            Darwin.close(fd)
            Self.unlinkIfMatching(identity)
            return nil
        }

        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }

        guard Darwin.listen(fd, 8) == 0 else {
            Darwin.close(fd)
            Self.unlinkIfMatching(identity)
            return nil
        }

        return (fd, identity)
    }

    private static func unlinkIfMatching(_ identity: BoundSocketIdentity?) {
        guard let identity else { return }
        var st = stat()
        guard Darwin.lstat(identity.path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFSOCK,
              st.st_dev == identity.dev,
              st.st_ino == identity.ino else {
            return
        }
        _ = Darwin.unlink(identity.path)
    }

    private static func configureBlockingSocket(_ fd: Int32, timeoutMilliseconds: Int32) {
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0, (flags & O_NONBLOCK) != 0 {
            _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)
        }
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(
            tv_sec: Int(timeoutMilliseconds / 1000),
            tv_usec: __darwin_suseconds_t((timeoutMilliseconds % 1000) * 1000)
        )
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    private static func readExact(_ count: Int, from fd: Int32) -> Data? {
        guard count > 0 else { return Data() }
        var buffer = Data(count: count)
        var total = 0
        let ok = buffer.withUnsafeMutableBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            while total < count {
                let n = Darwin.read(fd, base.advanced(by: total), count - total)
                if n > 0 {
                    total += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
        if !ok {
            buffer.withUnsafeMutableBytes(SecureBytes.erase)
            return nil
        }
        return buffer
    }

    private static func writeExact(_ data: Data, to fd: Int32) -> Bool {
        guard !data.isEmpty else { return true }
        var total = 0
        return data.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            while total < data.count {
                let n = Darwin.write(fd, base.advanced(by: total), data.count - total)
                if n > 0 {
                    total += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
    }
}
#endif
