import Distributed
import Foundation
import os
import VaultProtocol

// MARK: - Cross-Platform Sendable FileHandle Wrapper

/// Concurrency-safe wrapper transferring a `FileHandle` across `@TaskLocal` and `XPCDistributedTransport`
/// boundaries under Swift 6 strict concurrency checking on both macOS and iOS.
public struct XPCSendableFileHandle: @unchecked Sendable {
    public let handle: FileHandle

    public init(_ handle: FileHandle) {
        self.handle = handle
    }
}

// MARK: - Task-Local Invocation Contexts

/// Client-side `@TaskLocal` metadata attached to outgoing distributed actor calls.
public enum XPCInvocationContext {
    /// Optional out-of-band `FileHandle` transferred alongside the XPC invocation (e.g. `createSend`, `importVault`).
    @TaskLocal public static var fileHandle: XPCSendableFileHandle?

    /// Optional client-generated biometric request ID allowing `cancelBiometricAuth(_:)` to cancel
    /// the in-flight server task inside `OpenVaultCore.xpc`.
    @TaskLocal public static var biometricRequestID: UUID?
}

/// Server-side `@TaskLocal` execution context bound by `XPCDistributedActorSystem.handleIncomingInvocationData`.
public enum XPCServerContext {
    /// Verified, sandbox-staged `0o600` regular file URL produced from a transferred `FileHandle`.
    /// Always `nil` when no `FileHandle` was transferred over XPC.
    @TaskLocal public static var stagedFileURL: URL?
}

// MARK: - Actor Identity & Binary Wire Frames

/// Identifier for distributed actors hosted on `XPCDistributedActorSystem`.
public struct XPCActorID: Hashable, Codable, Sendable {
    public let rawValue: String

    public init(rawValue: String) {
        self.rawValue = rawValue
    }

    /// Singleton identifier for the embedded `OpenVaultCore.xpc` distributed service actor.
    public static let coreService = XPCActorID(rawValue: "openvault.core")
}

/// Binary wire frame carrying a single distributed actor invocation from client to server.
public struct XPCInvocationFrame: Codable, Sendable, Equatable {
    public let targetIdentifier: String
    public let arguments: [Data]
    public let biometricRequestID: UUID?

    public init(
        targetIdentifier: String,
        arguments: [Data],
        biometricRequestID: UUID? = nil
    ) {
        self.targetIdentifier = targetIdentifier
        self.arguments = arguments
        self.biometricRequestID = biometricRequestID
    }
}

/// Lightweight metadata extracted from an incoming `XPCInvocationFrame` before execution.
public struct XPCInvocationMetadata: Sendable, Equatable {
    public let targetIdentifier: String
    public let biometricRequestID: UUID?

    public init(targetIdentifier: String, biometricRequestID: UUID?) {
        self.targetIdentifier = targetIdentifier
        self.biometricRequestID = biometricRequestID
    }

    /// Demangled Swift base method name (e.g. `"createSend"`, `"importVault"`, `"accounts"`).
    public var methodName: String {
        XPCDistributedActorSystem.methodName(for: targetIdentifier)
    }
}

/// Binary wire reply returned by `XPCDistributedActorSystem.handleIncomingInvocationData`.
public enum XPCInvocationReply: Codable, Sendable, Equatable {
    case value(Data)
    case coreError(VaultCoreError)
    case transportError(String)
}

// MARK: - Transport Abstraction

/// Underlying byte transport used by a client-side `XPCDistributedActorSystem` to deliver
/// binary invocation frames (and optional out-of-band `FileHandle`s) to `OpenVaultCore.xpc`.
public protocol XPCDistributedTransport: Sendable {
    func sendInvocation(
        _ data: Data,
        targetIdentifier: String,
        fileHandle: XPCSendableFileHandle?
    ) async throws -> Data
}

// MARK: - Distributed Target Invocation Encoder / Decoder / Result Handler

public struct XPCInvocationEncoder: DistributedTargetInvocationEncoder {
    public typealias SerializationRequirement = any Codable & Sendable

    public private(set) var arguments: [Data] = []

    public init() {}

    public mutating func recordGenericSubstitution<T>(_ type: T.Type) throws {
        // VaultCoreDistributedActor exposes only concrete RPC signatures.
    }

    public mutating func recordArgument<Value: Codable & Sendable>(
        _ argument: RemoteCallArgument<Value>
    ) throws {
        arguments.append(try XPCBinaryCodec.encode(argument.value))
    }

    public mutating func recordErrorType<E: Error>(_ type: E.Type) throws {}

    public mutating func recordReturnType<R: Codable & Sendable>(_ type: R.Type) throws {}

    public mutating func doneRecording() throws {}
}

public struct XPCInvocationDecoder: DistributedTargetInvocationDecoder {
    public typealias SerializationRequirement = any Codable & Sendable

    private let arguments: [Data]
    private var nextIndex: Int = 0

    public init(arguments: [Data]) {
        self.arguments = arguments
    }

    public mutating func decodeGenericSubstitutions() throws -> [Any.Type] {
        []
    }

    public mutating func decodeNextArgument<Argument: Codable & Sendable>() throws -> Argument {
        guard nextIndex < arguments.count else {
            throw VaultCoreError.invalidInput(
                "Missing argument at index \(nextIndex) in XPC invocation frame."
            )
        }
        let encoded = arguments[nextIndex]
        nextIndex += 1
        return try XPCBinaryCodec.decode(Argument.self, from: encoded)
    }

    public mutating func decodeErrorType() throws -> Any.Type? {
        nil
    }

    public mutating func decodeReturnType() throws -> Any.Type? {
        nil
    }
}

public final class XPCInvocationResultHandler: DistributedTargetInvocationResultHandler, @unchecked Sendable {
    public typealias SerializationRequirement = any Codable & Sendable

    private let replyLock = OSAllocatedUnfairLock<XPCInvocationReply?>(initialState: nil)

    public init() {}

    public var reply: XPCInvocationReply {
        replyLock.withLock { $0 } ?? .transportError("Distributed target produced no reply.")
    }

    public func onReturn<Success: Codable & Sendable>(value: Success) async throws {
        let encoded = try XPCBinaryCodec.encode(value)
        replyLock.withLock { $0 = .value(encoded) }
    }

    public func onReturnVoid() async throws {
        replyLock.withLock { $0 = .value(Data()) }
    }

    public func onThrow<Err: Error>(error: Err) async throws {
        if let coreError = error as? VaultCoreError {
            replyLock.withLock { $0 = .coreError(coreError) }
        } else {
            replyLock.withLock {
                $0 = .coreError(.storage(LogRedaction.redact(error.localizedDescription)))
            }
        }
    }
}

// MARK: - XPC Distributed Actor System

/// Swift `DistributedActorSystem` transmitting compact binary (`XPCBinaryCodec`) frames
/// across an `XPCDistributedTransport` (backed by `NSXPCConnection` on macOS).
public final class XPCDistributedActorSystem: DistributedActorSystem, @unchecked Sendable {
    public typealias ActorID = XPCActorID
    public typealias InvocationEncoder = XPCInvocationEncoder
    public typealias InvocationDecoder = XPCInvocationDecoder
    public typealias ResultHandler = XPCInvocationResultHandler
    public typealias SerializationRequirement = any Codable & Sendable

    private final class WeakActorBox: @unchecked Sendable {
        weak var actor: AnyObject?

        init(_ actor: AnyObject) {
            self.actor = actor
        }
    }

    private let transport: (any XPCDistributedTransport)?
    private let localActors = OSAllocatedUnfairLock<[XPCActorID: WeakActorBox]>(initialState: [:])

    /// Creates a client-side (when `transport` is non-nil) or server-side (when `transport` is nil)
    /// `XPCDistributedActorSystem`.
    public init(transport: (any XPCDistributedTransport)? = nil) {
        self.transport = transport
    }

    public func resolve<Act>(id: XPCActorID, as actorType: Act.Type) throws -> Act?
    where Act: DistributedActor, Act.ID == XPCActorID {
        localActors.withLock { table -> Act? in
            table[id]?.actor as? Act
        }
    }

    public func assignID<Act>(_ actorType: Act.Type) -> XPCActorID
    where Act: DistributedActor, Act.ID == XPCActorID {
        .coreService
    }

    public func actorReady<Act>(_ actor: Act)
    where Act: DistributedActor, Act.ID == XPCActorID {
        let id = actor.id
        localActors.withLock { table in
            table[id] = WeakActorBox(actor)
        }
    }

    public func resignID(_ id: XPCActorID) {
        localActors.withLock { table in
            _ = table.removeValue(forKey: id)
        }
    }

    public func makeInvocationEncoder() -> XPCInvocationEncoder {
        XPCInvocationEncoder()
    }

    public func remoteCall<Act, Err, Res>(
        on actor: Act,
        target: RemoteCallTarget,
        invocation: inout XPCInvocationEncoder,
        throwing: Err.Type,
        returning: Res.Type
    ) async throws -> Res
    where Act: DistributedActor, Act.ID == XPCActorID, Err: Error, Res: Codable & Sendable {
        _ = actor
        let reply = try await sendRemoteInvocation(target: target, invocation: invocation)
        switch reply {
        case .value(let payload):
            do {
                return try XPCBinaryCodec.decode(Res.self, from: payload)
            } catch {
                throw VaultCoreError.storage(
                    "Failed to decode XPC response: \(LogRedaction.redact(error.localizedDescription))"
                )
            }
        case .coreError(let coreError):
            throw coreError
        case .transportError(let message):
            throw VaultCoreError.storage(LogRedaction.redact(message))
        }
    }

    public func remoteCallVoid<Act, Err>(
        on actor: Act,
        target: RemoteCallTarget,
        invocation: inout XPCInvocationEncoder,
        throwing: Err.Type
    ) async throws
    where Act: DistributedActor, Act.ID == XPCActorID, Err: Error {
        _ = actor
        let reply = try await sendRemoteInvocation(target: target, invocation: invocation)
        switch reply {
        case .value:
            return
        case .coreError(let coreError):
            throw coreError
        case .transportError(let message):
            throw VaultCoreError.storage(LogRedaction.redact(message))
        }
    }

    private func sendRemoteInvocation(
        target: RemoteCallTarget,
        invocation: XPCInvocationEncoder
    ) async throws -> XPCInvocationReply {
        guard let transport else {
            throw VaultCoreError.storage("XPCDistributedActorSystem has no configured transport.")
        }

        let frame = XPCInvocationFrame(
            targetIdentifier: target.identifier,
            arguments: invocation.arguments,
            biometricRequestID: XPCInvocationContext.biometricRequestID
        )

        let frameData: Data
        do {
            frameData = try XPCBinaryCodec.encode(frame)
        } catch {
            throw VaultCoreError.invalidInput(
                "Failed to encode XPC invocation: \(LogRedaction.redact(error.localizedDescription))"
            )
        }

        let replyData = try await transport.sendInvocation(
            frameData,
            targetIdentifier: target.identifier,
            fileHandle: XPCInvocationContext.fileHandle
        )

        do {
            return try XPCBinaryCodec.decode(XPCInvocationReply.self, from: replyData)
        } catch {
            throw VaultCoreError.storage(
                "Failed to decode XPC reply: \(LogRedaction.redact(error.localizedDescription))"
            )
        }
    }

    // MARK: - Server-Side Inspection & Execution Helpers

    /// Extracts the target identifier and optional biometric request ID from a binary invocation frame
    /// without executing the target, allowing `OpenVaultCore.xpc` to select file-staging byte limits
    /// and register cancellable biometric tasks upfront.
    public static func inspectInvocationHeader(_ data: Data) throws -> XPCInvocationMetadata {
        guard data.count <= XPCTransportLimits.maximumRequestBytes else {
            throw VaultCoreError.invalidInput(
                "XPC request exceeds the \(XPCTransportLimits.maximumRequestBytes)-byte limit."
            )
        }
        let frame = try XPCBinaryCodec.decode(XPCInvocationFrame.self, from: data)
        return XPCInvocationMetadata(
            targetIdentifier: frame.targetIdentifier,
            biometricRequestID: frame.biometricRequestID
        )
    }

    /// Demangles a compiler-synthesized `RemoteCallTarget.identifier` and returns its base method name.
    public static func methodName(for targetIdentifier: String) -> String {
        let demangled = RemoteCallTarget(targetIdentifier).description
        let withoutParams = demangled.split(
            separator: "(",
            maxSplits: 1,
            omittingEmptySubsequences: false
        ).first ?? Substring(demangled)
        if let lastDot = withoutParams.lastIndex(of: ".") {
            return String(withoutParams[withoutParams.index(after: lastDot)...])
        }
        return String(withoutParams)
    }

    /// Encodes an `XPCInvocationReply` into compact binary wire bytes, falling back to a minimal
    /// transport-error reply if serialization unexpectedly fails.
    public static func encodeReply(_ reply: XPCInvocationReply) -> Data {
        if let encoded = try? XPCBinaryCodec.encode(reply) {
            return encoded
        }
        return (try? XPCBinaryCodec.encode(
            XPCInvocationReply.transportError("Failed to encode XPC invocation reply.")
        )) ?? Data()
    }

    /// Decodes an incoming binary `XPCInvocationFrame`, validates size limits, binds
    /// `XPCServerContext.$stagedFileURL`, dispatches the target on `targetActor`, and returns
    /// encoded `XPCInvocationReply` bytes.
    public func handleIncomingInvocationData(
        _ data: Data,
        targetActor: VaultCoreDistributedActor,
        stagedFileURL: URL? = nil
    ) async -> Data {
        guard data.count <= XPCTransportLimits.maximumRequestBytes else {
            return Self.encodeReply(
                .coreError(
                    .invalidInput(
                        "XPC request exceeds the \(XPCTransportLimits.maximumRequestBytes)-byte limit."
                    )
                )
            )
        }

        let frame: XPCInvocationFrame
        do {
            frame = try XPCBinaryCodec.decode(XPCInvocationFrame.self, from: data)
        } catch {
            return Self.encodeReply(
                .transportError(
                    "Invalid XPC invocation frame: \(LogRedaction.redact(error.localizedDescription))"
                )
            )
        }

        var decoder = XPCInvocationDecoder(arguments: frame.arguments)
        let handler = XPCInvocationResultHandler()

        do {
            try await XPCServerContext.$stagedFileURL.withValue(stagedFileURL) {
                try await executeDistributedTarget(
                    on: targetActor,
                    target: RemoteCallTarget(frame.targetIdentifier),
                    invocationDecoder: &decoder,
                    handler: handler
                )
            }
            return Self.encodeReply(handler.reply)
        } catch let coreError as VaultCoreError {
            return Self.encodeReply(.coreError(coreError))
        } catch {
            return Self.encodeReply(
                .transportError(
                    "Failed to execute distributed target: \(LogRedaction.redact(error.localizedDescription))"
                )
            )
        }
    }
}
