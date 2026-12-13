import SwiftSyntaxMacros
import SwiftSyntaxMacrosTestSupport
import VaultCoreAPI
import XCTest

#if canImport(VaultCoreAPIMacros)
import VaultCoreAPIMacros

private let testMacros: [String: Macro.Type] = [
    "CoreRPC": CoreRPCMacro.self,
    "RPCMethod": RPCMethodMacro.self,
]
#endif

final class CoreRPCMacroTests: XCTestCase {
    func testCoreRPCMacroGeneratesRequestResponseDescriptorClientAndDispatcher() throws {
        #if canImport(VaultCoreAPIMacros)
        assertMacroExpansion(
            """
            @CoreRPC(name: "Mini", schemaVersion: 2)
            public protocol MiniService: Sendable {
                @RPCMethod(idempotent: true)
                func ping() async throws -> Bool

                @RPCMethod(cancellableBiometric: true)
                func unlock(_ token: String) async throws -> String

                @RPCMethod(rateLimit: .secretReveal, stagedInputLimit: 1024)
                func upload(accountID: String, at date: Date) async throws

                func notify(code: Int) async
            }
            """,
            expandedSource: """
            public protocol MiniService: Sendable {
                func ping() async throws -> Bool
                func unlock(_ token: String) async throws -> String
                func upload(accountID: String, at date: Date) async throws

                func notify(code: Int) async
            }

            public enum MiniServiceRequest: Codable, Sendable {
                case ping
                case unlock(token: String)
                case upload(accountID: String, date: Date)
                case notify(code: Int)
            }

            public enum MiniServiceResponse: Codable, Sendable {
                case ping(Bool)
                case unlock(String)
                case upload
                case notify
            }

            public enum MiniServiceMethodDescriptor: Sendable {
                public static let serviceName: String = "Mini"
                public static let schemaVersion: UInt16 = 2
                public static let schemaDigest: UInt64 = 0xdfe9fc4dd2be2f13

                private static let method_1 = CoreRPCMethodMetadata(
                    opcode: 1,
                    name: "ping",
                    isIdempotent: true,
                    isCancellableBiometric: false,
                    rateLimit: .none,
                    stagedInputLimit: 0
                )
                private static let method_2 = CoreRPCMethodMetadata(
                    opcode: 2,
                    name: "unlock",
                    isIdempotent: false,
                    isCancellableBiometric: true,
                    rateLimit: .none,
                    stagedInputLimit: 0
                )
                private static let method_3 = CoreRPCMethodMetadata(
                    opcode: 3,
                    name: "upload",
                    isIdempotent: false,
                    isCancellableBiometric: false,
                    rateLimit: .secretReveal,
                    stagedInputLimit: 1024
                )
                private static let method_4 = CoreRPCMethodMetadata(
                    opcode: 4,
                    name: "notify",
                    isIdempotent: false,
                    isCancellableBiometric: false,
                    rateLimit: .none,
                    stagedInputLimit: 0
                )

                public static let all: [CoreRPCMethodMetadata] = [
                    method_1,
                    method_2,
                    method_3,
                    method_4,
                ]

                public static func metadata(for request: MiniServiceRequest) -> CoreRPCMethodMetadata {
                    switch request {
                    case .ping:
                        return method_1
                    case .unlock:
                        return method_2
                    case .upload:
                        return method_3
                    case .notify:
                        return method_4
                    }
                }

                public static func metadata(forOpcode opcode: UInt16) -> CoreRPCMethodMetadata? {
                    switch opcode {
                    case 1:
                        return method_1
                    case 2:
                        return method_2
                    case 3:
                        return method_3
                    case 4:
                        return method_4
                    default:
                        return nil
                    }
                }

                public static func inspectHeader(_ frameData: Data) throws -> CoreRPCHeaderInspection {
                    let raw = try CoreRPCWireCodec.inspectRawHeader(frameData)
                    guard raw.schemaVersion == schemaVersion && raw.schemaDigest == schemaDigest else {
                        throw CoreRPCWireError.schemaMismatch(
                            expectedVersion: schemaVersion,
                            actualVersion: raw.schemaVersion,
                            expectedDigest: schemaDigest,
                            actualDigest: raw.schemaDigest
                        )
                    }
                    guard let metadata = metadata(forOpcode: raw.opcode) else {
                        throw CoreRPCWireError.unknownOpcode(raw.opcode)
                    }
                    return CoreRPCHeaderInspection(
                        metadata: metadata,
                        schemaVersion: raw.schemaVersion,
                        schemaDigest: raw.schemaDigest,
                        biometricRequestID: raw.biometricRequestID
                    )
                }
            }

            public struct MiniServiceRPCClient: MiniService, Sendable {
                public let transport: any CoreRPCClientTransport

                public init(transport: any CoreRPCClientTransport) {
                    self.transport = transport
                }

                public func ping() async throws -> Bool {
                    let request = MiniServiceRequest.ping
                    let metadata = MiniServiceMethodDescriptor.metadata(for: request)
                    let requestData = try CoreRPCWireCodec.encodeRequestFrame(
                        request,
                        opcode: metadata.opcode,
                        schemaVersion: MiniServiceMethodDescriptor.schemaVersion,
                        schemaDigest: MiniServiceMethodDescriptor.schemaDigest,
                        biometricRequestID: nil
                    )
                    let replyData = try await transport.send(
                        requestData: requestData,
                        metadata: metadata,
                        schemaVersion: MiniServiceMethodDescriptor.schemaVersion,
                        schemaDigest: MiniServiceMethodDescriptor.schemaDigest,
                        biometricRequestID: nil
                    )
                    let result = try CoreRPCWireCodec.decodeResponseFrame(
                        MiniServiceResponse.self,
                        from: replyData
                    )
                    switch result {
                    case .success(let response):
                        guard case .ping(let value) = response else {
                            throw VaultCoreError.storage("Mismatched RPC response case for \\(metadata.name).")
                        }
                        return value
                    case .failure(let wireError):
                        throw wireError.asVaultCoreError
                    }
                }

                public func unlock(_ token: String) async throws -> String {
                    let request = MiniServiceRequest.unlock(token: token)
                    let metadata = MiniServiceMethodDescriptor.metadata(for: request)
                    let authRequestID = UUID()
                    let requestData = try CoreRPCWireCodec.encodeRequestFrame(
                        request,
                        opcode: metadata.opcode,
                        schemaVersion: MiniServiceMethodDescriptor.schemaVersion,
                        schemaDigest: MiniServiceMethodDescriptor.schemaDigest,
                        biometricRequestID: authRequestID
                    )
                    let replyData = try await withTaskCancellationHandler {
                        try await transport.send(
                            requestData: requestData,
                            metadata: metadata,
                            schemaVersion: MiniServiceMethodDescriptor.schemaVersion,
                            schemaDigest: MiniServiceMethodDescriptor.schemaDigest,
                            biometricRequestID: authRequestID
                        )
                    } onCancel: { [transport = self.transport] in
                        transport.cancelBiometricAuth(requestID: authRequestID)
                    }
                    let result = try CoreRPCWireCodec.decodeResponseFrame(
                        MiniServiceResponse.self,
                        from: replyData
                    )
                    switch result {
                    case .success(let response):
                        guard case .unlock(let value) = response else {
                            throw VaultCoreError.storage("Mismatched RPC response case for \\(metadata.name).")
                        }
                        return value
                    case .failure(let wireError):
                        throw wireError.asVaultCoreError
                    }
                }

                public func upload(accountID: String, at date: Date) async throws {
                    let request = MiniServiceRequest.upload(accountID: accountID, date: date)
                    let metadata = MiniServiceMethodDescriptor.metadata(for: request)
                    let requestData = try CoreRPCWireCodec.encodeRequestFrame(
                        request,
                        opcode: metadata.opcode,
                        schemaVersion: MiniServiceMethodDescriptor.schemaVersion,
                        schemaDigest: MiniServiceMethodDescriptor.schemaDigest,
                        biometricRequestID: nil
                    )
                    let replyData = try await transport.send(
                        requestData: requestData,
                        metadata: metadata,
                        schemaVersion: MiniServiceMethodDescriptor.schemaVersion,
                        schemaDigest: MiniServiceMethodDescriptor.schemaDigest,
                        biometricRequestID: nil
                    )
                    let result = try CoreRPCWireCodec.decodeResponseFrame(
                        MiniServiceResponse.self,
                        from: replyData
                    )
                    switch result {
                    case .success(let response):
                        guard case .upload = response else {
                            throw VaultCoreError.storage("Mismatched RPC response case for \\(metadata.name).")
                        }
                        return
                    case .failure(let wireError):
                        throw wireError.asVaultCoreError
                    }
                }

                public func notify(code: Int) async {
                    let request = MiniServiceRequest.notify(code: code)
                    let metadata = MiniServiceMethodDescriptor.metadata(for: request)
                    do {
                        let requestData = try CoreRPCWireCodec.encodeRequestFrame(
                            request,
                            opcode: metadata.opcode,
                            schemaVersion: MiniServiceMethodDescriptor.schemaVersion,
                            schemaDigest: MiniServiceMethodDescriptor.schemaDigest,
                            biometricRequestID: nil
                        )
                        let replyData = try await transport.send(
                            requestData: requestData,
                            metadata: metadata,
                            schemaVersion: MiniServiceMethodDescriptor.schemaVersion,
                            schemaDigest: MiniServiceMethodDescriptor.schemaDigest,
                            biometricRequestID: nil
                        )
                        let result = try CoreRPCWireCodec.decodeResponseFrame(
                            MiniServiceResponse.self,
                            from: replyData
                        )
                        switch result {
                        case .success(let response):
                            guard case .notify = response else {
                                return
                            }
                            return
                        case .failure:
                            return
                        }
                    } catch {
                        return
                    }
                }
            }

            public struct MiniServiceRPCDispatcher<Service: MiniService>: Sendable {
                public let service: Service
                public let rateLimiter: (any CoreRPCRateLimiting)?

                public init(
                    service: Service,
                    rateLimiter: (any CoreRPCRateLimiting)? = nil
                ) {
                    self.service = service
                    self.rateLimiter = rateLimiter
                }

                public static func inspectHeader(_ frameData: Data) throws -> CoreRPCHeaderInspection {
                    try MiniServiceMethodDescriptor.inspectHeader(frameData)
                }

                public func inspectHeader(_ frameData: Data) throws -> CoreRPCHeaderInspection {
                    try Self.inspectHeader(frameData)
                }

                public func dispatch(
                    _ frameData: Data,
                    stagedFileURL: URL? = nil
                ) async -> Data {
                    let expectedVersion = MiniServiceMethodDescriptor.schemaVersion
                    let expectedDigest = MiniServiceMethodDescriptor.schemaDigest

                    guard frameData.count <= CoreRPCWireCodec.maximumFrameBytes else {
                        return CoreRPCWireCodec.encodeErrorResponseFrame(
                            .frameTooLarge(
                                actualBytes: frameData.count,
                                maxBytes: CoreRPCWireCodec.maximumFrameBytes
                            ),
                            opcode: 0,
                            schemaVersion: expectedVersion,
                            schemaDigest: expectedDigest
                        )
                    }

                    let rawHeader: CoreRPCWireCodec.FrameHeader
                    do {
                        rawHeader = try CoreRPCWireCodec.inspectRawHeader(frameData)
                    } catch let wireError as CoreRPCWireError {
                        return CoreRPCWireCodec.encodeErrorResponseFrame(
                            wireError,
                            opcode: 0,
                            schemaVersion: expectedVersion,
                            schemaDigest: expectedDigest
                        )
                    } catch {
                        return CoreRPCWireCodec.encodeErrorResponseFrame(
                            .invalidFrame(LogRedaction.redact(error.localizedDescription)),
                            opcode: 0,
                            schemaVersion: expectedVersion,
                            schemaDigest: expectedDigest
                        )
                    }

                    guard rawHeader.schemaVersion == expectedVersion && rawHeader.schemaDigest == expectedDigest else {
                        return CoreRPCWireCodec.encodeErrorResponseFrame(
                            .schemaMismatch(
                                expectedVersion: expectedVersion,
                                actualVersion: rawHeader.schemaVersion,
                                expectedDigest: expectedDigest,
                                actualDigest: rawHeader.schemaDigest
                            ),
                            opcode: rawHeader.opcode,
                            schemaVersion: expectedVersion,
                            schemaDigest: expectedDigest
                        )
                    }

                    guard let metadata = MiniServiceMethodDescriptor.metadata(forOpcode: rawHeader.opcode) else {
                        return CoreRPCWireCodec.encodeErrorResponseFrame(
                            .unknownOpcode(rawHeader.opcode),
                            opcode: rawHeader.opcode,
                            schemaVersion: expectedVersion,
                            schemaDigest: expectedDigest
                        )
                    }

                    if metadata.rateLimit != .none, let rateLimiter {
                        if let retryAfter = await rateLimiter.checkRateLimit(for: metadata) {
                            return CoreRPCWireCodec.encodeErrorResponseFrame(
                                .rateLimited(method: metadata.name, retryAfterSeconds: retryAfter),
                                opcode: metadata.opcode,
                                schemaVersion: expectedVersion,
                                schemaDigest: expectedDigest
                            )
                        }
                    }

                    let request: MiniServiceRequest
                    do {
                        let payloadData = CoreRPCWireCodec.extractPayload(from: frameData, header: rawHeader)
                        request = try CoreRPCWireCodec.decodePayload(MiniServiceRequest.self, from: payloadData)
                    } catch let wireError as CoreRPCWireError {
                        return CoreRPCWireCodec.encodeErrorResponseFrame(
                            wireError,
                            opcode: metadata.opcode,
                            schemaVersion: expectedVersion,
                            schemaDigest: expectedDigest
                        )
                    } catch {
                        return CoreRPCWireCodec.encodeErrorResponseFrame(
                            .invalidFrame(LogRedaction.redact(error.localizedDescription)),
                            opcode: metadata.opcode,
                            schemaVersion: expectedVersion,
                            schemaDigest: expectedDigest
                        )
                    }

                    guard MiniServiceMethodDescriptor.metadata(for: request).opcode == metadata.opcode else {
                        return CoreRPCWireCodec.encodeErrorResponseFrame(
                            .invalidFrame("Opcode mismatch between OVRP header and decoded request payload."),
                            opcode: metadata.opcode,
                            schemaVersion: expectedVersion,
                            schemaDigest: expectedDigest
                        )
                    }

                    do {
                        let response: MiniServiceResponse = try await CoreRPCServerContext.$stagedFileURL.withValue(stagedFileURL) {
                            let response: MiniServiceResponse
                            switch request {
                            case .ping:
                                let value = try await service.ping()
                                response = .ping(value)
                            case .unlock(let token):
                                let value = try await service.unlock(token)
                                response = .unlock(value)
                            case .upload(let accountID, let date):
                                try await service.upload(accountID: accountID, at: date)
                                response = .upload
                            case .notify(let code):
                                await service.notify(code: code)
                                response = .notify
                            }
                            return response
                        }
                        return try CoreRPCWireCodec.encodeResponseFrame(
                            response,
                            opcode: metadata.opcode,
                            schemaVersion: expectedVersion,
                            schemaDigest: expectedDigest
                        )
                    } catch let coreError as VaultCoreError {
                        return CoreRPCWireCodec.encodeErrorResponseFrame(
                            .coreError(coreError),
                            opcode: metadata.opcode,
                            schemaVersion: expectedVersion,
                            schemaDigest: expectedDigest
                        )
                    } catch let wireError as CoreRPCWireError {
                        return CoreRPCWireCodec.encodeErrorResponseFrame(
                            wireError,
                            opcode: metadata.opcode,
                            schemaVersion: expectedVersion,
                            schemaDigest: expectedDigest
                        )
                    } catch {
                        return CoreRPCWireCodec.encodeErrorResponseFrame(
                            .coreError(.storage(LogRedaction.redact(error.localizedDescription))),
                            opcode: metadata.opcode,
                            schemaVersion: expectedVersion,
                            schemaDigest: expectedDigest
                        )
                    }
                }
            }
            """,
            macros: testMacros
        )
        #else
        throw XCTSkip("macros are only supported when running tests for the host platform")
        #endif
    }

    func testCoreRPCMacroDiagnosticsRejectsInvalidTargets() throws {
        #if canImport(VaultCoreAPIMacros)
        assertMacroExpansion(
            """
            @CoreRPC(name: "Bad")
            struct NotAProtocol {}
            """,
            expandedSource: """
            struct NotAProtocol {}
            """,
            diagnostics: [
                DiagnosticSpec(
                    message: "@CoreRPC can only be attached to a protocol declaration.",
                    line: 1,
                    column: 1
                ),
            ],
            macros: testMacros
        )

        assertMacroExpansion(
            """
            @CoreRPC(name: "SyncBad")
            protocol SyncService {
                func synchronousCall() -> Int
            }
            """,
            expandedSource: """
            protocol SyncService {
                func synchronousCall() -> Int
            }
            """,
            diagnostics: [
                DiagnosticSpec(
                    message: "@CoreRPC method 'synchronousCall' must be declared 'async'.",
                    line: 1,
                    column: 1
                ),
            ],
            macros: testMacros
        )

        assertMacroExpansion(
            """
            @CoreRPC(name: "DupBad")
            protocol DupService {
                func fetch(id: String) async throws -> String
                func fetch(index: Int) async throws -> String
            }
            """,
            expandedSource: """
            protocol DupService {
                func fetch(id: String) async throws -> String
                func fetch(index: Int) async throws -> String
            }
            """,
            diagnostics: [
                DiagnosticSpec(
                    message: "@CoreRPC does not support overloaded method name 'fetch'; every RPC method name must be unique.",
                    line: 1,
                    column: 1
                ),
            ],
            macros: testMacros
        )
        #else
        throw XCTSkip("macros are only supported when running tests for the host platform")
        #endif
    }

    func testGeneratedCoreUIAndCoreSSHDescriptorsCompileTimeMetadata() {
        XCTAssertEqual(CoreUIServiceMethodDescriptor.serviceName, "CoreUI")
        XCTAssertEqual(CoreUIServiceMethodDescriptor.schemaVersion, 1)
        XCTAssertNotEqual(CoreUIServiceMethodDescriptor.schemaDigest, 0)

        XCTAssertEqual(CoreSSHServiceMethodDescriptor.serviceName, "CoreSSH")
        XCTAssertEqual(CoreSSHServiceMethodDescriptor.schemaVersion, 1)
        XCTAssertNotEqual(CoreSSHServiceMethodDescriptor.schemaDigest, 0)
        XCTAssertNotEqual(CoreUIServiceMethodDescriptor.schemaDigest, CoreSSHServiceMethodDescriptor.schemaDigest)

        let uiByName = Dictionary(
            uniqueKeysWithValues: CoreUIServiceMethodDescriptor.all.map { ($0.name, $0) }
        )

        // CoreUI must never expose SSH bridge signing.
        XCTAssertNil(uiByName["signSSHRequest"])
        XCTAssertNil(uiByName["signSSHBridgeRequest"])

        // Idempotent read-only methods.
        let expectedIdempotent = [
            "accounts",
            "activeAccount",
            "pendingDeviceApprovals",
            "vaultOverview",
            "querySummaries",
            "cipherDetail",
            "totpCode",
            "activeTOTPCodes",
            "pendingOutbox",
            "listSends",
            "healthReport",
            "generatorHistory",
            "corePolicyPreferences",
            "fetchWebsiteIcon",
            "sshAgentStatus",
        ]
        for methodName in expectedIdempotent {
            XCTAssertEqual(
                uiByName[methodName]?.isIdempotent,
                true,
                "Expected \(methodName) to be marked idempotent"
            )
        }

        // Mutating / non-idempotent methods must default to false.
        XCTAssertEqual(uiByName["signIn"]?.isIdempotent, false)
        XCTAssertEqual(uiByName["createCipher"]?.isIdempotent, false)
        XCTAssertEqual(uiByName["lockAll"]?.isIdempotent, false)

        // Biometric cancellation metadata.
        XCTAssertEqual(uiByName["unlockWithBiometrics"]?.isCancellableBiometric, true)
        XCTAssertEqual(uiByName["unlockWithMasterPassword"]?.isCancellableBiometric, false)

        // Secret reveal rate limit metadata.
        XCTAssertEqual(uiByName["revealSecret"]?.rateLimit, CoreRPCRateLimit.secretReveal)
        XCTAssertEqual(uiByName["cipherDetail"]?.rateLimit, CoreRPCRateLimit.none)

        // Staged FileHandle input limits.
        XCTAssertEqual(uiByName["createSend"]?.stagedInputLimit, 100 * 1024 * 1024)
        XCTAssertEqual(uiByName["importVault"]?.stagedInputLimit, 100 * 1024 * 1024)
        XCTAssertEqual(uiByName["uploadAttachment"]?.stagedInputLimit, 100 * 1024 * 1024)
        XCTAssertEqual(uiByName["downloadAttachment"]?.stagedInputLimit, 0)
        XCTAssertEqual(uiByName["deleteAttachment"]?.stagedInputLimit, 0)
        XCTAssertEqual(uiByName["accounts"]?.stagedInputLimit, 0)
        XCTAssertEqual(uiByName["revealSecret"]?.stagedInputLimit, 0)

        // Unique opcodes with lossless round-trip lookup.
        let opcodes = CoreUIServiceMethodDescriptor.all.map(\.opcode)
        XCTAssertEqual(Set(opcodes).count, opcodes.count)
        for meta in CoreUIServiceMethodDescriptor.all {
            XCTAssertEqual(CoreUIServiceMethodDescriptor.metadata(forOpcode: meta.opcode), meta)
        }
        XCTAssertNil(CoreUIServiceMethodDescriptor.metadata(forOpcode: 0))
        XCTAssertNil(CoreUIServiceMethodDescriptor.metadata(forOpcode: UInt16.max))

        // CoreSSH exposes strictly fetchSSHIdentitySnapshot, signSSHRequest, and cancelSSHRequest.
        XCTAssertEqual(
            CoreSSHServiceMethodDescriptor.all.map(\.name),
            ["fetchSSHIdentitySnapshot", "signSSHRequest", "cancelSSHRequest"]
        )
    }
}
