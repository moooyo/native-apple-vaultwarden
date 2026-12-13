import Foundation
import SwiftSyntax
import SwiftSyntaxBuilder
import SwiftSyntaxMacros

enum CoreRPCMacroError: Error, CustomStringConvertible {
    case requiresProtocol
    case missingServiceName
    case invalidSchemaVersion
    case emptyProtocol(String)
    case methodMustBeAsync(String)
    case duplicateMethodName(String)
    case invalidRPCMethodArgument(String)

    var description: String {
        switch self {
        case .requiresProtocol:
            return "@CoreRPC can only be attached to a protocol declaration."
        case .missingServiceName:
            return "@CoreRPC requires a non-empty string literal 'name' argument."
        case .invalidSchemaVersion:
            return "@CoreRPC 'schemaVersion' must be a valid UInt16 integer literal."
        case .emptyProtocol(let name):
            return "@CoreRPC protocol '\(name)' must declare at least one async RPC method."
        case .methodMustBeAsync(let name):
            return "@CoreRPC method '\(name)' must be declared 'async'."
        case .duplicateMethodName(let name):
            return "@CoreRPC does not support overloaded method name '\(name)'; every RPC method name must be unique."
        case .invalidRPCMethodArgument(let detail):
            return "Invalid @RPCMethod argument: \(detail)"
        }
    }
}

/// Marker peer macro inspected by `CoreRPCMacro` on protocol method requirements.
public struct RPCMethodMacro: PeerMacro {
    public static func expansion(
        of node: AttributeSyntax,
        providingPeersOf declaration: some DeclSyntaxProtocol,
        in context: some MacroExpansionContext
    ) throws -> [DeclSyntax] {
        _ = node
        _ = declaration
        _ = context
        return []
    }
}

/// Peer macro generating `<Protocol>Request`, `<Protocol>Response`, `<Protocol>MethodDescriptor`,
/// `<Protocol>RPCClient`, and `<Protocol>RPCDispatcher` from a single protocol definition.
public struct CoreRPCMacro: PeerMacro {
    private struct ParsedParameter {
        let externalLabel: String
        let internalName: String
        let hasSeparateInternalName: Bool
        let typeDescription: String

        var signatureClause: String {
            if hasSeparateInternalName {
                return "\(externalLabel) \(internalName): \(typeDescription)"
            }
            return "\(externalLabel): \(typeDescription)"
        }

        var enumCaseClause: String {
            "\(internalName): \(typeDescription)"
        }

        var serviceCallArgument: String {
            if externalLabel == "_" {
                return internalName
            }
            return "\(externalLabel): \(internalName)"
        }
    }

    private struct ParsedMethod {
        let opcode: UInt16
        let name: String
        let parameters: [ParsedParameter]
        let isThrows: Bool
        let isVoid: Bool
        let returnType: String
        let hasDiscardableResult: Bool
        let isIdempotent: Bool
        let isCancellableBiometric: Bool
        let rateLimitExpr: String
        let stagedInputLimitExpr: String
    }

    public static func expansion(
        of node: AttributeSyntax,
        providingPeersOf declaration: some DeclSyntaxProtocol,
        in context: some MacroExpansionContext
    ) throws -> [DeclSyntax] {
        _ = context

        guard let protocolDecl = declaration.as(ProtocolDeclSyntax.self) else {
            throw CoreRPCMacroError.requiresProtocol
        }

        let protocolName = protocolDecl.name.trimmedDescription
        let accessPrefix = resolveAccessPrefix(from: protocolDecl.modifiers)
        let (serviceName, schemaVersion) = try parseCoreRPCArguments(from: node)
        let methods = try parseMethods(from: protocolDecl)

        guard !methods.isEmpty else {
            throw CoreRPCMacroError.emptyProtocol(protocolName)
        }

        let schemaDigest = computeSchemaDigest(
            serviceName: serviceName,
            schemaVersion: schemaVersion,
            methods: methods
        )

        let requestDecl = buildRequestEnum(
            accessPrefix: accessPrefix,
            protocolName: protocolName,
            methods: methods
        )
        let responseDecl = buildResponseEnum(
            accessPrefix: accessPrefix,
            protocolName: protocolName,
            methods: methods
        )
        let descriptorDecl = buildMethodDescriptorEnum(
            accessPrefix: accessPrefix,
            protocolName: protocolName,
            serviceName: serviceName,
            schemaVersion: schemaVersion,
            schemaDigest: schemaDigest,
            methods: methods
        )
        let clientDecl = buildRPCClientStruct(
            accessPrefix: accessPrefix,
            protocolName: protocolName,
            methods: methods
        )
        let dispatcherDecl = buildRPCDispatcherStruct(
            accessPrefix: accessPrefix,
            protocolName: protocolName,
            methods: methods
        )

        return [
            requestDecl,
            responseDecl,
            descriptorDecl,
            clientDecl,
            dispatcherDecl,
        ]
    }

    // MARK: - Argument & Protocol Parsing

    private static func resolveAccessPrefix(from modifiers: DeclModifierListSyntax) -> String {
        for modifier in modifiers {
            switch modifier.name.trimmedDescription {
            case "public":
                return "public "
            case "package":
                return "package "
            case "internal":
                return "internal "
            case "fileprivate":
                return "fileprivate "
            case "private":
                return "private "
            default:
                continue
            }
        }
        return ""
    }

    private static func parseCoreRPCArguments(
        from node: AttributeSyntax
    ) throws -> (serviceName: String, schemaVersion: UInt16) {
        guard case .argumentList(let arguments) = node.arguments else {
            throw CoreRPCMacroError.missingServiceName
        }

        var serviceName: String?
        var schemaVersion: UInt16 = 1

        for arg in arguments {
            let label = arg.label?.trimmedDescription
            if label == "name" {
                guard let stringLiteral = arg.expression.as(StringLiteralExprSyntax.self),
                      stringLiteral.segments.count == 1,
                      case .stringSegment(let segment) = stringLiteral.segments.first else {
                    throw CoreRPCMacroError.missingServiceName
                }
                let text = segment.content.text
                guard !text.isEmpty else {
                    throw CoreRPCMacroError.missingServiceName
                }
                serviceName = text
            } else if label == "schemaVersion" {
                guard let intLiteral = arg.expression.as(IntegerLiteralExprSyntax.self) else {
                    throw CoreRPCMacroError.invalidSchemaVersion
                }
                let cleaned = intLiteral.literal.text.replacingOccurrences(of: "_", with: "")
                guard let parsed = UInt16(cleaned) else {
                    throw CoreRPCMacroError.invalidSchemaVersion
                }
                schemaVersion = parsed
            }
        }

        guard let serviceName else {
            throw CoreRPCMacroError.missingServiceName
        }
        return (serviceName, schemaVersion)
    }

    private static func parseMethods(
        from protocolDecl: ProtocolDeclSyntax
    ) throws -> [ParsedMethod] {
        var methods: [ParsedMethod] = []
        var seenNames = Set<String>()

        for member in protocolDecl.memberBlock.members {
            guard let funcDecl = member.decl.as(FunctionDeclSyntax.self) else {
                continue
            }

            let methodName = funcDecl.name.trimmedDescription
            guard seenNames.insert(methodName).inserted else {
                throw CoreRPCMacroError.duplicateMethodName(methodName)
            }

            let effects = funcDecl.signature.effectSpecifiers
            guard effects?.asyncSpecifier != nil else {
                throw CoreRPCMacroError.methodMustBeAsync(methodName)
            }
            let isThrows = effects?.throwsClause != nil

            let returnType: String
            let isVoid: Bool
            if let returnClause = funcDecl.signature.returnClause {
                let rawType = returnClause.type.trimmedDescription
                if rawType == "Void" || rawType == "()" {
                    returnType = "Void"
                    isVoid = true
                } else {
                    returnType = rawType
                    isVoid = false
                }
            } else {
                returnType = "Void"
                isVoid = true
            }

            var hasDiscardableResult = false
            var isIdempotent = false
            var isCancellableBiometric = false
            var rateLimitExpr = ".none"
            var stagedInputLimitExpr = "0"

            for attrElement in funcDecl.attributes {
                guard case .attribute(let attr) = attrElement else { continue }
                let attrName = attr.attributeName.trimmedDescription
                if attrName == "discardableResult" {
                    hasDiscardableResult = true
                } else if attrName == "RPCMethod" || attrName.hasSuffix(".RPCMethod") {
                    if case .argumentList(let args) = attr.arguments {
                        for arg in args {
                            let label = arg.label?.trimmedDescription ?? ""
                            switch label {
                            case "idempotent":
                                isIdempotent = try parseBoolLiteral(arg.expression, label: label)
                            case "cancellableBiometric":
                                isCancellableBiometric = try parseBoolLiteral(arg.expression, label: label)
                            case "rateLimit":
                                rateLimitExpr = arg.expression.trimmedDescription
                            case "stagedInputLimit":
                                stagedInputLimitExpr = arg.expression.trimmedDescription
                            default:
                                throw CoreRPCMacroError.invalidRPCMethodArgument("Unexpected label '\(label)'.")
                            }
                        }
                    }
                }
            }

            var parameters: [ParsedParameter] = []
            for (paramIndex, param) in funcDecl.signature.parameterClause.parameters.enumerated() {
                let firstName = param.firstName.trimmedDescription
                let secondName = param.secondName?.trimmedDescription
                let internalName: String
                let hasSeparate: Bool
                if let secondName {
                    internalName = secondName == "_" ? "arg\(paramIndex)" : secondName
                    hasSeparate = true
                } else {
                    internalName = firstName == "_" ? "arg\(paramIndex)" : firstName
                    hasSeparate = false
                }
                parameters.append(
                    ParsedParameter(
                        externalLabel: firstName,
                        internalName: internalName,
                        hasSeparateInternalName: hasSeparate,
                        typeDescription: param.type.trimmedDescription
                    )
                )
            }

            let opcode = UInt16(methods.count + 1)
            methods.append(
                ParsedMethod(
                    opcode: opcode,
                    name: methodName,
                    parameters: parameters,
                    isThrows: isThrows,
                    isVoid: isVoid,
                    returnType: returnType,
                    hasDiscardableResult: hasDiscardableResult,
                    isIdempotent: isIdempotent,
                    isCancellableBiometric: isCancellableBiometric,
                    rateLimitExpr: rateLimitExpr,
                    stagedInputLimitExpr: stagedInputLimitExpr
                )
            )
        }

        return methods
    }

    private static func parseBoolLiteral(_ expr: ExprSyntax, label: String) throws -> Bool {
        guard let boolLiteral = expr.as(BooleanLiteralExprSyntax.self) else {
            throw CoreRPCMacroError.invalidRPCMethodArgument("'\(label)' must be a boolean literal.")
        }
        return boolLiteral.literal.tokenKind == .keyword(.true)
    }

    // MARK: - Deterministic Schema Digest (FNV-1a 64-bit)

    private static func computeSchemaDigest(
        serviceName: String,
        schemaVersion: UInt16,
        methods: [ParsedMethod]
    ) -> UInt64 {
        var canonical = "OVRP:\(serviceName):v\(schemaVersion)"
        for method in methods {
            let params = method.parameters
                .map { "\($0.externalLabel)/\($0.internalName):\(normalizeWhitespace($0.typeDescription))" }
                .joined(separator: ",")
            canonical += "|#\(method.opcode):\(method.name)(\(params))"
            canonical += method.isThrows ? ":throws->" : "->"
            canonical += normalizeWhitespace(method.returnType)
            canonical += "[idem=\(method.isIdempotent ? 1 : 0),bio=\(method.isCancellableBiometric ? 1 : 0),"
            canonical += "rl=\(normalizeWhitespace(method.rateLimitExpr)),"
            canonical += "stage=\(normalizeWhitespace(method.stagedInputLimitExpr))]"
        }

        var hash: UInt64 = 0xcbf29ce484222325
        let prime: UInt64 = 0x00000100000001b3
        for byte in canonical.utf8 {
            hash ^= UInt64(byte)
            hash = hash &* prime
        }
        return hash
    }

    private static func normalizeWhitespace(_ text: String) -> String {
        text.components(separatedBy: .whitespacesAndNewlines)
            .filter { !$0.isEmpty }
            .joined(separator: " ")
    }

    // MARK: - Code Generation

    private static func buildRequestEnum(
        accessPrefix: String,
        protocolName: String,
        methods: [ParsedMethod]
    ) -> DeclSyntax {
        let cases = methods.map { method -> String in
            if method.parameters.isEmpty {
                return "    case \(method.name)"
            }
            let payload = method.parameters.map(\.enumCaseClause).joined(separator: ", ")
            return "    case \(method.name)(\(payload))"
        }.joined(separator: "\n")

        return DeclSyntax(stringLiteral: """
        \(accessPrefix)enum \(protocolName)Request: Codable, Sendable {
        \(cases)
        }
        """)
    }

    private static func buildResponseEnum(
        accessPrefix: String,
        protocolName: String,
        methods: [ParsedMethod]
    ) -> DeclSyntax {
        let cases = methods.map { method -> String in
            if method.isVoid {
                return "    case \(method.name)"
            }
            return "    case \(method.name)(\(method.returnType))"
        }.joined(separator: "\n")

        return DeclSyntax(stringLiteral: """
        \(accessPrefix)enum \(protocolName)Response: Codable, Sendable {
        \(cases)
        }
        """)
    }

    private static func buildMethodDescriptorEnum(
        accessPrefix: String,
        protocolName: String,
        serviceName: String,
        schemaVersion: UInt16,
        schemaDigest: UInt64,
        methods: [ParsedMethod]
    ) -> DeclSyntax {
        let rawHex = String(schemaDigest, radix: 16)
        let paddedHex = String(repeating: "0", count: max(0, 16 - rawHex.count)) + rawHex
        let hexDigest = "0x\(paddedHex)"

        let staticEntries = methods.map { method -> String in
            """
                private static let method_\(method.opcode) = CoreRPCMethodMetadata(
                    opcode: \(method.opcode),
                    name: "\(method.name)",
                    isIdempotent: \(method.isIdempotent ? "true" : "false"),
                    isCancellableBiometric: \(method.isCancellableBiometric ? "true" : "false"),
                    rateLimit: \(method.rateLimitExpr),
                    stagedInputLimit: \(method.stagedInputLimitExpr)
                )
            """
        }.joined(separator: "\n")

        let allItems = methods.map { "        method_\($0.opcode)," }.joined(separator: "\n")

        let requestSwitchCases = methods.map { method -> String in
            "        case .\(method.name):\n            return method_\(method.opcode)"
        }.joined(separator: "\n")

        let opcodeSwitchCases = methods.map { method -> String in
            "        case \(method.opcode):\n            return method_\(method.opcode)"
        }.joined(separator: "\n")

        return DeclSyntax(stringLiteral: """
        \(accessPrefix)enum \(protocolName)MethodDescriptor: Sendable {
            \(accessPrefix)static let serviceName: String = "\(serviceName)"
            \(accessPrefix)static let schemaVersion: UInt16 = \(schemaVersion)
            \(accessPrefix)static let schemaDigest: UInt64 = \(hexDigest)

        \(staticEntries)

            \(accessPrefix)static let all: [CoreRPCMethodMetadata] = [
        \(allItems)
            ]

            \(accessPrefix)static func metadata(for request: \(protocolName)Request) -> CoreRPCMethodMetadata {
                switch request {
        \(requestSwitchCases)
                }
            }

            \(accessPrefix)static func metadata(forOpcode opcode: UInt16) -> CoreRPCMethodMetadata? {
                switch opcode {
        \(opcodeSwitchCases)
                default:
                    return nil
                }
            }

            \(accessPrefix)static func inspectHeader(_ frameData: Data) throws -> CoreRPCHeaderInspection {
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
        """)
    }

    private static func buildRPCClientStruct(
        accessPrefix: String,
        protocolName: String,
        methods: [ParsedMethod]
    ) -> DeclSyntax {
        let methodDecls = methods.map { method -> String in
            let discardable = method.hasDiscardableResult ? "    @discardableResult\n" : ""
            let paramsClause = method.parameters.map(\.signatureClause).joined(separator: ", ")
            let effectsClause = method.isThrows ? "async throws" : "async"
            let returnClause = method.isVoid ? "" : " -> \(method.returnType)"

            let requestConstruction: String
            if method.parameters.isEmpty {
                requestConstruction = "\(protocolName)Request.\(method.name)"
            } else {
                let args = method.parameters
                    .map { "\($0.internalName): \($0.internalName)" }
                    .joined(separator: ", ")
                requestConstruction = "\(protocolName)Request.\(method.name)(\(args))"
            }

            let sendBlock: String
            if method.isCancellableBiometric {
                sendBlock = """
                        let authRequestID = UUID()
                        let requestData = try CoreRPCWireCodec.encodeRequestFrame(
                            request,
                            opcode: metadata.opcode,
                            schemaVersion: \(protocolName)MethodDescriptor.schemaVersion,
                            schemaDigest: \(protocolName)MethodDescriptor.schemaDigest,
                            biometricRequestID: authRequestID
                        )
                        let replyData = try await withTaskCancellationHandler {
                            try await transport.send(
                                requestData: requestData,
                                metadata: metadata,
                                schemaVersion: \(protocolName)MethodDescriptor.schemaVersion,
                                schemaDigest: \(protocolName)MethodDescriptor.schemaDigest,
                                biometricRequestID: authRequestID
                            )
                        } onCancel: { [transport = self.transport] in
                            transport.cancelBiometricAuth(requestID: authRequestID)
                        }
                """
            } else {
                sendBlock = """
                        let requestData = try CoreRPCWireCodec.encodeRequestFrame(
                            request,
                            opcode: metadata.opcode,
                            schemaVersion: \(protocolName)MethodDescriptor.schemaVersion,
                            schemaDigest: \(protocolName)MethodDescriptor.schemaDigest,
                            biometricRequestID: nil
                        )
                        let replyData = try await transport.send(
                            requestData: requestData,
                            metadata: metadata,
                            schemaVersion: \(protocolName)MethodDescriptor.schemaVersion,
                            schemaDigest: \(protocolName)MethodDescriptor.schemaDigest,
                            biometricRequestID: nil
                        )
                """
            }

            if method.isThrows {
                let unwrapBlock: String
                if method.isVoid {
                    unwrapBlock = """
                            switch result {
                            case .success(let response):
                                guard case .\(method.name) = response else {
                                    throw VaultCoreError.storage("Mismatched RPC response case for \\(metadata.name).")
                                }
                                return
                            case .failure(let wireError):
                                throw wireError.asVaultCoreError
                            }
                    """
                } else {
                    unwrapBlock = """
                            switch result {
                            case .success(let response):
                                guard case .\(method.name)(let value) = response else {
                                    throw VaultCoreError.storage("Mismatched RPC response case for \\(metadata.name).")
                                }
                                return value
                            case .failure(let wireError):
                                throw wireError.asVaultCoreError
                            }
                    """
                }

                return """
                \(discardable)    \(accessPrefix)func \(method.name)(\(paramsClause)) \(effectsClause)\(returnClause) {
                        let request = \(requestConstruction)
                        let metadata = \(protocolName)MethodDescriptor.metadata(for: request)
                \(sendBlock)
                        let result = try CoreRPCWireCodec.decodeResponseFrame(
                            \(protocolName)Response.self,
                            from: replyData
                        )
                \(unwrapBlock)
                    }
                """
            } else {
                let fallbackReturn = method.isVoid
                    ? "return"
                    : "return CoreRPCFallback.value(for: \(method.returnType).self)"

                let unwrapBlock: String
                if method.isVoid {
                    unwrapBlock = """
                                switch result {
                                case .success(let response):
                                    guard case .\(method.name) = response else {
                                        return
                                    }
                                    return
                                case .failure:
                                    return
                                }
                    """
                } else {
                    unwrapBlock = """
                                switch result {
                                case .success(let response):
                                    guard case .\(method.name)(let value) = response else {
                                        \(fallbackReturn)
                                    }
                                    return value
                                case .failure:
                                    \(fallbackReturn)
                                }
                    """
                }

                let indentedSend = sendBlock
                    .split(separator: "\n", omittingEmptySubsequences: false)
                    .map { "    \($0)" }
                    .joined(separator: "\n")

                return """
                \(discardable)    \(accessPrefix)func \(method.name)(\(paramsClause)) \(effectsClause)\(returnClause) {
                        let request = \(requestConstruction)
                        let metadata = \(protocolName)MethodDescriptor.metadata(for: request)
                        do {
                \(indentedSend)
                            let result = try CoreRPCWireCodec.decodeResponseFrame(
                                \(protocolName)Response.self,
                                from: replyData
                            )
                \(unwrapBlock)
                        } catch {
                            \(fallbackReturn)
                        }
                    }
                """
            }
        }.joined(separator: "\n\n")

        return DeclSyntax(stringLiteral: """
        \(accessPrefix)struct \(protocolName)RPCClient: \(protocolName), Sendable {
            \(accessPrefix)let transport: any CoreRPCClientTransport

            \(accessPrefix)init(transport: any CoreRPCClientTransport) {
                self.transport = transport
            }

        \(methodDecls)
        }
        """)
    }

    private static func buildRPCDispatcherStruct(
        accessPrefix: String,
        protocolName: String,
        methods: [ParsedMethod]
    ) -> DeclSyntax {
        let anyMethodThrows = methods.contains(where: \.isThrows)
        let withValuePrefix = anyMethodThrows ? "try await" : "await"

        let switchCases = methods.map { method -> String in
            let pattern: String
            if method.parameters.isEmpty {
                pattern = ".\(method.name)"
            } else {
                let bindings = method.parameters
                    .map { "let \($0.internalName)" }
                    .joined(separator: ", ")
                pattern = ".\(method.name)(\(bindings))"
            }

            let callArgs = method.parameters
                .map(\.serviceCallArgument)
                .joined(separator: ", ")
            let callPrefix = method.isThrows ? "try await" : "await"

            if method.isVoid {
                return """
                                case \(pattern):
                                    \(callPrefix) service.\(method.name)(\(callArgs))
                                    response = .\(method.name)
                """
            } else {
                return """
                                case \(pattern):
                                    let value = \(callPrefix) service.\(method.name)(\(callArgs))
                                    response = .\(method.name)(value)
                """
            }
        }.joined(separator: "\n")

        return DeclSyntax(stringLiteral: """
        \(accessPrefix)struct \(protocolName)RPCDispatcher<Service: \(protocolName)>: Sendable {
            \(accessPrefix)let service: Service
            \(accessPrefix)let rateLimiter: (any CoreRPCRateLimiting)?

            \(accessPrefix)init(
                service: Service,
                rateLimiter: (any CoreRPCRateLimiting)? = nil
            ) {
                self.service = service
                self.rateLimiter = rateLimiter
            }

            \(accessPrefix)static func inspectHeader(_ frameData: Data) throws -> CoreRPCHeaderInspection {
                try \(protocolName)MethodDescriptor.inspectHeader(frameData)
            }

            \(accessPrefix)func inspectHeader(_ frameData: Data) throws -> CoreRPCHeaderInspection {
                try Self.inspectHeader(frameData)
            }

            \(accessPrefix)func dispatch(
                _ frameData: Data,
                stagedFileURL: URL? = nil
            ) async -> Data {
                let expectedVersion = \(protocolName)MethodDescriptor.schemaVersion
                let expectedDigest = \(protocolName)MethodDescriptor.schemaDigest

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

                guard let metadata = \(protocolName)MethodDescriptor.metadata(forOpcode: rawHeader.opcode) else {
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

                let request: \(protocolName)Request
                do {
                    let payloadData = CoreRPCWireCodec.extractPayload(from: frameData, header: rawHeader)
                    request = try CoreRPCWireCodec.decodePayload(\(protocolName)Request.self, from: payloadData)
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

                guard \(protocolName)MethodDescriptor.metadata(for: request).opcode == metadata.opcode else {
                    return CoreRPCWireCodec.encodeErrorResponseFrame(
                        .invalidFrame("Opcode mismatch between OVRP header and decoded request payload."),
                        opcode: metadata.opcode,
                        schemaVersion: expectedVersion,
                        schemaDigest: expectedDigest
                    )
                }

                do {
                    let response: \(protocolName)Response = \(withValuePrefix) CoreRPCServerContext.$stagedFileURL.withValue(stagedFileURL) {
                        let response: \(protocolName)Response
                        switch request {
        \(switchCases)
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
        """)
    }
}
