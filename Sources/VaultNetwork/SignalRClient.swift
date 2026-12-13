import Foundation
import os

/// Parsed real-time Bitwarden / Vaultwarden SignalR push notification.
public enum PushNotification: Sendable, Equatable {
    case syncCipherUpdate(id: String)
    case syncCipherCreate(id: String)
    case syncCipherDelete(id: String)
    case syncFolderUpdate(id: String)
    case syncFolderDelete(id: String)
    case syncVault
    case syncCiphers
    case syncSettings
    case logOut
    case authRequest(id: String)
    case syncSendCreate(id: String)
    case syncSendUpdate(id: String)
    case syncSendDelete(id: String)
}

/// Internal seam abstracting `URLSessionWebSocketTask` for deterministic unit testing
/// of handshake fallback, active pings, and receive timeouts.
protocol SignalRWebSocketConnection: AnyObject, Sendable {
    var httpStatusCode: Int? { get }
    func resume()
    func send(_ message: URLSessionWebSocketTask.Message) async throws
    func receive() async throws -> URLSessionWebSocketTask.Message
    func sendPing() async throws
    func cancel(with closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?)
}

private final class URLSessionWebSocketConnection: SignalRWebSocketConnection, @unchecked Sendable {
    private let task: URLSessionWebSocketTask

    init(task: URLSessionWebSocketTask) {
        self.task = task
    }

    var httpStatusCode: Int? {
        (task.response as? HTTPURLResponse)?.statusCode
    }

    func resume() {
        task.resume()
    }

    func send(_ message: URLSessionWebSocketTask.Message) async throws {
        try await task.send(message)
    }

    func receive() async throws -> URLSessionWebSocketTask.Message {
        try await task.receive()
    }

    func sendPing() async throws {
        let resumed = OSAllocatedUnfairLock(initialState: false)
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                task.sendPing { error in
                    let shouldResume = resumed.withLock { already in
                        guard !already else { return false }
                        already = true
                        return true
                    }
                    guard shouldResume else { return }
                    if let error {
                        continuation.resume(throwing: error)
                    } else {
                        continuation.resume(returning: ())
                    }
                }
            }
        } onCancel: {
            task.cancel(with: .goingAway, reason: nil)
        }
    }

    func cancel(with closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {
        task.cancel(with: closeCode, reason: reason)
    }
}

private struct SignalRSessionConfigTemplate: @unchecked Sendable {
    private let snapshot: URLSessionConfiguration

    init(basedOn base: URLSessionConfiguration?) {
        self.snapshot = HTTPTransport.makeEphemeralConfiguration(basedOn: base)
    }

    func makeConfiguration() -> URLSessionConfiguration {
        HTTPTransport.makeEphemeralConfiguration(basedOn: snapshot)
    }
}

/// SignalR hub client (`wss://.../notifications/hub`, authenticated via `Authorization: Bearer`)
/// supporting `/negotiate`, native Bitwarden/Vaultwarden **MessagePack** binary protocol (default)
/// with automatic one-shot **JSON** fallback, active WebSocket keepalive pings with receive timeout,
/// and bounded `AsyncStream` delivery (`bufferingNewest(64)`).
public actor SignalRClient {
    public enum ProtocolMode: Sendable, Equatable {
        case messagePack
        case json
    }

    public static let recordSeparator = "\u{1E}"
    public static let recordSeparatorByte: UInt8 = 0x1E
    public static let jsonHandshakePayload = "{\"protocol\":\"json\",\"version\":1}\u{1E}"
    public static let messagePackHandshakePayload = "{\"protocol\":\"messagepack\",\"version\":1}\u{1E}"
    public static let handshakePayload = jsonHandshakePayload
    public static let pingPayload = "{\"type\":6}\u{1E}"
    /// Hard upper bound (1 MiB) for buffered incomplete SignalR WebSocket frames so a malformed
    /// or adversarial server cannot exhaust process memory.
    public static let maximumFrameBufferBytes = 1 * 1024 * 1024
    /// Default client WebSocket keepalive ping interval.
    public static let defaultPingInterval: Duration = .seconds(25)
    /// Default receive inactivity timeout for detecting half-open sockets.
    public static let defaultReceiveTimeout: Duration = .seconds(75)
    /// Bounded push notification buffer size preventing unbounded memory growth during push storms.
    public static let streamBufferLimit = 64

    typealias WebSocketFactory = @Sendable (_ request: URLRequest) -> any SignalRWebSocketConnection

    private enum ParsedFrame: Equatable {
        case handshake(error: String?)
        case notifications([PushNotification])
        case ping
        case close
        case ignored
    }

    private enum SessionExitReason: Equatable {
        case completed
        case handshakeRejected(String)
        case handshakeInvalid
        case unauthorized
        case transportOrFramingError
    }

    public let environment: ServerEnvironment
    public let protocolMode: ProtocolMode
    public let pingInterval: Duration
    public let receiveTimeout: Duration

    /// Indicates whether the most recent connect or receive failure observed HTTP 401 Unauthorized.
    public private(set) var lastDisconnectWasUnauthorized: Bool = false

    private let configTemplate: SignalRSessionConfigTemplate
    private let webSocketFactoryOverride: WebSocketFactory?
    private var session: URLSession?
    private var activeConnection: (any SignalRWebSocketConnection)?
    private var receiveTask: Task<Void, Never>?
    private var continuation: AsyncStream<PushNotification>.Continuation?
    private var connectionGeneration: UInt64 = 0

    public init(
        environment: ServerEnvironment,
        protocolMode: ProtocolMode = .messagePack,
        baseConfiguration: URLSessionConfiguration? = nil,
        pingInterval: Duration = SignalRClient.defaultPingInterval,
        receiveTimeout: Duration = SignalRClient.defaultReceiveTimeout
    ) {
        self.environment = environment
        self.protocolMode = protocolMode
        self.configTemplate = SignalRSessionConfigTemplate(basedOn: baseConfiguration)
        self.pingInterval = pingInterval
        self.receiveTimeout = receiveTimeout
        self.webSocketFactoryOverride = nil
    }

    init(
        environment: ServerEnvironment,
        protocolMode: ProtocolMode = .messagePack,
        baseConfiguration: URLSessionConfiguration? = nil,
        pingInterval: Duration = SignalRClient.defaultPingInterval,
        receiveTimeout: Duration = SignalRClient.defaultReceiveTimeout,
        webSocketFactory: @escaping WebSocketFactory
    ) {
        self.environment = environment
        self.protocolMode = protocolMode
        self.configTemplate = SignalRSessionConfigTemplate(basedOn: baseConfiguration)
        self.pingInterval = pingInterval
        self.receiveTimeout = receiveTimeout
        self.webSocketFactoryOverride = webSocketFactory
    }

    deinit {
        receiveTask?.cancel()
        activeConnection?.cancel(with: .goingAway, reason: nil)
        continuation?.finish()
        session?.finishTasksAndInvalidate()
    }

    /// Builds the `/negotiate?negotiateVersion=1` HTTP request using the environment's headers.
    nonisolated func makeNegotiateRequest(accessToken: String) throws -> URLRequest {
        let negotiateURL = try environment.notificationsNegotiateURL()
        var request = URLRequest(url: negotiateURL)
        request.httpMethod = "POST"
        request.httpShouldHandleCookies = false
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        ServerEnvironment.applyCustomHeaders(environment.customHeaders, to: &request)
        return request
    }

    /// Builds the WebSocket upgrade request with the bearer token in the `Authorization` header
    /// instead of the URL query string.
    nonisolated func makeWebSocketRequest(
        accessToken: String,
        connectionToken: String? = nil
    ) throws -> URLRequest {
        let wsURL = try environment.notificationsWebSocketURL(connectionToken: connectionToken)
        var request = URLRequest(url: wsURL)
        request.httpShouldHandleCookies = false
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        ServerEnvironment.applyCustomHeaders(environment.customHeaders, to: &request)
        return request
    }

    /// Performs SignalR `/negotiate?negotiateVersion=1` before opening the WebSocket.
    ///
    /// - Returns: The server-assigned `connectionToken` (or `connectionId`), or `nil` when the
    ///   server returns HTTP 404/405/501 (e.g., Vaultwarden deployments without negotiation).
    /// - Throws: `NetworkingError.unauthorized` on HTTP 401 so callers can trip auth circuit breakers.
    func negotiate(accessToken: String) async throws -> String? {
        let request = try makeNegotiateRequest(accessToken: accessToken)
        let negotiateTransport = HTTPTransport(
            environment: environment,
            baseConfiguration: configTemplate.makeConfiguration()
        )
        defer {
            negotiateTransport.invalidateAndCancel()
        }

        let (data, response) = try await negotiateTransport.perform(
            request,
            maximumResponseBytes: 64 * 1024
        )
        let status = response.statusCode

        if status == 401 {
            lastDisconnectWasUnauthorized = true
            throw NetworkingError.unauthorized(message: "SignalR negotiate rejected with HTTP 401.")
        }
        if status == 404 || status == 405 || status == 501 {
            return nil
        }
        guard (200...299).contains(status) else {
            throw NetworkingError.httpStatus(status, message: "SignalR negotiate failed.", retryAfter: nil)
        }

        guard !data.isEmpty,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        let folded = Dictionary(
            json.map { ($0.key.lowercased(), $0.value) },
            uniquingKeysWith: { first, _ in first }
        )
        if let token = folded["connectiontoken"] as? String, !token.isEmpty {
            return token
        }
        if let connectionID = folded["connectionid"] as? String, !connectionID.isEmpty {
            return connectionID
        }
        return nil
    }

    /// Negotiates and connects to the SignalR notifications hub, returning a bounded stream
    /// (`bufferingNewest(64)`) of parsed push notifications.
    public func connect(accessToken: String) async throws -> AsyncStream<PushNotification> {
        disconnect()
        lastDisconnectWasUnauthorized = false

        let connectionToken = try await negotiate(accessToken: accessToken)
        try Task.checkCancellation()

        let request = try makeWebSocketRequest(
            accessToken: accessToken,
            connectionToken: connectionToken
        )

        let activeSession = makeFreshSession()
        self.session = activeSession

        connectionGeneration &+= 1
        let generation = connectionGeneration

        let (stream, streamContinuation) = AsyncStream<PushNotification>.makeStream(
            bufferingPolicy: .bufferingNewest(Self.streamBufferLimit)
        )
        self.continuation = streamContinuation

        streamContinuation.onTermination = { [weak self] _ in
            Task { [weak self] in
                await self?.disconnectIfCurrent(generation: generation)
            }
        }

        let initialMode = self.protocolMode
        let loopTask = Task<Void, Never> { [weak self] in
            guard let self else { return }
            await self.runConnectionLifecycle(
                request: request,
                initialMode: initialMode,
                generation: generation,
                continuation: streamContinuation
            )
        }
        self.receiveTask = loopTask

        return stream
    }

    /// Cleanly disconnects the active WebSocket session, invalidates the `URLSession` so
    /// reconnects never leak sessions, and finishes the notification stream.
    public func disconnect() {
        connectionGeneration &+= 1
        receiveTask?.cancel()
        receiveTask = nil

        activeConnection?.cancel(with: .goingAway, reason: nil)
        activeConnection = nil

        continuation?.finish()
        continuation = nil

        session?.finishTasksAndInvalidate()
        session = nil
    }

    private func disconnectIfCurrent(generation: UInt64) {
        guard connectionGeneration == generation else {
            return
        }
        disconnect()
    }

    private func makeFreshSession() -> URLSession {
        let delegate = DirectHTTPDelegate(
            pinnedSPKISHA256: environment.pinnedSPKISHA256,
            customRootCADER: environment.customRootCADER,
            clientCertificatePKCS12: environment.clientCertificatePKCS12,
            clientCertificatePassword: environment.clientCertificatePassword
        )
        let config = configTemplate.makeConfiguration()
        return URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }

    private func openWebSocketConnection(
        request: URLRequest,
        generation: UInt64
    ) -> (any SignalRWebSocketConnection)? {
        guard connectionGeneration == generation else { return nil }
        let connection: any SignalRWebSocketConnection
        if let override = webSocketFactoryOverride {
            connection = override(request)
        } else {
            guard let activeSession = session else { return nil }
            connection = URLSessionWebSocketConnection(task: activeSession.webSocketTask(with: request))
        }
        self.activeConnection = connection
        connection.resume()
        return connection
    }

    // MARK: - Frame Parsing

    /// Parses one or more `\x1E`-delimited SignalR JSON frames into Bitwarden `PushNotification` values.
    public static func parseFrames(_ text: String) -> [PushNotification] {
        var results: [PushNotification] = []
        let rawFrames = text.split(separator: "\u{1E}", omittingEmptySubsequences: true)
        for frame in rawFrames {
            if case .notifications(let parsed) = parseSingleJSONFrame(String(frame)) {
                results.append(contentsOf: parsed)
            }
        }
        return results
    }

    /// Parses one or more LEB128-prefixed SignalR MessagePack binary frames into `PushNotification` values.
    public static func parseMessagePackFrames(_ data: Data) -> [PushNotification] {
        var buffer = data
        guard let values = try? SignalRMessagePack.drainFrames(from: &buffer) else {
            return []
        }
        var results: [PushNotification] = []
        for value in values {
            if case .notifications(let parsed) = parseSingleMessagePackFrame(value) {
                results.append(contentsOf: parsed)
            }
        }
        return results
    }

    private func runConnectionLifecycle(
        request: URLRequest,
        initialMode: ProtocolMode,
        generation: UInt64,
        continuation: AsyncStream<PushNotification>.Continuation
    ) async {
        defer {
            cleanupIfCurrent(generation: generation)
            continuation.finish()
        }

        guard let firstConnection = openWebSocketConnection(request: request, generation: generation) else {
            return
        }

        let firstExit = await runReceiveLoop(
            connection: firstConnection,
            mode: initialMode,
            continuation: continuation
        )

        if firstExit == .unauthorized {
            lastDisconnectWasUnauthorized = true
            return
        }

        // Automatic one-shot MessagePack -> JSON fallback when the server rejects the MessagePack handshake.
        if initialMode == .messagePack,
           case .handshakeRejected = firstExit,
           !Task.isCancelled,
           connectionGeneration == generation {
            firstConnection.cancel(with: .normalClosure, reason: nil)
            guard let fallbackConnection = openWebSocketConnection(request: request, generation: generation) else {
                return
            }
            let fallbackExit = await runReceiveLoop(
                connection: fallbackConnection,
                mode: .json,
                continuation: continuation
            )
            if fallbackExit == .unauthorized {
                lastDisconnectWasUnauthorized = true
            }
        }
    }

    private func runReceiveLoop(
        connection: any SignalRWebSocketConnection,
        mode: ProtocolMode,
        continuation: AsyncStream<PushNotification>.Continuation
    ) async -> SessionExitReason {
        let handshake = (mode == .messagePack)
            ? Self.messagePackHandshakePayload
            : Self.jsonHandshakePayload

        do {
            try await connection.send(.string(handshake))
        } catch {
            if connection.httpStatusCode == 401 {
                return .unauthorized
            }
            return .transportOrFramingError
        }

        let lastReceivedAt = OSAllocatedUnfairLock<ContinuousClock.Instant>(initialState: .now)
        let pingInterval = self.pingInterval
        let receiveTimeout = self.receiveTimeout

        let pingTask = Task<Void, Never> {
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: pingInterval)
                } catch {
                    return
                }
                guard !Task.isCancelled else { return }
                do {
                    try await connection.sendPing()
                } catch {
                    connection.cancel(with: .goingAway, reason: nil)
                    return
                }
            }
        }

        let watchdogTask = Task<Void, Never> {
            while !Task.isCancelled {
                let last = lastReceivedAt.withLock { $0 }
                let elapsed = ContinuousClock.now - last
                if elapsed >= receiveTimeout {
                    connection.cancel(with: .goingAway, reason: nil)
                    return
                }
                let remaining = receiveTimeout - elapsed
                do {
                    try await Task.sleep(for: remaining)
                } catch {
                    return
                }
            }
        }

        defer {
            pingTask.cancel()
            watchdogTask.cancel()
        }

        var handshakeCompleted = false
        var textBuffer = ""
        var binaryBuffer = Data()

        while !Task.isCancelled {
            let message: URLSessionWebSocketTask.Message
            do {
                message = try await connection.receive()
            } catch {
                if connection.httpStatusCode == 401 {
                    return .unauthorized
                }
                return .transportOrFramingError
            }

            lastReceivedAt.withLock { $0 = .now }

            switch mode {
            case .json:
                let chunk: String
                switch message {
                case .string(let text):
                    chunk = text
                case .data(let data):
                    chunk = String(decoding: data, as: UTF8.self)
                @unknown default:
                    continue
                }
                textBuffer.append(chunk)
                if textBuffer.utf8.count > Self.maximumFrameBufferBytes {
                    return .transportOrFramingError
                }
                while let separatorIndex = textBuffer.firstIndex(of: "\u{1E}") {
                    let frameText = String(textBuffer[..<separatorIndex])
                    textBuffer.removeSubrange(...separatorIndex)
                    let trimmed = frameText.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !trimmed.isEmpty else { continue }

                    let parsed = Self.parseSingleJSONFrame(trimmed)
                    if !handshakeCompleted {
                        switch parsed {
                        case .handshake(let error):
                            if let error {
                                return .handshakeRejected(error)
                            }
                            handshakeCompleted = true
                        default:
                            return .handshakeInvalid
                        }
                        continue
                    }

                    switch parsed {
                    case .handshake(let error):
                        if let error {
                            return .handshakeRejected(error)
                        }
                    case .notifications(let notifications):
                        for notification in notifications {
                            continuation.yield(notification)
                        }
                    case .ping:
                        try? await connection.send(.string(Self.pingPayload))
                    case .close:
                        return .completed
                    case .ignored:
                        break
                    }
                }

            case .messagePack:
                let rawBytes: Data
                switch message {
                case .data(let data):
                    rawBytes = data
                case .string(let text):
                    rawBytes = Data(text.utf8)
                @unknown default:
                    continue
                }

                binaryBuffer.append(rawBytes)
                if binaryBuffer.count > Self.maximumFrameBufferBytes {
                    return .transportOrFramingError
                }

                // SignalR always sends the handshake reply as JSON terminated by 0x1E (`{}\x1E`)
                // before switching the stream to LEB128-prefixed MessagePack frames.
                if !handshakeCompleted {
                    guard let sepIdx = binaryBuffer.firstIndex(of: Self.recordSeparatorByte) else {
                        if binaryBuffer.count > 4096 { return .handshakeInvalid }
                        continue
                    }
                    let handshakeData = binaryBuffer.subdata(in: 0..<sepIdx)
                    let nextStart = binaryBuffer.index(after: sepIdx)
                    if nextStart < binaryBuffer.endIndex {
                        binaryBuffer = Data(binaryBuffer[nextStart...])
                    } else {
                        binaryBuffer.removeAll(keepingCapacity: true)
                    }
                    let handshakeText = String(decoding: handshakeData, as: UTF8.self)
                        .trimmingCharacters(in: .whitespacesAndNewlines)

                    // Require a valid JSON handshake frame; never accept non-JSON garbage.
                    switch Self.parseSingleJSONFrame(handshakeText) {
                    case .handshake(let error):
                        if let error {
                            return .handshakeRejected(error)
                        }
                        handshakeCompleted = true
                    default:
                        return .handshakeInvalid
                    }
                }

                guard handshakeCompleted, !binaryBuffer.isEmpty else { continue }

                let frames: [MessagePackValue]
                do {
                    frames = try SignalRMessagePack.drainFrames(from: &binaryBuffer)
                } catch {
                    return .transportOrFramingError
                }

                for value in frames {
                    switch Self.parseSingleMessagePackFrame(value) {
                    case .notifications(let notifications):
                        for notification in notifications {
                            continuation.yield(notification)
                        }
                    case .ping:
                        try? await connection.send(.data(SignalRMessagePack.pingFrame))
                    case .close:
                        return .completed
                    case .handshake, .ignored:
                        break
                    }
                }
            }
        }

        return .completed
    }

    private func cleanupIfCurrent(generation: UInt64) {
        guard connectionGeneration == generation else { return }
        activeConnection?.cancel(with: .normalClosure, reason: nil)
        activeConnection = nil
        receiveTask = nil
        continuation = nil
        session?.finishTasksAndInvalidate()
        session = nil
    }

    // MARK: - MessagePack Frame Decoding

    private static func parseSingleMessagePackFrame(_ value: MessagePackValue) -> ParsedFrame {
        // SignalR MessagePack protocol encodes every frame as an array whose first element is the message type:
        // - Invocation: [1, Headers(map), InvocationId(str|nil), Target(str), Arguments(array)]
        // - Ping:       [6]
        // - Close:      [7, Error(str|nil), AllowReconnect(bool)?]
        guard let elements = value.arrayValue,
              let messageType = elements.first?.intValue else {
            return .ignored
        }

        switch messageType {
        case 1:
            guard elements.count >= 5,
                  let target = elements[3].stringValue,
                  target.lowercased() == "receivemessage",
                  let arguments = elements[4].arrayValue else {
                return .ignored
            }
            var notifications: [PushNotification] = []
            for argument in arguments {
                if let parsed = parseMessagePackNotification(argument) {
                    notifications.append(parsed)
                }
            }
            return .notifications(notifications)

        case 6:
            return .ping

        case 7:
            return .close

        default:
            return .ignored
        }
    }

    private static func parseMessagePackNotification(_ argument: MessagePackValue) -> PushNotification? {
        // Vaultwarden sends `{ "ContextId": str|nil, "Type": int, "Payload": map|str|bin }`
        // (or positional array in some Bitwarden builds).
        let rawType: Int
        let payloadValue: MessagePackValue?

        if let t = argument.mapValue(forKeyCaseInsensitive: "type")?.intValue {
            rawType = t
            payloadValue = argument.mapValue(forKeyCaseInsensitive: "payload")
        } else if let arr = argument.arrayValue, arr.count >= 3, let t = arr[1].intValue {
            rawType = t
            payloadValue = arr[2]
        } else {
            return nil
        }

        let entityID = extractEntityID(from: payloadValue)
        return mapNotification(rawType: rawType, entityID: entityID)
    }

    private static func extractEntityID(from payload: MessagePackValue?) -> String? {
        guard let payload else { return nil }
        switch payload {
        case .map:
            if let id = payload.mapValue(forKeyCaseInsensitive: "id")?.identifierString {
                return id
            }
            if let userID = payload.mapValue(forKeyCaseInsensitive: "userid")?.identifierString {
                return userID
            }
            return nil
        case .string(let jsonString):
            if let dict = extractPayloadDictionary(from: jsonString) {
                return extractEntityID(from: dict)
            }
            return jsonString.isEmpty ? nil : jsonString
        case .binary(let data):
            if let nested = SignalRMessagePack.decode(data) {
                return extractEntityID(from: nested)
            }
            return payload.identifierString
        default:
            return nil
        }
    }

    // MARK: - JSON Frame Decoding

    private static func parseSingleJSONFrame(_ frame: String) -> ParsedFrame {
        guard let data = frame.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return .ignored
        }

        let folded = Dictionary(
            json.map { ($0.key.lowercased(), $0.value) },
            uniquingKeysWith: { first, _ in first }
        )

        // Handshake response has no "type" field: `{}` or `{"error":"..."}`.
        guard let frameType = folded["type"] as? Int else {
            if let error = folded["error"] as? String {
                return .handshake(error: error)
            }
            return .handshake(error: nil)
        }

        switch frameType {
        case 1:
            guard let target = folded["target"] as? String,
                  target.lowercased() == "receivemessage",
                  let arguments = folded["arguments"] as? [Any] else {
                return .ignored
            }
            var notifications: [PushNotification] = []
            for argument in arguments {
                if let parsed = parseJSONNotificationArgument(argument) {
                    notifications.append(parsed)
                }
            }
            return .notifications(notifications)

        case 6:
            return .ping

        case 7:
            return .close

        default:
            return .ignored
        }
    }

    private static func parseJSONNotificationArgument(_ argument: Any) -> PushNotification? {
        guard let dict = argument as? [String: Any] else {
            return nil
        }
        let folded = Dictionary(
            dict.map { ($0.key.lowercased(), $0.value) },
            uniquingKeysWith: { first, _ in first }
        )
        guard let rawType = folded["type"] as? Int else {
            return nil
        }

        let payloadDict = extractPayloadDictionary(from: folded["payload"])
        let entityID = extractEntityID(from: payloadDict)
        return mapNotification(rawType: rawType, entityID: entityID)
    }

    private static func mapNotification(rawType: Int, entityID: String?) -> PushNotification? {
        switch rawType {
        case 0: // SyncCipherUpdate
            guard let entityID else { return nil }
            return .syncCipherUpdate(id: entityID)
        case 1: // SyncCipherCreate
            guard let entityID else { return nil }
            return .syncCipherCreate(id: entityID)
        case 2, 9: // SyncLoginDelete (2), SyncCipherDelete (9)
            guard let entityID else { return nil }
            return .syncCipherDelete(id: entityID)
        case 3: // SyncFolderDelete
            guard let entityID else { return nil }
            return .syncFolderDelete(id: entityID)
        case 4: // SyncCiphers
            return .syncCiphers
        case 5, 6: // SyncVault (5), SyncOrgKeys (6)
            return .syncVault
        case 7, 8: // SyncFolderCreate (7), SyncFolderUpdate (8)
            guard let entityID else { return nil }
            return .syncFolderUpdate(id: entityID)
        case 10: // SyncSettings
            return .syncSettings
        case 11: // LogOut
            return .logOut
        case 12: // SyncSendCreate
            guard let entityID else { return nil }
            return .syncSendCreate(id: entityID)
        case 13: // SyncSendUpdate
            guard let entityID else { return nil }
            return .syncSendUpdate(id: entityID)
        case 14: // SyncSendDelete
            guard let entityID else { return nil }
            return .syncSendDelete(id: entityID)
        case 15, 16: // AuthRequest (15), AuthRequestResponse (16)
            guard let entityID else { return nil }
            return .authRequest(id: entityID)
        default:
            return nil
        }
    }

    private static func extractPayloadDictionary(from raw: Any?) -> [String: Any]? {
        if let dict = raw as? [String: Any] {
            return dict
        }
        if let jsonString = raw as? String,
           let data = jsonString.data(using: .utf8),
           let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            return dict
        }
        return nil
    }

    private static func extractEntityID(from payload: [String: Any]?) -> String? {
        guard let payload else { return nil }
        let folded = Dictionary(
            payload.map { ($0.key.lowercased(), $0.value) },
            uniquingKeysWith: { first, _ in first }
        )
        if let id = folded["id"] as? String, !id.isEmpty {
            return id
        }
        if let userID = folded["userid"] as? String, !userID.isEmpty {
            return userID
        }
        return nil
    }
}
