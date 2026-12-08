import Foundation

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

/// SignalR JSON hub client (`wss://.../notifications/hub?access_token=...`) that negotiates
/// the SignalR JSON protocol handshake, responds to server pings, and yields `PushNotification`
/// events over an `AsyncStream`.
public actor SignalRClient {
    public static let recordSeparator = "\u{1E}"
    public static let handshakePayload = "{\"protocol\":\"json\",\"version\":1}\u{1E}"
    public static let pingPayload = "{\"type\":6}\u{1E}"

    private enum ParsedFrame: Equatable {
        case handshake(error: String?)
        case notifications([PushNotification])
        case ping
        case close
        case ignored
    }

    public let environment: ServerEnvironment
    private let session: URLSession
    private let sessionDelegate: DirectHTTPDelegate
    private var webSocketTask: URLSessionWebSocketTask?
    private var receiveTask: Task<Void, Never>?
    private var continuation: AsyncStream<PushNotification>.Continuation?

    public init(
        environment: ServerEnvironment,
        baseConfiguration: URLSessionConfiguration? = nil
    ) {
        self.environment = environment
        let delegate = DirectHTTPDelegate(pinnedSPKISHA256: environment.pinnedSPKISHA256)
        self.sessionDelegate = delegate
        let config = HTTPTransport.makeEphemeralConfiguration(basedOn: baseConfiguration)
        self.session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }

    deinit {
        receiveTask?.cancel()
        webSocketTask?.cancel(with: .goingAway, reason: nil)
        continuation?.finish()
        session.finishTasksAndInvalidate()
    }

    /// Connects to the SignalR notifications hub and returns a stream of parsed push notifications.
    public func connect(accessToken: String) throws -> AsyncStream<PushNotification> {
        disconnect()

        let wsURL = try environment.notificationsWebSocketURL(accessToken: accessToken)
        var request = URLRequest(url: wsURL)
        request.httpShouldHandleCookies = false
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData

        let task = session.webSocketTask(with: request)
        self.webSocketTask = task

        let (stream, streamContinuation) = AsyncStream<PushNotification>.makeStream()
        self.continuation = streamContinuation

        streamContinuation.onTermination = { [weak self] _ in
            Task { [weak self] in
                await self?.disconnect()
            }
        }

        task.resume()

        let loopTask = Task<Void, Never> { [weak self] in
            guard let self else { return }
            await self.runReceiveLoop(task: task, continuation: streamContinuation)
        }
        self.receiveTask = loopTask

        return stream
    }

    /// Cleanly disconnects the active WebSocket session and finishes the notification stream.
    public func disconnect() {
        receiveTask?.cancel()
        receiveTask = nil

        webSocketTask?.cancel(with: .goingAway, reason: nil)
        webSocketTask = nil

        continuation?.finish()
        continuation = nil
    }

    // MARK: - Frame Parsing

    /// Parses one or more `\x1E`-delimited SignalR JSON frames into Bitwarden `PushNotification` values.
    public static func parseFrames(_ text: String) -> [PushNotification] {
        var results: [PushNotification] = []
        let rawFrames = text.split(separator: "\u{1E}", omittingEmptySubsequences: true)
        for frame in rawFrames {
            if case .notifications(let parsed) = parseSingleFrame(String(frame)) {
                results.append(contentsOf: parsed)
            }
        }
        return results
    }

    private func runReceiveLoop(
        task: URLSessionWebSocketTask,
        continuation: AsyncStream<PushNotification>.Continuation
    ) async {
        defer {
            cleanupIfCurrent(task: task)
            continuation.finish()
        }

        do {
            try await task.send(.string(Self.handshakePayload))
        } catch {
            return
        }

        var buffer = ""

        while !Task.isCancelled {
            let message: URLSessionWebSocketTask.Message
            do {
                message = try await task.receive()
            } catch {
                break
            }

            let chunk: String
            switch message {
            case .string(let text):
                chunk = text
            case .data(let data):
                chunk = String(decoding: data, as: UTF8.self)
            @unknown default:
                continue
            }

            buffer.append(chunk)

            while let separatorIndex = buffer.firstIndex(of: "\u{1E}") {
                let frameText = String(buffer[..<separatorIndex])
                buffer.removeSubrange(...separatorIndex)

                let trimmed = frameText.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { continue }

                switch Self.parseSingleFrame(trimmed) {
                case .handshake(let error):
                    if error != nil {
                        return
                    }
                case .notifications(let notifications):
                    for notification in notifications {
                        continuation.yield(notification)
                    }
                case .ping:
                    try? await task.send(.string(Self.pingPayload))
                case .close:
                    return
                case .ignored:
                    break
                }
            }
        }
    }

    private func cleanupIfCurrent(task: URLSessionWebSocketTask) {
        if webSocketTask === task {
            webSocketTask?.cancel(with: .normalClosure, reason: nil)
            webSocketTask = nil
            receiveTask = nil
            continuation = nil
        }
    }

    private static func parseSingleFrame(_ frame: String) -> ParsedFrame {
        guard let data = frame.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return .ignored
        }

        let folded = Dictionary(uniqueKeysWithValues: json.map { ($0.key.lowercased(), $0.value) })

        // Handshake response has no "type" field: `{}` or `{"error":"..."}`.
        guard let frameType = folded["type"] as? Int else {
            if let error = folded["error"] as? String {
                return .handshake(error: error)
            }
            return .handshake(error: nil)
        }

        switch frameType {
        case 1:
            // Invocation frame: check target == "ReceiveMessage" (case-insensitive).
            guard let target = folded["target"] as? String,
                  target.lowercased() == "receivemessage",
                  let arguments = folded["arguments"] as? [Any] else {
                return .ignored
            }
            var notifications: [PushNotification] = []
            for argument in arguments {
                if let parsed = parseNotificationArgument(argument) {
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

    private static func parseNotificationArgument(_ argument: Any) -> PushNotification? {
        guard let dict = argument as? [String: Any] else {
            return nil
        }
        let folded = Dictionary(uniqueKeysWithValues: dict.map { ($0.key.lowercased(), $0.value) })
        guard let rawType = folded["type"] as? Int else {
            return nil
        }

        let payloadDict = extractPayloadDictionary(from: folded["payload"])
        let entityID = extractEntityID(from: payloadDict)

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
        for (key, value) in payload where key.lowercased() == "id" {
            if let str = value as? String, !str.isEmpty {
                return str
            }
        }
        return nil
    }
}
