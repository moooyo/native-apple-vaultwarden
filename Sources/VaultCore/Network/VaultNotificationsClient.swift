import Foundation
import VaultPrimitives

/// Decoded real-time push event received from Vaultwarden / Bitwarden's SignalR `/notifications/hub`.
public enum VaultPushEvent: Sendable, Equatable {
    case syncCipherUpdate(cipherID: String?)
    case syncCipherCreate(cipherID: String?)
    case syncCipherDelete(cipherID: String?)
    case syncFolderUpdate(folderID: String?)
    case syncFolderDelete(folderID: String?)
    case syncVault
    case syncCiphers
    case syncSend(sendID: String?)
    case logOut
}

/// Pure SignalR JSON Hub Protocol frame codec (`0x1E` record separator) for Vaultwarden `/notifications/hub`.
public enum SignalRProtocol {
    public static let recordSeparator: Character = "\u{1e}"
    public static let handshakeFrame = "{\"protocol\":\"json\",\"version\":1}\u{1e}"
    public static let pingFrame = "{\"type\":6}\u{1e}"

    public enum Frame: Sendable, Equatable {
        case push(VaultPushEvent)
        case ping
        case close(error: String?)
        case ignored
    }

    /// Parses one or more `0x1E`-delimited SignalR JSON frames from a WebSocket text message.
    public static func parseFrames(from rawMessage: String) -> [Frame] {
        let chunks = rawMessage.split(separator: recordSeparator, omittingEmptySubsequences: true)
        return chunks.map { parseSingleFrame(String($0)) }
    }

    private static func parseSingleFrame(_ jsonText: String) -> Frame {
        guard let data = jsonText.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return .ignored
        }

        // Handshake response `{}` has no `type` key.
        guard let frameType = object["type"] as? Int else {
            return .ignored
        }

        switch frameType {
        case 6:
            return .ping
        case 7:
            return .close(error: object["error"] as? String)
        case 1:
            guard let target = object["target"] as? String,
                  target.caseInsensitiveCompare("ReceiveMessage") == .orderedSame,
                  let arguments = object["arguments"] as? [[String: Any]],
                  let message = arguments.first else {
                return .ignored
            }
            return parseNotificationPayload(message).map { .push($0) } ?? .ignored
        default:
            return .ignored
        }
    }

    private static func parseNotificationPayload(_ message: [String: Any]) -> VaultPushEvent? {
        let rawType = (message["type"] as? Int) ?? (message["Type"] as? Int)
        guard let rawType else { return nil }
        let payload = (message["payload"] as? [String: Any]) ?? (message["Payload"] as? [String: Any])
        let entityID = (payload?["id"] as? String) ?? (payload?["Id"] as? String)

        switch rawType {
        case 0: return .syncCipherUpdate(cipherID: entityID)
        case 1: return .syncCipherCreate(cipherID: entityID)
        case 2, 10: return .syncCipherDelete(cipherID: entityID)
        case 3: return .syncFolderDelete(folderID: entityID)
        case 4: return .syncVault
        case 5: return .syncCiphers
        case 7, 8: return .syncFolderUpdate(folderID: entityID)
        case 11: return .logOut
        case 12, 13, 14: return .syncSend(sendID: entityID)
        default: return nil
        }
    }
}

/// Zero-dependency real-time SignalR WebSocket listener for Vaultwarden `/notifications/hub`.
///
/// Designed to run inside an `UnlockedVaultScope` structured task: cancelling the owning task
/// immediately closes the WebSocket cleanly with zero leaked connections.
public actor VaultNotificationsClient {
    private let transport: HTTPTransport
    private let environment: ServerEnvironment
    private var activeTask: URLSessionWebSocketTask?

    public init(environment: ServerEnvironment, transport: HTTPTransport) {
        self.environment = environment
        self.transport = transport
    }

    public func stop() {
        activeTask?.cancel(with: .goingAway, reason: nil)
        activeTask = nil
    }

    /// Connects and streams push notifications with bounded exponential reconnect backoff until
    /// cancelled. Invokes `tokenProvider` on each connect attempt so rotated tokens stay fresh.
    public func run(
        tokenProvider: @escaping @Sendable () async throws -> String,
        onEvent: @escaping @Sendable (VaultPushEvent) async -> Void
    ) async {
        let backoffsSeconds: [UInt64] = [2, 5, 15, 30]
        var attempt = 0

        while !Task.isCancelled {
            do {
                let token = try await tokenProvider()
                let wsURL = try environment.notificationsWebSocketURL(accessToken: token)
                let socket = try transport.webSocketTask(with: wsURL)
                activeTask = socket
                socket.resume()

                try await socket.send(.string(SignalRProtocol.handshakeFrame))
                attempt = 0

                while !Task.isCancelled {
                    let message = try await socket.receive()
                    let text: String?
                    switch message {
                    case .string(let s):
                        text = s
                    case .data(let d):
                        text = String(data: d, encoding: .utf8)
                    @unknown default:
                        text = nil
                    }
                    guard let text else { continue }

                    var shouldReconnect = false
                    for frame in SignalRProtocol.parseFrames(from: text) {
                        switch frame {
                        case .ping:
                            try? await socket.send(.string(SignalRProtocol.pingFrame))
                        case .close:
                            shouldReconnect = true
                        case .push(let event):
                            await onEvent(event)
                        case .ignored:
                            break
                        }
                    }
                    if shouldReconnect {
                        break
                    }
                }
                socket.cancel(with: .goingAway, reason: nil)
                activeTask = nil
            } catch {
                activeTask?.cancel(with: .goingAway, reason: nil)
                activeTask = nil
                if Task.isCancelled { break }
            }

            if Task.isCancelled { break }
            let delay = backoffsSeconds[min(attempt, backoffsSeconds.count - 1)]
            attempt += 1
            do {
                try await Task.sleep(for: .seconds(delay))
            } catch {
                break
            }
        }
    }
}
