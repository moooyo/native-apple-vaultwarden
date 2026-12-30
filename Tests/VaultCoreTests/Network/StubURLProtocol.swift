import Foundation
import os
@testable import VaultCore

/// Thread-safe, host-routed `URLProtocol` stub enabling parallel, headless unit tests
/// across `HTTPTransport` and `BitwardenAPIClient`.
final class StubURLProtocol: URLProtocol, @unchecked Sendable {
    enum StubAction: Sendable {
        case response(statusCode: Int, headers: [String: String] = [:], body: Data = Data())
        case chunked(statusCode: Int, headers: [String: String] = [:], chunks: [Data])
        case streamingChunks(
            statusCode: Int,
            headers: [String: String] = [:],
            chunkSize: Int,
            totalChunks: Int,
            onChunkSent: @Sendable (Int) -> Void,
            onStop: @Sendable () -> Void
        )
        case redirect(statusCode: Int = 302, location: URL)
        case suspendUntilCancelled(onStart: @Sendable () -> Void, onStop: @Sendable () -> Void)
    }

    typealias Handler = @Sendable (_ request: URLRequest, _ body: Data) -> StubAction

    private static let handlers = OSAllocatedUnfairLock<[String: Handler]>(initialState: [:])

    static func register(host: String, handler: @escaping Handler) {
        handlers.withLock { $0[host.lowercased()] = handler }
    }

    static func unregister(host: String) {
        handlers.withLock { _ = $0.removeValue(forKey: host.lowercased()) }
    }

    static func makeStubSessionConfiguration() -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [StubURLProtocol.self]
        return config
    }

    private let activeStopHandler = OSAllocatedUnfairLock<(@Sendable () -> Void)?>(initialState: nil)
    private let delayedTask = OSAllocatedUnfairLock<Task<Void, Never>?>(initialState: nil)

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        guard let url = request.url, let host = url.host?.lowercased() else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }

        let handler = Self.handlers.withLock { $0[host] }
        guard let handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotFindHost))
            return
        }

        let body = Self.readBody(from: request)
        let action = handler(request, body)

        switch action {
        case .response(let statusCode, let headers, let data):
            guard let response = HTTPURLResponse(
                url: url,
                statusCode: statusCode,
                httpVersion: "HTTP/1.1",
                headerFields: headers
            ) else {
                client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
                return
            }
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            if !data.isEmpty {
                client?.urlProtocol(self, didLoad: data)
            }
            client?.urlProtocolDidFinishLoading(self)

        case .chunked(let statusCode, let headers, let chunks):
            guard let response = HTTPURLResponse(
                url: url,
                statusCode: statusCode,
                httpVersion: "HTTP/1.1",
                headerFields: headers
            ) else {
                client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
                return
            }
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            for chunk in chunks {
                client?.urlProtocol(self, didLoad: chunk)
            }
            client?.urlProtocolDidFinishLoading(self)

        case .streamingChunks(let statusCode, let headers, let chunkSize, let totalChunks, let onChunkSent, let onStop):
            guard let response = HTTPURLResponse(
                url: url,
                statusCode: statusCode,
                httpVersion: "HTTP/1.1",
                headerFields: headers
            ) else {
                client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
                return
            }
            activeStopHandler.withLock { $0 = onStop }
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            let protoRef = WeakStubRef(self)
            let task = Task<Void, Never> {
                let payload = Data(repeating: 0x41, count: chunkSize)
                for idx in 1...max(1, totalChunks) {
                    if Task.isCancelled { return }
                    guard let proto = protoRef.value else { return }
                    proto.client?.urlProtocol(proto, didLoad: payload)
                    onChunkSent(idx)
                    try? await Task.sleep(for: .milliseconds(5))
                }
                guard let proto = protoRef.value, !Task.isCancelled else { return }
                proto.activeStopHandler.withLock { $0 = nil }
                proto.client?.urlProtocolDidFinishLoading(proto)
            }
            delayedTask.withLock { $0 = task }

        case .redirect(let statusCode, let location):
            guard let response = HTTPURLResponse(
                url: url,
                statusCode: statusCode,
                httpVersion: "HTTP/1.1",
                headerFields: ["Location": location.absoluteString]
            ) else {
                client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
                return
            }
            let redirectedRequest = URLRequest(url: location)
            client?.urlProtocol(self, wasRedirectedTo: redirectedRequest, redirectResponse: response)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocolDidFinishLoading(self)

        case .suspendUntilCancelled(let onStart, let onStop):
            activeStopHandler.withLock { $0 = onStop }
            onStart()
        }
    }

    override func stopLoading() {
        let task = delayedTask.withLock { task -> Task<Void, Never>? in
            let current = task
            task = nil
            return current
        }
        task?.cancel()

        let stop = activeStopHandler.withLock { handler -> (@Sendable () -> Void)? in
            let current = handler
            handler = nil
            return current
        }
        stop?()
    }

    private static func readBody(from request: URLRequest) -> Data {
        if let body = request.httpBody {
            return body
        }
        guard let stream = request.httpBodyStream else {
            return Data()
        }
        stream.open()
        defer { stream.close() }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 16 * 1024)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: buffer.count)
            if count > 0 {
                data.append(buffer, count: count)
            } else {
                break
            }
        }
        return data
    }
}

private final class WeakStubRef: @unchecked Sendable {
    weak var value: StubURLProtocol?

    init(_ value: StubURLProtocol) {
        self.value = value
    }
}

/// Helper utilities for generating unique test hosts.
enum TestFixtures {
    static func uniqueHost() -> String {
        "t-\(UUID().uuidString.lowercased()).example.com"
    }
}
