import Foundation
import os
import VaultBase

/// Intercepts every request made by the fixture's URLSession; unmatched routes fail locally.
final class FixtureVaultAPI: URLProtocol, @unchecked Sendable {
    static let itemID = "simulator-note"
    private static let cipher = OSAllocatedUnfairLock<CipherResponse?>(initialState: nil)

    static func seed(_ value: CipherResponse) {
        cipher.withLock { $0 = value }
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        do {
            let url = request.url!
            let (status, data) = try response(path: url.path, method: request.httpMethod)
            let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: nil)!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            if !data.isEmpty { client?.urlProtocol(self, didLoad: data) }
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    private func response(path: String, method: String?) throws -> (Int, Data) {
        let cipherPath = "/api/ciphers/\(Self.itemID)"
        switch (method, path) {
        case ("POST", "/identity/connect/token"):
            return (200, Data(#"{"access_token":"fixture-access","expires_in":3600,"token_type":"Bearer"}"#.utf8))
        case ("PUT", cipherPath):
            let input = try BitwardenJSON.decoder().decode(CipherRequest.self, from: bodyData())
            let updated = CipherResponse(
                id: Self.itemID, type: input.type, name: input.name, notes: input.notes,
                favorite: input.favorite, reprompt: input.reprompt, secureNote: input.secureNote,
                key: input.key, revisionDate: Date()
            )
            Self.seed(updated)
            return (200, try BitwardenJSON.encoder().encode(updated))
        case ("PUT", "\(cipherPath)/delete"):
            return (204, Data())
        case ("PUT", "\(cipherPath)/restore"):
            let restored = Self.cipher.withLock { $0 }
            return (200, try BitwardenJSON.encoder().encode(restored))
        default:
            return (404, Data())
        }
    }

    private func bodyData() throws -> Data {
        if let body = request.httpBody { return body }
        guard let stream = request.httpBodyStream else { throw URLError(.cannotDecodeRawData) }
        stream.open()
        defer { stream.close() }
        var result = Data()
        var buffer = [UInt8](repeating: 0, count: 4_096)
        while true {
            let count = stream.read(&buffer, maxLength: buffer.count)
            if count == 0 { return result }
            guard count > 0 else { throw URLError(.cannotDecodeRawData) }
            result.append(contentsOf: buffer.prefix(count))
        }
    }
}
