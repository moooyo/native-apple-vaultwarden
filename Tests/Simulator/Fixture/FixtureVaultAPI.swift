import Foundation
import os
import VaultBase

/// Intercepts every request made by the fixture's URLSession; unmatched routes fail locally.
final class FixtureVaultAPI: URLProtocol, @unchecked Sendable {
    static let itemID = "simulator-note"
    private static let ciphers = OSAllocatedUnfairLock<[String: CipherResponse]>(initialState: [:])

    static func seed(_ value: CipherResponse) {
        ciphers.withLock { $0[value.id] = value }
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
        if method == "POST", path == "/identity/connect/token" {
            return (200, Data(#"{"access_token":"fixture-access","expires_in":3600,"token_type":"Bearer"}"#.utf8))
        }
        if path.hasPrefix("/api/ciphers/") {
            let suffix = String(path.dropFirst("/api/ciphers/".count))
            let parts = suffix.split(separator: "/").map(String.init)
            if let id = parts.first {
                if parts.count == 1, method == "PUT" {
                    let input = try BitwardenJSON.decoder().decode(CipherRequest.self, from: bodyData())
                    let updated = CipherResponse(
                        id: id,
                        folderId: input.folderId,
                        type: input.type,
                        name: input.name,
                        notes: input.notes,
                        favorite: input.favorite,
                        reprompt: input.reprompt,
                        login: input.login,
                        card: input.card,
                        identity: input.identity,
                        secureNote: input.secureNote,
                        sshKey: input.sshKey,
                        fields: input.fields,
                        key: input.key,
                        revisionDate: Date()
                    )
                    Self.seed(updated)
                    return (200, try BitwardenJSON.encoder().encode(updated))
                }
                if parts.count == 2, parts[1] == "delete", method == "PUT" {
                    return (204, Data())
                }
                if parts.count == 2, parts[1] == "restore", method == "PUT" {
                    if let restored = Self.ciphers.withLock({ $0[id] }) {
                        return (200, try BitwardenJSON.encoder().encode(restored))
                    }
                }
            }
        }
        return (404, Data())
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
