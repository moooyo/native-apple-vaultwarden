import Foundation
import VaultCrypto
import VaultProtocol
import VaultStorage

enum TestDBFactory {
    static func makePassphrase(_ seed: UInt8 = 0x42) -> Data {
        Data(repeating: seed, count: 32)
    }

    static func makeTempDirectory() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vault-storage-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    static func removeTempDirectory(_ url: URL) {
        try? FileManager.default.removeItem(at: url)
    }

    static func makeAccount(
        id: String = "acct-1",
        email: String = "user@example.com",
        serverURL: String = "https://vault.example.com"
    ) -> AccountRow {
        AccountRow(
            id: id,
            email: email,
            serverURL: serverURL,
            identityURL: "\(serverURL)/identity",
            apiURL: "\(serverURL)/api",
            kdfType: KdfType.argon2id.rawValue,
            kdfIterations: 3,
            kdfMemory: 64,
            kdfParallelism: 4,
            revisionDate: "2026-01-01T00:00:00.000Z",
            securityStamp: "stamp-1",
            encUserKey: "2.iv|ct|mac",
            encPrivateKey: "2.piv|pct|pmac"
        )
    }

    static func makeCipher(
        id: String,
        accountID: String = "acct-1",
        type: CipherType = .login,
        folderID: String? = nil,
        organizationID: String? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        edit: Bool = true,
        viewPassword: Bool = true,
        revisionDate: String = "2026-01-01T12:00:00.000Z",
        creationDate: String = "2026-01-01T10:00:00.000Z",
        deletedDate: String? = nil,
        archivedDate: String? = nil,
        encName: String = "2.nameiv|namect|namemac",
        encBlob: String = "{\"login\":{}}"
    ) -> CipherRow {
        CipherRow(
            id: id,
            accountID: accountID,
            type: type.rawValue,
            folderID: folderID,
            organizationID: organizationID,
            favorite: favorite,
            reprompt: reprompt,
            edit: edit,
            viewPassword: viewPassword,
            revisionDate: revisionDate,
            creationDate: creationDate,
            deletedDate: deletedDate,
            archivedDate: archivedDate,
            encName: encName,
            encNotes: nil,
            encBlob: encBlob,
            encCipherKey: nil
        )
    }

    static func makeEncString(_ label: String = "sample") -> EncString {
        let iv = Data(repeating: 0x01, count: 16)
        let ct = Data(label.utf8)
        let mac = Data(repeating: 0x02, count: 32)
        return EncString(type: .aesCbc256_HmacSha256_B64, iv: iv, ciphertext: ct, mac: mac)
    }

    static func makeSendResponse(id: String, name: String = "send-name") -> SendResponse {
        let now = Date(timeIntervalSince1970: 1_767_225_600)
        return SendResponse(
            id: id,
            accessId: "access-\(id)",
            type: .text,
            key: makeEncString("key-\(id)"),
            name: makeEncString(name),
            notes: nil,
            text: SendTextModel(text: makeEncString("secret-\(id)"), hidden: true),
            file: nil,
            password: nil,
            authType: nil,
            maxAccessCount: 3,
            accessCount: 0,
            disabled: false,
            hideEmail: false,
            revisionDate: now,
            expirationDate: now.addingTimeInterval(3600),
            deletionDate: now.addingTimeInterval(86400)
        )
    }
}
