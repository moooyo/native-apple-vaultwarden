import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("CSV Transfer and RFC-4180 Edge Cases")
struct CSVTransferTests {
    @Test("RFC-4180 parser handles quoted commas, multiline notes, escaped quotes, CRLF, and UTF-8 BOM")
    func rfc4180EdgeCases() throws {
        let csvText = [
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp",
            #""Work, Corp",1,login,"Acme ""Primary"" Portal","Line 1\#r\#nLine 2, with ""quotes""","Region: us-east-1\#nTeam: Core, Ops",1,"https://acme.test,https://sso.acme.test",alice@acme.test,"p@ss""word,1",JBSWY3DPEHPK3PXP"#,
            #"Personal,,note,Recovery Note,"Multi-line\#nnote body","",0,,,,"#,
        ].joined(separator: "\r\n") + "\r\n"
        var bomData = Data([0xEF, 0xBB, 0xBF])
        bomData.append(Data(csvText.utf8))

        let result = try TransferEngine.importData(bomData, format: .bitwardenCSV)

        #expect(result.folders.count == 2)
        #expect(result.folders.map(\.name) == ["Work, Corp", "Personal"])
        #expect(result.ciphers.count == 2)

        let login = result.ciphers[0]
        #expect(login.type == .login)
        #expect(login.name == #"Acme "Primary" Portal"#)
        #expect(login.favorite == true)
        #expect(login.reprompt == 1)
        #expect(login.folderID == result.folders[0].id)
        #expect(login.notes == "Line 1\r\nLine 2, with \"quotes\"")
        #expect(login.login?.username == "alice@acme.test")
        #expect(login.login?.password == #"p@ss"word,1"#)
        #expect(login.login?.totp == "JBSWY3DPEHPK3PXP")
        #expect(login.login?.uris.map(\.uri) == ["https://acme.test", "https://sso.acme.test"])
        #expect(login.fields == [
            PlaintextField(type: .text, name: "Region", value: "us-east-1"),
            PlaintextField(type: .text, name: "Team", value: "Core, Ops"),
        ])

        let note = result.ciphers[1]
        #expect(note.type == .secureNote)
        #expect(note.name == "Recovery Note")
        #expect(note.folderID == result.folders[1].id)
        #expect(note.notes == "Multi-line\nnote body")
        #expect(note.secureNote == PlaintextSecureNote(type: .generic))
    }

    @Test("Malformed CSV quotes are rejected")
    func malformedCSVRejection() {
        let unterminated = Data("name,url\n\"unterminated,https://example.com".utf8)
        do {
            _ = try CSVTransfer.parseCSV(unterminated)
            Issue.record("Expected invalidFormat for unterminated quoted field")
        } catch let error as TransferError {
            if case .invalidFormat = error {
                // expected
            } else {
                Issue.record("Unexpected error: \(error)")
            }
        } catch {
            Issue.record("Unexpected non-TransferError: \(error)")
        }

        let trailingGarbage = Data("name,url\n\"quoted\"extra,https://example.com".utf8)
        do {
            _ = try CSVTransfer.parseCSV(trailingGarbage)
            Issue.record("Expected invalidFormat for characters after closing quote")
        } catch let error as TransferError {
            if case .invalidFormat = error {
                // expected
            } else {
                Issue.record("Unexpected error: \(error)")
            }
        } catch {
            Issue.record("Unexpected non-TransferError: \(error)")
        }
    }

    @Test("Bitwarden CSV export preserves schema, roundtrips, excludes trash, and supports formula protection")
    func bitwardenCSVExportRoundtrip() throws {
        let folders = [PlaintextFolder(id: "f-1", name: "Engineering")]
        let ciphers: [PlaintextCipher] = [
            PlaintextCipher(
                type: .login,
                name: "CI Runner",
                notes: "Line A\nLine B",
                folderID: "f-1",
                favorite: true,
                reprompt: 1,
                login: PlaintextLogin(
                    username: "ci-bot",
                    password: "=SUM(1,2)!Secret",
                    totp: "JBSWY3DPEHPK3PXP",
                    uris: [
                        PlaintextUri(uri: "https://ci.example.com"),
                        PlaintextUri(uri: "https://build.example.com"),
                    ]
                ),
                fields: [PlaintextField(type: .text, name: "Env", value: "prod")],
                attachments: [PlaintextAttachment(id: "a1", fileName: "key.pem")]
            ),
            PlaintextCipher(
                type: .secureNote,
                name: "DNS Checklist",
                notes: "Check SPF, DKIM, and \"DMARC\"",
                secureNote: PlaintextSecureNote(type: .generic)
            ),
            PlaintextCipher(
                type: .card,
                name: "Ignored Card",
                card: PlaintextCard(number: "4111111111111111")
            ),
            PlaintextCipher(
                type: .login,
                name: "Trashed Login",
                login: PlaintextLogin(username: "old", password: "old"),
                deletedDate: Date()
            ),
        ]

        let exported = try TransferEngine.exportVault(
            ciphers: ciphers,
            folders: folders,
            format: .bitwardenCSV
        )
        #expect(exported.suggestedFileExtension == "csv")
        #expect(exported.isEncrypted == false)
        #expect(exported.excludedTrashCount == 1)
        #expect(exported.excludedAttachmentsCount == 1)

        let rawText = try #require(String(data: exported.data, encoding: .utf8))
        #expect(rawText.hasPrefix("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"))

        let reimported = try TransferEngine.importData(exported.data, format: .bitwardenCSV)
        #expect(reimported.folders.map(\.name) == ["Engineering"])
        #expect(reimported.ciphers.count == 2)
        #expect(reimported.ciphers[0].name == "CI Runner")
        #expect(reimported.ciphers[0].login?.password == "=SUM(1,2)!Secret")
        #expect(reimported.ciphers[0].login?.uris.map(\.uri) == ["https://ci.example.com", "https://build.example.com"])
        #expect(reimported.ciphers[0].fields == [PlaintextField(type: .text, name: "Env", value: "prod")])
        #expect(reimported.ciphers[1].type == .secureNote)
        #expect(reimported.ciphers[1].notes == #"Check SPF, DKIM, and "DMARC""#)

        // Formula injection protection mode prefixes spreadsheet triggers with apostrophe
        let protectedExport = try CSVTransfer.exportBitwardenCSV(
            ciphers: ciphers,
            folders: folders,
            protectFormulas: true
        )
        let protectedRows = try CSVTransfer.parseCSV(protectedExport.data)
        #expect(protectedRows[1][9] == "'=SUM(1,2)!Secret")
    }

    @Test("Apple Passwords CSV import maps Title, URL, Username, Password, Notes, OTPAuth")
    func applePasswordsCSVImport() throws {
        let csv = """
        Title,URL,Username,Password,Notes,OTPAuth
        iCloud Mail,https://www.icloud.com,user@icloud.com,Apple!Pass123,"Backup note\nSecond line",otpauth://totp/iCloud:user?secret=ABCDEF234567
        ,https://example.org/signin,nameless@example.org,Pass456,,
        """
        let result = try TransferEngine.importData(
            Data(csv.utf8),
            format: .applePasswordsCSV,
            destinationFolderID: "apple-folder"
        )

        #expect(result.folders.isEmpty)
        #expect(result.ciphers.count == 2)

        let first = result.ciphers[0]
        #expect(first.type == .login)
        #expect(first.name == "iCloud Mail")
        #expect(first.folderID == "apple-folder")
        #expect(first.notes == "Backup note\nSecond line")
        #expect(first.login?.uris == [PlaintextUri(uri: "https://www.icloud.com")])
        #expect(first.login?.username == "user@icloud.com")
        #expect(first.login?.password == "Apple!Pass123")
        #expect(first.login?.totp == "otpauth://totp/iCloud:user?secret=ABCDEF234567")

        let second = result.ciphers[1]
        #expect(second.name == "example.org")
        #expect(second.login?.totp == nil)
        #expect(second.notes == nil)
    }

    @Test("Browser CSV import supports Chromium and Firefox formats")
    func browserCSVImport() throws {
        let chromium = """
        name,url,username,password,note
        Example App,https://app.example.com/login,dev@example.com,"secret,pass","Chrome note"
        """
        let chromiumResult = try TransferEngine.importData(Data(chromium.utf8), format: .browserCSV)
        #expect(chromiumResult.ciphers.count == 1)
        #expect(chromiumResult.ciphers[0].name == "Example App")
        #expect(chromiumResult.ciphers[0].notes == "Chrome note")
        #expect(chromiumResult.ciphers[0].login?.password == "secret,pass")

        let firefox = """
        url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged
        https://mozilla.org/account,fox@example.com,FoxPass!99,,https://mozilla.org,{uuid-1},1700000000000,1700000001000,1700000002000
        chrome://FirefoxAccounts,sync@example.com,ignored,,chrome://FirefoxAccounts,{uuid-2},1700000000000,1700000001000,1700000002000
        """
        let firefoxResult = try TransferEngine.importData(Data(firefox.utf8), format: .browserCSV)
        #expect(firefoxResult.ciphers.count == 1)
        #expect(firefoxResult.skippedCount == 1)
        #expect(firefoxResult.ciphers[0].name == "mozilla.org")
        #expect(firefoxResult.ciphers[0].login?.username == "fox@example.com")
        #expect(firefoxResult.ciphers[0].login?.password == "FoxPass!99")
        #expect(firefoxResult.ciphers[0].login?.uris == [PlaintextUri(uri: "https://mozilla.org/account")])
    }

    @Test("Empty CSV returns emptyImport and wrong header returns invalidFormat")
    func csvEmptyAndInvalidHeader() {
        #expect(throws: TransferError.emptyImport) {
            _ = try TransferEngine.importData(Data(), format: .bitwardenCSV)
        }
        #expect(throws: TransferError.emptyImport) {
            _ = try TransferEngine.importData(
                Data("Title,URL,Username,Password,Notes,OTPAuth\n".utf8),
                format: .applePasswordsCSV
            )
        }
        do {
            _ = try TransferEngine.importData(Data("foo,bar\n1,2\n".utf8), format: .browserCSV)
            Issue.record("Expected TransferError.invalidFormat")
        } catch let error as TransferError {
            if case .invalidFormat = error {
                // expected
            } else {
                Issue.record("Unexpected error: \(error)")
            }
        } catch {
            Issue.record("Unexpected error: \(error)")
        }
    }

    @Test("CSV formula protection escapes CRLF- and LF-prefixed formulas")
    func csvFormulaProtectionEscapesCRLFPrefix() throws {
        let crlfCipher = PlaintextCipher(
            type: .login,
            name: "\r\n=CMD('calc')",
            notes: "\n+1+1",
            login: PlaintextLogin(username: "alice", password: "pw")
        )
        let exported = try CSVTransfer.exportBitwardenCSV(
            ciphers: [crlfCipher],
            folders: [],
            protectFormulas: true
        )
        let csv = try #require(String(data: exported.data, encoding: .utf8))
        #expect(csv.contains("\"'\r\n=CMD('calc')\""))
        #expect(csv.contains("\"'\n+1+1\""))
    }

    @Test("UTF-8 byte-stream CSV parser handles multibyte UTF-8, BOM, CRLF, escaped quotes, and rejects invalid UTF-8")
    func utf8ByteStreamCSVParserParityAndValidation() throws {
        // UTF-8 BOM + CRLF + CJK + emoji + escaped quotes + multiline quoted field + trailing empty cell
        var raw = Data([0xEF, 0xBB, 0xBF])
        raw.append(Data("title,notes,user,extra\r\n".utf8))
        raw.append(Data("\"密码管理 🔐\",\"Line 1 \"\"quoted\"\"\r\nLine 2 日本語\",alice,\r\n".utf8))
        raw.append(Data("\r\n".utf8)) // blank line skipped
        raw.append(Data("plain,café résumé,\"bob,jr\",end".utf8))

        let parsedFromData = try CSVTransfer.parseCSV(raw)
        let asString = try #require(String(data: raw, encoding: .utf8))
        let parsedFromString = try CSVTransfer.parseCSVString(asString)

        let expected: [[String]] = [
            ["title", "notes", "user", "extra"],
            ["密码管理 🔐", "Line 1 \"quoted\"\r\nLine 2 日本語", "alice", ""],
            ["plain", "café résumé", "bob,jr", "end"],
        ]
        #expect(parsedFromData == expected)
        #expect(parsedFromString == expected)

        // Invalid UTF-8 byte sequence must be rejected cleanly.
        let invalidUTF8 = Data([0x61, 0x2C, 0xFF, 0xFE, 0x0A])
        #expect(throws: TransferError.invalidFormat("CSV file is not valid UTF-8.")) {
            _ = try CSVTransfer.parseCSV(invalidUTF8)
        }

        // Unexpected character after closing quote must fail.
        #expect(throws: TransferError.invalidFormat("Unexpected character after closing quote in CSV.")) {
            _ = try CSVTransfer.parseCSVString("\"abc\"x,def\n")
        }

        // Unterminated quoted field must fail.
        #expect(throws: TransferError.invalidFormat("Unterminated quoted field in CSV.")) {
            _ = try CSVTransfer.parseCSVString("\"unterminated")
        }
    }

    @Test("CSV parser rejects rows exceeding 256 columns and payloads exceeding 51,024 rows immediately")
    func csvParserEnforcesColumnAndRowBounds() {
        // 257 columns in a single row -> rejected immediately.
        let tooManyColumns = Array(repeating: "a", count: 257).joined(separator: ",")
        do {
            _ = try CSVTransfer.parseCSVString(tooManyColumns)
            Issue.record("Expected invalidFormat for > 256 columns")
        } catch TransferError.invalidFormat(let message) {
            #expect(message.contains("256"))
        } catch {
            Issue.record("Unexpected error: \(error)")
        }

        // Exactly 256 columns is allowed.
        let maxColumns = Array(repeating: "a", count: 256).joined(separator: ",")
        let parsed256 = try? CSVTransfer.parseCSVString(maxColumns)
        #expect(parsed256?.count == 1)
        #expect(parsed256?.first?.count == 256)

        // 51,025 non-empty rows (> TransferLimits.maxItemCount + 1_024) -> rejected immediately.
        var tooManyRows = Data()
        tooManyRows.reserveCapacity(51_025 * 2)
        for _ in 0..<51_025 {
            tooManyRows.append(contentsOf: [0x61, 0x0A]) // "a\n"
        }
        do {
            _ = try CSVTransfer.parseCSV(tooManyRows)
            Issue.record("Expected invalidFormat for > 51,024 rows")
        } catch TransferError.invalidFormat(let message) {
            #expect(message.contains("51024"))
        } catch {
            Issue.record("Unexpected error: \(error)")
        }
    }

    @Test("CSV encode/parse round-trips combining marks immediately following comma or quote")
    func csvRoundTripsCombiningMarksAfterDelimiters() throws {
        let rows: [[String]] = [
            ["name", "password", "notes"],
            ["item", ",\u{0301}", "\"\u{0301}and,\u{0301}tail"],
            ["newline", "\n\u{0301}", "\r\u{0301}"],
        ]
        let encoded = CSVTransfer.encodeCSV(rows)
        let decoded = try CSVTransfer.parseCSV(encoded)
        #expect(decoded == rows)
    }
}
