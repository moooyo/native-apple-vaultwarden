import Compression
import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("1Password 1PUX ZIP Transfer")
struct OnePasswordTransferTests {
    // MARK: - Synthetic ZIP Archive Builder

    private struct SyntheticZipEntry {
        let name: String
        let payload: Data
        let compressedPayload: Data
        let compressionMethod: UInt16
        let flags: UInt16
        let crc32: UInt32
        let declaredUncompressedSize: UInt32

        init(
            name: String,
            payload: Data,
            deflate: Bool,
            flags: UInt16 = 0,
            overrideCRC32: UInt32? = nil,
            overrideUncompressedSize: UInt32? = nil
        ) throws {
            self.name = name
            self.payload = payload
            self.flags = flags
            self.crc32 = overrideCRC32 ?? CRC32.checksum(payload)
            self.declaredUncompressedSize = overrideUncompressedSize ?? UInt32(payload.count)
            if deflate {
                self.compressionMethod = 8
                self.compressedPayload = try Self.rawDeflate(payload)
            } else {
                self.compressionMethod = 0
                self.compressedPayload = payload
            }
        }

        private static func rawDeflate(_ input: Data) throws -> Data {
            let streamPtr = UnsafeMutablePointer<compression_stream>.allocate(capacity: 1)
            defer { streamPtr.deallocate() }
            guard compression_stream_init(streamPtr, COMPRESSION_STREAM_ENCODE, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK else {
                throw TransferError.unsupportedArchive("Failed to initialize test deflate stream.")
            }
            defer { compression_stream_destroy(streamPtr) }

            let chunkSize = 64 * 1_024
            let dstBuffer = UnsafeMutablePointer<UInt8>.allocate(capacity: chunkSize)
            defer { dstBuffer.deallocate() }

            var output = Data()
            input.withUnsafeBytes { rawBuf in
                if let base = rawBuf.bindMemory(to: UInt8.self).baseAddress {
                    streamPtr.pointee.src_ptr = base
                    streamPtr.pointee.src_size = rawBuf.count
                } else {
                    streamPtr.pointee.src_ptr = UnsafePointer(dstBuffer)
                    streamPtr.pointee.src_size = 0
                }

                while true {
                    streamPtr.pointee.dst_ptr = dstBuffer
                    streamPtr.pointee.dst_size = chunkSize
                    let status = compression_stream_process(streamPtr, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                    let produced = chunkSize - streamPtr.pointee.dst_size
                    if produced > 0 {
                        output.append(dstBuffer, count: produced)
                    }
                    if status == COMPRESSION_STATUS_END || status == COMPRESSION_STATUS_ERROR {
                        break
                    }
                }
            }
            return output
        }
    }

    private static func buildZipArchive(entries: [SyntheticZipEntry]) -> Data {
        var archive = Data()
        var centralDirectory = Data()

        for entry in entries {
            let nameData = Data(entry.name.utf8)
            let localHeaderOffset = UInt32(archive.count)

            // Local File Header (30 bytes + name)
            appendUInt32LE(&archive, 0x0403_4B50)
            appendUInt16LE(&archive, 20) // version needed
            appendUInt16LE(&archive, entry.flags)
            appendUInt16LE(&archive, entry.compressionMethod)
            appendUInt16LE(&archive, 0) // mod time
            appendUInt16LE(&archive, 0) // mod date
            appendUInt32LE(&archive, entry.crc32)
            appendUInt32LE(&archive, UInt32(entry.compressedPayload.count))
            appendUInt32LE(&archive, entry.declaredUncompressedSize)
            appendUInt16LE(&archive, UInt16(nameData.count))
            appendUInt16LE(&archive, 0) // extra length
            archive.append(nameData)
            archive.append(entry.compressedPayload)

            // Central Directory Header (46 bytes + name)
            appendUInt32LE(&centralDirectory, 0x0201_4B50)
            appendUInt16LE(&centralDirectory, 20) // version made by
            appendUInt16LE(&centralDirectory, 20) // version needed
            appendUInt16LE(&centralDirectory, entry.flags)
            appendUInt16LE(&centralDirectory, entry.compressionMethod)
            appendUInt16LE(&centralDirectory, 0) // mod time
            appendUInt16LE(&centralDirectory, 0) // mod date
            appendUInt32LE(&centralDirectory, entry.crc32)
            appendUInt32LE(&centralDirectory, UInt32(entry.compressedPayload.count))
            appendUInt32LE(&centralDirectory, entry.declaredUncompressedSize)
            appendUInt16LE(&centralDirectory, UInt16(nameData.count))
            appendUInt16LE(&centralDirectory, 0) // extra length
            appendUInt16LE(&centralDirectory, 0) // comment length
            appendUInt16LE(&centralDirectory, 0) // disk number start
            appendUInt16LE(&centralDirectory, 0) // internal attrs
            appendUInt32LE(&centralDirectory, 0) // external attrs
            appendUInt32LE(&centralDirectory, localHeaderOffset)
            centralDirectory.append(nameData)
        }

        let cdOffset = UInt32(archive.count)
        let cdSize = UInt32(centralDirectory.count)
        archive.append(centralDirectory)

        // End of Central Directory Record (22 bytes)
        appendUInt32LE(&archive, 0x0605_4B50)
        appendUInt16LE(&archive, 0) // disk number
        appendUInt16LE(&archive, 0) // cd start disk
        appendUInt16LE(&archive, UInt16(entries.count))
        appendUInt16LE(&archive, UInt16(entries.count))
        appendUInt32LE(&archive, cdSize)
        appendUInt32LE(&archive, cdOffset)
        appendUInt16LE(&archive, 0) // comment length

        return archive
    }

    private static func appendUInt16LE(_ data: inout Data, _ value: UInt16) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
    }

    private static func appendUInt32LE(_ data: inout Data, _ value: UInt32) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 24) & 0xFF))
    }

    private static func sampleExportDataJSON() -> Data {
        let json = """
        {
          "accounts": [
            {
              "attrs": { "accountName": "Personal", "email": "alice@example.com", "uuid": "acc-1" },
              "vaults": [
                {
                  "attrs": { "uuid": "vault-personal", "name": "Personal" },
                  "items": [
                    {
                      "uuid": "item-login",
                      "favIndex": 1,
                      "createdAt": 1700000000,
                      "updatedAt": 1700001000,
                      "state": "active",
                      "categoryUuid": "001",
                      "overview": {
                        "title": "Example Cloud",
                        "url": "https://cloud.example.com",
                        "urls": [
                          { "label": "website", "url": "https://cloud.example.com" },
                          { "label": "console", "url": "https://console.example.com" }
                        ]
                      },
                      "details": {
                        "notesPlain": "Cloud console login",
                        "loginFields": [
                          { "value": "alice@example.com", "id": "username", "name": "username", "fieldType": "T", "designation": "username" },
                          { "value": "Cloud!Pass123", "id": "password", "name": "password", "fieldType": "P", "designation": "password" }
                        ],
                        "sections": [
                          {
                            "title": "Security",
                            "fields": [
                              { "title": "one-time password", "id": "TOTP_1", "value": { "totp": "otpauth://totp/Cloud:alice?secret=JBSWY3DPEHPK3PXP" } },
                              { "title": "Account PIN", "id": "pin", "value": { "concealed": "4321" } }
                            ]
                          }
                        ],
                        "passwordHistory": [
                          { "value": "OldCloudPass", "time": 1699999000 }
                        ]
                      }
                    },
                    {
                      "uuid": "item-note",
                      "favIndex": 0,
                      "createdAt": 1700000000,
                      "updatedAt": 1700001000,
                      "state": "active",
                      "categoryUuid": "003",
                      "overview": { "title": "Recovery Codes" },
                      "details": {
                        "notesPlain": "Code 1\\nCode 2",
                        "sections": [
                          {
                            "title": "Meta",
                            "fields": [
                              { "title": "Location", "id": "loc", "value": { "string": "Safe" } }
                            ]
                          }
                        ]
                      }
                    },
                    {
                      "uuid": "item-card",
                      "favIndex": 2,
                      "state": "active",
                      "categoryUuid": "002",
                      "overview": { "title": "Personal Mastercard" },
                      "details": {
                        "notesPlain": "Primary card",
                        "sections": [
                          {
                            "title": "Card Details",
                            "fields": [
                              { "title": "cardholder name", "id": "cardholder", "value": { "string": "Alice Smith" } },
                              { "title": "type", "id": "type", "value": { "creditCardType": "mc" } },
                              { "title": "number", "id": "ccnum", "value": { "creditCardNumber": "5555555555554444" } },
                              { "title": "verification number", "id": "cvv", "value": { "concealed": "999" } },
                              { "title": "expiry date", "id": "expiry", "value": { "monthYear": 202908 } }
                            ]
                          }
                        ]
                      }
                    },
                    {
                      "uuid": "item-archived",
                      "state": "archived",
                      "categoryUuid": "001",
                      "overview": { "title": "Old Archived Login" },
                      "details": {}
                    }
                  ]
                },
                {
                  "attrs": { "uuid": "vault-work", "name": "Work" },
                  "items": [
                    {
                      "uuid": "item-identity",
                      "state": "active",
                      "categoryUuid": "004",
                      "overview": { "title": "Alice Work ID" },
                      "details": {
                        "sections": [
                          {
                            "title": "Identification",
                            "fields": [
                              { "title": "first name", "id": "firstname", "value": { "string": "Alice" } },
                              { "title": "last name", "id": "lastname", "value": { "string": "Smith" } },
                              { "title": "company", "id": "company", "value": { "string": "Acme" } },
                              { "title": "email", "id": "email", "value": { "email": { "email_address": "alice@acme.test" } } },
                              { "title": "phone", "id": "defphone", "value": { "phone": "+1-555-0199" } },
                              {
                                "title": "address",
                                "id": "address",
                                "value": {
                                  "address": {
                                    "street": "456 Mission St",
                                    "city": "San Francisco",
                                    "state": "CA",
                                    "zip": "94105",
                                    "country": "US"
                                  }
                                }
                              }
                            ]
                          }
                        ]
                      }
                    },
                    {
                      "uuid": "item-ssh",
                      "state": "active",
                      "categoryUuid": "114",
                      "overview": { "title": "Deploy Ed25519" },
                      "details": {
                        "notesPlain": "CI deploy key",
                        "sections": [
                          {
                            "title": "",
                            "fields": [
                              {
                                "title": "private key",
                                "id": "private_key",
                                "value": {
                                  "sshKey": {
                                    "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\\nAAAAB3NzaC1lZDI1NTE5\\n-----END OPENSSH PRIVATE KEY-----",
                                    "metadata": {
                                      "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIWorkKey alice@acme",
                                      "fingerprint": "SHA256:abcdef0123456789"
                                    }
                                  }
                                }
                              }
                            ]
                          }
                        ]
                      }
                    }
                  ]
                }
              ]
            }
          ]
        }
        """
        return Data(json.utf8)
    }

    // MARK: - Tests

    @Test("IEEE 802.3 CRC32 matches canonical test vector")
    func crc32StandardVector() {
        #expect(CRC32.checksum(Data("123456789".utf8)) == 0xCBF4_3926)
        #expect(CRC32.checksum(Data()) == 0x0000_0000)
    }

    @Test("Imports stored and deflate-compressed .1pux archives across all 5 cipher types")
    func storedAndDeflateImport() throws {
        let exportJSON = Self.sampleExportDataJSON()
        let attributesJSON = Data(#"{"version":1,"description":"1Password Unencrypted Export"}"#.utf8)

        for useDeflate in [false, true] {
            let entries = [
                try SyntheticZipEntry(name: "export.attributes", payload: attributesJSON, deflate: useDeflate),
                try SyntheticZipEntry(name: "export.data", payload: exportJSON, deflate: useDeflate),
            ]
            let archive = Self.buildZipArchive(entries: entries)
            let result = try TransferEngine.importData(archive, format: .onePassword1PUX)

            #expect(result.folders == [
                PlaintextFolder(id: "vault-personal", name: "Personal"),
                PlaintextFolder(id: "vault-work", name: "Work"),
            ])
            #expect(result.skippedCount == 0)
            #expect(result.warnings.isEmpty)
            #expect(result.ciphers.count == 6)

            // 1. Login
            let login = result.ciphers[0]
            #expect(login.type == .login)
            #expect(login.name == "Example Cloud")
            #expect(login.folderID == "vault-personal")
            #expect(login.favorite == true)
            #expect(login.archivedDate == nil)
            #expect(login.notes == "Cloud console login")
            #expect(login.login?.username == "alice@example.com")
            #expect(login.login?.password == "Cloud!Pass123")
            #expect(login.login?.totp == "otpauth://totp/Cloud:alice?secret=JBSWY3DPEHPK3PXP")
            #expect(login.login?.uris.map(\.uri) == ["https://cloud.example.com", "https://console.example.com"])
            #expect(login.fields == [PlaintextField(type: .hidden, name: "Account PIN", value: "4321")])
            #expect(login.passwordHistory.count == 1)
            #expect(login.passwordHistory[0].password == "OldCloudPass")

            // 2. Secure Note
            let note = result.ciphers[1]
            #expect(note.type == .secureNote)
            #expect(note.name == "Recovery Codes")
            #expect(note.notes == "Code 1\nCode 2")
            #expect(note.fields == [PlaintextField(type: .text, name: "Location", value: "Safe")])

            // 3. Credit Card
            let card = result.ciphers[2]
            #expect(card.type == .card)
            #expect(card.favorite == true)
            #expect(card.card == PlaintextCard(
                cardholderName: "Alice Smith",
                brand: "Mastercard",
                number: "5555555555554444",
                expMonth: "8",
                expYear: "2029",
                code: "999"
            ))

            // 4. Archived Login (preserved with archivedDate instead of dropped)
            let archived = result.ciphers[3]
            #expect(archived.type == .login)
            #expect(archived.name == "Old Archived Login")
            #expect(archived.archivedDate != nil)

            // 5. Identity
            let identity = result.ciphers[4]
            #expect(identity.type == .identity)
            #expect(identity.folderID == "vault-work")
            #expect(identity.identity?.firstName == "Alice")
            #expect(identity.identity?.lastName == "Smith")
            #expect(identity.identity?.company == "Acme")
            #expect(identity.identity?.email == "alice@acme.test")
            #expect(identity.identity?.phone == "+1-555-0199")
            #expect(identity.identity?.address1 == "456 Mission St")
            #expect(identity.identity?.city == "San Francisco")
            #expect(identity.identity?.state == "CA")
            #expect(identity.identity?.postalCode == "94105")
            #expect(identity.identity?.country == "US")

            // 6. SSH Key
            let ssh = result.ciphers[5]
            #expect(ssh.type == .sshKey)
            #expect(ssh.folderID == "vault-work")
            #expect(ssh.sshKey?.isComplete == true)
            #expect(ssh.sshKey?.publicKey == "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIWorkKey alice@acme")
            #expect(ssh.sshKey?.keyFingerprint == "SHA256:abcdef0123456789")
        }
    }

    @Test("Rejects zip bombs exceeding 32 MB uncompressed limit (both honest and spoofed headers)")
    func zipBombRejection() throws {
        // 33 MB of zeros compresses to ~33 KB with deflate — tiny archive, huge expansion!
        let bombPayload = Data(count: TransferEngine.maxFileSizeBytes + 1_024 * 1_024)

        // Case 1: Honest Central Directory header declares 33 MB uncompressed size
        let honestBomb = Self.buildZipArchive(entries: [
            try SyntheticZipEntry(name: "export.data", payload: bombPayload, deflate: true),
        ])
        #expect(honestBomb.count < 512 * 1_024)
        #expect(throws: TransferError.fileTooLarge) {
            _ = try TransferEngine.importData(honestBomb, format: .onePassword1PUX)
        }

        // Case 2: Spoofed Central Directory header claims only 128 bytes uncompressed,
        // but the deflate stream actually expands past 32 MB.
        let spoofedBomb = Self.buildZipArchive(entries: [
            try SyntheticZipEntry(
                name: "export.data",
                payload: bombPayload,
                deflate: true,
                overrideUncompressedSize: 128
            ),
        ])
        #expect(spoofedBomb.count < 512 * 1_024)
        #expect(throws: TransferError.fileTooLarge) {
            _ = try TransferEngine.importData(spoofedBomb, format: .onePassword1PUX)
        }
    }

    @Test("Rejects corrupted CRC32 checksum, encrypted ZIP, and missing export.data")
    func corruptedCRCAndUnsupportedArchives() throws {
        let exportJSON = Self.sampleExportDataJSON()
        let realCRC = CRC32.checksum(exportJSON)

        // Bad CRC32
        let badCRCArchive = Self.buildZipArchive(entries: [
            try SyntheticZipEntry(
                name: "export.data",
                payload: exportJSON,
                deflate: true,
                overrideCRC32: realCRC ^ 0x0000_00FF
            ),
        ])
        do {
            _ = try TransferEngine.importData(badCRCArchive, format: .onePassword1PUX)
            Issue.record("Expected unsupportedArchive on CRC32 mismatch")
        } catch let error as TransferError {
            if case .unsupportedArchive(let detail) = error {
                #expect(detail.localizedCaseInsensitiveContains("CRC32"))
            } else {
                Issue.record("Unexpected TransferError: \(error)")
            }
        }

        // Encrypted ZIP entry flag (bit 0)
        let encryptedEntryArchive = Self.buildZipArchive(entries: [
            try SyntheticZipEntry(name: "export.data", payload: exportJSON, deflate: false, flags: 0x0001),
        ])
        do {
            _ = try TransferEngine.importData(encryptedEntryArchive, format: .onePassword1PUX)
            Issue.record("Expected unsupportedArchive for encrypted ZIP entry")
        } catch let error as TransferError {
            if case .unsupportedArchive = error {
                // expected
            } else {
                Issue.record("Unexpected TransferError: \(error)")
            }
        }

        // Missing export.data
        let missingExportArchive = Self.buildZipArchive(entries: [
            try SyntheticZipEntry(name: "other.txt", payload: Data("hello".utf8), deflate: false),
        ])
        do {
            _ = try TransferEngine.importData(missingExportArchive, format: .onePassword1PUX)
            Issue.record("Expected unsupportedArchive for missing export.data")
        } catch let error as TransferError {
            if case .unsupportedArchive = error {
                // expected
            } else {
                Issue.record("Unexpected TransferError: \(error)")
            }
        }
    }

    @Test("Skips incomplete SSH key inside 1PUX archive with warning instead of aborting import")
    func incompleteSSHKeyIn1PUX() throws {
        let json = """
        {
          "accounts": [
            {
              "vaults": [
                {
                  "attrs": { "uuid": "v1", "name": "Ops" },
                  "items": [
                    {
                      "uuid": "ssh-bad",
                      "state": "active",
                      "categoryUuid": "114",
                      "overview": { "title": "Broken 1P SSH Key" },
                      "details": {
                        "sections": [
                          {
                            "fields": [
                              {
                                "id": "private_key",
                                "value": {
                                  "sshKey": {
                                    "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----"
                                  }
                                }
                              }
                            ]
                          }
                        ]
                      }
                    }
                  ]
                }
              ]
            }
          ]
        }
        """
        let archive = Self.buildZipArchive(entries: [
            try SyntheticZipEntry(name: "export.data", payload: Data(json.utf8), deflate: true),
        ])

        let result = try TransferEngine.importData(archive, format: .onePassword1PUX)
        #expect(result.folders.count == 1)
        #expect(result.ciphers.isEmpty)
        #expect(result.skippedCount == 1)
        #expect(result.warnings.count == 1)
        #expect(result.warnings[0].contains("Broken 1P SSH Key"))
    }

    @Test("1PUX ZIP reader rejects duplicate export.data entries and enforces 10,000-entry Central Directory cap")
    func rejectsDuplicateExportDataAndExcessiveEntryCount() throws {
        // 1. Hardware-accelerated zlib CRC32 matches IEEE 802.3 standard vector ("123456789" -> 0xCBF43926).
        #expect(CRC32.checksum(Data("123456789".utf8)) == 0xCBF4_3926)
        #expect(CRC32.checksum(Data()) == 0)

        // 2. Duplicate export.data entries (including ./export.data alias) must be rejected.
        let validJSON = Data(#"{"accounts":[{"vaults":[]}]}"#.utf8)
        let dupArchive = Self.buildZipArchive(entries: [
            try SyntheticZipEntry(name: "export.data", payload: validJSON, deflate: true),
            try SyntheticZipEntry(name: "./export.data", payload: validJSON, deflate: false),
        ])
        do {
            _ = try OnePasswordTransfer.import1PUX(dupArchive)
            Issue.record("Expected unsupportedArchive error for duplicate export.data")
        } catch TransferError.unsupportedArchive(let detail) {
            #expect(detail.contains("duplicate"))
        }

        // 3. Central directory claiming > 10,000 entries must be rejected upfront.
        var excessiveEOCD = Data()
        Self.appendUInt32LE(&excessiveEOCD, 0x0605_4B50) // EOCD signature
        Self.appendUInt16LE(&excessiveEOCD, 0)           // disk number
        Self.appendUInt16LE(&excessiveEOCD, 0)           // CD start disk
        Self.appendUInt16LE(&excessiveEOCD, 10_001)      // entries on disk
        Self.appendUInt16LE(&excessiveEOCD, 10_001)      // total entries (> 10,000 cap)
        Self.appendUInt32LE(&excessiveEOCD, 0)           // CD size
        Self.appendUInt32LE(&excessiveEOCD, 0)           // CD offset
        Self.appendUInt16LE(&excessiveEOCD, 0)           // comment length

        do {
            _ = try OnePasswordTransfer.import1PUX(excessiveEOCD)
            Issue.record("Expected unsupportedArchive error for > 10,000 entries")
        } catch TransferError.unsupportedArchive(let detail) {
            #expect(detail.contains("maximum supported entry count"))
        }
    }

    @Test("1PUX ZIP reader rejects non-zero diskNumberStart16 and Local File Header compression mismatch")
    func rejectsNonZeroDiskNumberStartAndLFHCompressionMismatch() throws {
        let validJSON = Data(#"{"accounts":[{"vaults":[]}]}"#.utf8)
        let baseArchive = Self.buildZipArchive(entries: [
            try SyntheticZipEntry(name: "export.data", payload: validJSON, deflate: false),
        ])

        // 1. Mutate Central Directory `diskNumberStart16` (offset 34 inside CD header) to 1.
        let cdSig = Data([0x50, 0x4B, 0x01, 0x02])
        let cdRange = try #require(baseArchive.range(of: cdSig))
        var multiDiskArchive = baseArchive
        let diskOffset = multiDiskArchive.distance(from: multiDiskArchive.startIndex, to: cdRange.lowerBound) + 34
        multiDiskArchive[multiDiskArchive.index(multiDiskArchive.startIndex, offsetBy: diskOffset)] = 1
        multiDiskArchive[multiDiskArchive.index(multiDiskArchive.startIndex, offsetBy: diskOffset + 1)] = 0

        do {
            _ = try OnePasswordTransfer.import1PUX(multiDiskArchive)
            Issue.record("Expected unsupportedArchive for non-zero diskNumberStart16")
        } catch TransferError.unsupportedArchive(let detail) {
            #expect(detail.contains("Multi-disk"))
        }

        // 2. Mutate Local File Header `compressionMethod` (offset 8 from start) from 0 (stored) to 8 (deflate)
        // while leaving Central Directory compressionMethod as 0.
        var mismatchedArchive = baseArchive
        mismatchedArchive[mismatchedArchive.index(mismatchedArchive.startIndex, offsetBy: 8)] = 8
        mismatchedArchive[mismatchedArchive.index(mismatchedArchive.startIndex, offsetBy: 9)] = 0

        do {
            _ = try OnePasswordTransfer.import1PUX(mismatchedArchive)
            Issue.record("Expected unsupportedArchive for LFH/CD compression method mismatch")
        } catch TransferError.unsupportedArchive(let detail) {
            #expect(detail.contains("compression method"))
        }
    }
}
