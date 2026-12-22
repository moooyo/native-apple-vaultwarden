import Compression
import Foundation
import VaultBase

extension VaultEngine {
    // MARK: - Recent Servers

    public func recentServers() async -> [RecentServerRecord] {
        (try? await database.recentServers()) ?? []
    }

    @discardableResult
    public func recordRecentServer(url: String) async -> [RecentServerRecord] {
        (try? await database.recordRecentServer(url: url)) ?? []
    }

    // MARK: - Bitwarden Send CRUD

    @discardableResult
    public func createTextSend(_ draft: SendDraft) async throws -> SendSummary {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            let trimmedName = draft.name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedName.isEmpty else {
                throw VaultCoreError.invalidInput("Send name is required.")
            }
            var sanitized = draft
            sanitized.type = .text
            sanitized.name = trimmedName

            let prepared = try SendCrypto.encrypt(draft: sanitized, using: userKey)
            defer {
                prepared.sendKey.erase()
                prepared.symmetricKey.erase()
            }

            let client = try await apiClient(for: account)
            let created = try await client.createSend(prepared.request)
            try requireEpoch(expectedEpoch)

            try await database.upsertSend(created)
            lastLoadedDBRevision = (try? await database.localMutationRevision()) ?? lastLoadedDBRevision
            let summary = try SendCrypto.decrypt(created, serverBaseURL: account.serverURL, using: userKey)
            cachedSends.removeAll { $0.id == summary.id }
            cachedSends.insert(summary, at: 0)
            sortCachedSends()
            projectionRevision &+= 1
            emit(.vaultChanged)
            return summary
        }
    }

    @discardableResult
    public func createFileSend(_ draft: SendDraft, fileURL: URL) async throws -> SendSummary {
        let maxBytes = configuration.maximumAttachmentBytes
        do {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            let trimmedName = draft.name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedName.isEmpty else {
                throw VaultCoreError.invalidInput("Send name is required.")
            }

            let trimmedFileName = draft.fileName?.trimmingCharacters(in: .whitespacesAndNewlines)
            let rawFileName = (trimmedFileName?.isEmpty == false)
                ? trimmedFileName!
                : fileURL.lastPathComponent
            var sanitized = draft
            sanitized.type = .file
            sanitized.name = trimmedName
            sanitized.fileName = rawFileName

            // Stream encrypted Send payload directly into a single multipart temp file off the serial barrier.
            let boundary = BitwardenAPIClient.makeMultipartBoundary()
            let multipartURL = FileManager.default.temporaryDirectory
                .appendingPathComponent("openvault-send-up-\(UUID().uuidString.lowercased()).multipart")
            defer { try? FileManager.default.removeItem(at: multipartURL) }

            let sendKey = try SendCrypto.randomSendKey()
            defer { sendKey.erase() }
            let symKey = try SendCrypto.deriveSymmetricKey(from: sendKey)
            defer { symKey.erase() }

            let encryptedByteCount: Int = try await offloadBlocking {
                let didStartScope = fileURL.startAccessingSecurityScopedResource()
                defer { if didStartScope { fileURL.stopAccessingSecurityScopedResource() } }
                let input = try FileHandle(forReadingFrom: fileURL)
                defer { try? input.close() }
                guard FileManager.default.createFile(atPath: multipartURL.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
                    throw VaultCoreError.storage("Unable to create temporary upload file.")
                }
                let output = try FileHandle(forWritingTo: multipartURL)
                defer { try? output.close() }
                try output.write(contentsOf: BitwardenAPIClient.multipartHeader(boundary: boundary))
                let byteCount = try AttachmentFileCrypto.writeEncryptedFile(from: input, to: output, using: symKey, maximumBytes: maxBytes)
                try output.write(contentsOf: BitwardenAPIClient.multipartTrailer(boundary: boundary))
                return byteCount
            }
            try requireEpoch(expectedEpoch)

            let prepared = try SendCrypto.encrypt(
                draft: sanitized,
                existingSendKey: sendKey,
                fileLength: encryptedByteCount,
                using: userKey
            )
            defer {
                prepared.sendKey.erase()
                prepared.symmetricKey.erase()
            }

            let client = try await apiClient(for: account)
            let reservation = try await client.createFileSend(prepared.request)
            try requireEpoch(expectedEpoch)

            let fileID = reservation.sendResponse.file?.id ?? reservation.sendResponse.id
            try await client.uploadSendFile(
                sendID: reservation.sendResponse.id,
                fileID: fileID,
                fileURL: multipartURL,
                preformattedMultipartBoundary: boundary
            )
            try requireEpoch(expectedEpoch)

            return try await withSerialBarrier {
                let (commitAccount, commitKey, commitEpoch) = try requireUnlocked()
                guard commitEpoch == expectedEpoch else { throw VaultCoreError.locked }
                let created = reservation.sendResponse
                try await database.upsertSend(created)
                lastLoadedDBRevision = (try? await database.localMutationRevision()) ?? lastLoadedDBRevision
                let summary = try SendCrypto.decrypt(created, serverBaseURL: commitAccount.serverURL, using: commitKey)
                cachedSends.removeAll { $0.id == summary.id }
                cachedSends.insert(summary, at: 0)
                sortCachedSends()
                projectionRevision &+= 1
                emit(.vaultChanged)
                return summary
            }
        } catch {
            throw VaultCoreError.map(error, maximumAttachmentBytes: maxBytes)
        }
    }

    @discardableResult
    public func updateSend(id: String, draft: SendDraft) async throws -> SendSummary {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            let existingResponses = try await database.allSends()
            guard let existing = existingResponses.first(where: { $0.id == id }) else {
                throw VaultCoreError.itemNotFound
            }
            let sendKey = try SendCrypto.unwrapSendKey(from: existing.key, using: userKey)
            defer { sendKey.erase() }

            var sanitized = draft
            sanitized.name = draft.name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !sanitized.name.isEmpty else {
                throw VaultCoreError.invalidInput("Send name is required.")
            }
            let prepared = try SendCrypto.encrypt(draft: sanitized, existingSendKey: sendKey, using: userKey)
            defer {
                prepared.sendKey.erase()
                prepared.symmetricKey.erase()
            }

            let client = try await apiClient(for: account)
            let updated = try await client.updateSend(id: id, request: prepared.request)
            try requireEpoch(expectedEpoch)

            try await database.upsertSend(updated)
            lastLoadedDBRevision = (try? await database.localMutationRevision()) ?? lastLoadedDBRevision
            let summary = try SendCrypto.decrypt(updated, serverBaseURL: account.serverURL, using: userKey)
            cachedSends.removeAll { $0.id == id }
            cachedSends.append(summary)
            sortCachedSends()
            projectionRevision &+= 1
            emit(.vaultChanged)
            return summary
        }
    }

    @discardableResult
    public func removeSendPassword(id: String) async throws -> SendSummary {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            let client = try await apiClient(for: account)
            let updated = try await client.removeSendPassword(id: id)
            try requireEpoch(expectedEpoch)

            try await database.upsertSend(updated)
            lastLoadedDBRevision = (try? await database.localMutationRevision()) ?? lastLoadedDBRevision
            let summary = try SendCrypto.decrypt(updated, serverBaseURL: account.serverURL, using: userKey)
            cachedSends.removeAll { $0.id == id }
            cachedSends.append(summary)
            sortCachedSends()
            projectionRevision &+= 1
            emit(.vaultChanged)
            return summary
        }
    }

    public func deleteSend(id: String) async throws {
        try await withSerialBarrier {
            let (account, _, expectedEpoch) = try requireUnlocked()
            let client = try await apiClient(for: account)
            try await client.deleteSend(id: id)
            try requireEpoch(expectedEpoch)

            try await database.deleteSend(id: id)
            lastLoadedDBRevision = (try? await database.localMutationRevision()) ?? lastLoadedDBRevision
            cachedSends.removeAll { $0.id == id }
            projectionRevision &+= 1
            emit(.vaultChanged)
        }
    }

    // MARK: - Vault Import & Export

    public func importVault(
        from data: Data,
        source: VaultImportSource,
        targetFolder: ImportTargetFolder = .preserveOriginal
    ) async throws -> ImportOutcome {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            let existingFoldersSnapshot = cachedFolders
            let accountID = account.id
            let keyCopy = userKey.isolatedCopy()

            // Offload ZIP decompression, CSV/JSON/1PUX parsing, and bulk cipher encryption off
            // the VaultEngine actor and Swift cooperative thread pool.
            let preparedImport: (
                request: ImportCiphersRequest,
                importedCount: Int,
                createdFolderCount: Int
            ) = try await offloadBlocking {
                defer { keyCopy.erase() }

                let parseData: Data
                if source == .onePassword1PUX, Self.looksLikeZipArchive(data) {
                    parseData = try Self.extractOnePasswordExportData(fromZip: data)
                } else {
                    parseData = data
                }

                let parsed = try VaultImporter.parse(data: parseData, source: source)

                var folderRequests: [FolderRequest] = []
                var folderIndexByName: [String: Int] = [:]
                var fixedExistingFolderID: String?
                var fixedNewFolderIndex: Int?

                let existingFoldersByLower = Dictionary(
                    existingFoldersSnapshot.map { ($0.name.lowercased(), $0.id) },
                    uniquingKeysWith: { first, _ in first }
                )

                switch targetFolder {
                case .preserveOriginal:
                    for name in parsed.folderNames where existingFoldersByLower[name.lowercased()] == nil {
                        let key = name.lowercased()
                        if folderIndexByName[key] == nil {
                            folderIndexByName[key] = folderRequests.count
                            folderRequests.append(try VaultCrypto.encryptFolderName(name, using: keyCopy))
                        }
                    }
                case .existing(let id):
                    fixedExistingFolderID = id
                case .createNew(let name):
                    let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !trimmed.isEmpty {
                        fixedNewFolderIndex = 0
                        folderRequests.append(try VaultCrypto.encryptFolderName(trimmed, using: keyCopy))
                    }
                }

                var cipherRequests: [CipherRequest] = []
                var relationships: [ImportCiphersRequest.FolderRelationship] = []
                cipherRequests.reserveCapacity(parsed.items.count)

                for (idx, entry) in parsed.items.enumerated() {
                    var draft = entry.cipher
                    if let fixedExistingFolderID {
                        draft.folderID = fixedExistingFolderID
                    } else if let fixedNewFolderIndex {
                        draft.folderID = nil
                        relationships.append(.init(key: idx, value: fixedNewFolderIndex))
                    } else if let sourceFolder = entry.sourceFolderName?.trimmingCharacters(in: .whitespacesAndNewlines),
                              !sourceFolder.isEmpty {
                        if let existingID = existingFoldersByLower[sourceFolder.lowercased()] {
                            draft.folderID = existingID
                        } else if let newIdx = folderIndexByName[sourceFolder.lowercased()] {
                            draft.folderID = nil
                            relationships.append(.init(key: idx, value: newIdx))
                        }
                    }
                    var req = try VaultCrypto.encryptCipher(draft, using: keyCopy)
                    req.encryptedFor = accountID
                    cipherRequests.append(req)
                }

                return (
                    ImportCiphersRequest(
                        folders: folderRequests,
                        ciphers: cipherRequests,
                        folderRelationships: relationships
                    ),
                    parsed.items.count,
                    folderRequests.count
                )
            }
            try requireEpoch(expectedEpoch)

            let client = try await apiClient(for: account)
            try await client.importCiphers(preparedImport.request)
            try requireEpoch(expectedEpoch)

            // Refresh local state via full sync inline, capturing the server's current revision date
            // so the next periodic sync does not trigger a redundant full download.
            let revResp = try? await client.revisionDate()
            let postImportRevision: String? = revResp?.wireTimestamp?.rawValue
                ?? revResp?.rawMilliseconds.map(String.init)
                ?? revResp?.revisionDate.map(BitwardenJSON.formatISO8601Date)
                ?? account.lastRevisionDate
            let syncResp = try await client.sync(excludeDomains: false)
            try requireEpoch(expectedEpoch)
            _ = try await commitFullSyncResponse(
                syncResp,
                revision: postImportRevision,
                account: account,
                userKey: userKey,
                expectedEpoch: expectedEpoch
            )

            return ImportOutcome(importedCount: preparedImport.importedCount, createdFolderCount: preparedImport.createdFolderCount)
        }
    }

    public func exportVault(
        format: VaultExportFormat,
        masterPassword: String,
        filePassword: String? = nil
    ) async throws -> ExportArtifact {
        let verified = try await verifyMasterPassword(masterPassword)
        guard verified else { throw VaultCoreError.invalidCredentials }
        let (_, userKey, expectedEpoch) = try requireUnlocked()

        if format == .encryptedJSON {
            guard let fp = filePassword, !fp.isEmpty else {
                throw VaultCoreError.invalidInput("A file password is required for encrypted JSON export.")
            }
        }

        let rawCiphers = try await database.allCiphers()
        try requireEpoch(expectedEpoch)
        // Exclude trashed items per Bitwarden & handoff spec ("附件、Send 和回收站中的条目不会导出。").
        let exportable = rawCiphers.filter { $0.organizationId == nil && $0.deletedDate == nil }
        let folders = cachedFolders
        let keyCopy = userKey.isolatedCopy()
        let data: Data = try await offloadBlocking {
            defer { keyCopy.erase() }
            let decrypted: [PlaintextCipher] = try exportable.map { try VaultCrypto.decryptCipher($0, using: keyCopy) }
            switch format {
            case .json:
                return try VaultExporter.exportPlaintextJSON(folders: folders, items: decrypted)
            case .encryptedJSON:
                return try VaultExporter.exportPasswordEncryptedJSON(
                    folders: folders,
                    items: decrypted,
                    filePassword: filePassword ?? ""
                )
            case .csv:
                return VaultExporter.exportCSV(folders: folders, items: decrypted)
            }
        }
        try requireEpoch(expectedEpoch)

        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.dateFormat = "yyyyMMdd"
        let stamp = formatter.string(from: Date())
        let suffix = format == .encryptedJSON ? "encrypted-\(stamp).json" : "\(stamp).\(format.fileExtension)"
        return ExportArtifact(data: data, suggestedFilename: "openvault-export-\(suffix)")
    }

    // MARK: - Internal Helpers

    func sortCachedSends() {
        cachedSends.sort { lhs, rhs in
            if lhs.isExpired != rhs.isExpired { return !lhs.isExpired }
            return lhs.revisionDate > rhs.revisionDate
        }
    }

    // MARK: - Minimal Pure-Swift ZIP Reader for 1Password `.1pux` (`export.data`)

    private static let maximum1PUXExportBytes = 100 * 1024 * 1024

    package nonisolated static func looksLikeZipArchive(_ data: Data) -> Bool {
        let s = data.startIndex
        return data.count >= 4 && data[s] == 0x50 && data[s + 1] == 0x4B && data[s + 2] == 0x03 && data[s + 3] == 0x04
    }

    package nonisolated static func extractOnePasswordExportData(fromZip data: Data) throws -> Data {
        let base = data.startIndex
        func readUInt16(_ offset: Int) -> UInt16 {
            UInt16(data[base + offset]) | (UInt16(data[base + offset + 1]) << 8)
        }
        func readUInt32(_ offset: Int) -> UInt32 {
            UInt32(data[base + offset])
                | (UInt32(data[base + offset + 1]) << 8)
                | (UInt32(data[base + offset + 2]) << 16)
                | (UInt32(data[base + offset + 3]) << 24)
        }

        // Locate End of Central Directory (EOCD) signature 0x06054b50 from the tail.
        let minEOCD = max(0, data.count - 65_557)
        var eocdOffset: Int?
        if data.count >= 22 {
            for pos in stride(from: data.count - 22, through: minEOCD, by: -1) {
                if readUInt32(pos) == 0x06054B50 {
                    eocdOffset = pos
                    break
                }
            }
        }
        guard let eocd = eocdOffset else {
            throw VaultImportError.invalidFormat("Invalid 1PUX archive.")
        }

        let cdCount = Int(readUInt16(eocd + 10))
        var cdOffset = Int(readUInt32(eocd + 16))
        for _ in 0..<cdCount {
            guard cdOffset + 46 <= data.count, readUInt32(cdOffset) == 0x02014B50 else { break }
            let method = readUInt16(cdOffset + 10)
            let compSize = Int(readUInt32(cdOffset + 20))
            let uncompSize = Int(readUInt32(cdOffset + 24))
            let nameLen = Int(readUInt16(cdOffset + 28))
            let extraLen = Int(readUInt16(cdOffset + 30))
            let commentLen = Int(readUInt16(cdOffset + 32))
            let localOffset = Int(readUInt32(cdOffset + 42))
            let nameStart = cdOffset + 46
            guard nameStart + nameLen <= data.count else { break }
            let fileName = String(data: data[(base + nameStart)..<(base + nameStart + nameLen)], encoding: .utf8) ?? ""
            cdOffset = nameStart + nameLen + extraLen + commentLen

            guard fileName == "export.data" || fileName.hasSuffix("/export.data") else { continue }
            guard localOffset + 30 <= data.count, readUInt32(localOffset) == 0x04034B50 else {
                throw VaultImportError.invalidFormat("Corrupted 1PUX entry header.")
            }
            let localNameLen = Int(readUInt16(localOffset + 26))
            let localExtraLen = Int(readUInt16(localOffset + 28))
            let payloadStart = localOffset + 30 + localNameLen + localExtraLen
            guard payloadStart + compSize <= data.count else {
                throw VaultImportError.invalidFormat("Truncated 1PUX archive.")
            }
            let compressed = data[(base + payloadStart)..<(base + payloadStart + compSize)]
            if method == 0 {
                guard compressed.count <= Self.maximum1PUXExportBytes else {
                    throw VaultImportError.invalidFormat("1PUX export.data exceeds maximum supported size.")
                }
                return Data(compressed)
            } else if method == 8 {
                if uncompSize > Self.maximum1PUXExportBytes {
                    throw VaultImportError.invalidFormat("1PUX export.data exceeds maximum supported size.")
                }
                return try inflateRawDeflate(compressed, expectedSize: uncompSize > 0 ? uncompSize : nil)
            } else {
                throw VaultImportError.invalidFormat("Unsupported 1PUX compression method (\(method)).")
            }
        }
        throw VaultImportError.invalidFormat("Missing export.data inside 1PUX archive.")
    }

    private static func inflateRawDeflate(_ compressed: Data, expectedSize: Int?) throws -> Data {
        var stream = compression_stream(
            dst_ptr: UnsafeMutablePointer<UInt8>(bitPattern: 1)!,
            dst_size: 0,
            src_ptr: UnsafePointer<UInt8>(bitPattern: 1)!,
            src_size: 0,
            state: nil
        )
        guard compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK else {
            throw VaultImportError.invalidFormat("Unable to initialize 1PUX decompressor.")
        }
        defer { compression_stream_destroy(&stream) }

        let chunkSize = 64 * 1024
        var scratch = [UInt8](repeating: 0, count: chunkSize)
        var output = Data()
        if let expectedSize, expectedSize > 0 {
            output.reserveCapacity(min(expectedSize, 4 * 1024 * 1024))
        }

        return try compressed.withUnsafeBytes { srcRaw in
            guard let srcBase = srcRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                throw VaultImportError.invalidFormat("Empty 1PUX payload.")
            }
            stream.src_ptr = srcBase
            stream.src_size = srcRaw.count

            while true {
                let status: compression_status = scratch.withUnsafeMutableBufferPointer { dstBuf in
                    stream.dst_ptr = dstBuf.baseAddress!
                    stream.dst_size = chunkSize
                    let result = compression_stream_process(&stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                    let produced = chunkSize - stream.dst_size
                    if produced > 0 {
                        output.append(dstBuf.baseAddress!, count: produced)
                    }
                    return result
                }

                if output.count > Self.maximum1PUXExportBytes {
                    throw VaultImportError.invalidFormat("1PUX export.data exceeds maximum supported size.")
                }

                switch status {
                case COMPRESSION_STATUS_OK:
                    continue
                case COMPRESSION_STATUS_END:
                    guard !output.isEmpty else {
                        throw VaultImportError.invalidFormat("Unable to decompress 1PUX export.data.")
                    }
                    return output
                default:
                    throw VaultImportError.invalidFormat("Unable to decompress 1PUX export.data.")
                }
            }
        }
    }
}
