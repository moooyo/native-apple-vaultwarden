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
            do {
                let (account, userKey, expectedEpoch) = try requireUnlocked()
                let trimmedName = draft.name.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmedName.isEmpty else {
                    throw VaultCoreError.invalidInput("Send name is required.")
                }
                var sanitized = draft
                sanitized.type = .text
                sanitized.name = trimmedName

                let request = try await Self.encryptSendOffloaded(draft: sanitized, using: userKey)
                try requireEpoch(expectedEpoch)

                let client = try await apiClient(for: account)
                let created = try await client.createSend(request)
                try requireEpoch(expectedEpoch)

                let dbRev = try await database.upsertSend(created)
                try requireEpoch(expectedEpoch)
                lastLoadedDBRevision = dbRev
                let summary = try SendCrypto.decrypt(created, serverBaseURL: account.serverURL, using: userKey)
                cachedSends.removeAll { $0.id == summary.id }
                cachedSends.insert(summary, at: 0)
                sortCachedSends()
                projectionRevision &+= 1
                emit(.vaultChanged)
                return summary
            } catch {
                throw VaultCoreError.map(error, maximumAttachmentBytes: configuration.maximumAttachmentBytes)
            }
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

            let sendKey = try SendCrypto.randomSendKey()
            defer { sendKey.erase() }
            let symKey = try SendCrypto.deriveSymmetricKey(from: sendKey)
            defer { symKey.erase() }

            let staged = try await Self.stageEncryptedMultipartUpload(
                from: fileURL,
                using: symKey,
                maximumBytes: maxBytes,
                prefix: "openvault-send-up"
            )
            defer { try? FileManager.default.removeItem(at: staged.multipartURL) }
            try requireEpoch(expectedEpoch)

            let request = try await Self.encryptSendOffloaded(
                draft: sanitized,
                existingSendKey: sendKey,
                fileLength: staged.encryptedByteCount,
                using: userKey
            )
            try requireEpoch(expectedEpoch)

            let client = try await apiClient(for: account)
            let reservation = try await client.createFileSend(request)
            try requireEpoch(expectedEpoch)

            let fileID = reservation.sendResponse.file?.id ?? reservation.sendResponse.id
            try await client.uploadSendFile(
                sendID: reservation.sendResponse.id,
                fileID: fileID,
                fileURL: staged.multipartURL,
                preformattedMultipartBoundary: staged.boundary
            )
            try requireEpoch(expectedEpoch)

            return try await withSerialBarrier {
                let (commitAccount, commitKey, commitEpoch) = try requireUnlocked()
                guard commitEpoch == expectedEpoch else { throw VaultCoreError.locked }
                let created = reservation.sendResponse
                let dbRev = try await database.upsertSend(created)
                try requireEpoch(commitEpoch)
                lastLoadedDBRevision = dbRev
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
            do {
                let (account, userKey, expectedEpoch) = try requireUnlocked()
                let existingResponses = try await database.allSends()
                try requireEpoch(expectedEpoch)
                guard let existing = existingResponses.first(where: { $0.id == id }) else {
                    throw VaultCoreError.itemNotFound
                }
                let sendKey = try SendCrypto.unwrapSendKey(from: existing.key, using: userKey)
                defer { sendKey.erase() }

                var sanitized = draft
                sanitized.type = existing.type
                sanitized.name = draft.name.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !sanitized.name.isEmpty else {
                    throw VaultCoreError.invalidInput("Send name is required.")
                }

                let preserveExistingFileMetadata = existing.type == .file
                    && (sanitized.fileName?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
                if preserveExistingFileMetadata, let encFileName = existing.file?.fileName {
                    let symKey = try SendCrypto.deriveSymmetricKey(from: sendKey)
                    defer { symKey.erase() }
                    if let decryptedFileName = try? SymmetricCrypto.decryptString(encFileName, using: symKey),
                       !decryptedFileName.isEmpty {
                        sanitized.fileName = decryptedFileName
                    }
                }
                let existingFileLength = existing.type == .file ? existing.file?.size.flatMap(Int.init) : nil

                var request = try await Self.encryptSendOffloaded(
                    draft: sanitized,
                    existingSendKey: sendKey,
                    fileLength: existingFileLength,
                    using: userKey
                )
                try requireEpoch(expectedEpoch)
                if preserveExistingFileMetadata, let existingFile = existing.file {
                    request.file = existingFile
                }

                let client = try await apiClient(for: account)
                let updated = try await client.updateSend(id: id, request: request)
                try requireEpoch(expectedEpoch)

                let dbRev = try await database.upsertSend(updated)
                try requireEpoch(expectedEpoch)
                lastLoadedDBRevision = dbRev
                let summary = try SendCrypto.decrypt(updated, serverBaseURL: account.serverURL, using: userKey)
                cachedSends.removeAll { $0.id == id }
                cachedSends.append(summary)
                sortCachedSends()
                projectionRevision &+= 1
                emit(.vaultChanged)
                return summary
            } catch {
                throw VaultCoreError.map(error, maximumAttachmentBytes: configuration.maximumAttachmentBytes)
            }
        }
    }

    @discardableResult
    public func removeSendPassword(id: String) async throws -> SendSummary {
        try await withSerialBarrier {
            do {
                let (account, userKey, expectedEpoch) = try requireUnlocked()
                let client = try await apiClient(for: account)
                let updated = try await client.removeSendPassword(id: id)
                try requireEpoch(expectedEpoch)

                let dbRev = try await database.upsertSend(updated)
                try requireEpoch(expectedEpoch)
                lastLoadedDBRevision = dbRev
                let summary = try SendCrypto.decrypt(updated, serverBaseURL: account.serverURL, using: userKey)
                cachedSends.removeAll { $0.id == id }
                cachedSends.append(summary)
                sortCachedSends()
                projectionRevision &+= 1
                emit(.vaultChanged)
                return summary
            } catch {
                throw VaultCoreError.map(error, maximumAttachmentBytes: configuration.maximumAttachmentBytes)
            }
        }
    }

    public func deleteSend(id: String) async throws {
        try await withSerialBarrier {
            do {
                let (account, _, expectedEpoch) = try requireUnlocked()
                let client = try await apiClient(for: account)
                try await client.deleteSend(id: id)
                try requireEpoch(expectedEpoch)

                let dbRev = try await database.deleteSend(id: id)
                try requireEpoch(expectedEpoch)
                lastLoadedDBRevision = dbRev
                cachedSends.removeAll { $0.id == id }
                projectionRevision &+= 1
                emit(.vaultChanged)
            } catch {
                throw VaultCoreError.map(error, maximumAttachmentBytes: configuration.maximumAttachmentBytes)
            }
        }
    }

    private static func encryptSendOffloaded(
        draft: SendDraft,
        existingSendKey: SecretBox? = nil,
        fileLength: Int? = nil,
        using userKey: SymmetricCryptoKey
    ) async throws -> SendRequest {
        let keyCopy = userKey.isolatedCopy()
        let sendKeyCopy = existingSendKey?.isolatedCopy()
        do {
            return try await offloadBlocking {
                defer {
                    keyCopy.erase()
                    sendKeyCopy?.erase()
                }
                let prepared = try SendCrypto.encrypt(
                    draft: draft,
                    existingSendKey: sendKeyCopy,
                    fileLength: fileLength,
                    using: keyCopy
                )
                defer {
                    prepared.sendKey.erase()
                    prepared.symmetricKey.erase()
                }
                return prepared.request
            }
        } catch {
            keyCopy.erase()
            sendKeyCopy?.erase()
            throw error
        }
    }

    // MARK: - Vault Import & Export

    public func importVault(
        from data: Data,
        source: VaultImportSource,
        targetFolder: ImportTargetFolder = .preserveOriginal
    ) async throws -> ImportOutcome {
        try await withSerialBarrier {
            do {
                let (account, userKey, expectedEpoch) = try requireUnlocked()
                if case .createNew(let name) = targetFolder,
                   name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    throw VaultCoreError.invalidInput("Folder name cannot be empty.")
                }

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
                        guard !trimmed.isEmpty else {
                            throw VaultCoreError.invalidInput("Folder name cannot be empty.")
                        }
                        fixedNewFolderIndex = 0
                        folderRequests.append(try VaultCrypto.encryptFolderName(trimmed, using: keyCopy))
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
            } catch {
                throw VaultCoreError.map(error, maximumAttachmentBytes: configuration.maximumAttachmentBytes)
            }
        }
    }

    public func exportVault(
        format: VaultExportFormat,
        masterPassword: String,
        filePassword: String? = nil
    ) async throws -> ExportArtifact {
        // Validate filePassword before running the expensive master-password KDF.
        if format == .encryptedJSON {
            guard let fp = filePassword, !fp.isEmpty else {
                throw VaultCoreError.invalidInput("A file password is required for encrypted JSON export.")
            }
        }

        let verified = try await verifyMasterPassword(masterPassword)
        guard verified else { throw VaultCoreError.invalidCredentials }

        // Read ciphers and folders consistently under the serial barrier.
        let (exportable, folders, expectedEpoch, keyCopy): ([CipherResponse], [FolderSummary], UInt64, SymmetricCryptoKey) =
            try await withSerialBarrier {
                let (_, userKey, currentEpoch) = try requireUnlocked()
                let rawCiphers = try await database.allCiphers()
                try requireEpoch(currentEpoch)
                // Exclude trashed items per Bitwarden spec (attachments, Sends, and Trash are excluded).
                let items = rawCiphers.filter { $0.organizationId == nil && $0.deletedDate == nil }
                return (items, cachedFolders, currentEpoch, userKey.isolatedCopy())
            }

        let data: Data
        do {
            data = try await offloadBlocking {
                defer { keyCopy.erase() }
                var decrypted: [PlaintextCipher] = []
                decrypted.reserveCapacity(exportable.count)
                for cipher in exportable {
                    do {
                        decrypted.append(try VaultCrypto.decryptCipher(cipher, using: keyCopy))
                    } catch CryptoError.keyErased {
                        throw CryptoError.keyErased
                    } catch {
                        // Skip a single unreadable cipher rather than aborting the entire vault export.
                        continue
                    }
                }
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
        } catch {
            keyCopy.erase()
            throw VaultCoreError.map(error, maximumAttachmentBytes: configuration.maximumAttachmentBytes)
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
    private static let zipBombRatioThresholdBytes = 1 * 1024 * 1024
    private static let maximumCompressionRatio = 1000

    private static let crc32Table: [UInt32] = (0..<256).map { i in
        var c = UInt32(i)
        for _ in 0..<8 {
            c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1)
        }
        return c
    }

    package nonisolated static func ieeeCRC32(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in data {
            let idx = Int((crc ^ UInt32(byte)) & 0xFF)
            crc = crc32Table[idx] ^ (crc >> 8)
        }
        return crc ^ 0xFFFF_FFFF
    }

    package nonisolated static func looksLikeZipArchive(_ data: Data) -> Bool {
        let s = data.startIndex
        return data.count >= 4 && data[s] == 0x50 && data[s + 1] == 0x4B && data[s + 2] == 0x03 && data[s + 3] == 0x04
    }

    private struct ZipEntryCandidate {
        let fileName: String
        let method: UInt16
        let crc32: UInt32
        let compSize: Int
        let uncompSize: Int
        let localOffset: Int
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

        // Locate End of Central Directory (EOCD) signature 0x06054b50 with exact comment length validation.
        let minEOCD = max(0, data.count - 65_557)
        var eocdOffset: Int?
        if data.count >= 22 {
            for pos in stride(from: data.count - 22, through: minEOCD, by: -1) {
                if readUInt32(pos) == 0x06054B50 {
                    let commentLen = Int(readUInt16(pos + 20))
                    if pos + 22 + commentLen == data.count {
                        eocdOffset = pos
                        break
                    }
                }
            }
        }
        guard let eocd = eocdOffset else {
            throw VaultImportError.invalidFormat("Invalid 1PUX archive.")
        }

        let cdCount = Int(readUInt16(eocd + 10))
        let cdSize = Int(readUInt32(eocd + 12))
        var cdOffset = Int(readUInt32(eocd + 16))
        guard cdOffset >= 0, cdSize >= 0, cdOffset + cdSize <= eocd else {
            throw VaultImportError.invalidFormat("Invalid 1PUX central directory.")
        }

        // Prefer exact root `export.data`; only fall back to a single top-level wrapper `<dir>/export.data`
        // (rejecting `..` traversal, leading `/`, `\`, and deeply nested attachments shadowing root).
        var rootCandidate: ZipEntryCandidate?
        var topLevelDirCandidate: ZipEntryCandidate?

        for _ in 0..<cdCount {
            guard cdOffset + 46 <= eocd, readUInt32(cdOffset) == 0x02014B50 else { break }
            let method = readUInt16(cdOffset + 10)
            let entryCRC = readUInt32(cdOffset + 16)
            let compSize = Int(readUInt32(cdOffset + 20))
            let uncompSize = Int(readUInt32(cdOffset + 24))
            let nameLen = Int(readUInt16(cdOffset + 28))
            let extraLen = Int(readUInt16(cdOffset + 30))
            let commentLen = Int(readUInt16(cdOffset + 32))
            let localOffset = Int(readUInt32(cdOffset + 42))
            let nameStart = cdOffset + 46
            guard nameStart + nameLen <= eocd else { break }
            let fileName = String(data: data[(base + nameStart)..<(base + nameStart + nameLen)], encoding: .utf8) ?? ""
            cdOffset = nameStart + nameLen + extraLen + commentLen

            // Reject traversal or unsafe path characters.
            if fileName.hasPrefix("/") || fileName.contains("\\") || fileName.split(separator: "/").contains("..") {
                continue
            }
            if fileName == "export.data" {
                rootCandidate = ZipEntryCandidate(
                    fileName: fileName,
                    method: method,
                    crc32: entryCRC,
                    compSize: compSize,
                    uncompSize: uncompSize,
                    localOffset: localOffset
                )
                break
            } else if topLevelDirCandidate == nil, fileName.hasSuffix("/export.data") {
                let parts = fileName.split(separator: "/", omittingEmptySubsequences: false)
                if parts.count == 2 && !parts[0].isEmpty && parts[0] != "." {
                    topLevelDirCandidate = ZipEntryCandidate(
                        fileName: fileName,
                        method: method,
                        crc32: entryCRC,
                        compSize: compSize,
                        uncompSize: uncompSize,
                        localOffset: localOffset
                    )
                }
            }
        }

        guard let entry = rootCandidate ?? topLevelDirCandidate else {
            throw VaultImportError.invalidFormat("Missing export.data inside 1PUX archive.")
        }

        guard entry.localOffset >= 0,
              entry.localOffset + 30 <= eocd,
              readUInt32(entry.localOffset) == 0x04034B50 else {
            throw VaultImportError.invalidFormat("Corrupted 1PUX entry header.")
        }
        let localNameLen = Int(readUInt16(entry.localOffset + 26))
        let localExtraLen = Int(readUInt16(entry.localOffset + 28))
        let payloadStart = entry.localOffset + 30 + localNameLen + localExtraLen
        guard entry.compSize >= 0, payloadStart + entry.compSize <= eocd else {
            throw VaultImportError.invalidFormat("Truncated 1PUX archive.")
        }
        let compressed = data[(base + payloadStart)..<(base + payloadStart + entry.compSize)]

        let extracted: Data
        if entry.method == 0 {
            guard compressed.count <= Self.maximum1PUXExportBytes else {
                throw VaultImportError.invalidFormat("1PUX export.data exceeds maximum supported size.")
            }
            extracted = Data(compressed)
        } else if entry.method == 8 {
            if entry.uncompSize > Self.maximum1PUXExportBytes {
                throw VaultImportError.invalidFormat("1PUX export.data exceeds maximum supported size.")
            }
            extracted = try inflateRawDeflate(compressed, expectedSize: entry.uncompSize > 0 ? entry.uncompSize : nil)
        } else {
            throw VaultImportError.invalidFormat("Unsupported 1PUX compression method (\(entry.method)).")
        }

        if entry.uncompSize > 0, extracted.count != entry.uncompSize {
            throw VaultImportError.invalidFormat("1PUX export.data size mismatch.")
        }
        if entry.crc32 != 0, Self.ieeeCRC32(extracted) != entry.crc32 {
            throw VaultImportError.invalidFormat("1PUX export.data CRC-32 checksum mismatch.")
        }
        return extracted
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

        let compressedByteCount = max(1, compressed.count)

        return try compressed.withUnsafeBytes { srcRaw in
            guard let srcBase = srcRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                throw VaultImportError.invalidFormat("Empty 1PUX payload.")
            }
            stream.src_ptr = srcBase
            stream.src_size = srcRaw.count

            while true {
                let prevSrcSize = stream.src_size
                var produced = 0
                let status: compression_status = scratch.withUnsafeMutableBufferPointer { dstBuf in
                    stream.dst_ptr = dstBuf.baseAddress!
                    stream.dst_size = chunkSize
                    let result = compression_stream_process(&stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                    produced = chunkSize - stream.dst_size
                    if produced > 0 {
                        output.append(dstBuf.baseAddress!, count: produced)
                    }
                    return result
                }

                if output.count > Self.maximum1PUXExportBytes {
                    throw VaultImportError.invalidFormat("1PUX export.data exceeds maximum supported size.")
                }
                // Compression-ratio guard against zip bombs once output exceeds 1 MiB.
                if output.count > Self.zipBombRatioThresholdBytes {
                    let (ratioCap, overflow) = compressedByteCount.multipliedReportingOverflow(by: Self.maximumCompressionRatio)
                    let effectiveCap = overflow ? Self.maximum1PUXExportBytes : max(Self.zipBombRatioThresholdBytes, ratioCap)
                    if output.count > effectiveCap {
                        throw VaultImportError.invalidFormat("1PUX archive exceeded maximum allowed compression ratio.")
                    }
                }

                switch status {
                case COMPRESSION_STATUS_OK:
                    // Forward-progress guard against malformed streams that consume zero input and emit zero output.
                    if produced == 0 && stream.src_size == prevSrcSize {
                        throw VaultImportError.invalidFormat("Unable to decompress 1PUX export.data.")
                    }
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
