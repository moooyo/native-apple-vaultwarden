import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives

@Suite("CoreRPCWireCodec Binary Plist Large Container & OVRP Header Tests")
struct Phase0XPCBinaryCodecTests {
    @Test("CoreRPCWireCodec encodes and decodes a 5,000-item VaultSnapshot cleanly via native binary plist")
    func largeVaultSnapshotRoundTrip() throws {
        let itemCount = 5_000
        let baseTimestamp: Double = 1_750_000_000

        let folders: [FolderSummary] = (0..<25).map { idx in
            FolderSummary(
                id: String(format: "folder-%02d", idx),
                accountID: "acct-phase0",
                name: "Folder \(idx)",
                itemCount: itemCount / 25,
                revisionDate: Date(timeIntervalSince1970: baseTimestamp + Double(idx))
            )
        }

        var summaries: [CipherSummary] = []
        summaries.reserveCapacity(itemCount)
        for idx in 0..<itemCount {
            let domain = "app-\(idx).example.org"
            summaries.append(
                CipherSummary(
                    id: String(format: "cipher-%04d", idx),
                    accountID: "acct-phase0",
                    type: .login,
                    name: "Vault Item \(idx)",
                    subtitle: "user-\(idx)@example.org",
                    folderID: folders[idx % folders.count].id,
                    organizationID: nil,
                    collectionIDs: [],
                    favorite: idx.isMultiple(of: 10),
                    reprompt: 0,
                    hasTOTP: idx.isMultiple(of: 3),
                    hasPasskey: idx.isMultiple(of: 7),
                    hasAttachments: idx.isMultiple(of: 19),
                    domains: [domain],
                    iconDomain: domain,
                    revisionDate: Date(timeIntervalSince1970: baseTimestamp + Double(idx)),
                    creationDate: Date(timeIntervalSince1970: baseTimestamp - Double(idx)),
                    deletedDate: nil,
                    archivedDate: nil,
                    hasPendingChanges: false,
                    pendingIssue: nil
                )
            )
        }

        let snapshot = VaultSnapshot(
            accountID: "acct-phase0",
            summaries: summaries,
            folders: folders,
            organizations: [],
            collections: [],
            pendingOutboxCount: 2,
            outboxIssuesCount: 0,
            archivedCount: 5,
            trashedCount: 1
        )

        let clock = ContinuousClock()
        var encoded = Data()
        var decoded: VaultSnapshot?
        let elapsed = try clock.measure {
            encoded = try CoreRPCWireCodec.encodePayload(snapshot)
            decoded = try CoreRPCWireCodec.decodePayload(
                VaultSnapshot.self,
                from: encoded,
                maximumBytes: CoreRPCWireCodec.maximumResponseBytes
            )
        }

        #expect(!encoded.isEmpty)
        #expect(String(decoding: encoded.prefix(6), as: UTF8.self) == "bplist")
        #expect(decoded == snapshot)
        #expect(decoded?.summaries.count == itemCount)
        #expect(decoded?.summaries.first?.id == "cipher-0000")
        #expect(decoded?.summaries[2_500].id == "cipher-2500")
        #expect(decoded?.summaries.last?.id == "cipher-4999")
        #expect(elapsed < .seconds(10))
    }

    @Test("CoreRPCWireCodec encodes and decodes a 5,000-entry keyed dictionary quickly")
    func largeKeyedDictionaryRoundTrip() throws {
        let entryCount = 5_000
        var largeMap: [String: String] = [:]
        largeMap.reserveCapacity(entryCount)
        for idx in 0..<entryCount {
            largeMap[String(format: "key-%04d", idx)] = "value-\(idx)"
        }

        let clock = ContinuousClock()
        var encoded = Data()
        var decoded: [String: String] = [:]
        let elapsed = try clock.measure {
            encoded = try CoreRPCWireCodec.encodePayload(largeMap)
            decoded = try CoreRPCWireCodec.decodePayload([String: String].self, from: encoded)
        }

        #expect(String(decoding: encoded.prefix(6), as: UTF8.self) == "bplist")
        #expect(decoded == largeMap)
        #expect(decoded.count == entryCount)
        #expect(elapsed < .seconds(10))
    }

    @Test("CoreRPCWireCodec enforces 4 MiB frame cap before decoding")
    func enforcesFourMiBPreDecodeCap() throws {
        let oversized = Data(repeating: 0x41, count: CoreRPCWireCodec.maximumFrameBytes + 1)

        #expect(
            throws: CoreRPCWireError.frameTooLarge(
                actualBytes: oversized.count,
                maxBytes: CoreRPCWireCodec.maximumFrameBytes
            )
        ) {
            _ = try CoreRPCWireCodec.inspectRawHeader(oversized)
        }

        #expect(
            throws: CoreRPCWireError.frameTooLarge(
                actualBytes: oversized.count,
                maxBytes: CoreRPCWireCodec.maximumFrameBytes
            )
        ) {
            _ = try CoreRPCWireCodec.decodePayload(Data.self, from: oversized)
        }

        let largePayload = Data(repeating: 0x5A, count: CoreRPCWireCodec.maximumFrameBytes)
        do {
            _ = try CoreRPCWireCodec.encodeRequestFrame(
                largePayload,
                opcode: 1,
                schemaVersion: CoreUIServiceMethodDescriptor.schemaVersion,
                schemaDigest: CoreUIServiceMethodDescriptor.schemaDigest
            )
            Issue.record("Expected frameTooLarge when encoding >4 MiB request frame")
        } catch CoreRPCWireError.frameTooLarge(_, let maxBytes) {
            #expect(maxBytes <= CoreRPCWireCodec.maximumFrameBytes)
        }
    }

    @Test("OVRP header inspection runs in O(1) without decoding plist payload")
    func ovrpHeaderInspectionWithoutPayloadDecode() throws {
        let bioMeta = try #require(
            CoreUIServiceMethodDescriptor.all.first(where: { $0.name == "unlockWithBiometrics" })
        )
        let bioID = UUID()

        // Build a valid OVRP request frame with biometric UUID, then corrupt the plist payload
        // to prove inspectHeader reads only the fixed binary header and never touches the payload.
        var frame = try CoreRPCWireCodec.encodeRequestFrame(
            CoreUIServiceRequest.unlockWithBiometrics(
                accountID: "acct-1",
                reason: "Unlock",
                externalizedContext: nil
            ),
            opcode: bioMeta.opcode,
            schemaVersion: CoreUIServiceMethodDescriptor.schemaVersion,
            schemaDigest: CoreUIServiceMethodDescriptor.schemaDigest,
            biometricRequestID: bioID
        )
        #expect(Array(frame.prefix(4)) == CoreRPCWireCodec.magic)

        let rawHeader = try CoreRPCWireCodec.inspectRawHeader(frame)
        #expect(rawHeader.payloadOffset == CoreRPCWireCodec.baseHeaderSize + CoreRPCWireCodec.biometricUUIDSize)
        #expect(rawHeader.biometricRequestID == bioID)
        #expect(rawHeader.opcode == bioMeta.opcode)

        // Overwrite every payload byte with garbage; O(1) header inspection must still succeed!
        for idx in rawHeader.payloadOffset..<frame.count {
            frame[idx] = 0xFF
        }
        let inspection = try CoreUIServiceMethodDescriptor.inspectHeader(frame)
        #expect(inspection.metadata == bioMeta)
        #expect(inspection.schemaVersion == CoreUIServiceMethodDescriptor.schemaVersion)
        #expect(inspection.schemaDigest == CoreUIServiceMethodDescriptor.schemaDigest)
        #expect(inspection.biometricRequestID == bioID)

        // Frame without biometric UUID has 17-byte header and nil biometricRequestID.
        let accountsMeta = try #require(
            CoreUIServiceMethodDescriptor.all.first(where: { $0.name == "accounts" })
        )
        let accountsFrame = try CoreRPCWireCodec.encodeRequestFrame(
            CoreUIServiceRequest.accounts,
            opcode: accountsMeta.opcode,
            schemaVersion: CoreUIServiceMethodDescriptor.schemaVersion,
            schemaDigest: CoreUIServiceMethodDescriptor.schemaDigest,
            biometricRequestID: nil
        )
        let accountsHeader = try CoreRPCWireCodec.inspectRawHeader(accountsFrame)
        #expect(accountsHeader.payloadOffset == CoreRPCWireCodec.baseHeaderSize)
        #expect(accountsHeader.biometricRequestID == nil)
        let accountsInspection = try CoreUIServiceMethodDescriptor.inspectHeader(accountsFrame)
        #expect(accountsInspection.metadata == accountsMeta)
        #expect(accountsInspection.biometricRequestID == nil)

        // Mismatched schemaDigest fails closed with .schemaMismatch.
        let wrongDigestFrame = try CoreRPCWireCodec.encodeRequestFrame(
            CoreUIServiceRequest.accounts,
            opcode: accountsMeta.opcode,
            schemaVersion: CoreUIServiceMethodDescriptor.schemaVersion,
            schemaDigest: CoreUIServiceMethodDescriptor.schemaDigest ^ 0x1,
            biometricRequestID: nil
        )
        #expect(
            throws: CoreRPCWireError.schemaMismatch(
                expectedVersion: CoreUIServiceMethodDescriptor.schemaVersion,
                actualVersion: CoreUIServiceMethodDescriptor.schemaVersion,
                expectedDigest: CoreUIServiceMethodDescriptor.schemaDigest,
                actualDigest: CoreUIServiceMethodDescriptor.schemaDigest ^ 0x1
            )
        ) {
            _ = try CoreUIServiceMethodDescriptor.inspectHeader(wrongDigestFrame)
        }
    }
}
