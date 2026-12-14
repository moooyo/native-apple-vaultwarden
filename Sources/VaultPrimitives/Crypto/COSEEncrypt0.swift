import CryptoKit
import Foundation

/// RFC 9052 / RFC 9053 COSE AEAD algorithm identifiers supported by Bitwarden `EncryptionType.coseEncrypt0_B64` (type `7`).
public enum COSEEncryptAlgorithm: Int, Sendable, Equatable, Hashable, CaseIterable {
    /// AES-128-GCM (16-byte key, 12-byte nonce, 16-byte authentication tag).
    case a128GCM = 1
    /// AES-256-GCM (32-byte key, 12-byte nonce, 16-byte authentication tag).
    case a256GCM = 3
    /// IETF ChaCha20-Poly1305 (32-byte key, 12-byte nonce, 16-byte authentication tag).
    case chacha20Poly1305 = 24
    /// XChaCha20-Poly1305 (`draft-irtf-cfrg-xchacha-03`, 32-byte key, 24-byte nonce, 16-byte tag;
    /// Bitwarden v2/v3 COSE private-use identifier `-65536`).
    case xchacha20Poly1305 = -65536

    public var keyByteCount: Int {
        switch self {
        case .a128GCM:
            return 16
        case .a256GCM, .chacha20Poly1305, .xchacha20Poly1305:
            return 32
        }
    }

    public var nonceByteCount: Int {
        switch self {
        case .a128GCM, .a256GCM, .chacha20Poly1305:
            return 12
        case .xchacha20Poly1305:
            return 24
        }
    }

    public var tagByteCount: Int { 16 }
}

/// Decoded header metadata from a `COSE_Encrypt0` envelope (RFC 9052 Section 5.2).
public struct COSEEncrypt0Header: Sendable, Equatable {
    public let algorithm: COSEEncryptAlgorithm
    public let iv: Data
    public let keyID: Data?
    public let protectedHeaders: [CBOR: CBOR]
    public let unprotectedHeaders: [CBOR: CBOR]
}

/// RFC 9052 `COSE_Encrypt0` authenticated encryption and decryption for Bitwarden `EncString`
/// type `7` (`7.<base64(CBOR(COSE_Encrypt0))>`).
///
/// Structure (RFC 9052 Section 5.2):
/// ```
/// COSE_Encrypt0_Tagged = #6.16([
///     protected   : bstr,        ; deterministic CBOR map (includes label 1: alg)
///     unprotected : map,         ; includes label 5: iv (and optional label 4: kid)
///     ciphertext  : bstr         ; AEAD ciphertext || 16-byte tag
/// ])
/// ```
///
/// Authenticated Additional Data (`Enc_structure`, RFC 9052 Section 5.3):
/// ```
/// Enc_structure = [ "Encrypt0", protected_bstr, external_aad_bstr ]
/// ```
public enum COSEEncrypt0 {
    /// CBOR semantic tag 16 (`COSE_Encrypt0`, RFC 9052 Table 1).
    public static let cborTag: UInt64 = 16

    // RFC 9052 Table 2 common header parameter labels.
    private static let headerAlg = CBOR.int(1)
    private static let headerCrit = CBOR.int(2)
    private static let headerKeyID = CBOR.int(4)
    private static let headerIV = CBOR.int(5)

    // MARK: - Encryption

    /// Encrypts `plaintext` into a Bitwarden type-7 `EncString` (`7.<base64>`) using `key`'s
    /// 32-byte encryption key material (for `.a256GCM`, `.chacha20Poly1305`, and `.xchacha20Poly1305`).
    /// For `.a128GCM`, callers MUST supply an explicit 16-byte key via `encrypt(_:usingRawKey:algorithm:)`.
    public static func encrypt(
        _ plaintext: Data,
        using key: SymmetricCryptoKey,
        algorithm: COSEEncryptAlgorithm = .a256GCM,
        keyID: Data? = nil,
        protectedHeaders: [CBOR: CBOR] = [:],
        externalAAD: Data = Data()
    ) throws -> EncString {
        var keyCopy = InlineArray<32, UInt8>(repeating: 0)
        defer {
            var span = keyCopy.mutableSpan
            SecureBytes.erase(&span)
        }
        try key.withLiveEncryptionSpan { span in
            guard span.count == 32 else {
                throw CryptoError.invalidKeyLength
            }
            for i in 0..<32 {
                keyCopy[i] = span[unchecked: i]
            }
        }
        return try keyCopy.span.withUnsafeBytes { raw in
            try encrypt(
                plaintext,
                usingRawKey: raw,
                algorithm: algorithm,
                keyID: keyID,
                protectedHeaders: protectedHeaders,
                externalAAD: externalAAD
            )
        }
    }

    /// Encrypts a UTF-8 string into a Bitwarden type-7 `EncString`, zeroing the temporary UTF-8 buffer.
    public static func encrypt(
        _ plaintext: String,
        using key: SymmetricCryptoKey,
        algorithm: COSEEncryptAlgorithm = .a256GCM,
        keyID: Data? = nil,
        protectedHeaders: [CBOR: CBOR] = [:],
        externalAAD: Data = Data()
    ) throws -> EncString {
        var utf8 = Data(plaintext.utf8)
        defer { utf8.withUnsafeMutableBytes(SecureBytes.erase) }
        return try encrypt(
            utf8,
            using: key,
            algorithm: algorithm,
            keyID: keyID,
            protectedHeaders: protectedHeaders,
            externalAAD: externalAAD
        )
    }

    /// Encrypts `plaintext` into a Bitwarden type-7 `EncString` using raw key bytes
    /// (at least `algorithm.keyByteCount` bytes: 16/32/64 accepted as appropriate).
    public static func encrypt(
        _ plaintext: Data,
        usingRawKey keyBytes: UnsafeRawBufferPointer,
        algorithm: COSEEncryptAlgorithm = .a256GCM,
        keyID: Data? = nil,
        protectedHeaders: [CBOR: CBOR] = [:],
        externalAAD: Data = Data()
    ) throws -> EncString {
        let symmetricKey = try extractSymmetricKey(from: keyBytes, for: algorithm)

        var protectedMap = protectedHeaders
        guard protectedMap[headerIV] == nil else {
            throw CryptoError.encryptionFailed
        }
        protectedMap[headerAlg] = .int(algorithm.rawValue)
        let protectedBytes = CBOR.map(protectedMap).encoded()

        let nonceData = try SecureRandom.bytes(algorithm.nonceByteCount)
        var unprotectedMap: [CBOR: CBOR] = [
            headerIV: .bytes(nonceData),
        ]
        if let keyID {
            guard protectedMap[headerKeyID] == nil else {
                throw CryptoError.encryptionFailed
            }
            unprotectedMap[headerKeyID] = .bytes(keyID)
        }

        let aad = makeEncStructureAAD(protectedBytes: protectedBytes, externalAAD: externalAAD)
        let sealedCiphertextAndTag = try sealAEAD(
            plaintext: plaintext,
            key: symmetricKey,
            nonce: nonceData,
            aad: aad,
            algorithm: algorithm
        )

        let coseEnvelope = CBOR.tagged(
            cborTag,
            .array([
                .bytes(protectedBytes),
                .map(unprotectedMap),
                .bytes(sealedCiphertextAndTag),
            ])
        )
        let encodedCBOR = coseEnvelope.encoded()
        return EncString(type: .coseEncrypt0_B64, iv: nil, ciphertext: encodedCBOR, mac: nil)
    }

    // MARK: - Decryption & Inspection

    /// Parses and validates the COSE header structure of a type-7 `EncString` without decrypting.
    public static func inspectHeader(_ encString: EncString) throws -> COSEEncrypt0Header {
        try parseEnvelope(encString).header
    }

    /// Decrypts a Bitwarden type-7 `EncString` using `key`.
    public static func decrypt(
        _ encString: EncString,
        using key: SymmetricCryptoKey,
        externalAAD: Data = Data()
    ) throws -> Data {
        var keyCopy = InlineArray<32, UInt8>(repeating: 0)
        defer {
            var span = keyCopy.mutableSpan
            SecureBytes.erase(&span)
        }
        try key.withLiveEncryptionSpan { span in
            guard span.count == 32 else {
                throw CryptoError.invalidKeyLength
            }
            for i in 0..<32 {
                keyCopy[i] = span[unchecked: i]
            }
        }
        return try keyCopy.span.withUnsafeBytes { raw in
            try decrypt(encString, usingRawKey: raw, externalAAD: externalAAD)
        }
    }

    /// Parses a CBOR `COSE_Key` map for a symmetric key (`kty = 4`, `k` label `-1`) as used
    /// in Bitwarden v2/v3 COSE key wrapping, returning the raw symmetric key bytes.
    /// Callers MUST erase the returned `Data` buffer with `SecureBytes.erase`.
    public static func unwrapSymmetricCOSEKey(_ cborBytes: Data) throws -> Data {
        let decoded: CBOR
        do {
            decoded = try CBOR.decode(cborBytes)
        } catch {
            throw CryptoError.invalidKeyLength
        }
        guard case .map(let map) = decoded,
              case .int(4) = map[.int(1)],
              case .bytes(let keyBytes) = map[.int(-1)],
              keyBytes.count == 16 || keyBytes.count == 32 || keyBytes.count == 64 else {
            throw CryptoError.invalidKeyLength
        }
        return keyBytes
    }

    /// Decrypts a Bitwarden type-7 `EncString` and decodes the plaintext as UTF-8.
    public static func decryptString(
        _ encString: EncString,
        using key: SymmetricCryptoKey,
        externalAAD: Data = Data()
    ) throws -> String {
        var data = try decrypt(encString, using: key, externalAAD: externalAAD)
        defer { data.withUnsafeMutableBytes(SecureBytes.erase) }
        guard let string = String(data: data, encoding: .utf8) else {
            throw CryptoError.decryptionFailed
        }
        return string
    }

    /// Decrypts a Bitwarden type-7 `EncString` using raw key bytes.
    public static func decrypt(
        _ encString: EncString,
        usingRawKey keyBytes: UnsafeRawBufferPointer,
        externalAAD: Data = Data()
    ) throws -> Data {
        let parsed = try parseEnvelope(encString)
        let symmetricKey = try extractSymmetricKey(from: keyBytes, for: parsed.header.algorithm)
        let aad = makeEncStructureAAD(
            protectedBytes: parsed.protectedBytes,
            externalAAD: externalAAD
        )
        return try openAEAD(
            ciphertextAndTag: parsed.ciphertextAndTag,
            key: symmetricKey,
            nonce: parsed.header.iv,
            aad: aad,
            algorithm: parsed.header.algorithm
        )
    }

    // MARK: - Internal COSE Parsing & CryptoKit AEAD

    private struct ParsedEnvelope {
        let header: COSEEncrypt0Header
        let protectedBytes: Data
        let ciphertextAndTag: Data
    }

    private static func parseEnvelope(_ encString: EncString) throws -> ParsedEnvelope {
        guard encString.type == .coseEncrypt0_B64,
              encString.iv == nil,
              encString.mac == nil,
              !encString.ciphertext.isEmpty else {
            throw CryptoError.invalidEncString
        }

        let decoded: CBOR
        do {
            decoded = try CBOR.decode(encString.ciphertext, strictCanonical: false)
        } catch {
            throw CryptoError.invalidEncString
        }

        let elements: [CBOR]
        switch decoded {
        case .tagged(cborTag, .array(let arr)):
            elements = arr
        case .array(let arr):
            elements = arr
        default:
            throw CryptoError.invalidEncString
        }

        guard elements.count == 3,
              case .bytes(let protectedBytes) = elements[0],
              case .map(let unprotectedMap) = elements[1],
              case .bytes(let ciphertextAndTag) = elements[2] else {
            throw CryptoError.invalidEncString
        }

        let protectedMap: [CBOR: CBOR]
        if protectedBytes.isEmpty {
            protectedMap = [:]
        } else {
            let decodedProtected: CBOR
            do {
                decodedProtected = try CBOR.decode(protectedBytes, strictCanonical: false)
            } catch {
                throw CryptoError.invalidEncString
            }
            guard case .map(let map) = decodedProtected else {
                throw CryptoError.invalidEncString
            }
            protectedMap = map
        }

        // RFC 9052 Section 3: header parameter labels MUST NOT appear in both protected and unprotected maps.
        for key in protectedMap.keys {
            if unprotectedMap[key] != nil {
                throw CryptoError.invalidEncString
            }
        }

        // RFC 9052 Section 3.1: fail closed on any unrecognized critical header parameters (`crit`, label 2).
        if protectedMap[headerCrit] != nil || unprotectedMap[headerCrit] != nil {
            throw CryptoError.unsupportedEncStringType(EncryptionType.coseEncrypt0_B64.rawValue)
        }

        // RFC 9052 Section 3.1: `alg` (label 1) MUST be cryptographically authenticated in the protected header.
        guard let rawAlg = protectedMap[headerAlg]?.intValue else {
            throw CryptoError.invalidEncString
        }
        guard let algorithm = COSEEncryptAlgorithm(rawValue: rawAlg) else {
            throw CryptoError.unsupportedEncStringType(EncryptionType.coseEncrypt0_B64.rawValue)
        }

        func lookup(_ label: CBOR) -> CBOR? {
            protectedMap[label] ?? unprotectedMap[label]
        }

        guard let iv = lookup(headerIV)?.bytesValue,
              iv.count == algorithm.nonceByteCount else {
            throw CryptoError.invalidEncString
        }

        let keyID: Data?
        if let rawKID = lookup(headerKeyID) {
            guard let kidBytes = rawKID.bytesValue else {
                throw CryptoError.invalidEncString
            }
            keyID = kidBytes
        } else {
            keyID = nil
        }

        guard ciphertextAndTag.count >= algorithm.tagByteCount else {
            throw CryptoError.invalidEncString
        }

        return ParsedEnvelope(
            header: COSEEncrypt0Header(
                algorithm: algorithm,
                iv: iv,
                keyID: keyID,
                protectedHeaders: protectedMap,
                unprotectedHeaders: unprotectedMap
            ),
            protectedBytes: protectedBytes,
            ciphertextAndTag: ciphertextAndTag
        )
    }

    private static func makeEncStructureAAD(protectedBytes: Data, externalAAD: Data) -> Data {
        CBOR.array([
            .text("Encrypt0"),
            .bytes(protectedBytes),
            .bytes(externalAAD),
        ]).encoded()
    }

    private static func extractSymmetricKey(
        from keyBytes: UnsafeRawBufferPointer,
        for algorithm: COSEEncryptAlgorithm
    ) throws -> SymmetricKey {
        let required = algorithm.keyByteCount
        switch algorithm {
        case .a128GCM:
            // Never silently truncate a 32-byte or 64-byte key down to 16 bytes across algorithms.
            guard keyBytes.count == 16 else {
                throw CryptoError.invalidKeyLength
            }
        case .a256GCM, .chacha20Poly1305, .xchacha20Poly1305:
            guard keyBytes.count == 32 || keyBytes.count == 64 else {
                throw CryptoError.invalidKeyLength
            }
        }
        return SymmetricKey(data: UnsafeRawBufferPointer(rebasing: keyBytes[..<required]))
    }

    /// Derives a 32-byte `HChaCha20` subkey per `draft-irtf-cfrg-xchacha-03` Section 2.2
    /// from a 32-byte key and 16-byte nonce prefix.
    package static func hchacha20(key: SymmetricKey, noncePrefix16: Data) throws -> SymmetricKey {
        guard noncePrefix16.count == 16 else {
            throw CryptoError.invalidEncString
        }

        @inline(__always)
        func loadLE32(_ ptr: UnsafeRawBufferPointer, offset: Int) -> UInt32 {
            UInt32(ptr[offset])
                | (UInt32(ptr[offset + 1]) << 8)
                | (UInt32(ptr[offset + 2]) << 16)
                | (UInt32(ptr[offset + 3]) << 24)
        }

        @inline(__always)
        func rotl32(_ x: UInt32, _ n: UInt32) -> UInt32 {
            (x << n) | (x >> (32 - n))
        }

        @inline(__always)
        func quarterRound(_ state: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            state[a] &+= state[b]; state[d] ^= state[a]; state[d] = rotl32(state[d], 16)
            state[c] &+= state[d]; state[b] ^= state[c]; state[b] = rotl32(state[b], 12)
            state[a] &+= state[b]; state[d] ^= state[a]; state[d] = rotl32(state[d], 8)
            state[c] &+= state[d]; state[b] ^= state[c]; state[b] = rotl32(state[b], 7)
        }

        var state = [UInt32](repeating: 0, count: 16)
        defer { state.withUnsafeMutableBytes(SecureBytes.erase) }

        state[0] = 0x6170_7865 // "expa"
        state[1] = 0x3320_646E // "nd 3"
        state[2] = 0x7962_2D32 // "2-by"
        state[3] = 0x6B20_6574 // "te k"

        try key.withUnsafeBytes { keyBuf in
            guard keyBuf.count == 32 else { throw CryptoError.invalidKeyLength }
            for i in 0..<8 {
                state[4 + i] = loadLE32(keyBuf, offset: i * 4)
            }
        }
        noncePrefix16.withUnsafeBytes { nonceBuf in
            for i in 0..<4 {
                state[12 + i] = loadLE32(nonceBuf, offset: i * 4)
            }
        }

        for _ in 0..<10 {
            quarterRound(&state, 0, 4, 8, 12)
            quarterRound(&state, 1, 5, 9, 13)
            quarterRound(&state, 2, 6, 10, 14)
            quarterRound(&state, 3, 7, 11, 15)

            quarterRound(&state, 0, 5, 10, 15)
            quarterRound(&state, 1, 6, 11, 12)
            quarterRound(&state, 2, 7, 8, 13)
            quarterRound(&state, 3, 4, 9, 14)
        }

        var out = [UInt8](repeating: 0, count: 32)
        defer { out.withUnsafeMutableBytes(SecureBytes.erase) }
        let outputWords = [state[0], state[1], state[2], state[3], state[12], state[13], state[14], state[15]]
        for (idx, word) in outputWords.enumerated() {
            let base = idx * 4
            out[base] = UInt8(truncatingIfNeeded: word)
            out[base + 1] = UInt8(truncatingIfNeeded: word >> 8)
            out[base + 2] = UInt8(truncatingIfNeeded: word >> 16)
            out[base + 3] = UInt8(truncatingIfNeeded: word >> 24)
        }
        return SymmetricKey(data: out)
    }

    private static func sealAEAD(
        plaintext: Data,
        key: SymmetricKey,
        nonce: Data,
        aad: Data,
        algorithm: COSEEncryptAlgorithm
    ) throws -> Data {
        switch algorithm {
        case .a128GCM, .a256GCM:
            do {
                let gcmNonce = try AES.GCM.Nonce(data: nonce)
                let box = try AES.GCM.seal(plaintext, using: key, nonce: gcmNonce, authenticating: aad)
                var combined = Data(capacity: box.ciphertext.count + box.tag.count)
                combined.append(box.ciphertext)
                combined.append(box.tag)
                return combined
            } catch {
                throw CryptoError.encryptionFailed
            }

        case .chacha20Poly1305:
            do {
                let chachaNonce = try ChaChaPoly.Nonce(data: nonce)
                let box = try ChaChaPoly.seal(plaintext, using: key, nonce: chachaNonce, authenticating: aad)
                var combined = Data(capacity: box.ciphertext.count + box.tag.count)
                combined.append(box.ciphertext)
                combined.append(box.tag)
                return combined
            } catch {
                throw CryptoError.encryptionFailed
            }

        case .xchacha20Poly1305:
            do {
                guard nonce.count == 24 else { throw CryptoError.invalidEncString }
                let subkey = try hchacha20(key: key, noncePrefix16: Data(nonce.prefix(16)))
                var ietfNonce = Data([0, 0, 0, 0])
                ietfNonce.append(contentsOf: nonce.suffix(8))
                let chachaNonce = try ChaChaPoly.Nonce(data: ietfNonce)
                let box = try ChaChaPoly.seal(plaintext, using: subkey, nonce: chachaNonce, authenticating: aad)
                var combined = Data(capacity: box.ciphertext.count + box.tag.count)
                combined.append(box.ciphertext)
                combined.append(box.tag)
                return combined
            } catch {
                throw CryptoError.encryptionFailed
            }
        }
    }

    private static func openAEAD(
        ciphertextAndTag: Data,
        key: SymmetricKey,
        nonce: Data,
        aad: Data,
        algorithm: COSEEncryptAlgorithm
    ) throws -> Data {
        let tagCount = algorithm.tagByteCount
        guard ciphertextAndTag.count >= tagCount else {
            throw CryptoError.invalidEncString
        }
        let splitIndex = ciphertextAndTag.endIndex - tagCount
        let ciphertext = ciphertextAndTag[ciphertextAndTag.startIndex..<splitIndex]
        let tag = ciphertextAndTag[splitIndex..<ciphertextAndTag.endIndex]

        switch algorithm {
        case .a128GCM, .a256GCM:
            do {
                let gcmNonce = try AES.GCM.Nonce(data: nonce)
                let box = try AES.GCM.SealedBox(nonce: gcmNonce, ciphertext: ciphertext, tag: tag)
                return try AES.GCM.open(box, using: key, authenticating: aad)
            } catch {
                throw CryptoError.decryptionFailed
            }

        case .chacha20Poly1305:
            do {
                let chachaNonce = try ChaChaPoly.Nonce(data: nonce)
                let box = try ChaChaPoly.SealedBox(nonce: chachaNonce, ciphertext: ciphertext, tag: tag)
                return try ChaChaPoly.open(box, using: key, authenticating: aad)
            } catch {
                throw CryptoError.decryptionFailed
            }

        case .xchacha20Poly1305:
            do {
                guard nonce.count == 24 else { throw CryptoError.invalidEncString }
                let subkey = try hchacha20(key: key, noncePrefix16: Data(nonce.prefix(16)))
                var ietfNonce = Data([0, 0, 0, 0])
                ietfNonce.append(contentsOf: nonce.suffix(8))
                let chachaNonce = try ChaChaPoly.Nonce(data: ietfNonce)
                let box = try ChaChaPoly.SealedBox(nonce: chachaNonce, ciphertext: ciphertext, tag: tag)
                return try ChaChaPoly.open(box, using: subkey, authenticating: aad)
            } catch {
                throw CryptoError.decryptionFailed
            }
        }
    }
}
