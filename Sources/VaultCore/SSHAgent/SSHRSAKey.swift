import Foundation
import Security
import VaultPrimitives

/// Minimal unsigned arbitrary-precision integer used solely for RSA algebraic CRT validation.
/// Limbs are stored in little-endian base-2^32 order with no trailing zero limbs.
struct BigUInt: Equatable, Comparable {
    private var limbs: [UInt32]

    static let zero = BigUInt(limbs: [])
    static let one = BigUInt(limbs: [1])

    private init(limbs: [UInt32]) {
        self.limbs = limbs
        normalize()
    }

    init(_ value: UInt32) {
        self.limbs = value == 0 ? [] : [value]
    }

    init(bigEndianBytes bytes: UnsafeRawBufferPointer) {
        var start = 0
        while start < bytes.count, bytes[start] == 0 {
            start += 1
        }
        let byteCount = bytes.count - start
        if byteCount == 0 {
            self.limbs = []
            return
        }
        let limbCount = (byteCount + 3) / 4
        var result = [UInt32](repeating: 0, count: limbCount)
        var limbIdx = 0
        var idx = bytes.count
        while idx > start {
            var limb: UInt32 = 0
            let chunkStart = max(start, idx - 4)
            for pos in chunkStart..<idx {
                limb = (limb << 8) | UInt32(bytes[pos])
            }
            result[limbIdx] = limb
            limbIdx += 1
            idx = chunkStart
        }
        self.limbs = result
        normalize()
    }

    init(bigEndianData data: Data) {
        self = data.withUnsafeBytes { BigUInt(bigEndianBytes: $0) }
    }

    var isZero: Bool { limbs.isEmpty }
    var isOne: Bool { limbs.count == 1 && limbs[0] == 1 }
    var isOdd: Bool { (limbs.first ?? 0) & 1 == 1 }

    var bitCount: Int {
        guard let top = limbs.last else { return 0 }
        return (limbs.count - 1) * 32 + (32 - top.leadingZeroBitCount)
    }

    func bigEndianBytes() -> [UInt8] {
        guard !limbs.isEmpty else { return [] }
        var out: [UInt8] = []
        out.reserveCapacity(limbs.count * 4)
        for i in stride(from: limbs.count - 1, through: 0, by: -1) {
            let limb = limbs[i]
            let b0 = UInt8((limb >> 24) & 0xFF)
            let b1 = UInt8((limb >> 16) & 0xFF)
            let b2 = UInt8((limb >> 8) & 0xFF)
            let b3 = UInt8(limb & 0xFF)
            if out.isEmpty {
                for b in [b0, b1, b2, b3] {
                    if !out.isEmpty || b != 0 {
                        out.append(b)
                    }
                }
            } else {
                out.append(b0)
                out.append(b1)
                out.append(b2)
                out.append(b3)
            }
        }
        return out
    }

    mutating func erase() {
        limbs.withUnsafeMutableBytes(SecureBytes.erase)
        limbs.removeAll(keepingCapacity: false)
    }

    private mutating func normalize() {
        while limbs.last == 0 {
            limbs.removeLast()
        }
    }

    private func bit(at index: Int) -> Bool {
        let limbIndex = index / 32
        guard limbIndex < limbs.count else { return false }
        let bitOffset = index % 32
        return ((limbs[limbIndex] >> bitOffset) & 1) != 0
    }

    private mutating func shiftLeftByOne(inserting lowBit: Bool) {
        var carry: UInt32 = lowBit ? 1 : 0
        for i in 0..<limbs.count {
            let nextCarry = limbs[i] >> 31
            limbs[i] = (limbs[i] << 1) | carry
            carry = nextCarry
        }
        if carry != 0 {
            limbs.append(carry)
        }
    }

    static func < (lhs: BigUInt, rhs: BigUInt) -> Bool {
        if lhs.limbs.count != rhs.limbs.count {
            return lhs.limbs.count < rhs.limbs.count
        }
        for i in stride(from: lhs.limbs.count - 1, through: 0, by: -1) {
            if lhs.limbs[i] != rhs.limbs[i] {
                return lhs.limbs[i] < rhs.limbs[i]
            }
        }
        return false
    }

    static func - (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        precondition(lhs >= rhs, "BigUInt subtraction underflow")
        var result = lhs.limbs
        var borrow: Int64 = 0
        for i in 0..<result.count {
            let rhsLimb = i < rhs.limbs.count ? Int64(rhs.limbs[i]) : 0
            var diff = Int64(result[i]) - rhsLimb - borrow
            if diff < 0 {
                diff += (Int64(1) << 32)
                borrow = 1
            } else {
                borrow = 0
            }
            result[i] = UInt32(truncatingIfNeeded: diff)
        }
        return BigUInt(limbs: result)
    }

    static func * (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        if lhs.isZero || rhs.isZero { return .zero }
        var result = [UInt32](repeating: 0, count: lhs.limbs.count + rhs.limbs.count)
        for i in 0..<lhs.limbs.count {
            let a = UInt64(lhs.limbs[i])
            var carry: UInt64 = 0
            for j in 0..<rhs.limbs.count {
                let prod = a * UInt64(rhs.limbs[j]) + UInt64(result[i + j]) + carry
                result[i + j] = UInt32(truncatingIfNeeded: prod)
                carry = prod >> 32
            }
            result[i + rhs.limbs.count] = UInt32(truncatingIfNeeded: UInt64(result[i + rhs.limbs.count]) + carry)
        }
        return BigUInt(limbs: result)
    }

    static func modulo(_ dividend: BigUInt, by divisor: BigUInt) -> BigUInt {
        precondition(!divisor.isZero, "Division by zero")
        if dividend < divisor {
            return dividend
        }
        var remainder = BigUInt.zero
        for bitIdx in stride(from: dividend.bitCount - 1, through: 0, by: -1) {
            remainder.shiftLeftByOne(inserting: dividend.bit(at: bitIdx))
            if remainder >= divisor {
                var next = remainder - divisor
                remainder.erase()
                remainder = next
                next.erase()
            }
        }
        return remainder
    }
}

/// Validated RSA SSH signing key backed by `SecretBox` (PKCS#1 DER private key)
/// and Apple Security framework `SecKey` with algebraic CRT validation and post-sign self-verification.
struct SSHRSAKey: ~Copyable, Sendable {
    static let minimumBitLength = 1024
    static let maximumBitLength = 8192

    let publicKeyBlob: Data
    let modulusBitLength: Int
    private let pkcs1PublicKey: Data
    private var pkcs1PrivateKey: SecretBox

    private init(
        publicKeyBlob: Data,
        modulusBitLength: Int,
        pkcs1PublicKey: Data,
        pkcs1PrivateKey: consuming SecretBox
    ) {
        self.publicKeyBlob = publicKeyBlob
        self.modulusBitLength = modulusBitLength
        self.pkcs1PublicKey = pkcs1PublicKey
        self.pkcs1PrivateKey = pkcs1PrivateKey
    }

    mutating func erase() {
        pkcs1PrivateKey.erase()
    }

    /// Validates RSA public parameters `(e, n)` and returns `n`'s bit length.
    @discardableResult
    static func validatePublicComponents(e: Data, n: Data) throws -> Int {
        let bigN = BigUInt(bigEndianData: n)
        let bigE = BigUInt(bigEndianData: e)
        return try validatePublicBigUInts(e: bigE, n: bigN)
    }

    private static func validatePublicBigUInts(e: BigUInt, n: BigUInt) throws -> Int {
        let bits = n.bitCount
        guard bits >= minimumBitLength, bits <= maximumBitLength else {
            throw SSHAgentError.rsaKeySizeOutOfRange(bits)
        }
        guard n.isOdd else {
            throw SSHAgentError.invalidPublicKey
        }
        guard e >= BigUInt(3), e.isOdd, e < n else {
            throw SSHAgentError.invalidPublicKey
        }
        return bits
    }

    /// Validates RSA private key parameters using full algebraic CRT checks:
    /// - `1024 <= bitLength(n) <= 8192`, `e >= 3` odd, `e < n`
    /// - `p * q == n`
    /// - `(dp * e) mod (p - 1) == 1` (and `dp == d mod (p - 1)`)
    /// - `(dq * e) mod (q - 1) == 1` (and `dq == d mod (q - 1)`)
    /// - `(iqmp * q) mod p == 1`
    /// Then encodes the validated PKCS#1 private key into a `SecretBox` and confirms
    /// `SecKey` accepts the key material.
    static func fromComponents(
        n nBytes: UnsafeRawBufferPointer,
        e eBytes: UnsafeRawBufferPointer,
        d dBytes: UnsafeRawBufferPointer,
        p pBytes: UnsafeRawBufferPointer,
        q qBytes: UnsafeRawBufferPointer,
        dp dpBytes: UnsafeRawBufferPointer?,
        dq dqBytes: UnsafeRawBufferPointer?,
        iqmp iqmpBytes: UnsafeRawBufferPointer
    ) throws -> SSHRSAKey {
        var n = BigUInt(bigEndianBytes: nBytes)
        var e = BigUInt(bigEndianBytes: eBytes)
        var d = BigUInt(bigEndianBytes: dBytes)
        var p = BigUInt(bigEndianBytes: pBytes)
        var q = BigUInt(bigEndianBytes: qBytes)
        var iqmp = BigUInt(bigEndianBytes: iqmpBytes)
        var suppliedDP = dpBytes.map { BigUInt(bigEndianBytes: $0) }
        var suppliedDQ = dqBytes.map { BigUInt(bigEndianBytes: $0) }
        var pMinus1 = BigUInt.zero
        var qMinus1 = BigUInt.zero
        var pq = BigUInt.zero
        var dp = BigUInt.zero
        var dq = BigUInt.zero
        var dpE = BigUInt.zero
        var dqE = BigUInt.zero
        var dpCheck = BigUInt.zero
        var dqCheck = BigUInt.zero
        var iqmpQ = BigUInt.zero
        var iqmpCheck = BigUInt.zero

        defer {
            n.erase()
            e.erase()
            d.erase()
            p.erase()
            q.erase()
            iqmp.erase()
            suppliedDP?.erase()
            suppliedDQ?.erase()
            pMinus1.erase()
            qMinus1.erase()
            pq.erase()
            dp.erase()
            dq.erase()
            dpE.erase()
            dqE.erase()
            dpCheck.erase()
            dqCheck.erase()
            iqmpQ.erase()
            iqmpCheck.erase()
        }

        let modulusBits = try validatePublicBigUInts(e: e, n: n)

        guard p > .one, q > .one, p.isOdd, q.isOdd, p != q else {
            throw SSHAgentError.invalidRSAKeyParameters
        }
        guard d > .one, d < n else {
            throw SSHAgentError.invalidRSAKeyParameters
        }

        // 1. p * q == n
        pq = p * q
        guard pq == n else {
            throw SSHAgentError.invalidRSAKeyParameters
        }

        // 2. dp == d mod (p - 1) and (dp * e) mod (p - 1) == 1
        pMinus1 = p - .one
        dp = BigUInt.modulo(d, by: pMinus1)
        if let suppliedDP, suppliedDP != dp {
            throw SSHAgentError.invalidRSAKeyParameters
        }
        dpE = dp * e
        dpCheck = BigUInt.modulo(dpE, by: pMinus1)
        guard dpCheck.isOne else {
            throw SSHAgentError.invalidRSAKeyParameters
        }

        // 3. dq == d mod (q - 1) and (dq * e) mod (q - 1) == 1
        qMinus1 = q - .one
        dq = BigUInt.modulo(d, by: qMinus1)
        if let suppliedDQ, suppliedDQ != dq {
            throw SSHAgentError.invalidRSAKeyParameters
        }
        dqE = dq * e
        dqCheck = BigUInt.modulo(dqE, by: qMinus1)
        guard dqCheck.isOne else {
            throw SSHAgentError.invalidRSAKeyParameters
        }

        // 4. (iqmp * q) mod p == 1
        guard !iqmp.isZero, iqmp < p else {
            throw SSHAgentError.invalidRSAKeyParameters
        }
        iqmpQ = iqmp * q
        iqmpCheck = BigUInt.modulo(iqmpQ, by: p)
        guard iqmpCheck.isOne else {
            throw SSHAgentError.invalidRSAKeyParameters
        }

        var nArr = n.bigEndianBytes()
        var eArr = e.bigEndianBytes()
        var dArr = d.bigEndianBytes()
        var pArr = p.bigEndianBytes()
        var qArr = q.bigEndianBytes()
        var dpArr = dp.bigEndianBytes()
        var dqArr = dq.bigEndianBytes()
        var iqmpArr = iqmp.bigEndianBytes()
        defer {
            nArr.withUnsafeMutableBytes(SecureBytes.erase)
            eArr.withUnsafeMutableBytes(SecureBytes.erase)
            dArr.withUnsafeMutableBytes(SecureBytes.erase)
            pArr.withUnsafeMutableBytes(SecureBytes.erase)
            qArr.withUnsafeMutableBytes(SecureBytes.erase)
            dpArr.withUnsafeMutableBytes(SecureBytes.erase)
            dqArr.withUnsafeMutableBytes(SecureBytes.erase)
            iqmpArr.withUnsafeMutableBytes(SecureBytes.erase)
        }

        let pkcs1Private = encodePKCS1PrivateKeyIntoSecretBox(
            n: nArr, e: eArr, d: dArr, p: pArr, q: qArr, dp: dpArr, dq: dqArr, iqmp: iqmpArr
        )
        let nData = Data(nArr)
        let eData = Data(eArr)
        let pkcs1Public = encodePKCS1PublicKey(n: nData, e: eData)
        let publicKeyBlob = try SSHKeyEncoding.encodeRSAPublicKey(e: eData, n: nData)

        let key = SSHRSAKey(
            publicKeyBlob: publicKeyBlob,
            modulusBitLength: modulusBits,
            pkcs1PublicKey: pkcs1Public,
            pkcs1PrivateKey: pkcs1Private
        )
        // Confirm Security.SecKey accepts both private and public key representations.
        try key.validateSecKeyConstruction()
        return key
    }

    /// Signs `data` with RSASSA-PKCS1-v1_5 using SHA-512 or SHA-256 according to OpenSSH flags,
    /// rejecting legacy SHA-1 (`flags == 0`) and preferring `rsa-sha2-512` when both bits are set.
    /// Performs immediate post-sign self-verification before returning the wire signature blob.
    borrowing func sign(data: Data, flags: UInt32) throws -> Data {
        let (secAlgorithm, wireAlgorithm) = try resolveSigningAlgorithm(flags: flags)
        let expectedBlockSize = (modulusBitLength + 7) / 8

        let rawSignature: Data = try pkcs1PrivateKey.withUnsafeBytes { keyBytes in
            guard let basePtr = keyBytes.baseAddress?.assumingMemoryBound(to: UInt8.self),
                  let cfKeyData = CFDataCreateWithBytesNoCopy(
                      kCFAllocatorDefault,
                      basePtr,
                      keyBytes.count,
                      kCFAllocatorNull
                  ) else {
                throw SSHAgentError.invalidPrivateKey
            }

            let attributes: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                kSecAttrKeySizeInBits as String: modulusBitLength,
            ]
            var createError: Unmanaged<CFError>?
            defer { createError?.release() }
            guard let privateKey = SecKeyCreateWithData(cfKeyData, attributes as CFDictionary, &createError),
                  SecKeyGetBlockSize(privateKey) == expectedBlockSize else {
                throw SSHAgentError.invalidPrivateKey
            }
            guard SecKeyIsAlgorithmSupported(privateKey, .sign, secAlgorithm) else {
                throw SSHAgentError.signatureFailed
            }
            var signError: Unmanaged<CFError>?
            defer { signError?.release() }
            guard let signature = SecKeyCreateSignature(
                privateKey,
                secAlgorithm,
                data as CFData,
                &signError
            ) as Data? else {
                throw SSHAgentError.signatureFailed
            }
            return signature
        }

        // Post-sign self-verification (guards against CRT fault injection).
        let verified = try Self.verifyRawSignature(
            rawSignature,
            for: data,
            algorithm: secAlgorithm,
            pkcs1PublicKey: pkcs1PublicKey,
            modulusBitLength: modulusBitLength
        )
        guard verified else {
            throw SSHAgentError.signatureVerificationFailed
        }

        var writer = SSHWireWriter()
        writer.writeString(wireAlgorithm)
        writer.writeString(rawSignature)
        return writer.data
    }

    /// Verifies an SSH wire RSA signature (`rsa-sha2-256` or `rsa-sha2-512`; rejects legacy SHA-1)
    /// against an SSH wire `ssh-rsa` public key blob.
    static func verify(
        signatureBlob: Data,
        for data: Data,
        publicKeyBlob: Data
    ) throws -> Bool {
        var pubReader = SSHWireReader(publicKeyBlob)
        let pubAlgo = try pubReader.readString()
        guard pubAlgo == SSHKeyAlgorithm.rsa.rawValue else {
            throw SSHAgentError.invalidPublicKey
        }
        let e = try pubReader.readMPIntPositive()
        let n = try pubReader.readMPIntPositive()
        guard pubReader.isAtEnd else {
            throw SSHAgentError.invalidPublicKey
        }
        let modulusBits = try validatePublicComponents(e: e, n: n)

        var sigReader = SSHWireReader(signatureBlob)
        let sigAlgo = try sigReader.readString()
        let rawSig = try sigReader.readStringData()
        guard sigReader.isAtEnd else {
            return false
        }

        let secAlgorithm: SecKeyAlgorithm
        switch sigAlgo {
        case "rsa-sha2-512":
            secAlgorithm = .rsaSignatureMessagePKCS1v15SHA512
        case "rsa-sha2-256":
            secAlgorithm = .rsaSignatureMessagePKCS1v15SHA256
        default:
            // Reject legacy "ssh-rsa" (SHA-1) and unknown algorithms.
            return false
        }

        let blockSize = (modulusBits + 7) / 8
        guard !rawSig.isEmpty, rawSig.count <= blockSize else {
            return false
        }
        let paddedSig: Data
        if rawSig.count < blockSize {
            paddedSig = Data(repeating: 0, count: blockSize - rawSig.count) + rawSig
        } else {
            paddedSig = rawSig
        }

        let pkcs1Public = encodePKCS1PublicKey(n: n, e: e)
        return try verifyRawSignature(
            paddedSig,
            for: data,
            algorithm: secAlgorithm,
            pkcs1PublicKey: pkcs1Public,
            modulusBitLength: modulusBits
        )
    }

    private borrowing func validateSecKeyConstruction() throws {
        let expectedBlockSize = (modulusBitLength + 7) / 8
        try pkcs1PrivateKey.withUnsafeBytes { keyBytes in
            guard let basePtr = keyBytes.baseAddress?.assumingMemoryBound(to: UInt8.self),
                  let cfKeyData = CFDataCreateWithBytesNoCopy(
                      kCFAllocatorDefault,
                      basePtr,
                      keyBytes.count,
                      kCFAllocatorNull
                  ) else {
                throw SSHAgentError.invalidPrivateKey
            }
            let privAttrs: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                kSecAttrKeySizeInBits as String: modulusBitLength,
            ]
            var privError: Unmanaged<CFError>?
            defer { privError?.release() }
            guard let privKey = SecKeyCreateWithData(cfKeyData, privAttrs as CFDictionary, &privError),
                  SecKeyGetBlockSize(privKey) == expectedBlockSize else {
                throw SSHAgentError.invalidPrivateKey
            }
        }

        let pubAttrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: modulusBitLength,
        ]
        var pubError: Unmanaged<CFError>?
        defer { pubError?.release() }
        guard let pubKey = SecKeyCreateWithData(pkcs1PublicKey as CFData, pubAttrs as CFDictionary, &pubError),
              SecKeyGetBlockSize(pubKey) == expectedBlockSize else {
            throw SSHAgentError.invalidPublicKey
        }
    }

    private func resolveSigningAlgorithm(flags: UInt32) throws -> (SecKeyAlgorithm, String) {
        // When both SHA-256 (2) and SHA-512 (4) bits are set (flags == 6), prefer rsa-sha2-512.
        if (flags & SSHSignatureFlags.rsaSHA2_512) != 0 {
            return (.rsaSignatureMessagePKCS1v15SHA512, "rsa-sha2-512")
        }
        if (flags & SSHSignatureFlags.rsaSHA2_256) != 0 {
            return (.rsaSignatureMessagePKCS1v15SHA256, "rsa-sha2-256")
        }
        throw SSHAgentError.unsupportedSignatureFlags(flags)
    }

    private static func verifyRawSignature(
        _ rawSignature: Data,
        for data: Data,
        algorithm: SecKeyAlgorithm,
        pkcs1PublicKey: Data,
        modulusBitLength: Int
    ) throws -> Bool {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: modulusBitLength,
        ]
        var createError: Unmanaged<CFError>?
        defer { createError?.release() }
        guard let publicKey = SecKeyCreateWithData(
            pkcs1PublicKey as CFData,
            attributes as CFDictionary,
            &createError
        ) else {
            throw SSHAgentError.invalidPublicKey
        }
        guard SecKeyIsAlgorithmSupported(publicKey, .verify, algorithm) else {
            return false
        }
        var verifyError: Unmanaged<CFError>?
        defer { verifyError?.release() }
        return SecKeyVerifySignature(
            publicKey,
            algorithm,
            data as CFData,
            rawSignature as CFData,
            &verifyError
        )
    }

    private static func encodePKCS1PublicKey(n: Data, e: Data) -> Data {
        var content = Data()
        content.append(ASN1DERWriter.encodeUnsignedInteger(n))
        content.append(ASN1DERWriter.encodeUnsignedInteger(e))
        return ASN1DERWriter.encodeSequence(content)
    }

    private static func encodePKCS1PrivateKeyIntoSecretBox(
        n: [UInt8],
        e: [UInt8],
        d: [UInt8],
        p: [UInt8],
        q: [UInt8],
        dp: [UInt8],
        dq: [UInt8],
        iqmp: [UInt8]
    ) -> SecretBox {
        let versionLen = 3 // 0x02 0x01 0x00
        let contentLen = versionLen
            + ASN1DERWriter.unsignedIntegerEncodedLength(n)
            + ASN1DERWriter.unsignedIntegerEncodedLength(e)
            + ASN1DERWriter.unsignedIntegerEncodedLength(d)
            + ASN1DERWriter.unsignedIntegerEncodedLength(p)
            + ASN1DERWriter.unsignedIntegerEncodedLength(q)
            + ASN1DERWriter.unsignedIntegerEncodedLength(dp)
            + ASN1DERWriter.unsignedIntegerEncodedLength(dq)
            + ASN1DERWriter.unsignedIntegerEncodedLength(iqmp)
        let seqLenBytes = ASN1DERWriter.lengthBytes(contentLen)
        let totalLen = 1 + seqLenBytes.count + contentLen

        var box = SecretBox(count: totalLen)
        box.withUnsafeMutableBytes { dest in
            var offset = 0
            dest[offset] = ASN1DERConstants.tagSequence
            offset += 1
            for b in seqLenBytes {
                dest[offset] = b
                offset += 1
            }
            // version = 0
            dest[offset] = ASN1DERConstants.tagInteger
            dest[offset + 1] = 0x01
            dest[offset + 2] = 0x00
            offset += 3

            ASN1DERWriter.writeUnsignedInteger(n, into: dest, at: &offset)
            ASN1DERWriter.writeUnsignedInteger(e, into: dest, at: &offset)
            ASN1DERWriter.writeUnsignedInteger(d, into: dest, at: &offset)
            ASN1DERWriter.writeUnsignedInteger(p, into: dest, at: &offset)
            ASN1DERWriter.writeUnsignedInteger(q, into: dest, at: &offset)
            ASN1DERWriter.writeUnsignedInteger(dp, into: dest, at: &offset)
            ASN1DERWriter.writeUnsignedInteger(dq, into: dest, at: &offset)
            ASN1DERWriter.writeUnsignedInteger(iqmp, into: dest, at: &offset)
        }
        return box
    }
}
