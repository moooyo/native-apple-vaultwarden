import Foundation
import Testing
import VaultPrimitives

@Suite("Phase 0 Crypto Parallelism, Key Erasure Equality, and BlindIndexKey Throwing Tests")
struct Phase0CryptoAndCodecTests {
    @Test("Concurrent multi-task SymmetricCrypto.decrypt and encrypt under contention preserve exact plaintext")
    func concurrentSymmetricCryptoUnderContention() async throws {
        let key = try SymmetricCryptoKey.random()
        defer { key.erase() }

        let messageCount = 128
        let fixtures: [(plaintext: Data, ciphertext: EncString)] = try (0..<messageCount).map { index in
            let payload = Data("phase0-concurrent-payload-\(index)-\(String(repeating: "x", count: (index % 37) + 1))".utf8)
            let encrypted = try SymmetricCrypto.encrypt(payload, using: key)
            return (payload, encrypted)
        }

        let workerCount = 8
        try await withThrowingTaskGroup(of: Int.self) { group in
            for worker in 0..<workerCount {
                group.addTask {
                    var verified = 0
                    for round in 0..<4 {
                        for index in 0..<messageCount {
                            let item = fixtures[(index + worker * 13 + round * 7) % messageCount]
                            let decrypted = try SymmetricCrypto.decrypt(item.ciphertext, using: key)
                            guard decrypted == item.plaintext else {
                                throw CryptoError.decryptionFailed
                            }
                            verified += 1
                        }
                        // Also interleave concurrent encrypt + decrypt on the same shared key.
                        let freshPlaintext = "worker-\(worker)-round-\(round)"
                        let freshEnc = try SymmetricCrypto.encrypt(freshPlaintext, using: key)
                        let freshDec = try SymmetricCrypto.decryptString(freshEnc, using: key)
                        guard freshDec == freshPlaintext else {
                            throw CryptoError.decryptionFailed
                        }
                    }
                    return verified
                }
            }

            var totalVerified = 0
            for try await count in group {
                totalVerified += count
            }
            #expect(totalVerified == workerCount * 4 * messageCount)
        }
    }

    @Test("Concurrent SymmetricCrypto.decrypt racing with key.erase() yields exact plaintext or keyErased")
    func concurrentDecryptRacingWithErase() async throws {
        for _ in 0..<8 {
            let key = try SymmetricCryptoKey.random()
            let expected = Data("race-check-payload-0123456789abcdef".utf8)
            let ciphertext = try SymmetricCrypto.encrypt(expected, using: key)

            let allClean = await withTaskGroup(of: Bool.self) { group in
                for _ in 0..<6 {
                    group.addTask {
                        for _ in 0..<32 {
                            do {
                                let out = try SymmetricCrypto.decrypt(ciphertext, using: key)
                                if out != expected {
                                    return false
                                }
                            } catch CryptoError.keyErased {
                                return true
                            } catch {
                                return false
                            }
                        }
                        return true
                    }
                }
                group.addTask {
                    await Task.yield()
                    key.erase()
                    return true
                }

                var ok = true
                for await result in group {
                    ok = ok && result
                }
                return ok
            }
            #expect(allClean)
            #expect(key.isErased)
        }
    }

    @Test("SymmetricCryptoKey.== returns false for erased keys including erased vs erased and erased vs all-zero")
    func symmetricKeyEqualityRejectsErasedKeys() throws {
        let keyA = try SymmetricCryptoKey.random()
        let keyACopy = keyA.isolatedCopy()
        let keyB = try SymmetricCryptoKey.random()
        let allZeroKey = try SymmetricCryptoKey(combined: Data(repeating: 0, count: 64))
        let allZeroKeyCopy = try SymmetricCryptoKey(combined: Data(repeating: 0, count: 64))
        defer {
            keyACopy.erase()
            allZeroKey.erase()
            allZeroKeyCopy.erase()
        }

        // Live keys compare equal as expected.
        #expect(keyA == keyA)
        #expect(keyA == keyACopy)
        #expect(keyA != keyB)
        #expect(allZeroKey == allZeroKeyCopy)

        // Erase keyA: must never compare equal to itself, its live copy, or an all-zero key.
        keyA.erase()
        #expect(keyA.isErased)
        #expect((keyA == keyA) == false)
        #expect((keyA == keyACopy) == false)
        #expect((keyACopy == keyA) == false)
        #expect((keyA == allZeroKey) == false)
        #expect((allZeroKey == keyA) == false)

        // Erase keyB: two distinct erased keys must never compare equal.
        keyB.erase()
        #expect(keyB.isErased)
        #expect((keyA == keyB) == false)
        #expect((keyB == keyA) == false)
    }

    @Test("BlindIndexKey.== returns false for erased keys and token(scope:value:) throws CryptoError.keyErased")
    func blindIndexKeyEqualityAndTokenAfterErase() throws {
        let symA = try SymmetricCryptoKey.random()
        let symB = try SymmetricCryptoKey.random()
        defer {
            symA.erase()
            symB.erase()
        }

        let biA = try BlindIndexKey(derivingFrom: symA)
        let biACopy = biA.isolatedCopy()
        let biB = try BlindIndexKey(derivingFrom: symB)
        defer { biACopy.erase() }

        #expect(biA == biA)
        #expect(biA == biACopy)
        #expect(biA != biB)

        let expectedToken = try biA.token(scope: "domain", value: "example.com")
        #expect(expectedToken.count == 16)
        #expect(try biACopy.token(scope: "domain", value: "example.com") == expectedToken)

        // Erase biA: equality must be false against itself and live copies, and token() must throw keyErased.
        biA.erase()
        #expect(biA.isErased)
        #expect((biA == biA) == false)
        #expect((biA == biACopy) == false)
        #expect((biACopy == biA) == false)
        #expect(throws: CryptoError.keyErased) {
            _ = try biA.token(scope: "domain", value: "example.com")
        }

        // Isolated copy remains functional.
        #expect(try biACopy.token(scope: "domain", value: "example.com") == expectedToken)

        // Erase biB: two erased BlindIndexKeys must never compare equal.
        biB.erase()
        #expect(biB.isErased)
        #expect((biA == biB) == false)
        #expect((biB == biA) == false)
        #expect(throws: CryptoError.keyErased) {
            _ = try biB.token(scope: "domain", value: "example.com")
        }
    }
}
