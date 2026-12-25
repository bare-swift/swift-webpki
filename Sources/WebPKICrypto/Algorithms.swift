// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Crypto  // swift-crypto links Foundation transitively; this target doesn't import it
import WebPKI
import _CryptoExtras

/// Signature verification algorithms backed by swift-crypto. The crate's
/// `ring` module: the same algorithms, identifiers and key limits.
public enum WebPKICrypto {
    /// ECDSA with a P-256 key and SHA-256.
    public static let ecdsaP256SHA256: any SignatureVerificationAlgorithm = ECDSAAlgorithm(curve: .p256, hash: .sha256)
    /// ECDSA with a P-256 key and SHA-384.
    public static let ecdsaP256SHA384: any SignatureVerificationAlgorithm = ECDSAAlgorithm(curve: .p256, hash: .sha384)
    /// ECDSA with a P-384 key and SHA-256.
    public static let ecdsaP384SHA256: any SignatureVerificationAlgorithm = ECDSAAlgorithm(curve: .p384, hash: .sha256)
    /// ECDSA with a P-384 key and SHA-384.
    public static let ecdsaP384SHA384: any SignatureVerificationAlgorithm = ECDSAAlgorithm(curve: .p384, hash: .sha384)
    /// Ed25519.
    public static let ed25519: any SignatureVerificationAlgorithm = Ed25519Algorithm()

    /// RSA PKCS#1 v1.5 with SHA-256, keys of 2048 to 8192 bits.
    public static let rsaPKCS1_2048_8192SHA256: any SignatureVerificationAlgorithm =
        RSAAlgorithm(id: .rsaPKCS1SHA256, hash: .sha256, padding: .pkcs1, minBits: 2048)
    /// RSA PKCS#1 v1.5 with SHA-384, keys of 2048 to 8192 bits.
    public static let rsaPKCS1_2048_8192SHA384: any SignatureVerificationAlgorithm =
        RSAAlgorithm(id: .rsaPKCS1SHA384, hash: .sha384, padding: .pkcs1, minBits: 2048)
    /// RSA PKCS#1 v1.5 with SHA-512, keys of 2048 to 8192 bits.
    public static let rsaPKCS1_2048_8192SHA512: any SignatureVerificationAlgorithm =
        RSAAlgorithm(id: .rsaPKCS1SHA512, hash: .sha512, padding: .pkcs1, minBits: 2048)
    /// RSA PKCS#1 v1.5 with SHA-256, for signatures whose algorithm identifier
    /// leaves out the NULL parameters.
    public static let rsaPKCS1_2048_8192SHA256AbsentParams: any SignatureVerificationAlgorithm =
        RSAAlgorithm(id: .rsaPKCS1SHA256AbsentParams, hash: .sha256, padding: .pkcs1, minBits: 2048)
    /// RSA PKCS#1 v1.5 with SHA-384, parameters absent.
    public static let rsaPKCS1_2048_8192SHA384AbsentParams: any SignatureVerificationAlgorithm =
        RSAAlgorithm(id: .rsaPKCS1SHA384AbsentParams, hash: .sha384, padding: .pkcs1, minBits: 2048)
    /// RSA PKCS#1 v1.5 with SHA-512, parameters absent.
    public static let rsaPKCS1_2048_8192SHA512AbsentParams: any SignatureVerificationAlgorithm =
        RSAAlgorithm(id: .rsaPKCS1SHA512AbsentParams, hash: .sha512, padding: .pkcs1, minBits: 2048)
    /// RSA PKCS#1 v1.5 with SHA-384, keys of 3072 to 8192 bits.
    public static let rsaPKCS1_3072_8192SHA384: any SignatureVerificationAlgorithm =
        RSAAlgorithm(id: .rsaPKCS1SHA384, hash: .sha384, padding: .pkcs1, minBits: 3072)
    /// RSASSA-PSS with SHA-256 (salt the length of the hash), for keys whose
    /// algorithm is `rsaEncryption`, 2048 to 8192 bits.
    public static let rsaPSS_2048_8192SHA256LegacyKey: any SignatureVerificationAlgorithm =
        RSAAlgorithm(id: .rsaPSSSHA256, hash: .sha256, padding: .pss, minBits: 2048)
    /// RSASSA-PSS with SHA-384, `rsaEncryption` keys of 2048 to 8192 bits.
    public static let rsaPSS_2048_8192SHA384LegacyKey: any SignatureVerificationAlgorithm =
        RSAAlgorithm(id: .rsaPSSSHA384, hash: .sha384, padding: .pss, minBits: 2048)
    /// RSASSA-PSS with SHA-512, `rsaEncryption` keys of 2048 to 8192 bits.
    public static let rsaPSS_2048_8192SHA512LegacyKey: any SignatureVerificationAlgorithm =
        RSAAlgorithm(id: .rsaPSSSHA512, hash: .sha512, padding: .pss, minBits: 2048)

    /// Every algorithm above: the crate's `ALL_VERIFICATION_ALGS` with the
    /// `ring` feature.
    public static let allVerificationAlgorithms: [any SignatureVerificationAlgorithm] = [
        ecdsaP256SHA256,
        ecdsaP256SHA384,
        ecdsaP384SHA256,
        ecdsaP384SHA384,
        ed25519,
        rsaPKCS1_2048_8192SHA256,
        rsaPKCS1_2048_8192SHA384,
        rsaPKCS1_2048_8192SHA512,
        rsaPKCS1_2048_8192SHA256AbsentParams,
        rsaPKCS1_2048_8192SHA384AbsentParams,
        rsaPKCS1_2048_8192SHA512AbsentParams,
        rsaPKCS1_3072_8192SHA384,
        rsaPSS_2048_8192SHA256LegacyKey,
        rsaPSS_2048_8192SHA384LegacyKey,
        rsaPSS_2048_8192SHA512LegacyKey,
    ]
}

enum HashKind: Sendable {
    case sha256, sha384, sha512
}

struct ECDSAAlgorithm: SignatureVerificationAlgorithm {
    enum Curve: Sendable {
        case p256, p384
    }

    let curve: Curve
    let hash: HashKind

    var publicKeyAlgorithmID: AlgorithmIdentifier {
        curve == .p256 ? .ecdsaP256 : .ecdsaP384
    }

    var signatureAlgorithmID: AlgorithmIdentifier {
        hash == .sha256 ? .ecdsaSHA256 : .ecdsaSHA384
    }

    func verifySignature(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        // Only uncompressed points are accepted, as in ring.
        guard publicKey.first == 0x04 else { return false }
        do {
            switch curve {
            case .p256:
                guard publicKey.count == 65 else { return false }
                let key = try P256.Signing.PublicKey(x963Representation: publicKey)
                let sig = try P256.Signing.ECDSASignature(derRepresentation: signature)
                return hash == .sha256
                    ? key.isValidSignature(sig, for: SHA256.hash(data: message))
                    : key.isValidSignature(sig, for: SHA384.hash(data: message))
            case .p384:
                guard publicKey.count == 97 else { return false }
                let key = try P384.Signing.PublicKey(x963Representation: publicKey)
                let sig = try P384.Signing.ECDSASignature(derRepresentation: signature)
                return hash == .sha256
                    ? key.isValidSignature(sig, for: SHA256.hash(data: message))
                    : key.isValidSignature(sig, for: SHA384.hash(data: message))
            }
        } catch {
            return false
        }
    }
}

struct Ed25519Algorithm: SignatureVerificationAlgorithm {
    var publicKeyAlgorithmID: AlgorithmIdentifier { .ed25519 }
    var signatureAlgorithmID: AlgorithmIdentifier { .ed25519 }

    func verifySignature(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        guard publicKey.count == 32, signature.count == 64,
            let key = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey)
        else { return false }
        return key.isValidSignature(signature, for: message)
    }
}

struct RSAAlgorithm: SignatureVerificationAlgorithm {
    enum Padding: Sendable {
        case pkcs1, pss
    }

    let id: AlgorithmIdentifier
    let hash: HashKind
    let padding: Padding
    let minBits: Int

    var publicKeyAlgorithmID: AlgorithmIdentifier { .rsaEncryption }
    var signatureAlgorithmID: AlgorithmIdentifier { id }

    func verifySignature(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        // ring's checks on the key: the modulus is minBits...8192 bits, and the
        // exponent is odd, at least 3 and at most 33 bits.
        guard let (modulus, exponent) = parseRSAPublicKey(publicKey[...]) else { return false }
        let bits = bitLength(modulus)
        guard bits >= minBits, bits <= 8192 else { return false }
        guard let lastE = exponent.last, lastE & 1 == 1, bitLength(exponent) <= 33, bitLength(exponent) >= 2 else {
            return false
        }
        // The signature must be exactly as long as the modulus.
        guard signature.count == (bits + 7) / 8 else { return false }
        guard let key = try? _RSA.Signing.PublicKey(n: Array(modulus), e: Array(exponent)) else { return false }
        let sig = _RSA.Signing.RSASignature(rawRepresentation: signature)
        let pad: _RSA.Signing.Padding = padding == .pss ? .PSS : .insecurePKCS1v1_5
        switch hash {
        case .sha256: return key.isValidSignature(sig, for: SHA256.hash(data: message), padding: pad)
        case .sha384: return key.isValidSignature(sig, for: SHA384.hash(data: message), padding: pad)
        case .sha512: return key.isValidSignature(sig, for: SHA512.hash(data: message), padding: pad)
        }
    }
}

/// Reads `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`
/// strictly: positive, minimally encoded integers and nothing after them.
func parseRSAPublicKey(_ der: ArraySlice<UInt8>) -> (ArraySlice<UInt8>, ArraySlice<UInt8>)? {
    var input = der
    guard let seq = readTLV(&input, tag: 0x30), input.isEmpty else { return nil }
    var inner = seq
    guard let n = readPositiveInteger(&inner), let e = readPositiveInteger(&inner), inner.isEmpty else { return nil }
    return (n, e)
}

private func readTLV(_ input: inout ArraySlice<UInt8>, tag: UInt8) -> ArraySlice<UInt8>? {
    guard input.count >= 2, input.first == tag else { return nil }
    var i = input.startIndex + 1
    let first = input[i]
    i += 1
    var length = 0
    if first < 0x80 {
        length = Int(first)
    } else {
        let count = Int(first & 0x7f)
        guard count >= 1, count <= 3, input.endIndex - i >= count else { return nil }
        for _ in 0..<count {
            length = length << 8 | Int(input[i])
            i += 1
        }
        // Minimal length encoding only.
        guard length >= 0x80, count == 1 || input[i - count] != 0 else { return nil }
    }
    guard input.endIndex - i >= length else { return nil }
    let value = input[i..<(i + length)]
    input = input[(i + length)...]
    return value
}

private func readPositiveInteger(_ input: inout ArraySlice<UInt8>) -> ArraySlice<UInt8>? {
    guard let value = readTLV(&input, tag: 0x02), let first = value.first else { return nil }
    if first & 0x80 != 0 { return nil }  // negative
    if first == 0 {
        let rest = value.dropFirst()
        // A leading zero is only allowed before a byte with the high bit set,
        // and zero itself is not positive.
        guard let second = rest.first, second & 0x80 != 0 else { return nil }
        return rest
    }
    return value
}

private func bitLength(_ bytes: ArraySlice<UInt8>) -> Int {
    guard let first = bytes.first(where: { $0 != 0 }), let index = bytes.firstIndex(of: first) else { return 0 }
    let remaining = bytes.endIndex - index
    return (remaining - 1) * 8 + (8 - first.leadingZeroBitCount)
}
