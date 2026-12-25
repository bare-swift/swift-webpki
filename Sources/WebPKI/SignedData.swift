// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// An algorithm that verifies one kind of signature with one kind of public
/// key. The `pki-types` crate's `SignatureVerificationAlgorithm`.
///
/// This package parses and checks certificates but does no cryptography of its
/// own. The `WebPKICrypto` module supplies algorithms backed by swift-crypto.
public protocol SignatureVerificationAlgorithm: Sendable {
    /// The algorithm identifier of the public keys this algorithm accepts.
    var publicKeyAlgorithmID: AlgorithmIdentifier { get }
    /// The algorithm identifier of the signatures this algorithm checks.
    var signatureAlgorithmID: AlgorithmIdentifier { get }
    /// Whether `signature` is a valid signature of `message` by `publicKey`.
    ///
    /// `publicKey` is the contents of the SubjectPublicKeyInfo's BIT STRING:
    /// an RSAPublicKey for RSA, an uncompressed point for ECDSA, or 32 bytes
    /// for Ed25519.
    func verifySignature(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool
}

/// Signed bytes and the signature over them: the outer layer of a certificate.
struct SignedData: Sendable {
    /// The signed bytes, including their DER header.
    var data: ArraySlice<UInt8>
    /// The signature algorithm, without its SEQUENCE header.
    var algorithm: ArraySlice<UInt8>
    var signature: ArraySlice<UInt8>

    /// Reads `tbs || algorithm || signature`. Returns the contents of `tbs`
    /// along with the signed data.
    static func fromDER(
        _ der: inout Reader,
        sizeLimit: Int
    ) throws(WebPKIError) -> (ArraySlice<UInt8>, SignedData) {
        let (data, tbs) = try der.readPartial { (input: inout Reader) throws(WebPKIError) in
            try DER.expectTag(&input, .sequence, sizeLimit: sizeLimit)
        }
        let algorithm = try DER.expectTag(&der, .sequence)
        let signature = try DER.bitStringWithNoUnusedBits(&der)
        return (tbs, SignedData(data: data, algorithm: algorithm, signature: signature))
    }
}

/// Verifies `signedData` with whichever supported algorithm matches it.
func verifySignedData(
    _ supported: [any SignatureVerificationAlgorithm],
    spki: ArraySlice<UInt8>,
    _ signedData: SignedData,
    budget: inout Budget
) throws(WebPKIError) {
    try budget.consumeSignature()
    var invalidForPublicKey: UnsupportedSignatureAlgorithmForPublicKeyContext?
    for alg in supported where alg.signatureAlgorithmID.bytes.elementsEqual(signedData.algorithm) {
        do {
            try verifySignature(alg, spki: spki, message: signedData.data, signature: signedData.signature)
            return
        } catch .unsupportedSignatureAlgorithmForPublicKey(let context) {
            invalidForPublicKey = context
            continue
        }
    }
    if let invalidForPublicKey {
        throw .unsupportedSignatureAlgorithmForPublicKey(invalidForPublicKey)
    }
    throw .unsupportedSignatureAlgorithm(
        UnsupportedSignatureAlgorithmContext(
            signatureAlgorithmID: Array(signedData.algorithm),
            supportedAlgorithms: supported.map(\.signatureAlgorithmID)
        )
    )
}

/// Verifies one signature with one algorithm against the key in `spki` (a
/// SubjectPublicKeyInfo without its SEQUENCE header).
func verifySignature(
    _ alg: any SignatureVerificationAlgorithm,
    spki spkiValue: ArraySlice<UInt8>,
    message: ArraySlice<UInt8>,
    signature: ArraySlice<UInt8>
) throws(WebPKIError) {
    let spki = try spkiValue.readAll(.trailingData(.subjectPublicKeyInfo), SubjectPublicKeyInfo.fromDER)
    guard alg.publicKeyAlgorithmID.bytes.elementsEqual(spki.algorithmID) else {
        throw .unsupportedSignatureAlgorithmForPublicKey(
            UnsupportedSignatureAlgorithmForPublicKeyContext(
                signatureAlgorithmID: alg.signatureAlgorithmID.bytes,
                publicKeyAlgorithmID: Array(spki.algorithmID)
            )
        )
    }
    guard alg.verifySignature(publicKey: Array(spki.keyValue), message: Array(message), signature: Array(signature)) else {
        throw .invalidSignatureForPublicKey
    }
}

struct SubjectPublicKeyInfo {
    var algorithmID: ArraySlice<UInt8>
    var keyValue: ArraySlice<UInt8>

    static func fromDER(_ reader: inout Reader) throws(WebPKIError) -> SubjectPublicKeyInfo {
        let algorithmID = try DER.expectTag(&reader, .sequence)
        let keyValue = try DER.bitStringWithNoUnusedBits(&reader)
        return SubjectPublicKeyInfo(algorithmID: algorithmID, keyValue: keyValue)
    }
}
