// Ports of rustls-webpki src/alg_tests.rs, run with the algorithm list of
// src/ring_algs.rs's tests. The data files are Chromium's
// verify_signed_data tests (Fixtures/chromium, BSD licensed) plus the
// crate's own (Fixtures/chromium/ours).

import Testing
@testable import WebPKI
import WebPKICrypto

private let supportedAlgorithmsInTests: [any SignatureVerificationAlgorithm] = [
    WebPKICrypto.ecdsaP256SHA256,
    WebPKICrypto.ecdsaP384SHA384,
    WebPKICrypto.ed25519,
    WebPKICrypto.rsaPKCS1_2048_8192SHA256,
    WebPKICrypto.rsaPKCS1_2048_8192SHA384,
    WebPKICrypto.rsaPKCS1_2048_8192SHA512,
    WebPKICrypto.rsaPKCS1_3072_8192SHA384,
    WebPKICrypto.rsaPSS_2048_8192SHA256LegacyKey,
    WebPKICrypto.rsaPSS_2048_8192SHA384LegacyKey,
    WebPKICrypto.rsaPSS_2048_8192SHA512LegacyKey,
    WebPKICrypto.ecdsaP256SHA384,
    WebPKICrypto.ecdsaP384SHA256,
]

private struct TestSignedData {
    var spki: [UInt8]
    var algorithm: [UInt8]
    var data: [UInt8]
    var signature: [UInt8]
}

/// Standard base64 with padding, enough for the test files.
private func base64Decode(_ text: String) -> [UInt8] {
    var table = [UInt8](repeating: 0xFF, count: 256)
    for (i, c) in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8.enumerated() {
        table[Int(c)] = UInt8(i)
    }
    var out: [UInt8] = []
    var buffer: UInt32 = 0
    var bits = 0
    for c in text.utf8 where c != UInt8(ascii: "=") {
        let v = table[Int(c)]
        precondition(v != 0xFF, "bad base64")
        buffer = buffer << 6 | UInt32(v)
        bits += 6
        if bits >= 8 {
            bits -= 8
            out.append(UInt8(truncatingIfNeeded: buffer >> UInt32(bits)))
        }
    }
    return out
}

private func parseTestSignedData(_ name: String) -> TestSignedData {
    let text = String(decoding: fixture("chromium/\(name)"), as: UTF8.self)
    var lines = text.split(separator: "\n", omittingEmptySubsequences: false)
        .map { $0.hasSuffix("\r") ? String($0.dropLast()) : String($0) }[...]
    func section(_ name: String) -> [UInt8] {
        while let line = lines.popFirst(), line != "-----BEGIN \(name)-----" {}
        var body = ""
        while let line = lines.popFirst(), line != "-----END \(name)-----" { body += line }
        return base64Decode(body)
    }
    let spki = section("PUBLIC KEY")
    let algorithm = section("ALGORITHM")
    let data = section("DATA")
    let signature = section("SIGNATURE")
    return TestSignedData(spki: spki, algorithm: algorithm, data: data, signature: signature)
}

private func run(_ body: () throws(WebPKIError) -> Void) -> Result<Void, WebPKIError> {
    do throws(WebPKIError) { try body(); return .success(()) } catch { return .failure(error) }
}

private func verifySignedData(_ name: String) -> Result<Void, WebPKIError> {
    let tsd = parseTestSignedData(name)
    let spki = try! tsd.spki[...].readAll(.badDER) { (r: inout Reader) throws(WebPKIError) in try DER.expectTag(&r, .sequence) }
    let algorithm = try! tsd.algorithm[...].readAll(.trailingData(.signatureAlgorithm)) { (r: inout Reader) throws(WebPKIError) in
        try DER.expectTag(&r, .sequence)
    }
    let signature = try! tsd.signature[...].readAll(.trailingData(.signature)) { (r: inout Reader) throws(WebPKIError) in
        try DER.bitStringWithNoUnusedBits(&r)
    }
    let signedData = SignedData(data: tsd.data[...], algorithm: algorithm, signature: signature)
    var budget = Budget()
    return run { () throws(WebPKIError) in
        try WebPKI.verifySignedData(supportedAlgorithmsInTests, spki: spki, signedData, budget: &budget)
    }
}

private func verifySignedDataSignatureOuter(_ name: String) -> Result<Void, WebPKIError> {
    let tsd = parseTestSignedData(name)
    return run { () throws(WebPKIError) in
        _ = try tsd.signature[...].readAll(.trailingData(.signature)) { (r: inout Reader) throws(WebPKIError) in
            try DER.bitStringWithNoUnusedBits(&r)
        }
    }
}

private func parseSPKIBadOuter(_ name: String) -> Result<Void, WebPKIError> {
    let tsd = parseTestSignedData(name)
    return run { () throws(WebPKIError) in
        _ = try tsd.spki[...].readAll(.badDER) { (r: inout Reader) throws(WebPKIError) in try DER.expectTag(&r, .sequence) }
    }
}

private func unsupported(_ signatureAlgorithmID: [UInt8]) -> WebPKIError {
    .unsupportedSignatureAlgorithm(UnsupportedSignatureAlgorithmContext(
        signatureAlgorithmID: signatureAlgorithmID,
        supportedAlgorithms: supportedAlgorithmsInTests.map(\.signatureAlgorithmID)))
}

private func unsupportedForECDSA(_ signatureAlgorithmID: AlgorithmIdentifier, _: Any) -> WebPKIError {
    unsupported(signatureAlgorithmID.bytes)
}

private func unsupportedForRSA(_ signatureAlgorithmID: AlgorithmIdentifier, _ publicKeyAlgorithmID: [UInt8]) -> WebPKIError {
    .unsupportedSignatureAlgorithmForPublicKey(UnsupportedSignatureAlgorithmForPublicKeyContext(
        signatureAlgorithmID: signatureAlgorithmID.bytes, publicKeyAlgorithmID: publicKeyAlgorithmID))
}

private func sigFixture(_ name: String) -> [UInt8] { fixture("signatures/\(name)") }

private let invalidRSASignature = WebPKIError.invalidSignatureForPublicKey
/// The crate expects InvalidSignatureForPublicKey for a compressed point,
/// since ring does not support point compression; neither does this port.
private let okIfPointCompressionSupported = Result<Void, WebPKIError>.failure(.invalidSignatureForPublicKey)

private func expect(_ actual: Result<Void, WebPKIError>, _ expected: Result<Void, WebPKIError>,
                    sourceLocation: SourceLocation = #_sourceLocation) {
    switch (actual, expected) {
    case (.success, .success): break
    case (.failure(let a), .failure(let e)) where a == e: break
    default: Issue.record("expected \(expected), got \(actual)", sourceLocation: sourceLocation)
    }
}

@Suite("Signed data (src/alg_tests.rs)")
struct AlgorithmTests {
    @Test func ecdsaPrime256v1SHA512SPKIParamsNull() {
        expect(verifySignedData("ecdsa-prime256v1-sha512-spki-params-null.pem"),
               .failure(unsupportedForECDSA(.ecdsaSHA512, sigFixture("alg-id-ecpublickey-params-null.der"))))
    }

    @Test func ecdsaPrime256v1SHA512UnusedBitsSignature() {
        expect(verifySignedDataSignatureOuter("ecdsa-prime256v1-sha512-unused-bits-signature.pem"), .failure(.badDER))
    }

    @Test func ecdsaPrime256v1SHA512UsingECDHKey() {
        expect(verifySignedData("ecdsa-prime256v1-sha512-using-ecdh-key.pem"),
               .failure(unsupportedForECDSA(.ecdsaSHA512, sigFixture("alg-ecdh-secp256r1.der"))))
    }

    @Test func ecdsaPrime256v1SHA512UsingECMQVKey() {
        expect(verifySignedData("ecdsa-prime256v1-sha512-using-ecmqv-key.pem"),
               .failure(unsupportedForECDSA(.ecdsaSHA512, sigFixture("alg-ecmqv-secp256r1.der"))))
    }

    @Test func ecdsaPrime256v1SHA512UsingRSAAlgorithm() {
        expect(verifySignedData("ecdsa-prime256v1-sha512-using-rsa-algorithm.pem"),
               .failure(unsupportedForRSA(.rsaPKCS1SHA512, AlgorithmIdentifier.ecdsaP256.bytes)))
    }

    @Test func ecdsaPrime256v1SHA512WrongSignatureFormat() {
        expect(verifySignedData("ecdsa-prime256v1-sha512-wrong-signature-format.pem"),
               .failure(unsupportedForECDSA(.ecdsaSHA512, AlgorithmIdentifier.ecdsaP256)))
    }

    /// Differs from Chromium: P-256 with SHA-512 is not supported.
    @Test func ecdsaPrime256v1SHA512() {
        expect(verifySignedData("ecdsa-prime256v1-sha512.pem"),
               .failure(unsupportedForECDSA(.ecdsaSHA512, AlgorithmIdentifier.ecdsaP256)))
    }

    @Test func ecdsaSecp384r1SHA256CorruptedData() {
        expect(verifySignedData("ecdsa-secp384r1-sha256-corrupted-data.pem"), .failure(.invalidSignatureForPublicKey))
    }

    @Test func ecdsaSecp384r1SHA256() {
        expect(verifySignedData("ecdsa-secp384r1-sha256.pem"), .success(()))
    }

    @Test func ecdsaUsingRSAKey() {
        expect(verifySignedData("ecdsa-using-rsa-key.pem"),
               .failure(unsupportedForRSA(.ecdsaSHA256, AlgorithmIdentifier.rsaEncryption.bytes)))
    }

    @Test func rsaPKCS1SHA1BadKeyDERLength() {
        expect(parseSPKIBadOuter("rsa-pkcs1-sha1-bad-key-der-length.pem"), .failure(.badDER))
    }

    @Test func rsaPKCS1SHA1BadKeyDERNull() {
        expect(parseSPKIBadOuter("rsa-pkcs1-sha1-bad-key-der-null.pem"), .failure(.badDER))
    }

    @Test func rsaPKCS1SHA1KeyParamsAbsent() {
        expect(verifySignedData("rsa-pkcs1-sha1-key-params-absent.pem"), .failure(unsupported(sigFixture("alg-rsae-sha1.der"))))
    }

    @Test func rsaPKCS1SHA1UsingPSSKeyNoParams() {
        expect(verifySignedData("rsa-pkcs1-sha1-using-pss-key-no-params.pem"), .failure(unsupported(sigFixture("alg-rsae-sha1.der"))))
    }

    @Test func rsaPKCS1SHA1WrongAlgorithm() {
        expect(verifySignedData("rsa-pkcs1-sha1-wrong-algorithm.pem"), .failure(invalidRSASignature))
    }

    @Test func rsaPKCS1SHA1() {
        expect(verifySignedData("rsa-pkcs1-sha1.pem"), .failure(unsupported(sigFixture("alg-rsae-sha1.der"))))
    }

    /// The file uses a 1024-bit key and only 2048 to 8192 bits are accepted,
    /// so the result differs from Chromium's.
    @Test func rsaPKCS1SHA256() {
        expect(verifySignedData("rsa-pkcs1-sha256.pem"), .failure(invalidRSASignature))
    }

    @Test func rsaPKCS1SHA256KeyEncodedBER() {
        expect(parseSPKIBadOuter("rsa-pkcs1-sha256-key-encoded-ber.pem"), .failure(.badDER))
    }

    @Test func rsaPKCS1SHA256SPKINonNullParams() {
        expect(verifySignedData("rsa-pkcs1-sha256-spki-non-null-params.pem"),
               .failure(unsupportedForRSA(.rsaPKCS1SHA256, sigFixture("alg-rsae-bad-params.der"))))
    }

    @Test func rsaPKCS1SHA256UsingECDSAAlgorithm() {
        expect(verifySignedData("rsa-pkcs1-sha256-using-ecdsa-algorithm.pem"),
               .failure(unsupportedForRSA(.ecdsaSHA256, AlgorithmIdentifier.rsaEncryption.bytes)))
    }

    @Test func rsaPKCS1SHA256UsingIDEARSA() {
        expect(verifySignedData("rsa-pkcs1-sha256-using-id-ea-rsa.pem"),
               .failure(unsupportedForRSA(.rsaPKCS1SHA256, sigFixture("alg-rsa-null-params.der"))))
    }

    // Chromium's PSS tests use parameter combinations that are not supported.

    @Test func rsaPSSSHA1Salt20UsingPSSKeyNoParams() {
        expect(verifySignedData("rsa-pss-sha1-salt20-using-pss-key-no-params.pem"),
               .failure(unsupported(sigFixture("alg-rsapss-defaults.der"))))
    }

    @Test func rsaPSSSHA1Salt20UsingPSSKeyWithNullParams() {
        expect(verifySignedData("rsa-pss-sha1-salt20-using-pss-key-with-null-params.pem"),
               .failure(unsupported(sigFixture("alg-rsapss-defaults.der"))))
    }

    @Test func rsaPSSSHA1Salt20() {
        expect(verifySignedData("rsa-pss-sha1-salt20.pem"), .failure(unsupported(sigFixture("alg-rsapss-defaults.der"))))
    }

    @Test func rsaPSSSHA1WrongSalt() {
        expect(verifySignedData("rsa-pss-sha1-wrong-salt.pem"), .failure(unsupported(sigFixture("alg-rsapss-salt23.der"))))
    }

    @Test func rsaPSSSHA256MGF1SHA512Salt33() {
        expect(verifySignedData("rsa-pss-sha256-mgf1-sha512-salt33.pem"),
               .failure(unsupported(sigFixture("alg-rsapss-sha256-mgf1-sha512-salt33.der"))))
    }

    @Test func rsaPSSSHA256Salt10UsingPSSKeyWithParams() {
        expect(verifySignedData("rsa-pss-sha256-salt10-using-pss-key-with-params.pem"),
               .failure(unsupported(sigFixture("alg-rsapss-sha256-mgf1-sha256-salt10.der"))))
    }

    @Test func rsaPSSSHA256Salt10UsingPSSKeyWithWrongParams() {
        expect(verifySignedData("rsa-pss-sha256-salt10-using-pss-key-with-wrong-params.pem"),
               .failure(unsupported(sigFixture("alg-rsapss-sha256-mgf1-sha256-salt10.der"))))
    }

    @Test func rsaPSSSHA256Salt10() {
        expect(verifySignedData("rsa-pss-sha256-salt10.pem"),
               .failure(unsupported(sigFixture("alg-rsapss-sha256-mgf1-sha256-salt10.der"))))
    }

    // The crate's own PSS tests, which should pass.

    @Test func rsaPSSSHA256Salt32() {
        expect(verifySignedData("ours/rsa-pss-sha256-salt32.pem"), .success(()))
    }

    @Test func rsaPSSSHA384Salt48() {
        expect(verifySignedData("ours/rsa-pss-sha384-salt48.pem"), .success(()))
    }

    @Test func rsaPSSSHA512Salt64() {
        expect(verifySignedData("ours/rsa-pss-sha512-salt64.pem"), .success(()))
    }

    @Test func rsaPSSSHA256Salt32CorruptedData() {
        expect(verifySignedData("ours/rsa-pss-sha256-salt32-corrupted-data.pem"), .failure(invalidRSASignature))
    }

    @Test func rsaPSSSHA384Salt48CorruptedData() {
        expect(verifySignedData("ours/rsa-pss-sha384-salt48-corrupted-data.pem"), .failure(invalidRSASignature))
    }

    @Test func rsaPSSSHA512Salt64CorruptedData() {
        expect(verifySignedData("ours/rsa-pss-sha512-salt64-corrupted-data.pem"), .failure(invalidRSASignature))
    }

    @Test func rsaUsingECKey() {
        expect(verifySignedData("rsa-using-ec-key.pem"),
               .failure(unsupportedForRSA(.rsaPKCS1SHA256, AlgorithmIdentifier.ecdsaP256.bytes)))
    }

    @Test func rsa2048PKCS1SHA512() {
        expect(verifySignedData("rsa2048-pkcs1-sha512.pem"), .success(()))
    }

    @Test func ecdsaPrime256v1SHA256() {
        expect(verifySignedData("ours/ecdsa-prime256v1-sha256.pem"), .success(()))
    }

    @Test func ecdsaPrime256v1SHA256Compressed() {
        expect(verifySignedData("ours/ecdsa-prime256v1-sha256-compressed.pem"), okIfPointCompressionSupported)
    }

    @Test func ecdsaPrime256v1SHA256SPKIInsideSPKI() {
        expect(verifySignedData("ours/ecdsa-prime256v1-sha256-spki-inside-spki.pem"), .failure(.invalidSignatureForPublicKey))
    }
}
