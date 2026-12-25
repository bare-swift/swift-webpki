// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

// Ported from tests/cert_v1_unsupported.rs, tests/cert_without_extensions.rs,
// tests/custom_ekus.rs, tests/client_auth.rs and tests/amazon.rs in
// rustls-webpki 0.103.17. amazon.rs also checks revocation with CRLs, which
// this package does not do yet; those parts are left out (EXCEPTIONS.md).
// client_auth.rs builds its certificates with rcgen; they are made the same
// way by scripts/generate-fixtures.py.

import Testing
import WebPKI
import WebPKICrypto

private func verify(
    ee: [UInt8], anchors: [TrustAnchor], intermediates: [[UInt8]] = [], at seconds: UInt64,
    usage: KeyUsage
) -> Result<VerifiedPath, WebPKIError> {
    Result { () throws(WebPKIError) in
        try EndEntityCertificate(der: ee).verify(
            supportedAlgorithms: WebPKICrypto.allVerificationAlgorithms,
            trustAnchors: anchors,
            intermediates: intermediates,
            time: time(seconds),
            usage: usage
        )
    }
}

private func checkCert(ee: String, ca: String, usage: KeyUsage, at seconds: UInt64) -> WebPKIError? {
    let anchors = [try! TrustAnchor(trustedCertificate: fixture(ca))]
    if case .failure(let error) = verify(ee: fixture(ee), anchors: anchors, at: seconds, usage: usage) {
        return error
    }
    return nil
}

@Suite("Certificate versions and extensions")
struct CertificateShapeTests {
    @Test func certV1Unsupported() {
        #expect(throws: WebPKIError.unsupportedCertVersion) {
            try EndEntityCertificate(der: fixture("cert_v1.der"))
        }
    }

    @Test func certWithoutExtensions() throws {
        _ = try EndEntityCertificate(der: fixture("cert_without_extensions.der"))
    }

    @Test func certWithEmptyExtensions() throws {
        _ = try EndEntityCertificate(der: fixture("cert_with_empty_extensions.der"))
    }
}

@Suite("Custom extended key usages (tests/custom_ekus.rs)")
struct CustomEKUTests {
    @Test func verifyCustomEKUMdoc() {
        let ee = "misc/mdoc_eku.ee.der"
        let ca = "misc/mdoc_eku.ca.der"
        let mdoc = KeyUsage.required([40, 129, 140, 93, 5, 1, 2])
        let expected = WebPKIError.requiredEKUNotFound(
            RequiredEKUNotFoundContext(required: .serverAuth, present: [[1, 0, 68701, 5, 1, 2]])
        )
        for _ in 0..<2 {
            #expect(checkCert(ee: ee, ca: ca, usage: mdoc, at: 1_609_459_200) == nil)
            #expect(checkCert(ee: ee, ca: ca, usage: .serverAuth, at: 1_609_459_200) == expected)
        }
    }

    @Test func verifyCustomEKUClient() {
        #expect(checkCert(
            ee: "custom_ekus/cert_with_no_eku_accepted_for_client_auth.ee.der",
            ca: "custom_ekus/cert_with_no_eku_accepted_for_client_auth.ca.der",
            usage: .clientAuth, at: 0x1fed_f00d) == nil)
        let ee = "custom_ekus/cert_with_both_ekus_accepted_for_client_auth.ee.der"
        let ca = "custom_ekus/cert_with_both_ekus_accepted_for_client_auth.ca.der"
        #expect(checkCert(ee: ee, ca: ca, usage: .clientAuth, at: 0x1fed_f00d) == nil)
        #expect(checkCert(ee: ee, ca: ca, usage: .serverAuth, at: 0x1fed_f00d) == nil)
    }

    @Test func verifyCustomEKURequiredIfPresent() {
        let eku = KeyUsage.requiredIfPresent([43, 6, 1, 5, 5, 7, 3, 2])
        #expect(checkCert(
            ee: "custom_ekus/cert_with_no_eku_accepted_for_client_auth.ee.der",
            ca: "custom_ekus/cert_with_no_eku_accepted_for_client_auth.ca.der",
            usage: eku, at: 0x1fed_f00d) == nil)
        #expect(checkCert(
            ee: "custom_ekus/cert_with_both_ekus_accepted_for_client_auth.ee.der",
            ca: "custom_ekus/cert_with_both_ekus_accepted_for_client_auth.ca.der",
            usage: eku, at: 0x1fed_f00d) == nil)
    }
}

@Suite("Client authentication (tests/client_auth.rs)")
struct ClientAuthTests {
    private func check(_ stem: String) -> WebPKIError? {
        checkCert(ee: "generated/\(stem).ee.der", ca: "generated/\(stem).ca.der", usage: .clientAuth, at: 0x1fed_f00d)
    }

    @Test func certWithNoEKUAcceptedForClientAuth() {
        #expect(check("cert_with_no_eku_accepted_for_client_auth") == nil)
    }

    @Test func certWithClientAuthEKUAcceptedForClientAuth() {
        #expect(check("cert_with_clientauth_eku_accepted_for_client_auth") == nil)
    }

    @Test func certWithBothEKUsAcceptedForClientAuth() {
        #expect(check("cert_with_both_ekus_accepted_for_client_auth") == nil)
    }

    @Test func certWithServerAuthEKURejectedForClientAuth() {
        let error = check("cert_with_serverauth_eku_rejected_for_client_auth")
        let context = RequiredEKUNotFoundContext(required: .clientAuth, present: [[1, 3, 6, 1, 5, 5, 7, 3, 1]])
        #expect(error == .requiredEKUNotFound(context))
        #expect(
            context.debugDescription
                == "RequiredEkuNotFoundContext { required: KeyPurposeId(1.3.6.1.5.5.7.3.2), present: [KeyPurposeId(1.3.6.1.5.5.7.3.1)] }"
        )
    }
}

@Suite("Amazon Trust Services chains (tests/amazon.rs, without CRLs)")
struct AmazonTests {
    @Test func amazon() throws {
        let anchors = try ["AmazonRootCA1.cer", "AmazonRootCA2.cer", "AmazonRootCA3.cer", "AmazonRootCA4.cer"]
            .map { try TrustAnchor(trustedCertificate: fixture("amazon/\($0)")) }
        let legacyAnchors = [try TrustAnchor(trustedCertificate: fixture("amazon/SFSRootCAG2.cer"))]
        let allAnchors = anchors + legacyAnchors
        let rootsAsIntermediates = (1...4).map { fixture("amazon/rootca\($0).cer") }
        let intermediates = ["r2m", "r4m", "e2m", "e3m"].flatMap { prefix in
            (1...4).map { fixture("amazon/\(prefix)0\($0).cer") }
        }
        let intermediatesLegacy = intermediates + rootsAsIntermediates

        func demo(_ kind: String, _ n: Int) -> ([UInt8], String) {
            let name = "\(kind).rootca\(n).demo.amazontrust.com"
            return (fixture("amazon/\(name).cer"), name)
        }
        let valid = (1...4).map { demo("valid", $0) }
        let revoked = (1...4).map { demo("revoked", $0) }
        let expired = (1...4).map { demo("expired", $0) }

        for (der, name) in valid + revoked + expired {
            let cert = try EndEntityCertificate(der: der)
            try cert.verifyIsValid(for: try ServerName(name))
        }

        let now: UInt64 = 1_740_304_936  // 2025-02-23T10:02:16Z
        for (der, _) in valid {
            #expect(throws: Never.self) {
                try verify(ee: der, anchors: anchors, intermediates: intermediates, at: now, usage: .serverAuth).get()
            }
            #expect(throws: Never.self) {
                try verify(ee: der, anchors: legacyAnchors, intermediates: intermediatesLegacy, at: now, usage: .serverAuth).get()
            }
            // The search should find the shortest path, to a current root.
            let path = try verify(ee: der, anchors: allAnchors, intermediates: intermediatesLegacy, at: now, usage: .serverAuth).get()
            #expect(anchors.contains(path.anchor))
        }
        // Without CRLs, revoked certificates verify.
        for (der, _) in revoked {
            #expect(throws: Never.self) {
                try verify(ee: der, anchors: anchors, intermediates: intermediates, at: now, usage: .serverAuth).get()
            }
        }
        for (der, _) in expired {
            let result = verify(ee: der, anchors: anchors, intermediates: intermediates, at: now, usage: .serverAuth)
            guard case .failure(.certExpired) = result else {
                Issue.record("expected certExpired, got \(result)")
                continue
            }
        }
    }
}
