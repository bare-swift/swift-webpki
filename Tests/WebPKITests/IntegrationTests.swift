// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

// Ported from tests/integration.rs in rustls-webpki 0.103.17.

import Testing
import WebPKI
import WebPKICrypto

private func verifyServer(
    ee: String, intermediates: [String] = [], ca: String, at seconds: UInt64
) throws(WebPKIError) -> VerifiedPath {
    let anchors = [try TrustAnchor(trustedCertificate: fixture(ca))]
    let cert = try EndEntityCertificate(der: fixture(ee))
    return try cert.verify(
        supportedAlgorithms: WebPKICrypto.allVerificationAlgorithms,
        trustAnchors: anchors,
        intermediates: intermediates.map { fixture($0) },
        time: time(seconds),
        usage: KeyUsage.serverAuth
    )
}

private func expectDNSNames(_ file: String, _ expected: [String]) {
    let cert = try! EndEntityCertificate(der: fixture(file))
    #expect(cert.validDNSNames == expected)
}

private func expectURINames(_ file: String, _ expected: [String]) {
    let cert = try! EndEntityCertificate(der: fixture(file))
    #expect(cert.validURINames == expected)
}

@Suite("Integration (tests/integration.rs)")
struct IntegrationTests {
    /// Netflix's chain is notable for being rooted at a Verisign v1 root.
    @Test func netflix() throws {
        _ = try verifyServer(ee: "netflix/ee.der", intermediates: ["netflix/inter.der"], ca: "netflix/ca.der", at: 1_492_441_716)
    }

    /// rustls/rustls#2448: an RSA signature whose algorithm leaves out NULL.
    @Test func sanofiRSASignatureWithAbsentAlgorithmParams() throws {
        _ = try verifyServer(ee: "sanofi/ee.der", intermediates: ["sanofi/inter.der"], ca: "sanofi/ca.der", at: 1_746_549_566)
    }

    /// A popular use of IP address subjectAltNames.
    @Test func cloudflareDNS() throws {
        let path = try verifyServer(
            ee: "cloudflare_dns/ee.der", intermediates: ["cloudflare_dns/inter.der"],
            ca: "cloudflare_dns/ca.der", at: 1_663_495_771
        )
        let cert = path.endEntity
        for name in ["cloudflare-dns.com", "wildcard.cloudflare-dns.com", "one.one.one.one"] {
            #expect(throws: Never.self) { try cert.verifyIsValid(for: try ServerName(name)) }
        }
        for address in [
            "1.1.1.1", "1.0.0.1", "162.159.36.1", "162.159.46.1",
            "2606:4700:4700:0000:0000:0000:0000:1111", "2606:4700:4700:0000:0000:0000:0000:1001",
            "2606:4700:4700:0000:0000:0000:0000:0064", "2606:4700:4700:0000:0000:0000:0000:6400",
        ] {
            #expect(throws: Never.self) { try cert.verifyIsValid(for: try ServerName(address)) }
        }
    }

    @Test func wpt() throws {
        _ = try verifyServer(ee: "wpt/ee.der", ca: "wpt/ca.der", at: 1_619_256_684)
    }

    @Test func ed25519() throws {
        _ = try verifyServer(ee: "ed25519/ee.der", ca: "ed25519/ca.der", at: 1_547_363_522)
    }

    @Test func criticalExtensions() throws {
        _ = try verifyServer(
            ee: "critical_extensions/ee-cert-noncrit-unknown-ext.der",
            intermediates: ["critical_extensions/ca-cert.der"],
            ca: "critical_extensions/root-cert.der", at: 1_670_779_098
        )
        #expect(throws: WebPKIError.unsupportedCriticalExtension) {
            try EndEntityCertificate(der: fixture("critical_extensions/ee-cert-crit-unknown-ext.der"))
        }
    }

    @Test func readRootWithZeroSerial() throws {
        _ = try TrustAnchor(trustedCertificate: fixture("misc/serial_zero.der"))
    }

    @Test func readRootWithNegativeSerial() throws {
        _ = try TrustAnchor(trustedCertificate: fixture("misc/serial_neg.der"))
    }

    @Test func readEndEntityWithNegativeSerial() throws {
        _ = try verifyServer(ee: "misc/serial_neg_ee.der", ca: "misc/serial_neg_ca.der", at: 1_667_401_500)
    }

    @Test func readEndEntityWithLargePositiveSerial() throws {
        _ = try EndEntityCertificate(der: fixture("misc/serial_large_positive.der"))
    }

    @Test func listNetflixNames() {
        expectDNSNames("netflix/ee.der", [
            "account.netflix.com", "ca.netflix.com", "netflix.ca", "netflix.com", "signup.netflix.com",
            "www.netflix.ca", "www1.netflix.com", "www2.netflix.com", "www3.netflix.com",
            "develop-stage.netflix.com", "release-stage.netflix.com", "www.netflix.com",
        ])
    }

    /// The Netflix certificate with its last name changed to `www.netflix:com`.
    @Test func invalidSubjectAltNames() {
        expectDNSNames("misc/invalid_subject_alternative_name.der", [
            "account.netflix.com", "ca.netflix.com", "netflix.ca", "netflix.com", "signup.netflix.com",
            "www.netflix.ca", "www1.netflix.com", "www2.netflix.com", "www3.netflix.com",
            "develop-stage.netflix.com", "release-stage.netflix.com",
        ])
    }

    @Test func wildcardSubjectAlternativeNames() {
        expectDNSNames("misc/dns_names_and_wildcards.der", [
            "account.netflix.com", "*.netflix.com", "netflix.ca", "netflix.com", "signup.netflix.com",
            "www.netflix.ca", "www1.netflix.com", "www2.netflix.com", "www3.netflix.com",
            "develop-stage.netflix.com", "release-stage.netflix.com", "www.netflix.com",
        ])
    }

    @Test func noSubjectAltNames() {
        expectDNSNames("misc/no_subject_alternative_name.der", [])
    }

    @Test func listURINames() {
        expectURINames("misc/uri_san_ee.der", [
            "https://example.com", "https://www.example.com/path", "spiffe://example.org/service",
        ])
    }

    @Test func noURINames() {
        expectURINames("misc/no_subject_alternative_name.der", [])
    }

    @Test func mixedSANTypes() throws {
        let cert = try EndEntityCertificate(der: fixture("misc/uri_san_ee.der"))
        #expect(cert.validDNSNames == ["example.com"])
        #expect(cert.validURINames == [
            "https://example.com", "https://www.example.com/path", "spiffe://example.org/service",
        ])
    }

    @Test func certTimeValidity() {
        let notBefore = time(1_478_563_200)
        let notAfter = time(1_541_203_199)
        let justBefore = time(notBefore.secondsSinceUnixEpoch - 1)
        let justAfter = time(notAfter.secondsSinceUnixEpoch + 1)
        #expect(throws: WebPKIError.certNotValidYet(time: justBefore, notBefore: notBefore)) {
            try verifyServer(ee: "netflix/ee.der", intermediates: ["netflix/inter.der"], ca: "netflix/ca.der", at: justBefore.secondsSinceUnixEpoch)
        }
        #expect(throws: WebPKIError.certExpired(time: justAfter, notAfter: notAfter)) {
            try verifyServer(ee: "netflix/ee.der", intermediates: ["netflix/inter.der"], ca: "netflix/ca.der", at: justAfter.secondsSinceUnixEpoch)
        }
    }

    @Test func anchorSPKI() throws {
        let anchor = try TrustAnchor(trustedCertificate: fixture("netflix/ca.der"))
        #expect(anchor.wrappedSubjectPublicKeyInfo.first == 0x30)  // starts with SEQUENCE
    }

    @Test func withSCTs() throws {
        let cert = try EndEntityCertificate(der: fixture("cloudflare_dns/ee.der"))
        let expected: [LogIDAndTimestamp] = [
            LogIDAndTimestamp(
                logID: [
                    41, 121, 190, 240, 158, 57, 57, 33, 240, 86, 115, 159, 99, 165, 119, 229, 190, 87,
                    125, 156, 96, 10, 248, 249, 77, 93, 38, 92, 37, 93, 199, 132,
                ],
                timestampMilliseconds: 1_635_197_764_079
            ),
            LogIDAndTimestamp(
                logID: [
                    81, 163, 176, 245, 253, 1, 121, 156, 86, 109, 184, 55, 120, 143, 12, 164, 122, 204,
                    27, 39, 203, 247, 158, 136, 66, 154, 13, 254, 212, 139, 5, 229,
                ],
                timestampMilliseconds: 1_635_197_764_090
            ),
            LogIDAndTimestamp(
                logID: [
                    65, 200, 202, 177, 223, 34, 70, 74, 16, 198, 161, 58, 9, 66, 135, 94, 78, 49, 139,
                    27, 3, 235, 235, 75, 199, 104, 240, 144, 98, 150, 6, 246,
                ],
                timestampMilliseconds: 1_635_197_764_024
            ),
        ]
        #expect(try cert.sctLogTimestamps().map { try $0.get() } == expected)
    }

    @Test func noSCTs() throws {
        let cert = try EndEntityCertificate(der: fixture("misc/uri_san_ee.der"))
        #expect(try cert.sctLogTimestamps().isEmpty)
    }
}
