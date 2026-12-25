// Ports of the unit tests in rustls-webpki src/cert.rs, src/rpk_entity.rs,
// src/subject_name/mod.rs, src/end_entity.rs, src/trust_anchor.rs and
// src/verify_cert.rs. Certificates the crate makes with rcgen at run time
// come from scripts/generate-fixtures.py (Fixtures/generated/).

import Testing
@testable import WebPKI
import WebPKICrypto

private func cert(_ name: String) throws -> Certificate {
    try Certificate(der: fixture(name))
}

private func generated(_ stem: String) -> [UInt8] {
    fixture("generated/\(stem).der")
}

/// The URIs in a distribution point's full name.
private func uris(_ point: CRLDistributionPoint) throws -> [String] {
    guard case .fullName(let names)? = try point.names() else {
        Issue.record("expected a full name")
        return []
    }
    return try names.map { result in
        guard case .uniformResourceIdentifier(let uri) = try result.get() else {
            Issue.record("unexpected general name type")
            return ""
        }
        return String(decoding: uri, as: UTF8.self)
    }
}

private func points(_ c: Certificate) throws -> [CRLDistributionPoint] {
    guard let points = c.crlDistributionPoints else {
        Issue.record("missing distribution points extension")
        return []
    }
    return try points.map { try $0.get() }
}

@Suite("Certificate parsing")
struct CertTests {
    @Test func serialRead() throws {
        #expect(try cert("misc/serial_neg_ee.der").serial == [255, 33, 82, 65, 17])
        #expect(try cert("misc/serial_large_positive.der").serial == [
            0, 230, 9, 254, 122, 234, 0, 104, 140, 224, 36, 180, 237, 32, 27, 31, 239, 82, 180, 68, 209,
        ])
    }

    @Test func spkiRead() throws {
        #expect(try cert("ed25519/ee.der").subjectPublicKeyInfo == [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0xfe, 0x5a,
            0x1e, 0x36, 0x6c, 0x17, 0x27, 0x5b, 0xf1, 0x58, 0x1e, 0x3a, 0x0e, 0xe6, 0x56, 0x29,
            0x8d, 0x9e, 0x1b, 0x3f, 0xd3, 0x3f, 0x96, 0x46, 0xef, 0xbf, 0x04, 0x6b, 0xc7, 0x3d,
            0x47, 0x5c,
        ])
    }

    @Test func crlDistributionPointNetflix() throws {
        #expect(try cert("netflix/ee.der").crlDistributionPoints == nil)
        let all = try points(try cert("netflix/inter.der"))
        try #require(all.count == 1)
        #expect(all[0].reasons == nil)
        #expect(all[0].crlIssuer == nil)
        #expect(try uris(all[0]) == ["http://s.symcb.com/pca3-g3.crl"])
    }

    @Test func crlDistributionPointWithReasons() throws {
        let all = try points(try cert("crl_distrib_point/with_reasons.der"))
        try #require(all.count == 1)
        let reasons = try #require(all[0].reasons)
        // RevocationReason: keyCompromise = 1, affiliationChanged = 3. The
        // crate's RevocationReason::iter covers 0 through 10.
        for bit in 0...10 {
            #expect(reasons.bitSet(bit) == [1, 3].contains(bit), "bit \(bit)")
        }
    }

    @Test func crlDistributionPointWithCRLIssuer() throws {
        let all = try points(try cert("crl_distrib_point/with_crl_issuer.der"))
        try #require(all.count == 1)
        #expect(all[0].crlIssuer != nil)
        #expect(all[0].distributionPoint == nil)
        #expect(all[0].reasons == nil)
    }

    @Test func crlDistributionPointBadDER() throws {
        let all = try #require(try cert("crl_distrib_point/unknown_tag.der").crlDistributionPoints)
        guard case .failure(.badDER)? = all.first(where: { if case .failure = $0 { true } else { false } }) else {
            Issue.record("expected badDER")
            return
        }
    }

    @Test func crlDistributionPointOnlyReasons() throws {
        let all = try #require(try cert("crl_distrib_point/only_reasons.der").crlDistributionPoints)
        guard case .failure(.malformedExtensions)? = all.first(where: { if case .failure = $0 { true } else { false } }) else {
            Issue.record("expected malformedExtensions")
            return
        }
    }

    @Test func crlDistributionPointNameRelativeToIssuer() throws {
        let all = try points(try cert("crl_distrib_point/dp_name_relative_to_issuer.der"))
        try #require(all.count == 1)
        #expect(all[0].crlIssuer == nil)
        #expect(all[0].reasons == nil)
        guard case .nameRelativeToCRLIssuer? = try all[0].names() else {
            Issue.record("expected a name relative to the CRL issuer")
            return
        }
    }

    @Test func crlDistributionPointUnknownNameTag() throws {
        let all = try points(try cert("crl_distrib_point/unknown_dp_name_tag.der"))
        try #require(all.count == 1)
        #expect(throws: WebPKIError.badDER) { try all[0].names() }
    }

    @Test func crlDistributionPointMultiple() throws {
        let all = try points(try cert("crl_distrib_point/multiple_distribution_points.der"))
        try #require(all.count == 2)
        #expect(try uris(all[0]) + uris(all[1]) == [
            "http://example.com/crl.1.der",
            "http://example.com/crl.2.der",
            "http://example.com/crl.3.der",
        ])
    }
}

@Suite("Raw public keys")
struct RawPublicKeyTests {
    @Test func eeReadForRPK() {
        #expect(throws: WebPKIError.trailingData(.bitString)) {
            try RawPublicKeyEntity(subjectPublicKeyInfo: fixture("ed25519/ee.der"))
        }
    }

    @Test func spkiReadForRPK() throws {
        let rpk = try RawPublicKeyEntity(subjectPublicKeyInfo: fixture("ed25519/ee-pubkey.der"))
        #expect(Array(rpk.spki) == [
            0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0xfe, 0x5a, 0x1e, 0x36,
            0x6c, 0x17, 0x27, 0x5b, 0xf1, 0x58, 0x1e, 0x3a, 0x0e, 0xe6, 0x56, 0x29, 0x8d, 0x9e,
            0x1b, 0x3f, 0xd3, 0x3f, 0x96, 0x46, 0xef, 0xbf, 0x04, 0x6b, 0xc7, 0x3d, 0x47, 0x5c,
        ])
    }
}

@Suite("Subject names")
struct SubjectNameTests {
    @Test func debugNames() {
        #expect(String(reflecting: GeneralName.dnsName(ArraySlice("example.com".utf8))) == "DnsName(\"example.com\")")
        #expect(String(reflecting: GeneralName.directoryName) == "DirectoryName")
        #expect(String(reflecting: GeneralName.ipAddress([192, 0, 2, 1])) == "IpAddress(192.0.2.1)")
        #expect(String(reflecting: GeneralName.ipAddress([0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0d, 0xb8]))
            == "IpAddress(2001::db8)")
        #expect(String(reflecting: GeneralName.ipAddress([1, 2, 3, 4, 5, 6]))
            == "IpAddress([invalid: 01, 02, 03, 04, 05, 06])")
        #expect(String(reflecting: GeneralName.uniformResourceIdentifier(ArraySlice("https://example.com".utf8)))
            == "UniformResourceIdentifier(\"https://example.com\")")
        #expect(String(reflecting: GeneralName.unsupported(0x66)) == "Unsupported(0x66)")
    }

    @Test func nameIterEndAfterError() {
        var iter = NameIterator([0x30])
        guard case .failure(.badDER)? = iter.next() else {
            Issue.record("expected badDER")
            return
        }
        #expect(iter.next() == nil)
    }
}

@Suite("End entities and trust anchors")
struct EndEntityAndAnchorTests {
    @Test func printableStringCommonName() throws {
        let ee = try EndEntityCertificate(der: generated("printable_string_common_name.ee"))
        #expect(ee.validDNSNames == ["test.example.com"])
    }

    @Test func emptySequenceCommonName() throws {
        let ee = try EndEntityCertificate(der: fixture("misc/empty_sequence_common_name.der"))
        #expect(ee.validDNSNames == ["example.com"])
    }

    @Test func anchorIgnoresCriticalExtensionWithUnknownOID() throws {
        _ = try TrustAnchor(trustedCertificate: generated("critical_unknown_oid"))
    }

    @Test func anchorIgnoresCriticalExtensionWithUnknownIDCEOID() throws {
        _ = try TrustAnchor(trustedCertificate: generated("critical_unknown_id_ce_oid"))
    }
}

// MARK: - src/verify_cert.rs

private let verifyTime = UnixTime(secondsSinceUnixEpoch: 0x1fed_f00d)

private func verifyChain(
    anchors: [TrustAnchor],
    intermediates: [[UInt8]],
    endEntity: EndEntityCertificate,
    verifyPath: ((VerifiedPath) throws(WebPKIError) -> Void)? = nil,
    budget: Budget = Budget(),
    distrustedSPKIs: [[UInt8]] = distrustedSPKIs
) -> Result<VerifiedPath, PathError> {
    ChainOptions(
        eku: KeyUsage.serverAuth,
        supportedAlgorithms: WebPKICrypto.allVerificationAlgorithms,
        trustAnchors: anchors,
        intermediates: intermediates,
        distrustedSPKIs: distrustedSPKIs
    ).buildChainResult(endEntity, time: verifyTime, verifyPath: verifyPath, budget: budget)
}

private func anchor(_ stem: String) throws -> TrustAnchor {
    try TrustAnchor(trustedCertificate: generated(stem))
}

private func endEntity(_ stem: String) throws -> EndEntityCertificate {
    try EndEntityCertificate(der: generated(stem))
}

@Suite("Path building")
struct VerifyCertTests {
    @Test func roundtrip() {
        // 2.999.3 -> 1079.3 -> [0x84, 0x37, 0x3]
        #expect(decodeOID([0x84, 0x37, 0x3]) == [2, 999, 3])
    }

    @Test func oidDecoding() {
        #expect(KeyUsage.serverAuth.oidValues == KeyUsage.serverAuthRepr)
        #expect(KeyUsage.clientAuth.oidValues == KeyUsage.clientAuthRepr)
    }

    @Test func ekuFailEmpty() {
        let usage = KeyUsage.required(KeyPurposeID.serverAuth.oid)
        #expect(throws: WebPKIError.requiredEKUNotFound(RequiredEKUNotFoundContext(required: usage, present: []))) {
            try usage.validate(KeyPurposeIDs(Reader([][...])))
        }
    }

    @Test func ekuFailEmptyWithOptional() {
        var empty: Reader? = Reader([][...])
        #expect(throws: WebPKIError.emptyEKUExtension) {
            try checkEKU(&empty, KeyUsage.requiredIfPresent(KeyPurposeID.serverAuth.oid))
        }
    }

    @Test func ekuKeyPurposeID() {
        #expect(KeyUsage.requiredIfPresent(KeyPurposeID.serverAuth.oid).purpose == KeyPurposeID.serverAuth)
    }

    @Test func tooManySignatures() throws {
        let intermediates = (0..<5).map { generated("too_many_signatures.int\($0)") }
        let result = verifyChain(
            anchors: [try anchor("too_many_signatures.ca")],
            intermediates: intermediates,
            endEntity: try endEntity("too_many_signatures.ee"))
        guard case .failure(let e) = result, e.isStop, e.error == .maximumSignatureChecksExceeded else {
            Issue.record("expected a stop with maximumSignatureChecksExceeded, got \(result)")
            return
        }
    }

    @Test func tooManyPathCalls() throws {
        let intermediates = [generated("too_many_path_calls.ta")]
            + (0..<10).map { generated("too_many_path_calls.int\($0)") }
        let result = verifyChain(
            anchors: [try anchor("too_many_path_calls.ta")],
            intermediates: intermediates,
            endEntity: try endEntity("too_many_path_calls.ee"))
        guard case .failure(let e) = result, e.isStop, e.error == .maximumPathBuildCallsExceeded else {
            Issue.record("expected a stop with maximumPathBuildCallsExceeded, got \(result)")
            return
        }
    }

    private func linearChain(_ length: Int) throws -> Result<VerifiedPath, PathError> {
        let ta = try anchor("linear_\(length).ca")
        let ee = try endEntity("linear_\(length).ee")
        let chain = (0..<length).map { generated("linear_\(length).int\($0)") }
        let chainCerts = try chain.map { try Certificate(der: $0) }
        return verifyChain(anchors: [ta], intermediates: chain, endEntity: ee) { (path: VerifiedPath) throws(WebPKIError) in
            #expect(path.anchor.subject == ta.subject)
            #expect(path.endEntity.subject == ee.subject)
            #expect(path.intermediateCertificates.count == length)
            for (c, expected) in zip(path.intermediateCertificates.reversed(), chainCerts) {
                #expect(c.subject == expected.subject)
                #expect(c.der == expected.der)
            }
            for (c, expected) in zip(path.intermediateCertificates, chainCerts.reversed()) {
                #expect(c.subject == expected.subject)
                #expect(c.der == expected.der)
            }
        }
    }

    @Test func longestAllowedPath() throws {
        for length in 1...6 {
            guard case .success = try linearChain(length) else {
                Issue.record("chain of \(length) failed")
                continue
            }
        }
    }

    @Test func pathTooLong() throws {
        let result = try linearChain(7)
        guard case .failure(let e) = result, !e.isStop, e.error == .maximumPathDepthExceeded else {
            Issue.record("expected a continue with maximumPathDepthExceeded, got \(result)")
            return
        }
    }

    @Test func nameConstraintBudget() throws {
        let anchors = [try anchor("name_constraint_budget.ca")]
        let intermediates = (0..<5).map { generated("name_constraint_budget.int\($0)") }
        let ee = try endEntity("name_constraint_budget.ee")

        var passing = Budget()
        passing.nameConstraintComparisons = 3
        let path = try verifyChain(anchors: anchors, intermediates: intermediates, endEntity: ee, budget: passing).get()
        #expect(path.anchor.subject == anchors[0].subject)

        var failing = Budget()
        failing.nameConstraintComparisons = 2
        let result = verifyChain(anchors: anchors, intermediates: intermediates, endEntity: ee, budget: failing)
        guard case .failure(let e) = result, e.isStop, e.error == .maximumNameConstraintComparisonsExceeded else {
            Issue.record("expected a stop with maximumNameConstraintComparisonsExceeded, got \(result)")
            return
        }
    }

    @Test func rejectCandidatePath() throws {
        let taCert = try Certificate(der: generated("reject_candidate_path.ta"))
        let anchors = [try anchor("reject_candidate_path.ta")]
        let a = try Certificate(der: generated("reject_candidate_path.a"))
        let c = try Certificate(der: generated("reject_candidate_path.c"))
        let intermediates = ["a", "c", "b_a", "b_c"].map { generated("reject_candidate_path.\($0)") }
        let ee = try endEntity("reject_candidate_path.ee")

        let path = try verifyChain(anchors: anchors, intermediates: intermediates, endEntity: ee).get()
        try #require(path.intermediateCertificates.count == 2)
        #expect(path.intermediateCertificates[0].issuer == a.subject)
        #expect(path.intermediateCertificates[1].issuer == taCert.subject)

        let rejectA = { (path: VerifiedPath) throws(WebPKIError) in
            for intermediate in path.intermediateCertificates where intermediate.issuer == a.subject {
                throw .unknownIssuer
            }
        }
        let other = try verifyChain(anchors: anchors, intermediates: intermediates, endEntity: ee, verifyPath: rejectA).get()
        try #require(other.intermediateCertificates.count == 2)
        #expect(other.intermediateCertificates[0].issuer == c.subject)
        #expect(other.intermediateCertificates[1].issuer == taCert.subject)
    }

    @Test func distrustedSPKI() throws {
        func spki(_ stem: String) throws -> [UInt8] { try anchor("distrusted_spki.\(stem)").subjectPublicKeyInfo }
        func der(_ stem: String) -> [UInt8] { generated("distrusted_spki.\(stem)") }
        let ee = try endEntity("distrusted_spki.ee")
        let anchors = [try anchor("distrusted_spki.root")]

        func verify(_ intermediates: [[UInt8]], _ anchors: [TrustAnchor], _ distrusted: [[UInt8]]) -> Result<Int, WebPKIError> {
            verifyChain(anchors: anchors, intermediates: intermediates, endEntity: ee, distrustedSPKIs: distrusted)
                .map(\.intermediateCertificates.count)
                .mapError(\.error)
        }

        var intermediates = [der("unrelated"), der("intermediate"), der("issuing")]
        #expect(verify(intermediates, anchors, distrustedSPKIs) == .success(2))

        for stem in ["root", "issuing", "intermediate", "ee"] {
            #expect(verify(intermediates, anchors, [try spki(stem)]) == .failure(.certDistrusted), "\(stem)")
        }
        #expect(verify(intermediates, anchors, [try spki("unrelated")]) == .success(2))

        intermediates = [der("intermediate"), der("issuing"), der("cross_signed")]
        #expect(verify(intermediates, anchors, [try spki("issuing")]) == .success(1))
        #expect(verify(intermediates, anchors, [try spki("intermediate")]) == .failure(.certDistrusted))
        #expect(verify([der("intermediate")], [], [try spki("intermediate")]) == .failure(.certDistrusted))
    }
}
