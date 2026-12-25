// Ports of the unit tests in rustls-webpki src/subject_name/dns_name.rs and
// src/subject_name/ip_address.rs.

import Testing
@testable import WebPKI

private func bytes(_ s: String) -> ArraySlice<UInt8> { ArraySlice(s.utf8) }

private func outcome(_ body: () throws(WebPKIError) -> Bool) -> Result<Bool, WebPKIError> {
    do throws(WebPKIError) { return .success(try body()) } catch { return .failure(error) }
}

private enum DNSTables {
    static let presented_matches_reference: [(String, String, Result<Bool, WebPKIError>)] = [
        ("", "a", .failure(.malformedDNSIdentifier)),
        ("a", "a", .success(true)),
        ("b", "a", .success(false)),
        ("*.b.a", "c.b.a", .success(true)),
        ("*.b.a", "b.a", .success(false)),
        ("*.b.a", "b.a.", .success(false)),
        ("d.c.b.a", "d.c.b.a", .success(true)),
        ("d.*.b.a", "d.c.b.a", .failure(.malformedDNSIdentifier)),
        ("d.c*.b.a", "d.c.b.a", .failure(.malformedDNSIdentifier)),
        ("d.c*.b.a", "d.cc.b.a", .failure(.malformedDNSIdentifier)),
        ("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", .success(true)),
        ("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", .success(true)),
        ("aBc", "Abc", .success(true)),
        ("a1", "a1", .success(true)),
        ("example", "example", .success(true)),
        ("example.", "example.", .failure(.malformedDNSIdentifier)),
        ("example", "example.", .success(true)),
        ("example.", "example", .failure(.malformedDNSIdentifier)),
        ("example.com", "example.com", .success(true)),
        ("example.com.", "example.com.", .failure(.malformedDNSIdentifier)),
        ("example.com", "example.com.", .success(true)),
        ("example.com.", "example.com", .failure(.malformedDNSIdentifier)),
        ("example.com..", "example.com.", .failure(.malformedDNSIdentifier)),
        ("example.com..", "example.com", .failure(.malformedDNSIdentifier)),
        ("example.com...", "example.com.", .failure(.malformedDNSIdentifier)),
        ("x*.b.a", "xa.b.a", .failure(.malformedDNSIdentifier)),
        ("x*.b.a", "xna.b.a", .failure(.malformedDNSIdentifier)),
        ("x*.b.a", "xn-a.b.a", .failure(.malformedDNSIdentifier)),
        ("x*.b.a", "xn--a.b.a", .failure(.malformedDNSIdentifier)),
        ("xn*.b.a", "xn--a.b.a", .failure(.malformedDNSIdentifier)),
        ("xn-*.b.a", "xn--a.b.a", .failure(.malformedDNSIdentifier)),
        ("xn--*.b.a", "xn--a.b.a", .failure(.malformedDNSIdentifier)),
        ("xn*.b.a", "xn--a.b.a", .failure(.malformedDNSIdentifier)),
        ("xn-*.b.a", "xn--a.b.a", .failure(.malformedDNSIdentifier)),
        ("xn--*.b.a", "xn--a.b.a", .failure(.malformedDNSIdentifier)),
        ("xn---*.b.a", "xn--a.b.a", .failure(.malformedDNSIdentifier)),
        ("c*.b.a", "c.b.a", .failure(.malformedDNSIdentifier)),
        ("foo.com", "foo.com", .success(true)),
        ("f", "f", .success(true)),
        ("i", "h", .success(false)),
        ("*.foo.com", "bar.foo.com", .success(true)),
        ("*.test.fr", "www.test.fr", .success(true)),
        ("*.test.FR", "wwW.tESt.fr", .success(true)),
        (".uk", "f.uk", .failure(.malformedDNSIdentifier)),
        ("?.bar.foo.com", "w.bar.foo.com", .failure(.malformedDNSIdentifier)),
        ("(www|ftp).foo.com", "www.foo.com", .failure(.malformedDNSIdentifier)),
        ("www.foo.com\0", "www.foo.com", .failure(.malformedDNSIdentifier)),
        ("www.foo.com\0*.foo.com", "www.foo.com", .failure(.malformedDNSIdentifier)),
        ("ww.house.example", "www.house.example", .success(false)),
        ("www.test.org", "test.org", .success(false)),
        ("*.test.org", "test.org", .success(false)),
        ("*.org", "test.org", .failure(.malformedDNSIdentifier)),
        ("w*.bar.foo.com", "w.bar.foo.com", .failure(.malformedDNSIdentifier)),
        ("ww*ww.bar.foo.com", "www.bar.foo.com", .failure(.malformedDNSIdentifier)),
        ("ww*ww.bar.foo.com", "wwww.bar.foo.com", .failure(.malformedDNSIdentifier)),
        ("w*w.bar.foo.com", "wwww.bar.foo.com", .failure(.malformedDNSIdentifier)),
        ("w*w.bar.foo.c0m", "wwww.bar.foo.com", .failure(.malformedDNSIdentifier)),
        ("wa*.bar.foo.com", "WALLY.bar.foo.com", .failure(.malformedDNSIdentifier)),
        ("*Ly.bar.foo.com", "wally.bar.foo.com", .failure(.malformedDNSIdentifier)),
        ("*.test.de", "www.test.co.jp", .success(false)),
        ("*.jp", "www.test.co.jp", .failure(.malformedDNSIdentifier)),
        ("www.test.co.uk", "www.test.co.jp", .success(false)),
        ("www.*.co.jp", "www.test.co.jp", .failure(.malformedDNSIdentifier)),
        ("www.bar.foo.com", "www.bar.foo.com", .success(true)),
        ("*.foo.com", "www.bar.foo.com", .success(false)),
        ("*.*.foo.com", "www.bar.foo.com", .failure(.malformedDNSIdentifier)),
        ("www.bath.org", "www.bath.org", .success(true)),
        ("xn--poema-9qae5a.com.br", "xn--poema-9qae5a.com.br", .success(true)),
        ("*.xn--poema-9qae5a.com.br", "www.xn--poema-9qae5a.com.br", .success(true)),
        ("*.xn--poema-9qae5a.com.br", "xn--poema-9qae5a.com.br", .success(false)),
        ("xn--poema-*.com.br", "xn--poema-9qae5a.com.br", .failure(.malformedDNSIdentifier)),
        ("xn--*-9qae5a.com.br", "xn--poema-9qae5a.com.br", .failure(.malformedDNSIdentifier)),
        ("*--poema-9qae5a.com.br", "xn--poema-9qae5a.com.br", .failure(.malformedDNSIdentifier)),
        ("*.example.com", "foo.example.com", .success(true)),
        ("*.example.com", "bar.foo.example.com", .success(false)),
        ("*.example.com", "example.com", .success(false)),
        ("baz*.example.net", "baz1.example.net", .failure(.malformedDNSIdentifier)),
        ("*baz.example.net", "foobaz.example.net", .failure(.malformedDNSIdentifier)),
        ("b*z.example.net", "buzz.example.net", .failure(.malformedDNSIdentifier)),
        ("*.test.example", "www.test.example", .success(true)),
        ("*.example.co.uk", "test.example.co.uk", .success(true)),
        ("*.example", "test.example", .failure(.malformedDNSIdentifier)),
        ("*.co.uk", "example.co.uk", .success(true)),
        ("*.com", "foo.com", .failure(.malformedDNSIdentifier)),
        ("*.us", "foo.us", .failure(.malformedDNSIdentifier)),
        ("*", "foo", .failure(.malformedDNSIdentifier)),
        ("*.xn--poema-9qae5a.com.br", "www.xn--poema-9qae5a.com.br", .success(true)),
        ("*.example.xn--mgbaam7a8h", "test.example.xn--mgbaam7a8h", .success(true)),
        ("*.com.br", "xn--poema-9qae5a.com.br", .success(true)),
        ("*.xn--mgbaam7a8h", "example.xn--mgbaam7a8h", .failure(.malformedDNSIdentifier)),
        ("*.appspot.com", "www.appspot.com", .success(true)),
        ("*.s3.amazonaws.com", "foo.s3.amazonaws.com", .success(true)),
        ("*.*.com", "foo.example.com", .failure(.malformedDNSIdentifier)),
        ("*.bar.*.com", "foo.bar.example.com", .failure(.malformedDNSIdentifier)),
        ("foo.com.", "foo.com", .failure(.malformedDNSIdentifier)),
        ("foo.com", "foo.com.", .success(true)),
        ("foo.com.", "foo.com.", .failure(.malformedDNSIdentifier)),
        ("f.", "f", .failure(.malformedDNSIdentifier)),
        ("f", "f.", .success(true)),
        ("f.", "f.", .failure(.malformedDNSIdentifier)),
        ("*.bar.foo.com.", "www-3.bar.foo.com", .failure(.malformedDNSIdentifier)),
        ("*.bar.foo.com", "www-3.bar.foo.com.", .success(true)),
        ("*.bar.foo.com.", "www-3.bar.foo.com.", .failure(.malformedDNSIdentifier)),
        ("*.com.", "example.com", .failure(.malformedDNSIdentifier)),
        ("*.com", "example.com.", .failure(.malformedDNSIdentifier)),
        ("*.com.", "example.com.", .failure(.malformedDNSIdentifier)),
        ("*.", "foo.", .failure(.malformedDNSIdentifier)),
        ("*.", "foo", .failure(.malformedDNSIdentifier)),
        ("*.co.uk.", "foo.co.uk", .failure(.malformedDNSIdentifier)),
        ("*.co.uk.", "foo.co.uk.", .failure(.malformedDNSIdentifier)),
    ]

    static let presented_matches_constraint: [(String, String, Result<Bool, WebPKIError>)] = [
        (".", "", .failure(.malformedDNSIdentifier)),
        ("www.example.com.", "", .failure(.malformedDNSIdentifier)),
        ("www.example.com.", "www.example.com.", .failure(.malformedDNSIdentifier)),
        ("www.example.com", ".", .failure(.malformedNameConstraint)),
        ("www.example.com", "www.example.com.", .failure(.malformedNameConstraint)),
        ("www.example.com", "*.example.com", .failure(.malformedNameConstraint)),
        ("", "", .failure(.malformedDNSIdentifier)),
        ("example.com", "", .success(true)),
        ("*.example.com", "", .success(true)),
        ("www.example.com", ".example.com", .success(true)),
        ("www.example.com", ".EXAMPLE.COM", .success(true)),
        ("www.example.com", ".axample.com", .success(false)),
        ("www.example.com", ".xample.com", .success(false)),
        ("www.example.com", ".exampl.com", .success(false)),
        ("badexample.com", ".example.com", .success(false)),
        ("www.example.com", "example.com", .success(true)),
        ("www.example.com", "EXAMPLE.COM", .success(true)),
        ("www.example.com", "axample.com", .success(false)),
        ("www.example.com", "xample.com", .success(false)),
        ("www.example.com", "exampl.com", .success(false)),
        ("badexample.com", "example.com", .success(false)),
        ("*.example.com", ".example.com", .success(true)),
        ("*.example.com", "example.com", .success(true)),
        ("*.example.com", "www.example.com", .success(false)),
        ("*.example.com", "www.EXAMPLE.COM", .success(false)),
        ("*.example.com", "www.axample.com", .success(false)),
        ("*.example.com", ".xample.com", .success(false)),
        ("*.example.com", "xample.com", .success(false)),
        ("*.example.com", ".exampl.com", .success(false)),
        ("*.example.com", "exampl.com", .success(false)),
        ("www.example.com", "www.example.com", .success(true)),
    ]

    static let wildcard_constraint_containment: [(String, String, Result<Bool, WebPKIError>)] = [
        ("*.example.com", "www.example.com", .success(false)),
        ("*.www.example.com", "www.example.com", .success(true)),
        ("*.example.com", "a.b.example.com", .success(false)),
        ("*.b.example.com", "a.b.example.com", .success(false)),
    ]

    static let wildcard_excluded_intersection: [(String, String, Result<Bool, WebPKIError>)] = [
        ("*.example.com", "example.com", .success(true)),
        ("*.example.com", ".example.com", .success(true)),
        ("*.example.com", "www.example.com", .success(true)),
        ("*.example.com", "www.EXAMPLE.COM", .success(true)),
        ("*.example.com", "a.b.example.com", .success(false)),
        ("*.example.com", "www.other.com", .success(false)),
    ]

}

@Suite("DNS name matching")
struct DNSNameMatchingTests {
    @Test func presentedMatchesReference() {
        for (presented, reference, expected) in DNSTables.presented_matches_reference {
            let actual = outcome { () throws(WebPKIError) in
                try presentedIDMatchesReferenceID(bytes(presented), role: .reference, bytes(reference))
            }
            #expect(actual == expected, "presented \(presented.debugDescription), reference \(reference.debugDescription)")
        }
    }

    @Test func presentedMatchesConstraint() {
        for (presented, constraint, expected) in DNSTables.presented_matches_constraint {
            let actual = outcome { () throws(WebPKIError) in
                try presentedIDMatchesReferenceID(bytes(presented), role: .nameConstraint(.permitted), bytes(constraint))
            }
            #expect(actual == expected, "presented \(presented.debugDescription), constraint \(constraint.debugDescription)")
        }
    }

    @Test func wildcardSANNotContainedInConstraint() {
        for (presented, constraint, expected) in DNSTables.wildcard_constraint_containment {
            let actual = outcome { () throws(WebPKIError) in
                try presentedIDMatchesReferenceID(bytes(presented), role: .nameConstraint(.permitted), bytes(constraint))
            }
            #expect(actual == expected, "presented \(presented), constraint \(constraint)")
        }
    }

    @Test func wildcardSANCouldMatchExcludedSubtree() {
        for (presented, constraint, expected) in DNSTables.wildcard_excluded_intersection {
            let actual = outcome { () throws(WebPKIError) in
                try presentedIDMatchesReferenceID(bytes(presented), role: .nameConstraint(.excluded), bytes(constraint))
            }
            #expect(actual == expected, "presented \(presented), constraint \(constraint)")
        }
    }
}

private let v6Net: [UInt8] = [0x20, 0x01, 0x0D, 0xB8, 0xAB, 0xCD, 0x00, 0x12]
private let v6Constraint: [UInt8] = v6Net + [UInt8](repeating: 0, count: 8)
    + [UInt8](repeating: 0xFF, count: 8) + [UInt8](repeating: 0, count: 8)
private let v4Constraint: [UInt8] = [0xC0, 0x00, 0x02, 0x00, 0xFF, 0xFF, 0xFF, 0x00]

private func ipConstraint(_ name: [UInt8], _ constraint: [UInt8]) -> Result<Bool, WebPKIError> {
    outcome { () throws(WebPKIError) in try ipPresentedIDMatchesConstraint(name[...], constraint[...]) }
}

@Suite("IP address matching")
struct IPAddressMatchingTests {
    @Test func presentedIDMatchesConstraintIPv4() {
        #expect(ipConstraint([0xC0, 0x00, 0x02, 0x00], v4Constraint) == .success(true))
        #expect(ipConstraint([0xC0, 0x00, 0x02, 0x01], v4Constraint) == .success(true))
        #expect(ipConstraint([0xC0, 0x00, 0x02, 0xFF], v4Constraint) == .success(true))
        #expect(ipConstraint([0xC0, 0x00, 0x01, 0xFF], v4Constraint) == .success(false))
        #expect(ipConstraint([0xC0, 0x00, 0x03, 0x00], v4Constraint) == .success(false))
        #expect(ipConstraint([0xC0, 0x00, 0x02], v4Constraint) == .failure(.badDER))
        #expect(ipConstraint([0xC0, 0x00, 0x02, 0x00, 0x00], v4Constraint) == .failure(.badDER))
        #expect(ipConstraint([0xC0, 0x00, 0x02, 0x00], Array(v4Constraint.dropLast()))
            == .failure(.invalidNetworkMaskConstraint))
        #expect(ipConstraint([0xC0, 0x00, 0x02, 0x00], v4Constraint + [0x00])
            == .failure(.invalidNetworkMaskConstraint))
        #expect(ipConstraint([0xC0, 0x00, 0x02, 0x00], v6Constraint) == .success(false))
    }

    @Test func presentedIDMatchesConstraintIPv6() {
        let zeros = [UInt8](repeating: 0, count: 8)
        #expect(ipConstraint(v6Net + zeros, v6Constraint) == .success(true))
        #expect(ipConstraint(v6Net + [0, 0, 0, 0, 0, 0, 0, 1], v6Constraint) == .success(true))
        #expect(ipConstraint(v6Net + [UInt8](repeating: 0xFF, count: 8), v6Constraint) == .success(true))
        #expect(ipConstraint([0x20, 0x01, 0x0D, 0xB8, 0xAB, 0xCD, 0x00, 0x11] + zeros, v6Constraint) == .success(false))
        #expect(ipConstraint([0x20, 0x01, 0x0D, 0xB8, 0xAB, 0xCD, 0x00, 0x13] + zeros, v6Constraint) == .success(false))
        #expect(ipConstraint(v6Net + [0, 0, 0, 0, 0, 0, 0], v6Constraint) == .failure(.badDER))
        #expect(ipConstraint(v6Net + zeros + [0], v6Constraint) == .failure(.badDER))
        #expect(ipConstraint(v6Net + zeros, Array(v6Constraint.dropLast())) == .failure(.invalidNetworkMaskConstraint))
        #expect(ipConstraint(v6Net + zeros, v6Constraint + [0]) == .failure(.invalidNetworkMaskConstraint))
        #expect(ipConstraint(v6Net + zeros, v4Constraint) == .success(false))
    }

    @Test func presentedIDMatchesReferenceID() {
        let sixteen: [UInt8] = Array(1...16)
        #expect(!ipPresentedIDMatchesReferenceID([], []))
        #expect(!ipPresentedIDMatchesReferenceID([0x01], []))
        #expect(!ipPresentedIDMatchesReferenceID([], [0x01]))
        #expect(ipPresentedIDMatchesReferenceID([1, 2, 3, 4], [1, 2, 3, 4]))
        #expect(!ipPresentedIDMatchesReferenceID(sixteen[...], [1, 2, 3, 4]))
        #expect(!ipPresentedIDMatchesReferenceID([1, 2, 3, 4], sixteen[...]))
        #expect(ipPresentedIDMatchesReferenceID(sixteen[...], sixteen[...]))
    }

    @Test func presentedIDMatchesConstraintRejectsIncorrectLengthArguments() {
        func z(_ n: Int) -> [UInt8] { [UInt8](repeating: 0, count: n) }
        func f(_ n: Int) -> [UInt8] { [UInt8](repeating: 0xFF, count: n) }
        #expect(ipConstraint(z(3), []) == .failure(.badDER))
        #expect(ipConstraint(z(5), []) == .failure(.badDER))
        #expect(ipConstraint(z(15), []) == .failure(.badDER))
        #expect(ipConstraint(z(17), []) == .failure(.badDER))
        #expect(ipConstraint(z(4), z(4) + f(3)) == .failure(.invalidNetworkMaskConstraint))
        #expect(ipConstraint(z(4), z(4) + f(4) + z(1)) == .failure(.invalidNetworkMaskConstraint))
        #expect(ipConstraint(z(16), z(16) + f(15)) == .failure(.invalidNetworkMaskConstraint))
        #expect(ipConstraint(z(16), z(16) + f(17)) == .failure(.invalidNetworkMaskConstraint))
        #expect(ipConstraint(z(4), z(16) + f(16)) == .success(false))
        #expect(ipConstraint(z(16), z(4) + f(4)) == .success(false))
    }

    static let presentedMatchesConstraintTable: [([UInt8], [UInt8], Result<Bool, WebPKIError>)] = [
        ([32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [8, 8, 8, 8, 255, 255, 255, 255], .success(false)),  // 2001:db8:: in 8.8.8.8/255.255.255.255
        ([8, 8, 8, 8], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .success(false)),  // 8.8.8.8 in 2001:db8::/ffff::
        ([8, 8, 8, 8], [8, 8, 8, 8, 255, 255, 255, 1], .failure(.invalidNetworkMaskConstraint)),  // 8.8.8.8 in 8.8.8.8/255.255.255.1
        ([8, 8, 8, 8], [8, 8, 8, 8, 255, 255, 0, 255], .failure(.invalidNetworkMaskConstraint)),  // 8.8.8.8 in 8.8.8.8/255.255.0.255
        ([8, 8, 8, 8], [8, 8, 8, 8, 255, 0, 255, 255], .failure(.invalidNetworkMaskConstraint)),  // 8.8.8.8 in 8.8.8.8/255.0.255.255
        ([8, 8, 8, 8], [8, 8, 8, 8, 0, 255, 255, 255], .failure(.invalidNetworkMaskConstraint)),  // 8.8.8.8 in 8.8.8.8/0.255.255.255
        ([8, 8, 8, 8], [8, 8, 8, 8, 1, 255, 255, 255], .failure(.invalidNetworkMaskConstraint)),  // 8.8.8.8 in 8.8.8.8/1.255.255.255
        ([8, 8, 8, 8], [8, 8, 8, 8, 128, 128, 128, 128], .failure(.invalidNetworkMaskConstraint)),  // 8.8.8.8 in 8.8.8.8/128.128.128.128
        ([8, 8, 8, 8], [8, 8, 8, 8, 255, 255, 255, 255], .success(true)),  // 8.8.8.8 in 8.8.8.8/255.255.255.255
        ([8, 8, 8, 9], [8, 8, 8, 8, 255, 255, 255, 255], .success(false)),  // 8.8.8.9 in 8.8.8.8/255.255.255.255
        ([8, 8, 8, 9], [8, 8, 8, 8, 255, 255, 255, 254], .success(true)),  // 8.8.8.9 in 8.8.8.8/255.255.255.254
        ([8, 8, 8, 10], [8, 8, 8, 8, 255, 255, 255, 254], .success(false)),  // 8.8.8.10 in 8.8.8.8/255.255.255.254
        ([8, 8, 8, 10], [8, 8, 8, 8, 255, 255, 255, 0], .success(true)),  // 8.8.8.10 in 8.8.8.8/255.255.255.0
        ([8, 8, 15, 10], [8, 8, 8, 8, 255, 255, 248, 0], .success(true)),  // 8.8.15.10 in 8.8.8.8/255.255.248.0
        ([8, 8, 16, 10], [8, 8, 8, 8, 255, 255, 248, 0], .success(false)),  // 8.8.16.10 in 8.8.8.8/255.255.248.0
        ([8, 8, 16, 10], [8, 8, 8, 8, 255, 255, 0, 0], .success(true)),  // 8.8.16.10 in 8.8.8.8/255.255.0.0
        ([8, 31, 16, 10], [8, 8, 8, 8, 255, 224, 0, 0], .success(true)),  // 8.31.16.10 in 8.8.8.8/255.224.0.0
        ([8, 32, 16, 10], [8, 8, 8, 8, 255, 224, 0, 0], .success(false)),  // 8.32.16.10 in 8.8.8.8/255.224.0.0
        ([8, 32, 16, 10], [8, 8, 8, 8, 255, 0, 0, 0], .success(true)),  // 8.32.16.10 in 8.8.8.8/255.0.0.0
        ([63, 32, 16, 10], [8, 8, 8, 8, 192, 0, 0, 0], .success(true)),  // 63.32.16.10 in 8.8.8.8/192.0.0.0
        ([64, 32, 16, 10], [8, 8, 8, 8, 192, 0, 0, 0], .success(false)),  // 64.32.16.10 in 8.8.8.8/192.0.0.0
        ([64, 32, 16, 10], [8, 8, 8, 8, 0, 0, 0, 0], .success(true)),  // 64.32.16.10 in 8.8.8.8/0.0.0.0
        ([32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 254, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .failure(.invalidNetworkMaskConstraint)),  // 2001:db8:: in 2001:db8::/fffe:ffff::
        ([32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 253, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .failure(.invalidNetworkMaskConstraint)),  // 2001:db8:: in 2001:db8::/ffff:fdff::
        ([32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 254, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .failure(.invalidNetworkMaskConstraint)),  // 2001:db8:: in 2001:db8::/ffff:feff::
        ([32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 252, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .failure(.invalidNetworkMaskConstraint)),  // 2001:db8:: in 2001:db8::/ffff:fcff::
        ([32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .failure(.invalidNetworkMaskConstraint)),  // 2001:db8:: in 2001:db8::/7fff:ffff::
        ([32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .success(true)),  // 2001:db8:: in 2001:db8::/ffff:ffff::
        ([32, 1, 13, 185, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .success(false)),  // 2001:db9:: in 2001:db8::/ffff:ffff::
        ([32, 1, 13, 185, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 254, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .success(true)),  // 2001:db9:: in 2001:db8::/ffff:fffe::
        ([32, 1, 13, 186, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 254, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .success(false)),  // 2001:dba:: in 2001:db8::/ffff:fffe::
        ([32, 1, 13, 186, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .success(true)),  // 2001:dba:: in 2001:db8::/ffff:ff00::
        ([32, 1, 13, 202, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 254, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .success(true)),  // 2001:dca:: in 2001:db8::/ffff:fe00::
        ([32, 1, 15, 202, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 254, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .success(false)),  // 2001:fca:: in 2001:db8::/ffff:fe00::
        ([32, 1, 15, 202, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .success(true)),  // 2001:fca:: in 2001:db8::/ffff:0000::
        ([32, 0, 15, 202, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 254, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .success(true)),  // 2000:fca:: in 2001:db8::/fffe:0000::
        ([32, 3, 15, 202, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 254, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .success(false)),  // 2003:fca:: in 2001:db8::/fffe:0000::
        ([32, 3, 15, 202, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .success(true)),  // 2003:fca:: in 2001:db8::/ff00:0000::
        ([16, 3, 15, 202, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 224, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .success(false)),  // 1003:fca:: in 2001:db8::/e000:0000::
        ([16, 3, 15, 202, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], .success(true)),  // 1003:fca:: in 2001:db8::/0000:0000::
    ]

    @Test func presentedMatchesConstraint() {
        for (presented, constraint, expected) in Self.presentedMatchesConstraintTable {
            #expect(ipConstraint(presented, constraint) == expected, "\(presented) in \(constraint)")
        }
    }
}
