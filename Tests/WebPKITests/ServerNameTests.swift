// Ports of the server name tests in rustls-pki-types 1.16.0
// src/server_name.rs, whose ServerName, DnsName and IpAddr this package
// carries as ServerName, DNSName and IPAddress.

import Testing
@testable import WebPKI

private enum Tables {
    static let dnsNames: [(String, Bool)] = [
        ("", false),
        ("localhost", true),
        ("LOCALHOST", true),
        (".localhost", false),
        ("..localhost", false),
        ("1.2.3.4", false),
        ("127.0.0.1", false),
        ("absolute.", true),
        ("absolute..", false),
        ("multiple.labels.absolute.", true),
        ("foo.bar.com", true),
        ("infix-hyphen-allowed.com", true),
        ("-prefixhypheninvalid.com", false),
        ("suffixhypheninvalid--", false),
        ("suffixhypheninvalid-.com", false),
        ("foo.lastlabelendswithhyphen-", false),
        ("infix_underscore_allowed.com", true),
        ("_prefixunderscorevalid.com", true),
        ("labelendswithnumber1.bar.com", true),
        ("xn--bcher-kva.example", true),
        ("sixtythreesixtythreesixtythreesixtythreesixtythreesixtythreesix.com", true),
        ("sixtyfoursixtyfoursixtyfoursixtyfoursixtyfoursixtyfoursixtyfours.com", false),
        ("012345678901234567890123456789012345678901234567890123456789012.com", true),
        ("0123456789012345678901234567890123456789012345678901234567890123.com", false),
        ("01234567890123456789012345678901234567890123456789012345678901-.com", false),
        ("012345678901234567890123456789012345678901234567890123456789012-.com", false),
        ("numeric-only-final-label.1", false),
        ("numeric-only-final-label.absolute.1.", false),
        ("1starts-with-number.com", true),
        ("1Starts-with-number.com", true),
        ("1.2.3.4.com", true),
        ("123.numeric-only-first-label", true),
        ("a123b.com", true),
        ("numeric-only-middle-label.4.com", true),
        ("0", false),
        ("example.0", false),
        ("example.00", false),
        ("0x7f000001", false),
        ("example.0x7f000001", false),
        ("example.0X1f", false),
        ("example.0xABCdef", false),
        ("example.0x", false),
        ("example.0x.", false),
        ("example.0x1f.", false),
        ("0x1f.example", true),
        ("0xg.example", true),
        ("example.0xg", true),
        ("example.0x1g", true),
        ("example.0xx", true),
        ("example.0x-1", true),
        ("example.00x1", true),
        ("example.1x1", true),
        ("example.x1", true),
        ("1000-sans.badssl.com", true),
        ("twohundredandfiftythreecharacters.twohundredandfiftythreecharacters.twohundredandfiftythreecharacters.twohundredandfiftythreecharacters.twohundredandfiftythreecharacters.twohundredandfiftythreecharacters.twohundredandfiftythreecharacters.twohundredandfi", true),
        ("twohundredandfiftyfourcharacters.twohundredandfiftyfourcharacters.twohundredandfiftyfourcharacters.twohundredandfiftyfourcharacters.twohundredandfiftyfourcharacters.twohundredandfiftyfourcharacters.twohundredandfiftyfourcharacters.twohundredandfiftyfourc", false),
    ]

    static let ipv4: [(String, [UInt8]?)] = [
        ("0.0.0.0", [0, 0, 0, 0]),
        ("1.1.1.1", [1, 1, 1, 1]),
        ("205.0.0.0", [205, 0, 0, 0]),
        ("0.205.0.0", [0, 205, 0, 0]),
        ("0.0.205.0", [0, 0, 205, 0]),
        ("0.0.0.205", [0, 0, 0, 205]),
        ("0.0.0.20", [0, 0, 0, 20]),
        ("", nil),
        ("...", nil),
        (".0.0.0.0", nil),
        ("0.0.0.0.", nil),
        ("0.0.0", nil),
        ("0.0.0.", nil),
        ("256.0.0.0", nil),
        ("0.256.0.0", nil),
        ("0.0.256.0", nil),
        ("0.0.0.256", nil),
        ("1..1.1.1", nil),
        ("1.1..1.1", nil),
        ("1.1.1..1", nil),
        ("025.0.0.0", nil),
        ("0.025.0.0", nil),
        ("0.0.025.0", nil),
        ("0.0.0.025", nil),
        ("1234.0.0.0", nil),
        ("0.1234.0.0", nil),
        ("0.0.1234.0", nil),
        ("0.0.0.1234", nil),
    ]

    static let ipv6: [(String, [UInt8]?)] = [
        ("2a05:d018:076c:b685:e8ab:afd3:af51:3aed", [0x2a, 0x05, 0xd0, 0x18, 0x07, 0x6c, 0xb6, 0x85, 0xe8, 0xab, 0xaf, 0xd3, 0xaf, 0x51, 0x3a, 0xed,]),
        ("2A05:D018:076C:B685:E8AB:AFD3:AF51:3AED", [0x2a, 0x05, 0xd0, 0x18, 0x07, 0x6c, 0xb6, 0x85, 0xe8, 0xab, 0xaf, 0xd3, 0xaf, 0x51, 0x3a, 0xed,]),
        ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,]),
        ("FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF", [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,]),
        ("FFFF:ffff:ffff:ffff:ffff:ffff:ffff:ffff", [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,]),
        ("ffgf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", nil),
        ("ffff:gfff:ffff:ffff:ffff:ffff:ffff:ffff", nil),
        ("ffff:ffff:fffg:ffff:ffff:ffff:ffff:ffff", nil),
        ("ffff:ffff:ffff:ffgf:ffff:ffff:ffff:ffff", nil),
        ("ffff:ffff:ffff:ffff:gfff:ffff:ffff:ffff", nil),
        ("ffff:ffff:ffff:ffff:ffff:fgff:ffff:ffff", nil),
        ("ffff:ffff:ffff:ffff:ffff:ffff:ffgf:ffff", nil),
        ("ffff:ffff:ffff:ffff:ffff:ffff:ffgf:fffg", nil),
        (":ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", nil),
        ("ffff::ffff:ffff:ffff:ffff:ffff:ffff:ffff", nil),
        ("ffff:ffff::ffff:ffff:ffff:ffff:ffff:ffff", nil),
        ("ffff:ffff:ffff::ffff:ffff:ffff:ffff:ffff", nil),
        ("ffff:ffff:ffff:ffff::ffff:ffff:ffff:ffff", nil),
        ("ffff:ffff:ffff:ffff:ffff::ffff:ffff:ffff", nil),
        ("ffff:ffff:ffff:ffff:ffff:ffff::ffff:ffff", nil),
        ("ffff:ffff:ffff:ffff:ffff:ffff:ffff::ffff", nil),
        ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff:", nil),
        ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", nil),
        ("ga05:d018:076c:b685:e8ab:afd3:af51:3aed", nil),
        (":a05:d018:076c:b685:e8ab:afd3:af51:3aed", nil),
        ("2a05:d018:076c:b685:e8ab:afd3:af51:3ae:", nil),
        ("2a05:d018:076c:b685:e8ab:afd3:af51:3a::", nil),
        ("2a05::018:076c:b685:e8ab:afd3:af51:3aed", nil),
        ("2a056:d018:076c:b685:e8ab:afd3:af51:3ae", nil),
        ("2a0:d018:076c:b685:e8ab:afd3:af51:3aed ", nil),
        ("d018:076c:b685:e8ab:afd3:af51:3aed", nil),
        ("2a05:d018:076c:b685:e8ab:afd3:af51:3aed3aed", nil),
    ]

}

@Suite("Server names (rustls-pki-types)")
struct ServerNameTests {
    @Test func validation() {
        for (input, expected) in Tables.dnsNames {
            #expect(((try? DNSName(input)) != nil) == expected, "\(input)")
        }
    }

    @Test func errorIsDisplay() {
        #expect("\(InvalidDNSNameError())" == "invalid dns name")
    }

    @Test func dnsNameIsDebug() throws {
        #expect(String(reflecting: try DNSName("example.com")) == "DnsName(\"example.com\")")
    }

    @Test func dnsNameTraits() throws {
        let example = try DNSName("example.com")
        #expect(example == example)
        var set = Set<DNSName>()
        set.insert(example)
        #expect(set.contains(try DNSName("EXAMPLE.com")))
    }

    @Test func tryFromASCIIRejectsBadUTF8() {
        #expect(throws: InvalidDNSNameError.self) { try DNSName.validate([0x80]) }
    }

    @Test func parseIPv4Address() {
        for (input, expected) in Tables.ipv4 {
            let actual = try? IPAddress.parseV4(input)
            #expect(actual?.bytes == expected, "\(input)")
            if expected == nil {
                #expect(throws: AddressParseError(isIPv6: false)) { try IPAddress.parseV4(input) }
            }
        }
    }

    @Test func parseIPv6Address() {
        for (input, expected) in Tables.ipv6 {
            let actual = try? IPAddress.parseV6(input)
            #expect(actual?.bytes == expected, "\(input)")
            if expected == nil {
                #expect(throws: AddressParseError(isIPv6: true)) { try IPAddress.parseV6(input) }
            }
        }
    }

    @Test func tryFromASCIIIPAddress() throws {
        #expect(try IPAddress("127.0.0.1") == .v4(127, 0, 0, 1))
        #expect(throws: AddressParseError(isIPv6: true)) { try IPAddress("127.0.0.") }
        #expect(try IPAddress("0000:0000:0000:0000:0000:0000:0000:0001").bytes == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        #expect(throws: AddressParseError(isIPv6: true)) { try IPAddress("example.com") }
    }

    @Test func toStr() throws {
        guard case .dnsName(let name) = try ServerName("example.com") else {
            Issue.record("expected a DNS name")
            return
        }
        #expect(name.rawValue == "example.com")
        guard case .ipAddress(let v4) = try ServerName("127.0.0.1") else {
            Issue.record("expected an IP address")
            return
        }
        #expect(v4.description == "127.0.0.1")
        guard case .ipAddress(let v6) = try ServerName("::1") else {
            Issue.record("expected an IP address")
            return
        }
        #expect(v6.description == "::1")
    }
}

@Suite("IP address text")
struct IPAddressTextTests {
    @Test func rfc5952() throws {
        for (input, text) in [
            ("::1", "::1"), ("::", "::"), ("2001:db8::1", "2001:db8::1"),
            ("2001:0db8:0000:0000:0001:0000:0000:0001", "2001:db8::1:0:0:1"),
            ("2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"), ("fe80::", "fe80::"),
            ("192.0.2.1", "192.0.2.1"),
        ] {
            #expect(try IPAddress(input).description == text, "\(input)")
        }
    }
}
