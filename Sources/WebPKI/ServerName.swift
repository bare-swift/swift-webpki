// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// The name of the server a client expects to reach: a DNS name or an IP
/// address. The `pki-types` crate's `ServerName`.
public enum ServerName: Sendable, Hashable, CustomDebugStringConvertible {
    case dnsName(DNSName)
    case ipAddress(IPAddress)

    /// Parses a DNS name, or failing that an IPv4 or IPv6 address.
    public init(_ string: String) throws(InvalidDNSNameError) {
        if let dns = try? DNSName(string) {
            self = .dnsName(dns)
        } else if let ip = try? IPAddress(string) {
            self = .ipAddress(ip)
        } else {
            throw InvalidDNSNameError()
        }
    }

    public var debugDescription: String {
        switch self {
        case .dnsName(let name): "DnsName(\(name.debugDescription))"
        case .ipAddress(let ip): "IpAddress(\(ip.description))"
        }
    }
}

/// The error for a string that is not a valid DNS name (or, for
/// ``ServerName``, not an IP address either).
public struct InvalidDNSNameError: Error, Sendable, Hashable, CustomStringConvertible {
    public init() {}
    public var description: String { "invalid dns name" }
}

/// The error for a string that is not a valid IP address.
public struct AddressParseError: Error, Sendable, Hashable, CustomStringConvertible {
    /// Whether the string was being read as IPv6.
    public var isIPv6: Bool
    public var description: String { isIPv6 ? "invalid IPv6 address syntax" : "invalid IPv4 address syntax" }
}

/// A syntactically valid DNS name, without a trailing dot. Comparison and
/// hashing ignore ASCII case. The `pki-types` crate's `DnsName`.
///
/// Labels are letters, digits, `-` and `_`, 1 to 63 bytes each; the whole name
/// is at most 253 bytes. The last label must not look like a number (all
/// digits, or `0x` followed by hex digits), so names can't be confused with
/// IPv4 addresses. Internationalized names must already be in their ASCII
/// (`xn--`) form.
public struct DNSName: Sendable, Hashable, CustomDebugStringConvertible {
    /// The name as given, minus any trailing dot.
    public let rawValue: String

    public init(_ string: String) throws(InvalidDNSNameError) {
        let bytes = Array(string.utf8)
        try DNSName.validate(bytes)
        rawValue = bytes.last == UInt8(ascii: ".") ? String(decoding: bytes.dropLast(), as: UTF8.self) : string
    }

    /// The name with ASCII letters lowercased.
    public var lowercased: DNSName {
        DNSName(unchecked: String(decoding: rawValue.utf8.map(asciiLowercase), as: UTF8.self))
    }

    private init(unchecked: String) {
        rawValue = unchecked
    }

    public static func == (lhs: DNSName, rhs: DNSName) -> Bool {
        lhs.rawValue.utf8.count == rhs.rawValue.utf8.count
            && zip(lhs.rawValue.utf8, rhs.rawValue.utf8).allSatisfy { asciiLowercase($0) == asciiLowercase($1) }
    }

    public func hash(into hasher: inout Hasher) {
        for b in rawValue.utf8 { hasher.combine(asciiLowercase(b)) }
    }

    public var debugDescription: String { "DnsName(\"\(rawValue)\")" }

    private enum LabelState {
        case start, nonNumeric, allNumeric, zero, hexNumber, endsInHyphen
    }

    static func validate(_ input: [UInt8]) throws(InvalidDNSNameError) {
        let maxLabelLength = 63
        let maxNameLength = 253
        if input.isEmpty || input.count > maxNameLength { throw InvalidDNSNameError() }
        var start = 0
        var state = LabelState.start
        var idx = 0
        scan: while true {
            let ch: UInt8? = idx < input.count ? input[idx] : nil
            switch ch {
            case .some(let c) where isASCIILetter(c) || c == UInt8(ascii: "_"):
                switch (state, c) {
                case (.zero, UInt8(ascii: "x")), (.zero, UInt8(ascii: "X")):
                    state = .hexNumber
                case (.hexNumber, UInt8(ascii: "a")...UInt8(ascii: "f")),
                    (.hexNumber, UInt8(ascii: "A")...UInt8(ascii: "F")):
                    state = .hexNumber
                default:
                    state = .nonNumeric
                }
            case .some(let c) where (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(c):
                switch state {
                case .start where c == UInt8(ascii: "0"): state = .zero
                case .start, .allNumeric, .zero: state = .allNumeric
                case .hexNumber: state = .hexNumber
                case .nonNumeric, .endsInHyphen: state = .nonNumeric
                }
            case .some(UInt8(ascii: ".")), .none:
                let len = idx - start
                if len == 0 || len > maxLabelLength || state == .endsInHyphen {
                    throw InvalidDNSNameError()
                }
                // Stop at a trailing dot as well as at the end, keeping
                // `state` for the final numeric check.
                if idx + 1 >= input.count { break scan }
                idx += 1
                start = idx
                state = .start
                continue
            case .some(UInt8(ascii: "-")):
                if idx == start { throw InvalidDNSNameError() }
                state = .endsInHyphen
            default:
                throw InvalidDNSNameError()
            }
            idx += 1
        }
        // The last label must not be a number (WHATWG URL "ends in a number",
        // RFC 9849 section 6.1.7).
        switch state {
        case .allNumeric, .zero, .hexNumber: throw InvalidDNSNameError()
        default: break
        }
    }
}

private func isASCIILetter(_ c: UInt8) -> Bool {
    (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(c) || (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(c)
}

private func asciiLowercase(_ b: UInt8) -> UInt8 {
    (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(b) ? b + 32 : b
}

/// An IPv4 or IPv6 address, as its network-order bytes.
public enum IPAddress: Sendable, Hashable, CustomStringConvertible {
    case v4(UInt8, UInt8, UInt8, UInt8)
    case v6([UInt8])

    /// Parses dotted-decimal IPv4 (no leading zeros, which could mean octal)
    /// or RFC 4291 IPv6 text, including `::` and an embedded IPv4 tail.
    public init(_ string: String) throws(AddressParseError) {
        if let v4 = try? IPAddress.parseV4(string) {
            self = v4
        } else {
            self = try IPAddress.parseV6(string)
        }
    }

    /// An IPv6 address from 16 bytes.
    public init?(v6 bytes: [UInt8]) {
        guard bytes.count == 16 else { return nil }
        self = .v6(bytes)
    }

    /// The address's 4 or 16 bytes.
    public var bytes: [UInt8] {
        switch self {
        case .v4(let a, let b, let c, let d): [a, b, c, d]
        case .v6(let bytes): bytes
        }
    }

    /// The address as text: dotted decimal, or RFC 5952 IPv6 (lowercase,
    /// the longest run of two or more zero groups shortened to `::`).
    public var description: String {
        switch self {
        case .v4(let a, let b, let c, let d):
            return "\(a).\(b).\(c).\(d)"
        case .v6(let bytes):
            let groups = stride(from: 0, to: 16, by: 2).map { UInt16(bytes[$0]) << 8 | UInt16(bytes[$0 + 1]) }
            var best = (start: -1, length: 0)
            var i = 0
            while i < 8 {
                guard groups[i] == 0 else { i += 1; continue }
                var j = i
                while j < 8 && groups[j] == 0 { j += 1 }
                if j - i > best.length { best = (i, j - i) }
                i = j
            }
            func hex(_ range: Range<Int>) -> String {
                groups[range].map { String($0, radix: 16) }.joined(separator: ":")
            }
            guard best.length >= 2 else { return hex(0..<8) }
            return hex(0..<best.start) + "::" + hex((best.start + best.length)..<8)
        }
    }

    static func parseV4(_ string: String) throws(AddressParseError) -> IPAddress {
        let bytes = Array(string.utf8)
        // Don't try to parse anything too long.
        guard bytes.count <= 15 else { throw AddressParseError(isIPv6: false) }
        var parser = AddressParser(bytes[...])
        guard let v4 = parser.readIPv4(), parser.state.isEmpty else { throw AddressParseError(isIPv6: false) }
        return .v4(v4.0, v4.1, v4.2, v4.3)
    }

    static func parseV6(_ string: String) throws(AddressParseError) -> IPAddress {
        var parser = AddressParser(Array(string.utf8)[...])
        guard let groups = parser.readIPv6(), parser.state.isEmpty else { throw AddressParseError(isIPv6: true) }
        var out: [UInt8] = []
        out.reserveCapacity(16)
        for g in groups { out.append(UInt8(g >> 8)); out.append(UInt8(g & 0xff)) }
        return .v6(out)
    }
}

/// The address parser `pki-types` copies from the Rust standard library.
private struct AddressParser {
    var state: ArraySlice<UInt8>

    init(_ input: ArraySlice<UInt8>) {
        state = input
    }

    /// Runs `inner`, restoring the input if it returns `nil`.
    mutating func atomically<T>(_ inner: (inout AddressParser) -> T?) -> T? {
        let saved = state
        let result = inner(&self)
        if result == nil { state = saved }
        return result
    }

    mutating func readChar() -> UInt8? {
        guard let b = state.first else { return nil }
        state = state.dropFirst()
        return b
    }

    mutating func readGivenChar(_ target: UInt8) -> Bool {
        atomically { p in p.readChar() == target ? () : nil } != nil
    }

    mutating func readSeparator<T>(_ sep: UInt8, _ index: Int, _ inner: (inout AddressParser) -> T?) -> T? {
        atomically { p in
            if index > 0 && !p.readGivenChar(sep) { return nil }
            return inner(&p)
        }
    }

    /// Reads a number in `radix`, failing on more than `maxDigits` digits, on
    /// overflow past `limit`, or on no digits at all.
    mutating func readNumber(radix: UInt32, maxDigits: Int?, allowZeroPrefix: Bool, limit: UInt32) -> UInt32? {
        atomically { p in
            var result: UInt32 = 0
            var digitCount = 0
            let hasLeadingZero = p.state.first == UInt8(ascii: "0")
            while let digit = p.atomically({ q in q.readChar().flatMap { digitValue($0, radix: radix) } }) {
                result = result * radix + digit
                if result > limit { return nil }
                digitCount += 1
                if let maxDigits, digitCount > maxDigits { return nil }
            }
            if digitCount == 0 || (!allowZeroPrefix && hasLeadingZero && digitCount > 1) { return nil }
            return result
        }
    }

    mutating func readIPv4() -> (UInt8, UInt8, UInt8, UInt8)? {
        atomically { p in
            var groups: [UInt8] = []
            for i in 0..<4 {
                // Octal-looking numbers are refused (RFC 6943 section 3.1.1).
                guard let n = p.readSeparator(UInt8(ascii: "."), i, { q in
                    q.readNumber(radix: 10, maxDigits: 3, allowZeroPrefix: false, limit: 255)
                }) else { return nil }
                groups.append(UInt8(n))
            }
            return (groups[0], groups[1], groups[2], groups[3])
        }
    }

    /// Reads up to `limit` groups. Returns how many, and whether the last two
    /// came from an embedded IPv4 address.
    mutating func readGroups(_ groups: inout [UInt16], limit: Int) -> (Int, Bool) {
        for i in 0..<limit {
            // An embedded IPv4 address needs two groups left.
            if i < limit - 1 {
                if let v4 = readSeparator(UInt8(ascii: ":"), i, { q in q.readIPv4() }) {
                    groups[i] = UInt16(v4.0) << 8 | UInt16(v4.1)
                    groups[i + 1] = UInt16(v4.2) << 8 | UInt16(v4.3)
                    return (i + 2, true)
                }
            }
            guard let g = readSeparator(UInt8(ascii: ":"), i, { q in
                q.readNumber(radix: 16, maxDigits: 4, allowZeroPrefix: true, limit: 0xffff)
            }) else { return (i, false) }
            groups[i] = UInt16(g)
        }
        return (limit, false)
    }

    mutating func readIPv6() -> [UInt16]? {
        atomically { p in
            var head = [UInt16](repeating: 0, count: 8)
            let (headSize, headIPv4) = p.readGroups(&head, limit: 8)
            if headSize == 8 { return head }
            // An IPv4 part is not allowed before `::`.
            if headIPv4 { return nil }
            guard p.readGivenChar(UInt8(ascii: ":")), p.readGivenChar(UInt8(ascii: ":")) else { return nil }
            // `::` stands for at least one group of zeros, so at most 7 follow.
            var tail = [UInt16](repeating: 0, count: 7)
            let (tailSize, _) = p.readGroups(&tail, limit: 8 - (headSize + 1))
            for j in 0..<tailSize { head[8 - tailSize + j] = tail[j] }
            return head
        }
    }
}

private func digitValue(_ c: UInt8, radix: UInt32) -> UInt32? {
    let v: UInt32
    switch c {
    case UInt8(ascii: "0")...UInt8(ascii: "9"): v = UInt32(c - UInt8(ascii: "0"))
    case UInt8(ascii: "a")...UInt8(ascii: "z"): v = UInt32(c - UInt8(ascii: "a")) + 10
    case UInt8(ascii: "A")...UInt8(ascii: "Z"): v = UInt32(c - UInt8(ascii: "A")) + 10
    default: return nil
    }
    return v < radix ? v : nil
}
