// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// A name from a subjectAltName extension or a name constraint (RFC 5280
/// section 4.2.1.6). Only the kinds web PKI checks keep their value.
enum GeneralName: CustomDebugStringConvertible {
    case dnsName(ArraySlice<UInt8>)
    /// The value is not needed: directory names are only compared by kind.
    case directoryName
    case ipAddress(ArraySlice<UInt8>)
    case uniformResourceIdentifier(ArraySlice<UInt8>)
    /// otherName, rfc822Name, x400Address, ediPartyName or registeredID: the
    /// tag number.
    case unsupported(UInt8)

    static func fromDER(_ reader: inout Reader) throws(WebPKIError) -> GeneralName {
        let cs = DER.contextSpecific
        let c = DER.constructed
        let (tag, value) = try DER.readTagAndValue(&reader)
        switch tag {
        case cs | 2: return .dnsName(value)
        case cs | c | 4: return .directoryName
        case cs | 7: return .ipAddress(value)
        case cs | 6: return .uniformResourceIdentifier(value)
        case cs | c | 0, cs | 1, cs | c | 3, cs | c | 5, cs | 8:
            return .unsupported(tag & ~(cs | c))
        default:
            throw .badDER
        }
    }

    var debugDescription: String {
        switch self {
        case .dnsName(let name): "DnsName(\"\(String(decoding: name, as: UTF8.self))\")"
        case .directoryName: "DirectoryName"
        case .ipAddress(let ip): "IpAddress(\(ipAddressDebugString(ip)))"
        case .uniformResourceIdentifier(let uri): "UniformResourceIdentifier(\"\(String(decoding: uri, as: UTF8.self))\")"
        case .unsupported(let tag): "Unsupported(0x\(hex2(tag)))"
        }
    }
}

func hex2(_ byte: UInt8) -> String {
    let digits = Array("0123456789abcdef")
    return String([digits[Int(byte >> 4)], digits[Int(byte & 0xf)]])
}

func hexNoPad(_ byte: UInt8) -> String {
    byte < 16 ? String(Array("0123456789abcdef")[Int(byte)]) : hex2(byte)
}

/// The crate's `IpAddrSlice` debug format.
func ipAddressDebugString(_ ip: ArraySlice<UInt8>) -> String {
    switch ip.count {
    case 4:
        return ip.map(String.init).joined(separator: ".")
    case 16:
        var out = ""
        var first = true
        var skipping = false
        let bytes = Array(ip)
        for i in stride(from: 0, to: 16, by: 2) {
            let group = (bytes[i], bytes[i + 1])
            let isZero = group.0 == 0 && group.1 == 0
            if first {
                first = false
            } else if !isZero && !skipping {
                out += ":"
            } else if isZero {
                skipping = true
                continue
            } else {
                skipping = false
                out += "::"
            }
            if group.0 != 0 { out += hexNoPad(group.0) }
            out += group.0 == 0 ? hexNoPad(group.1) : hex2(group.1)
        }
        return out
    default:
        return "[invalid: " + ip.map(hex2).joined(separator: ", ") + "]"
    }
}

/// Iterates the names in a subjectAltName value. Stops after the first error.
struct NameIterator: Sequence, IteratorProtocol {
    private var reader: Reader?

    init(_ subjectAltName: ArraySlice<UInt8>?) {
        reader = subjectAltName.map(Reader.init)
    }

    mutating func next() -> Result<GeneralName, WebPKIError>? {
        guard var r = reader else { return nil }
        if r.atEnd {
            reader = nil
            return nil
        }
        do {
            let name = try GeneralName.fromDER(&r)
            reader = r
            return .success(name)
        } catch {
            // Stop at the first malformed name: what follows can't be read.
            reader = nil
            return .failure(error)
        }
    }
}

enum Subtrees {
    case permitted
    case excluded
}

/// Checks every certificate from `node` down to the end entity against the
/// name constraints in `constraints` (RFC 5280 section 4.2.1.10).
func checkNameConstraints(
    _ constraints: inout Reader?,
    _ node: PathNode,
    budget: inout Budget
) throws(WebPKIError) {
    guard var input = constraints else { return }
    defer { constraints = input }

    func parseSubtrees(_ inner: inout Reader, _ tag: DER.Tag) throws(WebPKIError) -> ArraySlice<UInt8>? {
        guard inner.peek(tag.rawValue) else { return nil }
        return try DER.expectTag(&inner, tag)
    }
    let permitted = try parseSubtrees(&input, .contextSpecificConstructed0)
    let excluded = try parseSubtrees(&input, .contextSpecificConstructed1)

    for path in node.iter() {
        for result in NameIterator(path.cert.subjectAltName) {
            switch result {
            case .failure(let error):
                throw error
            case .success(let name):
                if let error = presentedIDConformsToConstraints(name, permitted, excluded, budget: &budget) {
                    throw error
                }
            }
        }
        // The subject is a directory name, checked against directory name
        // constraints. Common names in the subject are not treated as DNS
        // names.
        if let error = presentedIDConformsToConstraints(.directoryName, permitted, excluded, budget: &budget) {
            throw error
        }
    }
}

/// Returns the error if `name` violates the constraints, or `nil` if it
/// conforms. The crate returns `Option<Result<(), Error>>` and only ever
/// reports errors through it.
private func presentedIDConformsToConstraints(
    _ name: GeneralName,
    _ permitted: ArraySlice<UInt8>?,
    _ excluded: ArraySlice<UInt8>?,
    budget: inout Budget
) -> WebPKIError? {
    for (subtrees, constraints) in [(Subtrees.permitted, permitted), (.excluded, excluded)] {
        guard let constraints else { continue }
        var reader = Reader(constraints)
        var hasPermittedMatch = false
        var hasPermittedMismatch = false
        while !reader.atEnd {
            // Bound the total work: a CA can list many constraints and an end
            // entity many names.
            do { try budget.consumeNameConstraintComparison() } catch { return error }
            let base: GeneralName
            do {
                // GeneralSubtree ::= SEQUENCE { base GeneralName, minimum and
                // maximum, which RFC 5280 forbids }
                let subtree = try DER.expectTag(&reader, .sequence)
                base = try subtree.readAll(.trailingData(.generalName), GeneralName.fromDER)
            } catch {
                return error
            }
            let matches: Result<Bool, WebPKIError>
            switch (name, base) {
            case (.dnsName(let n), .dnsName(let b)):
                matches = Result { () throws(WebPKIError) in
                    try presentedIDMatchesReferenceID(n, role: .nameConstraint(subtrees), b)
                }
            case (.directoryName, .directoryName):
                // Directory name constraints are not supported. Not matching a
                // permitted subtree is safe; matching an excluded one is too.
                matches = .success(subtrees == .excluded)
            case (.ipAddress(let n), .ipAddress(let b)):
                matches = Result { () throws(WebPKIError) in try ipPresentedIDMatchesConstraint(n, b) }
            case (.uniformResourceIdentifier, .uniformResourceIdentifier):
                // URI constraints are not supported either; same reasoning.
                matches = .success(subtrees == .excluded)
            case (.unsupported(let nameTag), .unsupported(let baseTag)) where nameTag == baseTag:
                // A constraint on a name kind we can't check: refuse.
                matches = .failure(.nameConstraintViolation)
            default:
                continue
            }
            switch (subtrees, matches) {
            case (.permitted, .success(true)): hasPermittedMatch = true
            case (.permitted, .success(false)): hasPermittedMismatch = true
            case (.excluded, .success(true)): return .nameConstraintViolation
            case (.excluded, .success(false)): break
            case (_, .failure(let error)): return error
            }
        }
        if hasPermittedMismatch && !hasPermittedMatch {
            return .nameConstraintViolation
        }
    }
    return nil
}
