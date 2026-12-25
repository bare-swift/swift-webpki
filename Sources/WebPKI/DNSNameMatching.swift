// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// Checks that `cert` has a subjectAltName DNS name matching `reference`.
/// Common names in the subject are never used (RFC 6125, CA/B Forum).
func verifyDNSNames(_ reference: DNSName, _ cert: Certificate) throws(WebPKIError) {
    let dnsName = Array(reference.rawValue.utf8)[...]
    for result in NameIterator(cert.subjectAltName) {
        let name: GeneralName
        switch result {
        case .failure(let error): throw error
        case .success(let n): name = n
        }
        guard case .dnsName(let presented) = name else { continue }
        do {
            if try presentedIDMatchesReferenceID(presented, role: .reference, dnsName) { return }
        } catch .malformedDNSIdentifier {
            // A malformed name in the certificate can't match; keep looking.
            continue
        }
    }
    throw .certNotValidForName(
        InvalidNameContext(
            expected: .dnsName(reference),
            presented: NameIterator(cert.subjectAltName).compactMap { try? $0.get().debugDescription }
        )
    )
}

/// Whether `name` is a valid wildcard DNS name such as `*.example.com`. The
/// crate's `WildcardDnsNameRef::try_from_ascii`.
func isValidWildcardDNSName(_ name: ArraySlice<UInt8>) -> Bool {
    isValidDNSID(name, role: .reference, wildcards: .allow)
}

enum IDRole: Equatable {
    case reference
    case presented
    case nameConstraint(Subtrees)
}

private enum Wildcards {
    case deny
    case allow
}

/// Whether the presented DNS ID from a certificate matches a reference ID or
/// a name constraint. Throws `malformedDNSIdentifier` if either is malformed,
/// or `malformedNameConstraint` for a malformed constraint.
///
/// Wildcards follow RFC 6125: `*` must be the whole leftmost label, and must
/// be followed by at least two labels. Matching is ASCII case-insensitive.
func presentedIDMatchesReferenceID(
    _ presentedID: ArraySlice<UInt8>,
    role: IDRole,
    _ referenceID: ArraySlice<UInt8>
) throws(WebPKIError) -> Bool {
    guard isValidDNSID(presentedID, role: .presented, wildcards: .allow) else {
        throw .malformedDNSIdentifier
    }
    guard isValidDNSID(referenceID, role: role, wildcards: .deny) else {
        if case .nameConstraint = role { throw .malformedNameConstraint }
        throw .malformedDNSIdentifier
    }

    var presented = Reader(presentedID)
    var reference = Reader(referenceID)

    switch role {
    case .reference:
        break
    case .nameConstraint where presentedID.count > referenceID.count:
        if referenceID.isEmpty {
            // An empty constraint matches everything.
            return true
        }
        // A constraint such as `.example.com` matches any name ending in it.
        // A constraint such as `example.com` matches `example.com` and any
        // name ending in `.example.com`.
        if reference.peek(UInt8(ascii: ".")) {
            presented.skip(presentedID.count - referenceID.count)
        } else {
            presented.skip(presentedID.count - referenceID.count - 1)
            if presented.readByte() != UInt8(ascii: ".") { return false }
        }
    case .nameConstraint:
        break
    case .presented:
        preconditionFailure("a reference ID can't have the presented role")
    }

    // In a permitted subtree, a wildcard must be contained, so it is compared
    // as the literal label `*` (which never matches). In an excluded subtree
    // it counts as a match if any expansion could fall inside (CVE-2025-61727).
    if presented.peek(UInt8(ascii: "*")) && role != .nameConstraint(.permitted) {
        presented.skip(1)
        // The wildcard matches one whole label of the reference ID.
        repeat {
            if reference.readByte() == nil { return false }
        } while !reference.peek(UInt8(ascii: "."))
    }

    while true {
        guard let p = presented.readByte(), let r = reference.readByte(), asciiLower(p) == asciiLower(r) else {
            return false
        }
        if presented.atEnd {
            // Don't allow an absolute presented identifier.
            if p == UInt8(ascii: ".") { throw .malformedDNSIdentifier }
            break
        }
    }

    if !reference.atEnd {
        if case .nameConstraint = role {
        } else {
            // A reference ID may have a trailing dot: `example.com.`.
            if reference.readByte() != UInt8(ascii: ".") { return false }
        }
        if !reference.atEnd { return false }
    }
    return true
}

@inline(__always)
private func asciiLower(_ b: UInt8) -> UInt8 {
    (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(b) ? b + 32 : b
}

/// The DNS ID syntax rules: labels of letters, digits, `-` and `_`, up to 63
/// bytes each and 253 in all, no leading or trailing hyphen, and a last label
/// that is not all digits.
private func isValidDNSID(
    _ hostname: ArraySlice<UInt8>,
    role: IDRole,
    wildcards: Wildcards
) -> Bool {
    // https://devblogs.microsoft.com/oldnewthing/20120412-00/?p=7873
    if hostname.count > 253 { return false }
    var input = Reader(hostname)
    let isNameConstraint: Bool
    if case .nameConstraint = role { isNameConstraint = true } else { isNameConstraint = false }

    // An empty constraint is valid: it matches everything.
    if isNameConstraint && input.atEnd { return true }

    var dotCount = 0
    var labelLength = 0
    var labelIsAllNumeric = false
    var labelEndsWithHyphen = false

    // Only presented IDs may have wildcards, and only as the whole leftmost
    // label: `*.example.com`.
    let isWildcard = wildcards == .allow && input.peek(UInt8(ascii: "*"))
    var isFirstByte = !isWildcard
    if isWildcard {
        if input.readByte() != UInt8(ascii: "*") || input.readByte() != UInt8(ascii: ".") {
            return false
        }
        dotCount += 1
    }

    let maxLabelLength = 63
    repeat {
        guard let b = input.readByte() else { return false }
        switch b {
        case UInt8(ascii: "-"):
            if labelLength == 0 { return false }  // no leading hyphen
            labelIsAllNumeric = false
            labelEndsWithHyphen = true
            labelLength += 1
            if labelLength > maxLabelLength { return false }
        case UInt8(ascii: "0")...UInt8(ascii: "9"):
            if labelLength == 0 { labelIsAllNumeric = true }
            labelEndsWithHyphen = false
            labelLength += 1
            if labelLength > maxLabelLength { return false }
        case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "_"):
            labelIsAllNumeric = false
            labelEndsWithHyphen = false
            labelLength += 1
            if labelLength > maxLabelLength { return false }
        case UInt8(ascii: "."):
            dotCount += 1
            // A constraint may start with a dot: `.example.com`.
            if labelLength == 0 && (!isNameConstraint || !isFirstByte) { return false }
            if labelEndsWithHyphen { return false }  // no trailing hyphen
            labelLength = 0
        default:
            return false
        }
        isFirstByte = false
    } while !input.atEnd

    // Only reference IDs may be absolute (end in a dot).
    if labelLength == 0 && role != .reference { return false }
    if labelEndsWithHyphen { return false }
    // The last label must not be all digits, so names can't look like IPv4
    // addresses.
    if labelIsAllNumeric { return false }

    if isWildcard {
        // `*.com` is not allowed: at least two labels must follow the wildcard.
        let labelCount = labelLength == 0 ? dotCount : dotCount + 1
        if labelCount < 3 { return false }
    }
    return true
}
