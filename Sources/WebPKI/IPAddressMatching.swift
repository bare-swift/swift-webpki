// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// Checks that `cert` has a subjectAltName IP address equal to `reference`.
func verifyIPAddressNames(_ reference: IPAddress, _ cert: Certificate) throws(WebPKIError) {
    let ip = reference.bytes[...]
    for result in NameIterator(cert.subjectAltName) {
        let name: GeneralName
        switch result {
        case .failure(let error): throw error
        case .success(let n): name = n
        }
        guard case .ipAddress(let presented) = name else { continue }
        if ipPresentedIDMatchesReferenceID(presented, ip) { return }
    }
    throw .certNotValidForName(
        InvalidNameContext(
            expected: .ipAddress(reference),
            presented: NameIterator(cert.subjectAltName).compactMap { try? $0.get().debugDescription }
        )
    )
}

/// Whether two IP addresses of the same family are equal.
func ipPresentedIDMatchesReferenceID(_ presented: ArraySlice<UInt8>, _ reference: ArraySlice<UInt8>) -> Bool {
    switch (presented.count, reference.count) {
    case (4, 4), (16, 16): return presented.elementsEqual(reference)
    default: return false
    }
}

/// Whether `name` is inside the network `constraint`, an address followed by
/// a mask of the same length (RFC 5280 section 4.2.1.10). The mask must be
/// contiguous ones followed by zeros.
func ipPresentedIDMatchesConstraint(
    _ name: ArraySlice<UInt8>,
    _ constraint: ArraySlice<UInt8>
) throws(WebPKIError) -> Bool {
    switch (name.count, constraint.count) {
    case (4, 8), (16, 32):
        break
    case (4, 32), (16, 8):
        // An IPv4 address never matches an IPv6 constraint, or the reverse.
        return false
    case (4, _), (16, _):
        throw .invalidNetworkMaskConstraint
    default:
        throw .badDER
    }
    let half = constraint.count / 2
    let address = Array(constraint.prefix(half))
    let mask = Array(constraint.suffix(half))
    let nameBytes = Array(name)
    var seenZeroBit = false
    for i in 0..<nameBytes.count {
        let m = mask[i]
        // Each mask byte must be leading ones then trailing zeros.
        if (~m).leadingZeroBitCount + m.trailingZeroBitCount != 8 {
            throw .invalidNetworkMaskConstraint
        }
        // Once a zero bit has been seen, every later byte must be zero.
        if seenZeroBit && m != 0x00 { throw .invalidNetworkMaskConstraint }
        if m != 0xff { seenZeroBit = true }
        if (nameBytes[i] ^ address[i]) & m != 0 { return false }
    }
    return true
}
