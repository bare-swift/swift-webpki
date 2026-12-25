// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// The DER reading rules the crate uses (its `der` module). Only definite,
/// minimal lengths are accepted, and high tag numbers are refused.
enum DER {
    enum Tag: UInt8 {
        case boolean = 0x01
        case integer = 0x02
        case bitString = 0x03
        case octetString = 0x04
        case oid = 0x06
        case enumerated = 0x0A
        case sequence = 0x30
        case utcTime = 0x17
        case generalizedTime = 0x18
        case contextSpecificConstructed0 = 0xA0
        case contextSpecificConstructed1 = 0xA1
        case contextSpecificConstructed3 = 0xA3
    }

    static let constructed: UInt8 = 0x20
    static let contextSpecific: UInt8 = 0x80

    static let highTagRangeStart: UInt8 = 31
    static let shortFormLenMax: UInt8 = 128
    static let longFormLenOneByteMax = 0xff
    static let longFormLenTwoBytesMax = 0xff_ff
    static let longFormLenThreeBytesMax = 0xff_ff_ff
    static let longFormLenFourBytesMax = 0xff_ff_ff_ff

    /// The default limit on a value's length: anything up to 64 KiB - 1.
    static let twoByteDERSize = longFormLenTwoBytesMax
    static let maxDERSize = longFormLenFourBytesMax

    /// Reads a tag and its value. The value's length must be below `sizeLimit`.
    static func readTagAndValue(
        _ input: inout Reader,
        sizeLimit: Int = twoByteDERSize
    ) throws(WebPKIError) -> (UInt8, ArraySlice<UInt8>) {
        guard let tag = input.readByte() else { throw .badDER }
        if tag & highTagRangeStart == highTagRangeStart {
            throw .badDER  // high tag number form is not allowed
        }
        guard let first = input.readByte() else { throw .badDER }
        let length: Int
        switch first {
        case let n where n & shortFormLenMax == 0:
            length = Int(n)
        case 0x81:
            guard let b = input.readByte() else { throw .badDER }
            guard b >= shortFormLenMax else { throw .badDER }  // not canonical
            length = Int(b)
        case 0x82:
            let combined = try readLengthBytes(&input, count: 2)
            guard combined > longFormLenOneByteMax else { throw .badDER }
            length = combined
        case 0x83:
            let combined = try readLengthBytes(&input, count: 3)
            guard combined > longFormLenTwoBytesMax else { throw .badDER }
            length = combined
        case 0x84:
            let combined = try readLengthBytes(&input, count: 4)
            guard combined > longFormLenThreeBytesMax else { throw .badDER }
            length = combined
        default:
            throw .badDER  // longer lengths are not supported
        }
        guard length < sizeLimit else { throw .badDER }
        guard let value = input.readBytes(length) else { throw .badDER }
        return (tag, value)
    }

    private static func readLengthBytes(_ input: inout Reader, count: Int) throws(WebPKIError) -> Int {
        var value = 0
        for _ in 0..<count {
            guard let b = input.readByte() else { throw .badDER }
            value = (value << 8) | Int(b)
        }
        return value
    }

    static func expectTag(
        _ input: inout Reader,
        _ tag: Tag,
        sizeLimit: Int = twoByteDERSize
    ) throws(WebPKIError) -> ArraySlice<UInt8> {
        let (actual, value) = try readTagAndValue(&input, sizeLimit: sizeLimit)
        guard actual == tag.rawValue else { throw .badDER }
        return value
    }

    /// Reads a `tag` value and runs `decoder` over all of it. Any failure to
    /// read the outer value becomes `error`.
    static func nested<R>(
        _ input: inout Reader,
        _ tag: Tag,
        _ failure: WebPKIError,
        sizeLimit: Int = twoByteDERSize,
        _ decoder: (inout Reader) throws(WebPKIError) -> R
    ) throws(WebPKIError) -> R {
        guard let value = try? expectTag(&input, tag, sizeLimit: sizeLimit) else {
            throw failure
        }
        return try value.readAll(failure, decoder)
    }

    /// A `outerTag` value holding a list of `innerTag` values, each passed to
    /// `decoder`.
    static func nestedOf(
        _ input: inout Reader,
        outer outerTag: Tag,
        inner innerTag: Tag,
        _ error: WebPKIError,
        allowEmpty: Bool,
        _ decoder: (inout Reader) throws(WebPKIError) -> Void
    ) throws(WebPKIError) {
        try nested(&input, outerTag, error) { (outer: inout Reader) throws(WebPKIError) in
            if allowEmpty && outer.atEnd { return }
            repeat {
                try nested(&outer, innerTag, error, decoder)
            } while !outer.atEnd
        }
    }

    static func bitStringWithNoUnusedBits(_ input: inout Reader) throws(WebPKIError) -> ArraySlice<UInt8> {
        try nested(&input, .bitString, .trailingData(.bitString)) { (value: inout Reader) throws(WebPKIError) in
            guard let unused = value.readByte() else { throw .badDER }
            guard unused == 0 else { throw .badDER }
            return value.readBytesToEnd()
        }
    }

    /// A BIT STRING's flags, as in key usage and revocation reasons.
    struct BitStringFlags {
        let rawBits: ArraySlice<UInt8>

        func bitSet(_ bit: Int) -> Bool {
            let byteIndex = bit / 8
            let shift = 7 - (bit % 8)
            guard rawBits.count >= byteIndex + 1 else { return false }
            return (rawBits[rawBits.startIndex + byteIndex] >> shift) & 1 != 0
        }
    }

    static func bitStringFlags(_ input: ArraySlice<UInt8>) throws(WebPKIError) -> BitStringFlags {
        try input.readAll(.badDER) { (bitString: inout Reader) throws(WebPKIError) in
            guard let padding = bitString.readByte() else { throw .badDER }
            let raw = bitString.readBytesToEnd()
            if padding >= 8 { throw .badDER }
            guard let last = raw.last else {
                guard padding == 0 else { throw .badDER }
                return BitStringFlags(rawBits: raw)
            }
            if padding >= 1 && last & ((1 << padding) - 1) != 0 { throw .badDER }
            return BitStringFlags(rawBits: raw)
        }
    }

    /// A non-negative INTEGER's value, without the sign padding byte.
    static func nonnegativeInteger(_ input: inout Reader) throws(WebPKIError) -> ArraySlice<UInt8> {
        let value = try expectTag(&input, .integer)
        guard let first = value.first else { throw .badDER }
        if first == 0 {
            let rest = value.dropFirst()
            guard let second = rest.first else { return value }
            guard second & 0x80 == 0x80 else { throw .badDER }
            return rest
        }
        guard first & 0x80 == 0 else { throw .badDER }
        return value
    }

    /// An INTEGER from 0 to 255.
    static func u8(_ input: inout Reader) throws(WebPKIError) -> UInt8 {
        let value = try nonnegativeInteger(&input)
        guard value.count == 1, let b = value.first else { throw .badDER }
        return b
    }

    /// An optional BOOLEAN that is `false` when absent.
    static func optionalBool(_ input: inout Reader) throws(WebPKIError) -> Bool {
        guard input.peek(Tag.boolean.rawValue) else { return false }
        return try nested(&input, .boolean, .trailingData(.bool)) { (value: inout Reader) throws(WebPKIError) in
            switch value.readByte() {
            case 0xff: return true
            case 0x00: return false
            default: throw .badDER
            }
        }
    }

    /// Wraps `bytes` in a DER header with `tag`.
    static func wrap(_ tag: Tag, _ bytes: ArraySlice<UInt8>) -> [UInt8] {
        let len = bytes.count
        var out: [UInt8] = []
        if len < Int(shortFormLenMax) {
            out.reserveCapacity(2 + len)
            out.append(tag.rawValue)
            out.append(UInt8(len))
        } else {
            var size: [UInt8] = []
            var remaining = len
            while remaining > 0 {
                size.insert(UInt8(remaining & 0xff), at: 0)
                remaining >>= 8
            }
            out.reserveCapacity(2 + size.count + len)
            out.append(tag.rawValue)
            out.append(shortFormLenMax + UInt8(size.count))
            out.append(contentsOf: size)
        }
        out.append(contentsOf: bytes)
        return out
    }

    /// The bytes of the OID with these arcs, for the first two arcs only
    /// merged: the crate's `oid!` macro, for small arcs.
    static func oid(_ first: UInt8, _ second: UInt8, _ tail: UInt8...) -> [UInt8] {
        [40 * first + second] + tail
    }
}
