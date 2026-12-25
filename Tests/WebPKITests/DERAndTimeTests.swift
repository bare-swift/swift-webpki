// Ports of the unit tests in rustls-webpki src/der.rs and src/time.rs.

import Testing
@testable import WebPKI

private func outcome<T: Equatable>(_ body: () throws(WebPKIError) -> T) -> Result<T, WebPKIError> {
    do throws(WebPKIError) { return .success(try body()) } catch { return .failure(error) }
}

private func reader(_ bytes: [UInt8]) -> Reader { Reader(bytes[...]) }

private let exampleTag = DER.Tag.sequence.rawValue

private func derEncodeLength(_ length: Int) -> [UInt8] {
    if length < 128 { return [UInt8(length)] }
    var encoded: [UInt8] = []
    var remaining = length
    while remaining > 0 {
        encoded.insert(UInt8(remaining & 0xFF), at: 0)
        remaining >>= 8
    }
    encoded.insert(UInt8(encoded.count) | 0x80, at: 0)
    return encoded
}

@Suite("DER")
struct DERTests {
    @Test func asn1Wrap() {
        func wrap(_ bytes: [UInt8]) -> [UInt8] { DER.wrap(.sequence, bytes[...]) }
        #expect(wrap([]) == [0x30, 0x00])
        #expect(wrap([0x00, 0x11, 0x22, 0x33]) == [0x30, 0x04, 0x00, 0x11, 0x22, 0x33])
        #expect(Array(wrap([UInt8](repeating: 0x12, count: 255)).prefix(6)) == [0x30, 0x81, 0xff, 0x12, 0x12, 0x12])
        #expect(Array(wrap([UInt8](repeating: 0x12, count: 4660)).prefix(6)) == [0x30, 0x82, 0x12, 0x34, 0x12, 0x12])
        let huge = wrap([UInt8](repeating: 0x12, count: 0xffff))
        #expect(Array(huge.prefix(6)) == [0x30, 0x82, 0xff, 0xff, 0x12, 0x12])
        #expect(huge.count == 0xffff + 4)
        let gigantic = wrap([UInt8](repeating: 0x12, count: 0x100000))
        #expect(Array(gigantic.prefix(7)) == [0x30, 0x83, 0x10, 0x00, 0x00, 0x12, 0x12])
        #expect(gigantic.count == 0x100000 + 5)
        let ludicrous = wrap([UInt8](repeating: 0x12, count: 0x1000000))
        #expect(Array(ludicrous.prefix(8)) == [0x30, 0x84, 0x01, 0x00, 0x00, 0x00, 0x12, 0x12])
        #expect(ludicrous.count == 0x1000000 + 6)
    }

    @Test func optionalBoolean() {
        func parse(_ bytes: [UInt8]) -> Result<Bool, WebPKIError> {
            var r = reader(bytes)
            return outcome { () throws(WebPKIError) in try DER.optionalBool(&r) }
        }
        #expect(parse([]) == .success(false))
        #expect(parse([0x05, 0x00]) == .success(false))
        #expect(parse([0x01, 0x01, 0x42]) == .failure(.badDER))
        #expect(parse([0x01, 0x01, 0xff]) == .success(true))
        #expect(parse([0x01, 0x01, 0x00]) == .success(false))
    }

    @Test func bitStringWithNoUnusedBits() {
        func parse(_ bytes: [UInt8]) -> Result<[UInt8], WebPKIError> {
            var r = reader(bytes)
            return outcome { () throws(WebPKIError) in Array(try DER.bitStringWithNoUnusedBits(&r)) }
        }
        #expect(parse([0x01, 0x01, 0xff]) == .failure(.trailingData(.bitString)))
        #expect(parse([0x42, 0xff, 0xff]) == .failure(.trailingData(.bitString)))
        #expect(parse([]) == .failure(.trailingData(.bitString)))
        #expect(parse([0x03, 0x03, 0x04, 0x12, 0x34]) == .failure(.badDER))
        #expect(parse([0x03, 0x03, 0x00, 0x12, 0x34]) == .success([0x12, 0x34]))
    }

    private func readTagAndValue(_ bytes: [UInt8], limit: Int = DER.twoByteDERSize) -> Result<[UInt8], WebPKIError> {
        var r = reader(bytes)
        return outcome { () throws(WebPKIError) in Array(try DER.readTagAndValue(&r, sizeLimit: limit).1) }
    }

    @Test func readTagAndGetValueDefaultLimit() {
        #expect(readTagAndValue([exampleTag, 0x83, 0xFF, 0xFF, 0xFF]) == .failure(.badDER))
        #expect(readTagAndValue([exampleTag, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]) == .failure(.badDER))
    }

    @Test func readTagAndGetValueLimitedHighForm() {
        #expect(readTagAndValue([0xFF], limit: DER.longFormLenTwoBytesMax) == .failure(.badDER))
    }

    @Test func readTagAndGetValueLimitedNonCanonical() {
        for input: [UInt8] in [
            [exampleTag, 0x81, 0x01],
            [exampleTag, 0x82, 0x00, 0x01],
            [exampleTag, 0x83, 0x00, 0x00, 0x01],
            [exampleTag, 0x84, 0x00, 0x00, 0x00, 0x01],
        ] {
            #expect(readTagAndValue(input, limit: DER.longFormLenTwoBytesMax) == .failure(.badDER))
        }
    }

    @Test func readTagAndGetValueLimitedLimits() {
        let shortInput: [UInt8] = [0xFF]
        let shortEncoded = [exampleTag] + derEncodeLength(shortInput.count) + shortInput
        let longInput = [UInt8](repeating: 1, count: 65537)
        let longEncoded = [exampleTag] + derEncodeLength(longInput.count) + longInput
        #expect(readTagAndValue(shortEncoded, limit: 1) == .failure(.badDER))
        #expect(readTagAndValue(shortEncoded, limit: shortEncoded.count + 1) == .success(shortInput))
        #expect(readTagAndValue(longEncoded, limit: longInput.count) == .failure(.badDER))
        #expect(readTagAndValue(longEncoded, limit: longInput.count + 1) == .success(longInput))
    }

    private func flags(_ bytes: [UInt8]) -> Result<DER.BitStringFlags, WebPKIError> {
        do throws(WebPKIError) { return .success(try DER.bitStringFlags(bytes[...])) } catch { return .failure(error) }
    }

    @Test func misencodedBitStringFlags() {
        guard case .failure(.badDER) = flags([0x08, 0x06]) else { Issue.record("8 bits of padding"); return }
        guard case .failure(.badDER) = flags([0x01]) else { Issue.record("padding without flags"); return }
        for pad in 1...255 {
            guard case .failure(.badDER) = flags([UInt8(pad)]) else {
                Issue.record("padding \(pad) for the empty set")
                return
            }
        }
    }

    @Test func validBitStringFlags() throws {
        guard case .success(let res) = flags([0x01, 0x06]) else { Issue.record("rejected"); return }
        for bit in [0, 1, 2, 3, 4, 7, 8, 256] { #expect(!res.bitSet(bit), "bit \(bit)") }
        #expect(res.bitSet(5))
        #expect(res.bitSet(6))
    }

    @Test func emptyBitStringFlags() {
        guard case .success(let bs) = flags([0x00]) else { Issue.record("rejected"); return }
        for b in 0..<256 { #expect(!bs.bitSet(b)) }
    }

    @Test func mispaddedBitStringFlags() {
        guard case .failure(.badDER) = flags([0x04, 0xff]) else { Issue.record("accepted"); return }
    }

    @Test func smallNonnegativeInteger() {
        func parse(_ bytes: [UInt8]) -> Result<UInt8, WebPKIError> {
            var r = reader(bytes)
            return outcome { () throws(WebPKIError) in try DER.u8(&r) }
        }
        let integer = DER.Tag.integer.rawValue
        for value in UInt8(0)...127 { #expect(parse([integer, 1, value]) == .success(value)) }
        for value in UInt8(128)...255 { #expect(parse([integer, 2, 0x00, value]) == .success(value)) }
        #expect(parse([DER.Tag.sequence.rawValue, 1, 1]) == .failure(.badDER))  // not an integer
        #expect(parse([integer, 1, 0xff]) == .failure(.badDER))  // negative
        #expect(parse([integer, 2, 0x01, 0x00]) == .failure(.badDER))  // too large
        #expect(parse([integer, 2, 0x00, 0x05]) == .failure(.badDER))  // unnecessary leading zero
        #expect(parse([]) == .failure(.badDER))
        #expect(parse([integer]) == .failure(.badDER))
        #expect(parse([integer, 1]) == .failure(.badDER))
        #expect(parse([integer, 2, 0]) == .failure(.badDER))
    }
}

@Suite("Time")
struct TimeTests {
    @Test func daysBeforeUnixEpoch() {
        #expect(UnixTime.daysBeforeUnixEpochAD == UnixTime.daysBeforeYearAD(UnixTime.unixEpochYear))
    }

    @Test func daysBeforeYearSinceUnixEpoch() {
        let epoch = UnixTime.unixEpochYear
        #expect(outcome { () throws(WebPKIError) in try UnixTime.daysBeforeYearSinceUnixEpoch(epoch) } == .success(0))
        #expect(outcome { () throws(WebPKIError) in try UnixTime.daysBeforeYearSinceUnixEpoch(epoch + 1) } == .success(365))
        #expect(outcome { () throws(WebPKIError) in try UnixTime.daysBeforeYearSinceUnixEpoch(epoch - 1) } == .failure(.badDERTime))
    }

    @Test func daysInMonth() {
        let expected: [UInt64] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        for (i, days) in expected.enumerated() {
            #expect(UnixTime.daysInMonth(year: 2017, month: UInt64(i + 1)) == days)
        }
        #expect(UnixTime.daysInMonth(year: 2000, month: 2) == 29)
        #expect(UnixTime.daysInMonth(year: 2004, month: 2) == 29)
        #expect(UnixTime.daysInMonth(year: 2016, month: 2) == 29)
        #expect(UnixTime.daysInMonth(year: 2100, month: 2) == 28)
    }

    @Test func timeFromYMDHMSUTC() {
        func t(_ y: UInt64, _ mo: UInt64, _ d: UInt64, _ h: UInt64, _ mi: UInt64, _ s: UInt64) -> Result<UnixTime, WebPKIError> {
            outcome { () throws(WebPKIError) in try UnixTime.fromYMDHMS(y, mo, d, h, mi, s) }
        }
        func secs(_ n: UInt64) -> Result<UnixTime, WebPKIError> { .success(UnixTime(secondsSinceUnixEpoch: n)) }
        let epoch = UnixTime.unixEpochYear
        #expect(t(epoch - 1, 1, 1, 0, 0, 0) == .failure(.badDERTime))
        #expect(t(epoch - 1, 12, 31, 23, 59, 59) == .failure(.badDERTime))
        #expect(t(epoch, 1, 1, 0, 0, 0) == secs(0))
        #expect(t(epoch, 1, 1, 0, 0, 1) == secs(1))
        #expect(t(epoch + 1, 1, 1, 0, 0, 0) == secs(365 * 86400))
        #expect(t(2016, 12, 31, 23, 59, 59) == secs(1_483_228_799))
        #expect(t(2017, 1, 1, 0, 0, 0) == secs(1_483_228_800))
        #expect(t(2017, 4, 17, 17, 12, 42) == secs(1_492_449_162))
        #expect(t(2016, 4, 17, 17, 12, 42) == secs(1_460_913_162))
    }
}
