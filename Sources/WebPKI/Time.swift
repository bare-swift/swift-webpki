// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// A time as whole seconds since the Unix epoch, the way certificate validity
/// is compared. The `pki-types` crate's `UnixTime`.
public struct UnixTime: Sendable, Hashable, Comparable, CustomStringConvertible {
    /// Seconds since 1970-01-01T00:00:00Z.
    public var secondsSinceUnixEpoch: UInt64

    public init(secondsSinceUnixEpoch: UInt64) {
        self.secondsSinceUnixEpoch = secondsSinceUnixEpoch
    }

    public static func < (lhs: UnixTime, rhs: UnixTime) -> Bool {
        lhs.secondsSinceUnixEpoch < rhs.secondsSinceUnixEpoch
    }

    public var description: String { "UnixTime(\(secondsSinceUnixEpoch))" }

    /// Reads a UTCTime or GeneralizedTime. Only the forms RFC 5280 allows are
    /// accepted: seconds present, no fractions, and `Z` for the time zone.
    static func fromDER(_ input: inout Reader) throws(WebPKIError) -> UnixTime {
        let isUTCTime = input.peek(DER.Tag.utcTime.rawValue)
        let tag: DER.Tag = isUTCTime ? .utcTime : .generalizedTime
        return try DER.nested(&input, tag, .trailingData(.time)) { (value: inout Reader) throws(WebPKIError) in
            let year: UInt64
            if isUTCTime {
                let lo = try readTwoDigits(&value, 0, 99)
                year = (lo >= 50 ? 19 : 20) * 100 + lo
            } else {
                let hi = try readTwoDigits(&value, 0, 99)
                let lo = try readTwoDigits(&value, 0, 99)
                year = hi * 100 + lo
            }
            let month = try readTwoDigits(&value, 1, 12)
            let day = try readTwoDigits(&value, 1, daysInMonth(year: year, month: month))
            let hours = try readTwoDigits(&value, 0, 23)
            let minutes = try readTwoDigits(&value, 0, 59)
            let seconds = try readTwoDigits(&value, 0, 59)
            guard value.readByte() == UInt8(ascii: "Z") else { throw .badDERTime }
            return try fromYMDHMS(year, month, day, hours, minutes, seconds)
        }
    }

    private static func readDigit(_ input: inout Reader) throws(WebPKIError) -> UInt64 {
        guard let b = input.readByte(), (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(b) else {
            throw .badDERTime
        }
        return UInt64(b - UInt8(ascii: "0"))
    }

    private static func readTwoDigits(_ input: inout Reader, _ min: UInt64, _ max: UInt64) throws(WebPKIError) -> UInt64 {
        let hi = try readDigit(&input)
        let lo = try readDigit(&input)
        let value = hi * 10 + lo
        guard value >= min, value <= max else { throw .badDERTime }
        return value
    }

    static let unixEpochYear: UInt64 = 1970
    static let daysBeforeUnixEpochAD: UInt64 = 1969 * 365 + 477

    static func fromYMDHMS(
        _ year: UInt64, _ month: UInt64, _ day: UInt64,
        _ hours: UInt64, _ minutes: UInt64, _ seconds: UInt64
    ) throws(WebPKIError) -> UnixTime {
        let daysBeforeYear = try daysBeforeYearSinceUnixEpoch(year)
        var daysBeforeMonth: UInt64 = 0
        var m: UInt64 = 1
        while m < month {
            daysBeforeMonth += daysInMonth(year: year, month: m)
            m += 1
        }
        let days = daysBeforeYear + daysBeforeMonth + day - 1
        return UnixTime(secondsSinceUnixEpoch: days * 86_400 + hours * 3600 + minutes * 60 + seconds)
    }

    static func daysBeforeYearSinceUnixEpoch(_ year: UInt64) throws(WebPKIError) -> UInt64 {
        guard year >= unixEpochYear else { throw .badDERTime }
        return daysBeforeYearAD(year) - daysBeforeUnixEpochAD
    }

    static func daysBeforeYearAD(_ year: UInt64) -> UInt64 {
        (year - 1) * 365 + (year - 1) / 4 - (year - 1) / 100 + (year - 1) / 400
    }

    static func daysInMonth(year: UInt64, month: UInt64) -> UInt64 {
        switch month {
        case 1, 3, 5, 7, 8, 10, 12: 31
        case 4, 6, 9, 11: 30
        default: daysInFebruary(year)
        }
    }

    private static func daysInFebruary(_ year: UInt64) -> UInt64 {
        year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) ? 29 : 28
    }
}
