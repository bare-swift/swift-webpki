// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// A failure reading signed certificate timestamps. The crate's `sct::Error`.
public enum SCTError: Error, Sendable, Hashable, CustomStringConvertible {
    /// The SCT is misencoded, truncated or otherwise corrupt.
    case malformedSCT
    /// The SCT's version is not v1, the only one supported.
    case unsupportedSCTVersion

    public var description: String {
        switch self {
        case .malformedSCT: "malformed SCT"
        case .unsupportedSCTVersion: "unsupported SCT version"
        }
    }
}

/// A certificate transparency log's ID and the time it included the
/// certificate.
public struct LogIDAndTimestamp: Sendable, Hashable {
    /// The log's 32-byte ID.
    public var logID: [UInt8]
    /// When the log included the certificate, in milliseconds since the epoch.
    public var timestampMilliseconds: UInt64

    public init(logID: [UInt8], timestampMilliseconds: UInt64) {
        self.logID = logID
        self.timestampMilliseconds = timestampMilliseconds
    }
}

/// Reads an RFC 6962 `SignedCertificateTimestampList`.
enum SCTParser {
    /// Each SCT in `list`, or the error reading it. Reading stops after a
    /// malformed SCT, but continues past one with an unsupported version.
    static func parse(_ list: ArraySlice<UInt8>?) throws(SCTError) -> [Result<LogIDAndTimestamp, SCTError>] {
        guard let list else { return [] }
        var reader = Reader(try readAllSCT(list) { (rd: inout Reader) throws(SCTError) in
            try readField(&rd, nonZero: true)
        })
        var results: [Result<LogIDAndTimestamp, SCTError>] = []
        while !reader.atEnd {
            do {
                let item = try readField(&reader, nonZero: true)
                results.append(.success(try decode(item)))
            } catch .unsupportedSCTVersion {
                results.append(.failure(.unsupportedSCTVersion))
            } catch {
                results.append(.failure(error))
                break
            }
        }
        return results
    }

    /// Decodes one SCT (RFC 6962 section 3.2).
    static func decode(_ bytes: ArraySlice<UInt8>) throws(SCTError) -> LogIDAndTimestamp {
        try readAllSCT(bytes) { (rd: inout Reader) throws(SCTError) in
            guard try readArray(&rd, 1) == [0] else { throw .unsupportedSCTVersion }
            let logID = try readArray(&rd, 32)
            let timestamp = try readArray(&rd, 8).reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
            _ = try readField(&rd, nonZero: false)  // extensions
            _ = try readArray(&rd, 2)  // signature algorithm
            _ = try readField(&rd, nonZero: true)  // signature
            return LogIDAndTimestamp(logID: logID, timestampMilliseconds: timestamp)
        }
    }

    private static func readAllSCT<T>(
        _ input: ArraySlice<UInt8>,
        _ body: (inout Reader) throws(SCTError) -> T
    ) throws(SCTError) -> T {
        var reader = Reader(input)
        let result = try body(&reader)
        guard reader.atEnd else { throw .malformedSCT }
        return result
    }

    private static func readArray(_ rd: inout Reader, _ count: Int) throws(SCTError) -> [UInt8] {
        guard let bytes = rd.readBytes(count) else { throw .malformedSCT }
        return Array(bytes)
    }

    /// A field with a two-byte length prefix.
    private static func readField(_ rd: inout Reader, nonZero: Bool) throws(SCTError) -> ArraySlice<UInt8> {
        let len = try readArray(&rd, 2)
        let length = Int(len[0]) << 8 | Int(len[1])
        if nonZero && length == 0 { throw .malformedSCT }
        guard let value = rd.readBytes(length) else { throw .malformedSCT }
        return value
    }
}
