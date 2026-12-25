// Ports of the unit tests in rustls-webpki src/sct.rs.

import Testing
@testable import WebPKI

private struct TestSCT {
    var version: UInt8 = 0
    var logID = [UInt8](repeating: UInt8(ascii: "l"), count: 32)
    var timestampMilliseconds: UInt64 = 0x7474_7474_7474_7474
    var extensions: [UInt8] = []
    var signatureAlgorithm: [UInt8] = Array("sa".utf8)
    var signature: [UInt8] = [UInt8(ascii: "s")]

    func encode() -> [UInt8] {
        var encoded = [version] + logID
        for shift in stride(from: 56, through: 0, by: -8) {
            encoded.append(UInt8(truncatingIfNeeded: timestampMilliseconds >> UInt64(shift)))
        }
        encoded += u16LengthPrefixed(extensions)
        encoded += signatureAlgorithm
        encoded += u16LengthPrefixed(signature)
        return encoded
    }
}

private func u16LengthPrefixed(_ body: [UInt8]) -> [UInt8] {
    [UInt8(body.count >> 8), UInt8(body.count & 0xFF)] + body
}

private func encodeSCTList(_ scts: [[UInt8]]) -> [UInt8] {
    u16LengthPrefixed(scts.flatMap(u16LengthPrefixed))
}

private func parse(_ bytes: [UInt8]?) -> Result<[Result<LogIDAndTimestamp, SCTError>], SCTError> {
    do throws(SCTError) { return .success(try SCTParser.parse(bytes?[...])) } catch { return .failure(error) }
}

private func decode(_ bytes: ArraySlice<UInt8>) -> Result<LogIDAndTimestamp, SCTError> {
    do throws(SCTError) { return .success(try SCTParser.decode(bytes)) } catch { return .failure(error) }
}

@Suite("Signed certificate timestamps")
struct SCTTests {
    @Test func absentSCTSequence() {
        #expect(parse(nil) == .success([]))
    }

    @Test func emptySCTSequence() {
        #expect(parse([]) == .failure(.malformedSCT))
    }

    @Test func truncatedSCTLengthInSequence() {
        #expect(parse([0]) == .failure(.malformedSCT))
    }

    @Test func emptySCTInSequence() {
        #expect(parse([0, 0]) == .failure(.malformedSCT))
    }

    @Test func truncatedSCTInSequence() {
        #expect(parse([0, 1]) == .failure(.malformedSCT))
    }

    @Test func sampleSCT() {
        let bytes = encodeSCTList([TestSCT().encode()])
        let expected = LogIDAndTimestamp(
            logID: [UInt8](repeating: UInt8(ascii: "l"), count: 32),
            timestampMilliseconds: 0x7474_7474_7474_7474)
        #expect(decode(bytes[4...]) == .success(expected))
        #expect(parse(bytes) == .success([.success(expected)]))
    }

    @Test func terminateIteratorAfterErrorWithinSCT() {
        let bytes = encodeSCTList([TestSCT(signature: []).encode()])
        #expect(decode(bytes[4...]) == .failure(.malformedSCT))
        #expect(parse(bytes) == .success([.failure(.malformedSCT)]))
    }

    @Test func continueIteratorAfterUnsupportedVersion() {
        let bytes = encodeSCTList([
            TestSCT().encode(),
            [0x1, 0x7, 0x0, 0x0, 0x1, UInt8(ascii: "?")],
            TestSCT(logID: [UInt8](repeating: UInt8(ascii: "m"), count: 32),
                    timestampMilliseconds: 0x7575_7575_7575_7575).encode(),
        ])
        #expect(parse(bytes) == .success([
            .success(LogIDAndTimestamp(logID: [UInt8](repeating: UInt8(ascii: "l"), count: 32),
                                       timestampMilliseconds: 0x7474_7474_7474_7474)),
            .failure(.unsupportedSCTVersion),
            .success(LogIDAndTimestamp(logID: [UInt8](repeating: UInt8(ascii: "m"), count: 32),
                                       timestampMilliseconds: 0x7575_7575_7575_7575)),
        ]))
    }

    @Test func illegalEmptySignature() {
        #expect(decode(TestSCT(signature: []).encode()[...]) == .failure(.malformedSCT))
    }

    @Test func illegalUnknownVersion() {
        #expect(decode(TestSCT(version: 1).encode()[...]) == .failure(.unsupportedSCTVersion))
    }

    @Test func illegalTrailingExtensionData() {
        #expect(parse([0x0, 0x1, UInt8(ascii: "?"), UInt8(ascii: "x")]) == .failure(.malformedSCT))
    }
}
