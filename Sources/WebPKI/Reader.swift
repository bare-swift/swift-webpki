// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// A cursor over untrusted bytes. The `untrusted` crate's `Reader`: every read
/// is bounds-checked and reports the end of input instead of trapping.
///
/// Slices keep the indices of the buffer they came from, so a value read from a
/// certificate still points into the certificate's bytes without copying.
struct Reader {
    private(set) var input: ArraySlice<UInt8>

    init(_ input: ArraySlice<UInt8>) {
        self.input = input
    }

    var atEnd: Bool { input.isEmpty }

    /// Whether the next byte is `byte`, without consuming it.
    func peek(_ byte: UInt8) -> Bool {
        input.first == byte
    }

    /// Reads one byte, or returns `nil` at the end of input.
    mutating func readByte() -> UInt8? {
        guard let byte = input.first else { return nil }
        input = input.dropFirst()
        return byte
    }

    /// Reads `count` bytes, or returns `nil` if fewer remain.
    mutating func readBytes(_ count: Int) -> ArraySlice<UInt8>? {
        guard count >= 0, count <= input.count else { return nil }
        let start = input.startIndex
        let value = input[start..<(start + count)]
        input = input[(start + count)...]
        return value
    }

    /// Skips `count` bytes. Returns `false` if fewer remain.
    @discardableResult
    mutating func skip(_ count: Int) -> Bool {
        readBytes(count) != nil
    }

    mutating func readBytesToEnd() -> ArraySlice<UInt8> {
        let value = input
        input = input[input.endIndex...]
        return value
    }

    mutating func skipToEnd() {
        input = input[input.endIndex...]
    }

    /// Runs `body`, then returns the bytes it consumed along with its result.
    mutating func readPartial<T>(
        _ body: (inout Reader) throws(WebPKIError) -> T
    ) throws(WebPKIError) -> (ArraySlice<UInt8>, T) {
        let original = input
        let result = try body(&self)
        return (original[original.startIndex..<input.startIndex], result)
    }
}

extension ArraySlice where Element == UInt8 {
    /// Runs `body` over all of these bytes. Fails with `incomplete` if `body`
    /// leaves any unread: the `untrusted` crate's `Input::read_all`.
    func readAll<T>(
        _ incomplete: WebPKIError,
        _ body: (inout Reader) throws(WebPKIError) -> T
    ) throws(WebPKIError) -> T {
        var reader = Reader(self)
        let result = try body(&reader)
        guard reader.atEnd else { throw incomplete }
        return result
    }
}

/// `untrusted::read_all_optional`: runs `body` over `input` if there is one.
func readAllOptional<T>(
    _ input: ArraySlice<UInt8>?,
    _ incomplete: WebPKIError,
    _ body: (inout Reader?) throws(WebPKIError) -> T
) throws(WebPKIError) -> T {
    guard let input else {
        var none: Reader? = nil
        return try body(&none)
    }
    var reader: Reader? = Reader(input)
    let result = try body(&reader)
    guard reader?.atEnd ?? true else { throw incomplete }
    return result
}

extension ArraySlice where Element == UInt8 {
    /// Whether two byte strings are equal. Faster than `elementsEqual`, which
    /// path building calls millions of times in the worst case.
    @inline(__always)
    func sameBytes(_ other: ArraySlice<UInt8>) -> Bool {
        guard count == other.count else { return false }
        return withUnsafeBufferPointer { a in
            other.withUnsafeBufferPointer { b in
                var i = 0
                while i < a.count {
                    if a[i] != b[i] { return false }
                    i += 1
                }
                return true
            }
        }
    }

    @inline(__always)
    func sameBytes(_ other: [UInt8]) -> Bool { sameBytes(other[...]) }
}
