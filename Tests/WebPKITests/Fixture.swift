// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

#if canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#elseif canImport(Darwin)
import Darwin
#endif

import WebPKI

/// The bytes of a file under `Fixtures/`, the crate's `tests/` data files.
/// Read with the C library so the tests stay Foundation-free.
func fixture(_ name: String, file: StaticString = #filePath) -> [UInt8] {
    let here = "\(file)"
    let directory = here[..<(here.lastIndex(of: "/") ?? here.endIndex)]
    let path = "\(directory)/Fixtures/\(name)"
    guard let handle = fopen(path, "rb") else {
        fatalError("missing fixture \(path)")
    }
    defer { fclose(handle) }
    var bytes: [UInt8] = []
    var buffer = [UInt8](repeating: 0, count: 65_536)
    while true {
        let count = fread(&buffer, 1, buffer.count, handle)
        if count == 0 { break }
        bytes.append(contentsOf: buffer[..<count])
    }
    return bytes
}

/// The time the crate's `tests/` use for most checks.
func time(_ seconds: UInt64) -> UnixTime {
    UnixTime(secondsSinceUnixEpoch: seconds)
}
