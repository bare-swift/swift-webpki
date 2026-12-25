// swift-tools-version: 6.4
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import PackageDescription

let package = Package(
    name: "swift-webpki",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "WebPKI", targets: ["WebPKI"]),
        .library(name: "WebPKICrypto", targets: ["WebPKICrypto"]),
    ],
    dependencies: [
        .package(url: "https://github.com/swiftlang/swift-docc-plugin.git", from: "1.4.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),
    ],
    targets: [
        .target(name: "WebPKI"),
        .target(
            name: "WebPKICrypto",
            dependencies: [
                "WebPKI",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "_CryptoExtras", package: "swift-crypto"),
            ]
        ),
        .testTarget(
            name: "WebPKITests",
            dependencies: ["WebPKI", "WebPKICrypto"],
            exclude: ["Fixtures"]
        ),
    ]
)
