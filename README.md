# swift-webpki

Web PKI certificate validation for Swift: it checks that a server's certificate chains to a trusted root and is valid for the name you connected to. It's translated from the Rust [`rustls-webpki`](https://crates.io/crates/rustls-webpki) crate (0.103.17), the validator rustls uses, with the server name types from [`rustls-pki-types`](https://crates.io/crates/rustls-pki-types). It's Sendable and uses typed throws.

Part of the [bare-swift](https://github.com/bare-swift) ecosystem. The design is [RFC-0060](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0060-tls-client.md), the first step towards a TLS 1.3 client.

Two modules:

- **`WebPKI`** parses certificates and builds and checks paths. It has no dependencies and doesn't import Foundation. Signature checks go through a `SignatureVerificationAlgorithm` protocol, so you can bring your own.
- **`WebPKICrypto`** provides the crate's algorithms on [swift-crypto](https://github.com/apple/swift-crypto): ECDSA P-256 and P-384, Ed25519, and RSA PKCS#1 v1.5 and PSS.

## Install

```swift
.package(url: "https://github.com/bare-swift/swift-webpki.git", from: "0.1.0")
```

```swift
.product(name: "WebPKI", package: "swift-webpki"),
.product(name: "WebPKICrypto", package: "swift-webpki"),
```

## Usage

```swift
import WebPKI
import WebPKICrypto

// Trust anchors, usually from a root store such as swift-webpki-roots.
let anchors = try rootCertificates.map { try TrustAnchor(trustedCertificate: $0) }

// The peer's certificates, leaf first, as DER.
let leaf = try EndEntityCertificate(der: peerChain[0])
let path = try leaf.verify(
    supportedAlgorithms: WebPKICrypto.allVerificationAlgorithms,
    trustAnchors: anchors,
    intermediates: Array(peerChain.dropFirst()),
    time: UnixTime(secondsSinceUnixEpoch: now),
    usage: KeyUsage.serverAuth
)
try leaf.verifyIsValid(for: try ServerName("example.com"))

// In the TLS handshake, check the server's CertificateVerify signature.
try leaf.verifySignature(WebPKICrypto.ecdsaP256SHA256, message: transcript, signature: signature)
```

All three checks are needed before you trust the connection. `verify` returns the path it found (`path.intermediateCertificates`, `path.anchor`). Errors are a single `WebPKIError` enum; when several paths fail, the most specific error is reported, as upstream.

## What is checked

- Each certificate is DER (minimal lengths, no high tag numbers), v3, and its two signature algorithm fields match. Unknown critical extensions are refused (trust anchors ignore them).
- Signatures along the path, with the supported algorithms only. RSA keys must be 2048 to 8192 bits; ECDSA keys must use uncompressed points.
- Validity times, basic constraints and path length, extended key usage (`KeyUsage.serverAuth`, `.clientAuth`, `.required(_:)`, `.requiredIfPresent(_:)`).
- Name constraints on DNS names, IP addresses, URIs and directory names, including wildcard names against permitted and excluded subtrees.
- A path has at most six intermediates. One search makes at most 100 signature checks, 200,000 path-building steps and 250,000 name-constraint comparisons, so a hostile chain can't make it run for long.
- A built-in list of distrusted keys (the crate's `DISTRUSTED_SPKIS`) rejects any path through them.

## Not included

- **Revocation (CRLs).** rustls-webpki can check CRLs you supply; this port leaves that out for 0.1, like browsers' default path. The CRL distribution points in a certificate are still parsed.
- **P-521 and ML-DSA**, which upstream has only with its `aws-lc-rs` backend. The port follows the `ring` backend.
- **Point compression** for ECDSA keys, which `ring` refuses too.

## Foundation note

`WebPKI` doesn't import Foundation and has no dependencies. `WebPKICrypto` depends on swift-crypto, which links Foundation on Linux. RFC-0060 amends [RFC-0045](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0045-phase-39-anchor-server-primitives-arc.md) decision D1 so the new `tls` tier may use swift-crypto, as the auth tier does. RSA uses swift-crypto's `_CryptoExtras`.

## Tests

284 tests: the crate's `tests/` directory (signature, TLS server certificate, integration, EKU, client auth and v1 certificate tests), its unit tests including Chromium's signed-data vectors, and the `rustls-pki-types` server name tables. What isn't ported, and why, is in [`Tests/Vectors/EXCEPTIONS.md`](Tests/Vectors/EXCEPTIONS.md). Certificates the crate makes at test time with `rcgen` are committed under `Tests/WebPKITests/Fixtures/generated/`, made by `scripts/generate-fixtures.py`.

## License

Apache 2.0 with LLVM exceptions. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
