# ``WebPKI``

Web PKI certificate validation, translated from the Rust `rustls-webpki` crate.

## Overview

This module checks that a peer's certificate chains to a trust anchor and is valid for
the name you connected to. It parses certificates without copying, builds a path through
the intermediates the peer sent, and checks signatures, validity, basic constraints,
extended key usage and name constraints along it.

It has no dependencies. Signatures are checked by values conforming to
``SignatureVerificationAlgorithm``; the `WebPKICrypto` module provides the crate's set on
swift-crypto.

```swift
import WebPKI
import WebPKICrypto

let anchors = try rootCertificates.map { try TrustAnchor(trustedCertificate: $0) }
let leaf = try EndEntityCertificate(der: peerChain[0])
let path = try leaf.verify(
    supportedAlgorithms: WebPKICrypto.allVerificationAlgorithms,
    trustAnchors: anchors,
    intermediates: Array(peerChain.dropFirst()),
    time: UnixTime(secondsSinceUnixEpoch: now),
    usage: KeyUsage.serverAuth
)
try leaf.verifyIsValid(for: try ServerName("example.com"))
```

All of `verify`, `verifyIsValid(for:)` and, in a TLS handshake, `verifySignature` must
succeed before the connection is trusted.

## Topics

### Certificates

- ``EndEntityCertificate``
- ``Certificate``
- ``TrustAnchor``
- ``RawPublicKeyEntity``
- ``VerifiedPath``

### Names

- ``ServerName``
- ``DNSName``
- ``IPAddress``
- ``InvalidDNSNameError``
- ``AddressParseError``

### Key usage

- ``KeyUsage``
- ``KeyPurposeID``
- ``KeyPurposeIDs``
- ``ExtendedKeyUsageValidator``

### Signatures

- ``SignatureVerificationAlgorithm``
- ``AlgorithmIdentifier``

### Time

- ``UnixTime``

### Certificate transparency

- ``LogIDAndTimestamp``
- ``SCTError``

### Errors

- ``WebPKIError``
- ``DERTypeID``
- ``InvalidNameContext``
- ``UnsupportedSignatureAlgorithmContext``
- ``UnsupportedSignatureAlgorithmForPublicKeyContext``
- ``RequiredEKUNotFoundContext``
