# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the package uses [Semantic Versioning](https://semver.org/).

## [0.1.0]  2026-12-25

### Added

- First release: a port of `rustls-webpki` 0.103.17, the web PKI certificate validation used by rustls (RFC-0060, Phase 67).
- `WebPKI` module, with no dependencies:
  - `Certificate`, `EndEntityCertificate`, `TrustAnchor` (from v3 or v1 certificates) and `RawPublicKeyEntity`.
  - `EndEntityCertificate.verify(...)` builds and checks a path to a trust anchor: signatures, validity, basic constraints, EKU, name constraints, and the crate's limits on signature checks, path-building calls and name-constraint comparisons.
  - `verifyIsValid(for:)` checks a DNS name (RFC 6125 wildcards) or IP address against the subjectAltName.
  - `ServerName`, `DNSName` and `IPAddress` from `rustls-pki-types`.
  - Signed certificate timestamp log IDs and times (`sctLogTimestamps()`).
  - The `SignatureVerificationAlgorithm` protocol: bring your own algorithms.
- `WebPKICrypto` module: the crate's algorithms on swift-crypto. ECDSA P-256 and P-384 (uncompressed points), Ed25519, RSA PKCS#1 v1.5 and PSS with 2048 to 8192-bit keys (3072 to 8192 for one variant), with ring's key checks.
- 284 tests. See `Tests/Vectors/EXCEPTIONS.md` for what differs from upstream.
