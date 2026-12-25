# Test-parity exceptions

Per [RFC-0002](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0002-test-parity-policy.md), this file records how the tests differ from upstream.

## Source: `rustls-webpki` 0.103.17

The crate's `tests/` directory and its data are only in the git repository (tag `v/0.103.17`), not in the published crate. They are copied to `Tests/WebPKITests/Fixtures/`. Tests read them with the C library at run time, relative to the test source file, so the tests stay Foundation-free.

### Repository `tests/` (299)

Ported (168):
- **`signatures.rs`** (109 of 121), generated into `SignatureTests.swift`. The 12 not ported are the P-521 tests, which run only with the `aws-lc-rs` feature and not with `ring`. This port follows the `ring` configuration, which has no P-521.
- **`tls_server_certs.rs`** (27), in `TLSServerCertTests.swift`. Four tests build their certificates at run time with `rcgen`. Those certificates are made the same way by `scripts/generate-fixtures.py` and committed under `Fixtures/generated/`.
- **`integration.rs`** (21), in `IntegrationTests.swift`.
- **`cert_v1_unsupported.rs`** (1), **`cert_without_extensions.rs`** (2), **`custom_ekus.rs`** (3), **`client_auth.rs`** (4, certificates from the generator) and **`amazon.rs`** (1), in `MiscCertTests.swift`. Upstream `amazon.rs` builds the path with the Amazon CRLs as revocation options; the port builds the same path without them, since CRLs are out of scope (below).

Not ported (131):
- **`signatures.rs`** (12): the P-521 tests, as above.
- **`crl_tests.rs`** (19), **`revocation.rs`** (34) and **`client_auth_revocation.rs`** (64): certificate revocation lists are out of scope for 0.1 (RFC-0060). TLS clients in browsers and rustls's default verifier do not check CRLs either. They can be ported with CRL support later.
- **`better_tls.rs`** (2): `path_building` and `name_constraints` run Netflix's BetterTLS suite from a 6.7 MB compressed JSON file. Both are `#[ignore]` upstream (opt-in, slow). Planned as an opt-in job.

### Unit tests in `src/` (131)

Ported (106), one suite per module:
- `der.rs` (12) and `time.rs` (4): `DERAndTimeTests.swift`.
- `subject_name/dns_name.rs` (4, all table rows except six that upstream comments out) and `subject_name/ip_address.rs` (5): `NameMatchingTests.swift`.
- `sct.rs` (11): `SCTTests.swift`.
- `cert.rs` (10), `rpk_entity.rs` (2), `subject_name/mod.rs` (2), `end_entity.rs` (2), `trust_anchor.rs` (2) and `verify_cert.rs` (12): `UnitTests.swift`. The certificates these tests make with `rcgen` come from the generator.
- `alg_tests.rs` (40 of 43): `AlgorithmTests.swift`, with the algorithm list of `ring_algs.rs`'s tests.

Not ported (25):
- **`alg_tests.rs`: `self_signed_ml_dsa_44`, `_65`, `_87`** (3) need ML-DSA, which only the `aws-lc-rs` feature has.
- **`crl/mod.rs`** (1) and **`crl/types.rs`** (21): CRLs, as above.

Differences:
- **`verify_cert.rs`** calls `build_chain_inner` with a custom budget. The port has `ChainOptions.buildChainResult(_:time:verifyPath:budget:)` for the same purpose.
- **`cert.rs`: `test_crl_distribution_point_with_reasons`** checks reason bits 0 to 10 by number, since there is no `RevocationReason` type without CRL support.
- **`end_entity.rs`, `trust_anchor.rs` and `verify_cert.rs`** use committed certificates instead of making new ones each run. The generator makes them as `rcgen` does (ECDSA P-256, the same names, extensions and validity), with one difference: the generated end entities have the subject `O=test` instead of rcgen's default `CN=rcgen self signed cert`. No test reads it.
- **`verify_cert.rs`: `roundtrip`** keeps the crate's OID decoder exactly, including that it shifts by 8 bits per byte rather than 7 (`[0x84, 0x37, 0x03]` decodes as 2.999.3). The decoder is used only for display and error contexts; matching compares the encoded bytes.

## Source: `rustls-pki-types` 1.16.0 (`src/server_name.rs`)

Ported (9 of 11), in `ServerNameTests.swift`: the 56-row DNS name table, `error_is_display`, `dns_name_is_debug`, `dns_name_traits`, `try_from_ascii_rejects_bad_utf8`, the IPv4 and IPv6 parser tables, `try_from_ascii_ip_address_test` and `to_str`.

Not ported (2):
- **`error_is_debug`** checks Rust's derived `Debug` text for a unit struct.
- **`try_from_ascii_str_ip_address_test`** is the same table as `try_from_ascii_ip_address_test`, through `&str` instead of `&[u8]`. Swift has one string input.

## Added tests

- IPv6 text follows RFC 5952 (`IPAddressTextTests`), since `IPAddress.description` replaces `to_str` for addresses that were not parsed from text.
