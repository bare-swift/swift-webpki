# ``WebPKICrypto``

The signature algorithms of `rustls-webpki`, on swift-crypto.

## Overview

Each value conforms to `WebPKI`'s `SignatureVerificationAlgorithm`. Pass
``WebPKICrypto/allVerificationAlgorithms`` to `EndEntityCertificate.verify` unless you
need a narrower set.

The key checks follow the crate's `ring` backend: ECDSA public keys must be
uncompressed points, and RSA keys must have a 2048 to 8192-bit modulus (3072 to 8192 for
``WebPKICrypto/rsaPKCS1_3072_8192SHA384``), an odd public exponent of at most 33 bits,
and a signature exactly as long as the modulus.

This module depends on swift-crypto, which links Foundation on Linux.

## Topics

### Algorithm sets

- ``WebPKICrypto/allVerificationAlgorithms``
