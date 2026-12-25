#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Copyright (c) 2026 The bare-swift Project Authors.
"""Makes the certificates that rustls-webpki's tests build at run time with
rcgen, so the Swift tests can load them as fixtures.

Each certificate is made the way the crate's test helpers make it
(tests/common/mod.rs, src/test_utils.rs): ECDSA P-256 with SHA-256, CAs with
basicConstraints cA=TRUE (critical) and keyUsage keyCertSign, end entities
with cA=FALSE. Validity runs from 1975 to 4096, rcgen's default, unless a test
says otherwise. The certificates are random each run; the committed ones are
what the tests use.

Run from the package root: python3 scripts/generate-fixtures.py
Needs the `cryptography` package.
"""

import datetime
import ipaddress
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.name import _ASN1Type
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

OUT = os.path.join("Tests", "WebPKITests", "Fixtures", "generated")
NOT_BEFORE = datetime.datetime(1975, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(4096, 1, 1, tzinfo=datetime.timezone.utc)


def key():
    return ec.generate_private_key(ec.SECP256R1())


def name(org=None, cn=None, email=None):
    attrs = []
    if cn is not None:
        attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    if email is not None:
        attrs.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, email))
    if org is not None:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    return x509.Name(attrs)


class Issuer:
    def __init__(self, cert, key):
        self.cert = cert
        self.key = key


def build(subject, public_key, issuer_name, signing_key, extensions, not_before=NOT_BEFORE, not_after=NOT_AFTER):
    b = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    for ext, critical in extensions:
        b = b.add_extension(ext, critical=critical)
    return b.sign(signing_key, hashes.SHA256())


def make_issuer(org, path_len=None, extra=(), issuer=None, ekus=None, k=None):
    """A CA. Self-signed unless `issuer` is given."""
    k = k or key()
    exts = [
        (x509.BasicConstraints(ca=True, path_length=path_len), True),
        (
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            True,
        ),
    ]
    if ekus is not None:
        exts.append((x509.ExtendedKeyUsage(ekus), False))
    exts.extend(extra)
    subject = name(org=org)
    if issuer is None:
        cert = build(subject, k.public_key(), subject, k, exts)
    else:
        cert = build(subject, k.public_key(), issuer.cert.subject, issuer.key, exts)
    return Issuer(cert, k)


def make_end_entity(issuer, sans=(), org="test", cn=None, email=None, ekus=None, extra=(), subject=None):
    k = key()
    exts = [(x509.BasicConstraints(ca=False, path_length=None), True)]
    if sans:
        exts.append((x509.SubjectAlternativeName(list(sans)), False))
    if ekus is not None:
        exts.append((x509.ExtendedKeyUsage(ekus), False))
    exts.extend(extra)
    subject = subject or name(org=org, cn=cn, email=email)
    return build(subject, k.public_key(), issuer.cert.subject, issuer.key, exts)


def ee_for(issuer):
    """src/test_utils.rs make_end_entity: an end entity for example.com."""
    return make_end_entity(issuer, sans=[x509.DNSName("example.com")])


def write(stem, cert):
    with open(os.path.join(OUT, stem + ".der"), "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.DER))


def uri_name_constraints(uri, tag):
    """The crate hand-encodes these: rcgen has no URI subtree."""
    gn = bytes([0x86, len(uri)]) + uri
    subtree = bytes([0x30, len(gn)]) + gn
    subtrees = bytes([tag, len(subtree)]) + subtree
    nc = bytes([0x30, len(subtrees)]) + subtrees
    return x509.UnrecognizedExtension(x509.ObjectIdentifier("2.5.29.30"), nc)


def tls_server_certs():
    # uri_san_rejected_against_uri_{permitted,excluded}_subtree
    for stem, uri, tag in [
        ("uri_san_permitted_subtree", b"https://allowed.example.com", 0xA0),
        ("uri_san_excluded_subtree", b"https://evil.example.com", 0xA1),
    ]:
        ca = make_issuer("issuer.example.com", extra=[(uri_name_constraints(uri, tag), True)])
        ee = make_end_entity(ca, sans=[x509.UniformResourceIdentifier("https://evil.example.com")])
        write(stem + ".ca", ca.cert)
        write(stem + ".ee", ee)

    # wildcard_san_rejected_if_could_match_excluded_subtree
    ca = make_issuer(
        "issuer.example.com",
        extra=[(x509.NameConstraints(permitted_subtrees=None, excluded_subtrees=[x509.DNSName("evil.example.com")]), True)],
    )
    write("wildcard_could_match_excluded.ca", ca.cert)
    write("wildcard_could_match_excluded.ee", make_end_entity(ca, sans=[x509.DNSName("*.example.com")]))

    # wildcard_san_rejected_if_could_match_name_outside_permitted_subtree
    ca = make_issuer(
        "issuer.example.com",
        extra=[(x509.NameConstraints(permitted_subtrees=[x509.DNSName("foo.example.com")], excluded_subtrees=None), True)],
    )
    write("wildcard_outside_permitted.ca", ca.cert)
    write("wildcard_outside_permitted.ee", make_end_entity(ca, sans=[x509.DNSName("*.example.com")]))


def client_auth():
    """tests/client_auth.rs: an issuer and an end entity named after the test,
    the end entity for example.com with the given EKUs."""
    for stem, ekus in [
        ("cert_with_no_eku_accepted_for_client_auth", []),
        ("cert_with_clientauth_eku_accepted_for_client_auth", [ExtendedKeyUsageOID.CLIENT_AUTH]),
        ("cert_with_both_ekus_accepted_for_client_auth", [ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]),
        ("cert_with_serverauth_eku_rejected_for_client_auth", [ExtendedKeyUsageOID.SERVER_AUTH]),
    ]:
        ca = make_issuer(stem)
        ee = make_end_entity(ca, sans=[x509.DNSName("example.com")], org=stem, ekus=ekus or None)
        write(stem + ".ca", ca.cert)
        write(stem + ".ee", ee)


def verify_cert_units():
    """The rcgen certificates of the unit tests in src/verify_cert.rs."""
    def chain(stem, ca, length, same_subject):
        prev = ca
        for i in range(length):
            org = "Bogus Subject" if same_subject else f"Bogus Subject {i}"
            prev = make_issuer(org, issuer=prev)
            write(f"{stem}.int{i}", prev.cert)
        return prev

    # test_too_many_signatures: 5 same-subject intermediates, anchor not in chain.
    ca = make_issuer("Bogus Subject")
    last = chain("too_many_signatures", ca, 5, True)
    write("too_many_signatures.ca", ca.cert)
    write("too_many_signatures.ee", ee_for(last))

    # test_too_many_path_calls: 10 same-subject intermediates plus an
    # unrelated anchor, whose certificate also goes first in the chain.
    ca = make_issuer("Bogus Subject")
    last = chain("too_many_path_calls", ca, 10, True)
    write("too_many_path_calls.ta", make_issuer("Bogus Trust Anchor").cert)
    write("too_many_path_calls.ee", ee_for(last))

    # longest_allowed_path / path_too_long
    for n in range(1, 8):
        ca = make_issuer(f"Bogus Subject {n}")
        last = chain(f"linear_{n}", ca, n, False)
        write(f"linear_{n}.ca", ca.cert)
        write(f"linear_{n}.ee", ee_for(last))

    # name_constraint_budget
    ca = make_issuer(
        "Constrained Root",
        extra=[(x509.NameConstraints(permitted_subtrees=[x509.DNSName(".com")], excluded_subtrees=None), True)],
    )
    write("name_constraint_budget.ca", ca.cert)
    for i in range(5):
        inter = make_issuer(f"Intermediate {i}", issuer=ca)
        write(f"name_constraint_budget.int{i}", inter.cert)
    write("name_constraint_budget.ee", ee_for(inter))

    # test_reject_candidate_path
    ta = make_issuer("Trust Anchor")
    a = make_issuer("Intermediate A", issuer=ta)
    c = make_issuer("Intermediate C", issuer=ta)
    bk = key()
    b_a = make_issuer("Intermediate", issuer=a, k=bk)
    b_c = make_issuer("Intermediate", issuer=c, k=bk)
    for stem, cert in [("ta", ta.cert), ("a", a.cert), ("c", c.cert), ("b_a", b_a.cert), ("b_c", b_c.cert)]:
        write(f"reject_candidate_path.{stem}", cert)
    write("reject_candidate_path.ee", ee_for(b_a))

    # distrusted_spki
    root = make_issuer("Root")
    issuing = make_issuer("Issuing Intermediate", issuer=root)
    unrelated = make_issuer("Intermediate", issuer=root)
    ik = key()
    intermediate = make_issuer("Intermediate", issuer=issuing, k=ik)
    cross_signed = make_issuer("Intermediate", issuer=root, k=ik)
    for stem, cert in [
        ("root", root.cert), ("issuing", issuing.cert), ("unrelated", unrelated.cert),
        ("intermediate", intermediate.cert), ("cross_signed", cross_signed.cert),
    ]:
        write(f"distrusted_spki.{stem}", cert)
    write("distrusted_spki.ee", ee_for(intermediate))


def anchor_and_end_entity_units():
    """The rcgen certificates of src/trust_anchor.rs and src/end_entity.rs."""
    for stem, oid in [("critical_unknown_oid", "1.2.3.4"), ("critical_unknown_id_ce_oid", "2.5.29.99")]:
        k = key()
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rcgen self signed cert")])
        cert = build(subject, k.public_key(), subject, k, [
            (x509.SubjectAlternativeName([x509.DNSName("example.com")]), False),
            (x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), bytes([1, 2])), True),
        ])
        write(stem, cert)

    issuer = make_issuer("Test")
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com", _ASN1Type.PrintableString)])
    write("printable_string_common_name.ee",
          make_end_entity(issuer, sans=[x509.DNSName("test.example.com")], subject=subject))


def main():
    os.makedirs(OUT, exist_ok=True)
    tls_server_certs()
    client_auth()
    verify_cert_units()
    anchor_and_end_entity_units()


if __name__ == "__main__":
    main()
