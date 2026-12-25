// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// A certificate presented by a peer, to be checked against trust anchors and
/// a name. The crate's `EndEntityCert`.
///
/// To check a TLS server's certificate, verify the path, then the name:
///
/// ```swift
/// let cert = try EndEntityCertificate(der: leaf)
/// let path = try cert.verify(
///     supportedAlgorithms: WebPKICrypto.allVerificationAlgorithms,
///     trustAnchors: anchors,
///     intermediates: rest,
///     time: now,
///     usage: KeyUsage.serverAuth
/// )
/// try cert.verifyIsValid(for: try ServerName("example.com"))
/// ```
public struct EndEntityCertificate: Sendable {
    /// The parsed certificate.
    public let certificate: Certificate

    /// Parses an end-entity certificate.
    public init(der: [UInt8]) throws(WebPKIError) {
        certificate = try Certificate(der: der)
    }

    init(_ certificate: Certificate) {
        self.certificate = certificate
    }

    /// Builds and checks a path from this certificate to one of
    /// `trustAnchors`, through any of `intermediates`, valid at `time` and for
    /// `usage`.
    ///
    /// Each certificate's validity period, basic constraints, extended key
    /// usage and signature are checked, and the anchors' and intermediates'
    /// name constraints are applied. Certificates whose keys are on the
    /// crate's distrust list are refused.
    ///
    /// `verifyPath`, if given, is called with each complete candidate path;
    /// throwing from it makes the search try other paths.
    ///
    /// Revocation is not checked: this package does not handle CRLs yet.
    public func verify(
        supportedAlgorithms: [any SignatureVerificationAlgorithm],
        trustAnchors: [TrustAnchor],
        intermediates: [[UInt8]],
        time: UnixTime,
        usage: some ExtendedKeyUsageValidator,
        verifyPath: ((VerifiedPath) throws(WebPKIError) -> Void)? = nil
    ) throws(WebPKIError) -> VerifiedPath {
        try ChainOptions(
            eku: usage,
            supportedAlgorithms: supportedAlgorithms,
            trustAnchors: trustAnchors,
            intermediates: intermediates,
            distrustedSPKIs: distrustedSPKIs
        ).buildChain(self, time: time, verifyPath: verifyPath)
    }

    /// Checks that the certificate is valid for `serverName`: a DNS name must
    /// match a subjectAltName DNS name (wildcards allowed), and an IP address
    /// must equal a subjectAltName IP address.
    public func verifyIsValid(for serverName: ServerName) throws(WebPKIError) {
        switch serverName {
        case .dnsName(let name): try verifyDNSNames(name, certificate)
        case .ipAddress(let ip): try verifyIPAddressNames(ip, certificate)
        }
    }

    /// Verifies a signature made with this certificate's key, as in a TLS
    /// CertificateVerify message.
    public func verifySignature(
        _ algorithm: any SignatureVerificationAlgorithm,
        message: [UInt8],
        signature: [UInt8]
    ) throws(WebPKIError) {
        try WebPKI.verifySignature(algorithm, spki: certificate.spki, message: message[...], signature: signature[...])
    }

    /// The log IDs and timestamps of the signed certificate timestamps
    /// embedded in the certificate (RFC 6962).
    public func sctLogTimestamps() throws(SCTError) -> [Result<LogIDAndTimestamp, SCTError>] {
        try SCTParser.parse(certificate.scts)
    }

    /// The certificate's serial number.
    public var serial: [UInt8] { certificate.serial }
    /// The issuer's distinguished name, without its SEQUENCE header.
    public var issuer: [UInt8] { certificate.issuer }
    /// The subject's distinguished name, without its SEQUENCE header.
    public var subject: [UInt8] { certificate.subject }
    /// The SubjectPublicKeyInfo, with its SEQUENCE header.
    public var subjectPublicKeyInfo: [UInt8] { certificate.subjectPublicKeyInfo }
    /// The valid DNS names in the subjectAltName extension.
    public var validDNSNames: [String] { certificate.validDNSNames }
    /// The URIs in the subjectAltName extension.
    public var validURINames: [String] { certificate.validURINames }
    /// The whole certificate, as DER.
    public var der: [UInt8] { certificate.der }
}

/// A trust anchor: a CA's subject, public key and optional name constraints.
/// The `pki-types` crate's `TrustAnchor`.
public struct TrustAnchor: Sendable, Hashable {
    /// The CA's distinguished name, without its SEQUENCE header.
    public var subject: [UInt8]
    /// The CA's SubjectPublicKeyInfo, without its SEQUENCE header.
    public var subjectPublicKeyInfo: [UInt8]
    /// The CA's name constraints extension value, without its SEQUENCE header.
    public var nameConstraints: [UInt8]?

    public init(subject: [UInt8], subjectPublicKeyInfo: [UInt8], nameConstraints: [UInt8]? = nil) {
        self.subject = subject
        self.subjectPublicKeyInfo = subjectPublicKeyInfo
        self.nameConstraints = nameConstraints
    }

    /// Makes a trust anchor from a trusted CA certificate. Unknown critical
    /// extensions are ignored, and X.509 v1 certificates are accepted (some
    /// old roots are v1). The crate's `anchor_from_trusted_cert`.
    public init(trustedCertificate der: [UInt8]) throws(WebPKIError) {
        do {
            let cert = try Certificate.forTrustAnchor(der)
            self.init(
                subject: cert.subject,
                subjectPublicKeyInfo: Array(cert.spki),
                nameConstraints: cert.nameConstraints.map(Array.init)
            )
        } catch .unsupportedCertVersion {
            do {
                self = try TrustAnchor.fromV1Certificate(der)
            } catch {
                throw .badDER
            }
        }
    }

    /// The SubjectPublicKeyInfo with its SEQUENCE header. The crate's
    /// `spki_for_anchor`.
    public var wrappedSubjectPublicKeyInfo: [UInt8] {
        DER.wrap(.sequence, subjectPublicKeyInfo[...])
    }

    /// Reads the subject and key from a v1 certificate, which has no version
    /// field and no extensions. Its signature is not checked: the certificate
    /// is trusted as configured.
    private static func fromV1Certificate(_ der: [UInt8]) throws(WebPKIError) -> TrustAnchor {
        try der[...].readAll(.badDER) { (input: inout Reader) throws(WebPKIError) in
            try DER.nested(&input, .sequence, .trailingData(.trustAnchorV1)) { (cert: inout Reader) throws(WebPKIError) in
                let anchor = Result { () throws(WebPKIError) -> TrustAnchor in
                    try DER.nested(&cert, .sequence, .trailingData(.trustAnchorV1TBSCertificate)) {
                        (tbs: inout Reader) throws(WebPKIError) in
                        _ = try lenientCertificateSerialNumber(&tbs)
                        _ = try DER.expectTag(&tbs, .sequence)  // signature
                        _ = try DER.expectTag(&tbs, .sequence)  // issuer
                        _ = try DER.expectTag(&tbs, .sequence)  // validity
                        let subject = try DER.expectTag(&tbs, .sequence)
                        let spki = try DER.expectTag(&tbs, .sequence)
                        return TrustAnchor(subject: Array(subject), subjectPublicKeyInfo: Array(spki))
                    }
                }
                // The crate reads the signature fields before reporting a TBS
                // error, so do the same.
                _ = try DER.expectTag(&cert, .sequence)
                _ = try DER.expectTag(&cert, .bitString)
                return try anchor.get()
            }
        }
    }
}

/// A peer identified by a raw public key (RFC 7250) rather than a
/// certificate. The crate's `RawPublicKeyEntity`.
public struct RawPublicKeyEntity: Sendable {
    /// The SubjectPublicKeyInfo, without its SEQUENCE header.
    let spki: ArraySlice<UInt8>

    /// Parses a DER SubjectPublicKeyInfo.
    public init(subjectPublicKeyInfo der: [UInt8]) throws(WebPKIError) {
        spki = try der[...].readAll(.trailingData(.subjectPublicKeyInfo)) { (reader: inout Reader) throws(WebPKIError) in
            let untagged = try DER.expectTag(&reader, .sequence)
            _ = try untagged.readAll(.trailingData(.subjectPublicKeyInfo), SubjectPublicKeyInfo.fromDER)
            return untagged
        }
    }

    /// Verifies a signature made with this key.
    public func verifySignature(
        _ algorithm: any SignatureVerificationAlgorithm,
        message: [UInt8],
        signature: [UInt8]
    ) throws(WebPKIError) {
        try WebPKI.verifySignature(algorithm, spki: spki, message: message[...], signature: signature[...])
    }
}
