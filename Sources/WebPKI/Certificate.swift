// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// A parsed X.509 v3 certificate. The crate's `Cert`.
///
/// Parsing checks the structure and remembers the extensions path building
/// needs. Unknown critical extensions are refused. Every value is a slice of
/// the certificate's own bytes, so parsing copies nothing.
public struct Certificate: Sendable {
    /// The parsed fields live in one shared object, so copying a certificate
    /// (path building does it often) costs one reference count, not fifteen.
    private final class Storage: Sendable {
        let fields: CertificateFields
        init(_ fields: CertificateFields) { self.fields = fields }
    }

    private let storage: Storage

    /// Parses a certificate.
    public init(der: [UInt8]) throws(WebPKIError) {
        storage = Storage(try CertificateFields(der: der, policy: .strict))
    }

    /// Parses a certificate that will be used as a trust anchor, ignoring
    /// unknown critical extensions.
    static func forTrustAnchor(_ der: [UInt8]) throws(WebPKIError) -> Certificate {
        Certificate(storage: Storage(try CertificateFields(der: der, policy: .ignoreCritical)))
    }

    private init(storage: Storage) {
        self.storage = storage
    }

    var serialValue: ArraySlice<UInt8> { storage.fields.serialValue }
    var signedData: SignedData { storage.fields.signedData }
    var issuerValue: ArraySlice<UInt8> { storage.fields.issuerValue }
    var validity: ArraySlice<UInt8> { storage.fields.validity }
    var subjectValue: ArraySlice<UInt8> { storage.fields.subjectValue }
    var spki: ArraySlice<UInt8> { storage.fields.spki }
    var basicConstraints: ArraySlice<UInt8>? { storage.fields.basicConstraints }
    var keyUsage: ArraySlice<UInt8>? { storage.fields.keyUsage }
    var eku: ArraySlice<UInt8>? { storage.fields.eku }
    var nameConstraints: ArraySlice<UInt8>? { storage.fields.nameConstraints }
    var subjectAltName: ArraySlice<UInt8>? { storage.fields.subjectAltName }
    var crlDistributionPointsValue: ArraySlice<UInt8>? { storage.fields.crlDistributionPointsValue }
    var scts: ArraySlice<UInt8>? { storage.fields.scts }

    /// The whole certificate, as DER.
    public var der: [UInt8] { storage.fields.der }

    /// The certificate's serial number: the INTEGER's contents, which may start
    /// with a zero byte for a positive number with the high bit set.
    public var serial: [UInt8] { Array(serialValue) }

    /// The issuer's distinguished name, without its SEQUENCE header.
    public var issuer: [UInt8] { Array(issuerValue) }

    /// The subject's distinguished name, without its SEQUENCE header.
    public var subject: [UInt8] { Array(subjectValue) }

    /// The SubjectPublicKeyInfo, with its SEQUENCE header.
    public var subjectPublicKeyInfo: [UInt8] { DER.wrap(.sequence, spki) }

    /// The DNS names in the subjectAltName extension that are valid DNS names
    /// or valid wildcard names. Malformed names are skipped.
    public var validDNSNames: [String] {
        var names: [String] = []
        for result in NameIterator(subjectAltName) {
            guard case .success(.dnsName(let presented)) = result else { continue }
            guard let text = String(validating: presented, as: UTF8.self) else { continue }
            if (try? DNSName(text)) != nil || isValidWildcardDNSName(presented) {
                names.append(text)
            }
        }
        return names
    }

    /// The URIs in the subjectAltName extension that are valid UTF-8.
    public var validURINames: [String] {
        var names: [String] = []
        for result in NameIterator(subjectAltName) {
            guard case .success(.uniformResourceIdentifier(let presented)) = result else { continue }
            if let text = String(validating: presented, as: UTF8.self) { names.append(text) }
        }
        return names
    }

    /// The CRL distribution points, if the certificate has the extension.
    var crlDistributionPoints: [Result<CRLDistributionPoint, WebPKIError>]? {
        guard let value = crlDistributionPointsValue else { return nil }
        var reader = Reader(value)
        var points: [Result<CRLDistributionPoint, WebPKIError>] = []
        while !reader.atEnd {
            do {
                points.append(.success(try CRLDistributionPoint.fromDER(&reader)))
            } catch {
                points.append(.failure(error))
                break
            }
        }
        return points
    }
}

/// The fields of a parsed certificate.
struct CertificateFields: Sendable {
    let serialValue: ArraySlice<UInt8>
    let signedData: SignedData
    let issuerValue: ArraySlice<UInt8>
    let validity: ArraySlice<UInt8>
    let subjectValue: ArraySlice<UInt8>
    let spki: ArraySlice<UInt8>

    var basicConstraints: ArraySlice<UInt8>?
    var keyUsage: ArraySlice<UInt8>?
    var eku: ArraySlice<UInt8>?
    var nameConstraints: ArraySlice<UInt8>?
    var subjectAltName: ArraySlice<UInt8>?
    var crlDistributionPointsValue: ArraySlice<UInt8>?
    var scts: ArraySlice<UInt8>?

    let der: [UInt8]

    init(der: [UInt8], policy: UnknownExtensionPolicy) throws(WebPKIError) {
        let (tbs, signedData) = try der[...].readAll(.trailingData(.certificate)) { (input: inout Reader) throws(WebPKIError) in
            try DER.nested(&input, .sequence, .trailingData(.signedData)) { (inner: inout Reader) throws(WebPKIError) in
                // Limit the TBSCertificate to 64 KiB - 1: no certificate in
                // practice is larger, and it bounds the work an attacker can cause.
                try SignedData.fromDER(&inner, sizeLimit: DER.twoByteDERSize)
            }
        }
        self = try tbs.readAll(.trailingData(.certificateTBSCertificate)) { (tbs: inout Reader) throws(WebPKIError) in
            try version3(&tbs)
            let serial = try lenientCertificateSerialNumber(&tbs)
            let signature = try DER.expectTag(&tbs, .sequence)
            // The two algorithm identifiers must be byte-for-byte the same.
            guard signature.sameBytes(signedData.algorithm) else {
                throw .signatureAlgorithmMismatch
            }
            let issuer = try DER.expectTag(&tbs, .sequence)
            let validity = try DER.expectTag(&tbs, .sequence)
            let subject = try DER.expectTag(&tbs, .sequence)
            let spki = try DER.expectTag(&tbs, .sequence)
            // issuerUniqueID and subjectUniqueID are not allowed in v3 web PKI
            // certificates, so they are rejected as unexpected tags below.
            var cert = CertificateFields(
                serialValue: serial, signedData: signedData, issuerValue: issuer,
                validity: validity, subjectValue: subject, spki: spki, der: der
            )
            if !tbs.atEnd {
                try DER.nested(&tbs, .contextSpecificConstructed3, .trailingData(.certificateExtensions)) {
                    (tagged: inout Reader) throws(WebPKIError) in
                    try DER.nestedOf(
                        &tagged, outer: .sequence, inner: .sequence, .trailingData(.extension),
                        allowEmpty: true
                    ) { (ext: inout Reader) throws(WebPKIError) in
                        try cert.remember(try Extension.fromDER(&ext), policy: policy)
                    }
                }
            }
            return cert
        }
    }

    private init(
        serialValue: ArraySlice<UInt8>, signedData: SignedData, issuerValue: ArraySlice<UInt8>,
        validity: ArraySlice<UInt8>, subjectValue: ArraySlice<UInt8>, spki: ArraySlice<UInt8>,
        der: [UInt8]
    ) {
        self.serialValue = serialValue
        self.signedData = signedData
        self.issuerValue = issuerValue
        self.validity = validity
        self.subjectValue = subjectValue
        self.spki = spki
        self.der = der
    }

    private mutating func remember(_ ext: Extension, policy: UnknownExtensionPolicy) throws(WebPKIError) {
        if ext.id.sameBytes(sctListOID) {
            return try setExtensionOnce(&scts) { () throws(WebPKIError) in
                try ext.value.readAll(.badDER) { (value: inout Reader) throws(WebPKIError) in
                    try DER.expectTag(&value, .octetString)
                }
            }
        }
        try rememberExtension(ext, policy: policy) { (id: UInt8) throws(WebPKIError) in
            // id-ce-keyUsage's value is a BIT STRING; the others are SEQUENCEs.
            func parse() throws(WebPKIError) -> ArraySlice<UInt8> {
                try ext.value.readAll(.badDER) { (value: inout Reader) throws(WebPKIError) in
                    id == 15 ? value.readBytesToEnd() : try DER.expectTag(&value, .sequence)
                }
            }
            switch id {
            case 15: try setExtensionOnce(&keyUsage, parse)
            case 17: try setExtensionOnce(&subjectAltName, parse)
            case 19: try setExtensionOnce(&basicConstraints, parse)
            case 30: try setExtensionOnce(&nameConstraints, parse)
            case 31: try setExtensionOnce(&crlDistributionPointsValue, parse)
            case 37: try setExtensionOnce(&eku, parse)
            default: try ext.unsupported(policy)
            }
        }
    }
}

private func version3(_ input: inout Reader) throws(WebPKIError) {
    try DER.nested(&input, .contextSpecificConstructed0, .unsupportedCertVersion) { (inner: inout Reader) throws(WebPKIError) in
        guard try DER.u8(&inner) == 2 else { throw .unsupportedCertVersion }  // v3
    }
}

/// Reads a serial number without checking its length or sign: RFC 5280 says
/// to handle up to 20 bytes and to tolerate negative numbers.
func lenientCertificateSerialNumber(_ input: inout Reader) throws(WebPKIError) -> ArraySlice<UInt8> {
    try DER.expectTag(&input, .integer)
}

/// One CRL distribution point (RFC 5280 section 4.2.1.13).
struct CRLDistributionPoint {
    var distributionPoint: ArraySlice<UInt8>?
    var reasons: DER.BitStringFlags?
    var crlIssuer: ArraySlice<UInt8>?

    func names() throws(WebPKIError) -> DistributionPointName? {
        guard let distributionPoint else { return nil }
        var reader = Reader(distributionPoint)
        return try DistributionPointName.fromDER(&reader)
    }

    static func fromDER(_ reader: inout Reader) throws(WebPKIError) -> CRLDistributionPoint {
        var result = CRLDistributionPoint()
        try DER.nested(&reader, .sequence, .trailingData(.crlDistributionPoint)) { (der: inout Reader) throws(WebPKIError) in
            let distributionPointTag = DER.contextSpecific | DER.constructed
            let reasonsTag = DER.contextSpecific | 1
            let crlIssuerTag = DER.contextSpecific | DER.constructed | 2
            while !der.atEnd {
                let (tag, value) = try DER.readTagAndValue(&der)
                switch tag {
                case distributionPointTag:
                    try setExtensionOnce(&result.distributionPoint) { () throws(WebPKIError) in value }
                case reasonsTag:
                    try setExtensionOnce(&result.reasons) { () throws(WebPKIError) in try DER.bitStringFlags(value) }
                case crlIssuerTag:
                    try setExtensionOnce(&result.crlIssuer) { () throws(WebPKIError) in value }
                default:
                    throw .badDER
                }
            }
            // One of distributionPoint or cRLIssuer must be present.
            if result.distributionPoint == nil && result.crlIssuer == nil {
                throw .malformedExtensions
            }
        }
        return result
    }
}
