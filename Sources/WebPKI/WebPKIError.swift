// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// Every way certificate or name validation can fail. The crate's `Error`,
/// without its deprecated cases and without the cases for certificate
/// revocation lists, which this package does not check yet.
public enum WebPKIError: Error, Sendable, Hashable {
    /// The encoding of some ASN.1 DER-encoded item is invalid.
    case badDER
    /// The encoding of an ASN.1 DER-encoded time is invalid.
    case badDERTime
    /// A CA certificate is being used as an end-entity certificate.
    case caUsedAsEndEntity
    /// A certificate's public key is explicitly distrusted.
    case certDistrusted
    /// The certificate is expired: the validation time is later than its
    /// notAfter time.
    case certExpired(time: UnixTime, notAfter: UnixTime)
    /// The certificate is not valid for the name it is being validated for.
    case certNotValidForName(InvalidNameContext)
    /// The certificate is not valid yet: the validation time is earlier than
    /// its notBefore time.
    case certNotValidYet(time: UnixTime, notBefore: UnixTime)
    /// The certificate has an extended key usage extension without any values.
    case emptyEKUExtension
    /// An end-entity certificate is being used as a CA certificate.
    case endEntityUsedAsCA
    /// An X.509 extension is invalid.
    case extensionValueInvalid
    /// The certificate's validity period is invalid; for example, notAfter is
    /// earlier than notBefore.
    case invalidCertValidity
    /// An iPAddress name constraint is invalid: its network mask is sparse
    /// (cannot be written in CIDR form), or it is too long or too short.
    case invalidNetworkMaskConstraint
    /// A serial number is invalid.
    case invalidSerialNumber
    /// The signature is invalid for the given public key.
    case invalidSignatureForPublicKey
    /// A presented or reference DNS identifier is malformed.
    case malformedDNSIdentifier
    /// The certificate extensions are malformed. DNS names must be in the
    /// subjectAltName extension, as the CA/Browser Forum Baseline Requirements
    /// require.
    case malformedExtensions
    /// A name constraint is malformed.
    case malformedNameConstraint
    /// The budget for name constraint comparisons ran out.
    case maximumNameConstraintComparisonsExceeded
    /// The budget for path building calls ran out: the path is too complex.
    case maximumPathBuildCallsExceeded
    /// The path search stopped because the path became too deep.
    case maximumPathDepthExceeded
    /// The budget for signature checks ran out: the path is too complex.
    case maximumSignatureChecksExceeded
    /// The certificate violates one or more name constraints.
    case nameConstraintViolation
    /// The certificate violates a path length constraint.
    case pathLenConstraintViolated
    /// The certificate does not allow the extended key usage it is being
    /// validated for.
    case requiredEKUNotFound(RequiredEKUNotFoundContext)
    /// The algorithm in the TBSCertificate `signature` field does not match the
    /// algorithm of the certificate's signature.
    case signatureAlgorithmMismatch
    /// Bytes were left over after parsing the named DER type.
    case trailingData(DERTypeID)
    /// No valid issuer for the certificate could be found.
    case unknownIssuer
    /// The certificate is not a v3 X.509 certificate, or its version field is
    /// malformed.
    case unsupportedCertVersion
    /// The certificate has a critical extension this package does not know.
    case unsupportedCriticalExtension
    /// The server name is not a kind this package can check.
    case unsupportedNameType
    /// None of the supported algorithms is the signature's algorithm.
    case unsupportedSignatureAlgorithm(UnsupportedSignatureAlgorithmContext)
    /// The signature's algorithm does not match the public key's algorithm:
    /// the key's algorithm is unknown (DSA, say), its parameters are not
    /// supported (an unsupported curve), or the two simply differ (an RSA
    /// signature with an ECDSA key).
    case unsupportedSignatureAlgorithmForPublicKey(UnsupportedSignatureAlgorithmForPublicKeyContext)

    /// Of two errors, the one more useful to a person: the crate's
    /// `Error::most_specific`.
    func mostSpecific(_ new: WebPKIError) -> WebPKIError {
        rank >= new.rank ? self : new
    }

    /// How specific the error is. Higher is more useful.
    var rank: UInt32 {
        switch self {
        case .certNotValidYet, .certExpired: 290
        case .certNotValidForName: 280
        case .certDistrusted: 270
        case .invalidSignatureForPublicKey: 260
        case .signatureAlgorithmMismatch: 250
        case .emptyEKUExtension: 245
        case .requiredEKUNotFound: 240
        case .nameConstraintViolation: 230
        case .pathLenConstraintViolated: 220
        case .caUsedAsEndEntity, .endEntityUsedAsCA: 210
        case .invalidCertValidity: 190
        case .invalidNetworkMaskConstraint: 180
        case .invalidSerialNumber: 170
        case .unsupportedSignatureAlgorithmForPublicKey: 150
        case .unsupportedSignatureAlgorithm: 140
        case .unsupportedCriticalExtension, .unsupportedCertVersion: 130
        case .unsupportedNameType: 95
        case .maximumPathDepthExceeded: 61
        case .malformedDNSIdentifier: 60
        case .malformedNameConstraint: 50
        case .malformedExtensions, .trailingData: 40
        case .extensionValueInvalid: 30
        case .badDERTime: 20
        case .badDER: 10
        case .maximumSignatureChecksExceeded, .maximumPathBuildCallsExceeded,
            .maximumNameConstraintComparisonsExceeded, .unknownIssuer:
            0
        }
    }

    /// Whether path building must stop at once: the budgets.
    var isFatal: Bool {
        switch self {
        case .maximumSignatureChecksExceeded, .maximumPathBuildCallsExceeded,
            .maximumNameConstraintComparisonsExceeded:
            true
        default:
            false
        }
    }
}

/// The name a certificate was checked against, and the names it presents.
public struct InvalidNameContext: Sendable, Hashable {
    /// The expected server name.
    public var expected: ServerName
    /// The subject names in the end-entity certificate, as debug strings such
    /// as `DnsName("example.com")` or `IpAddress(192.0.2.1)`.
    public var presented: [String]

    public init(expected: ServerName, presented: [String]) {
        self.expected = expected
        self.presented = presented
    }
}

/// Context for ``WebPKIError/unsupportedSignatureAlgorithm(_:)``.
public struct UnsupportedSignatureAlgorithmContext: Sendable, Hashable {
    /// The signature algorithm identifier that no supported algorithm had.
    public var signatureAlgorithmID: [UInt8]
    /// The algorithms that were available.
    public var supportedAlgorithms: [AlgorithmIdentifier]

    public init(signatureAlgorithmID: [UInt8], supportedAlgorithms: [AlgorithmIdentifier]) {
        self.signatureAlgorithmID = signatureAlgorithmID
        self.supportedAlgorithms = supportedAlgorithms
    }
}

/// Context for ``WebPKIError/unsupportedSignatureAlgorithmForPublicKey(_:)``.
public struct UnsupportedSignatureAlgorithmForPublicKeyContext: Sendable, Hashable {
    /// The signature algorithm identifier.
    public var signatureAlgorithmID: [UInt8]
    /// The public key algorithm identifier.
    public var publicKeyAlgorithmID: [UInt8]

    public init(signatureAlgorithmID: [UInt8], publicKeyAlgorithmID: [UInt8]) {
        self.signatureAlgorithmID = signatureAlgorithmID
        self.publicKeyAlgorithmID = publicKeyAlgorithmID
    }
}

/// Context for ``WebPKIError/requiredEKUNotFound(_:)``.
public struct RequiredEKUNotFoundContext: Sendable, Hashable, CustomDebugStringConvertible {
    /// The key usage that was required.
    public var required: KeyUsage
    /// The key purposes the certificate has, as decoded object identifiers.
    public var present: [[Int]]

    public init(required: KeyUsage, present: [[Int]]) {
        self.required = required
        self.present = present
    }

    public var debugDescription: String {
        let parts = present.map { "KeyPurposeId(\($0.map(String.init).joined(separator: ".")))" }
        return "RequiredEkuNotFoundContext { required: \(required.purpose), present: [\(parts.joined(separator: ", "))] }"
    }
}

/// The DER type that had bytes left over, in ``WebPKIError/trailingData(_:)``.
public enum DERTypeID: Sendable, Hashable {
    case bitString
    case bool
    case certificate
    case certificateExtensions
    case certificateTBSCertificate
    case crlDistributionPoint
    case commonNameInner
    case commonNameOuter
    case distributionPointName
    case `extension`
    case generalName
    case signature
    case signatureAlgorithm
    case signedData
    case subjectPublicKeyInfo
    case time
    case trustAnchorV1
    case trustAnchorV1TBSCertificate
    case u8
}
