// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// Path building: the crate's `verify_cert` module.
///
/// The search is depth-first from the end entity towards a trust anchor,
/// trying every intermediate whose subject matches the current issuer. It is
/// bounded three ways: at most 6 intermediates in a path, 100 signature
/// checks, and 200,000 build calls, so a hostile peer can't make it run long.
struct ChainOptions<V: ExtendedKeyUsageValidator> {
    var eku: V
    var supportedAlgorithms: [any SignatureVerificationAlgorithm]
    var trustAnchors: [TrustAnchor]
    var intermediates: [[UInt8]]
    var distrustedSPKIs: [[UInt8]]

    func buildChain(
        _ endEntity: EndEntityCertificate,
        time: UnixTime,
        verifyPath: ((VerifiedPath) throws(WebPKIError) -> Void)?
    ) throws(WebPKIError) -> VerifiedPath {
        switch buildChainResult(endEntity, time: time, verifyPath: verifyPath) {
        case .success(let path): return path
        case .failure(let error): throw error.error
        }
    }

    /// `buildChain`, keeping whether the failure stopped path building. The
    /// tests use this with a smaller budget, like the crate's `verify_chain`.
    func buildChainResult(
        _ endEntity: EndEntityCertificate,
        time: UnixTime,
        verifyPath: ((VerifiedPath) throws(WebPKIError) -> Void)?,
        budget initialBudget: Budget = Budget()
    ) -> Result<VerifiedPath, PathError> {
        var path = PartialPath(endEntity: endEntity.certificate)
        var budget = initialBudget
        // Parse each intermediate once. The crate parses a candidate each time
        // it is tried; the outcome is the same, since a parse error is only
        // reported when that candidate is reached.
        let candidates = intermediates.map { der in
            Result { () throws(WebPKIError) in try Certificate(der: der) }
        }
        do throws(PathError) {
            let anchor = try buildChainInner(
                &path, candidates: candidates, time: time, verifyPath: verifyPath, subCACount: 0, budget: &budget)
            return .success(VerifiedPath(endEntity: endEntity, intermediates: path.intermediates, anchor: anchor))
        } catch {
            return .failure(error)
        }
    }

    private func buildChainInner(
        _ path: inout PartialPath,
        candidates: [Result<Certificate, WebPKIError>],
        time: UnixTime,
        verifyPath: ((VerifiedPath) throws(WebPKIError) -> Void)?,
        subCACount: Int,
        budget: inout Budget
    ) throws(PathError) -> TrustAnchor {
        let head = path.head
        let headIssuer = head.issuerValue
        if distrustedSPKIs.contains(where: { head.spki.sameBytes($0) }) {
            throw PathError(.certDistrusted)
        }
        let role = path.node.role
        do {
            try checkIssuerIndependentProperties(head, time: time, role: role, subCACount: subCACount, eku: eku)
        } catch {
            throw PathError(error)
        }

        // First try to finish the path at a trust anchor.
        let anchorResult: Result<TrustAnchor, PathError> = loopWhileNonFatalError(.unknownIssuer, trustAnchors) {
            (anchor: TrustAnchor) throws(PathError) -> TrustAnchor in
            guard headIssuer.sameBytes(anchor.subject) else {
                throw PathError(.unknownIssuer)
            }
            // Refuse a distrusted anchor even if the caller configured it.
            if distrustedSPKIs.contains(where: { $0 == anchor.subjectPublicKeyInfo }) {
                throw PathError(.certDistrusted)
            }
            let node = path.node
            try checkSignedChain(node, anchor: anchor, budget: &budget)
            try checkSignedChainNameConstraints(node, anchor: anchor, budget: &budget)
            guard let verifyPath else { return anchor }
            let candidate = VerifiedPath(
                endEntity: EndEntityCertificate(path.endEntity),
                intermediates: path.intermediates,
                anchor: anchor
            )
            do throws(WebPKIError) {
                try verifyPath(candidate)
            } catch {
                throw PathError(continuing: error)
            }
            return anchor
        }
        let lastError: WebPKIError
        switch anchorResult {
        case .success(let anchor): return anchor
        case .failure(let failure) where failure.isStop: throw failure
        case .failure(let failure): lastError = failure.error
        }

        // Then try each intermediate that could have issued the head.
        let result: Result<TrustAnchor, PathError> = loopWhileNonFatalError(lastError, candidates) {
            (candidate: Result<Certificate, WebPKIError>) throws(PathError) -> TrustAnchor in
            let potentialIssuer: Certificate
            switch candidate {
            case .success(let cert): potentialIssuer = cert
            case .failure(let error): throw PathError(error)
            }
            guard potentialIssuer.subjectValue.sameBytes(headIssuer) else {
                throw PathError(.unknownIssuer)
            }
            // Prevent loops: refuse a certificate with the same key and subject
            // as one already in the path (RFC 4158 section 5.2).
            for index in stride(from: path.intermediates.count, through: 0, by: -1) {
                let previous = path.get(index)
                if potentialIssuer.spki.sameBytes(previous.spki)
                    && potentialIssuer.subjectValue.sameBytes(previous.subjectValue)
                {
                    throw PathError(.unknownIssuer)
                }
            }
            let nextSubCACount = role == .endEntity ? subCACount : subCACount + 1
            do throws(WebPKIError) {
                try budget.consumeBuildChainCall()
            } catch {
                throw PathError(error)
            }
            try path.push(potentialIssuer)
            do throws(PathError) {
                return try buildChainInner(&path, candidates: candidates, time: time, verifyPath: verifyPath, subCACount: nextSubCACount, budget: &budget)
            } catch {
                path.pop()
                throw error
            }
        }
        return try result.get()
    }

    private func checkSignedChain(_ node: PathNode, anchor: TrustAnchor, budget: inout Budget) throws(PathError) {
        var spki = anchor.subjectPublicKeyInfo[...]
        for path in node.iter() {
            do {
                try verifySignedData(supportedAlgorithms, spki: spki, path.cert.signedData, budget: &budget)
            } catch {
                throw PathError(error)
            }
            spki = path.cert.spki
        }
    }
}

/// The search's two kinds of failure: try the next candidate, or stop.
/// The crate's `ControlFlow<Error, Error>`.
struct PathError: Error {
    var error: WebPKIError
    var isStop: Bool

    /// A fatal error stops the search; any other lets it continue.
    init(_ error: WebPKIError) {
        self.error = error
        self.isStop = error.isFatal
    }

    init(continuing error: WebPKIError) {
        self.error = error
        self.isStop = false
    }
}

private func checkSignedChainNameConstraints(
    _ node: PathNode,
    anchor: TrustAnchor,
    budget: inout Budget
) throws(PathError) {
    var nameConstraints = anchor.nameConstraints.map { $0[...] }
    for path in node.iter() {
        do {
            try readAllOptional(nameConstraints, .badDER) { (value: inout Reader?) throws(WebPKIError) in
                try checkNameConstraints(&value, path, budget: &budget)
            }
        } catch {
            throw PathError(error)
        }
        nameConstraints = path.cert.nameConstraints
    }
}

/// Tries `f` on each value until one succeeds or one fails fatally, keeping
/// the most specific of the other errors.
private func loopWhileNonFatalError<S: Sequence>(
    _ defaultError: WebPKIError,
    _ values: S,
    _ f: (S.Element) throws(PathError) -> TrustAnchor
) -> Result<TrustAnchor, PathError> {
    var error = defaultError
    for value in values {
        do {
            return .success(try f(value))
        } catch let failure {
            if failure.isStop { return .failure(failure) }
            error = error.mostSpecific(failure.error)
        }
    }
    return .failure(PathError(error))
}

/// Limits on the work one path search may do.
struct Budget {
    var signatures = 100
    var buildChainCalls = 200_000
    var nameConstraintComparisons = 250_000

    mutating func consumeSignature() throws(WebPKIError) {
        guard signatures > 0 else { throw .maximumSignatureChecksExceeded }
        signatures -= 1
    }

    mutating func consumeBuildChainCall() throws(WebPKIError) {
        guard buildChainCalls > 0 else { throw .maximumPathBuildCallsExceeded }
        buildChainCalls -= 1
    }

    mutating func consumeNameConstraintComparison() throws(WebPKIError) {
        guard nameConstraintComparisons > 0 else { throw .maximumNameConstraintComparisonsExceeded }
        nameConstraintComparisons -= 1
    }
}

private func checkIssuerIndependentProperties(
    _ cert: Certificate,
    time: UnixTime,
    role: Role,
    subCACount: Int,
    eku: some ExtendedKeyUsageValidator
) throws(WebPKIError) {
    // TODO from the crate: check signature algorithm like mozilla::pkix.
    // TODO from the crate: check SPKI like mozilla::pkix.
    // TODO from the crate: check that ee and ca certs are v3.
    try cert.validity.readAll(.badDER) { (value: inout Reader) throws(WebPKIError) in
        try checkValidity(&value, time: time)
    }
    try readAllOptional(cert.basicConstraints, .badDER) { (value: inout Reader?) throws(WebPKIError) in
        try checkBasicConstraints(&value, role: role, subCACount: subCACount)
    }
    try readAllOptional(cert.eku, .badDER) { (value: inout Reader?) throws(WebPKIError) in
        try checkEKU(&value, eku)
    }
}

func checkEKU(_ input: inout Reader?, _ eku: some ExtendedKeyUsageValidator) throws(WebPKIError) {
    guard var reader = input else {
        // No extension: any purpose is allowed, so the validator decides.
        return try eku.validate(KeyPurposeIDs(Reader([][...])))
    }
    // An empty extension allows nothing (RFC 5280 says it must have at least
    // one purpose).
    if reader.atEnd { throw .emptyEKUExtension }
    defer {
        reader.skipToEnd()
        input = reader
    }
    try eku.validate(KeyPurposeIDs(reader))
}

private func checkValidity(_ input: inout Reader, time: UnixTime) throws(WebPKIError) {
    let notBefore = try UnixTime.fromDER(&input)
    let notAfter = try UnixTime.fromDER(&input)
    if notBefore > notAfter { throw .invalidCertValidity }
    if time < notBefore { throw .certNotValidYet(time: time, notBefore: notBefore) }
    if time > notAfter { throw .certExpired(time: time, notAfter: notAfter) }
    // TODO from the crate: check that time is between the issuer's validity
    // too, for CAs that issue certificates outliving themselves.
}

private func checkBasicConstraints(_ input: inout Reader?, role: Role, subCACount: Int) throws(WebPKIError) {
    var isCA = false
    var pathLenConstraint: Int?
    if var reader = input {
        isCA = try DER.optionalBool(&reader)
        if !reader.atEnd {
            pathLenConstraint = Int(try DER.u8(&reader))
        }
        input = reader
    }
    switch (role, isCA, pathLenConstraint) {
    case (.endEntity, true, _): throw .caUsedAsEndEntity
    case (.issuer, false, _): throw .endEntityUsedAsCA
    case (.issuer, true, .some(let len)) where subCACount > len: throw .pathLenConstraintViolated
    default: break
    }
}

/// A partial path from the end entity towards a trust anchor.
struct PartialPath {
    static let maxSubCACount = 6

    let endEntity: Certificate
    private(set) var intermediates: [Certificate] = []

    init(endEntity: Certificate) {
        self.endEntity = endEntity
    }

    mutating func push(_ cert: Certificate) throws(PathError) {
        guard intermediates.count < PartialPath.maxSubCACount else {
            throw PathError(.maximumPathDepthExceeded)
        }
        intermediates.append(cert)
    }

    mutating func pop() {
        _ = intermediates.popLast()
    }

    var node: PathNode { PathNode(path: self, index: intermediates.count) }
    var head: Certificate { self.get(intermediates.count) }

    func get(_ index: Int) -> Certificate {
        index == 0 ? endEntity : intermediates[index - 1]
    }
}

/// One certificate in a partial path, with its position.
struct PathNode {
    let path: PartialPath
    let index: Int

    var cert: Certificate { path.get(index) }

    /// This node and every node below it, down to the end entity.
    func iter() -> [PathNode] {
        stride(from: index, through: 0, by: -1).map { PathNode(path: path, index: $0) }
    }

    var role: Role { index == 0 ? .endEntity : .issuer }
}

enum Role {
    case issuer
    case endEntity
}

/// A path from an end-entity certificate to a trust anchor that passed every
/// check. The crate's `VerifiedPath`.
public struct VerifiedPath: Sendable {
    /// The end-entity certificate.
    public let endEntity: EndEntityCertificate
    /// The intermediates, from the one that issued the end entity up to the
    /// one the anchor issued.
    public let intermediateCertificates: [Certificate]
    /// The trust anchor the path ends at.
    public let anchor: TrustAnchor

    init(endEntity: EndEntityCertificate, intermediates: [Certificate], anchor: TrustAnchor) {
        self.endEntity = endEntity
        self.intermediateCertificates = intermediates
        self.anchor = anchor
    }

    /// The SubjectPublicKeyInfo of the end entity's issuer.
    public var issuerSubjectPublicKeyInfo: [UInt8] {
        intermediateCertificates.first?.subjectPublicKeyInfo ?? anchor.wrappedSubjectPublicKeyInfo
    }
}

/// Decides whether a certificate's extended key usage purposes are
/// acceptable. ``KeyUsage`` covers the common cases.
public protocol ExtendedKeyUsageValidator: Sendable {
    /// Throws if `purposes` is not acceptable. `purposes` is empty when the
    /// certificate has no extended key usage extension.
    func validate(_ purposes: KeyPurposeIDs) throws(WebPKIError)
}

/// The key purposes in an extended key usage extension, read lazily. Each
/// element is a purpose, or the error reading it.
public struct KeyPurposeIDs: Sequence, IteratorProtocol, Sendable {
    private var reader: Reader

    init(_ reader: Reader) {
        self.reader = reader
    }

    public mutating func next() -> Result<KeyPurposeID, WebPKIError>? {
        if reader.atEnd { return nil }
        do {
            return .success(KeyPurposeID(Array(try DER.expectTag(&reader, .oid))))
        } catch {
            return .failure(error)
        }
    }
}

extension Reader: @unchecked Sendable {}

/// An extended key usage purpose: the encoded bytes of an OBJECT IDENTIFIER.
public struct KeyPurposeID: Sendable, Hashable, CustomStringConvertible, CustomDebugStringConvertible {
    /// The OID's encoded bytes, without a DER header.
    public let oid: [UInt8]

    public init(_ oid: [UInt8]) {
        self.oid = oid
    }

    /// The OID's arcs, such as `[1, 3, 6, 1, 5, 5, 7, 3, 1]`.
    public var decodedOID: [Int] { decodeOID(oid) }

    public var description: String { "KeyPurposeId(\(decodedOID.map(String.init).joined(separator: ".")))" }
    public var debugDescription: String { description }

    /// id-kp-serverAuth, 1.3.6.1.5.5.7.3.1.
    public static let serverAuth = KeyPurposeID(DER.oid(1, 3, 6, 1, 5, 5, 7, 3, 1))
    /// id-kp-clientAuth, 1.3.6.1.5.5.7.3.2.
    public static let clientAuth = KeyPurposeID(DER.oid(1, 3, 6, 1, 5, 5, 7, 3, 2))
}

/// The extended key usage a certificate must allow.
public struct KeyUsage: Sendable, Hashable, ExtendedKeyUsageValidator {
    enum Requirement: Sendable, Hashable {
        /// The purpose must be listed.
        case required
        /// The purpose must be listed if the extension is present.
        case requiredIfPresent
    }

    let requirement: Requirement
    /// The purpose to look for.
    public let purpose: KeyPurposeID

    /// TLS server authentication, required if the extension is present.
    public static let serverAuth = KeyUsage(requirement: .requiredIfPresent, purpose: .serverAuth)
    /// TLS client authentication, required if the extension is present.
    public static let clientAuth = KeyUsage(requirement: .requiredIfPresent, purpose: .clientAuth)

    /// A purpose that must be listed: certificates without the extension fail.
    public static func required(_ oid: [UInt8]) -> KeyUsage {
        KeyUsage(requirement: .required, purpose: KeyPurposeID(oid))
    }

    /// A purpose that must be listed if the extension is present.
    public static func requiredIfPresent(_ oid: [UInt8]) -> KeyUsage {
        KeyUsage(requirement: .requiredIfPresent, purpose: KeyPurposeID(oid))
    }

    /// The purpose's OID arcs.
    public var oidValues: [Int] { purpose.decodedOID }

    /// The arcs of id-kp-serverAuth.
    public static let serverAuthRepr = [1, 3, 6, 1, 5, 5, 7, 3, 1]
    /// The arcs of id-kp-clientAuth.
    public static let clientAuthRepr = [1, 3, 6, 1, 5, 5, 7, 3, 2]

    public func validate(_ purposes: KeyPurposeIDs) throws(WebPKIError) {
        var empty = true
        var present: [[Int]] = []
        for result in purposes {
            empty = false
            let id = try result.get()
            if id == purpose { return }
            present.append(id.decodedOID)
        }
        if empty && requirement == .requiredIfPresent { return }
        throw .requiredEKUNotFound(RequiredEKUNotFoundContext(required: self, present: present))
    }
}

/// Decodes an OID's arcs. The crate's `OidDecoder`, kept exactly: it shifts
/// by 8 bits per byte rather than 7, so arcs of two or more bytes come out
/// larger than their true value (1.0.18013 reads as 1.0.68701). The crate's
/// tests expect this, and it is only used for error reports and display, never
/// for matching, which compares the encoded bytes.
func decodeOID(_ encoded: [UInt8]) -> [Int] {
    var arcs: [Int] = []
    var current = 0
    var first = true
    for byte in encoded {
        current = (current << 8) + Int(byte & 0x7f)
        if byte & 0x80 != 0 { continue }
        if first {
            switch current {
            case ...39: arcs += [0, current]
            case 40...79: arcs += [1, current - 40]
            default: arcs += [2, current - 80]
            }
            first = false
        } else {
            arcs.append(current)
        }
        current = 0
    }
    return arcs
}
