// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// One X.509 extension. The crate's `x509::Extension`.
struct Extension {
    var critical: Bool
    var id: ArraySlice<UInt8>
    var value: ArraySlice<UInt8>

    static func fromDER(_ reader: inout Reader) throws(WebPKIError) -> Extension {
        let id = try DER.expectTag(&reader, .oid)
        let critical = try DER.optionalBool(&reader)
        let value = try DER.expectTag(&reader, .octetString)
        return Extension(critical: critical, id: id, value: value)
    }

    /// What to do with an extension this package does not know.
    func unsupported(_ policy: UnknownExtensionPolicy) throws(WebPKIError) {
        if policy == .strict && critical {
            throw .unsupportedCriticalExtension
        }
    }
}

/// Whether unknown critical extensions are an error.
enum UnknownExtensionPolicy {
    /// Refuse certificates with unknown critical extensions (RFC 5280 4.2).
    case strict
    /// Ignore them: for trust anchors, which are trusted as configured.
    case ignoreCritical
}

/// Sets `destination` from `parser`, refusing a second copy of an extension.
func setExtensionOnce<T>(
    _ destination: inout T?,
    _ parser: () throws(WebPKIError) -> T
) throws(WebPKIError) {
    guard destination == nil else { throw .extensionValueInvalid }
    destination = try parser()
}

/// Calls `handler` with the last arc of an `id-ce` (2.5.29) extension, or
/// applies `policy` to any other extension.
func rememberExtension(
    _ ext: Extension,
    policy: UnknownExtensionPolicy,
    _ handler: (UInt8) throws(WebPKIError) -> Void
) throws(WebPKIError) {
    // id-ce = 2.5.29: every extension the path builder needs is under it.
    let idCE = DER.oid(2, 5, 29)
    guard ext.id.count == idCE.count + 1, ext.id.starts(with: idCE), let last = ext.id.last else {
        return try ext.unsupported(policy)
    }
    try handler(last)
}

/// The name of a CRL distribution point.
enum DistributionPointName {
    case nameRelativeToCRLIssuer
    case fullName([Result<GeneralName, WebPKIError>])

    static func fromDER(_ reader: inout Reader) throws(WebPKIError) -> DistributionPointName {
        let fullNameTag = DER.contextSpecific | DER.constructed
        let relativeTag = DER.contextSpecific | DER.constructed | 1
        let (tag, value) = try DER.readTagAndValue(&reader)
        switch tag {
        case fullNameTag:
            var inner = Reader(value)
            var names: [Result<GeneralName, WebPKIError>] = []
            while !inner.atEnd {
                do {
                    names.append(.success(try GeneralName.fromDER(&inner)))
                } catch {
                    names.append(.failure(error))
                    break
                }
            }
            return .fullName(names)
        case relativeTag:
            return .nameRelativeToCRLIssuer
        default:
            throw .badDER
        }
    }
}

/// The signed certificate timestamp list extension (RFC 6962 section 3.3),
/// 1.3.6.1.4.1.11129.2.4.2.
let sctListOID: [UInt8] = [40 + 3, 6, 1, 4, 1, 214, 121, 2, 4, 2]
