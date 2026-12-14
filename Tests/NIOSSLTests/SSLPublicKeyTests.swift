//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

@_implementationOnly import CNIOBoringSSL
import Foundation
import Testing

@testable import NIOSSL

struct SSLPublicKeyTests {
    @Test func derRoundTrips() throws {
        let spki = freshSPKI()

        #expect(try NIOSSLPublicKey(bytes: spki, format: .der).toSPKIBytes() == spki)
    }

    @Test func pemMatchesDER() throws {
        let spki = freshSPKI()

        #expect(try NIOSSLPublicKey(bytes: pemBytes(spki), format: .pem) == NIOSSLPublicKey(bytes: spki, format: .der))
    }

    @Test func pemAsFoundInFilesIsAccepted() throws {
        let spki = freshSPKI()

        let crlf = pemEncode(spki, label: "PUBLIC KEY").replacingOccurrences(of: "\n", with: "\r\n")
        #expect(throws: Never.self) { try NIOSSLPublicKey(bytes: Array(crlf.utf8), format: .pem) }

        let annotated = "Server key, added 2026-11-04\n" + pemEncode(spki, label: "PUBLIC KEY") + "\n"
        #expect(throws: Never.self) { try NIOSSLPublicKey(bytes: Array(annotated.utf8), format: .pem) }
    }

    @Test(arguments: rejectedInputs())
    fileprivate func rejectsInvalidInput(_ input: EncodedKey, reason: String) throws {
        let error = try #require(throws: NIOSSLExtraError.failedToLoadPublicKey) {
            try NIOSSLPublicKey(bytes: input.bytes, format: input.format)
        }
        let expected = "NIOSSLExtraError.failedToLoadPublicKey: Couldn't load the public key: \(reason)"
        #expect(String(describing: error) == expected)
    }

    @Test func rejectsTruncatedSecondBlockAfterAnUnrelatedError() throws {
        let block = pemEncode(freshSPKI(), label: "PUBLIC KEY")
        let input = Array((block + "-----BEGIN PUBLIC KEY-----\n").utf8)

        // A failed call that doesn't clear the error queue leaves the error that running out of input gives. Parsing
        // `input` must not mistake it for its own.
        ERR_clear_error()
        #expect(throws: NIOSSLError.failedToLoadCertificate) {
            try NIOSSLCertificate(bytes: Array("not a certificate".utf8), format: .pem)
        }
        #expect(ERR_equals(ERR_peek_error(), CInt(ERR_LIB_PEM), PEM_R_NO_START_LINE) == 1)

        let error = try #require(throws: NIOSSLExtraError.failedToLoadPublicKey) {
            try NIOSSLPublicKey(bytes: input, format: .pem)
        }
        #expect(
            String(describing: error)
                == "NIOSSLExtraError.failedToLoadPublicKey: Couldn't load the public key: more than one PEM block",
            "truncated second block"
        )
    }

    @Test(arguments: KeyType.allCases)
    fileprivate func acceptsKeyTypesThatBoringSSLSupports(_ keyType: KeyType) throws {
        let spki = freshSPKI(keyType.generate)

        let fromDER = try NIOSSLPublicKey(bytes: spki, format: .der)
        let fromPEM = try NIOSSLPublicKey(bytes: pemBytes(spki), format: .pem)

        #expect(try fromDER.toSPKIBytes() == spki)
        #expect(fromDER == fromPEM)
        #expect(fromDER.hashValue == fromPEM.hashValue)
    }

    @Test func equalityAndHashing() throws {
        let spkiA = freshSPKI()
        let a = try NIOSSLPublicKey(bytes: spkiA, format: .der)
        let aFromPEM = try NIOSSLPublicKey(bytes: pemBytes(spkiA), format: .pem)
        let b = try NIOSSLPublicKey(bytes: freshSPKI(), format: .der)

        #expect(a == aFromPEM)
        #expect(a.hashValue == aFromPEM.hashValue)
        #expect(a != b)
        #expect(Set([a, aFromPEM, b]).count == 2)
    }

    @Test func compressedAndUncompressedEncodingsAreEqual() throws {
        let pkey = generateECPrivateKey()
        defer {
            EVP_PKEY_free(pkey)
        }
        let uncompressedSPKI = spkiDER(of: pkey)

        // BoringSSL always serializes uncompressed points, so build the compressed P-256 SubjectPublicKeyInfo
        // by hand: the header, followed by the 33 byte compressed point.
        var cbb = CBB()
        precondition(CBB_init(&cbb, 0) == 1)
        defer {
            CBB_cleanup(&cbb)
        }
        precondition(EVP_PKEY_marshal_ec_compressed_point(&cbb, pkey) == 1)
        let point = Array(UnsafeBufferPointer(start: CBB_data(&cbb), count: CBB_len(&cbb)))
        #expect(point.count == 33)

        let header: [UInt8] = [
            0x30, 0x39,  // SEQUENCE, 57 bytes
            0x30, 0x13,  // SEQUENCE, 19 bytes: the AlgorithmIdentifier
            0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,  // OBJECT IDENTIFIER id-ecPublicKey
            0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,  // OBJECT IDENTIFIER prime256v1
            0x03, 0x22, 0x00,  // BIT STRING, 34 bytes, with no unused bits
        ]
        let compressedSPKI = header + point
        #expect(compressedSPKI != uncompressedSPKI)

        let compressed = try NIOSSLPublicKey(bytes: compressedSPKI, format: .der)
        let uncompressed = try NIOSSLPublicKey(bytes: uncompressedSPKI, format: .der)
        #expect(compressed == uncompressed)
        #expect(compressed.hashValue == uncompressed.hashValue)
        #expect(try compressed.toSPKIBytes() == uncompressedSPKI)  // Re-marshalled canonically.
    }

    @Test func certificateKeyEqualsParsedKey() throws {
        let extracted = try generateSelfSignedCert().0.extractPublicKey()
        let parsed = try NIOSSLPublicKey(bytes: extracted.toSPKIBytes(), format: .der)

        #expect(extracted == parsed)
        #expect(extracted.hashValue == parsed.hashValue)
    }

    @Test(arguments: rejectedInputs().map(\.input) + acceptedInputs())
    fileprivate func parsingLeavesTheErrorQueueEmpty(_ input: EncodedKey) {
        // Parsing may well succeed or throw here. Either way, BoringSSL's error queue must be empty afterwards.
        ERR_clear_error()
        _ = try? NIOSSLPublicKey(bytes: input.bytes, format: input.format)

        #expect(ERR_peek_error() == 0)
    }
}

// MARK: - Helpers

/// Returns the DER encoded SubjectPublicKeyInfo of `pkey`. Doesn't consume `pkey`.
private func spkiDER(of pkey: OpaquePointer) -> [UInt8] {
    let length = i2d_PUBKEY(pkey, nil)
    precondition(length > 0)

    var bytes = [UInt8](repeating: 0, count: Int(length))
    let written = bytes.withUnsafeMutableBufferPointer { buffer -> CInt in
        // The i2d functions advance the pointer they write through, so hand them a copy of the base address.
        var cursor = buffer.baseAddress
        return i2d_PUBKEY(pkey, &cursor)
    }
    precondition(written == length)

    return bytes
}

/// Returns `der` as a PEM block named `label`: base64 in 64 columns, with `\n` line endings.
private func pemEncode(_ der: [UInt8], label: String) -> String {
    let body = Data(der).base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
    return "-----BEGIN \(label)-----\n\(body)\n-----END \(label)-----\n"
}

/// Generates a key of the type `algorithm` stands for, such as `EVP_pkey_ed25519()`. The caller owns the returned
/// `EVP_PKEY`.
private func generateKey(_ algorithm: OpaquePointer?) -> OpaquePointer {
    EVP_PKEY_generate_from_alg(algorithm)!
}

/// Generates a key with `generate`, returns its SubjectPublicKeyInfo and frees the key.
private func freshSPKI(_ generate: () -> OpaquePointer = { generateECPrivateKey() }) -> [UInt8] {
    let pkey = generate()
    defer {
        EVP_PKEY_free(pkey)
    }

    return spkiDER(of: pkey)
}

private func pemBytes(_ der: [UInt8], label: String = "PUBLIC KEY") -> [UInt8] {
    Array(pemEncode(der, label: label).utf8)
}

/// Bytes to parse as a public key, with a name for test reports.
private struct EncodedKey: Sendable, CustomTestStringConvertible {
    var name: String
    var bytes: [UInt8]
    var format: NIOSSLSerializationFormats

    var testDescription: String {
        self.name
    }
}

/// The same SubjectPublicKeyInfo as DER and as PEM.
private func encodings(of spki: [UInt8], named name: String) -> [EncodedKey] {
    [
        EncodedKey(name: "\(name) as DER", bytes: spki, format: .der),
        EncodedKey(name: "\(name) as PEM", bytes: pemBytes(spki), format: .pem),
    ]
}

/// The key types that BoringSSL supports.
private enum KeyType: String, CaseIterable, Sendable, CustomTestStringConvertible {
    case rsa = "RSA"
    case p224 = "P-224"
    case p256 = "P-256"
    case p384 = "P-384"
    case p521 = "P-521"
    case ed25519 = "Ed25519"
    case x25519 = "X25519"
    case mlDSA44 = "ML-DSA-44"
    case mlDSA65 = "ML-DSA-65"
    case mlDSA87 = "ML-DSA-87"

    var testDescription: String {
        self.rawValue
    }

    /// Generates a key of this type. The caller owns the returned `EVP_PKEY`.
    func generate() -> OpaquePointer {
        switch self {
        case .rsa:
            return generateRSAPrivateKey()
        case .p224:
            return generateECPrivateKey(curveNID: NID_secp224r1)
        case .p256:
            return generateECPrivateKey()
        case .p384:
            return generateECPrivateKey(curveNID: NID_secp384r1)
        case .p521:
            return generateECPrivateKey(curveNID: NID_secp521r1)
        case .ed25519:
            return generateKey(EVP_pkey_ed25519())
        case .x25519:
            return generateKey(EVP_pkey_x25519())
        case .mlDSA44:
            return generateKey(EVP_pkey_ml_dsa_44())
        case .mlDSA65:
            return generateKey(EVP_pkey_ml_dsa_65())
        case .mlDSA87:
            return generateKey(EVP_pkey_ml_dsa_87())
        }
    }
}

/// A well-formed SubjectPublicKeyInfo of an X448 key, a type that BoringSSL doesn't support.
private let x448SPKI: [UInt8] =
    [
        0x30, 0x42,  // SEQUENCE, 66 bytes
        0x30, 0x05,  // SEQUENCE, 5 bytes: the AlgorithmIdentifier
        0x06, 0x03, 0x2b, 0x65, 0x6f,  // OBJECT IDENTIFIER id-X448
        0x03, 0x39, 0x00,  // BIT STRING, 57 bytes, with no unused bits
    ] + [UInt8](repeating: 0x01, count: 56)

/// Inputs that `NIOSSLPublicKey.init(bytes:format:)` must reject, each with the reason its error gives.
private func rejectedInputs() -> [(input: EncodedKey, reason: String)] {
    let spki = freshSPKI()
    let block = pemEncode(spki, label: "PUBLIC KEY")
    let base64 = { (der: [UInt8]) in
        Data(der).base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
    }
    let pemBlock = { (contents: String) in
        Array("-----BEGIN PUBLIC KEY-----\n\(contents)\n-----END PUBLIC KEY-----\n".utf8)
    }
    let withHeader = pemBlock("Proc-Type: 4,ENCRYPTED\n\n" + base64(spki))
    // BoringSSL would take the first key for headers, and only decode the second.
    let withHiddenKey = pemBlock(base64(freshSPKI()) + "\n\n" + base64(spki))

    let rejected: [(String, [UInt8], NIOSSLSerializationFormats, String)] = [
        ("garbage DER", [0x01, 0x02, 0x03], .der, "malformed DER"),
        ("DER with a trailing byte", spki + [0x00], .der, "malformed DER"),
        ("empty DER", [], .der, "malformed DER"),
        ("X448 as DER", x448SPKI, .der, "unsupported key type"),
        ("X448 as PEM", pemBytes(x448SPKI), .pem, "unsupported key type"),
        ("not PEM", Array("not a key".utf8), .pem, "no valid PEM block"),
        ("PEM with the wrong label", pemBytes(spki, label: "CERTIFICATE"), .pem, "PEM label isn't PUBLIC KEY"),
        // Canonically equivalent to PUBLIC KEY, so Swift's String equality would accept it.
        (
            "PEM labelled with a Kelvin sign for the K", pemBytes(spki, label: "PUBLIC \u{212A}EY"), .pem,
            "PEM label isn't PUBLIC KEY"
        ),
        ("PEM with an RFC 1421 header", withHeader, .pem, "PEM block has headers"),
        ("PEM with a key, a blank line and another key", withHiddenKey, .pem, "PEM block has headers"),
        ("two PUBLIC KEY blocks", Array((block + block).utf8), .pem, "more than one PEM block"),
        (
            "a PUBLIC KEY block and a truncated one", Array((block + "-----BEGIN PUBLIC KEY-----\n").utf8), .pem,
            "more than one PEM block"
        ),
        ("empty PEM", [], .pem, "no valid PEM block"),
    ]
    return rejected.map { name, bytes, format, reason in
        (EncodedKey(name: name, bytes: bytes, format: format), reason)
    }
}

/// Inputs that `NIOSSLPublicKey.init(bytes:format:)` must accept.
private func acceptedInputs() -> [EncodedKey] {
    let spki = freshSPKI()
    let crlf = pemEncode(spki, label: "PUBLIC KEY").replacingOccurrences(of: "\n", with: "\r\n")
    return encodings(of: spki, named: "valid key") + [
        EncodedKey(name: "valid key as PEM with CRLF line endings", bytes: Array(crlf.utf8), format: .pem)
    ]
}
