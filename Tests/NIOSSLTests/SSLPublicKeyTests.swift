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
import XCTest

@testable import NIOSSL

/// Returns the DER encoded SubjectPublicKeyInfo of `pkey`. Doesn't consume `pkey`.
func spkiDER(of pkey: OpaquePointer) -> [UInt8] {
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
func pemEncode(_ der: [UInt8], label: String) -> String {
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

private typealias Input = (description: String, bytes: [UInt8], format: NIOSSLSerializationFormats)

/// The same SubjectPublicKeyInfo as DER and as PEM.
private func encodings(of spki: [UInt8], named name: String) -> [Input] {
    [("\(name) as DER", spki, .der), ("\(name) as PEM", pemBytes(spki), .pem)]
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
private func rejectedInputs() -> [(input: Input, reason: String)] {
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

    return [
        (("garbage DER", [0x01, 0x02, 0x03], .der), "malformed DER"),
        (("DER with a trailing byte", spki + [0x00], .der), "malformed DER"),
        (("empty DER", [], .der), "malformed DER"),
        (("X448 as DER", x448SPKI, .der), "unsupported key type"),
        (("X448 as PEM", pemBytes(x448SPKI), .pem), "unsupported key type"),
        (("not PEM", Array("not a key".utf8), .pem), "no valid PEM block"),
        (("PEM with the wrong label", pemBytes(spki, label: "CERTIFICATE"), .pem), "PEM label isn't PUBLIC KEY"),
        // Canonically equivalent to PUBLIC KEY, so Swift's String equality would accept it.
        (
            ("PEM labelled with a Kelvin sign for the K", pemBytes(spki, label: "PUBLIC \u{212A}EY"), .pem),
            "PEM label isn't PUBLIC KEY"
        ),
        (("PEM with an RFC 1421 header", withHeader, .pem), "PEM block has headers"),
        (("PEM with a key, a blank line and another key", withHiddenKey, .pem), "PEM block has headers"),
        (("two PUBLIC KEY blocks", Array((block + block).utf8), .pem), "more than one PEM block"),
        (
            ("a PUBLIC KEY block and a truncated one", Array((block + "-----BEGIN PUBLIC KEY-----\n").utf8), .pem),
            "more than one PEM block"
        ),
        (("empty PEM", [], .pem), "no valid PEM block"),
    ]
}

/// Asserts that `error` is `failedToLoadPublicKey`, and that its description gives `reason`.
private func assertFailedToLoadPublicKey(
    _ error: Error,
    reason: String,
    _ message: String,
    file: StaticString = #filePath,
    line: UInt = #line
) {
    XCTAssertEqual(error as? NIOSSLExtraError, .failedToLoadPublicKey, message, file: file, line: line)
    XCTAssertEqual(
        String(describing: error),
        "NIOSSLExtraError.failedToLoadPublicKey: Couldn't load the public key: \(reason)",
        message,
        file: file,
        line: line
    )
}

final class SSLPublicKeyTests: XCTestCase {
    func testDERRoundTrips() throws {
        let spki = freshSPKI()

        XCTAssertEqual(try NIOSSLPublicKey(bytes: spki, format: .der).toSPKIBytes(), spki)
    }

    func testPEMMatchesDER() throws {
        let spki = freshSPKI()

        XCTAssertEqual(
            try NIOSSLPublicKey(bytes: pemBytes(spki), format: .pem),
            try NIOSSLPublicKey(bytes: spki, format: .der)
        )
    }

    func testPEMAsFoundInFilesIsAccepted() throws {
        let spki = freshSPKI()

        let crlf = pemEncode(spki, label: "PUBLIC KEY").replacingOccurrences(of: "\n", with: "\r\n")
        XCTAssertNoThrow(try NIOSSLPublicKey(bytes: Array(crlf.utf8), format: .pem))

        let annotated = "Server key, added 2026-11-04\n" + pemEncode(spki, label: "PUBLIC KEY") + "\n"
        XCTAssertNoThrow(try NIOSSLPublicKey(bytes: Array(annotated.utf8), format: .pem))
    }

    func testRejectsInvalidInput() {
        for ((description, bytes, format), reason) in rejectedInputs() {
            XCTAssertThrowsError(try NIOSSLPublicKey(bytes: bytes, format: format), description) { error in
                assertFailedToLoadPublicKey(error, reason: reason, description)
            }
        }
    }

    func testRejectsTruncatedSecondBlockAfterAnUnrelatedError() {
        let block = pemEncode(freshSPKI(), label: "PUBLIC KEY")
        let input = Array((block + "-----BEGIN PUBLIC KEY-----\n").utf8)

        // A failed call that doesn't clear the error queue leaves the error that running out of input gives. Parsing
        // `input` must not mistake it for its own.
        ERR_clear_error()
        XCTAssertThrowsError(try NIOSSLCertificate(bytes: Array("not a certificate".utf8), format: .pem))
        XCTAssertEqual(ERR_equals(ERR_peek_error(), CInt(ERR_LIB_PEM), PEM_R_NO_START_LINE), 1)

        XCTAssertThrowsError(try NIOSSLPublicKey(bytes: input, format: .pem)) { error in
            assertFailedToLoadPublicKey(error, reason: "more than one PEM block", "truncated second block")
        }
    }

    func testAcceptsKeyTypesThatBoringSSLSupports() {
        let keys: [(name: String, generate: () -> OpaquePointer)] = [
            ("RSA", generateRSAPrivateKey),
            ("P-224", { generateECPrivateKey(curveNID: NID_secp224r1) }),
            ("P-256", { generateECPrivateKey() }),
            ("P-384", { generateECPrivateKey(curveNID: NID_secp384r1) }),
            ("P-521", { generateECPrivateKey(curveNID: NID_secp521r1) }),
            ("Ed25519", { generateKey(EVP_pkey_ed25519()) }),
            ("X25519", { generateKey(EVP_pkey_x25519()) }),
            ("ML-DSA-44", { generateKey(EVP_pkey_ml_dsa_44()) }),
            ("ML-DSA-65", { generateKey(EVP_pkey_ml_dsa_65()) }),
            ("ML-DSA-87", { generateKey(EVP_pkey_ml_dsa_87()) }),
        ]

        for (name, generate) in keys {
            let spki = freshSPKI(generate)
            do {
                let fromDER = try NIOSSLPublicKey(bytes: spki, format: .der)
                let fromPEM = try NIOSSLPublicKey(bytes: pemBytes(spki), format: .pem)

                XCTAssertEqual(try fromDER.toSPKIBytes(), spki, name)
                XCTAssertEqual(fromDER, fromPEM, name)
                XCTAssertEqual(fromDER.hashValue, fromPEM.hashValue, name)
            } catch {
                XCTFail("\(name): \(error)")
            }
        }
    }

    func testEqualityAndHashing() throws {
        let spkiA = freshSPKI()
        let a = try NIOSSLPublicKey(bytes: spkiA, format: .der)
        let aFromPEM = try NIOSSLPublicKey(bytes: pemBytes(spkiA), format: .pem)
        let b = try NIOSSLPublicKey(bytes: freshSPKI(), format: .der)

        XCTAssertEqual(a, aFromPEM)
        XCTAssertEqual(a.hashValue, aFromPEM.hashValue)
        XCTAssertNotEqual(a, b)
        XCTAssertEqual(Set([a, aFromPEM, b]).count, 2)
    }

    func testCompressedAndUncompressedEncodingsAreEqual() throws {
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
        XCTAssertEqual(point.count, 33)

        let header: [UInt8] = [
            0x30, 0x39,  // SEQUENCE, 57 bytes
            0x30, 0x13,  // SEQUENCE, 19 bytes: the AlgorithmIdentifier
            0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,  // OBJECT IDENTIFIER id-ecPublicKey
            0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,  // OBJECT IDENTIFIER prime256v1
            0x03, 0x22, 0x00,  // BIT STRING, 34 bytes, with no unused bits
        ]
        let compressedSPKI = header + point
        XCTAssertNotEqual(compressedSPKI, uncompressedSPKI)

        let compressed = try NIOSSLPublicKey(bytes: compressedSPKI, format: .der)
        let uncompressed = try NIOSSLPublicKey(bytes: uncompressedSPKI, format: .der)
        XCTAssertEqual(compressed, uncompressed)
        XCTAssertEqual(compressed.hashValue, uncompressed.hashValue)
        XCTAssertEqual(try compressed.toSPKIBytes(), uncompressedSPKI)  // Re-marshalled canonically.
    }

    func testCertificateKeyEqualsParsedKey() throws {
        let extracted = try generateSelfSignedCert().0.extractPublicKey()
        let parsed = try NIOSSLPublicKey(bytes: extracted.toSPKIBytes(), format: .der)

        XCTAssertEqual(extracted, parsed)
        XCTAssertEqual(extracted.hashValue, parsed.hashValue)
    }

    func testParsingLeavesTheErrorQueueEmpty() {
        let spki = freshSPKI()
        let crlf = pemEncode(spki, label: "PUBLIC KEY").replacingOccurrences(of: "\n", with: "\r\n")

        var inputs = rejectedInputs().map { $0.input }
        inputs += encodings(of: spki, named: "valid key")
        inputs += [("valid key as PEM with CRLF line endings", Array(crlf.utf8), .pem)]

        for (description, bytes, format) in inputs {
            // Parsing may well succeed or throw here. Either way, BoringSSL's error queue must be empty afterwards.
            ERR_clear_error()
            _ = try? NIOSSLPublicKey(bytes: bytes, format: format)

            XCTAssertEqual(ERR_peek_error(), 0, description)
        }
    }
}
