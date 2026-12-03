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
import Testing

@testable import NIOSSL

/// Calls `body` with a ClientHello whose extensions block is `extensionBytes`.
@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
private func withClientHello<Result>(
    extensionBytes: [UInt8],
    _ body: (borrowing ClientHello) throws -> Result
) rethrows -> Result {
    try extensionBytes.withUnsafeBufferPointer { bytes in
        var clientHello = SSL_CLIENT_HELLO()
        clientHello.extensions = bytes.baseAddress
        clientHello.extensions_len = bytes.count
        return try withUnsafePointer(to: &clientHello) { pointer in
            try body(ClientHello(borrowing: pointer))
        }
    }
}

/// Calls `body` with a ClientHello containing `extensions`.
@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
private func withClientHello<Result>(
    extensions: [ClientHelloExtension],
    _ body: (borrowing ClientHello) throws -> Result
) rethrows -> Result {
    var bytes: [UInt8] = []
    for clientHelloExtension in extensions {
        bytes.appendU16(clientHelloExtension.type)
        bytes.appendU16LengthPrefixed(clientHelloExtension.body)
    }
    return try withClientHello(extensionBytes: bytes, body)
}

/// Parses the identities in the body of a `pre_shared_key` extension.
@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
private func offeredIdentities(
    preSharedKeyExtension body: [UInt8],
    sourceLocation: SourceLocation = #_sourceLocation
) -> [NIOTLS13PreSharedKey.Identity]? {
    withClientHello(extensions: [ClientHelloExtension(type: preSharedKeyExtensionType, body: body)]) { clientHello in
        guard let preSharedKey = clientHello.extensions.preSharedKey else {
            Issue.record("pre_shared_key extension not found", sourceLocation: sourceLocation)
            return nil
        }
        return preSharedKey.offeredImportedIdentities
    }
}

/// Parses the body of a `supported_versions` extension.
@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
private func offersTLS13(
    supportedVersionsExtension body: [UInt8],
    sourceLocation: SourceLocation = #_sourceLocation
) -> Bool {
    withClientHello(extensions: [ClientHelloExtension(type: supportedVersionsExtensionType, body: body)]) {
        clientHello in
        guard let supportedVersions = clientHello.extensions.supportedVersions else {
            Issue.record("supported_versions extension not found", sourceLocation: sourceLocation)
            return false
        }
        return supportedVersions.offersTLS13
    }
}

@Suite
struct ClientHelloTests {
    @Test
    @available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
    func testParsingOfferedIdentities() {
        let a = NIOTLS13PreSharedKey.Identity(externalIdentity: "a".utf8)
        let b = NIOTLS13PreSharedKey.Identity(externalIdentity: "b".utf8, context: [9])
        let parsed = offeredIdentities(
            preSharedKeyExtension: preSharedKeyExtension(identities: [
                importedIdentity(Array("a".utf8), targetKDF: 1),
                importedIdentity(Array("a".utf8), targetKDF: 2),
                importedIdentity(Array("b".utf8), context: [9], targetKDF: 1),
                importedIdentity(Array("b".utf8), context: [9], targetKDF: 2),
            ])
        )
        #expect(parsed == [a, b])

        for targetKDF: UInt16 in [1, 2] {
            let parsed = offeredIdentities(
                preSharedKeyExtension: preSharedKeyExtension(identities: [
                    importedIdentity(Array("a".utf8), targetKDF: targetKDF)
                ])
            )
            #expect(parsed == [a], "target KDF \(targetKDF)")
        }
    }

    @Test
    @available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
    func testParsingIgnoresNonImportedIdentities() {
        let parsed = offeredIdentities(
            preSharedKeyExtension: preSharedKeyExtension(identities: [
                // Something like a session ticket.
                Array(repeating: 0x42, count: 100),
                // The wrong target protocol (DTLS 1.3).
                importedIdentity(Array("dtls".utf8), targetProtocol: 0xFEFC),
                // A target KDF that BoringSSL doesn't support.
                importedIdentity(Array("kdf".utf8), targetKDF: 0x0003),
                importedIdentity([]),
                importedIdentity(Array("trailing".utf8)) + [0],
                importedIdentity(Array("good".utf8)),
            ])
        )
        #expect(parsed == [NIOTLS13PreSharedKey.Identity(externalIdentity: "good".utf8)])
    }

    @Test
    @available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
    func testParsingRejectsMalformedExtensions() {
        let valid = preSharedKeyExtension(identities: [importedIdentity(Array("a".utf8))])
        #expect(offeredIdentities(preSharedKeyExtension: valid) != nil)

        let binder: [UInt8] = [32] + Array(repeating: 0xAB, count: 32)

        var identityList: [UInt8] = []
        identityList.appendU16LengthPrefixed(importedIdentity(Array("a".utf8)))
        identityList.appendU32(0)
        var shortBinder: [UInt8] = []
        shortBinder.appendU16LengthPrefixed(identityList)
        shortBinder.appendU16LengthPrefixed([31] + Array(repeating: 0xAB, count: 31))

        var emptyIdentity: [UInt8] = []
        emptyIdentity.appendU16LengthPrefixed([0, 0, 0, 0, 0, 0])
        emptyIdentity.appendU16LengthPrefixed(binder)

        var emptyIdentityList: [UInt8] = []
        emptyIdentityList.appendU16LengthPrefixed([])
        emptyIdentityList.appendU16LengthPrefixed(binder)

        var emptyBinderList: [UInt8] = []
        emptyBinderList.appendU16LengthPrefixed(identityList)
        emptyBinderList.appendU16LengthPrefixed([])

        let malformed: [String: [UInt8]] = [
            "empty": [],
            "truncated": Array(valid.dropLast()),
            "trailing bytes": valid + [0],
            "empty identity and binder lists": [0, 0, 0, 0],
            "empty identity list": emptyIdentityList,
            "empty binder list": emptyBinderList,
            "empty identity": emptyIdentity,
            "more binders than identities": preSharedKeyExtension(
                identities: [importedIdentity(Array("a".utf8))],
                binderCount: 2
            ),
            "more identities than binders": preSharedKeyExtension(
                identities: [importedIdentity(Array("a".utf8)), importedIdentity(Array("b".utf8))],
                binderCount: 1
            ),
            "short binder": shortBinder,
            "overlong length": [0xFF, 0xFF] + valid.dropFirst(2),
        ]
        for (name, bytes) in malformed {
            #expect(offeredIdentities(preSharedKeyExtension: bytes) == nil, "\(name)")
        }
    }

    @Test(
        arguments: [
            ("TLS 1.3 and 1.2", [4, 0x03, 0x04, 0x03, 0x03], true),
            ("GREASE and TLS 1.3", [4, 0x0A, 0x0A, 0x03, 0x04], true),
            ("TLS 1.2 only", [2, 0x03, 0x03], false),
            ("empty", [], false),
            ("empty list", [0], false),
            ("odd length", [3, 0x03, 0x04, 0x03], false),
            ("trailing bytes", [2, 0x03, 0x04, 0x00], false),
            ("truncated", [4, 0x03, 0x04], false),
        ] as [(String, [UInt8], Bool)]
    )
    @available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
    func testParsingSupportedVersions(name: String, bytes: [UInt8], expected: Bool) {
        #expect(offersTLS13(supportedVersionsExtension: bytes) == expected)
    }

    @Test
    @available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
    func testClientHelloExtensionLookup() {
        let supportedVersions = ClientHelloExtension(type: supportedVersionsExtensionType, body: [2, 0x03, 0x04])
        let preSharedKey = ClientHelloExtension(
            type: preSharedKeyExtensionType,
            body: preSharedKeyExtension(identities: [importedIdentity(Array("a".utf8))])
        )
        let serverName = ClientHelloExtension(type: 0, body: [1, 2, 3])

        let a = NIOTLS13PreSharedKey.Identity(externalIdentity: "a".utf8)
        withClientHello(extensions: [serverName, supportedVersions, preSharedKey]) { clientHello in
            let extensions = clientHello.extensions
            #expect(extensions.supportedVersions?.offersTLS13 == true)
            #expect(extensions.preSharedKey?.offeredImportedIdentities == [a])
        }
        withClientHello(extensions: [preSharedKey, supportedVersions]) { clientHello in
            let extensions = clientHello.extensions
            #expect(extensions.supportedVersions?.offersTLS13 == true)
            #expect(extensions.preSharedKey?.offeredImportedIdentities == [a])
        }
        withClientHello(extensions: [serverName]) { clientHello in
            let extensions = clientHello.extensions
            let supportedVersionsMissing = extensions.supportedVersions == nil
            let preSharedKeyMissing = extensions.preSharedKey == nil
            #expect(supportedVersionsMissing)
            #expect(preSharedKeyMissing)
        }

        // BoringSSL rejects malformed extension blocks before the early callback, but lookups must still be safe.
        let malformed: [String: [UInt8]] = [
            "no extensions": [],
            "truncated header": [0x00, 0x2B, 0x00],
            "body longer than the block": [0x00, 0x2B, 0x00, 0x05, 0x02, 0x03, 0x04],
            // A server_name extension claiming 9 bytes swallows the supported_versions extension after it.
            "extension inside an overlong one": [
                0x00, 0x00, 0x00, 0x09, 0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04,
            ],
        ]
        for (name, bytes) in malformed {
            withClientHello(extensionBytes: bytes) { clientHello in
                #expect(clientHello.extensions.supportedVersions?.offersTLS13 == nil, "\(name)")
            }
        }
    }
}
