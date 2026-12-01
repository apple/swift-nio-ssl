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

import Testing

@testable import NIOSSL

@Suite
struct TLS13PreSharedKeyTests {
    private func assertInvalidPreSharedKey(
        _ expression: @autoclosure () throws -> NIOTLS13PreSharedKey,
        containing text: String,
        sourceLocation: SourceLocation = #_sourceLocation
    ) {
        let error = #expect(throws: NIOSSLExtraError.invalidTLS13PreSharedKey, sourceLocation: sourceLocation) {
            try expression()
        }
        if let error {
            #expect(String(describing: error).contains(text), "\(error)", sourceLocation: sourceLocation)
        }
    }

    @Test
    func testPreSharedKeyRejectsEmptyIdentity() {
        self.assertInvalidPreSharedKey(
            try NIOTLS13PreSharedKey(identity: .init(externalIdentity: []), key: randomKey()),
            containing: "the external identity must not be empty"
        )
    }

    @Test
    func testPreSharedKeyRejectsEmptyKey() {
        self.assertInvalidPreSharedKey(
            try NIOTLS13PreSharedKey(identity: .init("id"), key: NIOSSLSecureBytes()),
            containing: "the key must not be empty"
        )
    }

    @Test
    func testPreSharedKeyIdentityLengthBoundary() throws {
        // The encoded ImportedIdentity is the identity and context, each with a u16 length, plus two u16s. It must
        // fit in a u16-prefixed PskIdentity.
        let maximumIdentityAndContextLength = 65_535 - 8
        let context = [UInt8](repeating: 2, count: 10)

        #expect(throws: Never.self) {
            try NIOTLS13PreSharedKey(
                identity: .init(
                    externalIdentity: Array(repeating: 1, count: maximumIdentityAndContextLength - context.count),
                    context: context
                ),
                key: randomKey()
            )
        }
        self.assertInvalidPreSharedKey(
            try NIOTLS13PreSharedKey(
                identity: .init(
                    externalIdentity: Array(repeating: 1, count: maximumIdentityAndContextLength - context.count + 1),
                    context: context
                ),
                key: randomKey()
            ),
            containing: "the encoded identity is 65536 bytes, more than the limit of 65535"
        )
    }

    @Test
    func testIdentityStringInitializerUsesUTF8() {
        let identity = NIOTLS13PreSharedKey.Identity("héllo", context: [1, 2])
        #expect(identity.externalIdentity == Array("héllo".utf8))
        #expect(identity.context == [1, 2])
    }

    @Test
    func testDescriptionsRedactKey() throws {
        let keyByte: UInt8 = 0xA5
        let identity = NIOTLS13PreSharedKey.Identity("id", context: [7])
        for hashFunction in [NIOTLS13PreSharedKey.HashFunction.sha256, .sha384] {
            let key = try NIOTLS13PreSharedKey(
                identity: identity,
                key: NIOSSLSecureBytes(Array(repeating: keyByte, count: 32)),
                hashFunction: hashFunction
            )

            let expected = "NIOTLS13PreSharedKey(identity: \(identity), key: <redacted>, hashFunction: \(hashFunction))"
            #expect(String(describing: key) == expected)
            #expect(String(reflecting: key) == expected)

            let mirror = Mirror(reflecting: key)
            #expect(mirror.displayStyle == .struct)
            let children = mirror.children
            #expect(children.map(\.label) == ["identity", "key", "hashFunction"])
            #expect(
                children.map { String(describing: $0.value) }
                    == [String(describing: identity), "<redacted>", String(describing: hashFunction)]
            )

            var dumped = ""
            dump(key, to: &dumped)
            #expect(!dumped.contains(String(keyByte)), "\(dumped)")
            #expect(dumped.contains("<redacted>"), "\(dumped)")
        }

        #expect(String(describing: NIOTLS13PreSharedKey.HashFunction.sha256) == "sha256")
        #expect(String(describing: NIOTLS13PreSharedKey.HashFunction.sha384) == "sha384")
        #expect(String(describing: NIOTLS13PreSharedKeyPolicy.preSharedKeyOnly) == "preSharedKeyOnly")
        #expect(
            String(describing: NIOTLS13PreSharedKeyPolicy.preSharedKeyOrCertificate) == "preSharedKeyOrCertificate"
        )
    }

    @Test
    func testPreSharedKeyEqualityAndHashing() {
        let keyBytes = randomKey()
        let first = makePSK("id", key: keyBytes)
        let second = makePSK("id", key: keyBytes)
        #expect(first == second)
        #expect(first.hashValue == second.hashValue)

        // The key is compared, but deliberately not hashed.
        let otherKey = makePSK("id")
        #expect(first != otherKey)
        #expect(first.hashValue == otherKey.hashValue)

        for different in [
            makePSK("other", key: keyBytes),
            makePSK("id", context: [1], key: keyBytes),
            makePSK("id", key: keyBytes, hashFunction: .sha384),
        ] {
            #expect(first != different)
            #expect(first.hashValue != different.hashValue)
        }
    }
}
