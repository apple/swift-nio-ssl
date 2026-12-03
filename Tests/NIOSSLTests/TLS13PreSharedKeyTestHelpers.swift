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

@testable import NIOSSL

func randomKeyBytes(count: Int = 32) -> [UInt8] {
    (0..<count).map { _ in UInt8.random(in: .min ... .max) }
}

func randomKey(count: Int = 32) -> NIOSSLSecureBytes {
    NIOSSLSecureBytes(randomKeyBytes(count: count))
}

func makePSK(
    _ identity: String,
    context: [UInt8] = [],
    key: NIOSSLSecureBytes? = nil,
    hashFunction: NIOTLS13PreSharedKey.HashFunction = .sha256
) -> NIOTLS13PreSharedKey {
    try! NIOTLS13PreSharedKey(
        identity: .init(externalIdentity: identity.utf8, context: context),
        key: key ?? randomKey(),
        hashFunction: hashFunction
    )
}

let preSharedKeyExtensionType: UInt16 = 41

let supportedVersionsExtensionType: UInt16 = 43

struct ClientHelloExtension {
    var type: UInt16
    var body: [UInt8]
}

func importedIdentity(
    _ identity: [UInt8],
    context: [UInt8] = [],
    targetProtocol: UInt16 = 0x0304,
    targetKDF: UInt16 = 0x0001
) -> [UInt8] {
    var bytes: [UInt8] = []
    bytes.appendU16LengthPrefixed(identity)
    bytes.appendU16LengthPrefixed(context)
    bytes.appendU16(targetProtocol)
    bytes.appendU16(targetKDF)
    return bytes
}

/// Builds the body of a `pre_shared_key` extension, with a placeholder binder for each identity.
func preSharedKeyExtension(identities: [[UInt8]], binderCount: Int? = nil) -> [UInt8] {
    var identityList: [UInt8] = []
    for identity in identities {
        identityList.appendU16LengthPrefixed(identity)
        identityList.appendU32(0)
    }
    var binderList: [UInt8] = []
    for _ in 0..<(binderCount ?? identities.count) {
        binderList.append(32)
        binderList.append(contentsOf: Array(repeating: 0xAB, count: 32))
    }
    var bytes: [UInt8] = []
    bytes.appendU16LengthPrefixed(identityList)
    bytes.appendU16LengthPrefixed(binderList)
    return bytes
}

extension [UInt8] {
    mutating func appendU16(_ value: UInt16) {
        self.append(UInt8(value >> 8))
        self.append(UInt8(value & 0xFF))
    }

    mutating func appendU32(_ value: UInt32) {
        self.appendU16(UInt16(value >> 16))
        self.appendU16(UInt16(value & 0xFFFF))
    }

    mutating func appendU16LengthPrefixed(_ bytes: [UInt8]) {
        self.appendU16(UInt16(bytes.count))
        self.append(contentsOf: bytes)
    }
}
