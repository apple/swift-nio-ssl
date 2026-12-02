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
