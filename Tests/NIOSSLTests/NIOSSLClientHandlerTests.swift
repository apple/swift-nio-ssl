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

import NIOSSL
import Testing

@Suite
struct NIOSSLClientHandlerTests {
    @Test
    @available(*, deprecated, message: "Tests the deprecated NIOSSLClientHandler initializer")
    func testDeprecatedInitializerRejectsHostnameBeforeCreatingConnection() throws {
        // On Apple platforms, with the default trust roots, a connection holds a reference cycle that is only
        // broken when its handler leaves a pipeline. Rejecting the handler must not leave one behind.
        weak var weakContext: NIOSSLContext?
        try {
            let context = try NIOSSLContext(configuration: .makeClientConfiguration())
            weakContext = context
            #expect(throws: NIOSSLExtraError.cannotUseIPAddressInSNI) {
                try NIOSSLClientHandler(context: context, serverHostname: "192.168.0.1", verificationCallback: nil)
            }
        }()
        #expect(weakContext == nil)
    }
}
