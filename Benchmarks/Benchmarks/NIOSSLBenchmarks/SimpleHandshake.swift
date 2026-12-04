//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2019-2021 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import NIOCore
import NIOEmbedded
import NIOSSL

func runSimpleHandshake(handshakeCount: Int) throws {
    let (serverContext, clientContext) = try makeSimpleHandshakeContexts()
    let dummyAddress = try SocketAddress(ipAddress: "1.2.3.4", port: 5678)

    for _ in 0..<handshakeCount {
        let backToBack = BackToBackEmbeddedChannel()
        let serverHandler = NIOSSLServerHandler(context: serverContext)
        let clientHandler = try NIOSSLClientHandler(context: clientContext, serverHostname: "localhost")
        try backToBack.client.pipeline.addHandler(clientHandler).wait()
        try backToBack.server.pipeline.addHandler(serverHandler).wait()

        // To trigger activation of both channels we use connect().
        try backToBack.client.connect(to: dummyAddress).wait()
        try backToBack.server.connect(to: dummyAddress).wait()

        try backToBack.interactInMemory()

        // Ok, now do shutdown.
        backToBack.client.close(promise: nil)
        try backToBack.interactInMemory()
        try backToBack.client.closeFuture.wait()
        try backToBack.server.closeFuture.wait()
    }
}

// The contexts are made in a separate function so that their configurations aren't in runSimpleHandshake's stack
// frame. The compiler only allocates each handshake's BackToBackEmbeddedChannel on the stack if the frame is small
// enough, so otherwise the allocation count would depend on the size of TLSConfiguration.
@inline(never)
private func makeSimpleHandshakeContexts() throws -> (server: NIOSSLContext, client: NIOSSLContext) {
    let serverContext = try NIOSSLContext(
        configuration: .makeServerConfiguration(
            certificateChain: [.certificate(.forTesting())],
            privateKey: .privateKey(.forTesting())
        )
    )

    var clientConfig = TLSConfiguration.makeClientConfiguration()
    clientConfig.trustRoots = try .certificates([.forTesting()])
    let clientContext = try NIOSSLContext(configuration: clientConfig)
    return (serverContext, clientContext)
}
