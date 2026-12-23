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

// snippet.hide
import NIOCore
import NIOPosix
import NIOSSL
// snippet.show

func serverExample(group: any EventLoopGroup) throws {
    // snippet.server
    let configuration = TLSConfiguration.makeServerConfiguration(
        certificateChain: try NIOSSLCertificate.fromPEMFile("cert.pem").map { .certificate($0) },
        privateKey: try .privateKey(.init(file: "key.pem", format: .pem))
    )
    let sslContext = try NIOSSLContext(configuration: configuration)

    let server = ServerBootstrap(group: group)
        .childChannelInitializer { channel in
            channel.eventLoop.makeCompletedFuture {
                // Important: Initialize the handler inside `childChannelInitializer`.
                let handler = NIOSSLServerHandler(context: sslContext)
                try channel.pipeline.syncOperations.addHandler(handler)
            }
        }
    // snippet.end
    _ = server
}

func clientExample(group: any EventLoopGroup) throws {
    // snippet.client
    let configuration = TLSConfiguration.makeClientConfiguration()
    let sslContext = try NIOSSLContext(configuration: configuration)

    let client = ClientBootstrap(group: group)
        .channelInitializer { channel in
            channel.eventLoop.makeCompletedFuture {
                // Important: Initialize the handler inside `channelInitializer`.
                let handler = try NIOSSLClientHandler(context: sslContext, serverHostname: "example.com")
                try channel.pipeline.syncOperations.addHandler(handler)
            }
        }
    // snippet.end
    _ = client
}
