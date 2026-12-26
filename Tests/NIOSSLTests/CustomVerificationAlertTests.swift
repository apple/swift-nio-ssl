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

import NIOCore
import NIOPosix
import NIOSSL
import Testing

struct CustomVerificationAlertTests {
    @Test
    func failedPublicCallbackSendsCertificateUnknown() throws {
        var serverConfig = TLSConfiguration.makeServerConfiguration(
            certificateChain: [.certificate(TLSConfigurationTest.cert1)],
            privateKey: .privateKey(TLSConfigurationTest.key1)
        )
        serverConfig.certificateVerification = .noHostnameVerification
        serverConfig.trustRoots = .certificates([TLSConfigurationTest.cert2])

        var clientConfig = TLSConfiguration.makeClientConfiguration()
        clientConfig.certificateChain = [.certificate(TLSConfigurationTest.cert2)]
        clientConfig.privateKey = .privateKey(TLSConfigurationTest.key2)
        clientConfig.certificateVerification = .noHostnameVerification
        clientConfig.trustRoots = .certificates([TLSConfigurationTest.cert1])
        // In TLS 1.3 the client can complete its handshake before the server rejects its certificate.
        clientConfig.maximumTLSVersion = .tlsv12

        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { try? group.syncShutdownGracefully() }
        let server = try serverTLSChannel(
            context: NIOSSLContext(configuration: serverConfig),
            handlers: [],
            group: group,
            customVerificationCallback: { _, promise in promise.succeed(.failed) }
        )
        defer { try? server.close().wait() }

        let catcher = ErrorCatcher<Error>()
        let client = try clientTLSChannel(
            context: NIOSSLContext(configuration: clientConfig),
            preHandlers: [],
            postHandlers: [catcher],
            group: group,
            connectingTo: #require(server.localAddress)
        )
        let timeout = client.eventLoop.scheduleTask(in: .seconds(10)) { client.close(promise: nil) }
        defer { timeout.cancel() }
        try client.closeFuture.wait()

        let error = try #require(catcher.errors.first)
        guard case NIOSSLError.handshakeFailed(.sslError(let errors)) = error else {
            Issue.record("Unexpected error: \(error)")
            return
        }
        let alert = try #require(errors.first)
        #expect(alert.description.contains("ALERT_CERTIFICATE_UNKNOWN"))
    }
}
