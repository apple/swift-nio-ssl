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

import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
import NIOPosix
import Testing

@testable import NIOSSL

/// Tests of clients using TLS 1.3 pre-shared keys.
///
/// Most of the servers here use certificates, or have their pre-shared keys added straight to BoringSSL, so these tests
/// don't depend on NIOSSL's server support.
@Suite
struct TLS13PreSharedKeyClientTests {
    /// Asserts that the client failed with an error that `matches` before sending anything to the server.
    private func assertClientFailedBeforeClientHello(
        _ handshake: InMemoryHandshake,
        where matches: (any Error) -> Bool,
        sourceLocation: SourceLocation = #_sourceLocation
    ) throws {
        try handshake.activate()
        handshake.b2b.run()
        #expect(try handshake.b2b.client.readOutbound(as: IOData.self) == nil, sourceLocation: sourceLocation)
        #expect(!handshake.b2b.client.isActive, sourceLocation: sourceLocation)
        #expect(
            handshake.clientErrors.errors.count == 1,
            "\(handshake.clientErrors.text)",
            sourceLocation: sourceLocation
        )
        // `#expect` can't take the non-escaping `matches` as an argument.
        let allMatch = handshake.clientErrors.errors.allSatisfy(matches)
        #expect(allMatch, "\(handshake.clientErrors.text)", sourceLocation: sourceLocation)
    }

    @Test(arguments: [NIOTLS13PreSharedKey.HashFunction.sha256, .sha384])
    func testKeysInteroperateWithBoringSSLServers(hashFunction: NIOTLS13PreSharedKey.HashFunction) throws {
        let key = makePSK("client-1", context: [7], hashFunction: hashFunction)
        let clientRecorder = ClientCallbackRecorder(returning: [key])
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration(clientRecorder.callback),
            server: try boringSSLPreSharedKeyServerContext([key])
        )
        try handshake.connect()
        assertClientPSKHandshake(handshake, identity: key.identity)
        #expect(clientRecorder.invocations == [NIOTLS13PreSharedKeyClientContext(serverHostname: "localhost")])
    }

    @Test
    func testPSKOnlyClientRejectsCertificateServer() throws {
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([makePSK("client-1")]),
            server: certificateServerConfiguration()
        )
        try handshake.connect()
        assertHandshakeFailed(handshake, client: "HANDSHAKE_FAILURE", server: "NO_COMMON_SIGNATURE_ALGORITHMS")
    }

    @Test(arguments: [NIOTLS13PreSharedKeyPolicy.preSharedKeyOnly, .preSharedKeyOrCertificate])
    func testPSKClientsRequireTLS13(policy: NIOTLS13PreSharedKeyPolicy) throws {
        // The factory sets the minimum version to TLS 1.3, so lower it to check that the context clamps it.
        var client = pskClientConfiguration([makePSK("client-1")], policy: policy)
        client.minimumTLSVersion = .tlsv1
        client.maximumTLSVersion = nil
        let handshake = try InMemoryHandshake(
            client: client,
            server: certificateServerConfiguration(maximumTLSVersion: .tlsv12)
        )
        try handshake.connect()
        assertHandshakeFailed(handshake, client: "PROTOCOL_VERSION", server: "UNSUPPORTED_PROTOCOL")
    }

    @Test
    func testFallbackClientWithCertificateServer() throws {
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([makePSK("client-1")], policy: .preSharedKeyOrCertificate),
            server: certificateServerConfiguration()
        )
        try handshake.connect()
        assertCertificateHandshake(handshake)
    }

    @Test
    func testFallbackClientValidatesHostnameOnFallback() throws {
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([makePSK("client-1")], policy: .preSharedKeyOrCertificate),
            server: certificateServerConfiguration(),
            serverHostname: "example.com"
        )
        try handshake.connect()
        #expect(!handshake.clientCompletion.handshakeSucceeded)
        #expect(
            handshake.clientErrors.text.contains("failedToValidateHostname"),
            "\(handshake.clientErrors.text)"
        )
    }

    @Test
    func testClientWaitsForCallbackBeforeSendingClientHello() throws {
        let key = makePSK("client-1")
        let deferred = DeferredClientCallback()
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration(deferred.callback),
            server: try boringSSLPreSharedKeyServerContext([key])
        )
        try handshake.activate()
        let promise = try #require(deferred.pendingPromise)
        #expect(try handshake.b2b.client.readOutbound(as: IOData.self) == nil)

        // Writes made while the client waits are delivered once the handshake completes.
        handshake.b2b.client.writeAndFlush(ByteBuffer(string: "early ping"), promise: nil)
        handshake.interact()
        #expect(!handshake.serverCompletion.handshakeSucceeded)
        #expect(try handshake.b2b.server.readInbound(as: ByteBuffer.self) == nil)

        promise.succeed(.init(preSharedKeys: [key]))
        handshake.interact()
        assertClientPSKHandshake(handshake, identity: key.identity)
        #expect(try handshake.b2b.server.readInbound(as: ByteBuffer.self) == ByteBuffer(string: "early ping"))
    }

    @Test
    func testReadsWhileClientCallbackPendingKeepWaiting() throws {
        // A server must not send anything before the ClientHello, but if one does, the client must keep waiting for
        // its keys rather than start the handshake without them.
        let key = makePSK("client-1")
        let deferred = DeferredClientCallback()
        let serverRecorder = ServerCallbackRecorder(returning: [key])
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration(deferred.callback),
            server: pskServerConfiguration(serverRecorder.callback)
        )
        try handshake.activate()
        let promise = try #require(deferred.pendingPromise)

        try handshake.b2b.client.writeInbound(ByteBuffer(bytes: [0x14, 0x03, 0x03, 0x00, 0x01, 0x01]))
        handshake.b2b.run()
        #expect(try handshake.b2b.client.readOutbound(as: IOData.self) == nil)
        #expect(handshake.clientErrors.errors.isEmpty, "\(handshake.clientErrors.text)")

        // Once the keys arrive, the client offers them. Clients only ignore ChangeCipherSpec records after the
        // ServerHello, so the record from earlier then fails the handshake.
        promise.succeed(.init(preSharedKeys: [key]))
        handshake.interact()
        #expect(serverRecorder.invocations.map(\.offeredIdentities) == [[key.identity]])
        #expect(!handshake.clientCompletion.handshakeSucceeded)
        #expect(!handshake.serverCompletion.handshakeSucceeded)
        #expect(handshake.clientErrors.text.contains("UNEXPECTED_RECORD"), "\(handshake.clientErrors.text)")
    }

    @Test
    func testChannelClosedWhileClientCallbackPending() throws {
        let key = makePSK("client-1")
        let deferred = DeferredClientCallback()
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration(deferred.callback),
            server: try boringSSLPreSharedKeyServerContext([key])
        )
        try handshake.activate()
        let promise = try #require(deferred.pendingPromise)

        _ = handshake.b2b.client.close()
        handshake.interact()

        promise.succeed(.init(preSharedKeys: [key]))
        handshake.interact()
        #expect(!handshake.clientCompletion.handshakeSucceeded)
        #expect(!handshake.serverCompletion.handshakeSucceeded)
        #expect(handshake.serverErrors.errors.isEmpty, "\(handshake.serverErrors.text)")
    }

    @Test
    func testClientCallbackReturningNoKeys() throws {
        // PSK-only clients have nothing to offer, so they fail without sending a ClientHello.
        let pskOnly = try InMemoryHandshake(
            client: pskClientConfiguration([]),
            server: certificateServerConfiguration()
        )
        try assertClientFailedBeforeClientHello(pskOnly) { error in
            error as? NIOSSLExtraError == .invalidTLS13PreSharedKeyConfiguration
                && String(describing: error).contains("returned no pre-shared keys")
        }

        // Fallback clients go on to a certificate handshake.
        let fallback = try InMemoryHandshake(
            client: pskClientConfiguration([], policy: .preSharedKeyOrCertificate),
            server: certificateServerConfiguration()
        )
        try fallback.connect()
        assertCertificateHandshake(fallback)
    }

    @Test
    func testClientCallbackReturningDuplicatesFails() throws {
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([makePSK("id"), makePSK("id")]),
            server: try boringSSLPreSharedKeyServerContext([])
        )
        try assertClientFailedBeforeClientHello(handshake) { error in
            error as? NIOSSLExtraError == .invalidTLS13PreSharedKeyConfiguration
                && String(describing: error).contains("duplicate identity")
        }

        // Identities differing only in their context are distinct.
        let distinct = makePSK("id", context: [1])
        let distinctHandshake = try InMemoryHandshake(
            client: pskClientConfiguration([makePSK("id"), distinct]),
            server: try boringSSLPreSharedKeyServerContext([distinct])
        )
        try distinctHandshake.connect()
        assertClientPSKHandshake(distinctHandshake, identity: distinct.identity)
    }

    @Test
    func testClientCallbackFailureIsSurfaced() throws {
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration(ClientCallbackRecorder(failing: TestCallbackError()).callback),
            server: try boringSSLPreSharedKeyServerContext([])
        )
        try assertClientFailedBeforeClientHello(handshake) { $0 is TestCallbackError }
    }

    @Test
    func testAdditionalPeerCertificateVerificationCallbackOnClient() throws {
        let key = makePSK("client-1")
        let invocations = NIOLockedValueBox(0)
        let makeClientHandler = { (context: NIOSSLContext) in
            try NIOSSLClientHandler._makeSSLClientHandler(
                context: context,
                serverHostname: "localhost",
                additionalPeerCertificateVerificationCallback: { _, channel in
                    invocations.withLockedValue { $0 += 1 }
                    return channel.eventLoop.makeSucceededVoidFuture()
                }
            )
        }

        let clientContext = try NIOSSLContext(
            configuration: pskClientConfiguration([key], policy: .preSharedKeyOrCertificate)
        )
        let psk = try InMemoryHandshake(
            clientHandler: try makeClientHandler(clientContext),
            serverHandler: NIOSSLServerHandler(context: try boringSSLPreSharedKeyServerContext([key]))
        )
        try psk.connect()
        assertClientPSKHandshake(psk, identity: key.identity)
        #expect(invocations.withLockedValue { $0 } == 0)

        let certificate = try InMemoryHandshake(
            clientHandler: try makeClientHandler(clientContext),
            serverHandler: NIOSSLServerHandler(
                context: try NIOSSLContext(configuration: certificateServerConfiguration())
            )
        )
        try certificate.connect()
        assertCertificateHandshake(certificate)
        #expect(invocations.withLockedValue { $0 } == 1)
    }

    @Test
    func testCustomVerificationCallbackDoesNotEnableFallback() throws {
        let invocations = NIOLockedValueBox(0)
        let clientHandler = try NIOSSLClientHandler(
            context: try NIOSSLContext(configuration: pskClientConfiguration([makePSK("client-1")])),
            serverHostname: "localhost",
            customVerificationCallback: { _, promise in
                invocations.withLockedValue { $0 += 1 }
                promise.succeed(.certificateVerified)
            }
        )
        let handshake = try InMemoryHandshake(
            clientHandler: clientHandler,
            serverHandler: NIOSSLServerHandler(
                context: try NIOSSLContext(configuration: certificateServerConfiguration())
            )
        )
        try handshake.connect()
        assertHandshakeFailed(handshake, client: "HANDSHAKE_FAILURE", server: "NO_COMMON_SIGNATURE_ALGORITHMS")
        #expect(invocations.withLockedValue { $0 } == 0)
    }

    @Test
    func testOversizedPreSharedKeysFailCleanly() throws {
        // The key is valid, but it is offered twice, so it can't fit in the ClientHello. The client must fail the
        // handshake rather than crash, and the server never hears from it.
        let key = try NIOTLS13PreSharedKey(
            identity: .init(externalIdentity: Array(repeating: 1, count: 40_000)),
            key: randomKey()
        )
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([key]),
            server: try boringSSLPreSharedKeyServerContext([])
        )
        try handshake.connect()
        #expect(!handshake.clientCompletion.handshakeSucceeded)
        #expect(
            handshake.clientErrors.errors.contains { error in
                guard case NIOSSLError.handshakeFailed = error else { return false }
                return true
            },
            "\(handshake.clientErrors.text)"
        )
        #expect(handshake.serverErrors.errors.isEmpty, "\(handshake.serverErrors.text)")
    }

    @Test(arguments: [NIOTLS13PreSharedKeyPolicy.preSharedKeyOnly, .preSharedKeyOrCertificate])
    func testClientConfigurationCannotBeUsedByServer(policy: NIOTLS13PreSharedKeyPolicy) throws {
        // NIOSSLServerHandler can't throw, so the connection fails instead.
        let key = makePSK("client-1")
        let handshake = try InMemoryHandshake(
            clientHandler: try NIOSSLClientHandler(
                context: try NIOSSLContext(configuration: pskClientConfiguration([key])),
                serverHostname: "localhost"
            ),
            serverHandler: NIOSSLServerHandler(
                context: try NIOSSLContext(configuration: pskClientConfiguration([key], policy: policy))
            )
        )
        try handshake.connect()
        #expect(!handshake.serverCompletion.handshakeSucceeded)
        #expect(!handshake.clientCompletion.handshakeSucceeded)
        #expect(!handshake.b2b.server.isActive)
        #expect(
            handshake.serverErrors.errors.map { $0 as? NIOSSLExtraError }
                == [NIOSSLExtraError.invalidTLS13PreSharedKeyConfiguration]
        )
        #expect(handshake.serverErrors.text.contains("can't be used by servers"), "\(handshake.serverErrors.text)")
    }

    @Test(arguments: PreSharedKeyServer.allCases)
    func testServerConfigurationCannotBeUsedByClient(server: PreSharedKeyServer) throws {
        let configuration = server.configuration({ _, promise in promise.succeed(.init(preSharedKeys: [])) })
        let context = try NIOSSLContext(configuration: configuration)
        let error = #expect(throws: NIOSSLExtraError.invalidTLS13PreSharedKeyConfiguration) {
            try NIOSSLClientHandler(context: context, serverHostname: "localhost")
        }
        if let error {
            #expect(String(describing: error).contains("can't be used by clients"), "\(error)")
        }
    }

    @Test
    func testServerConfigurationCannotBeUsedByUniversalBootstrap() throws {
        // The provider must reject this up front, as it creates NIOSSLClientHandlers with try!.
        let configuration = pskServerConfiguration({ _, promise in promise.succeed(.init(preSharedKeys: [])) })
        let context = try NIOSSLContext(configuration: configuration)
        #expect(throws: NIOSSLExtraError.invalidTLS13PreSharedKeyConfiguration) {
            try NIOSSLClientTLSProvider<ClientBootstrap>(context: context, serverHostname: "localhost")
        }
    }

    @Test
    func testRejectedClientHandlerDoesNotLeakContext() throws {
        // On Apple platforms, with the default trust roots, a connection holds a reference cycle that is only
        // broken when its handler leaves a pipeline. Rejecting the handler must not leave one behind.
        weak var weakContext: NIOSSLContext?
        try {
            let configuration = pskServerConfiguration({ _, promise in promise.succeed(.init(preSharedKeys: [])) })
            #expect(configuration.trustRoots == .default)
            let context = try NIOSSLContext(configuration: configuration)
            weakContext = context
            #expect(throws: (any Error).self) {
                try NIOSSLClientHandler(context: context, serverHostname: "localhost")
            }
        }()
        #expect(weakContext == nil)
    }

    @Test
    @available(*, deprecated, message: "Tests the deprecated NIOSSLClientHandler initializer")
    func testDeprecatedInitializerRejectsServerConfigurationBeforeCreatingConnection() throws {
        weak var weakContext: NIOSSLContext?
        try {
            let configuration = pskServerConfiguration({ _, promise in promise.succeed(.init(preSharedKeys: [])) })
            let context = try NIOSSLContext(configuration: configuration)
            weakContext = context
            #expect(throws: NIOSSLExtraError.invalidTLS13PreSharedKeyConfiguration) {
                try NIOSSLClientHandler(context: context, serverHostname: "localhost", verificationCallback: nil)
            }
        }()
        #expect(weakContext == nil)
    }

    @Test
    func testIdentityAccessorsBeforeHandshake() throws {
        let key = makePSK("client-1")
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([key]),
            server: try boringSSLPreSharedKeyServerContext([key])
        )
        #expect(try handshake.b2b.client.pipeline.syncOperations.nioSSL_tls13PreSharedKeyIdentity() == nil)
        #expect(try handshake.b2b.client.nioSSL_tls13PreSharedKeyIdentity().wait() == nil)

        try handshake.connect()
        #expect(try handshake.b2b.client.nioSSL_tls13PreSharedKeyIdentity().wait() == key.identity)
    }

    @Test
    func testUniversalBootstrapWithPSKClient() throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { #expect(throws: Never.self) { try group.syncShutdownGracefully() } }

        let key = makePSK("client-1")
        let serverContext = try boringSSLPreSharedKeyServerContext([key])
        let serverChannel = try serverTLSChannel(context: serverContext, handlers: [], group: group)
        defer { #expect(throws: Never.self) { try serverChannel.close().wait() } }

        let provider = try NIOSSLClientTLSProvider<ClientBootstrap>(
            context: try NIOSSLContext(configuration: pskClientConfiguration([key])),
            serverHostname: "localhost"
        )
        let handshakePromise = group.next().makePromise(of: Void.self)
        let channel = try NIOClientTCPBootstrap(ClientBootstrap(group: group), tls: provider)
            .enableTLS()
            .channelInitializer { channel in
                channel.pipeline.addHandler(HandshakeResultHandler(promise: handshakePromise))
            }
            .connect(to: serverChannel.localAddress!)
            .wait()
        defer { #expect(throws: Never.self) { try channel.close().wait() } }

        #expect(throws: Never.self) { try handshakePromise.futureResult.wait() }
        #expect(try channel.nioSSL_tls13PreSharedKeyIdentity().wait() == key.identity)
    }
}
