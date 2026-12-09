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
import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
import NIOPosix
import Testing

@testable import NIOSSL

/// Tests of servers using TLS 1.3 pre-shared keys.
@Suite
struct TLS13PreSharedKeyServerTests {
    @Test
    func testPSKOnlyClientWithPSKOnlyServer() throws {
        let key = makePSK("client-1")
        let recorder = ServerCallbackRecorder(returning: [key])
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([key]),
            server: pskServerConfiguration(recorder.callback)
        )
        try handshake.connect()
        assertPSKHandshake(handshake, identity: key.identity)
        #expect(
            recorder.invocations == [
                NIOTLS13PreSharedKeyServerContext(offeredIdentities: [key.identity], serverHostname: "localhost")
            ]
        )
    }

    @Test
    func testKeysInteroperateWithBoringSSLClients() throws {
        // A NIOSSL server must accept a key from a client that configures BoringSSL directly. Handshakes between
        // two NIOSSL peers can't detect a hash function mapped to the wrong digest, as both peers share the mapping.
        let digests: [(NIOTLS13PreSharedKey.HashFunction, OpaquePointer?)] = [
            (.sha256, EVP_sha256()),
            (.sha384, EVP_sha384()),
        ]
        for (hashFunction, digest) in digests {
            let keyBytes = randomKeyBytes()
            let key = makePSK("client-1", context: [7], key: NIOSSLSecureBytes(keyBytes), hashFunction: hashFunction)

            var client = TLSConfiguration.makeClientConfiguration()
            client.minimumTLSVersion = .tlsv13
            client.certificateVerification = .none
            let clientContext = try NIOSSLContext(configuration: client)
            let added = keyBytes.withUnsafeBufferPointer { keyPointer in
                key.identity.externalIdentity.withUnsafeBufferPointer { identityPointer in
                    key.identity.context.withUnsafeBufferPointer { contextPointer in
                        guard
                            let credential = SSL_CREDENTIAL_new_pre_shared_key(
                                keyPointer.baseAddress,
                                keyPointer.count,
                                identityPointer.baseAddress,
                                identityPointer.count,
                                digest,
                                contextPointer.baseAddress,
                                contextPointer.count
                            )
                        else {
                            return CInt(0)
                        }
                        defer { SSL_CREDENTIAL_free(credential) }
                        return clientContext._testOnly_withUnsafeSSLContext { SSL_CTX_add1_credential($0, credential) }
                    }
                }
            }
            #expect(added == 1)

            let handshake = try InMemoryHandshake(
                client: clientContext,
                server: try NIOSSLContext(
                    configuration: pskServerConfiguration(ServerCallbackRecorder(returning: [key]).callback)
                )
            )
            try handshake.connect()
            #expect(handshake.clientErrors.errors.isEmpty, "\(hashFunction): \(handshake.clientErrors.text)")
            #expect(handshake.serverErrors.errors.isEmpty, "\(hashFunction): \(handshake.serverErrors.text)")
            #expect(handshake.clientCompletion.handshakeSucceeded, "\(hashFunction)")
            #expect(try handshake.serverCompletion.outcome().preSharedKeyIdentity == key.identity)
        }
    }

    @Test
    func testMultiplePSKs() throws {
        let a = makePSK("a")
        let b = makePSK("b")

        // The callback sees each identity once, even though each is offered for two KDFs.
        let onlyB = ServerCallbackRecorder(returning: [b])
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([a, b]),
            server: pskServerConfiguration(onlyB.callback)
        )
        try handshake.connect()
        assertPSKHandshake(handshake, identity: b.identity)
        #expect(onlyB.invocations.map(\.offeredIdentities) == [[a.identity, b.identity]])

        let bThenA = try InMemoryHandshake(
            client: pskClientConfiguration([a, b]),
            server: pskServerConfiguration(ServerCallbackRecorder(returning: [b, a]).callback)
        )
        try bThenA.connect()
        assertPSKHandshake(bThenA, identity: b.identity)
    }

    @Test
    func testCallbackReturningNoKeys() throws {
        let key = makePSK("client-1")

        let pskOnly = try InMemoryHandshake(
            client: pskClientConfiguration([key], policy: .preSharedKeyOrCertificate),
            server: pskServerConfiguration(ServerCallbackRecorder(returning: []).callback)
        )
        try pskOnly.connect()
        assertHandshakeFailed(pskOnly, client: "HANDSHAKE_FAILURE", server: "CONNECTION_REJECTED")

        let mixed = try InMemoryHandshake(
            client: pskClientConfiguration([key], policy: .preSharedKeyOrCertificate),
            server: mixedServerConfiguration(ServerCallbackRecorder(returning: []).callback)
        )
        try mixed.connect()
        assertCertificateHandshake(mixed)
    }

    @Test
    func testCallbackReturningDuplicatesFails() throws {
        let key = makePSK("client-1")
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([key]),
            server: pskServerConfiguration(ServerCallbackRecorder(returning: [key, makePSK("client-1")]).callback)
        )
        try handshake.connect()
        assertHandshakeFailed(handshake, client: "HANDSHAKE_FAILURE", server: "duplicate identity")
    }

    @Test
    func testCallbackFailureIsSurfaced() throws {
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([makePSK("client-1")]),
            server: pskServerConfiguration(ServerCallbackRecorder(failing: TestCallbackError()).callback)
        )
        try handshake.connect()
        assertHandshakeFailed(handshake, client: "HANDSHAKE_FAILURE", server: "CONNECTION_REJECTED")
        #expect(handshake.serverErrors.errors.contains { $0 is TestCallbackError })
    }

    @Test
    func testPSKHandshakeWithHelloRetryRequest() throws {
        let key = makePSK("client-1")
        let recorder = ServerCallbackRecorder(returning: [key])
        var server = pskServerConfiguration(recorder.callback)
        // The client doesn't send a P-384 key share by default, so this forces a HelloRetryRequest. The client
        // recomputes its binders for the second ClientHello, which must still match the key looked up for the first.
        server.curves = [.secp384r1]

        let clientRecorder = ClientCallbackRecorder(returning: [key])
        let handshake = try InMemoryHandshake(client: pskClientConfiguration(clientRecorder.callback), server: server)
        try handshake.connect()
        assertPSKHandshake(handshake, identity: key.identity)
        #expect(recorder.invocations.count == 1)
        #expect(clientRecorder.invocations.count == 1)
    }

    @Test(arguments: ["example.com", nil] as [String?])
    func testCallbacksReceiveServerHostname(hostname: String?) throws {
        let key = makePSK("client-1")
        let clientRecorder = ClientCallbackRecorder(returning: [key])
        let serverRecorder = ServerCallbackRecorder(returning: [key])
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration(clientRecorder.callback),
            server: pskServerConfiguration(serverRecorder.callback),
            serverHostname: hostname
        )
        try handshake.connect()
        assertPSKHandshake(handshake, identity: key.identity)
        #expect(clientRecorder.invocations == [NIOTLS13PreSharedKeyClientContext(serverHostname: hostname)])
        #expect(serverRecorder.invocations.map(\.serverHostname) == [hostname])
    }

    @Test
    func testReadsWhileCallbackPendingKeepWaiting() throws {
        let key = makePSK("client-1")
        let deferred = DeferredServerCallback()
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([key]),
            server: pskServerConfiguration(deferred.callback)
        )
        try handshake.connect()
        let promise = try #require(deferred.pendingPromise)

        // Any read resumes the handshake, so BoringSSL calls the early callback again while the lookup is pending.
        // A middlebox compatibility ChangeCipherSpec record is something a client may send at this point, and the
        // server must ignore it.
        try handshake.b2b.server.writeInbound(ByteBuffer(bytes: [0x14, 0x03, 0x03, 0x00, 0x01, 0x01]))
        handshake.interact()
        #expect(!handshake.serverCompletion.handshakeSucceeded)
        #expect(handshake.serverErrors.errors.isEmpty, "\(handshake.serverErrors.text)")

        promise.succeed(.init(preSharedKeys: [key]))
        handshake.interact()
        assertPSKHandshake(handshake, identity: key.identity)
    }

    @Test
    func testChannelClosedWhileCallbackPending() throws {
        let key = makePSK("client-1")
        let deferred = DeferredServerCallback()
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([key]),
            server: pskServerConfiguration(deferred.callback)
        )
        try handshake.connect()
        let promise = try #require(deferred.pendingPromise)

        _ = handshake.b2b.server.close()
        handshake.interact()

        promise.succeed(.init(preSharedKeys: [key]))
        handshake.interact()
        #expect(!handshake.serverCompletion.handshakeSucceeded)
    }

    @Test
    func testWritesDuringServerLookupAreDelivered() throws {
        let key = makePSK("client-1")
        let deferred = DeferredServerCallback()
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([key]),
            server: pskServerConfiguration(deferred.callback)
        )
        try handshake.connect()
        let promise = try #require(deferred.pendingPromise)

        handshake.b2b.client.writeAndFlush(ByteBuffer(string: "early ping"), promise: nil)
        handshake.b2b.server.writeAndFlush(ByteBuffer(string: "early pong"), promise: nil)
        handshake.interact()
        #expect(try handshake.b2b.server.readInbound(as: ByteBuffer.self) == nil)
        #expect(try handshake.b2b.client.readInbound(as: ByteBuffer.self) == nil)

        promise.succeed(.init(preSharedKeys: [key]))
        handshake.interact()
        assertPSKHandshake(handshake, identity: key.identity)
        #expect(try handshake.b2b.server.readInbound(as: ByteBuffer.self) == ByteBuffer(string: "early ping"))
        #expect(try handshake.b2b.client.readInbound(as: ByteBuffer.self) == ByteBuffer(string: "early pong"))
    }

    @Test
    func testInvalidClientHellosAreLeftToBoringSSL() throws {
        // BoringSSL rejects these ClientHellos with the alerts RFC 8446 requires, so the callback isn't invoked.
        typealias Case = (
            name: String, transform: (inout [ClientHelloExtension]) -> Void, client: String, server: String
        )
        let cases: [Case] = [
            (
                "malformed pre_shared_key",
                { extensions in
                    let index = extensions.firstIndex { $0.type == preSharedKeyExtensionType }!
                    extensions[index].body.removeLast()
                },
                "DECODE_ERROR",
                "DECODE_ERROR"
            ),
            (
                "empty pre_shared_key lists",
                { extensions in
                    let index = extensions.firstIndex { $0.type == preSharedKeyExtensionType }!
                    extensions[index].body = [0, 0, 0, 0]
                },
                "DECODE_ERROR",
                "DECODE_ERROR"
            ),
            (
                "TLS 1.3 not offered",
                { extensions in
                    let index = extensions.firstIndex { $0.type == supportedVersionsExtensionType }!
                    extensions[index].body = [2, 0x03, 0x03]
                },
                "PROTOCOL_VERSION",
                "UNSUPPORTED_PROTOCOL"
            ),
        ]

        let key = makePSK("client-1")
        for testCase in cases {
            let recorder = ServerCallbackRecorder(returning: [key])
            for server in [pskServerConfiguration(recorder.callback), mixedServerConfiguration(recorder.callback)] {
                let handshake = try InMemoryHandshake(client: pskClientConfiguration([key]), server: server)
                try connectRewritingClientHello(handshake, testCase.transform)
                assertHandshakeFailed(handshake, client: testCase.client, server: testCase.server)
            }
            #expect(recorder.invocations.isEmpty, "\(testCase.name)")
        }
    }

    @Test
    func testPreSharedKeyExtensionMustBeLast() throws {
        // We leave this check to BoringSSL, which makes it after the callback. It must still reject the ClientHello,
        // even though the callback returned the client's key.
        let key = makePSK("client-1")
        let recorder = ServerCallbackRecorder(returning: [key])
        for server in [pskServerConfiguration(recorder.callback), mixedServerConfiguration(recorder.callback)] {
            let handshake = try InMemoryHandshake(client: pskClientConfiguration([key]), server: server)
            try connectRewritingClientHello(handshake) { extensions in
                let index = extensions.firstIndex { $0.type == preSharedKeyExtensionType }!
                extensions.insert(extensions.remove(at: index), at: 0)
            }
            assertHandshakeFailed(handshake, client: "ILLEGAL_PARAMETER", server: "PRE_SHARED_KEY_MUST_BE_LAST")
        }
        #expect(recorder.invocations.count == 2)
    }

    @Test(arguments: [UInt16(0x0001), 0x0002])
    func testCallbackReceivesIdentitiesOfferedForEitherTargetKDF(targetKDF: UInt16) throws {
        // BoringSSL clients offer each key for both target KDFs, so we rewrite the ClientHello to offer one of them.
        let key = makePSK("client-1")
        let recorder = ServerCallbackRecorder(returning: [])
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([key]),
            server: pskServerConfiguration(recorder.callback)
        )
        try connectRewritingClientHello(handshake) { extensions in
            let index = extensions.firstIndex { $0.type == preSharedKeyExtensionType }!
            extensions[index].body = preSharedKeyExtension(identities: [
                importedIdentity(key.identity.externalIdentity, targetKDF: targetKDF)
            ])
        }
        #expect(recorder.invocations.map(\.offeredIdentities) == [[key.identity]])
        assertHandshakeFailed(handshake, client: "HANDSHAKE_FAILURE", server: "CONNECTION_REJECTED")
    }

    @Test
    func testClientHelloWithoutImportedIdentities() throws {
        // A pre_shared_key extension with no RFC 9258 identities (here, something like a session ticket) offers
        // no keys the callback could return, so the callback isn't invoked.
        let rewrite: (inout [ClientHelloExtension]) -> Void = { extensions in
            let index = extensions.firstIndex { $0.type == preSharedKeyExtensionType }!
            extensions[index].body = preSharedKeyExtension(identities: [Array(repeating: 0x42, count: 100)])
        }
        let key = makePSK("client-1")
        let recorder = ServerCallbackRecorder(returning: [key])

        let pskOnly = try InMemoryHandshake(
            client: pskClientConfiguration([key]),
            server: pskServerConfiguration(recorder.callback)
        )
        try connectRewritingClientHello(pskOnly, rewrite)
        assertHandshakeFailed(pskOnly, client: "HANDSHAKE_FAILURE", server: "CONNECTION_REJECTED")

        // A mixed server goes on to a certificate handshake. That still fails, as the client's transcript doesn't
        // include our rewrite, so the client can't decrypt the server's flight.
        let mixed = try InMemoryHandshake(
            client: pskClientConfiguration([key], policy: .preSharedKeyOrCertificate),
            server: mixedServerConfiguration(recorder.callback)
        )
        try connectRewritingClientHello(mixed, rewrite)
        assertHandshakeFailed(mixed, client: "DECRYPTION_FAILED_OR_BAD_RECORD_MAC", server: "BAD_RECORD_MAC")

        #expect(recorder.invocations.isEmpty)
    }

    @Test
    func testPSKServersDoNotSendSessionTickets() throws {
        // A TLS 1.3 server sends its session tickets with its first write after the handshake, as extra records.
        func recordsInFirstServerWrite(client: TLSConfiguration, server: TLSConfiguration) throws -> Int {
            let handshake = try InMemoryHandshake(client: client, server: server)
            try handshake.connect()
            #expect(handshake.serverCompletion.handshakeSucceeded, "\(handshake.serverErrors.text)")

            let observer = TLS13RecordObserver()
            try handshake.b2b.server.pipeline.syncOperations.addHandler(observer, position: .first)
            try assertDataExchange(handshake)
            return observer.writtenRecords.count
        }

        let key = makePSK("client-1")
        let recorder = ServerCallbackRecorder(returning: [key])
        let pskServerRecords = try recordsInFirstServerWrite(
            client: pskClientConfiguration([key]),
            server: pskServerConfiguration(recorder.callback)
        )
        #expect(pskServerRecords == 1)
        let mixedServerRecords = try recordsInFirstServerWrite(
            client: pskClientConfiguration([key]),
            server: mixedServerConfiguration(recorder.callback)
        )
        #expect(mixedServerRecords == 1)
        let mixedServerCertificateRecords = try recordsInFirstServerWrite(
            client: certificateClientConfiguration(),
            server: mixedServerConfiguration(recorder.callback)
        )
        #expect(mixedServerCertificateRecords == 1)

        // This confirms that we would see tickets if the server sent them.
        let certificateServerRecords = try recordsInFirstServerWrite(
            client: certificateClientConfiguration(),
            server: certificateServerConfiguration()
        )
        #expect(certificateServerRecords > 1)
    }

    @Test
    func testApplicationDataAfterPSKHandshake() throws {
        let key = makePSK("client-1")
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([key]),
            server: pskServerConfiguration(ServerCallbackRecorder(returning: [key]).callback)
        )
        try handshake.connect()
        assertPSKHandshake(handshake, identity: key.identity)
        try assertDataExchange(handshake)
    }

    @Test
    func testCleanShutdownAfterPSKHandshake() throws {
        let key = makePSK("client-1")
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([key]),
            server: pskServerConfiguration(ServerCallbackRecorder(returning: [key]).callback)
        )
        try handshake.connect()
        assertPSKHandshake(handshake, identity: key.identity)

        let closeResult = NIOLockedValueBox<Result<Void, any Error>?>(nil)
        handshake.b2b.client.close().whenComplete { result in
            closeResult.withLockedValue { $0 = result }
        }
        handshake.interact()

        let result = try #require(closeResult.withLockedValue { $0 })
        #expect(throws: Never.self) { try result.get() }
        #expect(!handshake.b2b.client.isActive)
        #expect(!handshake.b2b.server.isActive)
        #expect(handshake.clientErrors.errors.isEmpty, "\(handshake.clientErrors.text)")
        #expect(handshake.serverErrors.errors.isEmpty, "\(handshake.serverErrors.text)")
    }

    @Test
    func testConcurrentConnectionsWithAsyncCallback() throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 4)
        defer { #expect(throws: Never.self) { try group.syncShutdownGracefully() } }

        let keys = (0..<8).map { makePSK("client-\($0)") }
        let otherLoop = group.next()
        let invocations = NIOLockedValueBox(0)
        let serverContext = try NIOSSLContext(
            configuration: pskServerConfiguration({ context, promise in
                invocations.withLockedValue { $0 += 1 }
                let matching = keys.filter { context.offeredIdentities.contains($0.identity) }
                // Completing on another event loop, later, exercises the hop back to the connection's event loop.
                // The clients below do the same.
                otherLoop.scheduleTask(in: .milliseconds(5)) {
                    promise.succeed(.init(preSharedKeys: matching))
                }
            })
        )

        let serverChannel = try serverTLSChannel(context: serverContext, handlers: [], group: group)
        defer { #expect(throws: Never.self) { try serverChannel.close().wait() } }

        var clients: [(Channel, EventLoopFuture<Void>, NIOTLS13PreSharedKey)] = []
        for key in keys {
            let clientContext = try NIOSSLContext(
                configuration: pskClientConfiguration({ _, promise in
                    otherLoop.scheduleTask(in: .milliseconds(5)) {
                        promise.succeed(.init(preSharedKeys: [key]))
                    }
                })
            )
            let loop = group.next()
            let promise = loop.makePromise(of: Void.self)
            let channel = try clientTLSChannel(
                context: clientContext,
                preHandlers: [],
                postHandlers: [HandshakeResultHandler(promise: promise)],
                group: loop,
                connectingTo: serverChannel.localAddress!,
                serverHostname: "localhost"
            )
            clients.append((channel, promise.futureResult, key))
        }

        for (channel, handshake, key) in clients {
            #expect(throws: Never.self) { try handshake.wait() }
            #expect(try channel.nioSSL_tls13PreSharedKeyIdentity().wait() == key.identity)
            #expect(throws: Never.self) { try channel.close().wait() }
        }
        #expect(invocations.withLockedValue { $0 } == keys.count)
    }
}
