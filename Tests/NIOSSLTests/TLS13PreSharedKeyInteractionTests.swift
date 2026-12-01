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
import Testing

@testable import NIOSSL

/// Tests of how differently configured clients and servers interact.
@Suite
struct TLS13PreSharedKeyInteractionTests {
    @Test
    func testPSKOnlyClientWithMixedServerPrefersPSK() throws {
        let key = makePSK("client-1")
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([key]),
            server: mixedServerConfiguration(ServerCallbackRecorder(returning: [key]).callback)
        )
        try handshake.connect()
        assertPSKHandshake(handshake, identity: key.identity)
    }

    @Test
    func testPSKOnlyClientWithUnknownIdentityAndPSKOnlyServer() throws {
        let clientKey = makePSK("client-unknown")
        let recorder = ServerCallbackRecorder(returning: [makePSK("server-known")])
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([clientKey]),
            server: pskServerConfiguration(recorder.callback)
        )
        try handshake.connect()
        assertHandshakeFailed(handshake, client: "HANDSHAKE_FAILURE", server: "PSK_IDENTITY_NOT_FOUND")
        #expect(recorder.invocations.map(\.offeredIdentities) == [[clientKey.identity]])
    }

    @Test
    func testPSKOnlyClientWithUnknownIdentityDoesNotFallBackToCertificate() throws {
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([makePSK("client-unknown")]),
            server: mixedServerConfiguration(ServerCallbackRecorder(returning: [makePSK("server-known")]).callback)
        )
        try handshake.connect()
        assertHandshakeFailed(handshake, client: "HANDSHAKE_FAILURE", server: "NO_COMMON_SIGNATURE_ALGORITHMS")
    }

    @Test(arguments: PreSharedKeyServer.allCases)
    func testFallbackClientWithPSKServers(server: PreSharedKeyServer) throws {
        let key = makePSK("client-1")
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([key], policy: .preSharedKeyOrCertificate),
            server: server.configuration(ServerCallbackRecorder(returning: [key]).callback)
        )
        try handshake.connect()
        assertPSKHandshake(handshake, identity: key.identity)
    }

    @Test
    func testFallbackClientWithUnknownIdentity() throws {
        let unknown = makePSK("client-unknown")
        let known = ServerCallbackRecorder(returning: [makePSK("server-known")])

        let pskOnly = try InMemoryHandshake(
            client: pskClientConfiguration([unknown], policy: .preSharedKeyOrCertificate),
            server: pskServerConfiguration(known.callback)
        )
        try pskOnly.connect()
        assertHandshakeFailed(pskOnly, client: "HANDSHAKE_FAILURE", server: "PSK_IDENTITY_NOT_FOUND")

        let mixed = try InMemoryHandshake(
            client: pskClientConfiguration([unknown], policy: .preSharedKeyOrCertificate),
            server: mixedServerConfiguration(known.callback)
        )
        try mixed.connect()
        assertCertificateHandshake(mixed)
    }

    @Test
    func testFallbackDoesNotWeakenCertificateVerification() throws {
        let unknown = makePSK("client-unknown")
        let mixed = try InMemoryHandshake(
            client: pskClientConfiguration([unknown], policy: .preSharedKeyOrCertificate),
            server: mixedServerConfiguration(
                ServerCallbackRecorder(returning: []).callback,
                certificateAndKey: pskTestUntrustedCertAndKey
            )
        )
        try mixed.connect()
        assertHandshakeFailed(mixed, client: "CERTIFICATE_VERIFY_FAILED", server: "UNKNOWN_CA")
    }

    @Test
    func testCertificateClientWithPSKOnlyServer() throws {
        let recorder = ServerCallbackRecorder(returning: [makePSK("server-known")])
        let handshake = try InMemoryHandshake(
            client: certificateClientConfiguration(),
            server: pskServerConfiguration(recorder.callback)
        )
        try handshake.connect()
        assertHandshakeFailed(handshake, client: "HANDSHAKE_FAILURE", server: "CONNECTION_REJECTED")
        #expect(recorder.invocations.isEmpty)
    }

    @Test
    func testCertificateClientWithMixedServer() throws {
        let recorder = ServerCallbackRecorder(returning: [makePSK("server-known")])
        let handshake = try InMemoryHandshake(
            client: certificateClientConfiguration(),
            server: mixedServerConfiguration(recorder.callback)
        )
        try handshake.connect()
        assertCertificateHandshake(handshake)
        #expect(recorder.invocations.isEmpty)
    }

    @Test
    func testTLS12CertificateClientIsRejectedByPSKServers() throws {
        let recorder = ServerCallbackRecorder(returning: [])
        let pskOnly = try InMemoryHandshake(
            client: certificateClientConfiguration(maximumTLSVersion: .tlsv12),
            server: pskServerConfiguration(recorder.callback)
        )
        try pskOnly.connect()
        assertHandshakeFailed(pskOnly, client: "PROTOCOL_VERSION", server: "UNSUPPORTED_PROTOCOL")

        let mixed = try InMemoryHandshake(
            client: certificateClientConfiguration(maximumTLSVersion: .tlsv12),
            server: mixedServerConfiguration(recorder.callback)
        )
        try mixed.connect()
        assertHandshakeFailed(mixed, client: "PROTOCOL_VERSION", server: "UNSUPPORTED_PROTOCOL")
        #expect(recorder.invocations.isEmpty)
    }

    @Test(arguments: PreSharedKeyServer.allCases)
    func testMismatchedKeyIsFatalEvenWithFallback(server: PreSharedKeyServer) throws {
        let clientKey = makePSK("client-1")
        let serverKey = makePSK("client-1")
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([clientKey], policy: .preSharedKeyOrCertificate),
            server: server.configuration(ServerCallbackRecorder(returning: [serverKey]).callback)
        )
        try handshake.connect()
        assertHandshakeFailed(handshake, client: "DECRYPT_ERROR", server: "DIGEST_CHECK_FAILED")
    }

    @Test(arguments: PreSharedKeyServer.allCases)
    func testMismatchedHashFunctionIsFatal(server: PreSharedKeyServer) throws {
        let keyBytes = randomKey()
        let clientKey = makePSK("client-1", key: keyBytes, hashFunction: .sha256)
        let serverKey = makePSK("client-1", key: keyBytes, hashFunction: .sha384)
        let handshake = try InMemoryHandshake(
            client: pskClientConfiguration([clientKey], policy: .preSharedKeyOrCertificate),
            server: server.configuration(ServerCallbackRecorder(returning: [serverKey]).callback)
        )
        try handshake.connect()
        assertHandshakeFailed(handshake, client: "DECRYPT_ERROR", server: "DIGEST_CHECK_FAILED")
    }

    @Test
    func testMismatchedContextIsAnUnknownIdentity() throws {
        let keyBytes = randomKey()
        let clientKey = makePSK("client-1", context: [1], key: keyBytes)
        let serverKey = makePSK("client-1", context: [2], key: keyBytes)

        let pskOnly = try InMemoryHandshake(
            client: pskClientConfiguration([clientKey], policy: .preSharedKeyOrCertificate),
            server: pskServerConfiguration(ServerCallbackRecorder(returning: [serverKey]).callback)
        )
        try pskOnly.connect()
        assertHandshakeFailed(pskOnly, client: "HANDSHAKE_FAILURE", server: "PSK_IDENTITY_NOT_FOUND")

        let mixed = try InMemoryHandshake(
            client: pskClientConfiguration([clientKey], policy: .preSharedKeyOrCertificate),
            server: mixedServerConfiguration(ServerCallbackRecorder(returning: [serverKey]).callback)
        )
        try mixed.connect()
        assertCertificateHandshake(mixed)
    }

    @Test
    func testMutualTLSMixedServerWithAdditionalCallback() throws {
        let key = makePSK("client-1")
        var server = TLSConfiguration.makeServerConfigurationWithMTLS(
            certificateChain: [.certificate(pskTestCertAndKey.0)],
            privateKey: .privateKey(pskTestCertAndKey.1),
            trustRoots: .certificates([pskTestCertAndKey.0])
        )
        server.tls13PreSharedKeyServerCallback = ServerCallbackRecorder(returning: [key]).callback
        server.tls13PreSharedKeyPolicy = .preSharedKeyOrCertificate
        let serverContext = try NIOSSLContext(configuration: server)

        let invocations = NIOLockedValueBox(0)
        let makeServerHandler = {
            NIOSSLServerHandler._makeSSLServerHandler(
                context: serverContext,
                additionalPeerCertificateVerificationCallback: { _, channel in
                    invocations.withLockedValue { $0 += 1 }
                    return channel.eventLoop.makeSucceededVoidFuture()
                }
            )
        }

        // PSK clients are not asked for a certificate, and don't hit the "no certificate" assertion.
        let psk = try InMemoryHandshake(
            clientHandler: try NIOSSLClientHandler(
                context: try NIOSSLContext(configuration: pskClientConfiguration([key])),
                serverHostname: "localhost"
            ),
            serverHandler: makeServerHandler()
        )
        try psk.connect()
        assertPSKHandshake(psk, identity: key.identity)
        #expect(invocations.withLockedValue { $0 } == 0)

        let certificate = try InMemoryHandshake(
            clientHandler: try NIOSSLClientHandler(
                context: try NIOSSLContext(configuration: certificateClientConfiguration()),
                serverHostname: "localhost"
            ),
            serverHandler: makeServerHandler()
        )
        try certificate.connect()
        #expect(!certificate.serverCompletion.handshakeSucceeded)
        #expect(
            certificate.serverErrors.text.contains("PEER_DID_NOT_RETURN_A_CERTIFICATE")
                || certificate.clientErrors.text.contains("CERTIFICATE_REQUIRED"),
            "client: \(certificate.clientErrors.text)\nserver: \(certificate.serverErrors.text)"
        )
    }

    @Test
    func testSSLContextCallbackCoexistsWithPSKCallback() throws {
        let key = makePSK("client-1")
        // The configured certificate is untrusted: the override supplies the trusted one.
        var server = mixedServerConfiguration(
            ServerCallbackRecorder(returning: [key]).callback,
            certificateAndKey: pskTestUntrustedCertAndKey
        )
        server.sslContextCallback = { _, promise in
            var override = NIOSSLContextConfigurationOverride()
            override.certificateChain = [.certificate(pskTestCertAndKey.0)]
            override.privateKey = .privateKey(pskTestCertAndKey.1)
            promise.succeed(override)
        }

        let psk = try InMemoryHandshake(
            client: pskClientConfiguration([key], policy: .preSharedKeyOrCertificate),
            server: server
        )
        try psk.connect()
        assertPSKHandshake(psk, identity: key.identity)

        let certificate = try InMemoryHandshake(
            client: pskClientConfiguration([makePSK("client-unknown")], policy: .preSharedKeyOrCertificate),
            server: server
        )
        try certificate.connect()
        assertCertificateHandshake(certificate)
    }

    @Test
    func testFailingSSLContextCallbackFailsPSKHandshakes() throws {
        // The sslContextCallback runs before the server chooses between a PSK and its certificate.
        let key = makePSK("client-1")
        var server = mixedServerConfiguration(ServerCallbackRecorder(returning: [key]).callback)
        server.sslContextCallback = { _, promise in promise.fail(TestCallbackError()) }

        let handshake = try InMemoryHandshake(client: pskClientConfiguration([key]), server: server)
        try handshake.connect()
        assertHandshakeFailed(handshake, client: "INTERNAL_ERROR", server: "CERT_CB_ERROR")
        #expect(handshake.serverErrors.errors.contains { $0 is TestCallbackError })
    }

    @Test
    func testConfigurationWithBothCallbacksServesBothRoles() throws {
        // Like a mutual TLS configuration, one configuration can be used at both ends of a connection.
        let key = makePSK("peer")
        var pskOnly = pskServerConfiguration(ServerCallbackRecorder(returning: [key]).callback)
        pskOnly.tls13PreSharedKeyClientCallback = ClientCallbackRecorder(returning: [key]).callback
        let pskOnlyContext = try NIOSSLContext(configuration: pskOnly)
        let pskHandshake = try InMemoryHandshake(client: pskOnlyContext, server: pskOnlyContext)
        try pskHandshake.connect()
        assertPSKHandshake(pskHandshake, identity: key.identity)

        // With fallback, the rules for both roles apply: servers need a certificate, and clients must verify one.
        var fallback = mixedServerConfiguration(ServerCallbackRecorder(returning: []).callback)
        fallback.tls13PreSharedKeyClientCallback = ClientCallbackRecorder(returning: [key]).callback
        fallback.trustRoots = .certificates([pskTestCertAndKey.0])
        #expect(fallback.certificateVerification == CertificateVerification.none)
        assertInvalidConfiguration(fallback, containing: "requires certificate verification")

        // That verification setting also makes servers require client certificates, which clients using this
        // configuration have. As the server returns no keys, this is a mutual certificate handshake.
        fallback.certificateVerification = .noHostnameVerification
        let fallbackContext = try NIOSSLContext(configuration: fallback)
        let certificateHandshake = try InMemoryHandshake(client: fallbackContext, server: fallbackContext)
        try certificateHandshake.connect()
        assertCertificateHandshake(certificateHandshake)
        #expect(try certificateHandshake.serverCompletion.outcome().peerCertificate == pskTestCertAndKey.0)
    }
}
