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
import NIOEmbedded
import NIOTLS
import Testing

@testable import NIOSSL

@Suite
struct TLS13CipherSuiteTests {
    private func clientConfiguration(
        tls13CipherSuites: [NIOTLSCipher]? = nil,
        maximumTLSVersion: TLSVersion? = nil
    ) -> TLSConfiguration {
        var configuration = certificateClientConfiguration(maximumTLSVersion: maximumTLSVersion)
        configuration.tls13CipherSuites = tls13CipherSuites
        return configuration
    }

    private func serverConfiguration(
        tls13CipherSuites: [NIOTLSCipher]? = nil,
        maximumTLSVersion: TLSVersion? = nil
    ) -> TLSConfiguration {
        var configuration = certificateServerConfiguration(maximumTLSVersion: maximumTLSVersion)
        configuration.tls13CipherSuites = tls13CipherSuites
        return configuration
    }

    private func connect(
        client: TLSConfiguration,
        server: TLSConfiguration,
        sourceLocation: SourceLocation = #_sourceLocation
    ) throws -> InMemoryHandshake {
        let handshake = try InMemoryHandshake(client: client, server: server)
        try handshake.connect()
        return handshake
    }

    private func negotiatedCipherSuite(
        _ channel: EmbeddedChannel,
        sourceLocation: SourceLocation = #_sourceLocation
    ) throws -> NIOTLSCipher? {
        try channel.pipeline.syncOperations.handler(type: NIOSSLHandler.self)._testOnly_negotiatedCipherSuite
    }

    /// Asserts that the handshake completes at `tlsVersion`, optionally negotiating `cipherSuite`,
    /// and returns the completed handshake for further inspection.
    @discardableResult
    private func assertHandshake(
        client: TLSConfiguration,
        server: TLSConfiguration,
        tlsVersion: TLSVersion = .tlsv13,
        cipherSuite: NIOTLSCipher? = nil,
        sourceLocation: SourceLocation = #_sourceLocation
    ) throws -> InMemoryHandshake {
        let handshake = try self.connect(client: client, server: server, sourceLocation: sourceLocation)

        #expect(
            handshake.clientErrors.errors.isEmpty,
            "\(handshake.clientErrors.text)",
            sourceLocation: sourceLocation
        )
        #expect(
            handshake.serverErrors.errors.isEmpty,
            "\(handshake.serverErrors.text)",
            sourceLocation: sourceLocation
        )

        let clientOutcome = try handshake.clientCompletion.outcome()
        let serverOutcome = try handshake.serverCompletion.outcome()
        #expect(clientOutcome.tlsVersion == tlsVersion, sourceLocation: sourceLocation)
        #expect(serverOutcome.tlsVersion == tlsVersion, sourceLocation: sourceLocation)

        let clientCipherSuite = try self.negotiatedCipherSuite(
            handshake.b2b.client,
            sourceLocation: sourceLocation
        )
        let serverCipherSuite = try self.negotiatedCipherSuite(
            handshake.b2b.server,
            sourceLocation: sourceLocation
        )
        if let cipherSuite {
            #expect(clientCipherSuite == cipherSuite, sourceLocation: sourceLocation)
            #expect(serverCipherSuite == cipherSuite, sourceLocation: sourceLocation)
        } else {
            #expect(clientCipherSuite != nil, sourceLocation: sourceLocation)
            #expect(clientCipherSuite == serverCipherSuite, sourceLocation: sourceLocation)
        }
        return handshake
    }

    private func assertHandshakeFails(
        client: TLSConfiguration,
        server: TLSConfiguration,
        sourceLocation: SourceLocation = #_sourceLocation
    ) throws {
        let handshake = try self.connect(client: client, server: server, sourceLocation: sourceLocation)
        #expect(!handshake.clientCompletion.handshakeSucceeded, sourceLocation: sourceLocation)
        #expect(!handshake.serverCompletion.handshakeSucceeded, sourceLocation: sourceLocation)
    }

    private func assertContextCreationFails(
        _ tls13CipherSuites: [NIOTLSCipher],
        errorTextContains message: String,
        sourceLocation: SourceLocation = #_sourceLocation
    ) {
        var configuration = self.clientConfiguration()
        configuration.tls13CipherSuites = tls13CipherSuites
        do {
            _ = try NIOSSLContext(configuration: configuration)
            Issue.record(
                "Creating an NIOSSLContext with TLS 1.3 cipher suites \(tls13CipherSuites) should have failed",
                sourceLocation: sourceLocation
            )
        } catch {
            #expect(
                String(describing: error).contains(message),
                "Error \(error) did not contain \(message)",
                sourceLocation: sourceLocation
            )
        }
    }

    @Test
    func testClientRestrictsTLS13CipherSuites() throws {
        let client = self.clientConfiguration(tls13CipherSuites: [.TLS_AES_256_GCM_SHA384])
        let server = self.serverConfiguration()
        try self.assertHandshake(
            client: client,
            server: server,
            cipherSuite: .TLS_AES_256_GCM_SHA384
        )
    }

    @Test
    func testServerRestrictsTLS13CipherSuites() throws {
        let client = self.clientConfiguration()
        let server = self.serverConfiguration(tls13CipherSuites: [.TLS_AES_256_GCM_SHA384])
        try self.assertHandshake(
            client: client,
            server: server,
            cipherSuite: .TLS_AES_256_GCM_SHA384
        )
    }

    @Test
    func testClientTLS13CipherSuitePreferenceOrderIsHonoured() throws {
        // BoringSSL's default server defers to the client's preference order, so this observes the
        // configured client order. The default order would pick AES-128-GCM first.
        try self.assertHandshake(
            client: self.clientConfiguration(tls13CipherSuites: [
                .TLS_AES_256_GCM_SHA384,
                .TLS_AES_128_GCM_SHA256,
            ]),
            server: self.serverConfiguration(),
            cipherSuite: .TLS_AES_256_GCM_SHA384
        )
        try self.assertHandshake(
            client: self.clientConfiguration(tls13CipherSuites: [
                .TLS_AES_128_GCM_SHA256,
                .TLS_AES_256_GCM_SHA384,
            ]),
            server: self.serverConfiguration(),
            cipherSuite: .TLS_AES_128_GCM_SHA256
        )
    }

    @Test
    func testServerTLS13CipherSuitePreferenceOrderIsHonoured() throws {
        // An explicitly configured TLS 1.3 list is a strict server preference order (unlike
        // BoringSSL's default equal-preference groups).
        try self.assertHandshake(
            client: self.clientConfiguration(),
            server: self.serverConfiguration(tls13CipherSuites: [
                .TLS_AES_256_GCM_SHA384,
                .TLS_AES_128_GCM_SHA256,
            ]),
            cipherSuite: .TLS_AES_256_GCM_SHA384
        )
        try self.assertHandshake(
            client: self.clientConfiguration(),
            server: self.serverConfiguration(tls13CipherSuites: [
                .TLS_AES_128_GCM_SHA256,
                .TLS_AES_256_GCM_SHA384,
            ]),
            cipherSuite: .TLS_AES_128_GCM_SHA256
        )
    }

    @Test
    func testTLS13CipherSuiteMismatchFailsHandshake() throws {
        try self.assertHandshakeFails(
            client: self.clientConfiguration(tls13CipherSuites: [.TLS_AES_128_GCM_SHA256]),
            server: self.serverConfiguration(tls13CipherSuites: [.TLS_AES_256_GCM_SHA384])
        )
        try self.assertHandshakeFails(
            client: self.clientConfiguration(tls13CipherSuites: [.TLS_AES_256_GCM_SHA384]),
            server: self.serverConfiguration(tls13CipherSuites: [.TLS_AES_128_GCM_SHA256])
        )
    }

    @Test
    func testTLS12AndTLS13CipherSuitesAreConfiguredIndependently() throws {
        // Both lists are configured, and TLS 1.3 is selected.
        var client = self.clientConfiguration(tls13CipherSuites: [.TLS_AES_256_GCM_SHA384])
        client.cipherSuiteValues = [.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]
        var server = self.serverConfiguration(tls13CipherSuites: [.TLS_AES_256_GCM_SHA384])
        server.cipherSuiteValues = [.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]
        try self.assertHandshake(
            client: client,
            server: server,
            tlsVersion: .tlsv13,
            cipherSuite: .TLS_AES_256_GCM_SHA384
        )

        // The same TLS 1.3 list is ignored when TLS 1.3 is capped out, and the TLS 1.2 list is used.
        client.maximumTLSVersion = .tlsv12
        server.maximumTLSVersion = .tlsv12
        try self.assertHandshake(
            client: client,
            server: server,
            tlsVersion: .tlsv12,
            cipherSuite: .TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        )
    }

    @Test
    func testEmptyTLS13CipherSuiteListUsesBuiltInDefault() throws {
        // An empty list does not disable TLS 1.3: it has the same effect as an unset list.
        try self.assertHandshake(
            client: self.clientConfiguration(tls13CipherSuites: []),
            server: self.serverConfiguration(tls13CipherSuites: [])
        )
    }

    @Test
    func testDefaultTLS13CipherSuitesAreNotAffectedByTLS12CipherList() throws {
        // Mutually incompatible TLS 1.2 lists must not restrict the default TLS 1.3 suites.
        var client = self.clientConfiguration()
        client.cipherSuiteValues = [.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256]
        var server = self.serverConfiguration()
        server.cipherSuiteValues = [.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]
        try self.assertHandshake(client: client, server: server, tlsVersion: .tlsv13)
    }

    @Test
    func testTLS13CipherSuitesAreCapturedWhenContextIsCreated() throws {
        var client = self.clientConfiguration(tls13CipherSuites: [.TLS_AES_128_GCM_SHA256])
        let clientContext = try NIOSSLContext(configuration: client)

        // Mutating the configuration after the context has been created must not affect that context.
        client.tls13CipherSuites = [.TLS_AES_256_GCM_SHA384]
        #expect(clientContext.configuration.tls13CipherSuites == [.TLS_AES_128_GCM_SHA256])

        let serverContext = try NIOSSLContext(
            configuration: self.serverConfiguration(tls13CipherSuites: [.TLS_AES_256_GCM_SHA384])
        )
        let handshake = try InMemoryHandshake(client: clientContext, server: serverContext)
        try handshake.connect()
        #expect(!handshake.clientCompletion.handshakeSucceeded)
        #expect(!handshake.serverCompletion.handshakeSucceeded)
    }

    @Test
    func testUnsupportedTLS13CipherSuitesFailContextCreation() {
        // Not a TLS cipher suite at all.
        self.assertContextCreationFails(
            [.init(rawValue: 0x1304)],
            errorTextContains: "UNKNOWN_CIPHER_TYPE"
        )
        // A TLS 1.2 cipher suite is not valid in the TLS 1.3 list.
        self.assertContextCreationFails(
            [.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            errorTextContains: "UNKNOWN_CIPHER_TYPE"
        )
        // A valid suite mixed with an invalid one is also rejected.
        self.assertContextCreationFails(
            [.TLS_AES_256_GCM_SHA384, .init(rawValue: 0xFFFF)],
            errorTextContains: "UNKNOWN_CIPHER_TYPE"
        )
        // Duplicate suites are rejected.
        self.assertContextCreationFails(
            [.TLS_AES_256_GCM_SHA384, .TLS_AES_256_GCM_SHA384],
            errorTextContains: "DUPLICATE_CIPHER"
        )
    }
}
