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
import Testing

@testable import NIOSSL

@Suite
struct TLS13PreSharedKeyConfigurationTests {
    @Test
    func testBestEffortHashIncludesPreSharedKeySettings() {
        let base = TLSConfiguration.makeClientConfiguration()
        var withClientCallback = base
        withClientCallback.tls13PreSharedKeyClientCallback = { _, promise in promise.succeed(.init(preSharedKeys: [])) }
        var withServerCallback = base
        withServerCallback.tls13PreSharedKeyServerCallback = { _, promise in promise.succeed(.init(preSharedKeys: [])) }
        var withPolicy = base
        withPolicy.tls13PreSharedKeyPolicy = .preSharedKeyOrCertificate

        let hashes = [base, withClientCallback, withServerCallback, withPolicy].map(bestEffortHashValue)
        #expect(Set(hashes).count == hashes.count, "\(hashes)")
    }

    @Test
    func testCallbackBestEffortEquality() {
        // Downstream libraries cache contexts using these functions, so different callbacks must not compare equal.
        func clientCallback(returning keys: [NIOTLS13PreSharedKey]) -> NIOTLS13PreSharedKeyClientCallback {
            { _, promise in promise.succeed(.init(preSharedKeys: keys)) }
        }
        func serverCallback(returning keys: [NIOTLS13PreSharedKey]) -> NIOTLS13PreSharedKeyServerCallback {
            { _, promise in promise.succeed(.init(preSharedKeys: keys)) }
        }

        let sharedClientCallback = clientCallback(returning: [makePSK("id")])
        let sharedServerCallback = serverCallback(returning: [makePSK("id")])
        let cases: [(first: TLSConfiguration, sameCallback: TLSConfiguration, otherCallback: TLSConfiguration)] = [
            (
                pskClientConfiguration(sharedClientCallback),
                pskClientConfiguration(sharedClientCallback),
                // The same body with a different capture is a different callback.
                pskClientConfiguration(clientCallback(returning: [makePSK("id")]))
            ),
            (
                pskServerConfiguration(sharedServerCallback),
                pskServerConfiguration(sharedServerCallback),
                pskServerConfiguration(serverCallback(returning: [makePSK("id")]))
            ),
        ]
        for testCase in cases {
            #expect(testCase.first.bestEffortEquals(testCase.sameCallback))
            #expect(bestEffortHashValue(testCase.first) == bestEffortHashValue(testCase.sameCallback))
            #expect(!testCase.first.bestEffortEquals(testCase.otherCallback))
        }

        // Identical non-capturing closures may be folded into one function, so these need different bodies.
        let succeeding: NIOTLS13PreSharedKeyServerCallback = { _, promise in promise.succeed(.init(preSharedKeys: [])) }
        let failing: NIOTLS13PreSharedKeyServerCallback = { _, promise in promise.fail(TestCallbackError()) }
        #expect(!pskServerConfiguration(succeeding).bestEffortEquals(pskServerConfiguration(failing)))
    }

    @Test
    func testFactoryConfigurations() {
        let client = TLSConfiguration.makeTLS13PreSharedKeyClientConfiguration { _, promise in
            promise.succeed(.init(preSharedKeys: []))
        }
        #expect(client.tls13PreSharedKeyClientCallback != nil)
        #expect(client.tls13PreSharedKeyServerCallback == nil)
        #expect(client.tls13PreSharedKeyPolicy == .preSharedKeyOnly)
        #expect(client.minimumTLSVersion == .tlsv13)
        #expect(client.maximumTLSVersion == .tlsv13)
        #expect(client.certificateVerification == TLSConfiguration.makeClientConfiguration().certificateVerification)

        let server = TLSConfiguration.makeTLS13PreSharedKeyServerConfiguration { _, promise in
            promise.succeed(.init(preSharedKeys: []))
        }
        #expect(server.tls13PreSharedKeyClientCallback == nil)
        #expect(server.tls13PreSharedKeyServerCallback != nil)
        #expect(server.tls13PreSharedKeyPolicy == .preSharedKeyOnly)
        #expect(server.minimumTLSVersion == .tlsv13)
        #expect(server.maximumTLSVersion == .tlsv13)
        #expect(server.certificateVerification == CertificateVerification.none)
        #expect(server.certificateChain.isEmpty)
        #expect(server.privateKey == nil)
    }

    @Test(arguments: [TLSVersion.tlsv1, .tlsv11, .tlsv12])
    func testMaximumVersionBelowTLS13IsRejected(version: TLSVersion) {
        var client = pskClientConfiguration([makePSK("id")])
        client.maximumTLSVersion = version
        assertInvalidConfiguration(client, containing: "maximumTLSVersion")

        var server = pskServerConfiguration({ _, promise in promise.succeed(.init(preSharedKeys: [])) })
        server.maximumTLSVersion = version
        assertInvalidConfiguration(server, containing: "maximumTLSVersion")
    }

    @Test
    func testTLS12PSKProvidersAreRejected() {
        var client = pskClientConfiguration([makePSK("id")])
        client.pskClientProvider = { _ in PSKClientIdentityResponse(key: randomKey(), identity: "id") }
        assertInvalidConfiguration(client, containing: "TLS 1.2 PSK")

        var server = pskServerConfiguration({ _, promise in promise.succeed(.init(preSharedKeys: [])) })
        server.pskServerProvider = { _ in PSKServerIdentityResponse(key: randomKey()) }
        assertInvalidConfiguration(server, containing: "TLS 1.2 PSK")

        var clientWithHint = pskClientConfiguration([makePSK("id")])
        clientWithHint.pskHint = "hint"
        assertInvalidConfiguration(clientWithHint, containing: "pskHint")

        var serverWithHint = pskServerConfiguration({ _, promise in promise.succeed(.init(preSharedKeys: [])) })
        serverWithHint.pskHint = "hint"
        assertInvalidConfiguration(serverWithHint, containing: "pskHint")
    }

    @Test
    func testClientFallbackRequiresCertificateVerification() {
        var configuration = pskClientConfiguration([makePSK("id")], policy: .preSharedKeyOrCertificate)
        configuration.certificateVerification = .none
        assertInvalidConfiguration(configuration, containing: "requires certificate verification")
    }

    @Test
    func testPSKOnlyServerRejectsCertificate() {
        var chainOnly = pskServerConfiguration({ _, promise in promise.succeed(.init(preSharedKeys: [])) })
        chainOnly.certificateChain = [.certificate(pskTestCertAndKey.0)]
        assertInvalidConfiguration(chainOnly, containing: "must not have a certificate")

        var keyOnly = pskServerConfiguration({ _, promise in promise.succeed(.init(preSharedKeys: [])) })
        keyOnly.privateKey = .privateKey(pskTestCertAndKey.1)
        assertInvalidConfiguration(keyOnly, containing: "must not have a certificate")
    }

    @Test
    func testPSKOnlyServerRejectsRequiredClientCertificates() {
        for verification in [CertificateVerification.fullVerification, .noHostnameVerification] {
            var configuration = pskServerConfiguration({ _, promise in promise.succeed(.init(preSharedKeys: [])) })
            configuration.certificateVerification = verification
            assertInvalidConfiguration(configuration, containing: "cannot require client certificates")
        }

        var optional = pskServerConfiguration({ _, promise in promise.succeed(.init(preSharedKeys: [])) })
        optional.certificateVerification = .optionalVerification
        optional.trustRoots = .certificates([pskTestCertAndKey.0])
        #expect(throws: Never.self) { try NIOSSLContext(configuration: optional) }
    }

    @Test
    func testPSKOnlyServerRejectsSSLContextCallback() {
        var configuration = pskServerConfiguration({ _, promise in promise.succeed(.init(preSharedKeys: [])) })
        configuration.sslContextCallback = { _, promise in promise.succeed(.noChanges) }
        assertInvalidConfiguration(configuration, containing: "sslContextCallback")
    }

    @Test
    func testMixedServerRequiresCertificate() {
        var configuration = pskServerConfiguration({ _, promise in promise.succeed(.init(preSharedKeys: [])) })
        configuration.tls13PreSharedKeyPolicy = .preSharedKeyOrCertificate
        assertInvalidConfiguration(configuration, containing: "requires a certificate chain and private key")

        var chainOnly = configuration
        chainOnly.certificateChain = [.certificate(pskTestCertAndKey.0)]
        assertInvalidConfiguration(chainOnly, containing: "requires a certificate chain and private key")

        var keyOnly = configuration
        keyOnly.privateKey = .privateKey(pskTestCertAndKey.1)
        assertInvalidConfiguration(keyOnly, containing: "requires a certificate chain and private key")

        var both = chainOnly
        both.privateKey = keyOnly.privateKey
        #expect(throws: Never.self) { try NIOSSLContext(configuration: both) }

        configuration.sslContextCallback = { _, promise in promise.succeed(.noChanges) }
        #expect(throws: Never.self) { try NIOSSLContext(configuration: configuration) }
    }

    @Test
    func testPolicyIsIgnoredWithoutPreSharedKeys() {
        var configuration = TLSConfiguration.makeClientConfiguration()
        configuration.tls13PreSharedKeyPolicy = .preSharedKeyOrCertificate
        configuration.certificateVerification = .none
        #expect(throws: Never.self) { try NIOSSLContext(configuration: configuration) }
    }
}
