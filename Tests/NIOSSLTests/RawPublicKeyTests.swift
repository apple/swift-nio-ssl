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
import NIOCore
import NIOEmbedded
import Testing

@testable import NIOSSL

/// Certificate types, as `RawBoringSSLPeer.Configuration.acceptedPeerCertTypes` takes them.
private let x509 = UInt8(TLSEXT_cert_type_x509)
private let rpk = UInt8(TLSEXT_cert_type_rpk)

struct RawPublicKeyTests {
    @Test(arguments: RawPublicKeyType.allCases)
    func serverPresentsRawPublicKeyOverTLS13(keyType: RawPublicKeyType) throws {
        let server = keyType.generate()
        let peer = RawBoringSSLPeer(.init(isServer: false, acceptedPeerCertTypes: [rpk]))

        let nioSSL = try handshake(
            server: .makeServerConfiguration(rawPublicKeyIdentity: server.privateKey),
            with: peer
        )

        assertHandshakeSucceeded(nioSSL, peer)
        #expect(peer.negotiatedVersion == TLS1_3_VERSION)
        #expect(peer.peerCertificateType == TLSEXT_cert_type_rpk)
        #expect(peer.peerRawPublicKey == server.publicKey)
    }

    @Test func serverPresentsRawPublicKeyOverTLS12() throws {
        let server = makeP256Identity()
        var configuration = TLSConfiguration.makeServerConfiguration(rawPublicKeyIdentity: server.privateKey)
        configuration.minimumTLSVersion = .tlsv12
        let peer = RawBoringSSLPeer(
            .init(isServer: false, maximumVersion: TLS1_2_VERSION, acceptedPeerCertTypes: [rpk])
        )

        let nioSSL = try handshake(server: configuration, with: peer)

        assertHandshakeSucceeded(nioSSL, peer)
        #expect(peer.negotiatedVersion == TLS1_2_VERSION)
        #expect(peer.peerCertificateType == TLSEXT_cert_type_rpk)
        #expect(peer.peerRawPublicKey == server.publicKey)
    }

    @Test func rawPublicKeyServerFactoryDefaults() {
        let key = makeP256Identity().privateKey

        let config = TLSConfiguration.makeServerConfiguration(rawPublicKeyIdentity: key)

        #expect(config.minimumTLSVersion == .tlsv13)
        #expect(config.maximumTLSVersion == nil)
        #expect(config.certificateChain == [])
        #expect(config.privateKey == nil)
        #expect(config.rawPublicKeyIdentity == key)
        #expect(config.certificateVerification == CertificateVerification.none)

        // Everything else is the same as for an X.509 server.
        var x509Config = TLSConfiguration.makeServerConfiguration(certificateChain: [], privateKey: .privateKey(key))
        x509Config.privateKey = nil
        x509Config.minimumTLSVersion = .tlsv13
        x509Config.rawPublicKeyIdentity = key
        #expect(config.bestEffortEquals(x509Config))
    }

    @Test func dualServerServesBothKindsOfClient() throws {
        let server = makeDualServer()

        let peer = RawBoringSSLPeer(.init(isServer: false, acceptedPeerCertTypes: [rpk]))
        let nioSSL = try handshake(server: server.configuration, with: peer)
        assertHandshakeSucceeded(nioSSL, peer)
        #expect(peer.peerCertificateType == TLSEXT_cert_type_rpk)
        #expect(peer.peerRawPublicKey == server.rawPublicKey)

        var clientConfig = TLSConfiguration.makeClientConfiguration()
        clientConfig.trustRoots = .certificates([server.certificate])
        clientConfig.certificateVerification = .noHostnameVerification
        let pair = try InMemoryTLSPair(clientConfiguration: clientConfig, serverConfiguration: server.configuration)
        try pair.handshake()
        #expect(pair.clientHandshakeSucceeded, "\(pair.clientErrors)")
        #expect(pair.serverHandshakeSucceeded, "\(pair.serverErrors)")
        #expect(pair.clientHandler.peerCertificate == server.certificate)
    }

    @Test func dualServerUsesRawPublicKeyEvenWhenClientPrefersX509() throws {
        let server = makeDualServer()
        let peer = RawBoringSSLPeer(.init(isServer: false, acceptedPeerCertTypes: [x509, rpk]))

        let nioSSL = try handshake(server: server.configuration, with: peer)

        assertHandshakeSucceeded(nioSSL, peer)
        #expect(peer.peerCertificateType == TLSEXT_cert_type_rpk)
        #expect(peer.peerRawPublicKey == server.rawPublicKey)
    }

    @Test func rawPublicKeyOnlyServerRejectsX509OnlyClient() throws {
        let pair = try InMemoryTLSPair(
            clientConfiguration: .makeClientConfiguration(),
            serverConfiguration: .makeServerConfiguration(rawPublicKeyIdentity: makeP256Identity().privateKey)
        )

        try pair.handshake()

        #expect(!pair.clientHandshakeSucceeded)
        #expect(!pair.serverHandshakeSucceeded)
        assertHandshakeFailed(pair.serverErrors, with: "UNKNOWN_CERTIFICATE_TYPE")
    }

    @Test func clientPresentsRawPublicKey() throws {
        let client = makeP256Identity()
        let server = makeRawServer(accepting: [rpk], request: .required)

        let nioSSL = try handshake(
            client: makeClientConfiguration(rawPublicKeyIdentity: client.privateKey, trusting: server.certificate),
            with: server.peer
        )

        assertHandshakeSucceeded(nioSSL, server.peer)
        #expect(server.peer.negotiatedVersion == TLS1_3_VERSION)
        #expect(server.peer.peerCertificateType == TLSEXT_cert_type_rpk)
        #expect(server.peer.peerRawPublicKey == client.publicKey)
    }

    @Test func clientPresentsRawPublicKeyOverTLS12() throws {
        let client = makeP256Identity()
        let server = makeRawServer(accepting: [rpk], request: .required, maximumVersion: TLS1_2_VERSION)

        let nioSSL = try handshake(
            client: makeClientConfiguration(rawPublicKeyIdentity: client.privateKey, trusting: server.certificate),
            with: server.peer
        )

        assertHandshakeSucceeded(nioSSL, server.peer)
        #expect(server.peer.negotiatedVersion == TLS1_2_VERSION)
        #expect(server.peer.peerCertificateType == TLSEXT_cert_type_rpk)
        #expect(server.peer.peerRawPublicKey == client.publicKey)
    }

    @Test func dualClientOffersBothCertificateTypes() throws {
        let (clientCertificate, clientKey) = generateSelfSignedCert()
        let client = makeP256Identity()
        let cases: [(accepted: UInt8, type: CInt, rawPublicKey: NIOSSLPublicKey?)] = [
            (x509, TLSEXT_cert_type_x509, nil),
            (rpk, TLSEXT_cert_type_rpk, client.publicKey),
        ]

        for (accepted, type, rawPublicKey) in cases {
            let server = makeRawServer(accepting: [accepted], request: .required)
            var configuration = makeClientConfiguration(
                rawPublicKeyIdentity: client.privateKey,
                trusting: server.certificate
            )
            configuration.certificateChain = [.certificate(clientCertificate)]
            configuration.privateKey = .privateKey(clientKey)

            let nioSSL = try handshake(client: configuration, with: server.peer)

            assertHandshakeSucceeded(nioSSL, server.peer)
            #expect(server.peer.peerCertificateType == type)
            #expect(server.peer.peerRawPublicKey == rawPublicKey)
        }
    }

    @Test func clientWithoutX509PrivateKeyOnlyOffersRawPublicKey() throws {
        let (clientCertificate, _) = generateSelfSignedCert()
        let client = makeP256Identity()
        // The server prefers X.509, so it would choose it if the client offered it.
        let server = makeRawServer(accepting: [x509, rpk], request: .required)
        var configuration = makeClientConfiguration(
            rawPublicKeyIdentity: client.privateKey,
            trusting: server.certificate
        )
        // Without its private key, the certificate is no identity that the client can present.
        configuration.certificateChain = [.certificate(clientCertificate)]

        let nioSSL = try handshake(client: configuration, with: server.peer)

        assertHandshakeSucceeded(nioSSL, server.peer)
        #expect(server.peer.peerCertificateType == TLSEXT_cert_type_rpk)
        #expect(server.peer.peerRawPublicKey == client.publicKey)
    }

    @Test func rawPublicKeyOnlyClientFailsAgainstServerRequestingX509() throws {
        let server = makeRawServer(accepting: [x509], request: .optional)

        let nioSSL = try handshake(
            client: makeClientConfiguration(
                rawPublicKeyIdentity: makeP256Identity().privateKey,
                trusting: server.certificate
            ),
            with: server.peer
        )

        #expect(!nioSSL.handshakeSucceeded)
        #expect(!server.peer.isHandshakeComplete)
        let serverError = server.peer.handshakeError ?? ""
        #expect(serverError.contains("UNSUPPORTED_CERTIFICATE"), "\(serverError)")
    }

    @Test func signingAlgorithmsApplyToRawPublicKey() throws {
        let server = makeP256Identity()
        var configuration = TLSConfiguration.makeServerConfiguration(rawPublicKeyIdentity: server.privateKey)

        configuration.signingSignatureAlgorithms = [.rsaPssRsaeSha256]
        let rejected = RawBoringSSLPeer(.init(isServer: false, acceptedPeerCertTypes: [rpk]))
        let failure = try handshake(server: configuration, with: rejected)
        #expect(!rejected.isHandshakeComplete)
        assertHandshakeFailed(failure.errors, with: "NO_COMMON_SIGNATURE_ALGORITHMS")

        configuration.signingSignatureAlgorithms = [.ecdsaSecp256R1Sha256]
        let accepted = RawBoringSSLPeer(.init(isServer: false, acceptedPeerCertTypes: [rpk]))
        let success = try handshake(server: configuration, with: accepted)
        assertHandshakeSucceeded(success, accepted)
        #expect(accepted.peerRawPublicKey == server.publicKey)
    }

    @Test func customX509KeyDoesNotRestrictRawPublicKey() throws {
        let (rsaCertificate, rsaKey) = generateSelfSignedCert()
        let customKey = try RSAOnlyCustomKey(derBytes: rsaKey.derBytes)
        let rawPublicKey = makeP256Identity()
        var configuration = TLSConfiguration.makeServerConfiguration(
            certificateChain: [.certificate(rsaCertificate)],
            privateKey: .privateKey(NIOSSLPrivateKey(customPrivateKey: customKey))
        )
        configuration.rawPublicKeyIdentity = rawPublicKey.privateKey
        let peer = RawBoringSSLPeer(.init(isServer: false, acceptedPeerCertTypes: [rpk]))

        let nioSSL = try handshake(server: configuration, with: peer)

        assertHandshakeSucceeded(nioSSL, peer)
        #expect(peer.peerRawPublicKey == rawPublicKey.publicKey)
    }

    @Test(arguments: rejectedIdentityConfigurations())
    fileprivate func rawPublicKeyIdentityConfigurationErrors(_ rejected: RejectedConfiguration) throws {
        let error = try #require(throws: NIOSSLExtraError.invalidRawPublicKeyConfiguration) {
            try NIOSSLContext(configuration: rejected.configuration)
        }
        #expect(String(describing: error).contains(rejected.option), "\(error)")
    }

    @Test func bestEffortEqualityIncludesRawPublicKeyIdentity() throws {
        let identity = makeP256Identity().privateKey
        let config = TLSConfiguration.makeServerConfiguration(rawPublicKeyIdentity: identity)
        let sameIdentity = TLSConfiguration.makeServerConfiguration(
            rawPublicKeyIdentity: try NIOSSLPrivateKey(bytes: identity.derBytes, format: .der)
        )
        #expect(config.bestEffortEquals(sameIdentity))
        #expect(bestEffortHashValue(config) == bestEffortHashValue(sameIdentity))

        var differentIdentity = config
        differentIdentity.rawPublicKeyIdentity = makeP256Identity().privateKey
        var noIdentity = config
        noIdentity.rawPublicKeyIdentity = nil
        for different in [differentIdentity, noIdentity] {
            #expect(!config.bestEffortEquals(different))
            #expect(bestEffortHashValue(config) != bestEffortHashValue(different))
        }
    }
}

/// A configuration that `NIOSSLContext` must reject, with the option that its error names.
private struct RejectedConfiguration: Sendable, CustomTestStringConvertible {
    var name: String
    var configuration: TLSConfiguration
    var option: String

    var testDescription: String {
        self.name
    }
}

/// Configurations with a raw public key identity that `NIOSSLContext` must reject.
private func rejectedIdentityConfigurations() -> [RejectedConfiguration] {
    let customKey = TLSConfiguration.makeServerConfiguration(
        rawPublicKeyIdentity: NIOSSLPrivateKey(customPrivateKey: RSAOnlyCustomKey(derBytes: []))
    )
    var contextCallback = TLSConfiguration.makeServerConfiguration(
        rawPublicKeyIdentity: makeP256Identity().privateKey
    )
    contextCallback.sslContextCallback = { _, _ in }
    var rejected = [
        RejectedConfiguration(name: "custom private key", configuration: customKey, option: "custom private key"),
        RejectedConfiguration(name: "sslContextCallback", configuration: contextCallback, option: "sslContextCallback"),
    ]
    for (name, privateKey, _) in makeIdentitiesThatCannotAuthenticateTLS() {
        rejected.append(
            RejectedConfiguration(
                name: "\(name) identity",
                configuration: .makeServerConfiguration(rawPublicKeyIdentity: privateKey),
                option: "must be an RSA"
            )
        )
    }
    // A server that only accepts TLS 1.3 pre-shared keys, and a client that falls back to certificates.
    var preSharedKeyServer = TLSConfiguration.makeServerConfiguration(
        rawPublicKeyIdentity: makeP256Identity().privateKey
    )
    preSharedKeyServer.tls13PreSharedKeyServerCallback = { _, promise in
        promise.succeed(.init(preSharedKeys: []))
    }
    var preSharedKeyClient = TLSConfiguration.makeClientConfiguration()
    preSharedKeyClient.rawPublicKeyIdentity = makeP256Identity().privateKey
    preSharedKeyClient.tls13PreSharedKeyClientCallback = { _, promise in
        promise.succeed(.init(preSharedKeys: []))
    }
    preSharedKeyClient.tls13PreSharedKeyPolicy = .preSharedKeyOrCertificate
    // Fallbacks to certificates that lack what a certificate handshake needs: an X.509 identity on the server, and
    // certificate verification on the client. The raw public key is the problem to report, not those.
    var preSharedKeyFallbackServer = preSharedKeyServer
    preSharedKeyFallbackServer.tls13PreSharedKeyPolicy = .preSharedKeyOrCertificate
    var unverifiedPreSharedKeyClient = preSharedKeyClient
    unverifiedPreSharedKeyClient.certificateVerification = .none
    rejected += [
        RejectedConfiguration(
            name: "TLS 1.3 pre-shared key server",
            configuration: preSharedKeyServer,
            option: "TLS 1.3 pre-shared keys"
        ),
        RejectedConfiguration(
            name: "TLS 1.3 pre-shared key client that falls back to certificates",
            configuration: preSharedKeyClient,
            option: "TLS 1.3 pre-shared keys"
        ),
        RejectedConfiguration(
            name: "TLS 1.3 pre-shared key server that falls back to certificates without an X.509 identity",
            configuration: preSharedKeyFallbackServer,
            option: "TLS 1.3 pre-shared keys"
        ),
        RejectedConfiguration(
            name: "TLS 1.3 pre-shared key client that falls back to certificates without verifying them",
            configuration: unverifiedPreSharedKeyClient,
            option: "TLS 1.3 pre-shared keys"
        ),
    ]
    return rejected
}

/// What the NIOSSL side of a handshake against a `RawBoringSSLPeer` recorded.
private typealias NIOSSLOutcome = (handshakeSucceeded: Bool, errors: [Error])

/// Runs a NIOSSL server configured with `configuration` against the raw client `peer`.
private func handshake(server configuration: TLSConfiguration, with peer: RawBoringSSLPeer) throws -> NIOSSLOutcome {
    try handshake(NIOSSLServerHandler(context: NIOSSLContext(configuration: configuration)), with: peer)
}

/// Runs a NIOSSL client configured with `configuration` against the raw server `peer`.
private func handshake(client configuration: TLSConfiguration, with peer: RawBoringSSLPeer) throws -> NIOSSLOutcome {
    try handshake(
        NIOSSLClientHandler(context: NIOSSLContext(configuration: configuration), serverHostname: nil),
        with: peer
    )
}

private func handshake(_ handler: NIOSSLHandler, with peer: RawBoringSSLPeer) throws -> NIOSSLOutcome {
    let channel = EmbeddedChannel()
    let handshakeCompleted = HandshakeCompletedHandler()
    let errors = ErrorCatcher<Error>()
    defer {
        // The raw peer never answers NIOSSL's close_notify, so let NIOSSL's shutdown time out.
        channel.close(promise: nil)
        channel.embeddedEventLoop.advanceTime(by: .hours(1))
    }
    try channel.pipeline.syncOperations.addHandlers(handler, handshakeCompleted, errors)

    try channel.connect(to: SocketAddress(unixDomainSocketPath: "/tmp/whatever")).wait()
    try interactInMemory(channel: channel, peer: peer)

    return (handshakeCompleted.handshakeSucceeded, errors.errors)
}

private func assertHandshakeSucceeded(
    _ nioSSL: NIOSSLOutcome,
    _ peer: RawBoringSSLPeer,
    sourceLocation: SourceLocation = #_sourceLocation
) {
    #expect(nioSSL.handshakeSucceeded, "NIOSSL: \(nioSSL.errors)", sourceLocation: sourceLocation)
    #expect(peer.isHandshakeComplete, "peer: \(peer.handshakeError ?? "incomplete")", sourceLocation: sourceLocation)
}

/// Asserts that `errors` is a single failed handshake whose BoringSSL errors mention `reason`.
private func assertHandshakeFailed(
    _ errors: [Error],
    with reason: String,
    sourceLocation: SourceLocation = #_sourceLocation
) {
    guard errors.count == 1, case .some(.handshakeFailed(.sslError(let errorStack))) = errors[0] as? NIOSSLError
    else {
        Issue.record("expected one handshake failure, got \(errors)", sourceLocation: sourceLocation)
        return
    }
    #expect("\(errorStack)".contains(reason), "\(errorStack)", sourceLocation: sourceLocation)
}

/// A server with an RSA certificate and a P-256 raw public key.
private func makeDualServer() -> (
    configuration: TLSConfiguration, certificate: NIOSSLCertificate, rawPublicKey: NIOSSLPublicKey
) {
    let (certificate, key) = generateSelfSignedCert()
    let rawPublicKey = makeP256Identity()
    var configuration = TLSConfiguration.makeServerConfiguration(
        certificateChain: [.certificate(certificate)],
        privateKey: .privateKey(key)
    )
    configuration.rawPublicKeyIdentity = rawPublicKey.privateKey
    return (configuration, certificate, rawPublicKey.publicKey)
}

/// A raw server with an RSA certificate that asks for a client certificate of the `accepting` types.
private func makeRawServer(
    accepting acceptedPeerCertTypes: [UInt8],
    request clientCertificateRequest: RawBoringSSLPeer.ClientCertificateRequest,
    maximumVersion: CInt = TLS1_3_VERSION
) -> (peer: RawBoringSSLPeer, certificate: NIOSSLCertificate) {
    let (certificate, key) = generateSelfSignedCert()
    let peer = RawBoringSSLPeer(
        .init(
            isServer: true,
            maximumVersion: maximumVersion,
            acceptedPeerCertTypes: acceptedPeerCertTypes,
            certificateChain: [certificate],
            privateKey: key,
            clientCertificateRequest: clientCertificateRequest
        )
    )
    return (peer, certificate)
}

/// A client that presents `rawPublicKeyIdentity` and trusts `serverCertificate`.
private func makeClientConfiguration(
    rawPublicKeyIdentity: NIOSSLPrivateKey,
    trusting serverCertificate: NIOSSLCertificate
) -> TLSConfiguration {
    var configuration = TLSConfiguration.makeClientConfiguration()
    configuration.rawPublicKeyIdentity = rawPublicKeyIdentity
    configuration.trustRoots = .certificates([serverCertificate])
    configuration.certificateVerification = .noHostnameVerification
    return configuration
}
