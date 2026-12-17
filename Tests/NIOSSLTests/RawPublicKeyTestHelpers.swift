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

/// Generates a P-256 key, as the private key to present and the public key the peer should see.
func makeP256Identity() -> (privateKey: NIOSSLPrivateKey, publicKey: NIOSSLPublicKey) {
    makeIdentity(takingOwnershipOf: generateECPrivateKey())
}

/// Generates a 2048-bit RSA key, as the private key to present and the public key the peer should see.
func makeRSAIdentity() -> (privateKey: NIOSSLPrivateKey, publicKey: NIOSSLPublicKey) {
    makeIdentity(takingOwnershipOf: generateRSAPrivateKey())
}

/// Generates keys of types that can't authenticate a TLS peer as a raw public key: X25519 can't sign, and TLS doesn't
/// use P-224.
func makeIdentitiesThatCannotAuthenticateTLS() -> [(
    name: String, privateKey: NIOSSLPrivateKey, publicKey: NIOSSLPublicKey
)] {
    let x25519 = makeIdentity(takingOwnershipOf: EVP_PKEY_generate_from_alg(EVP_pkey_x25519())!)
    let p224 = makeIdentity(takingOwnershipOf: generateECPrivateKey(curveNID: NID_secp224r1))
    return [("X25519", x25519.privateKey, x25519.publicKey), ("P-224", p224.privateKey, p224.publicKey)]
}

/// The key types that can authenticate a TLS peer as a raw public key.
enum RawPublicKeyType: String, CaseIterable, Sendable, CustomTestStringConvertible {
    case rsa = "RSA"
    case p256 = "P-256"
    case p384 = "P-384"
    case p521 = "P-521"
    case ed25519 = "Ed25519"
    case mlDSA44 = "ML-DSA-44"
    case mlDSA65 = "ML-DSA-65"
    case mlDSA87 = "ML-DSA-87"

    var testDescription: String {
        self.rawValue
    }

    /// Generates a key of this type, as the private key to present and the public key the peer should see.
    func generate() -> (privateKey: NIOSSLPrivateKey, publicKey: NIOSSLPublicKey) {
        switch self {
        case .rsa:
            return makeIdentity(takingOwnershipOf: generateRSAPrivateKey())
        case .p256:
            return makeIdentity(takingOwnershipOf: generateECPrivateKey())
        case .p384:
            return makeIdentity(takingOwnershipOf: generateECPrivateKey(curveNID: NID_secp384r1))
        case .p521:
            return makeIdentity(takingOwnershipOf: generateECPrivateKey(curveNID: NID_secp521r1))
        case .ed25519:
            return makeIdentity(takingOwnershipOf: EVP_PKEY_generate_from_alg(EVP_pkey_ed25519())!)
        case .mlDSA44:
            return makeIdentity(takingOwnershipOf: EVP_PKEY_generate_from_alg(EVP_pkey_ml_dsa_44())!)
        case .mlDSA65:
            return makeIdentity(takingOwnershipOf: EVP_PKEY_generate_from_alg(EVP_pkey_ml_dsa_65())!)
        case .mlDSA87:
            return makeIdentity(takingOwnershipOf: EVP_PKEY_generate_from_alg(EVP_pkey_ml_dsa_87())!)
        }
    }
}

private func makeIdentity(
    takingOwnershipOf pkey: OpaquePointer
) -> (privateKey: NIOSSLPrivateKey, publicKey: NIOSSLPublicKey) {
    let publicKey = try! NIOSSLPublicKey(bytes: spkiDER(of: pkey), format: .der)
    return (NIOSSLPrivateKey.fromUnsafePointer(takingOwnership: pkey), publicKey)
}

/// A NIOSSL client and server wired back to back in memory. Each pipeline ends with a
/// HandshakeCompletedHandler and an ErrorCatcher<Error>, both from TLSConfigurationTest.swift, so
/// handshake failures are recorded rather than thrown.
///
/// Unlike `InMemoryHandshake`, it exposes both handlers and closes both channels when it goes away, which breaks the
/// reference cycle between each handler and its connection.
final class InMemoryTLSPair {
    let client: EmbeddedChannel
    let server: EmbeddedChannel
    let clientHandler: NIOSSLClientHandler
    let serverHandler: NIOSSLServerHandler

    private let clientHandshake = HandshakeCompletedHandler()
    private let serverHandshake = HandshakeCompletedHandler()
    private let clientErrorCatcher = ErrorCatcher<Error>()
    private let serverErrorCatcher = ErrorCatcher<Error>()

    var clientHandshakeSucceeded: Bool { self.clientHandshake.handshakeSucceeded }
    var serverHandshakeSucceeded: Bool { self.serverHandshake.handshakeSucceeded }
    var clientErrors: [Error] { self.clientErrorCatcher.errors }
    var serverErrors: [Error] { self.serverErrorCatcher.errors }

    init(clientConfiguration: TLSConfiguration, serverConfiguration: TLSConfiguration) throws {
        self.client = EmbeddedChannel()
        self.server = EmbeddedChannel()
        self.clientHandler = try NIOSSLClientHandler(
            context: NIOSSLContext(configuration: clientConfiguration),
            serverHostname: nil
        )
        self.serverHandler = try NIOSSLServerHandler(context: NIOSSLContext(configuration: serverConfiguration))
        try self.client.pipeline.syncOperations.addHandlers(
            self.clientHandler,
            self.clientHandshake,
            self.clientErrorCatcher
        )
        try self.server.pipeline.syncOperations.addHandlers(
            self.serverHandler,
            self.serverHandshake,
            self.serverErrorCatcher
        )
    }

    deinit {
        // An open connection only closes once NIOSSL's shutdown times out, so let it.
        for channel in [self.client, self.server] {
            channel.close(promise: nil)
            channel.embeddedEventLoop.advanceTime(by: .hours(1))
        }
    }

    /// Connects the client to the server, then shuttles bytes until neither side has output.
    func handshake() throws {
        // Not `connectInMemory`, whose XCTest assertions Swift Testing doesn't see.
        let connected = self.client.connect(to: try SocketAddress(unixDomainSocketPath: "/tmp/whatever2"))
        self.server.pipeline.fireChannelActive()
        try interactInMemory(clientChannel: self.client, serverChannel: self.server)
        try connected.wait()
    }
}

/// A TLS client or server driven directly through BoringSSL, to see what NIOSSL presents.
///
/// The peer verifies nothing. Its custom verify callback accepts whatever NIOSSL presents, and BoringSSL
/// records it in the session.
final class RawBoringSSLPeer {
    enum ClientCertificateRequest {
        case none
        case optional
        case required
    }

    struct Configuration {
        var isServer: Bool
        var minimumVersion: CInt = TLS1_2_VERSION
        var maximumVersion: CInt = TLS1_3_VERSION
        /// The `TLSEXT_cert_type_*` values the peer accepts from NIOSSL, in preference order.
        var acceptedPeerCertTypes: [UInt8] = [UInt8(TLSEXT_cert_type_x509)]
        var certificateChain: [NIOSSLCertificate] = []
        var privateKey: NIOSSLPrivateKey? = nil
        /// Only used by servers.
        var clientCertificateRequest: ClientCertificateRequest = .none
    }

    private let ssl: OpaquePointer
    /// Holds the bytes from NIOSSL. Owned by `ssl`.
    private let readBIO: OpaquePointer
    /// Holds the bytes for NIOSSL. Owned by `ssl`.
    private let writeBIO: OpaquePointer

    private(set) var isHandshakeComplete = false

    /// Set once `SSL_do_handshake` fails fatally.
    private(set) var handshakeError: String? = nil

    /// The `TLSEXT_cert_type_*` value of what NIOSSL presented.
    var peerCertificateType: CInt {
        SSL_get_peer_cert_type(self.ssl)
    }

    /// The raw public key NIOSSL presented, if it presented one.
    var peerRawPublicKey: NIOSSLPublicKey? {
        guard let key = SSL_get0_peer_rpk(self.ssl) else {
            return nil
        }
        // The pointer is borrowed, and the wrapper releases a reference when it goes away.
        EVP_PKEY_up_ref(key)
        return NIOSSLPublicKey.fromInternalPointer(takingOwnership: key)
    }

    /// The `TLS1_*_VERSION` of the connection.
    var negotiatedVersion: CInt {
        SSL_version(self.ssl)
    }

    init(_ configuration: Configuration) {
        let context = SSL_CTX_new(TLS_method())!
        defer {
            // The SSL holds its own reference.
            SSL_CTX_free(context)
        }
        precondition(SSL_CTX_set_min_proto_version(context, UInt16(configuration.minimumVersion)) == 1)
        precondition(SSL_CTX_set_max_proto_version(context, UInt16(configuration.maximumVersion)) == 1)
        precondition(
            SSL_CTX_set1_accepted_peer_cert_types(
                context,
                configuration.acceptedPeerCertTypes,
                configuration.acceptedPeerCertTypes.count
            ) == 1
        )
        // BoringSSL's defaults leave out Ed25519, ECDSA P-521 and ML-DSA, so accept every algorithm that a raw public
        // key can sign with.
        let verifyAlgorithms = [
            SSL_SIGN_ECDSA_SECP256R1_SHA256, SSL_SIGN_ECDSA_SECP384R1_SHA384, SSL_SIGN_ECDSA_SECP521R1_SHA512,
            SSL_SIGN_RSA_PSS_RSAE_SHA256, SSL_SIGN_RSA_PSS_RSAE_SHA384, SSL_SIGN_RSA_PSS_RSAE_SHA512,
            SSL_SIGN_RSA_PKCS1_SHA256, SSL_SIGN_RSA_PKCS1_SHA384, SSL_SIGN_RSA_PKCS1_SHA512, SSL_SIGN_ED25519,
            SSL_SIGN_ML_DSA_44, SSL_SIGN_ML_DSA_65, SSL_SIGN_ML_DSA_87,
        ].map { UInt16($0) }
        precondition(SSL_CTX_set_verify_algorithm_prefs(context, verifyAlgorithms, verifyAlgorithms.count) == 1)

        let verifyMode: CInt
        if configuration.isServer {
            switch configuration.clientCertificateRequest {
            case .none:
                verifyMode = SSL_VERIFY_NONE
            case .optional:
                verifyMode = SSL_VERIFY_PEER
            case .required:
                verifyMode = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT
            }
        } else {
            verifyMode = SSL_VERIFY_PEER
        }
        SSL_CTX_set_custom_verify(context, verifyMode) { _, _ in ssl_verify_ok }

        if let leaf = configuration.certificateChain.first {
            precondition(leaf.withUnsafeMutableX509Pointer { SSL_CTX_use_certificate(context, $0) } == 1)
        }
        for certificate in configuration.certificateChain.dropFirst() {
            precondition(certificate.withUnsafeMutableX509Pointer { SSL_CTX_add1_chain_cert(context, $0) } == 1)
        }
        if let privateKey = configuration.privateKey {
            precondition(privateKey.withUnsafeMutableEVPPKEYPointer { SSL_CTX_use_PrivateKey(context, $0) } == 1)
        }

        self.ssl = SSL_new(context)!
        self.readBIO = BIO_new(BIO_s_mem())!
        self.writeBIO = BIO_new(BIO_s_mem())!
        SSL_set_bio(self.ssl, self.readBIO, self.writeBIO)
        if configuration.isServer {
            SSL_set_accept_state(self.ssl)
        } else {
            SSL_set_connect_state(self.ssl)
        }
    }

    deinit {
        SSL_free(self.ssl)
    }

    /// Feeds NIOSSL's bytes to the peer, drives `SSL_do_handshake` and returns the bytes for NIOSSL.
    func process(_ input: [UInt8]) -> [UInt8] {
        if !input.isEmpty {
            let written = input.withUnsafeBytes { BIO_write(self.readBIO, $0.baseAddress, CInt($0.count)) }
            precondition(Int(written) == input.count)
        }

        if !self.isHandshakeComplete && self.handshakeError == nil {
            // NIOSSL uses this thread's error queue as well, so start from an empty one.
            ERR_clear_error()
            let result = SSL_do_handshake(self.ssl)
            if result == 1 {
                self.isHandshakeComplete = true
            } else {
                let error = SSL_get_error(self.ssl, result)
                if error != SSL_ERROR_WANT_READ {
                    let errorStack = BoringSSLError.buildErrorStack().map { $0.description }
                    self.handshakeError = "SSL_get_error \(error): \(errorStack.joined(separator: "; "))"
                }
            }
        }

        let pending = BIO_pending(self.writeBIO)
        if pending == 0 {
            return []
        }
        var output = [UInt8](repeating: 0, count: pending)
        let read = output.withUnsafeMutableBytes { BIO_read(self.writeBIO, $0.baseAddress, CInt($0.count)) }
        precondition(Int(read) == pending)
        return output
    }
}

/// Shuttles bytes between `channel` and `peer` until neither side produces output.
///
/// End `channel`'s pipeline with an `ErrorCatcher<Error>`: it records handshake errors, which would
/// otherwise be thrown from here.
func interactInMemory(channel: EmbeddedChannel, peer: RawBoringSSLPeer) throws {
    var workToDo = true
    while workToDo {
        channel.embeddedEventLoop.run()

        var bytesForPeer: [UInt8] = []
        while let buffer = try channel.readOutbound(as: ByteBuffer.self) {
            bytesForPeer += buffer.readableBytesView
        }
        let bytesForChannel = peer.process(bytesForPeer)
        if !bytesForChannel.isEmpty {
            try channel.writeInbound(channel.allocator.buffer(bytes: bytesForChannel))
        }

        workToDo = !bytesForPeer.isEmpty || !bytesForChannel.isEmpty
    }
}

/// A custom private key for an RSA certificate that can only sign with RSA-PSS SHA-256.
///
/// It never signs: the tests that use it negotiate the raw public key, or never get a context.
final class RSAOnlyCustomKey: NIOSSLCustomPrivateKey, Hashable {
    let derBytes: [UInt8]

    var signatureAlgorithms: [SignatureAlgorithm] {
        [.rsaPssRsaeSha256]
    }

    init(derBytes: [UInt8]) {
        self.derBytes = derBytes
    }

    func sign(channel: Channel, algorithm: SignatureAlgorithm, data: ByteBuffer) -> EventLoopFuture<ByteBuffer> {
        fatalError("unused")
    }

    func decrypt(channel: Channel, data: ByteBuffer) -> EventLoopFuture<ByteBuffer> {
        fatalError("unused")
    }

    static func == (lhs: RSAOnlyCustomKey, rhs: RSAOnlyCustomKey) -> Bool {
        lhs.derBytes == rhs.derBytes
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(self.derBytes)
    }
}
