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

/// An external pre-shared key (PSK) for use with TLS 1.3.
///
/// TLS 1.3 external PSKs authenticate both peers using a secret that was shared out-of-band, instead of
/// certificates. NIOSSL implements these using the PSK importer interface defined in
/// [RFC 9258](https://www.rfc-editor.org/rfc/rfc9258). The identity sent on the wire is the RFC 9258
/// `ImportedIdentity`, which encodes the ``Identity/externalIdentity``, the ``Identity/context``, the
/// target protocol, and the target KDF. This means these keys only interoperate with peers that also
/// implement RFC 9258 importers: they will not interoperate with implementations that use the raw
/// RFC 8446 external PSK interface.
///
/// These keys are distinct from the TLS 1.2 PSK support provided by ``TLSConfiguration/pskClientProvider``
/// and ``TLSConfiguration/pskServerProvider``.
///
/// > Warning: An attacker who knows ``key`` can impersonate either side of the connection. Additionally,
/// > using a pre-shared key exposes ``key`` to offline brute-force attacks. ``key`` must therefore be a
/// > high-entropy secret value, such as 32 bytes from a cryptographically secure random number generator.
/// > Passwords or short PINs are not safe to use as a ``key``.
internal struct NIOTLS13PreSharedKey: Sendable {
    /// The identity of a TLS 1.3 external pre-shared key.
    ///
    /// The identity is made up of an external identity and an optional context, as defined in RFC 9258.
    /// Both peers must agree on both values for the key to be used.
    public struct Identity: Sendable, Hashable {
        /// The external identity of the pre-shared key.
        public var externalIdentity: [UInt8]

        /// The RFC 9258 context of the pre-shared key. Usually empty.
        public var context: [UInt8]

        /// Creates an identity from raw bytes.
        ///
        /// - parameters:
        ///   - externalIdentity: The external identity of the pre-shared key.
        ///   - context: The RFC 9258 context of the pre-shared key. Defaults to empty.
        public init(externalIdentity: some Sequence<UInt8>, context: some Sequence<UInt8> = []) {
            self.externalIdentity = Array(externalIdentity)
            self.context = Array(context)
        }

        /// The length of this identity once encoded as an RFC 9258 `ImportedIdentity`.
        ///
        /// That's a u16-prefixed external identity, a u16-prefixed context, a u16 target protocol, and a u16 target
        /// KDF.
        internal var encodedLength: Int {
            2 + self.externalIdentity.count + 2 + self.context.count + 2 + 2
        }
    }

    /// The hash function associated with a TLS 1.3 external pre-shared key.
    ///
    /// This is the hash function used by the RFC 9258 importer. Both peers must agree on it. It is
    /// independent of the TLS 1.3 cipher suite negotiated for the connection.
    public struct HashFunction: Sendable, Hashable, CustomStringConvertible {
        fileprivate enum Backing: Sendable, Hashable {
            case sha256
            case sha384
        }

        fileprivate var backing: Backing

        private init(_ backing: Backing) {
            self.backing = backing
        }

        /// SHA-256. This is the RFC 9258 default.
        public static let sha256 = HashFunction(.sha256)

        /// SHA-384.
        public static let sha384 = HashFunction(.sha384)

        public var description: String {
            switch self.backing {
            case .sha256: return "sha256"
            case .sha384: return "sha384"
            }
        }
    }

    /// The identity of this pre-shared key.
    public let identity: Identity

    /// The secret key material.
    public let key: NIOSSLSecureBytes

    /// The hash function associated with this pre-shared key.
    public let hashFunction: HashFunction

    /// The maximum length of an encoded RFC 9258 `ImportedIdentity`.
    private static let maximumEncodedIdentityLength = Int(UInt16.max)

    /// Creates a TLS 1.3 external pre-shared key.
    ///
    /// - parameters:
    ///   - identity: The identity of the pre-shared key.
    ///   - key: The secret key material. Must be a high-entropy secret value.
    ///   - hashFunction: The hash function associated with the key. Defaults to ``HashFunction/sha256``.
    /// - throws: ``NIOSSLExtraError/invalidTLS13PreSharedKey`` if the external identity or key are empty, or if the
    ///     identity is too long to be encoded.
    public init(identity: Identity, key: NIOSSLSecureBytes, hashFunction: HashFunction = .sha256) throws {
        guard !identity.externalIdentity.isEmpty else {
            throw NIOSSLExtraError.invalidTLS13PreSharedKey(reason: "the external identity must not be empty")
        }
        guard !key.isEmpty else {
            throw NIOSSLExtraError.invalidTLS13PreSharedKey(reason: "the key must not be empty")
        }
        // The encoded identity is sent inside a u16-prefixed PskIdentity, so it must fit in one.
        guard identity.encodedLength <= Self.maximumEncodedIdentityLength else {
            throw NIOSSLExtraError.invalidTLS13PreSharedKey(
                reason: "the encoded identity is \(identity.encodedLength) bytes, more than the limit of "
                    + "\(Self.maximumEncodedIdentityLength)"
            )
        }

        self.identity = identity
        self.key = key
        self.hashFunction = hashFunction
    }
}

extension NIOTLS13PreSharedKey: Hashable {
    /// Compares two pre-shared keys. The ``key`` is compared in constant time.
    public static func == (lhs: NIOTLS13PreSharedKey, rhs: NIOTLS13PreSharedKey) -> Bool {
        // We can't make the optimizer evaluate every comparison: they have no side effects, so it may skip any whose
        // result isn't needed. So we only let it skip work based on values that aren't secret. The identity and hash
        // function are public, so we return early if they differ. The key is secret, so we compare it last, in
        // constant time, and nothing in this function depends on the result.
        guard lhs.identity == rhs.identity, lhs.hashFunction == rhs.hashFunction else {
            return false
        }
        return lhs.key == rhs.key
    }

    public func hash(into hasher: inout Hasher) {
        // We deliberately do not hash the key material.
        hasher.combine(self.identity)
        hasher.combine(self.hashFunction)
    }
}

extension NIOTLS13PreSharedKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "NIOTLS13PreSharedKey(identity: \(self.identity), key: <redacted>, hashFunction: \(self.hashFunction))"
    }

    public var debugDescription: String {
        self.description
    }

    public var customMirror: Mirror {
        Mirror(
            self,
            children: ["identity": self.identity, "key": "<redacted>", "hashFunction": self.hashFunction],
            displayStyle: .struct
        )
    }
}

/// Which kinds of TLS 1.3 handshake a peer configured with pre-shared keys accepts.
///
/// TLS 1.3 has two kinds of handshake. In a pre-shared key handshake, the key authenticates both peers, and neither
/// sends a certificate. In a certificate handshake, the server authenticates with its certificate, and the client also
/// authenticates with one if the server requires it (mutual TLS). This policy controls which kinds are accepted. It
/// means the same for clients and servers.
///
/// Certificate settings, such as ``TLSConfiguration/certificateVerification``, only apply to certificate handshakes.
/// In particular, a server that requires client certificates doesn't request one in a pre-shared key handshake.
internal struct NIOTLS13PreSharedKeyPolicy: Sendable, Hashable, CustomStringConvertible {
    fileprivate enum Backing: Sendable, Hashable {
        case preSharedKeyOnly
        case preSharedKeyOrCertificate
    }

    fileprivate var backing: Backing

    private init(_ backing: Backing) {
        self.backing = backing
    }

    /// Only pre-shared key handshakes are accepted.
    ///
    /// Certificate handshakes fail, whatever the certificate settings are. Clients reject servers that don't select
    /// one of their pre-shared keys. Servers reject clients that don't offer a pre-shared key they accept, so they must
    /// not have a certificate, and must not verify client certificates.
    ///
    /// This is the default.
    public static let preSharedKeyOnly = NIOTLS13PreSharedKeyPolicy(.preSharedKeyOnly)

    /// Pre-shared key handshakes are preferred, but certificate handshakes are also accepted.
    ///
    /// When the peers don't agree on a pre-shared key, they perform a certificate handshake instead. Servers must have
    /// a certificate for this, and clients validate it according to ``TLSConfiguration/certificateVerification``,
    /// which must not be ``CertificateVerification/none``.
    public static let preSharedKeyOrCertificate = NIOTLS13PreSharedKeyPolicy(.preSharedKeyOrCertificate)

    public var description: String {
        switch self.backing {
        case .preSharedKeyOnly: return "preSharedKeyOnly"
        case .preSharedKeyOrCertificate: return "preSharedKeyOrCertificate"
        }
    }

    internal var allowsCertificates: Bool {
        self.backing == .preSharedKeyOrCertificate
    }
}

/// The information passed to a ``NIOTLS13PreSharedKeyClientCallback``.
internal struct NIOTLS13PreSharedKeyClientContext: Sendable, Hashable {
    /// The hostname of the server, as passed to ``NIOSSLClientHandler``, if any.
    ///
    /// This is the name the client sends in the Server Name Indication (SNI) extension.
    public var serverHostname: String?

    /// Creates a ``NIOTLS13PreSharedKeyClientContext``.
    public init(serverHostname: String?) {
        self.serverHostname = serverHostname
    }
}

/// The result of a ``NIOTLS13PreSharedKeyClientCallback``.
internal struct NIOTLS13PreSharedKeyClientResponse: Sendable, Hashable {
    /// The pre-shared keys to offer to the server, in order of preference.
    public var preSharedKeys: [NIOTLS13PreSharedKey]

    /// Creates a ``NIOTLS13PreSharedKeyClientResponse``.
    public init(preSharedKeys: [NIOTLS13PreSharedKey]) {
        self.preSharedKeys = preSharedKeys
    }
}

/// A callback used by clients to choose the TLS 1.3 external pre-shared keys to offer to a server.
///
/// The callback is invoked on the connection's event loop once per connection, before the ClientHello is sent. It must
/// complete the promise with a ``NIOTLS13PreSharedKeyClientResponse`` holding the pre-shared keys to offer, in order of
/// preference. The promise may be completed asynchronously. The identities of the keys are sent in the clear, so only
/// offer keys meant for this server.
///
/// Please be cautious with calling out from this callback. It is invoked on the event loop, while the
/// ``NIOSSLClientHandler`` is starting the handshake, so it must not block or wait. To perform a slow lookup, leave
/// the event loop and complete the promise when the lookup finishes. The callback must also take care to ensure that
/// it does not cause any `ChannelHandler` to recursively call back into the ``NIOSSLHandler`` that triggered it, for
/// example by closing the channel, as making re-entrant calls into BoringSSL is not supported by SwiftNIO and leads to
/// undefined behaviour. It is acceptable to leave the event loop context and then call into the ``NIOSSLHandler``, as
/// this will not be re-entrant.
///
/// Identities must be unique. If the response holds no keys, clients using
/// ``NIOTLS13PreSharedKeyPolicy/preSharedKeyOnly`` fail the connection without sending a ClientHello, while clients
/// using ``NIOTLS13PreSharedKeyPolicy/preSharedKeyOrCertificate`` perform a certificate handshake.
///
/// If the promise is failed, the connection fails without sending a ClientHello, and the error is fired through the
/// channel pipeline.
internal typealias NIOTLS13PreSharedKeyClientCallback =
    @Sendable (NIOTLS13PreSharedKeyClientContext, EventLoopPromise<NIOTLS13PreSharedKeyClientResponse>) -> Void

/// The information passed to a ``NIOTLS13PreSharedKeyServerCallback``.
internal struct NIOTLS13PreSharedKeyServerContext: Sendable, Hashable {
    /// The pre-shared key identities offered by the client, de-duplicated, in the client's preference order.
    ///
    /// These values are entirely controlled by the client and are not authenticated until the handshake completes.
    public var offeredIdentities: [NIOTLS13PreSharedKey.Identity]

    /// The hostname from the Server Name Indication (SNI) extension, if any.
    ///
    /// This value is entirely controlled by the client and is not authenticated by the pre-shared key.
    public var serverHostname: String?

    /// Creates a ``NIOTLS13PreSharedKeyServerContext``.
    public init(offeredIdentities: [NIOTLS13PreSharedKey.Identity], serverHostname: String?) {
        self.offeredIdentities = offeredIdentities
        self.serverHostname = serverHostname
    }
}

/// The result of a ``NIOTLS13PreSharedKeyServerCallback``.
internal struct NIOTLS13PreSharedKeyServerResponse: Sendable, Hashable {
    /// The pre-shared keys the server is willing to use for the connection, in order of preference.
    public var preSharedKeys: [NIOTLS13PreSharedKey]

    /// Creates a ``NIOTLS13PreSharedKeyServerResponse``.
    public init(preSharedKeys: [NIOTLS13PreSharedKey]) {
        self.preSharedKeys = preSharedKeys
    }
}

/// A callback used by servers to look up TLS 1.3 external pre-shared keys.
///
/// The callback is invoked on the connection's event loop at most once per handshake, and only when the
/// client offers TLS 1.3 and at least one TLS 1.3 external pre-shared key identity. It receives the offered
/// identities, and must complete the promise with a ``NIOTLS13PreSharedKeyServerResponse`` holding the pre-shared keys
/// the server is willing to use for this connection. The promise may be completed asynchronously.
///
/// Please be cautious with calling out from this callback. It is invoked on the event loop, from within the
/// TLS handshake, so it must not block or wait. To perform a slow lookup, leave the event loop and complete the
/// promise when the lookup finishes. The callback must also take care to ensure that it does not cause any
/// `ChannelHandler` to recursively call back into the ``NIOSSLHandler`` that triggered it, for example by closing
/// the channel, as making re-entrant calls into BoringSSL is not supported by SwiftNIO and leads to undefined
/// behaviour. It is acceptable to leave the event loop context and then call into the ``NIOSSLHandler``, as this
/// will not be re-entrant.
///
/// Identities must be unique. If the response holds multiple keys that match offered identities, the first of them is
/// used. Keys that do not match any offered identity are ignored. If no returned keys match, servers using
/// ``NIOTLS13PreSharedKeyPolicy/preSharedKeyOnly`` fail the handshake, while servers using
/// ``NIOTLS13PreSharedKeyPolicy/preSharedKeyOrCertificate`` perform a certificate handshake.
///
/// If the promise is failed, the handshake fails and the error is fired through the channel pipeline.
internal typealias NIOTLS13PreSharedKeyServerCallback =
    @Sendable (NIOTLS13PreSharedKeyServerContext, EventLoopPromise<NIOTLS13PreSharedKeyServerResponse>) -> Void

// MARK: - BoringSSL credential management

/// Owns a BoringSSL `SSL_CREDENTIAL` representing a TLS 1.3 external pre-shared key.
///
/// The credential pointer never escapes this object. It is only used inside ``withUnsafeCredential(_:)``,
/// which keeps this object (and therefore the credential) alive for as long as the pointer is in use.
internal final class TLS13PreSharedKeyCredential {
    private let credential: OpaquePointer

    /// The identity of the pre-shared key this credential represents.
    internal let identity: NIOTLS13PreSharedKey.Identity

    internal init(_ preSharedKey: NIOTLS13PreSharedKey) throws {
        let md: OpaquePointer?
        switch preSharedKey.hashFunction.backing {
        case .sha256:
            md = EVP_sha256()
        case .sha384:
            md = EVP_sha384()
        }

        ERR_clear_error()
        let credential = preSharedKey.key.withUnsafeBytes { key in
            preSharedKey.identity.externalIdentity.withUnsafeBufferPointer { identity in
                preSharedKey.identity.context.withUnsafeBufferPointer { context in
                    SSL_CREDENTIAL_new_pre_shared_key(
                        // The key storage is bound to UInt8.
                        key.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        key.count,
                        identity.baseAddress,
                        identity.count,
                        md,
                        context.baseAddress,
                        context.count
                    )
                }
            }
        }

        guard let credential else {
            throw BoringSSLError.unknownError(BoringSSLError.buildErrorStack())
        }

        self.credential = credential
        self.identity = preSharedKey.identity
    }

    deinit {
        SSL_CREDENTIAL_free(self.credential)
    }

    /// Calls `body` with the credential pointer, keeping this object alive until `body` returns.
    ///
    /// The pointer must not escape `body`.
    private func withUnsafeCredential<Result>(_ body: (OpaquePointer) throws -> Result) rethrows -> Result {
        try withExtendedLifetime(self) {
            try body(self.credential)
        }
    }

    /// Adds this credential to the credential list of an `SSL`.
    ///
    /// BoringSSL takes its own reference to the credential.
    internal func add(toConnection ssl: OpaquePointer) throws {
        try self.withUnsafeCredential { credential in
            ERR_clear_error()
            guard SSL_add1_credential(ssl, credential) == 1 else {
                throw BoringSSLError.unknownError(BoringSSLError.buildErrorStack())
            }
        }
    }

    /// Whether this is the credential BoringSSL selected for the handshake.
    ///
    /// This compares by identity: as this object holds a reference to the credential, the address cannot be
    /// reused while this object is alive.
    internal func isSelected(_ selected: borrowing SelectedCredential) -> Bool {
        let selectedCredential = selected.credential
        return self.withUnsafeCredential { credential in
            credential == selectedCredential
        }
    }
}

/// The credential BoringSSL selected for a handshake, if any, borrowed from the connection.
///
/// BoringSSL owns the selected credential, and only keeps track of it until the handshake completes. This type borrows
/// it from the `SSL_CB_HANDSHAKE_DONE` info callback. It is non-copyable, it never exposes the pointer, and it can only
/// be compared with a ``TLS13PreSharedKeyCredential``.
internal struct SelectedCredential: ~Copyable {
    fileprivate let credential: OpaquePointer?

    /// Borrows the selected credential. It is not retained, so it must outlive this value.
    init(borrowing credential: OpaquePointer?) {
        self.credential = credential
    }
}
