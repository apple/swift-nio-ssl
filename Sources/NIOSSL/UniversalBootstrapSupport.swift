//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2020-2021 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import NIOCore

/// A wrapper around the custom verification callback types (``NIOSSLCustomVerificationCallback`` and ``NIOSSLCustomVerificationCallbackWithMetadata``)
enum CustomCallback: Sendable {
    case callback(@Sendable ([NIOSSLCertificate], EventLoopPromise<NIOSSLVerificationResult>) -> Void)

    case callbackWithMetadata(
        @Sendable ([NIOSSLCertificate], EventLoopPromise<NIOSSLVerificationResultWithMetadata>) -> Void
    )

    var manager: CustomVerifyManager {
        switch self {
        /// See ``NIOSSLCustomVerificationCallback`` for more documentation
        case .callback(let callback):
            CustomVerifyManager(callback: callback)
        /// See ``NIOSSLCustomVerificationCallbackWithMetadata`` for more documentation
        case .callbackWithMetadata(let callbackWithMetadata):
            CustomVerifyManager(callback: callbackWithMetadata)
        }
    }
}

/// A TLS provider that bootstraps TLS connections with a client TCP bootstrap.
///
/// Pass an instance of ``NIOSSLClientTLSProvider`` to `NIOClientTCPBootstrap` to configure TLS
/// using a ``NIOSSLContext``.
///
/// Example:
///
/// ```swift
/// // TLS setup.
/// let configuration = TLSConfiguration.makeClientConfiguration()
/// let sslContext = try NIOSSLContext(configuration: configuration)
///
/// // Create the universal bootstrap with `NIOSSLClientTLSProvider`.
/// let tlsProvider = try NIOSSLClientTLSProvider<ClientBootstrap>(context: sslContext, serverHostname: "example.com")
/// let bootstrap = NIOClientTCPBootstrap(ClientBootstrap(group: group), tls: tlsProvider)
///
/// // Bootstrap a connection using the universal bootstrap.
/// let connection = try bootstrap.enableTLS()
///                      .connect(host: "example.com", port: 443)
///                      .wait()
/// ```
public struct NIOSSLClientTLSProvider<Bootstrap: NIOClientTCPBootstrapProtocol>: NIOClientTLSProvider {
    public typealias Bootstrap = Bootstrap

    let context: NIOSSLContext
    let serverHostname: String?
    let customVerificationCallback: CustomCallback?
    /// See ``_NIOAdditionalPeerCertificateVerificationCallback`` for more documentation
    let additionalPeerCertificateVerificationCallback:
        (@Sendable (NIOSSLCertificate, Channel) -> EventLoopFuture<Void>)?

    internal init(
        context: NIOSSLContext,
        serverHostname: String?,
        customVerificationCallback: CustomCallback? = nil,
        additionalPeerCertificateVerificationCallback: (
            @Sendable (NIOSSLCertificate, Channel) -> EventLoopFuture<Void>
        )? = nil
    ) throws {
        // enableTLS(_:) creates NIOSSLClientHandlers with try!, so we must reject anything that would make that throw.
        try NIOSSLClientHandler.validateBeforeCreatingConnection(context: context, serverHostname: serverHostname)
        self.context = context
        self.serverHostname = serverHostname
        self.customVerificationCallback = customVerificationCallback
        self.additionalPeerCertificateVerificationCallback = additionalPeerCertificateVerificationCallback
    }

    /// Creates a TLS provider with an optional custom certificate verification callback.
    ///
    /// - Parameters:
    ///   - context: The ``NIOSSLContext`` to use with the connection.
    ///   - serverHostname: The hostname of the server to connect to, if known. Used in the SNI
    ///     extension and to validate the server certificate.
    ///   - customVerificationCallback: A callback that overrides NIOSSL's default verification
    ///     logic. See ``NIOSSLCustomVerificationCallback`` for details. NIOSSL passes the peer's
    ///     raw, unprocessed certificates to this callback. NIOSSL doesn't call this callback if the
    ///     ``TLSConfiguration`` used to create `context` sets
    ///     ``TLSConfiguration/certificateVerification`` to ``CertificateVerification/none``.
    @preconcurrency
    public init(
        context: NIOSSLContext,
        serverHostname: String?,
        customVerificationCallback: (
            @Sendable ([NIOSSLCertificate], EventLoopPromise<NIOSSLVerificationResult>) -> Void
        )? = nil
    ) throws {
        try self.init(
            context: context,
            serverHostname: serverHostname,
            customVerificationCallback: customVerificationCallback.map { .callback($0) },
            additionalPeerCertificateVerificationCallback: nil
        )
    }

    /// Creates a TLS provider with a custom verification callback that returns validated chain metadata.
    ///
    /// - Parameters:
    ///   - context: The ``NIOSSLContext`` to use with the connection.
    ///   - serverHostname: The hostname of the server to connect to, if known. Used in the SNI
    ///     extension and to validate the server certificate.
    ///   - customVerificationCallbackWithMetadata: A callback that overrides NIOSSL's default
    ///     verification logic. When validation succeeds, return the peer's validated certificate
    ///     chain so callers can access it through ``NIOSSLHandler/peerValidatedCertificateChain``.
    ///     NIOSSL doesn't call this callback if the ``TLSConfiguration`` used to create `context`
    ///     sets ``TLSConfiguration/certificateVerification`` to ``CertificateVerification/none``.
    ///
    ///     NIOSSL passes the peer's raw, unprocessed certificates to this callback, so derive a
    ///     validated chain *within* the callback (fetching any needed intermediate certificates).
    ///     The validated chain you return **must** form a verified path to a trusted root; don't
    ///     assume the peer's presented certificates are valid.
    public init(
        context: NIOSSLContext,
        serverHostname: String?,
        customVerificationCallbackWithMetadata:
            @escaping (
                @Sendable ([NIOSSLCertificate], EventLoopPromise<NIOSSLVerificationResultWithMetadata>) -> Void
            )
    ) throws {
        try self.init(
            context: context,
            serverHostname: serverHostname,
            customVerificationCallback: .callbackWithMetadata(customVerificationCallbackWithMetadata),
            additionalPeerCertificateVerificationCallback: nil
        )
    }

    /// Enables TLS on the specified bootstrap.
    ///
    /// You don't typically call this method directly; `NIOClientTCPBootstrap` calls it.
    public func enableTLS(_ bootstrap: Bootstrap) -> Bootstrap {
        // NIOSSLClientHandler.init only throws because of `malloc` error, invalid SNI hostnames, and contexts with
        // server-side TLS 1.3 pre-shared key settings. We want to crash on malloc error, and we pre-checked the
        // others in `init`, so they should be impossible here.
        bootstrap.protocolHandlers {
            [context, serverHostname, customVerificationCallback, additionalPeerCertificateVerificationCallback] in
            [
                try! NIOSSLClientHandler(
                    context: context,
                    serverHostname: serverHostname,
                    optionalCustomVerificationCallbackManager: customVerificationCallback?.manager,
                    optionalAdditionalPeerCertificateVerificationCallback: additionalPeerCertificateVerificationCallback
                )
            ]
        }
    }
}

extension NIOSSLClientTLSProvider: Sendable where Bootstrap: Sendable {}
