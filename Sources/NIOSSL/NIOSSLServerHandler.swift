//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2017-2021 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import NIOCore

/// A channel handler that wraps a server channel in TLS using SwiftNIO SSL.
///
/// Use this handler for channels acting as the server in a TLS connection. For client connections,
/// use ``NIOSSLClientHandler``.
public final class NIOSSLServerHandler: NIOSSLHandler {
    /// Creates a server TLS handler with the specified SSL context.
    ///
    /// - Parameters:
    ///   - context: The ``NIOSSLContext`` to use on this connection.
    public convenience init(context: NIOSSLContext) {
        self.init(
            context: context,
            optionalCustomVerificationCallbackManager: nil,
            optionalAdditionalPeerCertificateVerificationCallback: nil
        )
    }

    @available(*, deprecated, renamed: "init(context:customVerificationCallback:)")
    public init(context: NIOSSLContext, verificationCallback: NIOSSLVerificationCallback? = nil) throws {
        guard let connection = context.createConnection() else {
            fatalError("Failed to create new connection in NIOSSLContext")
        }

        connection.setAcceptState()

        if let verificationCallback = verificationCallback {
            connection.setVerificationCallback(verificationCallback)
        }

        super.init(
            connection: connection,
            shutdownTimeout: context.configuration.shutdownTimeout,
            additionalPeerCertificateVerificationCallback: nil,
            maxWriteSize: NIOSSLHandler.defaultMaxWriteSize,
            configuration: .init()
        )
    }

    /// Creates a server TLS handler with a custom certificate verification callback.
    ///
    /// - Parameters:
    ///   - context: The ``NIOSSLContext`` to use on this connection.
    ///   - customVerificationCallback: A callback that overrides NIOSSL's default verification
    ///     logic. NIOSSL passes the peer's raw, unprocessed certificates to this callback. NIOSSL
    ///     doesn't call this callback if the ``TLSConfiguration`` used to create `context` sets
    ///     ``TLSConfiguration/certificateVerification`` to ``CertificateVerification/none``.
    ///
    /// > Note: Use ``init(context:customVerificationCallbackWithMetadata:)`` to return the peer's
    /// > *validated* certificate chain so you can inspect it later on the handler.
    public convenience init(
        context: NIOSSLContext,
        customVerificationCallback: @escaping NIOSSLCustomVerificationCallback
    ) {
        self.init(
            context: context,
            optionalCustomVerificationCallbackManager: CustomVerifyManager(callback: customVerificationCallback),
            optionalAdditionalPeerCertificateVerificationCallback: nil
        )
    }

    /// Creates a server TLS handler with a custom verification callback that returns validated chain metadata.
    ///
    /// - Parameters:
    ///   - context: The ``NIOSSLContext`` to use on this connection.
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
    public convenience init(
        context: NIOSSLContext,
        customVerificationCallbackWithMetadata: @escaping NIOSSLCustomVerificationCallbackWithMetadata
    ) {
        self.init(
            context: context,
            optionalCustomVerificationCallbackManager: CustomVerifyManager(
                callback: customVerificationCallbackWithMetadata
            ),
            optionalAdditionalPeerCertificateVerificationCallback: nil
        )
    }

    /// Creates a server TLS handler with handler configuration and an optional custom verification callback.
    ///
    /// - Parameters:
    ///   - context: The ``NIOSSLContext`` to use on this connection.
    ///   - customVerificationCallback: A callback that overrides NIOSSL's default verification
    ///     logic. NIOSSL passes the peer's raw, unprocessed certificates to this callback. NIOSSL
    ///     doesn't call this callback if the ``TLSConfiguration`` used to create `context` sets
    ///     ``TLSConfiguration/certificateVerification`` to ``CertificateVerification/none``.
    ///   - configuration: Configuration for this handler.
    ///
    /// > Note: Use ``init(context:configuration:customVerificationCallbackWithMetadata:)`` to return
    /// > the peer's *validated* certificate chain so you can inspect it later on the handler.
    public convenience init(
        context: NIOSSLContext,
        customVerificationCallback: NIOSSLCustomVerificationCallback? = nil,
        configuration: Configuration
    ) {
        self.init(
            context: context,
            optionalCustomVerificationCallbackManager: customVerificationCallback.map(CustomVerifyManager.init),
            optionalAdditionalPeerCertificateVerificationCallback: nil,
            configuration: configuration
        )
    }

    /// Creates a server TLS handler with handler configuration and a custom verification callback returning metadata.
    ///
    /// - Parameters:
    ///   - context: The ``NIOSSLContext`` to use on this connection.
    ///   - configuration: Configuration for this handler.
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
    public convenience init(
        context: NIOSSLContext,
        configuration: Configuration,
        customVerificationCallbackWithMetadata: @escaping NIOSSLCustomVerificationCallbackWithMetadata
    ) {
        self.init(
            context: context,
            optionalCustomVerificationCallbackManager: CustomVerifyManager(
                callback: customVerificationCallbackWithMetadata
            ),
            optionalAdditionalPeerCertificateVerificationCallback: nil,
            configuration: configuration
        )
    }

    /// Creates a server TLS handler with an additional peer certificate verification callback.
    ///
    /// > Warning: This underscored API isn't stable and can change without notice.
    public static func _makeSSLServerHandler(
        context: NIOSSLContext,
        additionalPeerCertificateVerificationCallback: @escaping _NIOAdditionalPeerCertificateVerificationCallback
    ) -> Self {
        .init(
            context: context,
            optionalCustomVerificationCallbackManager: nil,
            optionalAdditionalPeerCertificateVerificationCallback: additionalPeerCertificateVerificationCallback
        )
    }

    /// This exists to handle the explosion of initializers I got when I deprecated the first one.
    private init(
        context: NIOSSLContext,
        optionalCustomVerificationCallbackManager: CustomVerifyManager?,
        optionalAdditionalPeerCertificateVerificationCallback: _NIOAdditionalPeerCertificateVerificationCallback?,
        configuration: Configuration = .init()
    ) {
        guard let connection = context.createConnection() else {
            fatalError("Failed to create new connection in NIOSSLContext")
        }

        connection.setAcceptState()

        if let customVerificationCallbackManager = optionalCustomVerificationCallbackManager {
            connection.setCustomVerificationCallback(customVerificationCallbackManager)
        }

        super.init(
            connection: connection,
            shutdownTimeout: context.configuration.shutdownTimeout,
            additionalPeerCertificateVerificationCallback: optionalAdditionalPeerCertificateVerificationCallback,
            maxWriteSize: NIOSSLHandler.defaultMaxWriteSize,
            configuration: configuration
        )
    }
}
