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

#if canImport(Darwin)
import Darwin.C
#elseif canImport(Musl)
import Musl
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Android)
import Android
#else
#error("unsupported os")
#endif

extension String {
    private func isIPAddress() -> Bool {
        // We need some scratch space to let inet_pton write into.
        var ipv4Addr = in_addr()
        var ipv6Addr = in6_addr()

        return self.withCString { ptr in
            inet_pton(AF_INET, ptr, &ipv4Addr) == 1 || inet_pton(AF_INET6, ptr, &ipv6Addr) == 1
        }
    }

    func validateSNIServerName() throws {
        guard !self.isIPAddress() else {
            throw NIOSSLExtraError.cannotUseIPAddressInSNI(ipAddress: self)
        }

        // no 0 bytes
        guard !self.utf8.contains(0) else {
            throw NIOSSLExtraError.invalidSNIHostname
        }

        guard (1...255).contains(self.utf8.count) else {
            throw NIOSSLExtraError.invalidSNIHostname
        }
    }
}

/// A channel handler that wraps a client channel in TLS using SwiftNIO SSL.
///
/// Use this handler for channels acting as the client in a TLS connection. For server connections,
/// use ``NIOSSLServerHandler``.
public final class NIOSSLClientHandler: NIOSSLHandler {
    /// Creates a client TLS handler with the specified SSL context and server hostname.
    ///
    /// - Parameters:
    ///   - context: The ``NIOSSLContext`` to use on this connection.
    ///   - serverHostname: The hostname of the server to connect to, if known. Used in the SNI
    ///     extension and to validate the server certificate.
    public convenience init(context: NIOSSLContext, serverHostname: String?) throws {
        try self.init(
            context: context,
            serverHostname: serverHostname,
            optionalCustomVerificationCallbackManager: nil,
            optionalAdditionalPeerCertificateVerificationCallback: nil
        )
    }

    @available(*, deprecated, renamed: "init(context:serverHostname:customVerificationCallback:)")
    public init(
        context: NIOSSLContext,
        serverHostname: String?,
        verificationCallback: NIOSSLVerificationCallback? = nil
    ) throws {
        try NIOSSLClientHandler.validateBeforeCreatingConnection(context: context, serverHostname: serverHostname)

        guard let connection = context.createConnection() else {
            fatalError("Failed to create new connection in NIOSSLContext")
        }

        connection.setConnectState()
        if let serverHostname = serverHostname {
            // IP addresses must not be provided in the SNI extension, so filter them.
            do {
                try connection.setServerName(name: serverHostname)
            } catch {
                preconditionFailure(
                    "Bug in NIOSSL (please report): \(Array(serverHostname.utf8)) passed NIOSSL's hostname test but failed in BoringSSL."
                )
            }
        }

        if let verificationCallback = verificationCallback {
            connection.setVerificationCallback(verificationCallback)
        }

        super.init(
            connection: connection,
            shutdownTimeout: context.configuration.shutdownTimeout,
            additionalPeerCertificateVerificationCallback: nil,
            maxWriteSize: NIOSSLHandler.defaultMaxWriteSize,
            configuration: Configuration()
        )
    }

    /// Creates a client TLS handler with a custom certificate verification callback.
    ///
    /// - Parameters:
    ///   - context: The ``NIOSSLContext`` to use on this connection.
    ///   - serverHostname: The hostname of the server to connect to, if known. Used in the SNI
    ///     extension and to validate the server certificate.
    ///   - customVerificationCallback: A callback that overrides NIOSSL's default verification
    ///     logic. NIOSSL passes the peer's raw, unprocessed certificates to this callback. NIOSSL
    ///     doesn't call this callback if the ``TLSConfiguration`` used to create `context` sets
    ///     ``TLSConfiguration/certificateVerification`` to ``CertificateVerification/none``.
    ///
    /// > Note: Use ``init(context:serverHostname:customVerificationCallbackWithMetadata:)`` to
    /// > return the peer's *validated* certificate chain so you can inspect it later on the handler.
    public convenience init(
        context: NIOSSLContext,
        serverHostname: String?,
        customVerificationCallback: @escaping NIOSSLCustomVerificationCallback
    ) throws {
        try self.init(
            context: context,
            serverHostname: serverHostname,
            optionalCustomVerificationCallbackManager: CustomVerifyManager(callback: customVerificationCallback),
            optionalAdditionalPeerCertificateVerificationCallback: nil
        )
    }

    /// Creates a client TLS handler with a custom verification callback that returns validated chain metadata.
    ///
    /// - Parameters:
    ///   - context: The ``NIOSSLContext`` to use on this connection.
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
    public convenience init(
        context: NIOSSLContext,
        serverHostname: String?,
        customVerificationCallbackWithMetadata: @escaping NIOSSLCustomVerificationCallbackWithMetadata
    ) throws {
        try self.init(
            context: context,
            serverHostname: serverHostname,
            optionalCustomVerificationCallbackManager: CustomVerifyManager(
                callback: customVerificationCallbackWithMetadata
            ),
            optionalAdditionalPeerCertificateVerificationCallback: nil
        )
    }

    /// Creates a client TLS handler with handler configuration and an optional custom verification callback.
    ///
    /// - Parameters:
    ///   - context: The ``NIOSSLContext`` to use on this connection.
    ///   - serverHostname: The hostname of the server to connect to, if known. Used in the SNI
    ///     extension and to validate the server certificate.
    ///   - customVerificationCallback: A callback that overrides NIOSSL's default verification
    ///     logic. NIOSSL passes the peer's raw, unprocessed certificates to this callback. NIOSSL
    ///     doesn't call this callback if the ``TLSConfiguration`` used to create `context` sets
    ///     ``TLSConfiguration/certificateVerification`` to ``CertificateVerification/none``.
    ///   - configuration: Configuration for this handler.
    ///
    /// > Note: Use ``init(context:serverHostname:configuration:customVerificationCallbackWithMetadata:)``
    /// > to return the peer's *validated* certificate chain so you can inspect it later on the handler.
    public convenience init(
        context: NIOSSLContext,
        serverHostname: String?,
        customVerificationCallback: NIOSSLCustomVerificationCallback? = nil,
        configuration: Configuration
    ) throws {
        try self.init(
            context: context,
            serverHostname: serverHostname,
            optionalCustomVerificationCallbackManager: customVerificationCallback.map(CustomVerifyManager.init),
            optionalAdditionalPeerCertificateVerificationCallback: nil,
            configuration: configuration
        )
    }

    /// Creates a client TLS handler with handler configuration and a custom verification callback returning metadata.
    ///
    /// - Parameters:
    ///   - context: The ``NIOSSLContext`` to use on this connection.
    ///   - serverHostname: The hostname of the server to connect to, if known. Used in the SNI
    ///     extension and to validate the server certificate.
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
        serverHostname: String?,
        configuration: Configuration,
        customVerificationCallbackWithMetadata: @escaping NIOSSLCustomVerificationCallbackWithMetadata
    ) throws {
        try self.init(
            context: context,
            serverHostname: serverHostname,
            optionalCustomVerificationCallbackManager: CustomVerifyManager(
                callback: customVerificationCallbackWithMetadata
            ),
            optionalAdditionalPeerCertificateVerificationCallback: nil,
            configuration: configuration
        )
    }

    /// Creates a client TLS handler with an additional peer certificate verification callback.
    ///
    /// > Warning: This underscored API isn't stable and can change without notice.
    public static func _makeSSLClientHandler(
        context: NIOSSLContext,
        serverHostname: String?,
        additionalPeerCertificateVerificationCallback: @escaping _NIOAdditionalPeerCertificateVerificationCallback
    ) throws -> Self {
        try .init(
            context: context,
            serverHostname: serverHostname,
            optionalCustomVerificationCallbackManager: nil,
            optionalAdditionalPeerCertificateVerificationCallback: additionalPeerCertificateVerificationCallback
        )
    }

    // This exists to handle the explosion of initializers we got when I tried to deprecate the first one. At least they all pass through one path now.
    internal init(
        context: NIOSSLContext,
        serverHostname: String?,
        optionalCustomVerificationCallbackManager: CustomVerifyManager?,
        optionalAdditionalPeerCertificateVerificationCallback: _NIOAdditionalPeerCertificateVerificationCallback?,
        maxWriteSize: Int = defaultMaxWriteSize,
        configuration: Configuration = .init()
    ) throws {
        try NIOSSLClientHandler.validateBeforeCreatingConnection(context: context, serverHostname: serverHostname)

        guard let connection = context.createConnection() else {
            fatalError("Failed to create new connection in NIOSSLContext")
        }

        connection.setConnectState()
        if let serverHostname = serverHostname {
            // IP addresses must not be provided in the SNI extension, so filter them.
            do {
                try connection.setServerName(name: serverHostname)
            } catch {
                preconditionFailure(
                    "Bug in NIOSSL (please report): \(Array(serverHostname.utf8)) passed NIOSSL's hostname test but failed in BoringSSL."
                )
            }
        }

        if let verificationCallbackManager = optionalCustomVerificationCallbackManager {
            connection.setCustomVerificationCallback(verificationCallbackManager)
        }

        super.init(
            connection: connection,
            shutdownTimeout: context.configuration.shutdownTimeout,
            additionalPeerCertificateVerificationCallback: optionalAdditionalPeerCertificateVerificationCallback,
            maxWriteSize: maxWriteSize,
            configuration: configuration
        )
    }
}

extension NIOSSLClientHandler {
    /// Checks everything that can make creating a client handler fail.
    ///
    /// This must run before the handler's connection is created. The connection may hold a reference cycle that is
    /// only broken when the handler is removed from a pipeline, so creating a handler must not fail once it exists.
    internal static func validateBeforeCreatingConnection(context: NIOSSLContext, serverHostname: String?) throws {
        if let roleError = context.tls13PreSharedKeySettings?.roleError(for: .client) {
            throw roleError
        }
        try serverHostname?.validateSNIServerName()
    }
}
