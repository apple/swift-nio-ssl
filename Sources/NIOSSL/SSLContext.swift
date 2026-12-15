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

@_implementationOnly import CNIOBoringSSL
@_implementationOnly import CNIOBoringSSLShims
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

// This is a neat trick. Swift lazily initializes module-globals based on when they're first
// used. This lets us defer BoringSSL intialization as late as possible and only do it if people
// actually create any object that uses BoringSSL.
internal let boringSSLIsInitialized: Bool = initializeBoringSSL()

/// Default groups used when the user has not expressed a preference.
///
/// This is BoringSSL's default group list (x25519, secp256r1, secp384r1) with
/// x25519_MLKEM768 prepended to enable post-quantum hybrid key exchange by default.
private let defaultGroups: [UInt16] = [
    NIOTLSCurve.x25519_MLKEM768.rawValue,
    NIOTLSCurve.x25519.rawValue,
    NIOTLSCurve.secp256r1.rawValue,
    NIOTLSCurve.secp384r1.rawValue,
]

/// Returns the group IDs to configure on a context for the given curves preference.
///
/// When the user has expressed a preference (a non-nil array), it is honoured exactly.
/// Otherwise, the default groups are used.
private func resolveGroupIDs(for curves: [NIOTLSCurve]?) -> [UInt16] {
    curves?.map { $0.rawValue } ?? defaultGroups
}

internal enum FileSystemObject {
    case directory
    case file

    static internal func pathType(path: String) -> FileSystemObject? {
        var statObj = stat()
        do {
            try Posix.stat(path: path, buf: &statObj)
        } catch {
            return nil
        }

        #if os(Android) && arch(arm)
        return (statObj.st_mode & UInt32(S_IFDIR)) != 0 ? .directory : .file
        #else
        return (statObj.st_mode & S_IFDIR) != 0 ? .directory : .file
        #endif
    }
}

// This bizarre extension to UnsafeBufferPointer is very useful for handling ALPN identifiers. BoringSSL
// likes to work with them in wire format, so rather than us decoding them we can just encode ours to
// the wire format and then work with them from there.
extension UnsafeBufferPointer where Element == UInt8 {
    fileprivate func locateAlpnIdentifier(identifier: UnsafeBufferPointer<Element>) -> (index: Int, length: Int)? {
        precondition(identifier.count != 0)
        let targetLength = Int(identifier[0])

        var index = 0
        outerLoop: while index < self.count {
            let length = Int(self[index])
            guard index + length + 1 <= self.count else {
                // Invalid length of ALPN identifier, no match.
                return nil
            }

            guard targetLength == length else {
                index += length + 1
                continue outerLoop
            }

            for innerIndex in 1...length {
                guard identifier[innerIndex] == self[index + innerIndex] else {
                    index += length + 1
                    continue outerLoop
                }
            }

            // Found it
            return (index: index + 1, length: length)
        }
        return nil
    }
}

private func alpnCallback(
    ssl: OpaquePointer?,
    out: UnsafeMutablePointer<UnsafePointer<UInt8>?>?,
    outlen: UnsafeMutablePointer<UInt8>?,
    in: UnsafePointer<UInt8>?,
    inlen: UInt32,
    appData: UnsafeMutableRawPointer?
) -> CInt {
    // Perform some soundness checks. We don't want NULL pointers around here.
    guard let ssl = ssl, let out = out, let outlen = outlen, let `in` = `in` else {
        return SSL_TLSEXT_ERR_NOACK
    }

    // We want to take the SSL pointer and extract the parent Swift object.
    let parentSwiftContext = NIOSSLContext.lookupFromRawContext(ssl: ssl)

    let offeredProtocols = UnsafeBufferPointer(start: `in`, count: Int(inlen))
    guard let (index, length) = parentSwiftContext.alpnSelectCallback(offeredProtocols: offeredProtocols) else {
        out.pointee = nil
        outlen.pointee = 0
        return SSL_TLSEXT_ERR_NOACK
    }

    out.pointee = `in` + index
    outlen.pointee = UInt8(length)
    return SSL_TLSEXT_ERR_OK
}

/// PSK Callback for the server side context.
private func serverPSKCallback(
    ssl: OpaquePointer?,
    identity: UnsafePointer<CChar>?,
    psk: UnsafeMutablePointer<UInt8>?,
    max_psk_len: UInt32
) -> UInt32 {

    guard let ssl = ssl else { return 0 }

    // Initial implementation only supports TLS 1.2 due API support exposed from BoringSSL.
    // TODO (meaton) add TLS 1.3 support when available.

    let parentSwiftContext = NIOSSLContext.lookupFromRawContext(ssl: ssl)

    guard let serverCallback = parentSwiftContext.pskServerConfigurationCallback,
        let unwrappedIdentity = identity,  // Incoming identity
        let strIdentity = String(validatingCString: unwrappedIdentity),
        let outputPSK = psk  // Output PSK key.
    else {
        return 0
    }

    // Take the hint and the possible identity and pass them down to the callback to get associated PSK from callback
    var identityResponse: PSKServerIdentityResponse? = nil
    switch serverCallback {
    case .callback(let callback):
        // Deprecated callback doesn't accept optional hint value
        guard let hint = parentSwiftContext.configuration.pskHint else { return 0 }
        identityResponse = try? callback(hint, strIdentity)
    case .provider(let provider):
        identityResponse = try? provider(
            PSKServerContext(
                hint: parentSwiftContext.configuration.pskHint,
                clientIdentity: strIdentity,
                maxPSKLength: Int(max_psk_len)
            )
        )
    }
    guard let identityResponse else {
        return 0
    }
    let serverPSK = identityResponse.key  // From the callback

    // Make sure the key is returned by the callback and it is of proper length, otherwise, fail.
    if serverPSK.isEmpty || serverPSK.count > max_psk_len {
        return 0
    }
    let _ = serverPSK.withUnsafeBytes { (body: UnsafeRawBufferPointer) -> Void in
        memcpy(outputPSK, body.baseAddress!, body.count)
    }
    return UInt32(serverPSK.count)
}

/// PSK Callback for the client side context.
private func clientPSKCallback(
    ssl: OpaquePointer?,
    hint: UnsafePointer<CChar>?,
    identity: UnsafeMutablePointer<CChar>?,
    max_identity_len: UInt32,
    psk: UnsafeMutablePointer<UInt8>?,
    max_psk_len: UInt32
) -> UInt32 {

    guard let ssl = ssl else { return 0 }

    let parentSwiftContext = NIOSSLContext.lookupFromRawContext(ssl: ssl)

    guard let clientCallback = parentSwiftContext.pskClientConfigurationCallback,
        let unwrappedIdentity = identity,  // Output identity that will be later be mapped from client callback
        let outputPSK = psk  // Output PSK key that will later be mapped from client callback
    else {
        return 0
    }

    // If set, build out a hint otherwise fallback to an empty string and pass it into the client callback.
    let clientHint: String? = hint.flatMap({ String(validatingCString: $0) })

    // Take the hint and pass it down to the callback to get associated PSK from callback
    let pskIdentity: PSKClientIdentityResponse?
    switch clientCallback {
    case .callback(let callback):
        // Deprecated callback doesn't accept optional hint value
        guard let clientHint else { return 0 }
        pskIdentity = try? callback(clientHint)
    case .provider(let provider):
        pskIdentity = try? provider(
            PSKClientContext(
                hint: clientHint,
                maxPSKLength: Int(max_psk_len)
            )
        )
    }
    guard let pskIdentity else { return 0 }

    let clientPSK = pskIdentity.key  // Key from the callback
    let clientIdentity = pskIdentity.identity

    // BoringSSL passes `max_identity_len` as the full size of its `identity` buffer (`PSK_MAX_IDENTITY_LEN` + 1),
    // which includes capacity for the NUL terminator, so we reject any identity that would clobber the terminator.
    if clientIdentity.utf8.isEmpty || clientIdentity.utf8.count > max_identity_len - 1 {
        return 0
    }

    // Map the output identity from the one passed back from the callback.
    // This helps populate the server callback for the key exchange.
    clientIdentity.utf8CString.withUnsafeBufferPointer { buffer in
        _ = memcpy(unwrappedIdentity, buffer.baseAddress!, buffer.count)
    }

    if clientPSK.isEmpty || clientPSK.count > max_psk_len {
        return 0
    }
    let _ = clientPSK.withUnsafeBytes { (body: UnsafeRawBufferPointer) -> Void in
        memcpy(outputPSK, body.baseAddress!, body.count)
    }
    return UInt32(clientPSK.count)
}

/// The BoringSSL early callback, used by servers to look up TLS 1.3 pre-shared keys.
private func tls13PreSharedKeySelectCertificateCallback(
    clientHello: UnsafePointer<SSL_CLIENT_HELLO>?
) -> ssl_select_cert_result_t {
    guard let clientHello, let ssl = clientHello.pointee.ssl else {
        preconditionFailure(
            "SSL_CTX_set_select_certificate_cb was executed with an invalid client hello. Please file an issue."
        )
    }

    guard #available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *) else {
        preconditionFailure("NIOSSLContext rejects TLS 1.3 pre-shared key server callbacks on this platform.")
    }

    let connection = SSLConnection.loadConnectionFromSSL(ssl)
    return connection.selectTLS13PreSharedKeys(clientHello: ClientHello(borrowing: clientHello))
}

/// The BoringSSL info callback, used to record the selected TLS 1.3 pre-shared key.
private func tls13PreSharedKeyInfoCallback(ssl: OpaquePointer?, type: CInt, value: CInt) {
    guard let ssl, type & SSL_CB_HANDSHAKE_DONE != 0 else {
        return
    }

    // The selected credential is only available while the handshake state exists, which it does during
    // this callback.
    let connection = SSLConnection.loadConnectionFromSSL(ssl)
    connection.recordNegotiatedTLS13PreSharedKey()
}

private func sslContextCallback(ssl: OpaquePointer?, arg: UnsafeMutableRawPointer?) -> Int32 {
    guard let ssl = ssl else {
        preconditionFailure(
            """
                SSL_CTX_set_cert_cb was executed with an invalid ssl pointer.
                This should not be possible, please file an issue.
            """
        )
    }

    let parentSwiftContext = SSLConnection.loadConnectionFromSSL(ssl)

    // This is a safe force unwrap as this callback is only register directly after setting the manager
    var contextManager = parentSwiftContext.customContextManager!

    // Begin loading a new context
    let result = contextManager.loadContext(ssl: ssl)

    switch result {
    case .none:
        // If we dont have a result yet then we must suspend
        return -1
    case .failure:
        // If loading a context failed then we must signal as such
        return 0
    case .success(let changes):
        do {
            // Attempt to load the new certificate chain and abort on failure
            let ssl = SSLConnection.loadConnectionFromSSL(ssl)
            try ssl.applyOverride(changes)

            // We must return 1 to signal a successful load of the new context
            return 1
        } catch {
            // Althought the load was successful, the context changes failed and we must mark as such
            contextManager.setLoadContextError(error)
            return 0
        }
    }
}

/// A wrapper class that encapsulates BoringSSL's `SSL_CTX *` object.
///
/// This object is thread-safe and can be shared across TLS connections in your application. Even if the connections
/// are associated with `Channel`s from different `EventLoop`s.
///
/// > Note: Creating a ``NIOSSLContext`` is a very expensive operation because BoringSSL will usually need to load and
///         parse large number of certificates from the system trust store. Therefore, creating a
///         ``NIOSSLContext`` will likely allocate many thousand times and will also _perform blocking disk I/O_.
///
/// > Warning: Avoid creating ``NIOSSLContext``s on any `EventLoop` because it does _blocking disk I/O_.
public final class NIOSSLContext {
    fileprivate let sslContext: OpaquePointer
    private let callbackManager: CallbackManagerProtocol?
    /// The TLS 1.3 pre-shared key settings, or `nil` if they aren't configured.
    internal let tls13PreSharedKeySettings: TLSConfiguration.TLS13PreSharedKeySettings?
    private var keyLogManager: KeyLogCallbackManager?
    internal var pskClientConfigurationCallback: _NIOPSKClientIdentityProvider?
    internal var pskServerConfigurationCallback: _NIOPSKServerIdentityProvider?
    public let configuration: TLSConfiguration

    /// Initialize a context that will create multiple connections, all with the same
    /// configuration.
    internal init(
        configuration: TLSConfiguration,
        callbackManager: CallbackManagerProtocol?
    ) throws {
        guard boringSSLIsInitialized else { fatalError("Failed to initialize BoringSSL") }

        // Validate the raw public key and TLS 1.3 pre-shared key configurations up front, so that invalid
        // configurations fail before we do any other work. Raw public keys go first: NIOSSL doesn't support
        // combining them with TLS 1.3 pre-shared keys yet, so asking for whatever else the pre-shared keys need
        // wouldn't help.
        try configuration.validateRawPublicKeySettings()
        let tls13PreSharedKeySettings = try configuration.resolveTLS13PreSharedKeySettings()

        guard let context = SSL_CTX_new(TLS_method()) else {
            fatalError("Failed to create new BoringSSL context")
        }

        // Until every stored property is initialized, deinit won't run, so we must free the context ourselves if
        // configuring it fails. Nothing can throw after that.
        var configuration = configuration
        do {
            // TLS 1.3 pre-shared keys require TLS 1.3, so we clamp the minimum version. The maximum version has been
            // validated already.
            let effectiveMinimumTLSVersion: TLSVersion
            if tls13PreSharedKeySettings == nil {
                effectiveMinimumTLSVersion = configuration.minimumTLSVersion
            } else {
                effectiveMinimumTLSVersion = .tlsv13
            }

            let minTLSVersion: CInt
            switch effectiveMinimumTLSVersion {
            case .tlsv13:
                minTLSVersion = TLS1_3_VERSION
            case .tlsv12:
                minTLSVersion = TLS1_2_VERSION
            case .tlsv11:
                minTLSVersion = TLS1_1_VERSION
            case .tlsv1:
                minTLSVersion = TLS1_VERSION
            }
            var returnCode = SSL_CTX_set_min_proto_version(context, UInt16(minTLSVersion))
            precondition(1 == returnCode)

            let maxTLSVersion: CInt

            switch configuration.maximumTLSVersion {
            case .some(.tlsv1):
                maxTLSVersion = TLS1_VERSION
            case .some(.tlsv11):
                maxTLSVersion = TLS1_1_VERSION
            case .some(.tlsv12):
                maxTLSVersion = TLS1_2_VERSION
            case .some(.tlsv13), .none:
                // Unset defaults to TLS1.3 for now. BoringSSL's default is TLS 1.2.
                maxTLSVersion = TLS1_3_VERSION
            }
            returnCode = SSL_CTX_set_max_proto_version(context, UInt16(maxTLSVersion))
            precondition(1 == returnCode)

            // Cipher suites. We just pass this straight to BoringSSL.
            returnCode = SSL_CTX_set_cipher_list(context, configuration.cipherSuites)
            precondition(1 == returnCode)

            // Curves list.
            let groupIDs = resolveGroupIDs(for: configuration.curves)
            returnCode =
                groupIDs
                .withUnsafeBufferPointer { algo in
                    SSL_CTX_set1_group_ids(context, algo.baseAddress, algo.count)
                }
            if returnCode != 1 {
                let errorStack = BoringSSLError.buildErrorStack()
                throw BoringSSLError.unknownError(errorStack)
            }

            // Set the PSK Client Configuration callback.
            if let pskClientConfigurationsCallback = configuration._pskClientIdentityProvider {
                self.pskClientConfigurationCallback = pskClientConfigurationsCallback
                SSL_CTX_set_psk_client_callback(context, clientPSKCallback)
            }

            // Set the PSK Server Configuration callback.
            if let pskServerConfigurationCallback = configuration._pskServerIdentityProvider {
                self.pskServerConfigurationCallback = pskServerConfigurationCallback
                SSL_CTX_set_psk_server_callback(context, serverPSKCallback)
            }

            // Set the SSL Context Configuration callback.
            // The state is managed on the connection.
            if configuration.sslContextCallback != nil {
                SSL_CTX_set_cert_cb(context, sslContextCallback, nil)
            }

            // Set the hint no matter if it is client or server side.
            if let pskHint = configuration.pskHint {
                SSL_CTX_use_psk_identity_hint(context, pskHint)
            }

            // On non-Linux platforms, when using the platform default trust roots, we make use of a
            // custom verify callback. If we have also been presented with additional trust roots of
            // type `.file`, we take the opportunity now to load them in memory to avoid doing so
            // repeatedly on the request path.
            //
            // However, to avoid closely coupling this code with other parts (e.g. the platform-specific
            // concerns, and the defaulting of `trustRoots` to `.default` when `nil`), we unilaterally
            // convert any `additionalTrustRoots` of type `.file` to `.certificates`.
            configuration.additionalTrustRoots = try configuration.additionalTrustRoots.map { trustRoots in
                switch trustRoots {
                case .file(let path):
                    return .certificates(try NIOSSLCertificate.fromPEMFile(path))
                default:
                    return trustRoots
                }
            }

            // Configure certificate validation.
            //
            // PSK-only clients must not set SSL_VERIFY_PEER: BoringSSL treats that as willingness to accept
            // certificate-authenticated servers. As certificates are never accepted, we skip this entirely. That also
            // applies to servers using this context, which is fine: PSK-only servers never request client certificates.
            let isPreSharedKeyOnlyClient = tls13PreSharedKeySettings?.isPreSharedKeyOnlyClient ?? false
            if !isPreSharedKeyOnlyClient {
                try NIOSSLContext.configureCertificateValidation(
                    context: context,
                    verification: configuration.certificateVerification,
                    trustRoots: configuration.trustRoots,
                    additionalTrustRoots: configuration.additionalTrustRoots,
                    sendCANames: configuration.sendCANameList
                )
            }

            // Configure verification algorithms
            if let verifySignatureAlgorithms = configuration.verifySignatureAlgorithms {
                returnCode =
                    verifySignatureAlgorithms
                    .map { $0.rawValue }
                    .withUnsafeBufferPointer { algo in
                        SSL_CTX_set_verify_algorithm_prefs(context, algo.baseAddress, algo.count)
                    }
                if returnCode != 1 {
                    let errorStack = BoringSSLError.buildErrorStack()
                    throw BoringSSLError.unknownError(errorStack)
                }
            }

            // Configure signing algorithms
            if let signingSignatureAlgorithms = configuration.resolvedSigningSignatureAlgorithms {
                returnCode =
                    signingSignatureAlgorithms
                    .map { $0.rawValue }
                    .withUnsafeBufferPointer { algo in
                        SSL_CTX_set_signing_algorithm_prefs(context, algo.baseAddress, algo.count)
                    }
                if returnCode != 1 {
                    let errorStack = BoringSSLError.buildErrorStack()
                    throw BoringSSLError.unknownError(errorStack)
                }
            }

            // If we were given a certificate chain to use, load it and its associated private key. Before
            // we do, set up a passphrase callback if we need to.
            if let callbackManager = callbackManager {
                SSL_CTX_set_default_passwd_cb(
                    context,
                    { globalBoringSSLPassphraseCallback(buf: $0, size: $1, rwflag: $2, u: $3) }
                )
                SSL_CTX_set_default_passwd_cb_userdata(
                    context,
                    Unmanaged.passUnretained(callbackManager as AnyObject).toOpaque()
                )
            }

            let handle = UnsafeKeyAndChainTarget.sslContext(context)
            try handle.useCertificateChain(configuration.certificateChain)

            if let pkey = configuration.privateKey {
                try handle.usePrivateKeySource(pkey)
            }

            if let rawPublicKeyIdentity = configuration.rawPublicKeyIdentity {
                let x509configured = (configuration.certificateChain.count >= 1) && (configuration.privateKey != nil)
                try NIOSSLContext.addRawPublicKeyCredential(
                    rawPublicKeyIdentity,
                    signingAlgorithms: configuration.signingSignatureAlgorithms,
                    alsoOfferX509: x509configured,
                    context: context
                )
            }

            if configuration.encodedApplicationProtocols.count > 0 {
                try NIOSSLContext.setAlpnProtocols(configuration.encodedApplicationProtocols, context: context)
                NIOSSLContext.setAlpnCallback(context: context)
            }

            // Configure TLS 1.3 pre-shared keys. Both clients and servers add them to each connection once their callback
            // has completed, so there's nothing to add to the context.
            if let tls13PreSharedKeySettings {
                SSL_CTX_set_info_callback(context, tls13PreSharedKeyInfoCallback)

                if tls13PreSharedKeySettings.serverCallback != nil {
                    // Servers look up pre-shared keys from the ClientHello, in the early callback.
                    SSL_CTX_set_select_certificate_cb(context, tls13PreSharedKeySelectCertificateCallback)

                    // Tickets from PSK handshakes resume without re-checking the PSK, so we don't issue them.
                    SSL_CTX_set_options(context, UInt32(SSL_OP_NO_TICKET))
                }
            }

            // Add a key log callback.
            if let keyLogCallback = configuration.keyLogCallback {
                self.keyLogManager = KeyLogCallbackManager(callback: keyLogCallback)
                try NIOSSLContext.setKeylogCallback(context: context)
            }
        } catch {
            SSL_CTX_free(context)
            throw error
        }

        self.sslContext = context
        self.configuration = configuration
        self.callbackManager = callbackManager
        self.tls13PreSharedKeySettings = tls13PreSharedKeySettings

        // Always make it possible to get from an SSL_CTX structure back to this.
        let ptrToSelf = Unmanaged.passUnretained(self).toOpaque()
        CNIOBoringSSLShims_SSL_CTX_set_app_data(context, ptrToSelf)
    }

    /// Initialize a context that will create multiple connections, all with the same
    /// configuration.
    ///
    /// - Note: Creating a ``NIOSSLContext`` is a very expensive operation because BoringSSL will usually need to load and
    ///         parse large number of certificates from the system trust store. Therefore, creating a
    ///         ``NIOSSLContext`` will likely allocate many thousand times and will also _perform blocking disk I/O_.
    ///
    /// - Warning: Avoid creating ``NIOSSLContext``s on any `EventLoop` because it does _blocking disk I/O_.
    public convenience init(configuration: TLSConfiguration) throws {
        try self.init(configuration: configuration, callbackManager: nil)
    }

    /// Initialize a context that will create multiple connections, all with the same
    /// configuration, along with a callback that will be called when needed to decrypt any
    /// encrypted private keys.
    ///
    /// - Note: Creating a ``NIOSSLContext`` is a very expensive operation because BoringSSL will usually need to load and
    ///         parse large number of certificates from the system trust store. Therefore, creating a
    ///         ``NIOSSLContext`` will likely allocate many thousand times and will also _perform blocking disk I/O_.
    ///
    /// - Warning: Avoid creating ``NIOSSLContext``s on any `EventLoop` because it does _blocking disk I/O_.
    ///
    /// - parameters:
    ///     - configuration: The ``TLSConfiguration`` to use for all the connections with this
    ///         ``NIOSSLContext``.
    ///     - passphraseCallback: The callback to use to decrypt any private keys used by this
    ///         ``NIOSSLContext``. For more details on this parameter see the documentation for
    ///         ``NIOSSLPassphraseCallback``.
    public convenience init<T: Collection>(
        configuration: TLSConfiguration,
        passphraseCallback: @escaping NIOSSLPassphraseCallback<T>
    ) throws where T.Element == UInt8 {
        let manager = BoringSSLPassphraseCallbackManager(userCallback: passphraseCallback)
        try self.init(configuration: configuration, callbackManager: manager)
    }

    /// Create a new connection object with the configuration from this
    /// context.
    internal func createConnection() -> SSLConnection? {
        guard let ssl = SSL_new(self.sslContext) else {
            return nil
        }

        let conn = SSLConnection(ownedSSL: ssl, parentContext: self)

        // If we need to turn on the validation on Apple platforms, do it here.
        #if canImport(Security)
        switch self.configuration.trustRoots {
        case .some(.default), .none:
            conn.setCustomVerificationCallback(
                CustomVerifyManager(callback: {
                    do {
                        conn.performSecurityFrameworkValidation(
                            promise: $0,
                            peerCertificates: try conn.getPeerCertificatesAsSecCertificate()
                        )
                    } catch {
                        $0.fail(error)
                    }
                })
            )
        case .some(.certificates), .some(.file):
            break
        }
        #endif

        return conn
    }

    fileprivate func alpnSelectCallback(offeredProtocols: UnsafeBufferPointer<UInt8>) -> (index: Int, length: Int)? {
        for possibility in configuration.encodedApplicationProtocols {
            let match = possibility.withUnsafeBufferPointer {
                offeredProtocols.locateAlpnIdentifier(identifier: $0)
            }
            if match != nil { return match }
        }

        return nil
    }

    deinit {
        SSL_CTX_free(self.sslContext)
    }
}

// NIOSSLContext is thread-safe and therefore Sendable
extension NIOSSLContext: @unchecked Sendable {}

extension NIOSSLContext {
    fileprivate static func lookupFromRawContext(ssl: OpaquePointer) -> NIOSSLContext {
        // We want to take the SSL pointer and extract the parent Swift object. These force-unwraps are for
        // safety: a correct NIO program can never fail to set these pointers, and if it does failing loudly is
        // more useful than failing quietly.
        let parentCtx = SSL_get_SSL_CTX(ssl)!
        let parentPtr = CNIOBoringSSLShims_SSL_CTX_get_app_data(parentCtx)!
        let parentSwiftContext: NIOSSLContext = Unmanaged.fromOpaque(parentPtr).takeUnretainedValue()
        return parentSwiftContext
    }
}

extension NIOSSLContext {
    private static func setAlpnProtocols(_ protocols: [[UInt8]], context: OpaquePointer) throws {
        // This copy should be done infrequently, so we don't worry too much about it.
        let protoBuf = protocols.reduce([UInt8](), +)
        let rc = protoBuf.withUnsafeBufferPointer {
            SSL_CTX_set_alpn_protos(context, $0.baseAddress!, $0.count)
        }

        // Annoyingly this function reverses the error convention: 0 is success, non-zero is failure.
        if rc != 0 {
            let errorStack = BoringSSLError.buildErrorStack()
            throw BoringSSLError.failedToSetALPN(errorStack)
        }
    }

    private static func setAlpnCallback(context: OpaquePointer) {
        // This extra closure here is very silly, but it exists to allow us to avoid writing down the type of the first
        // argument. Combined with the helper above, the compiler will be able to solve its way to success here.
        SSL_CTX_set_alpn_select_cb(
            context,
            { alpnCallback(ssl: $0, out: $1, outlen: $2, in: $3, inlen: $4, appData: $5) },
            nil
        )
    }
}

// Raw public keys (RFC 7250)
extension NIOSSLContext {
    /// Offers `identity` as a raw public key, next to any X.509 identity of `context`.
    ///
    /// BoringSSL tries added credentials before the X.509 identity that `SSL_CTX_use_certificate` and
    /// `SSL_CTX_use_PrivateKey` configure, so a server uses the raw public key whenever the client accepts it.
    private static func addRawPublicKeyCredential(
        _ identity: NIOSSLPrivateKey,
        signingAlgorithms: [SignatureAlgorithm]?,
        alsoOfferX509: Bool,
        context: OpaquePointer
    ) throws {
        // The errors we report come from the error queue, so start with an empty one.
        ERR_clear_error()
        // Validation rejected custom keys, so this is a native key.
        let credential = identity.withUnsafeMutableEVPPKEYPointer { SSL_CREDENTIAL_new_raw_public_key($0) }
        guard let credential else {
            throw BoringSSLError.unknownError(BoringSSLError.buildErrorStack())
        }
        defer {
            // Release our reference. Once added, the context holds its own.
            SSL_CREDENTIAL_free(credential)
        }

        // A credential must not be modified after it's added, so configure it first.
        // `SSL_CTX_set_signing_algorithm_prefs` only covers the X.509 identity. Use the user's list rather than
        // `resolvedSigningSignatureAlgorithms`: the algorithms of a custom X.509 key mustn't restrict this key.
        if let signingAlgorithms {
            let returnCode =
                signingAlgorithms
                .map { $0.rawValue }
                .withUnsafeBufferPointer { algo in
                    SSL_CREDENTIAL_set1_signing_algorithm_prefs(credential, algo.baseAddress, algo.count)
                }
            if returnCode != 1 {
                throw BoringSSLError.unknownError(BoringSSLError.buildErrorStack())
            }
        }

        if SSL_CTX_add1_credential(context, credential) != 1 {
            throw BoringSSLError.unknownError(BoringSSLError.buildErrorStack())
        }

        // A client derives the certificate types it offers from the added credentials alone, which would leave
        // out the X.509 identity. Offer both, and let the server choose. Servers ignore this setting.
        if alsoOfferX509 {
            // BoringSSL only checks that the list is valid, so this can't fail.
            let certificateTypes = [UInt8(TLSEXT_cert_type_rpk), UInt8(TLSEXT_cert_type_x509)]
            let returnCode = SSL_CTX_set1_available_client_cert_types(
                context,
                certificateTypes,
                certificateTypes.count
            )
            precondition(1 == returnCode)
        }
    }
}

// Configuring certificate verification
extension NIOSSLContext {
    fileprivate enum VerificationMode {
        case peerCertificateRequired
        case peerCertificatesOptional
    }

    fileprivate static func setupVerification(
        _ context: OpaquePointer,
        _ sendCANames: Bool,
        _ trustRoots: NIOSSLTrustRoots?,
        _ additionalTrustRoots: [NIOSSLAdditionalTrustRoots],
        _ verificationMode: VerificationMode
    ) throws {
        switch verificationMode {
        case .peerCertificateRequired:
            SSL_CTX_set_verify(context, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nil)
        case .peerCertificatesOptional:
            SSL_CTX_set_verify(context, SSL_VERIFY_PEER, nil)
        }

        // Also, set TRUSTED_FIRST to work around dumb clients that don't know what they're doing and send
        // untrusted root certs. X509_VERIFY_PARAM will or-in the flags, so we don't need to load them first.
        // This is get0 so we can just ignore the pointer, we don't have an owned ref.
        let trustParams = SSL_CTX_get0_param(context)!
        X509_VERIFY_PARAM_set_flags(trustParams, CUnsignedLong(X509_V_FLAG_TRUSTED_FIRST))

        func configureTrustRoots(trustRoots: NIOSSLTrustRoots) throws {
            switch trustRoots {
            case .default:
                try NIOSSLContext.platformDefaultConfiguration(context: context)
            case .file(let path):
                try NIOSSLContext.loadVerifyLocations(path, context: context, sendCANames: sendCANames)
            case .certificates(let certs):
                for cert in certs {
                    try NIOSSLContext.addRootCertificate(cert, context: context)
                    // Add the CA name from the trust root
                    if sendCANames {
                        try NIOSSLContext.addCACertificateNameToList(context: context, certificate: cert)
                    }
                }
            }
        }
        try configureTrustRoots(trustRoots: trustRoots ?? .default)
        for root in additionalTrustRoots { try configureTrustRoots(trustRoots: .init(from: root)) }
    }

    private static func configureCertificateValidation(
        context: OpaquePointer,
        verification: CertificateVerification,
        trustRoots: NIOSSLTrustRoots?,
        additionalTrustRoots: [NIOSSLAdditionalTrustRoots],
        sendCANames: Bool
    ) throws {
        // If validation is turned on, set the trust roots and turn on cert validation.
        switch verification {
        case .fullVerification, .noHostnameVerification:
            try setupVerification(context, sendCANames, trustRoots, additionalTrustRoots, .peerCertificateRequired)
        case .none(let opts):
            if opts.validatePresentedCertificates {
                try setupVerification(context, sendCANames, trustRoots, additionalTrustRoots, .peerCertificatesOptional)
            }
        }
    }

    private static func addCACertificateNameToList(context: OpaquePointer, certificate: NIOSSLCertificate) throws {
        // Adds the CA name extracted from cert to the list of CAs sent to the client when requesting a client certificate.
        try certificate.withUnsafeMutableX509Pointer { ref in
            guard 1 == SSL_CTX_add_client_CA(context, ref) else {
                throw NIOSSLError.failedToLoadCertificate
            }
        }
    }

    private static func loadVerifyLocations(_ path: String, context: OpaquePointer, sendCANames: Bool) throws {
        let isDirectory: Bool
        switch FileSystemObject.pathType(path: path) {
        case .some(.directory):
            isDirectory = true
        case .some(.file):
            isDirectory = false
        case .none:
            throw NIOSSLError.noSuchFilesystemObject
        }

        let result = path.withCString { (pointer) -> CInt in
            let file = !isDirectory ? pointer : nil
            let directory = isDirectory ? pointer : nil
            return SSL_CTX_load_verify_locations(context, file, directory)
        }

        if result == 0 {
            let errorStack = BoringSSLError.buildErrorStack()
            throw BoringSSLError.unknownError(errorStack)
        } else if sendCANames, !isDirectory {
            // For single CA file, add the CA name from the trust root.
            // This could be from a location like /etc/ssl/cert.pem as an example.
            SSL_CTX_set_client_CA_list(context, SSL_load_client_CA_file(path))
        } else if sendCANames, isDirectory {
            // Match the c_rehash directory format and load the certificate based on this criteria.
            let certificateFilePaths = try DirectoryContents(path: path).filter {
                try self._isRehashFormat(path: $0)
            }
            // Load only the certificates that resolve to an existing certificate in the directory.
            for symPath in certificateFilePaths {
                // c_rehash only support pem files.
                let cert = try NIOSSLCertificate(_file: symPath, format: .pem)
                try addCACertificateNameToList(context: context, certificate: cert)
            }
        }
    }

    private static func addRootCertificate(_ cert: NIOSSLCertificate, context: OpaquePointer) throws {
        let store = SSL_CTX_get_cert_store(context)!
        let rc = cert.withUnsafeMutableX509Pointer { ref in
            X509_STORE_add_cert(store, ref)
        }
        if 0 == rc {
            throw NIOSSLError.failedToLoadCertificate
        }
    }

    private static func platformDefaultConfiguration(context: OpaquePointer) throws {
        // Platform default trust is configured differently in different places.
        // On Linux, we use our searched heuristics to guess about where the platform trust store is.
        // On Darwin, we use a custom callback that is set later, in createConnection
        #if os(Linux) || os(FreeBSD)
        let result = rootCAFilePath.withCString { rootCAFilePointer in
            rootCADirectoryPath.withCString { rootCADirectoryPointer in
                SSL_CTX_load_verify_locations(context, rootCAFilePointer, rootCADirectoryPointer)
            }
        }

        if result == 0 {
            let errorStack = BoringSSLError.buildErrorStack()
            throw BoringSSLError.unknownError(errorStack)
        }
        #elseif os(Android)
        let result = rootCADirectoryPath.withCString { rootCADirectoryPointer in
            SSL_CTX_load_verify_locations(context, nil, rootCADirectoryPointer)
        }

        if result == 0 {
            let errorStack = BoringSSLError.buildErrorStack()
            throw BoringSSLError.unknownError(errorStack)
        }
        #endif
    }

    private static func setKeylogCallback(context: OpaquePointer) throws {
        SSL_CTX_set_keylog_callback(context) { (ssl, linePointer) in
            guard let ssl = ssl, let linePointer = linePointer else {
                return
            }

            let parentSwiftContext = NIOSSLContext.lookupFromRawContext(ssl: ssl)

            // Similarly, this force-unwrap is safe because a correct NIO program can never fail to unwrap this entry
            // either.
            parentSwiftContext.keyLogManager!.log(linePointer)
        }
    }

    /// Takes a path and determines if the file at this path is of c_rehash format .
    internal static func _isRehashFormat(path: String) throws -> Bool {
        // Check if the element’s name matches the c_rehash symlink name format.
        // `openssl rehash` writes its links with `snprintf(..., "%08x.%s%d", ...)` (apps/rehash.c):
        // eight hex characters, a period, a type infix that is empty for certificates and "r" for
        // CRLs, and a decimal collision id that starts at 0 and counts up for every further
        // certificate sharing the same subject name hash. The id is a plain %d, not one character,
        // so ".10" and beyond are ordinary names and must be recognised here.
        let utf8PathView = path.utf8
        let utf8PathSplitView = utf8PathView.split(separator: UInt8(ascii: "/"))

        guard let lastPathComponent = utf8PathSplitView.last else { return false }

        // Split into filename parts HHHHHHHH.D -> [[HHHHHHHH], [D]].
        //
        // The split must keep empty subsequences. With the default (omitting) behaviour a name
        // such as "7f44456a..0", ".7f44456a.0" or "7f44456a.0." collapses to the same two parts
        // as "7f44456a.0" and would be accepted, even though it has a period in a position
        // `openssl rehash` never puts one. Keeping the empty pieces makes every stray period show
        // up in the part count or as an empty part, so the checks below can reject it.
        let filenameParts = lastPathComponent.split(
            separator: UInt8(ascii: "."),
            omittingEmptySubsequences: false
        )

        // Exactly one period, an 8 character hex filename before it and at least one decimal digit
        // after it. No separate length check on the whole name is needed: those three conditions
        // already pin it to 8 + 1 + digits.
        guard filenameParts.count == 2,
            let filename = filenameParts.first,
            let fileExtension = filenameParts.last,
            filename.count == 8,
            filename.allSatisfy({ $0.isHexDigit }),
            !fileExtension.isEmpty,
            fileExtension.allSatisfy({ $0.isDecimalDigit })
        else { return false }

        // Check if the element is a symlink. If it is not, return false.
        var buffer = stat()
        let _ = try Posix.lstat(path: path, buf: &buffer)
        // Check the mode to make sure this is a symlink
        #if os(Android) && arch(arm)
        if (buffer.st_mode & UInt32(S_IFMT)) != UInt32(S_IFLNK) { return false }
        #else
        if (buffer.st_mode & S_IFMT) != S_IFLNK { return false }
        #endif

        // Return true at this point because the file format is considered to be in rehash format and a symlink.
        // Rehash format being "%08x.%s%d" with an empty infix, or HHHHHHHH.D where D is one or
        // more decimal digits.
        return true
    }
}

extension NIOSSLContext {
    /// Calls `body` with the underlying `SSL_CTX`, keeping this context alive until `body` returns.
    ///
    /// This is for tests that need to inspect or adjust the BoringSSL configuration. The pointer must not escape
    /// `body`.
    internal func _testOnly_withUnsafeSSLContext<Result>(_ body: (OpaquePointer) throws -> Result) rethrows -> Result {
        try withExtendedLifetime(self) {
            try body(self.sslContext)
        }
    }

    /// Exposes the CA Name list count from BoringSSL's STACK_OF(X509_NAME)
    func getX509NameListCount() -> Int {
        guard let caNameList = SSL_CTX_get_client_CA_list(self.sslContext) else {
            return 0
        }
        return CNIOBoringSSLShims_sk_X509_NAME_num(caNameList)
    }
}

// For accessing STACK_OF(SSL_CIPHER) from a SSLContext
extension NIOSSLContext {
    /// A collection of buffers representing a STACK_OF(SSL_CIPHER)
    struct NIOTLSCipherBuffers {
        private let basePointer: OpaquePointer

        fileprivate init(basePointer: OpaquePointer) {
            self.basePointer = basePointer
        }
    }

    /// Invokes a block with a collection of pointers to STACK_OF(SSL_CIPHER).
    ///
    /// The pointers are only guaranteed to be valid for the duration of this call.  This method aligns with the RandomAccessCollection protocol
    /// to access UInt16 pointers at a specific index.  This pointer is used to safely access id values of the cipher to create a new NIOTLSCipher.
    fileprivate func withStackOfCipherSuiteBuffers<Result>(
        _ body: (NIOTLSCipherBuffers?) throws -> Result
    ) rethrows -> Result {
        guard let stackPointer = SSL_CTX_get_ciphers(self.sslContext) else {
            return try body(nil)
        }
        return try body(NIOTLSCipherBuffers(basePointer: stackPointer))
    }

    /// Access cipher suites applied to the context
    internal var cipherSuites: [NIOTLSCipher] {
        self.withStackOfCipherSuiteBuffers { buffers in
            guard let buffers = buffers else {
                return []
            }
            return Array(buffers)
        }
    }
}

extension NIOSSLContext.NIOTLSCipherBuffers: RandomAccessCollection {

    struct Index: Hashable, Comparable, Strideable {
        typealias Stride = Int

        fileprivate var index: Int

        fileprivate init(_ index: Int) {
            self.index = index
        }

        static func < (lhs: Index, rhs: Index) -> Bool {
            lhs.index < rhs.index
        }

        func advanced(by n: NIOSSLContext.NIOTLSCipherBuffers.Index.Stride) -> NIOSSLContext.NIOTLSCipherBuffers.Index {
            var result = self
            result.index += n
            return result
        }

        func distance(
            to other: NIOSSLContext.NIOTLSCipherBuffers.Index
        ) -> NIOSSLContext.NIOTLSCipherBuffers.Index.Stride {
            other.index - self.index
        }
    }

    typealias Element = NIOTLSCipher

    var startIndex: Index {
        Index(0)
    }

    var endIndex: Index {
        Index(self.count)
    }

    var count: Int {
        CNIOBoringSSLShims_sk_SSL_CIPHER_num(self.basePointer)
    }

    subscript(position: Index) -> NIOTLSCipher {
        precondition(position < self.endIndex)
        precondition(position >= self.startIndex)
        guard let ptr = CNIOBoringSSLShims_sk_SSL_CIPHER_value(self.basePointer, position.index) else {
            preconditionFailure("Unable to locate backing pointer.")
        }
        let cipherID = SSL_CIPHER_get_protocol_id(ptr)
        return NIOTLSCipher(cipherID)
    }
}

extension Optional where Wrapped == String {
    internal func withCString<Result>(_ body: (UnsafePointer<CChar>?) throws -> Result) rethrows -> Result {
        switch self {
        case .some(let s):
            return try s.withCString({ try body($0) })
        case .none:
            return try body(nil)
        }
    }
}

internal class DirectoryContents: Sequence, IteratorProtocol {

    typealias Element = String
    let path: String
    // Used to account between the differences of DIR being defined on Darwin.
    // Otherwise an OpaquePointer needs to be used to account for the non-defined type in glibc.
    #if canImport(Darwin)
    let dir: UnsafeMutablePointer<DIR>
    #else
    let dir: OpaquePointer
    #endif

    init(path: String) {
        self.path = path
        self.dir = opendir(path)!
    }

    func next() -> String? {
        if let dirent: UnsafeMutablePointer<dirent> = readdir(self.dir) {
            let name = withUnsafePointer(to: &dirent.pointee.d_name) { (ptr) -> String in
                // Pointers to homogeneous tuples in Swift are always bound to both the tuple type and the element type,
                // so the assumption below is safe.
                let elementPointer = UnsafeRawPointer(ptr).assumingMemoryBound(to: CChar.self)
                return String(cString: elementPointer)
            }
            return self.path + name
        }
        return nil
    }

    deinit {
        closedir(dir)
    }
}

// Used as part of the `_isRehashFormat` format to determine whether the filename is a hexadecimal
// filename and whether its extension is a decimal digit.
extension UTF8.CodeUnit {
    private static let asciiZero = UInt8(ascii: "0")
    private static let asciiNine = UInt8(ascii: "9")
    private static let asciiLowercaseA = UInt8(ascii: "a")
    private static let asciiLowercaseF = UInt8(ascii: "f")
    private static let asciiUppercaseA = UInt8(ascii: "A")
    private static let asciiUppercaseF = UInt8(ascii: "F")

    var isHexDigit: Bool {
        switch self {
        case (.asciiZero)...(.asciiNine),
            (.asciiLowercaseA)...(.asciiLowercaseF),
            (.asciiUppercaseA)...(.asciiUppercaseF):
            return true
        default:
            return false
        }
    }

    var isDecimalDigit: Bool {
        switch self {
        case (.asciiZero)...(.asciiNine):
            return true
        default:
            return false
        }
    }
}
