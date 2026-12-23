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
import NIOCore

#if canImport(Darwin)
import Darwin.C
#elseif canImport(Musl)
import Musl
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Bionic)
import Bionic
#else
#error("unsupported os")
#endif

/// The result of an attempt to verify an X.509 certificate.
public enum NIOSSLVerificationResult: Sendable {
    /// The certificate was successfully verified.
    case certificateVerified

    /// The certificate was not verified.
    case failed

    internal init(fromBoringSSLPreverify preverify: CInt) {
        switch preverify {
        case 1:
            self = .certificateVerified
        case 0:
            self = .failed
        default:
            preconditionFailure("Invalid preverify value: \(preverify)")
        }
    }
}

/// The result of an attempt to verify an X.509 certificate, with associated metadata if the certificate was successfully verified.
public enum NIOSSLVerificationResultWithMetadata: Sendable, Hashable {
    /// The certificate was successfully verified; the associated value contains metadata captured during verification.
    case certificateVerified(VerificationMetadata)

    /// The certificate was not verified.
    case failed
}

/// The metadata captured during the verification of an X.509 certificate.
public struct VerificationMetadata: Sendable, Hashable {
    /// A container for the validated certificate chain: an array of certificates forming a verified and ordered chain
    /// of trust, starting from the peer's leaf certificate to a trusted root certificate.
    public var validatedCertificateChain: ValidatedCertificateChain?

    /// Creates an instance with the peer's *validated* certificate chain.
    ///
    /// - Parameter validatedCertificateChain: An optional *validated* certificate chain. If provided, it must **only**
    /// contain the **validated** chain of trust that was built and verified from the certificates presented by the peer.
    public init(_ validatedCertificateChain: ValidatedCertificateChain?) {
        self.validatedCertificateChain = validatedCertificateChain
    }
}

/// A legacy custom verification callback invoked once per certificate in the peer's chain.
///
/// BoringSSL usually calls this callback multiple times per connection — once for each certificate
/// in the peer's complete certificate chain (including the root CA), proceeding from root to leaf —
/// passing:
///
/// 1. BoringSSL's verification result for the certificate.
/// 2. The ``NIOSSLCertificate`` at that level of the chain.
///
/// Because this callback runs synchronously on the event loop, you must not block, wait, or return
/// an `EventLoopFuture`. Ensure it doesn't cause any `ChannelHandler` to call back into the
/// ``NIOSSLHandler`` that triggered it --- reentrant calls into BoringSSL aren't supported and
/// cause undefined behavior.
///
/// In general, restrict work inside this callback to cryptographic checks, logging, or storing the
/// ``NIOSSLCertificate`` for later inspection after handshake completion or `channelInactive`.
///
/// > Warning: This callback uses legacy OpenSSL semantics and is complex to use safely. Prefer
/// > ``NIOSSLCustomVerificationCallback``, which receives the full certificate chain at once and
/// > supports asynchronous verification.
public typealias NIOSSLVerificationCallback = (NIOSSLVerificationResult, NIOSSLCertificate) -> NIOSSLVerificationResult

/// A custom verification callback that overrides BoringSSL's certificate verification logic.
///
/// SwiftNIO SSL calls this callback at most once per connection attempt, passing:
///
/// 1. The certificate chain presented by the peer, in the order presented (leaf certificate first).
/// 2. An `EventLoopPromise` to complete with the verification result.
///
/// Because this callback runs on the event loop, you must not block or wait. You can perform
/// asynchronous work off the event loop and complete the `EventLoopPromise` when verification
/// finishes.
///
/// Ensure this callback doesn't cause any `ChannelHandler` to call back synchronously into the
/// ``NIOSSLHandler`` that triggered it --- reentrant calls into BoringSSL aren't supported and
/// cause undefined behavior. Calling into ``NIOSSLHandler`` after leaving the event loop context
/// is safe.
///
/// > Warning: Setting this callback overrides _all_ certificate verification logic provided by
/// > BoringSSL.
public typealias NIOSSLCustomVerificationCallback = ([NIOSSLCertificate], EventLoopPromise<NIOSSLVerificationResult>) ->
    Void

/// A custom verification callback that overrides BoringSSL's verification logic and returns validated chain metadata.
///
/// Like ``NIOSSLCustomVerificationCallback``, SwiftNIO SSL calls this callback at most once per
/// connection attempt, passing:
///
/// 1. The certificate chain presented by the peer, in the order presented (leaf certificate first).
/// 2. An `EventLoopPromise` to complete with a ``NIOSSLVerificationResultWithMetadata`` carrying
///    the validated certificate chain.
///
/// Because this callback runs on the event loop, you must not block or wait. You can perform
/// asynchronous work off the event loop and complete the `EventLoopPromise` when verification
/// finishes. Ensure this callback doesn't cause any `ChannelHandler` to call back synchronously
/// into the ``NIOSSLHandler`` that triggered it — reentrant calls into BoringSSL aren't supported
/// and cause undefined behavior. Calling into ``NIOSSLHandler`` after leaving the event loop
/// context is safe.
///
/// > Warning: Setting this callback overrides _all_ certificate verification logic provided by
/// > BoringSSL. Derive a validated chain *within* this callback (fetching any needed intermediate
/// > certificates). The validated chain you return **must** form a verified path to a trusted root;
/// > don't assume the peer's presented certificates are valid.
public typealias NIOSSLCustomVerificationCallbackWithMetadata = (
    [NIOSSLCertificate],
    EventLoopPromise<NIOSSLVerificationResultWithMetadata>
) -> Void

/// A verification callback that runs after BoringSSL's certificate verification succeeds.
///
/// SwiftNIO SSL calls this callback with:
/// 1. The verified leaf certificate from the peer's certificate chain.
/// 2. The channel to which the certificate belongs.
///
/// The handshake succeeds only if the returned future succeeds.
///
/// > Warning: This underscored API isn't stable and can change without notice.
public typealias _NIOAdditionalPeerCertificateVerificationCallback = (NIOSSLCertificate, Channel) -> EventLoopFuture<
    Void
>

/// A callback for logging TLS session keys.
///
/// Tools such as Wireshark can decrypt captured TLS traffic when given session keys in
/// `SSLKEYLOGFILE` format. When set, SwiftNIO SSL calls this callback once per secret with a
/// `ByteBuffer` containing the formatted line and trailing newline.
///
/// > Warning: Logging session keys compromises the secrecy of your TLS connections. Enable this
/// > callback only when you control access to the logged secrets.
public typealias NIOSSLKeyLogCallback = @Sendable (ByteBuffer) -> Void

/// An object that provides helpers for working with a NIOSSLKeyLogCallback
internal struct KeyLogCallbackManager {
    private var callback: NIOSSLKeyLogCallback

    init(callback: @escaping NIOSSLKeyLogCallback) {
        self.callback = callback
    }
}

extension KeyLogCallbackManager {
    /// Called to log a string to the user.
    func log(_ stringPointer: UnsafePointer<CChar>) {
        let len = strlen(stringPointer)

        // We don't cache this because `log` can be called from arbitrary threads concurrently.
        var scratchBuffer = ByteBufferAllocator().buffer(capacity: len + 1)

        let bufferPointer = UnsafeRawBufferPointer(start: stringPointer, count: Int(len))
        scratchBuffer.writeBytes(bufferPointer)
        scratchBuffer.writeInteger(UInt8(ascii: "\n"))
        self.callback(scratchBuffer)
    }
}

/// Pre-shared key context passed to the server identity provider callback.
public struct PSKServerContext: Sendable, Hashable {
    /// An optional identity hint provided to the client by the server.
    public let hint: String?
    /// The identity provided by the client to the server.
    public let clientIdentity: String
    /// The maximum length of the returned pre-shared key.
    public let maxPSKLength: Int

    /// Creates a server pre-shared key context.
    ///
    /// - Parameters:
    ///   - hint: An optional identity hint provided to the client.
    ///   - clientIdentity: The identity received from the client.
    ///   - maxPSKLength: The maximum length of the pre-shared key.
    public init(hint: String?, clientIdentity: String, maxPSKLength: Int) {
        self.hint = hint
        self.clientIdentity = clientIdentity
        self.maxPSKLength = maxPSKLength
    }
}

/// Pre-shared key context passed to the client identity provider callback.
public struct PSKClientContext: Sendable, Hashable {
    /// An optional identity hint provided by the server to the client.
    public let hint: String?
    /// The maximum length of the returned pre-shared key.
    public let maxPSKLength: Int

    /// Creates a client pre-shared key context.
    ///
    /// - Parameters:
    ///   - hint: An optional identity hint provided by the server.
    ///   - maxPSKLength: The maximum length of the pre-shared key.
    public init(hint: String?, maxPSKLength: Int) {
        self.hint = hint
        self.maxPSKLength = maxPSKLength
    }
}

/// A server pre-shared key identity response returned from the provider callback.
public struct PSKServerIdentityResponse: Sendable {
    /// The negotiated pre-shared key.
    public var key: NIOSSLSecureBytes

    /// Creates a server pre-shared key identity response.
    ///
    /// - Parameters:
    ///   - key: The negotiated pre-shared key.
    public init(key: NIOSSLSecureBytes) {
        self.key = key
    }
}

/// A client pre-shared key identity response returned from the provider callback.
public struct PSKClientIdentityResponse: Sendable {
    /// The negotiated pre-shared key.
    public var key: NIOSSLSecureBytes

    /// The identity associated with the pre-shared key.
    public var identity: String

    /// Creates a client pre-shared key identity response.
    ///
    /// - Parameters:
    ///   - key: The negotiated pre-shared key.
    ///   - identity: The identity associated with the pre-shared key.
    public init(key: NIOSSLSecureBytes, identity: String) {
        self.key = key
        self.identity = identity
    }
}

/// Values extracted from client hello extensions during the TLS handshake.
///
/// Inspect these values inside ``NIOSSLContextCallback`` to adjust TLS handshake behavior
/// dynamically.
public struct NIOSSLClientExtensionValues: Hashable, Sendable {

    /// The hostname from the Server Name Indication (SNI) extension, if present.
    ///
    /// Use this value when serving multiple virtual hosts to select the matching certificate chain
    /// and private key for the handshake.
    public var serverHostname: String?

    /// Creates a client extension values container.
    ///
    /// - Parameters:
    ///   - serverHostname: The hostname value from the SNI extension.
    public init(serverHostname: String?) {
        self.serverHostname = serverHostname
    }
}

/// Changes to the TLS configuration applied after processing client hello extensions.
public struct NIOSSLContextConfigurationOverride: Sendable {

    /// The replacement certificate chain to use for the handshake.
    public var certificateChain: [NIOSSLCertificateSource]?

    /// The replacement private key to use for the handshake.
    public var privateKey: NIOSSLPrivateKeySource?

    public init() {}
}

extension NIOSSLContextConfigurationOverride {

    /// An empty override indicating no configuration changes.
    ///
    /// Return this value from ``NIOSSLContextCallback`` when the default context needs no changes.
    public static let noChanges = Self()
}

/// A callback that supplies dynamic TLS configuration overrides per handshake.
///
/// When set, SwiftNIO SSL calls this callback once per TLS client hello with a
/// ``NIOSSLClientExtensionValues`` containing the requested hostname. Complete the promise with a
/// ``NIOSSLContextConfigurationOverride`` to apply changes to the handshake configuration.
public typealias NIOSSLContextCallback =
    @Sendable (
        NIOSSLClientExtensionValues, EventLoopPromise<NIOSSLContextConfigurationOverride>
    ) -> Void

/// A struct that provides helpers for working with a NIOSSLContextCallback.
internal struct CustomContextManager: Sendable {
    private let callback: NIOSSLContextCallback

    private var state: State

    init(callback: @escaping NIOSSLContextCallback) {
        self.callback = callback
        self.state = .notStarted
    }
}

extension CustomContextManager {
    private enum State {
        case notStarted

        case pendingResult

        case complete(Result<NIOSSLContextConfigurationOverride, Error>)
    }
}

extension CustomContextManager {
    internal var loadContextError: (any Error)? {
        switch self.state {
        case .complete(.failure(let error)):
            return error
        default:
            return nil
        }
    }
}

extension CustomContextManager {
    mutating func loadContext(ssl: OpaquePointer) -> Result<NIOSSLContextConfigurationOverride, Error>? {
        switch state {
        case .pendingResult:
            // In the pending case we return nil
            return nil
        case .complete(let result):
            // In the complete we can return our result
            return result
        case .notStarted:
            // Load the attached connection so we can resume handshake when future resolves
            let connection = SSLConnection.loadConnectionFromSSL(ssl)

            guard let eventLoop = connection.eventLoop else {
                preconditionFailure(
                    """
                        SSL_CTX_set_cert_cb was executed without an event loop assigned to the connection.
                        This should not be possible, please file an issue.
                    """
                )
            }

            // Construct extension values to be passed to callback
            let cServerHostname = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name)
            let serverHostname = cServerHostname.map { String(cString: $0) }
            let values = NIOSSLClientExtensionValues(serverHostname: serverHostname)

            // Before invoking the user callback we can update our state to pending
            self.state = .pendingResult

            // We're responsible for creating the promise and the user provided callback will fulfill it
            let promise = eventLoop.makePromise(of: NIOSSLContextConfigurationOverride.self)
            self.callback(values, promise)

            promise.futureResult.assumeIsolated().whenComplete { result in
                // Ensure we execute any completion on the next event loop tick
                // This ensures that we suspend before calling resume
                eventLoop.assumeIsolated().execute {
                    connection.customContextManager?.state = .complete(result)
                    connection.parentHandler?.resumeHandshake()
                }
            }

            return nil
        }
    }

    mutating func setLoadContextError(_ error: any Error) {
        self.state = .complete(.failure(error))
    }
}

/// A callback that provides a pre-shared key on the client side from a hint string.
///
/// SwiftNIO SSL calls this callback synchronously on the event loop with the PSK hint. Because it
/// can't return a future or perform I/O on the event loop, keep lookups fast.
public typealias NIOPSKClientIdentityCallback = @Sendable (String) throws -> PSKClientIdentityResponse

/// A callback that provides a pre-shared key on the client side from a client context.
///
/// SwiftNIO SSL calls this callback synchronously on the event loop with a ``PSKClientContext``
/// that includes the optional server hint. Because it can't return a future or perform I/O on the
/// event loop, keep lookups fast.
public typealias NIOPSKClientIdentityProvider = @Sendable (PSKClientContext) throws -> PSKClientIdentityResponse

/// A callback that provides a pre-shared key on the server side from a hint and client identity.
///
/// SwiftNIO SSL calls this callback synchronously on the event loop with the server's PSK hint and
/// the client's PSK identity. Because it can't return a future or perform I/O on the event loop,
/// keep lookups fast.
public typealias NIOPSKServerIdentityCallback = @Sendable (String, String) throws -> PSKServerIdentityResponse

/// A callback that provides a pre-shared key on the server side from a server context.
///
/// SwiftNIO SSL calls this callback synchronously on the event loop with a ``PSKServerContext``
/// containing the optional hint and the client's PSK identity. Because it can't return a future or
/// perform I/O on the event loop, keep lookups fast.
public typealias NIOPSKServerIdentityProvider = @Sendable (PSKServerContext) throws -> PSKServerIdentityResponse

/// Allow internally to maintain the compatibility with the deprecated callback
internal enum _NIOPSKServerIdentityProvider {
    case callback(NIOPSKServerIdentityCallback)
    case provider(NIOPSKServerIdentityProvider)
}

/// Allow internally to maintain the compatibility with the deprecated callback
internal enum _NIOPSKClientIdentityProvider {
    case callback(NIOPSKClientIdentityCallback)
    case provider(NIOPSKClientIdentityProvider)
}

/// A struct that provides helpers for working with a NIOSSLCustomVerificationCallback.
internal struct CustomVerifyManager {
    private var callback: CallbackType

    private var result: PendingResult = .notStarted

    /// Contains the metadata that the callback returned. As such, this property will *only* contain a value if
    /// `self.result` is `.complete` (and if the callback promise returns metadata).
    var verificationMetadata: VerificationMetadata?

    init(callback: @escaping NIOSSLCustomVerificationCallback) {
        self.callback = .public(callback)
    }

    init(callback: @escaping NIOSSLCustomVerificationCallbackWithMetadata) {
        self.callback = .publicWithMetadata(callback)
    }

    init(callback: @escaping InternalCallback) {
        self.callback = .internal(callback)
    }
}

extension CustomVerifyManager {
    fileprivate enum PendingResult: Hashable {
        case notStarted

        case pendingResult

        case complete(NIOSSLVerificationResult)

        case completeWithMetadata(NIOSSLVerificationResultWithMetadata)
    }

    fileprivate protocol PendingResultConvertible {
        static func pendingResult(_ result: Result<Self, any Error>) -> PendingResult
    }
}

extension CustomVerifyManager {
    mutating func process(on connection: SSLConnection) -> ssl_verify_result_t {
        // First, check if we have a result.
        switch self.result {
        case .complete(.certificateVerified):
            return ssl_verify_ok
        case .completeWithMetadata(.certificateVerified(let metadata)):
            // Extract the metadata and store it within `self`.
            self.verificationMetadata = metadata
            return ssl_verify_ok
        case .complete(.failed), .completeWithMetadata(.failed):
            return ssl_verify_invalid
        case .pendingResult:
            // Ask me again.
            return ssl_verify_retry
        case .notStarted:
            // The rest of this method handles this case.
            break
        }

        self.result = .pendingResult

        // Ok, no result. We must invoke the callback.
        self.callback.invoke(on: connection)

        return ssl_verify_retry
    }
}

extension CustomVerifyManager {
    private enum CallbackType {
        case `public`(NIOSSLCustomVerificationCallback)
        case publicWithMetadata(NIOSSLCustomVerificationCallbackWithMetadata)
        case `internal`(InternalCallback)

        // Prepares the promise that will be provided as an argument to the callback.
        private static func preparePromise<CallbackResult: PendingResultConvertible>(
            on connection: SSLConnection
        ) -> EventLoopPromise<CallbackResult> {
            // We need a promise for the user to use to supply a result.
            guard let eventLoop = connection.eventLoop else {
                // No event loop. We cannot possibly be negotiating here.
                preconditionFailure("No event loop present")
            }

            let promise = eventLoop.makePromise(of: CallbackResult.self)

            // We need to attach our "do the thing" callback. This will always invoke the "ask me again" API, and it will do so in a separate
            // event loop tick to avoid awkward re-entrancy with this method.
            promise.futureResult.assumeIsolated().whenComplete { result in
                // When we complete here we need to set our result state, and then ask to respin certificate verification.
                // If we can't respin verification because we've dropped the parent handler, that's fine, no harm no foul.
                // For that reason, we tolerate both the verify manager and the parent handler being nil.
                eventLoop.assumeIsolated().execute {
                    // Note that we don't close over self here: that's to deal with the fact that this is a struct, and we don't want to
                    // escape the mutable ownership of self.
                    precondition(
                        connection.customVerificationManager == nil
                            || connection.customVerificationManager?.result == .some(.pendingResult)
                    )
                    connection.customVerificationManager?.result = CallbackResult.pendingResult(result)
                    connection.parentHandler?.resumeHandshake()
                }
            }

            return promise
        }

        /// For user-supplied callbacks we need to give them public types. For internal ones, we just pass the
        /// `EventLoopPromise` object through.
        func invoke(on connection: SSLConnection) {
            switch self {
            case .internal(let internalCallback):
                let promise: EventLoopPromise<NIOSSLVerificationResult> = Self.preparePromise(on: connection)

                internalCallback(promise)
            case .public(let callback):
                let promise: EventLoopPromise<NIOSSLVerificationResult> = Self.preparePromise(on: connection)

                do {
                    callback(try connection.peerCertificateChain(), promise)
                } catch {
                    promise.fail(error)
                }
            case .publicWithMetadata(let callback):
                let promise: EventLoopPromise<NIOSSLVerificationResultWithMetadata> = Self.preparePromise(
                    on: connection
                )

                do {
                    callback(try connection.peerCertificateChain(), promise)
                } catch {
                    promise.fail(error)
                }
            }
        }
    }

    internal typealias InternalCallback = (EventLoopPromise<NIOSSLVerificationResult>) -> Void
}

extension NIOSSLVerificationResult: CustomVerifyManager.PendingResultConvertible {
    fileprivate static func pendingResult(_ result: Result<Self, Error>) -> CustomVerifyManager.PendingResult {
        switch result {
        case .success(let s):
            .complete(s)
        case .failure:
            .complete(.failed)
        }
    }
}

extension NIOSSLVerificationResultWithMetadata: CustomVerifyManager.PendingResultConvertible {
    fileprivate static func pendingResult(_ result: Result<Self, Error>) -> CustomVerifyManager.PendingResult {
        switch result {
        case .success(let s):
            .completeWithMetadata(s)
        case .failure:
            .completeWithMetadata(.failed)
        }
    }
}

/// A verified and ordered certificate chain from the peer's leaf certificate to a trusted root.
public struct ValidatedCertificateChain: Sendable, Collection, RandomAccessCollection, Hashable {
    let validatedChain: [NIOSSLCertificate]

    public typealias Index = Int
    public typealias Element = NIOSSLCertificate

    public var startIndex: Index { self.validatedChain.startIndex }
    public var endIndex: Index { self.validatedChain.endIndex }

    public subscript(index: Index) -> Element {
        self.validatedChain[index]
    }

    public func index(after i: Index) -> Index {
        self.validatedChain.index(after: i)
    }

    /// Creates a validated certificate chain from an array of certificates forming a verified trust path.
    ///
    /// - Parameter validatedChain: An array of ``NIOSSLCertificate`` values forming the verified,
    ///   ordered trust path from the peer's leaf certificate (first) through intermediates to a
    ///   trusted root certificate (last).
    ///
    /// > Important: Don't pass the unverified certificates presented by the peer directly; the
    /// > array *must* represent a fully validated and trusted chain.
    ///
    /// - Precondition: `validatedChain` must contain at least one certificate.
    public init(_ validatedChain: [NIOSSLCertificate]) {
        precondition(validatedChain.count > 0, "The provided validated chain must have at least one certificate")
        self.validatedChain = validatedChain
    }

    /// The first certificate in the chain (the leaf certificate).
    public var leaf: NIOSSLCertificate {
        // We can safely force unwrap: the initializer enforces at least one element in `validatedChain`
        self.validatedChain.first!
    }
}
