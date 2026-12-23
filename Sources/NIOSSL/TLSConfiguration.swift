//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2017-2025 Apple Inc. and the SwiftNIO project authors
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

/// Known and supported TLS versions.
public enum TLSVersion: Sendable {
    case tlsv1
    case tlsv11
    case tlsv12
    case tlsv13
}

/// Sources from which SwiftNIO SSL can obtain certificates.
public enum NIOSSLCertificateSource: Hashable, Sendable {
    @available(
        *,
        deprecated,
        message:
            "Use 'NIOSSLCertificate.fromPEMFile(_:)' to load the certificate(s) and use the '.certificate(NIOSSLCertificate)' case to provide them as a source"
    )
    case file(String)
    case certificate(NIOSSLCertificate)
}

/// Sources from which SwiftNIO SSL can obtain private keys.
public enum NIOSSLPrivateKeySource: Hashable {
    /// Path to a PEM or ASN.1 file containing a private key.
    ///
    /// File extension | Expected file format
    /// ---------------|---------------------
    /// `.pem`         | PEM
    /// `.der`, `.key` | ASN.1
    @available(*, deprecated, message: "Use 'NIOSSLPrivateKeySource.privateKey(NIOSSLPrivateKey)' to set private key")
    case file(String)

    /// A loaded private key.
    case privateKey(NIOSSLPrivateKey)
}

extension NIOSSLPrivateKeySource: Sendable {}

/// Sources from which SwiftNIO SSL can obtain a trust store.
public enum NIOSSLTrustRoots: Hashable, Sendable {
    /// A path to a PEM file of CA certificates, or a directory containing PEM CA certificate files.
    ///
    /// When you specify a file path, the file can contain multiple CA certificates delimited by:
    ///
    /// ```
    /// -----BEGIN CERTIFICATE-----
    /// ... (CA certificate in base64 encoding) ...
    /// -----END CERTIFICATE-----
    /// ```
    ///
    /// You can include text before, between, and after certificates --- for example, certificate
    /// descriptions. When you specify a directory path, each file in the directory contains one
    /// CA certificate in PEM format.
    case file(String)

    /// A list of certificates.
    case certificates([NIOSSLCertificate])

    /// The system default root of trust.
    case `default`

    internal init(from trustRoots: NIOSSLAdditionalTrustRoots) {
        switch trustRoots {
        case .file(let path):
            self = .file(path)
        case .certificates(let certs):
            self = .certificates(certs)
        }
    }
}

/// Sources from which SwiftNIO SSL can obtain additional trust roots.
public enum NIOSSLAdditionalTrustRoots: Hashable, Sendable {
    /// A path to a PEM file or directory of CA certificates.
    ///
    /// See ``NIOSSLTrustRoots/file(_:)``.
    case file(String)

    /// A list of CA certificates.
    ///
    /// See ``NIOSSLTrustRoots/certificates(_:)``.
    case certificates([NIOSSLCertificate])
}

/// TLS cipher suites represented by their RFC code points.
public struct NIOTLSCipher: RawRepresentable, Hashable, Sendable {
    /// Creates a TLS cipher from its RFC code point.
    public init(rawValue: UInt16) {
        self.rawValue = rawValue
    }

    /// Creates a TLS cipher from its unlabeled RFC code point.
    public init(_ rawValue: RawValue) {
        self.rawValue = rawValue
    }

    /// The RFC code point for the given cipher.
    public var rawValue: UInt16
    public typealias RawValue = UInt16

    public static let TLS_RSA_WITH_AES_128_CBC_SHA = NIOTLSCipher(rawValue: 0x2F)
    public static let TLS_RSA_WITH_AES_256_CBC_SHA = NIOTLSCipher(rawValue: 0x35)
    public static let TLS_PSK_WITH_AES_128_CBC_SHA = NIOTLSCipher(rawValue: 0x8C)
    public static let TLS_PSK_WITH_AES_256_CBC_SHA = NIOTLSCipher(rawValue: 0x8D)
    public static let TLS_RSA_WITH_AES_128_GCM_SHA256 = NIOTLSCipher(rawValue: 0x9C)
    public static let TLS_RSA_WITH_AES_256_GCM_SHA384 = NIOTLSCipher(rawValue: 0x9D)
    public static let TLS_AES_128_GCM_SHA256 = NIOTLSCipher(rawValue: 0x1301)
    public static let TLS_AES_256_GCM_SHA384 = NIOTLSCipher(rawValue: 0x1302)
    public static let TLS_CHACHA20_POLY1305_SHA256 = NIOTLSCipher(rawValue: 0x1303)
    public static let TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA = NIOTLSCipher(rawValue: 0xC009)
    public static let TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA = NIOTLSCipher(rawValue: 0xC00A)
    public static let TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA = NIOTLSCipher(rawValue: 0xC013)
    public static let TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA = NIOTLSCipher(rawValue: 0xC014)
    public static let TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA = NIOTLSCipher(rawValue: 0xC035)
    public static let TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA = NIOTLSCipher(rawValue: 0xC036)
    public static let TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = NIOTLSCipher(rawValue: 0xC02B)
    public static let TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 = NIOTLSCipher(rawValue: 0xC02C)
    public static let TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = NIOTLSCipher(rawValue: 0xC02F)
    public static let TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 = NIOTLSCipher(rawValue: 0xC030)
    public static let TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 = NIOTLSCipher(rawValue: 0xCCA8)
    public static let TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 = NIOTLSCipher(rawValue: 0xCCA9)

    var standardName: String {
        let boringSSLCipher = SSL_get_cipher_by_value(self.rawValue)
        return String(cString: SSL_CIPHER_standard_name(boringSSLCipher))
    }
}

/// Available elliptic and post-quantum curves for TLS key exchange.
public struct NIOTLSCurve: RawRepresentable, Hashable, Sendable {
    /// Creates a TLS curve from its RFC code point.
    public init(rawValue: UInt16) {
        self.rawValue = rawValue
    }

    /// Creates a TLS curve from its unlabeled RFC code point.
    public init(_ rawValue: RawValue) {
        self.rawValue = rawValue
    }

    /// The RFC code point for the given curve.
    public var rawValue: UInt16
    public typealias RawValue = UInt16

    public static let secp256r1 = NIOTLSCurve(rawValue: 0x17)
    public static let secp384r1 = NIOTLSCurve(rawValue: 0x18)
    public static let secp521r1 = NIOTLSCurve(rawValue: 0x19)
    public static let x25519 = NIOTLSCurve(rawValue: 0x1D)
    public static let x448 = NIOTLSCurve(rawValue: 0x1E)
    public static let x25519_MLKEM768 = NIOTLSCurve(rawValue: 0x11EC)
}

/// Formats NIOSSL supports for serializing keys and certificates.
public enum NIOSSLSerializationFormats: Sendable {
    case pem
    case der
}

/// Certificate verification modes.
public enum CertificateVerification: Sendable {
    public struct NoneOptions: Sendable, Equatable, Hashable {
        /// A Boolean value that indicates whether to validate certificates if the peer presents them.
        ///
        /// The peer doesn't have to present certificates, but when this property is `true`, any
        /// certificates the peer offers must pass validation.
        public var validatePresentedCertificates: Bool

        fileprivate init() {
            // Backwards-compatible
            self.validatePresentedCertificates = false
        }
    }

    /// Accepts connections without requiring a client certificate.
    ///
    /// Access this case through ``none`` or ``optionalVerification``.
    case none(NoneOptions)

    /// Validates certificates against the trust store without checking the hostname.
    case noHostnameVerification

    /// Validates certificates against the trust store and verifies the remote service's hostname.
    case fullVerification
}

extension CertificateVerification {
    /// Validates certificates if the peer presents them, while accepting connections without certificates.
    ///
    /// If the peer presents certificates, they must pass validation. If the peer doesn't present
    /// certificates, SwiftNIO SSL accepts the connection.
    public static var optionalVerification: CertificateVerification {
        var options = NoneOptions()
        options.validatePresentedCertificates = true
        return .none(options)
    }

    /// All certificate verification disabled.
    public static var none: CertificateVerification {
        .none(NoneOptions())
    }
}

extension CertificateVerification: Hashable {
    // empty
}

extension CertificateVerification {
    /// Whether this mode requires the peer to present a certificate.
    ///
    /// This must stay in sync with the BoringSSL verification setup in `NIOSSLContext`: only the
    /// modes that map to `SSL_VERIFY_FAIL_IF_NO_PEER_CERT` require a certificate.
    internal var requiresPeerCertificate: Bool {
        switch self {
        case .fullVerification, .noHostnameVerification:
            return true
        case .none:
            return false
        }
    }
}

/// Support levels for TLS renegotiation.
///
/// Leave renegotiation disabled unless you strictly need it. Only TLS 1.2 and earlier support
/// renegotiation, and SwiftNIO SSL disallows most uses. The only supported use case is
/// post-connection authentication *as a client*; SwiftNIO SSL doesn't support initiating
/// renegotiation.
public enum NIORenegotiationSupport: Sendable {
    /// Disallows TLS renegotiation. This is the default and recommended setting.
    case none

    /// Allows renegotiation once. Use this setting if you must support renegotiation.
    case once

    /// Allows repeated renegotiation. Avoid this setting when possible.
    case always
}

/// Signature algorithms defined in TLS 1.3.
public struct SignatureAlgorithm: RawRepresentable, Hashable, Sendable {

    public typealias RawValue = UInt16
    public var rawValue: UInt16

    public init(rawValue: UInt16) {
        self.rawValue = rawValue
    }

    public static let rsaPkcs1Sha1 = SignatureAlgorithm(rawValue: 0x0201)
    public static let rsaPkcs1Sha256 = SignatureAlgorithm(rawValue: 0x0401)
    public static let rsaPkcs1Sha384 = SignatureAlgorithm(rawValue: 0x0501)
    public static let rsaPkcs1Sha512 = SignatureAlgorithm(rawValue: 0x0601)
    public static let ecdsaSha1 = SignatureAlgorithm(rawValue: 0x0203)
    public static let ecdsaSecp256R1Sha256 = SignatureAlgorithm(rawValue: 0x0403)
    public static let ecdsaSecp384R1Sha384 = SignatureAlgorithm(rawValue: 0x0503)
    public static let ecdsaSecp521R1Sha512 = SignatureAlgorithm(rawValue: 0x0603)
    public static let rsaPssRsaeSha256 = SignatureAlgorithm(rawValue: 0x0804)
    public static let rsaPssRsaeSha384 = SignatureAlgorithm(rawValue: 0x0805)
    public static let rsaPssRsaeSha512 = SignatureAlgorithm(rawValue: 0x0806)
    public static let ed25519 = SignatureAlgorithm(rawValue: 0x0807)
}

/// A secure default configuration of cipher suites for TLS 1.2 and earlier.
///
/// The goal of this cipher suite string is:
/// - Prefer cipher suites that offer Perfect Forward Secrecy (DHE/ECDHE)
/// - Prefer ECDH(E) to DH(E) for performance.
/// - Prefer any AEAD cipher suite over non-AEAD suites for better performance and security
/// - Prefer AES-GCM over ChaCha20 because hardware-accelerated AES is common
/// - Disable NULL authentication and encryption and any appearance of MD5
public let defaultCipherSuites = [
    "ECDH+AESGCM",
    "ECDH+CHACHA20",
    "DH+AESGCM",
    "DH+CHACHA20",
    "ECDH+AES256",
    "DH+AES256",
    "ECDH+AES128",
    "DH+AES",
    "RSA+AESGCM",
    "RSA+AES",
    "!aNULL",
    "!eNULL",
    "!MD5",
].joined(separator: ":")

/// Encodes a string to the wire format of an ALPN identifier. These MUST be ASCII, and so
/// this routine will crash the program if they aren't, as these are always user-supplied
/// strings.
internal func encodeALPNIdentifier(identifier: String) -> [UInt8] {
    var encodedIdentifier = [UInt8]()
    encodedIdentifier.append(UInt8(identifier.utf8.count))

    for codePoint in identifier.unicodeScalars {
        encodedIdentifier.append(contentsOf: Unicode.ASCII.encode(codePoint)!)
    }

    return encodedIdentifier
}

/// Decodes a string from the wire format of an ALPN identifier. These MUST be correctly
/// formatted ALPN identifiers, and so this routine will crash the program if they aren't.
internal func decodeALPNIdentifier(identifier: [UInt8]) -> String {
    String(decoding: identifier[1..<identifier.count], as: Unicode.ASCII.self)
}

/// Configuration for TLS connections in SwiftNIO programs.
public struct TLSConfiguration {
    /// A default TLS configuration for client use.
    public static let clientDefault = TLSConfiguration.makeClientConfiguration()

    /// The minimum TLS version allowed during negotiation.
    ///
    /// Defaults to ``TLSVersion/tlsv1``.
    public var minimumTLSVersion: TLSVersion

    /// The maximum TLS version allowed during negotiation, or nil for no upper limit.
    ///
    /// Defaults to `nil`.
    public var maximumTLSVersion: TLSVersion?

    /// The pre-TLS 1.3 cipher suites supported by this configuration, in OpenSSL cipher string format.
    ///
    /// You can't configure TLS 1.3 cipher suites.
    public var cipherSuites: String = defaultCipherSuites

    /// The TLS curves supported by this configuration, or nil to use the built-in default set.
    public var curves: [NIOTLSCurve]?

    /// The pre-TLS 1.3 cipher suites represented as typed cipher values.
    ///
    /// Sets the underlying ``cipherSuites`` string from ``NIOTLSCipher`` values.
    public var cipherSuiteValues: [NIOTLSCipher] {
        get {
            guard let sslContext = try? NIOSSLContext(configuration: self) else {
                return []
            }
            return sslContext.cipherSuites
        }
        set {
            let assignedCiphers = newValue.map { $0.standardName }
            self.cipherSuites = assignedCiphers.joined(separator: ":")
        }
    }

    /// Allowed signature algorithms for verification, or nil to use the built-in default set.
    public var verifySignatureAlgorithms: [SignatureAlgorithm]?

    /// Allowed signature algorithms for signing, or nil to use the built-in default set.
    public var signingSignatureAlgorithms: [SignatureAlgorithm]?

    /// The verification mode applied to remote certificates.
    public var certificateVerification: CertificateVerification

    /// The trust roots used to validate certificates.
    ///
    /// Provide this property only when validating certificates.
    ///
    /// When certificate validation is enabled and ``trustRoots`` is `nil`, SwiftNIO SSL uses the
    /// system default root of trust (equivalent to ``NIOSSLTrustRoots/default``). If you pass a
    /// directory path, format the directory with `c_rehash` (`HHHHHHHH.D` symlinks).
    ///
    /// > Note: Your choice of trust roots determines which certificate validation backend runs.
    /// > See <doc:trust-roots-behavior> for platform-specific behavior.
    public var trustRoots: NIOSSLTrustRoots?

    /// Additional trust roots used alongside the primary trust roots for certificate validation.
    ///
    /// > Note: Combining ``trustRoots`` and ``additionalTrustRoots`` affects which certificate
    /// > validation backend runs on Apple platforms. See <doc:trust-roots-behavior> for details.
    public var additionalTrustRoots: [NIOSSLAdditionalTrustRoots]

    /// The certificates to offer during negotiation; empty to offer no certificates.
    public var certificateChain: [NIOSSLCertificateSource]

    /// The private key associated with the leaf certificate.
    public var privateKey: NIOSSLPrivateKeySource?

    internal var _pskClientIdentityProvider: _NIOPSKClientIdentityProvider?
    internal var _pskServerIdentityProvider: _NIOPSKServerIdentityProvider?

    /// A pre-shared key client callback that returns a key and identity for a hint.
    @available(*, deprecated, message: "Deprecated in favor of pskClientProvider which can handle optional hint")
    public var pskClientCallback: NIOPSKClientIdentityCallback? {
        get {
            if case .callback(let callback) = self._pskClientIdentityProvider {
                return callback
            }
            return nil
        }
        set {
            self._pskClientIdentityProvider = newValue.flatMap({ .callback($0) })
        }
    }

    /// A callback that supplies a dynamic SSL context override based on the server name.
    public var sslContextCallback: NIOSSLContextCallback? = nil

    @available(*, deprecated, message: "Deprecated in favor of pskServerProvider which can handle optional hint")
    public var pskServerCallback: NIOPSKServerIdentityCallback? {
        get {
            if case .callback(let callback) = self._pskServerIdentityProvider {
                return callback
            }
            return nil
        }
        set {
            self._pskServerIdentityProvider = newValue.flatMap({ .callback($0) })
        }
    }

    /// A pre-shared key client provider that returns a key and identity for a client context.
    public var pskClientProvider: NIOPSKClientIdentityProvider? {
        get {
            if case .provider(let callback) = self._pskClientIdentityProvider {
                return callback
            }
            return nil
        }
        set {
            self._pskClientIdentityProvider = newValue.flatMap({ .provider($0) })
        }
    }

    /// A pre-shared key server provider that looks up a key from an optional hint and identity.
    public var pskServerProvider: NIOPSKServerIdentityProvider? {
        get {
            if case .provider(let callback) = self._pskServerIdentityProvider {
                return callback
            }
            return nil
        }
        set {
            self._pskServerIdentityProvider = newValue.flatMap({ .provider($0) })
        }
    }

    /// An optional pre-shared key hint used when creating the SSL context.
    public var pskHint: String? = nil

    /// The callback a client uses to choose the TLS 1.3 external pre-shared keys to offer to a server.
    ///
    /// When this is set, the connection requires TLS 1.3: the effective minimum TLS version is raised to
    /// ``TLSVersion/tlsv13``, and creating a ``NIOSSLContext`` fails if ``maximumTLSVersion`` is lower than that.
    /// Whether the client also accepts certificate handshakes is controlled by ``tls13PreSharedKeyPolicy``.
    ///
    /// The callback runs once per connection, before the ClientHello is sent. Every key it returns is offered in the
    /// ClientHello, so each key increases the size of the handshake.
    ///
    /// A configuration may set both this and ``tls13PreSharedKeyServerCallback``, to be used by both clients and
    /// servers. If it only sets ``tls13PreSharedKeyServerCallback``, it can't be used by clients. This is distinct from
    /// the TLS 1.2 PSK support provided by ``pskClientProvider``.
    public var tls13PreSharedKeyClientCallback: NIOTLS13PreSharedKeyClientCallback? = nil

    /// The callback a server uses to look up TLS 1.3 external pre-shared keys offered by a client.
    ///
    /// When this is set, the connection requires TLS 1.3: the effective minimum TLS version is raised to
    /// ``TLSVersion/tlsv13``, and creating a ``NIOSSLContext`` fails if ``maximumTLSVersion`` is lower than that.
    /// Whether the server also accepts certificate handshakes is controlled by ``tls13PreSharedKeyPolicy``.
    ///
    /// Servers configured with this callback do not issue TLS session tickets, so every connection performs
    /// a full handshake and re-checks the pre-shared key.
    ///
    /// This callback requires macOS 10.14.4, iOS 12.2, tvOS 12.2, watchOS 5.2, or later. On earlier versions,
    /// creating a ``NIOSSLContext`` fails.
    ///
    /// A configuration may set both this and ``tls13PreSharedKeyClientCallback``, to be used by both clients and
    /// servers. If it only sets ``tls13PreSharedKeyClientCallback``, it can't be used by servers. This is distinct from
    /// the TLS 1.2 PSK support provided by ``pskServerProvider``.
    public var tls13PreSharedKeyServerCallback: NIOTLS13PreSharedKeyServerCallback? = nil

    /// Which kinds of handshake a peer configured with TLS 1.3 pre-shared keys accepts.
    ///
    /// Has no effect unless ``tls13PreSharedKeyClientCallback`` or ``tls13PreSharedKeyServerCallback`` is set.
    /// Defaults to ``NIOTLS13PreSharedKeyPolicy/preSharedKeyOnly``.
    public var tls13PreSharedKeyPolicy: NIOTLS13PreSharedKeyPolicy = .preSharedKeyOnly

    /// An ordered list of ASCII ALPN identifiers to negotiate for the connection.
    ///
    /// Clients offer these protocols in the order specified. Servers match them in order against
    /// the client's offered protocols.
    public var applicationProtocols: [String] {
        get {
            self.encodedApplicationProtocols.map(decodeALPNIdentifier)
        }
        set {
            self.encodedApplicationProtocols = newValue.map(encodeALPNIdentifier)
        }
    }

    internal var encodedApplicationProtocols: [[UInt8]]

    /// The duration to wait after starting an orderly shutdown before performing an unclean shutdown.
    ///
    /// Defaults to 5 seconds.
    public var shutdownTimeout: TimeAmount

    /// A callback for logging TLS session keys.
    ///
    /// Use this callback to implement `SSLKEYLOGFILE` support.
    public var keyLogCallback: NIOSSLKeyLogCallback?

    /// The TLS renegotiation support mode for this configuration.
    public var renegotiationSupport: NIORenegotiationSupport

    /// A Boolean value that indicates whether the server sends CA names derived from trust roots for client authentication.
    ///
    /// Uses ``trustRoots`` to tell the client which CA-issued identity certificates the server
    /// accepts.
    public var sendCANameList: Bool

    private init(
        cipherSuiteValues: [NIOTLSCipher] = [],
        cipherSuites: String = defaultCipherSuites,
        verifySignatureAlgorithms: [SignatureAlgorithm]?,
        signingSignatureAlgorithms: [SignatureAlgorithm]?,
        minimumTLSVersion: TLSVersion,
        maximumTLSVersion: TLSVersion?,
        certificateVerification: CertificateVerification,
        trustRoots: NIOSSLTrustRoots,
        certificateChain: [NIOSSLCertificateSource],
        privateKey: NIOSSLPrivateKeySource?,
        applicationProtocols: [String],
        shutdownTimeout: TimeAmount,
        keyLogCallback: NIOSSLKeyLogCallback?,
        renegotiationSupport: NIORenegotiationSupport,
        additionalTrustRoots: [NIOSSLAdditionalTrustRoots],
        sendCANameList: Bool = false,
        sslContextCallback: NIOSSLContextCallback? = nil,
        pskClientProvider: NIOPSKClientIdentityProvider? = nil,
        pskServerProvider: NIOPSKServerIdentityProvider? = nil,
        pskHint: String? = nil
    ) {
        self.cipherSuites = cipherSuites
        self.verifySignatureAlgorithms = verifySignatureAlgorithms
        self.signingSignatureAlgorithms = signingSignatureAlgorithms
        self.minimumTLSVersion = minimumTLSVersion
        self.maximumTLSVersion = maximumTLSVersion
        self.trustRoots = trustRoots
        self.additionalTrustRoots = additionalTrustRoots
        self.certificateVerification = certificateVerification
        self.certificateChain = certificateChain
        self.privateKey = privateKey
        self.encodedApplicationProtocols = []
        self.shutdownTimeout = shutdownTimeout
        self.renegotiationSupport = renegotiationSupport
        self.sendCANameList = sendCANameList
        self.applicationProtocols = applicationProtocols
        self.keyLogCallback = keyLogCallback
        self.sslContextCallback = sslContextCallback
        self.pskClientProvider = pskClientProvider
        self.pskServerProvider = pskServerProvider
        self.pskHint = pskHint
        if !cipherSuiteValues.isEmpty {
            self.cipherSuiteValues = cipherSuiteValues
        }
    }
}

extension TLSConfiguration: Sendable {}

// MARK: BestEffortHashable

/// The raw representation of a closure: a function pointer plus a context pointer.
///
/// Closure values cannot safely be inspected byte-wise by passing them directly to a generic
/// parameter such as `withUnsafeBytes(of:)` or `unsafeBitCast(_:to:)`. Swift's calling
/// convention requires generic arguments in their maximally abstract form (arguments and
/// results passed indirectly), so a closure stored in its concrete form must be converted
/// before it can be passed. That conversion emits a "reabstraction thunk", and the thunk
/// needs a freshly heap-allocated box to capture the original function. The bytes that
/// reach the closure are then the thunk's pointer and the box's address — a new address on
/// every call — and never the closure that was actually stored.
///
/// The effect is that two byte-wise comparisons of the same closure can often disagree,
/// which turns `bestEffortEquals` into "never equal" for any configuration carrying a
/// callback.
///
/// Reading the words out of a concrete wrapper struct keeps the function away from any
/// generic parameter, so no thunk is emitted and the stored bytes are observed as they are.
private struct ClosureBits: Hashable {
    /// See ``ClosureBits``.
    private struct KeyLogCallbackBox {
        var callback: NIOSSLKeyLogCallback?
    }

    private struct SSLContextCallbackBox {
        var callback: NIOSSLContextCallback?
    }

    private struct TLS13PreSharedKeyClientCallbackBox {
        var callback: NIOTLS13PreSharedKeyClientCallback?
    }

    private struct TLS13PreSharedKeyServerCallbackBox {
        var callback: NIOTLS13PreSharedKeyServerCallback?
    }

    private var function: UInt
    private var context: UInt

    init(_ closure: NIOSSLKeyLogCallback?) {
        self.init(KeyLogCallbackBox(callback: closure))
    }

    init(_ closure: NIOSSLContextCallback?) {
        self.init(SSLContextCallbackBox(callback: closure))
    }

    init(_ closure: NIOTLS13PreSharedKeyClientCallback?) {
        self.init(TLS13PreSharedKeyClientCallbackBox(callback: closure))
    }

    init(_ closure: NIOTLS13PreSharedKeyServerCallback?) {
        self.init(TLS13PreSharedKeyServerCallbackBox(callback: closure))
    }

    // Never call this with the closure directly, only the boxes.
    private init(_ box: some Any) {
        precondition(MemoryLayout.size(ofValue: box) == 2 * MemoryLayout<UInt>.size)
        (self.function, self.context) = withUnsafeBytes(of: box) { raw in
            (
                raw.load(fromByteOffset: 0, as: UInt.self),
                raw.load(fromByteOffset: MemoryLayout<UInt>.size, as: UInt.self)
            )
        }
    }
}

extension TLSConfiguration {
    /// Returns a Boolean value that indicates whether two TLS configurations appear equal on a best-effort basis.
    ///
    /// This comparison is “best effort” because it compares closure pointer bytes for
    /// ``keyLogCallback`` and other callbacks.
    ///
    /// > Warning: Avoid using this method when exact equality is required; it can return false
    /// > negatives (though not false positives).
    public func bestEffortEquals(_ comparing: TLSConfiguration) -> Bool {
        let isKeyLoggerCallbacksEqual = ClosureBits(self.keyLogCallback) == ClosureBits(comparing.keyLogCallback)
        let isPSKClientProviderEqual = withUnsafeBytes(of: self._pskClientIdentityProvider) { pskClientProvider1 in
            withUnsafeBytes(of: comparing._pskClientIdentityProvider) { pskClientProvider2 in
                pskClientProvider1.elementsEqual(pskClientProvider2)
            }
        }
        let isPSKServerProviderEqual = withUnsafeBytes(of: self._pskServerIdentityProvider) { pskServerProvider1 in
            withUnsafeBytes(of: comparing._pskServerIdentityProvider) { pskServerProvider2 in
                pskServerProvider1.elementsEqual(pskServerProvider2)
            }
        }
        let isSSLContextCallbackEqual =
            ClosureBits(self.sslContextCallback) == ClosureBits(comparing.sslContextCallback)
        let isTLS13PreSharedKeyClientCallbackEqual =
            ClosureBits(self.tls13PreSharedKeyClientCallback) == ClosureBits(comparing.tls13PreSharedKeyClientCallback)
        let isTLS13PreSharedKeyServerCallbackEqual =
            ClosureBits(self.tls13PreSharedKeyServerCallback) == ClosureBits(comparing.tls13PreSharedKeyServerCallback)

        return self.minimumTLSVersion == comparing.minimumTLSVersion
            && self.maximumTLSVersion == comparing.maximumTLSVersion && self.cipherSuites == comparing.cipherSuites
            && self.curves == comparing.curves && self.verifySignatureAlgorithms == comparing.verifySignatureAlgorithms
            && self.signingSignatureAlgorithms == comparing.signingSignatureAlgorithms
            && self.certificateVerification == comparing.certificateVerification
            && self.trustRoots == comparing.trustRoots && self.additionalTrustRoots == comparing.additionalTrustRoots
            && self.certificateChain == comparing.certificateChain && self.privateKey == comparing.privateKey
            && self.encodedApplicationProtocols == comparing.encodedApplicationProtocols
            && self.shutdownTimeout == comparing.shutdownTimeout && isKeyLoggerCallbacksEqual
            && self.renegotiationSupport == comparing.renegotiationSupport
            && self.sendCANameList == comparing.sendCANameList && isSSLContextCallbackEqual && isPSKClientProviderEqual
            && isPSKServerProviderEqual && self.pskHint == comparing.pskHint && isTLS13PreSharedKeyClientCallbackEqual
            && isTLS13PreSharedKeyServerCallbackEqual
            && self.tls13PreSharedKeyPolicy == comparing.tls13PreSharedKeyPolicy
    }

    /// Hashes this TLS configuration on a best-effort basis into the specified hasher.
    ///
    /// This hash is “best effort” because it hashes closure pointer bytes for ``keyLogCallback``
    /// and other callbacks.
    ///
    /// > Warning: Avoid using this method when exact hashing is required; equivalent callbacks can
    /// > hash to different values.
    public func bestEffortHash(into hasher: inout Hasher) {
        hasher.combine(minimumTLSVersion)
        hasher.combine(maximumTLSVersion)
        hasher.combine(cipherSuites)
        hasher.combine(curves)
        hasher.combine(verifySignatureAlgorithms)
        hasher.combine(signingSignatureAlgorithms)
        hasher.combine(certificateVerification)
        hasher.combine(trustRoots)
        hasher.combine(additionalTrustRoots)
        hasher.combine(certificateChain)
        hasher.combine(privateKey)
        hasher.combine(encodedApplicationProtocols)
        hasher.combine(shutdownTimeout)
        hasher.combine(ClosureBits(keyLogCallback))
        hasher.combine(renegotiationSupport)
        hasher.combine(sendCANameList)
        withUnsafeBytes(of: _pskClientIdentityProvider) { closureClientBits in
            hasher.combine(bytes: closureClientBits)
        }
        withUnsafeBytes(of: _pskServerIdentityProvider) { closureServerBits in
            hasher.combine(bytes: closureServerBits)
        }
        hasher.combine(ClosureBits(sslContextCallback))
        hasher.combine(pskHint)
        hasher.combine(ClosureBits(self.tls13PreSharedKeyClientCallback))
        hasher.combine(ClosureBits(self.tls13PreSharedKeyServerCallback))
        hasher.combine(self.tls13PreSharedKeyPolicy)
    }

    /// Creates a TLS configuration for client-side contexts.
    ///
    /// Provides sensible defaults that you can use without customization. For server-side contexts,
    /// use ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)`` instead.
    ///
    /// To customize fields, modify properties on the returned ``TLSConfiguration``. In particular,
    /// ``TLSConfiguration/applicationProtocols`` defaults to an empty array; set it if you need
    /// Application-Layer Protocol Negotiation (ALPN), such as `["h2", "http/1.1"]` for HTTP/2.
    public static func makeClientConfiguration() -> TLSConfiguration {
        TLSConfiguration(
            cipherSuites: defaultCipherSuites,
            verifySignatureAlgorithms: nil,
            signingSignatureAlgorithms: nil,
            minimumTLSVersion: .tlsv1,
            maximumTLSVersion: nil,
            certificateVerification: .fullVerification,
            trustRoots: .default,
            certificateChain: [],
            privateKey: nil,
            applicationProtocols: [],
            shutdownTimeout: .seconds(5),
            keyLogCallback: nil,
            renegotiationSupport: .none,
            additionalTrustRoots: [],
            sendCANameList: false,
            sslContextCallback: nil,
            pskClientProvider: nil,
            pskServerProvider: nil,
            pskHint: nil
        )
    }

    /// Creates a TLS configuration for server-side contexts.
    ///
    /// Provides sensible defaults while requiring the certificate chain and private key needed for
    /// server operation. For client use, call ``TLSConfiguration/makeClientConfiguration()``
    /// instead.
    ///
    /// To customize fields, modify properties on the returned ``TLSConfiguration``.
    public static func makeServerConfiguration(
        certificateChain: [NIOSSLCertificateSource],
        privateKey: NIOSSLPrivateKeySource
    ) -> TLSConfiguration {
        TLSConfiguration(
            cipherSuites: defaultCipherSuites,
            verifySignatureAlgorithms: nil,
            signingSignatureAlgorithms: nil,
            minimumTLSVersion: .tlsv1,
            maximumTLSVersion: nil,
            certificateVerification: .none,
            trustRoots: .default,
            certificateChain: certificateChain,
            privateKey: privateKey,
            applicationProtocols: [],
            shutdownTimeout: .seconds(5),
            keyLogCallback: nil,
            renegotiationSupport: .none,
            additionalTrustRoots: [],
            sendCANameList: false,
            pskClientProvider: nil,
            pskServerProvider: nil,
            pskHint: nil
        )
    }

    /// Creates a TLS configuration using pre-shared keys for TLS 1.2 and earlier.
    ///
    /// Provides sensible defaults for client-side or server-side contexts that authenticate with
    /// pre-shared keys instead of certificates.
    ///
    /// To customize fields, modify properties on the returned ``TLSConfiguration``.
    public static func makePreSharedKeyConfiguration() -> TLSConfiguration {

        TLSConfiguration(
            cipherSuites: defaultCipherSuites,
            verifySignatureAlgorithms: nil,
            signingSignatureAlgorithms: nil,
            minimumTLSVersion: .tlsv1,
            maximumTLSVersion: nil,
            certificateVerification: .none,
            trustRoots: .default,
            certificateChain: [],
            privateKey: nil,
            applicationProtocols: [],
            shutdownTimeout: .seconds(5),
            keyLogCallback: nil,
            renegotiationSupport: .none,
            additionalTrustRoots: [],
            sendCANameList: false,
            pskClientProvider: nil,
            pskServerProvider: nil,
            pskHint: nil
        )
    }

    /// Creates a TLS configuration for clients that authenticate servers using TLS 1.3 external pre-shared keys.
    ///
    /// The returned configuration requires TLS 1.3 and only accepts pre-shared key handshakes
    /// (``NIOTLS13PreSharedKeyPolicy/preSharedKeyOnly``). The certificate verification settings are the same as
    /// ``makeClientConfiguration()``: they have no effect unless ``tls13PreSharedKeyPolicy`` is changed to
    /// ``NIOTLS13PreSharedKeyPolicy/preSharedKeyOrCertificate``.
    ///
    /// - parameter preSharedKeyCallback: The callback used to choose the pre-shared keys to offer to each server.
    public static func makeTLS13PreSharedKeyClientConfiguration(
        preSharedKeyCallback: @escaping NIOTLS13PreSharedKeyClientCallback
    ) -> TLSConfiguration {
        var configuration = TLSConfiguration.makeClientConfiguration()
        configuration.minimumTLSVersion = .tlsv13
        configuration.maximumTLSVersion = .tlsv13
        configuration.tls13PreSharedKeyClientCallback = preSharedKeyCallback
        configuration.tls13PreSharedKeyPolicy = .preSharedKeyOnly
        return configuration
    }

    /// Creates a TLS configuration for servers that authenticate clients using TLS 1.3 external pre-shared keys.
    ///
    /// The returned configuration requires TLS 1.3, has no certificate, and only accepts pre-shared key
    /// handshakes (``NIOTLS13PreSharedKeyPolicy/preSharedKeyOnly``).
    ///
    /// - parameter preSharedKeyCallback: The callback used to look up the pre-shared keys offered by clients.
    public static func makeTLS13PreSharedKeyServerConfiguration(
        preSharedKeyCallback: @escaping NIOTLS13PreSharedKeyServerCallback
    ) -> TLSConfiguration {
        var configuration = TLSConfiguration.makePreSharedKeyConfiguration()
        configuration.minimumTLSVersion = .tlsv13
        configuration.maximumTLSVersion = .tlsv13
        configuration.tls13PreSharedKeyServerCallback = preSharedKeyCallback
        configuration.tls13PreSharedKeyPolicy = .preSharedKeyOnly
        return configuration
    }

    /// Creates a server-side TLS configuration with mutual TLS (mTLS) client certificate validation.
    ///
    /// Provides sensible defaults for server contexts that validate client certificates. For
    /// servers that don't need mTLS, use
    /// ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)`` instead.
    ///
    /// Similar to ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)``, this
    /// method requires `trustRoots` to validate peer certificates and sets
    /// ``certificateVerification`` to ``CertificateVerification/noHostnameVerification``, which
    /// enables verification without hostname checking (since hostname checks can't succeed on the
    /// server side).
    ///
    /// To customize fields, modify properties on the returned ``TLSConfiguration``.
    public static func makeServerConfigurationWithMTLS(
        certificateChain: [NIOSSLCertificateSource],
        privateKey: NIOSSLPrivateKeySource,
        trustRoots: NIOSSLTrustRoots
    ) -> TLSConfiguration {
        TLSConfiguration(
            cipherSuites: defaultCipherSuites,
            verifySignatureAlgorithms: nil,
            signingSignatureAlgorithms: nil,
            minimumTLSVersion: .tlsv1,
            maximumTLSVersion: nil,
            certificateVerification: .noHostnameVerification,
            trustRoots: trustRoots,
            certificateChain: certificateChain,
            privateKey: privateKey,
            applicationProtocols: [],
            shutdownTimeout: .seconds(5),
            keyLogCallback: nil,
            renegotiationSupport: .none,
            additionalTrustRoots: [],
            sendCANameList: false,
            pskClientProvider: nil,
            pskServerProvider: nil,
            pskHint: nil
        )
    }
}

// MARK: Deprecated constructors.

extension TLSConfiguration {
    /// Creates a TLS configuration for server-side contexts with typed cipher suites.
    ///
    /// This provides sensible defaults while requiring that you provide any data that is necessary
    /// for server-side function. For client use, try ``TLSConfiguration/makeClientConfiguration()`` instead.
    @available(*, deprecated, renamed: "makeServerConfiguration(certificateChain:privateKey:)")
    public static func forServer(
        certificateChain: [NIOSSLCertificateSource],
        privateKey: NIOSSLPrivateKeySource,
        cipherSuites: [NIOTLSCipher],
        verifySignatureAlgorithms: [SignatureAlgorithm]? = nil,
        signingSignatureAlgorithms: [SignatureAlgorithm]? = nil,
        minimumTLSVersion: TLSVersion = .tlsv1,
        maximumTLSVersion: TLSVersion? = nil,
        certificateVerification: CertificateVerification = .none,
        trustRoots: NIOSSLTrustRoots = .default,
        applicationProtocols: [String] = [],
        shutdownTimeout: TimeAmount = .seconds(5),
        keyLogCallback: NIOSSLKeyLogCallback? = nil,
        additionalTrustRoots: [NIOSSLAdditionalTrustRoots] = []
    ) -> TLSConfiguration {
        TLSConfiguration(
            cipherSuiteValues: cipherSuites,
            verifySignatureAlgorithms: verifySignatureAlgorithms,
            signingSignatureAlgorithms: signingSignatureAlgorithms,
            minimumTLSVersion: minimumTLSVersion,
            maximumTLSVersion: maximumTLSVersion,
            certificateVerification: certificateVerification,
            trustRoots: trustRoots,
            certificateChain: certificateChain,
            privateKey: privateKey,
            applicationProtocols: applicationProtocols,
            shutdownTimeout: shutdownTimeout,
            keyLogCallback: keyLogCallback,
            renegotiationSupport: .none,  // Servers never support renegotiation: there's no point.
            additionalTrustRoots: additionalTrustRoots
        )
    }

    /// Create a TLS configuration for use with server-side contexts.
    ///
    /// This provides sensible defaults while requiring that you provide any data that is necessary
    /// for server-side function. For client use, try ``TLSConfiguration/makeClientConfiguration()`` instead.
    @available(*, deprecated, renamed: "makeServerConfiguration(certificateChain:privateKey:)")
    public static func forServer(
        certificateChain: [NIOSSLCertificateSource],
        privateKey: NIOSSLPrivateKeySource,
        cipherSuites: String = defaultCipherSuites,
        minimumTLSVersion: TLSVersion = .tlsv1,
        maximumTLSVersion: TLSVersion? = nil,
        certificateVerification: CertificateVerification = .none,
        trustRoots: NIOSSLTrustRoots = .default,
        applicationProtocols: [String] = [],
        shutdownTimeout: TimeAmount = .seconds(5),
        keyLogCallback: NIOSSLKeyLogCallback? = nil
    ) -> TLSConfiguration {
        TLSConfiguration(
            cipherSuites: cipherSuites,
            verifySignatureAlgorithms: nil,
            signingSignatureAlgorithms: nil,
            minimumTLSVersion: minimumTLSVersion,
            maximumTLSVersion: maximumTLSVersion,
            certificateVerification: certificateVerification,
            trustRoots: trustRoots,
            certificateChain: certificateChain,
            privateKey: privateKey,
            applicationProtocols: applicationProtocols,
            shutdownTimeout: shutdownTimeout,
            keyLogCallback: keyLogCallback,
            renegotiationSupport: .none,  // Servers never support renegotiation: there's no point.
            additionalTrustRoots: []
        )
    }

    /// Create a TLS configuration for use with server-side contexts.
    ///
    /// This provides sensible defaults while requiring that you provide any data that is necessary
    /// for server-side function. For client use, try ``TLSConfiguration/makeClientConfiguration()`` instead.
    @available(*, deprecated, renamed: "makeServerConfiguration(certificateChain:privateKey:)")
    public static func forServer(
        certificateChain: [NIOSSLCertificateSource],
        privateKey: NIOSSLPrivateKeySource,
        cipherSuites: String = defaultCipherSuites,
        verifySignatureAlgorithms: [SignatureAlgorithm]? = nil,
        signingSignatureAlgorithms: [SignatureAlgorithm]? = nil,
        minimumTLSVersion: TLSVersion = .tlsv1,
        maximumTLSVersion: TLSVersion? = nil,
        certificateVerification: CertificateVerification = .none,
        trustRoots: NIOSSLTrustRoots = .default,
        applicationProtocols: [String] = [],
        shutdownTimeout: TimeAmount = .seconds(5),
        keyLogCallback: NIOSSLKeyLogCallback? = nil
    ) -> TLSConfiguration {
        TLSConfiguration(
            cipherSuites: cipherSuites,
            verifySignatureAlgorithms: verifySignatureAlgorithms,
            signingSignatureAlgorithms: signingSignatureAlgorithms,
            minimumTLSVersion: minimumTLSVersion,
            maximumTLSVersion: maximumTLSVersion,
            certificateVerification: certificateVerification,
            trustRoots: trustRoots,
            certificateChain: certificateChain,
            privateKey: privateKey,
            applicationProtocols: applicationProtocols,
            shutdownTimeout: shutdownTimeout,
            keyLogCallback: keyLogCallback,
            renegotiationSupport: .none,  // Servers never support renegotiation: there's no point.
            additionalTrustRoots: []
        )
    }

    /// Create a TLS configuration for use with server-side contexts.
    ///
    /// This provides sensible defaults while requiring that you provide any data that is necessary
    /// for server-side function. For client use, try ``TLSConfiguration/makeClientConfiguration()`` instead.
    @available(*, deprecated, renamed: "makeServerConfiguration(certificateChain:privateKey:)")
    public static func forServer(
        certificateChain: [NIOSSLCertificateSource],
        privateKey: NIOSSLPrivateKeySource,
        cipherSuites: String = defaultCipherSuites,
        verifySignatureAlgorithms: [SignatureAlgorithm]? = nil,
        signingSignatureAlgorithms: [SignatureAlgorithm]? = nil,
        minimumTLSVersion: TLSVersion = .tlsv1,
        maximumTLSVersion: TLSVersion? = nil,
        certificateVerification: CertificateVerification = .none,
        trustRoots: NIOSSLTrustRoots = .default,
        applicationProtocols: [String] = [],
        shutdownTimeout: TimeAmount = .seconds(5),
        keyLogCallback: NIOSSLKeyLogCallback? = nil,
        additionalTrustRoots: [NIOSSLAdditionalTrustRoots]
    ) -> TLSConfiguration {
        TLSConfiguration(
            cipherSuites: cipherSuites,
            verifySignatureAlgorithms: verifySignatureAlgorithms,
            signingSignatureAlgorithms: signingSignatureAlgorithms,
            minimumTLSVersion: minimumTLSVersion,
            maximumTLSVersion: maximumTLSVersion,
            certificateVerification: certificateVerification,
            trustRoots: trustRoots,
            certificateChain: certificateChain,
            privateKey: privateKey,
            applicationProtocols: applicationProtocols,
            shutdownTimeout: shutdownTimeout,
            keyLogCallback: keyLogCallback,
            renegotiationSupport: .none,  // Servers never support renegotiation: there's no point.
            additionalTrustRoots: additionalTrustRoots
        )
    }

    /// Creates a TLS configuration for client-side contexts with typed cipher suites.
    ///
    /// Provides sensible defaults that you can use without customization. For server-side
    /// contexts, use ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)``
    /// instead.
    @available(*, deprecated, renamed: "makeClientConfiguration()")
    public static func forClient(
        cipherSuites: [NIOTLSCipher],
        verifySignatureAlgorithms: [SignatureAlgorithm]? = nil,
        signingSignatureAlgorithms: [SignatureAlgorithm]? = nil,
        minimumTLSVersion: TLSVersion = .tlsv1,
        maximumTLSVersion: TLSVersion? = nil,
        certificateVerification: CertificateVerification = .fullVerification,
        trustRoots: NIOSSLTrustRoots = .default,
        certificateChain: [NIOSSLCertificateSource] = [],
        privateKey: NIOSSLPrivateKeySource? = nil,
        applicationProtocols: [String] = [],
        shutdownTimeout: TimeAmount = .seconds(5),
        keyLogCallback: NIOSSLKeyLogCallback? = nil,
        renegotiationSupport: NIORenegotiationSupport = .none,
        additionalTrustRoots: [NIOSSLAdditionalTrustRoots] = []
    ) -> TLSConfiguration {
        TLSConfiguration(
            cipherSuiteValues: cipherSuites,
            verifySignatureAlgorithms: verifySignatureAlgorithms,
            signingSignatureAlgorithms: signingSignatureAlgorithms,
            minimumTLSVersion: minimumTLSVersion,
            maximumTLSVersion: maximumTLSVersion,
            certificateVerification: certificateVerification,
            trustRoots: trustRoots,
            certificateChain: certificateChain,
            privateKey: privateKey,
            applicationProtocols: applicationProtocols,
            shutdownTimeout: shutdownTimeout,
            keyLogCallback: keyLogCallback,
            renegotiationSupport: renegotiationSupport,
            additionalTrustRoots: additionalTrustRoots
        )
    }

    /// Creates a TLS configuration for client-side contexts.
    ///
    /// Provides sensible defaults that you can use without customization. For server-side
    /// contexts, use ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)``
    /// instead.
    @available(*, deprecated, renamed: "makeClientConfiguration()")
    public static func forClient(
        cipherSuites: String = defaultCipherSuites,
        minimumTLSVersion: TLSVersion = .tlsv1,
        maximumTLSVersion: TLSVersion? = nil,
        certificateVerification: CertificateVerification = .fullVerification,
        trustRoots: NIOSSLTrustRoots = .default,
        certificateChain: [NIOSSLCertificateSource] = [],
        privateKey: NIOSSLPrivateKeySource? = nil,
        applicationProtocols: [String] = [],
        shutdownTimeout: TimeAmount = .seconds(5),
        keyLogCallback: NIOSSLKeyLogCallback? = nil
    ) -> TLSConfiguration {
        TLSConfiguration(
            cipherSuites: cipherSuites,
            verifySignatureAlgorithms: nil,
            signingSignatureAlgorithms: nil,
            minimumTLSVersion: minimumTLSVersion,
            maximumTLSVersion: maximumTLSVersion,
            certificateVerification: certificateVerification,
            trustRoots: trustRoots,
            certificateChain: certificateChain,
            privateKey: privateKey,
            applicationProtocols: applicationProtocols,
            shutdownTimeout: shutdownTimeout,
            keyLogCallback: keyLogCallback,
            renegotiationSupport: .none,  // Default value is here for backward-compatibility.
            additionalTrustRoots: []
        )
    }

    /// Creates a TLS configuration for client-side contexts with explicit renegotiation support.
    ///
    /// Provides sensible defaults that you can use without customization. For server-side
    /// contexts, use ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)``
    /// instead.
    @available(*, deprecated, renamed: "makeClientConfiguration()")
    public static func forClient(
        cipherSuites: String = defaultCipherSuites,
        minimumTLSVersion: TLSVersion = .tlsv1,
        maximumTLSVersion: TLSVersion? = nil,
        certificateVerification: CertificateVerification = .fullVerification,
        trustRoots: NIOSSLTrustRoots = .default,
        certificateChain: [NIOSSLCertificateSource] = [],
        privateKey: NIOSSLPrivateKeySource? = nil,
        applicationProtocols: [String] = [],
        shutdownTimeout: TimeAmount = .seconds(5),
        keyLogCallback: NIOSSLKeyLogCallback? = nil,
        renegotiationSupport: NIORenegotiationSupport
    ) -> TLSConfiguration {
        TLSConfiguration(
            cipherSuites: cipherSuites,
            verifySignatureAlgorithms: nil,
            signingSignatureAlgorithms: nil,
            minimumTLSVersion: minimumTLSVersion,
            maximumTLSVersion: maximumTLSVersion,
            certificateVerification: certificateVerification,
            trustRoots: trustRoots,
            certificateChain: certificateChain,
            privateKey: privateKey,
            applicationProtocols: applicationProtocols,
            shutdownTimeout: shutdownTimeout,
            keyLogCallback: keyLogCallback,
            renegotiationSupport: renegotiationSupport,
            additionalTrustRoots: []
        )
    }

    /// Creates a TLS configuration for client-side contexts with signature algorithm overrides.
    ///
    /// Provides sensible defaults that you can use without customization. For server-side
    /// contexts, use ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)``
    /// instead.
    @available(*, deprecated, renamed: "makeClientConfiguration()")
    public static func forClient(
        cipherSuites: String = defaultCipherSuites,
        verifySignatureAlgorithms: [SignatureAlgorithm]? = nil,
        signingSignatureAlgorithms: [SignatureAlgorithm]? = nil,
        minimumTLSVersion: TLSVersion = .tlsv1,
        maximumTLSVersion: TLSVersion? = nil,
        certificateVerification: CertificateVerification = .fullVerification,
        trustRoots: NIOSSLTrustRoots = .default,
        certificateChain: [NIOSSLCertificateSource] = [],
        privateKey: NIOSSLPrivateKeySource? = nil,
        applicationProtocols: [String] = [],
        shutdownTimeout: TimeAmount = .seconds(5),
        keyLogCallback: NIOSSLKeyLogCallback? = nil,
        renegotiationSupport: NIORenegotiationSupport
    ) -> TLSConfiguration {
        TLSConfiguration(
            cipherSuites: cipherSuites,
            verifySignatureAlgorithms: verifySignatureAlgorithms,
            signingSignatureAlgorithms: signingSignatureAlgorithms,
            minimumTLSVersion: minimumTLSVersion,
            maximumTLSVersion: maximumTLSVersion,
            certificateVerification: certificateVerification,
            trustRoots: trustRoots,
            certificateChain: certificateChain,
            privateKey: privateKey,
            applicationProtocols: applicationProtocols,
            shutdownTimeout: shutdownTimeout,
            keyLogCallback: keyLogCallback,
            renegotiationSupport: renegotiationSupport,
            additionalTrustRoots: []
        )
    }

    /// Creates a TLS configuration for client-side contexts with additional trust roots.
    ///
    /// Provides sensible defaults that you can use without customization. For server-side
    /// contexts, use ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)``
    /// instead.
    @available(*, deprecated, renamed: "makeClientConfiguration()")
    public static func forClient(
        cipherSuites: String = defaultCipherSuites,
        verifySignatureAlgorithms: [SignatureAlgorithm]? = nil,
        signingSignatureAlgorithms: [SignatureAlgorithm]? = nil,
        minimumTLSVersion: TLSVersion = .tlsv1,
        maximumTLSVersion: TLSVersion? = nil,
        certificateVerification: CertificateVerification = .fullVerification,
        trustRoots: NIOSSLTrustRoots = .default,
        certificateChain: [NIOSSLCertificateSource] = [],
        privateKey: NIOSSLPrivateKeySource? = nil,
        applicationProtocols: [String] = [],
        shutdownTimeout: TimeAmount = .seconds(5),
        keyLogCallback: NIOSSLKeyLogCallback? = nil,
        renegotiationSupport: NIORenegotiationSupport = .none,
        additionalTrustRoots: [NIOSSLAdditionalTrustRoots]
    ) -> TLSConfiguration {
        TLSConfiguration(
            cipherSuites: cipherSuites,
            verifySignatureAlgorithms: verifySignatureAlgorithms,
            signingSignatureAlgorithms: signingSignatureAlgorithms,
            minimumTLSVersion: minimumTLSVersion,
            maximumTLSVersion: maximumTLSVersion,
            certificateVerification: certificateVerification,
            trustRoots: trustRoots,
            certificateChain: certificateChain,
            privateKey: privateKey,
            applicationProtocols: applicationProtocols,
            shutdownTimeout: shutdownTimeout,
            keyLogCallback: keyLogCallback,
            renegotiationSupport: renegotiationSupport,
            additionalTrustRoots: additionalTrustRoots
        )
    }
}

extension TLSConfiguration {
    /// The resolved signature algorithms for signing, or nil if no overrides apply.
    ///
    /// You can restrict signing algorithms either by setting `signingSignatureAlgorithms` on
    /// ``TLSConfiguration`` or by supplying a custom private key that supports a subset of
    /// algorithms. This property intersects those constraints and returns `nil` when neither
    /// overrides the default (that is, a native key with no `signingSignatureAlgorithms` set).
    internal var resolvedSigningSignatureAlgorithms: [SignatureAlgorithm]? {
        switch (self.signingSignatureAlgorithms, self.privateKey?.customSigningAlgorithms) {
        case (.none, .none):
            // No overrides.
            return nil

        case (.some(let manualOverrides), .none):
            return manualOverrides

        case (.none, .some(let keyRequirements)):
            return keyRequirements

        case (.some(let manualOverrides), .some(let keyRequirements)):
            // Here we have to filter the set. We assume the two lists are small, and so we
            // just use `Array.filter` instead of composing into a Set. Note that the order
            // here is _semantic_: we have to filter the manual overrides array becuase
            // that order was specified by the user, and we want to honor it.
            return manualOverrides.filter { keyRequirements.contains($0) }
        }
    }
}

extension NIOSSLPrivateKeySource {
    /// The custom signing algorithms required by this private key, if any.
    ///
    /// Is `nil` when the key is a file-backed key, as this is handled by BoringSSL as a native key.
    fileprivate var customSigningAlgorithms: [SignatureAlgorithm]? {
        switch self {
        case .file:
            return nil
        case .privateKey(let key):
            return key.customSigningAlgorithms
        }
    }
}

// MARK: TLS 1.3 pre-shared keys

extension TLSConfiguration {
    /// The TLS 1.3 external pre-shared key settings of a configuration, once validated.
    internal struct TLS13PreSharedKeySettings: Sendable {
        /// Which kinds of handshake are accepted.
        internal var policy: NIOTLS13PreSharedKeyPolicy

        /// The callback clients use to choose pre-shared keys. `nil` if the configuration can't be used by clients.
        internal var clientCallback: NIOTLS13PreSharedKeyClientCallback?

        /// The callback servers use to look up pre-shared keys. `nil` if the configuration can't be used by servers.
        internal var serverCallback: NIOTLS13PreSharedKeyServerCallback?

        /// An error explaining why connections in the given role can't use these settings, if they can't.
        ///
        /// A connection without a callback for its role would have no pre-shared keys, and could end up accepting a
        /// certificate handshake the policy doesn't allow, so it must not handshake at all.
        internal func roleError(for role: SSLConnection.ConnectionRole) -> NIOSSLExtraError? {
            switch role {
            case .client where self.clientCallback == nil:
                return .invalidTLS13PreSharedKeyConfiguration(
                    reason: "tls13PreSharedKeyServerCallback is set without tls13PreSharedKeyClientCallback, so the "
                        + "context can't be used by clients"
                )
            case .server where self.serverCallback == nil:
                return .invalidTLS13PreSharedKeyConfiguration(
                    reason: "tls13PreSharedKeyClientCallback is set without tls13PreSharedKeyServerCallback, so the "
                        + "context can't be used by servers"
                )
            case .client, .server:
                return nil
            }
        }

        /// Whether every handshake must be authenticated with a TLS 1.3 pre-shared key.
        internal var requiresPreSharedKey: Bool {
            !self.policy.allowsCertificates
        }

        // Whether this configuration represents a client that requires the server to present a TLS 1.3 pre-shared key.
        internal var isPreSharedKeyOnlyClient: Bool {
            self.clientCallback != nil && self.requiresPreSharedKey
        }
    }

    /// Validates the TLS 1.3 pre-shared key settings against the rest of the configuration.
    ///
    /// - returns: The validated settings, or `nil` if TLS 1.3 pre-shared keys aren't configured.
    /// - throws: ``NIOSSLExtraError/invalidTLS13PreSharedKeyConfiguration`` if the settings conflict.
    internal func resolveTLS13PreSharedKeySettings() throws -> TLS13PreSharedKeySettings? {
        let settings = TLS13PreSharedKeySettings(
            policy: self.tls13PreSharedKeyPolicy,
            clientCallback: self.tls13PreSharedKeyClientCallback,
            serverCallback: self.tls13PreSharedKeyServerCallback
        )
        guard settings.clientCallback != nil || settings.serverCallback != nil else {
            return nil
        }

        func fail(_ reason: String) -> NIOSSLExtraError {
            NIOSSLExtraError.invalidTLS13PreSharedKeyConfiguration(reason: reason)
        }

        if let maximumTLSVersion = self.maximumTLSVersion, maximumTLSVersion != .tlsv13 {
            throw fail("TLS 1.3 pre-shared keys require TLS 1.3, but maximumTLSVersion is \(maximumTLSVersion)")
        }

        if self._pskClientIdentityProvider != nil || self._pskServerIdentityProvider != nil || self.pskHint != nil {
            throw fail(
                "TLS 1.3 pre-shared keys require TLS 1.3, so TLS 1.2 PSK settings (pskClientProvider, "
                    + "pskServerProvider, and pskHint) cannot also be set"
            )
        }

        // Clients perform certificate handshakes with the settings below, so they must verify the certificate.
        let isFallbackClient = settings.clientCallback != nil && settings.policy.allowsCertificates
        if isFallbackClient && self.certificateVerification == .none {
            throw fail(
                "preSharedKeyOrCertificate requires certificate verification, but certificateVerification is none"
            )
        }

        if settings.serverCallback != nil {
            // Servers read the ClientHello with RawSpan.
            guard #available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *) else {
                throw fail(
                    "tls13PreSharedKeyServerCallback requires macOS 10.14.4, iOS 12.2, tvOS 12.2, or watchOS 5.2"
                )
            }

            let hasCertificateChain = !self.certificateChain.isEmpty
            let hasPrivateKey = self.privateKey != nil
            if settings.policy.allowsCertificates {
                // Without both, certificate handshakes would fail at runtime. An sslContextCallback may supply
                // either or both.
                if !(hasCertificateChain && hasPrivateKey) && self.sslContextCallback == nil {
                    throw fail(
                        "preSharedKeyOrCertificate requires a certificate chain and private key, or an "
                            + "sslContextCallback"
                    )
                }
            } else {
                // A certificate would let the server complete certificate handshakes.
                if hasCertificateChain || hasPrivateKey {
                    throw fail("preSharedKeyOnly servers must not have a certificate chain or private key")
                }
                if self.certificateVerification != .none {
                    throw fail(
                        "preSharedKeyOnly servers cannot verify client certificates: they are never requested in "
                            + "pre-shared key handshakes"
                    )
                }
                if self.sslContextCallback != nil {
                    throw fail("preSharedKeyOnly servers must not have an sslContextCallback")
                }
            }
        }

        return settings
    }
}
