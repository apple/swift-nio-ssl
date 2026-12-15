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

/// Places NIOSSL can obtain certificates from.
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

/// Places NIOSSL can obtain private keys from.
public enum NIOSSLPrivateKeySource: Hashable {
    /// Path to file in PEM or ASN1 format to load private key from
    ///
    /// File Extensions | Expected file format
    /// --------------- | --------------------
    /// `.pem`          | PEM
    /// `.der or .key`  | ASN1
    @available(*, deprecated, message: "Use 'NIOSSLPrivateKeySource.privateKey(NIOSSLPrivateKey)' to set private key")
    case file(String)

    /// Loaded Private key
    case privateKey(NIOSSLPrivateKey)
}

extension NIOSSLPrivateKeySource: Sendable {}

/// Places NIOSSL can obtain a trust store from.
public enum NIOSSLTrustRoots: Hashable, Sendable {
    /// Path to either a file of CA certificates in PEM format, or a directory containing CA certificates in PEM format.
    ///
    /// If a path to a file is provided, the file can contain several CA certificates identified by
    ///
    ///     -----BEGIN CERTIFICATE-----
    ///     ... (CA certificate in base64 encoding) ...
    ///     -----END CERTIFICATE-----
    ///
    /// sequences. Before, between, and after the certificates, text is allowed which can be used e.g.
    /// for descriptions of the certificates.
    ///
    /// If a path to a directory is provided, the files each contain one CA certificate in PEM format.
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

/// Places NIOSSL can obtain additional trust roots from.
public enum NIOSSLAdditionalTrustRoots: Hashable, Sendable {
    /// See ``NIOSSLTrustRoots/file(_:)``
    case file(String)

    /// See ``NIOSSLTrustRoots/certificates(_:)``
    case certificates([NIOSSLCertificate])
}

/// Available ciphers to use for TLS instead of a string based representation.
public struct NIOTLSCipher: RawRepresentable, Hashable, Sendable {
    /// Construct a ``NIOTLSCipher`` from the RFC code point for that cipher.
    public init(rawValue: UInt16) {
        self.rawValue = rawValue
    }

    /// Construct a ``NIOTLSCipher`` from the RFC code point for that cipher.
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

/// Available curves to use for TLS.
public struct NIOTLSCurve: RawRepresentable, Hashable, Sendable {
    /// Construct a ``NIOTLSCurve`` from the RFC code point for that curve.
    public init(rawValue: UInt16) {
        self.rawValue = rawValue
    }

    /// Construct a ``NIOTLSCurve`` from the RFC code point for that curve.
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
        /// While the peer does not have to give you certificates,
        /// they can optionally be verified if the peer offers them.
        public var validatePresentedCertificates: Bool

        fileprivate init() {
            // Backwards-compatible
            self.validatePresentedCertificates = false
        }
    }

    /// Usable through ``none`` and ``optionalVerification``.
    case none(NoneOptions)

    /// Certificates will be validated against the trust store, but will not
    /// be checked to see if they are valid for the given hostname.
    case noHostnameVerification

    /// Certificates will be validated against the trust store and checked
    /// against the hostname of the service we are contacting.
    case fullVerification
}

extension CertificateVerification {
    /// Certificates will be validated if they are presented by the peer, i.e., if the peer presents
    /// certificates they must pass validation. However, if the peer does not present certificates,
    /// the connection will be accepted.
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

/// Support for TLS renegotiation.
///
/// In general, renegotiation should not be enabled except in circumstances where it is absolutely necessary.
/// Renegotiation is only supported in TLS 1.2 and earlier, and generally does not work very well. NIOSSL will
/// disallow most uses of renegotiation: the only supported use-case is to perform post-connection authentication
/// *as a client*. There is no way to initiate a TLS renegotiation in NIOSSL.
public enum NIORenegotiationSupport: Sendable {
    /// No support for TLS renegotiation. The default and recommended setting.
    case none

    /// Allow renegotiation exactly once. If you must use renegotiation, use this setting.
    case once

    /// Allow repeated renegotiation. To be avoided.
    case always
}

/// Signature algorithms. The values are defined as in TLS 1.3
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

/// Manages configuration of TLS for SwiftNIO programs.
public struct TLSConfiguration {
    /// A default TLS configuration for client use.
    public static let clientDefault = TLSConfiguration.makeClientConfiguration()

    /// The minimum TLS version to allow in negotiation. Defaults to ``TLSVersion/tlsv1``.
    public var minimumTLSVersion: TLSVersion

    /// The maximum TLS version to allow in negotiation. If `nil`, there is no upper limit. Defaults to `nil`.
    public var maximumTLSVersion: TLSVersion?

    /// The pre-TLS1.3 cipher suites supported by this handler. This uses the OpenSSL cipher string format.
    /// TLS 1.3 cipher suites cannot be configured.
    public var cipherSuites: String = defaultCipherSuites

    /// TLS curves supported by this handler. Passing `nil` means that a built-in set of curves will be used.
    public var curves: [NIOTLSCurve]?

    /// Public property used to set the internal ``cipherSuites`` from ``NIOTLSCipher``.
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

    /// Allowed algorithms to verify signatures. Passing `nil` means that a built-in set of algorithms will be used.
    public var verifySignatureAlgorithms: [SignatureAlgorithm]?

    /// Allowed algorithms to sign signatures. Passing `nil` means that a built-in set of algorithms will be used.
    public var signingSignatureAlgorithms: [SignatureAlgorithm]?

    /// Whether to verify remote certificates.
    public var certificateVerification: CertificateVerification

    /// The trust roots to use to validate certificates. This only needs to be provided if you intend to validate
    /// certificates.
    ///
    /// - NOTE: If certificate validation is enabled and ``trustRoots`` is `nil` then the system default root of
    /// trust is used (as if ``trustRoots`` had been explicitly set to ``NIOSSLTrustRoots/default``).
    ///
    /// - NOTE: If a directory path is used here to load a directory of certificates into a configuration, then the
    ///         certificates in this directory must be formatted by `c_rehash` to create the rehash file format of `HHHHHHHH.D` with a symlink.
    ///
    /// - NOTE: The choice of trust roots affects which certificate validation backend is used. See <doc:trust-roots-behavior>
    ///         for detailed information about platform-specific behavior differences.
    public var trustRoots: NIOSSLTrustRoots?

    /// Additional trust roots to use to validate certificates, used in addition to ``trustRoots``.
    ///
    /// - NOTE: The combination of ``trustRoots`` and ``additionalTrustRoots`` affects which certificate validation
    ///         backend is used on Apple platforms. See <doc:trust-roots-behavior> for detailed information about
    ///         platform-specific behavior differences.
    public var additionalTrustRoots: [NIOSSLAdditionalTrustRoots]

    /// The certificates to offer during negotiation. If not present, no certificates will be offered.
    public var certificateChain: [NIOSSLCertificateSource]

    /// The private key associated with the leaf certificate.
    public var privateKey: NIOSSLPrivateKeySource?

    /// A private key whose public key is offered as a raw public key (RFC 7250).
    ///
    /// The key must be an RSA, ECDSA P-256, P-384 or P-521, Ed25519 or ML-DSA key. TLS 1.2 has no
    /// signature algorithm for ML-DSA, so an ML-DSA key can only be presented over TLS 1.3.
    ///
    /// When set, a peer that supports raw public keys can negotiate one and then receives the bare
    /// public key of this key. Peers that don't support raw public keys keep receiving
    /// ``certificateChain`` (signed with ``privateKey``), if one is configured. The two identities
    /// are independent and may use different key types. A server that holds both uses the raw public
    /// key whenever the client accepts it. A client that holds both offers both, and the server chooses.
    ///
    /// ``signingSignatureAlgorithms`` filters both identities. A client whose only identity is a raw
    /// public key fails against any server that requests a client certificate without negotiating raw
    /// public keys.
    ///
    /// Must not be a custom private key. Can't be combined with ``sslContextCallback``,
    /// ``tls13PreSharedKeyClientCallback`` or ``tls13PreSharedKeyServerCallback``.
    /// Defaults to `nil`.
    internal var rawPublicKeyIdentity: NIOSSLPrivateKey? = nil

    internal var _pskClientIdentityProvider: _NIOPSKClientIdentityProvider?
    internal var _pskServerIdentityProvider: _NIOPSKServerIdentityProvider?

    /// PSK Client Callback to get the key based on hint and identity.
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

    /// SSL Context Callback to provide dynamic context based on server name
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

    /// PSK Client Callback to get the key based on an optional hint and identity.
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

    /// PSK Server Callback to get the key based on an optional hint and identity.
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

    /// Optional PSK hint to be used during SSLContext create.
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

    /// The application protocols to use in the connection. Should be an ordered list of ASCII
    /// strings representing the ALPN identifiers of the protocols to negotiate. For clients,
    /// the protocols will be offered in the order given. For servers, the protocols will be matched
    /// against the client's offered protocols in order.
    public var applicationProtocols: [String] {
        get {
            self.encodedApplicationProtocols.map(decodeALPNIdentifier)
        }
        set {
            self.encodedApplicationProtocols = newValue.map(encodeALPNIdentifier)
        }
    }

    internal var encodedApplicationProtocols: [[UInt8]]

    /// The amount of time to wait after initiating a shutdown before performing an unclean
    /// shutdown. Defaults to 5 seconds.
    public var shutdownTimeout: TimeAmount

    /// A callback that can be used to implement `SSLKEYLOGFILE` support.
    public var keyLogCallback: NIOSSLKeyLogCallback?

    /// Whether renegotiation is supported.
    public var renegotiationSupport: NIORenegotiationSupport

    /// Send the CA names derived from the ``trustRoots`` for client authentication.
    /// This instructs the client which identities can be used by evaluating what CA the identity certificate was issued from.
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
    /// Returns a best effort result of whether two ``TLSConfiguration`` objects are equal.
    ///
    /// The "best effort" stems from the fact that we are checking the pointer to the ``keyLogCallback`` closure.
    ///
    /// - warning: You should probably not use this function. This function can return false-negatives, but not false-positives.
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
            && self.rawPublicKeyIdentity == comparing.rawPublicKeyIdentity
            && self.encodedApplicationProtocols == comparing.encodedApplicationProtocols
            && self.shutdownTimeout == comparing.shutdownTimeout && isKeyLoggerCallbacksEqual
            && self.renegotiationSupport == comparing.renegotiationSupport
            && self.sendCANameList == comparing.sendCANameList && isSSLContextCallbackEqual && isPSKClientProviderEqual
            && isPSKServerProviderEqual && self.pskHint == comparing.pskHint && isTLS13PreSharedKeyClientCallbackEqual
            && isTLS13PreSharedKeyServerCallbackEqual
            && self.tls13PreSharedKeyPolicy == comparing.tls13PreSharedKeyPolicy
    }

    /// Returns a best effort hash of this TLS configuration.
    ///
    /// The "best effort" stems from the fact that we are hashing the pointer bytes of the ``keyLogCallback`` closure.
    ///
    /// - warning: You should probably not use this function. This function can return false-negatives, but not false-positives.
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
        hasher.combine(self.rawPublicKeyIdentity)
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

    /// Creates a TLS configuration for use with client-side contexts.
    ///
    /// This provides sensible defaults, and can be used without customisation. For server-side
    /// contexts, you should use ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)`` instead.
    ///
    /// For customising fields, modify the returned TLSConfiguration object.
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

    /// Create a TLS configuration for use with server-side contexts.
    ///
    /// This provides sensible defaults while requiring that you provide any data that is necessary
    /// for server-side function. For client use, try ``TLSConfiguration/makeClientConfiguration()`` instead.
    ///
    /// For customising fields, modify the returned TLSConfiguration object.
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

    /// Creates a TLS configuration for a server that authenticates only with a raw public key
    /// (RFC 7250).
    ///
    /// Like ``makeServerConfiguration(certificateChain:privateKey:)``, but without an X.509
    /// identity and with ``minimumTLSVersion`` set to ``TLSVersion/tlsv13``.
    internal static func makeServerConfiguration(rawPublicKeyIdentity: NIOSSLPrivateKey) -> TLSConfiguration {
        var configuration = TLSConfiguration(
            cipherSuites: defaultCipherSuites,
            verifySignatureAlgorithms: nil,
            signingSignatureAlgorithms: nil,
            minimumTLSVersion: .tlsv13,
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
        configuration.rawPublicKeyIdentity = rawPublicKeyIdentity
        return configuration
    }

    /// Create a TLS configuration for use with server-side or client-side contexts that uses Pre-Shared Keys for TLS 1.2 and below.
    ///
    /// This provides sensible defaults while requiring that you provide any data that is necessary
    /// for server-side or client-side functionality.  This configuration uses Pre-Shared Keys instead of certificates.
    ///
    /// For customising fields, modify the returned TLSConfiguration object.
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

    /// Create a TLS configuration for use with server-side contexts that expect to validate a client
    /// certificate (often called mTLS).
    ///
    /// This provides sensible defaults while requiring that you provide any data that is necessary
    /// for server-side function. For servers that don't need mTLS, try
    /// ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)`` instead.
    ///
    /// This configuration is very similar to ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)`` but
    /// adds a `trustRoots` requirement. These roots will be used to validate the certificate
    /// presented by the peer. It also sets the ``certificateVerification`` field to
    /// ``CertificateVerification/noHostnameVerification``, which enables verification but disables
    /// any hostname checking, which cannot succeed in a server context.
    ///
    /// For customising fields, modify the returned TLSConfiguration object.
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
    /// Create a TLS configuration for use with server-side contexts. This allows setting the ``NIOTLSCipher`` property specifically.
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

    /// Creates a TLS configuration for use with client-side contexts. This allows setting the ``NIOTLSCipher`` property specifically.
    ///
    /// This provides sensible defaults, and can be used without customisation. For server-side
    /// contexts, you should use ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)`` instead.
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

    /// Creates a TLS configuration for use with client-side contexts.
    ///
    /// This provides sensible defaults, and can be used without customisation. For server-side
    /// contexts, you should use ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)`` instead.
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

    /// Creates a TLS configuration for use with client-side contexts.
    ///
    /// This provides sensible defaults, and can be used without customisation. For server-side
    /// contexts, you should use ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)`` instead.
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

    /// Creates a TLS configuration for use with client-side contexts.
    ///
    /// This provides sensible defaults, and can be used without customisation. For server-side
    /// contexts, you should use ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)`` instead.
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

    /// Creates a TLS configuration for use with client-side contexts.
    ///
    /// This provides sensible defaults, and can be used without customisation. For server-side
    /// contexts, you should use ``TLSConfiguration/makeServerConfiguration(certificateChain:privateKey:)`` instead.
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
    /// Provides the resolved signature algorithms for signing, if any.
    ///
    /// Users can override the signature algorithms in two ways. Firstly, they can provide a
    /// value for the `signingSignatureAlgorithms` field in the `TLSConfiguration` structure.
    /// This acts as an artificial limiter, preventing certain algorithms from being used even
    /// though a key might nominally support them.
    ///
    /// Secondly, users can provide a custom key. This custom key is only capable of using
    /// certain signing algorithms.
    ///
    /// This property resolves these two into a single unified set by diffing them together.
    /// If there is no override (i.e. a native key and no override of the
    /// `signingSignatureAlgorithms` field then this returns `nil`.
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

// MARK: Raw public keys

extension TLSConfiguration {
    /// Validates the raw public key settings against the rest of the configuration.
    ///
    /// - throws: ``NIOSSLExtraError/invalidRawPublicKeyConfiguration`` if the settings conflict.
    internal func validateRawPublicKeySettings() throws {
        // TLS 1.3 pre-shared key handshakes don't use certificates, and their policy decides whether certificate
        // handshakes are allowed at all. Raw public keys would bypass that policy, or be bypassed by it.
        let usesTLS13PreSharedKeys =
            self.tls13PreSharedKeyClientCallback != nil || self.tls13PreSharedKeyServerCallback != nil

        if let identity = self.rawPublicKeyIdentity {
            switch identity.representation {
            case .native(let key):
                if !Self.canAuthenticateAsRawPublicKey(key) {
                    throw NIOSSLExtraError.invalidRawPublicKeyConfiguration(
                        reason:
                            "rawPublicKeyIdentity must be an RSA, ECDSA P-256, P-384 or P-521, Ed25519 or ML-DSA key"
                    )
                }
            case .custom:
                throw NIOSSLExtraError.invalidRawPublicKeyConfiguration(
                    reason: "rawPublicKeyIdentity can't be a custom private key"
                )
            }

            if self.sslContextCallback != nil {
                throw NIOSSLExtraError.invalidRawPublicKeyConfiguration(
                    reason: "rawPublicKeyIdentity can't be combined with sslContextCallback"
                )
            }

            // Raw public keys would undermine the pre-shared key policy. A server that only accepts pre-shared keys
            // could complete certificate handshakes with one. A server that prefers a matching pre-shared key would
            // pick the raw public key instead: BoringSSL uses the first credential that matches, and the context's
            // raw public key comes before the pre-shared keys that each connection adds.
            if usesTLS13PreSharedKeys {
                throw NIOSSLExtraError.invalidRawPublicKeyConfiguration(
                    reason: "rawPublicKeyIdentity can't be combined with TLS 1.3 pre-shared keys"
                )
            }
        }
    }

    /// Whether `key` is of a type that can authenticate a TLS peer as a raw public key.
    ///
    /// These are the key types that BoringSSL accepts in a peer's SubjectPublicKeyInfo. The list mirrors the one in
    /// `ssl_parse_peer_subject_public_key_info`, so check it when updating BoringSSL. All of them can sign.
    private static func canAuthenticateAsRawPublicKey(_ key: OpaquePointer) -> Bool {
        switch EVP_PKEY_id(key) {
        case EVP_PKEY_EC:
            switch EVP_PKEY_get_ec_curve_nid(key) {
            case NID_X9_62_prime256v1, NID_secp384r1, NID_secp521r1:
                return true
            default:
                return false
            }
        case EVP_PKEY_RSA, EVP_PKEY_ED25519, EVP_PKEY_ML_DSA_44, EVP_PKEY_ML_DSA_65, EVP_PKEY_ML_DSA_87:
            return true
        default:
            return false
        }
    }
}
