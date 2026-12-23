# ``NIOSSL``

Secure SwiftNIO connections with TLS using BoringSSL.

## Overview

SwiftNIO SSL is a Swift package that implements TLS on top of BoringSSL. Use it with SwiftNIO to build protocol clients and servers that secure data in flight with TLS.

The package name comes from BoringSSL, the underlying library it wraps, rather than the older SSL protocol name.

### Using SwiftNIO SSL

SwiftNIO SSL provides two `ChannelHandler` types for securing a data stream: ``NIOSSLClientHandler`` and ``NIOSSLServerHandler``. Add either handler to a `Channel` pipeline to secure communication on that channel.

SwiftNIO SSL also provides low-level primitives for configuring TLS connections.

To secure a server connection, supply an X.509 certificate chain (in PEM or DER format; PEM is simpler to work with) and the private key for the leaf certificate. Wrap them in a ``TLSConfiguration`` to create a ``NIOSSLContext`` and initialize the handler:

@Snippet(path: "swift-nio-ssl/Snippets/UsingNIOSSL", slice: "server")

Client setup is simpler because you don't need a certificate chain or private key (though clients can provide them):

@Snippet(path: "swift-nio-ssl/Snippets/UsingNIOSSL", slice: "client")

> Note: ``TLSConfiguration/makeClientConfiguration()`` leaves ``TLSConfiguration/applicationProtocols`` empty by default, which is appropriate for most non-HTTP protocols and HTTP/1.1. If you connect to a server that requires Application-Layer Protocol Negotiation (ALPN) --- such as HTTP/2 --- set `configuration.applicationProtocols` (for example, `["h2", "http/1.1"]` or `["h2"]`) before creating ``NIOSSLContext``.

Recent versions of SwiftNIO SSL support Swift 6.2 and newer. The following table lists the minimum Swift version for each release:

SwiftNIO SSL        | Minimum Swift version
--------------------|----------------------
`2.0.0 ..< 2.14.0`  | 5.0
`2.14.0 ..< 2.19.0` | 5.2
`2.19.0 ..< 2.23.0` | 5.4
`2.23.0 ..< 2.23.2` | 5.5.2
`2.23.2 ..< 2.26.0` | 5.6
`2.26.0 ..< 2.27.0` | 5.7
`2.27.0 ..< 2.29.3` | 5.8
`2.29.3 ..< 2.31.0` | 5.9
`2.31.0 ..< 2.35.0` | 5.10
`2.35.0 ..< 2.37.0` | 6.0
`2.37.0 ..< 2.37.8` | 6.1
`2.37.8 ..<`        | 6.2

## Topics

### Articles

- <doc:quantum-secure-tls>
- <doc:trust-roots-behavior>
- <doc:tls13-pre-shared-keys>

### Channel handlers

- ``NIOSSLClientHandler``
- ``NIOSSLServerHandler``
- ``NIOSSLHandler``

### Certificates and keys

- ``NIOSSLCertificate``
- ``NIOSSLPrivateKey``
- ``NIOSSLPassphraseCallback``
- ``NIOSSLPassphraseSetter``
- ``NIOSSLPublicKey``
- ``NIOSSLCustomPrivateKey``
- ``NIOSSLPKCS12Bundle``

### Custom verification callbacks

- ``NIOSSLCustomVerificationCallback``
- ``NIOSSLVerificationCallback``
- ``NIOSSLVerificationResult``

### Configuration and state

- ``TLSConfiguration``
- ``TLSVersion``
- ``NIOTLSCipher``
- ``NIOSSLSerializationFormats``
- ``CertificateVerification``
- ``NIORenegotiationSupport``
- ``SignatureAlgorithm``
- ``defaultCipherSuites``
- ``NIOSSLTrustRoots``
- ``NIOSSLAdditionalTrustRoots``
- ``NIOSSLCertificateSource``
- ``NIOSSLPrivateKeySource``
- ``NIOSSLKeyLogCallback``
- ``NIOPSKClientIdentityCallback``
- ``NIOPSKServerIdentityCallback``
- ``PSKServerIdentityResponse``
- ``PSKClientIdentityResponse``
- ``NIOTLS13PreSharedKey``
- ``NIOTLS13PreSharedKeyPolicy``
- ``NIOTLS13PreSharedKeyClientContext``
- ``NIOTLS13PreSharedKeyClientResponse``
- ``NIOTLS13PreSharedKeyClientCallback``
- ``NIOTLS13PreSharedKeyServerContext``
- ``NIOTLS13PreSharedKeyServerResponse``
- ``NIOTLS13PreSharedKeyServerCallback``
- ``NIOSSLContext``

### Generic TLS abstractions

- ``NIOSSLClientTLSProvider``

### Utility objects

- ``NIOSSLSecureBytes``
- ``NIOSSLObjectIdentifier``

### Errors

- ``NIOSSLError``
- ``BoringSSLError``
- ``NIOBoringSSLErrorStack``
- ``BoringSSLInternalError``
- ``NIOSSLCloseTimedOutError``
- ``NIOTLSUnwrappingError``
- ``NIOSSLExtraError``
