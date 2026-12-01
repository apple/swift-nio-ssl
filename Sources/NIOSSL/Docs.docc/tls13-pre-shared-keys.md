# TLS 1.3 Pre-Shared Keys

Authenticating TLS 1.3 connections with external pre-shared keys instead of certificates.

## Overview

A TLS 1.3 external pre-shared key (PSK) is a secret that both peers obtained out-of-band. When both peers hold the
same key, they can authenticate each other without certificates. SwiftNIO SSL represents these keys with
``NIOTLS13PreSharedKey``.

This is separate from the TLS 1.2 PSK cipher suite support provided by ``TLSConfiguration/pskClientProvider``,
``TLSConfiguration/pskServerProvider``, and ``TLSConfiguration/pskHint``. The two cannot be combined in one
configuration.

> Warning: Anyone who knows a pre-shared key can impersonate either side of the connection, and pre-shared keys are
> exposed to offline brute-force attacks. Keys must be high-entropy secrets, such as 32 bytes from a cryptographically
> secure random number generator. Passwords or short PINs are not safe to use as pre-shared keys.

## Interoperability

SwiftNIO SSL implements TLS 1.3 PSKs using the importer interface from
[RFC 9258](https://www.rfc-editor.org/rfc/rfc9258). The identity sent on the wire encodes the
``NIOTLS13PreSharedKey/Identity/externalIdentity``, the ``NIOTLS13PreSharedKey/Identity/context``, the target
protocol, and the target hash function.

These keys therefore only interoperate with peers that also implement RFC 9258 importers, such as other SwiftNIO SSL
or BoringSSL peers. They **do not** interoperate with implementations that use the raw RFC 8446 external PSK
interface, such as OpenSSL's `-psk` option.

Both peers must agree on the identity, the context, the key, and the ``NIOTLS13PreSharedKey/HashFunction``.

## Configuring a client

Clients choose the keys to offer with a ``NIOTLS13PreSharedKeyClientCallback``. It runs once per connection, before
the ClientHello is sent, and receives the hostname passed to ``NIOSSLClientHandler``. It completes a promise with a
``NIOTLS13PreSharedKeyClientResponse`` holding the keys to offer, and may do so asynchronously, for example after
fetching a key from a secure store.

```swift
let configuration = TLSConfiguration.makeTLS13PreSharedKeyClientConfiguration { context, promise in
    promise.succeed(.init(preSharedKeys: keyStore.keys(for: context.serverHostname)))
}
```

Identities are sent in the clear, so only offer the keys meant for that server. Every key is offered twice, once per
supported TLS 1.3 hash function, so each key adds to the size of the ClientHello. Identities must be unique.

If the callback fails the promise, or returns no keys when only PSK handshakes are accepted, the connection fails
without sending a ClientHello.

## Configuring a server

Servers look up keys with a ``NIOTLS13PreSharedKeyServerCallback``. The callback receives the identities offered by
the client, and completes a promise with a ``NIOTLS13PreSharedKeyServerResponse`` holding the keys the server is
willing to use. The promise may be completed asynchronously, for example after a database lookup.

```swift
let configuration = TLSConfiguration.makeTLS13PreSharedKeyServerConfiguration { context, promise in
    promise.succeed(.init(preSharedKeys: keyStore.keys(for: context.offeredIdentities)))
}
```

The callback is invoked at most once per handshake. It is only invoked when the client offers TLS 1.3 and at least one
TLS 1.3 PSK identity. ClientHellos with a malformed `pre_shared_key` extension are rejected without invoking it. The
offered identities and the ``NIOTLS13PreSharedKeyServerContext/serverHostname`` are controlled by the client, and are
not authenticated when the callback runs.

If the callback returns several keys that match offered identities, the first of them is used.

## Callbacks

Both callbacks run on the event loop. They must not block, and must not synchronously call back into the channel, for
example by closing it.

A configuration may set both ``TLSConfiguration/tls13PreSharedKeyClientCallback`` and
``TLSConfiguration/tls13PreSharedKeyServerCallback``, so that, like a mutual TLS configuration, it can be used at both
ends of a connection. A configuration that only sets one of them can only be used in that role. Creating a
``NIOSSLClientHandler`` from a configuration without a client callback throws
``NIOSSLExtraError/invalidTLS13PreSharedKeyConfiguration``, and a ``NIOSSLServerHandler`` created from a configuration
without a server callback fails the connection with that error. Otherwise those connections would have no keys, and
could fall back to certificates when the policy doesn't allow it.

## TLS versions

Configuring TLS 1.3 PSKs always requires TLS 1.3. The effective ``TLSConfiguration/minimumTLSVersion`` is raised to
``TLSVersion/tlsv13``, even on servers that also have a certificate. Creating a ``NIOSSLContext`` throws
``NIOSSLExtraError/invalidTLS13PreSharedKeyConfiguration`` if ``TLSConfiguration/maximumTLSVersion`` is lower than
TLS 1.3.

Peers that don't offer TLS 1.3 are rejected with a `protocol_version` alert.

## Certificate fallback

TLS 1.3 has two kinds of handshake. In a PSK handshake, the key authenticates both peers, and neither sends a
certificate. In a certificate handshake, the server authenticates with its certificate, and the client also
authenticates with one if the server requires it.

``TLSConfiguration/tls13PreSharedKeyPolicy`` controls which kinds are accepted, and means the same for clients and
servers. By default, only PSK handshakes are accepted (``NIOTLS13PreSharedKeyPolicy/preSharedKeyOnly``), whatever
``TLSConfiguration/certificateVerification`` says. To also accept certificate handshakes, use
``NIOTLS13PreSharedKeyPolicy/preSharedKeyOrCertificate``. Then:

- Servers must have a certificate, which they use when no PSK matches.
- Clients validate the server's certificate according to ``TLSConfiguration/certificateVerification``, which must not
  be ``CertificateVerification/none``.

Peers prefer a matching PSK over a certificate. Fallback only happens when no PSK identity matches. If an identity
matches but the keys or hash functions differ, the handshake fails, even if a certificate is available.

Servers using ``NIOTLS13PreSharedKeyPolicy/preSharedKeyOrCertificate`` may also set
``TLSConfiguration/sslContextCallback``, for example to choose a certificate based on the server name. That callback
runs on every handshake, before the server chooses between a PSK and its certificate, so it runs for PSK clients too.
If it fails, the handshake fails, even if the client offered a matching PSK.

## Behavioral matrix

| Client | PSK-only server | PSK-or-certificate server | Certificate server |
|--------|-----------------|---------------------------|--------------------|
| PSK-only, matching key | PSK handshake | PSK handshake | Fails |
| PSK-only, unknown identity | Fails | Fails | Fails |
| PSK-or-certificate, matching key | PSK handshake | PSK handshake | Certificate handshake |
| PSK-or-certificate, unknown identity | Fails | Certificate handshake | Certificate handshake |
| Matching identity, wrong key or hash function | Fails | Fails | — |
| Certificate client, TLS 1.3 | Fails | Certificate handshake | Certificate handshake |
| Any client limited to TLS 1.2 or lower | Fails | Fails | Depends on server |

## Client certificates

Certificate settings only apply to certificate handshakes. In particular, TLS 1.3 never requests client certificates
in PSK handshakes, so the PSK authenticates the client instead. A server using
``NIOTLS13PreSharedKeyPolicy/preSharedKeyOrCertificate`` that requires client certificates therefore accepts either a
PSK, or a certificate handshake in which the client presents a certificate. A server using
``NIOTLS13PreSharedKeyPolicy/preSharedKeyOnly`` never performs certificate handshakes, so creating a ``NIOSSLContext``
that also verifies client certificates, even with ``CertificateVerification/optionalVerification``, throws
``NIOSSLExtraError/invalidTLS13PreSharedKeyConfiguration``, as that verification could never apply.

## Hostnames

In PSK handshakes there is no certificate, so the server hostname is not validated. The PSK alone authenticates the
peer. Choose identities and keys so that each key is only valid for the servers that should accept it.

## Inspecting connections

After the handshake, ``NIOSSLHandler/tls13PreSharedKeyIdentity`` (and the `nioSSL_tls13PreSharedKeyIdentity()`
helpers on `Channel` and `ChannelPipeline.SynchronousOperations`) report which key authenticated the connection. It is
`nil` for certificate handshakes.

## Session resumption

Servers configured with a ``TLSConfiguration/tls13PreSharedKeyServerCallback`` do not issue session tickets. Resumed
sessions would not re-check that the PSK is still valid, so every connection performs a full handshake. Removing a
key from the server's store therefore takes effect immediately.
