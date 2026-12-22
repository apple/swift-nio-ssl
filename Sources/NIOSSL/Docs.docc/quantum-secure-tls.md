# Quantum-secure TLS

Configure post-quantum hybrid key exchange algorithms in SwiftNIO SSL.

## Overview

SwiftNIO SSL enables quantum-secure key exchange by default. The default ``TLSConfiguration/curves`` list is `[.x25519_MLKEM768, .x25519, .secp256r1, .secp384r1]`, which offers both a post-quantum hybrid key-establishment mechanism and classical fallback options. No configuration changes are required to use it.

To customize the curve list, override ``TLSConfiguration/curves``. For example, to require _only_ post-quantum key exchange:

```swift
tlsConfiguration.curves = [.x25519_MLKEM768]
```

To disable post-quantum key exchange and use only classical curves:

```swift
tlsConfiguration.curves = [.x25519, .secp256r1, .secp384r1]
```