//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2017-2018 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

@_implementationOnly import CNIOBoringSSL

/// A callback that SwiftNIO SSL invokes when it needs a passphrase to decrypt an encrypted private key.
///
/// SwiftNIO SSL calls this callback with a non-escaping ``NIOSSLPassphraseSetter`` closure. Call
/// that closure with the passphrase bytes; failing to call it causes decryption to fail.
///
/// BoringSSL no longer accesses the `Collection` you pass once ``NIOSSLPassphraseSetter`` returns,
/// so you can safely scrub or destroy any memory storing the passphrase afterward.
public typealias NIOSSLPassphraseCallback<Bytes: Collection> = (NIOSSLPassphraseSetter<Bytes>) throws -> Void
where Bytes.Element == UInt8

/// A closure you invoke to supply passphrase bytes to BoringSSL during private key decryption.
///
/// SwiftNIO SSL passes this closure to your ``NIOSSLPassphraseCallback``.
public typealias NIOSSLPassphraseSetter<Bytes: Collection> = (Bytes) -> Void where Bytes.Element == UInt8

/// An internal protocol that type-erases generic passphrase callback managers for C interop.
///
/// Because ``NIOSSLPassphraseSetter`` is generic over `Collection`, ``BoringSSLPassphraseCallbackManager``
/// is generic too and can't be unwrapped directly from `Unmanaged` inside
/// ``globalBoringSSLPassphraseCallback``. Holding it through ``CallbackManagerProtocol`` avoids
/// knowing the concrete collection type at the C callback boundary.
internal protocol CallbackManagerProtocol: AnyObject {
    func invoke(buffer: UnsafeMutableBufferPointer<CChar>) -> CInt
}

/// This class exists primarily to work around the fact that Swift does not let us stuff
/// a closure into an `Unmanaged`. Instead, we use this object to keep hold of it.
final class BoringSSLPassphraseCallbackManager<Bytes: Collection>: CallbackManagerProtocol
where Bytes.Element == UInt8 {
    private let userCallback: NIOSSLPassphraseCallback<Bytes>

    init(userCallback: @escaping NIOSSLPassphraseCallback<Bytes>) {
        // We have to type-erase this.
        self.userCallback = userCallback
    }

    func invoke(buffer: UnsafeMutableBufferPointer<CChar>) -> CInt {
        var count: CInt = 0

        do {
            try self.userCallback { passphraseBytes in
                // If we don't have enough space for the passphrase plus NUL, bail out.
                guard passphraseBytes.count < buffer.count else { return }
                // CChar is signed on some platforms, so a value-preserving conversion traps on bytes >= 0x80.
                // Copy the bit pattern instead.
                _ = buffer.initialize(from: passphraseBytes.lazy.map { CChar(truncatingIfNeeded: $0) })
                count = CInt(passphraseBytes.count)

                // We need to add a NUL terminator, in case the user did not.
                buffer[Int(passphraseBytes.count)] = 0
            }
        } catch {
            // If we hit an error here, we just need to tolerate it. We'll return zero-length.
            count = 0
        }

        return count
    }
}

/// Our global static BoringSSL passphrase callback. This is used as a thunk to dispatch out to
/// the user-provided callback.
func globalBoringSSLPassphraseCallback(
    buf: UnsafeMutablePointer<CChar>?,
    size: CInt,
    rwflag: CInt,
    u: UnsafeMutableRawPointer?
) -> CInt {
    guard let buffer = buf, let userData = u else {
        preconditionFailure(
            "Invalid pointers passed to passphrase callback, buf: \(String(describing: buf)) u: \(String(describing: u))"
        )
    }
    let bufferPointer = UnsafeMutableBufferPointer(start: buffer, count: Int(size))
    guard let cbManager = Unmanaged<AnyObject>.fromOpaque(userData).takeUnretainedValue() as? CallbackManagerProtocol
    else {
        preconditionFailure("Failed to pass object that can handle callback")
    }
    return cbManager.invoke(buffer: bufferPointer)
}

/// A reference to a BoringSSL private key or custom private key implementation.
///
/// Wraps a BoringSSL `EVP_PKEY *` with automatic reference counting so BoringSSL doesn't free the
/// underlying key while Swift still references it. Convenience initializers load keys from byte
/// buffers, file paths, or a ``NIOSSLCustomPrivateKey``.
public final class NIOSSLPrivateKey {
    @usableFromInline
    internal enum Representation {
        case native(OpaquePointer)  // <EVP_PKEY>
        case custom(AnyNIOSSLCustomPrivateKey)
    }

    @usableFromInline
    internal let representation: Representation

    internal func withUnsafeMutableEVPPKEYPointer<ReturnType>(
        _ body: (OpaquePointer) throws -> ReturnType
    ) rethrows -> ReturnType {
        guard case .native(let pointer) = self.representation else {
            preconditionFailure()
        }

        return try body(pointer)
    }

    private init(withReference ref: OpaquePointer) {
        self.representation = .native(ref)
    }

    /// A delegating initializer for `init(file:format:passphraseCallback)` and `init(file:format:)`.
    private convenience init(
        file: String,
        format: NIOSSLSerializationFormats,
        callbackManager: CallbackManagerProtocol?
    ) throws {
        let fileObject = try Posix.fopen(file: file, mode: "rb")
        defer {
            // If fclose fails there is nothing we can do about it.
            _ = try? Posix.fclose(file: fileObject)
        }

        let key = withExtendedLifetime(callbackManager) { callbackManager -> OpaquePointer? in
            guard let bio = BIO_new_fp(fileObject, BIO_NOCLOSE) else {
                return nil
            }
            defer {
                BIO_free(bio)
            }

            switch format {
            case .pem:
                // This annoying conditional binding is used to work around the fact that I cannot pass
                // a variable to a function pointer argument.
                if let callbackManager = callbackManager {
                    return PEM_read_PrivateKey(
                        fileObject,
                        nil,
                        { globalBoringSSLPassphraseCallback(buf: $0, size: $1, rwflag: $2, u: $3) },
                        Unmanaged.passUnretained(callbackManager as AnyObject).toOpaque()
                    )
                } else {
                    return PEM_read_PrivateKey(fileObject, nil, nil, nil)
                }
            case .der:
                return d2i_PrivateKey_fp(fileObject, nil)
            }
        }

        if key == nil {
            throw NIOSSLError.failedToLoadPrivateKey
        }

        self.init(withReference: key!)
    }

    /// A delegating initializer for `init(buffer:format:passphraseCallback)` and `init(buffer:format:)`.
    private convenience init(
        bytes: [UInt8],
        format: NIOSSLSerializationFormats,
        callbackManager: CallbackManagerProtocol?
    ) throws {
        let ref = bytes.withUnsafeBytes { (ptr) -> OpaquePointer? in
            let bio = BIO_new_mem_buf(ptr.baseAddress!, ptr.count)!
            defer {
                BIO_free(bio)
            }

            return withExtendedLifetime(callbackManager) { callbackManager -> OpaquePointer? in
                switch format {
                case .pem:
                    if let callbackManager = callbackManager {
                        // This annoying conditional binding is used to work around the fact that I cannot pass
                        // a variable to a function pointer argument.
                        return PEM_read_bio_PrivateKey(
                            bio,
                            nil,
                            { globalBoringSSLPassphraseCallback(buf: $0, size: $1, rwflag: $2, u: $3) },
                            Unmanaged.passUnretained(callbackManager as AnyObject).toOpaque()
                        )
                    } else {
                        return PEM_read_bio_PrivateKey(bio, nil, nil, nil)
                    }
                case .der:
                    return d2i_PrivateKey_bio(bio, nil)
                }
            }
        }

        if ref == nil {
            throw NIOSSLError.failedToLoadPrivateKey
        }

        self.init(withReference: ref!)
    }

    /// Creates a private key from a PEM or DER file at the specified path.
    ///
    /// - Parameters:
    ///   - file: The path to the file to load.
    ///   - format: The format of the key to load, either DER or PEM.
    public convenience init(file: String, format: NIOSSLSerializationFormats) throws {
        try self.init(file: file, format: format, callbackManager: nil)
    }

    /// Creates a private key from a PEM or DER file using a passphrase callback for encrypted keys.
    ///
    /// - Parameters:
    ///   - file: The path to the file to load.
    ///   - format: The format of the key to load, either DER or PEM.
    ///   - passphraseCallback: A callback that supplies the passphrase for encrypted keys.
    public convenience init<T: Collection>(
        file: String,
        format: NIOSSLSerializationFormats,
        passphraseCallback: @escaping NIOSSLPassphraseCallback<T>
    ) throws where T.Element == UInt8 {
        let manager = BoringSSLPassphraseCallbackManager(userCallback: passphraseCallback)
        try self.init(file: file, format: format, callbackManager: manager)
    }

    /// Creates a private key from a buffer of signed bytes in PEM or DER format.
    ///
    /// - Parameters:
    ///   - buffer: The key bytes.
    ///   - format: The format of the key to load, either DER or PEM.
    /// - SeeAlso: ``NIOSSLPrivateKey/init(bytes:format:)``
    @available(*, deprecated, renamed: "NIOSSLPrivateKey.init(bytes:format:)")
    public convenience init(buffer: [Int8], format: NIOSSLSerializationFormats) throws {
        try self.init(bytes: buffer.map(UInt8.init), format: format)
    }

    /// Creates a private key from a buffer of bytes in PEM or DER format.
    ///
    /// - Parameters:
    ///   - bytes: The key bytes.
    ///   - format: The format of the key to load, either DER or PEM.
    public convenience init(bytes: [UInt8], format: NIOSSLSerializationFormats) throws {
        try self.init(bytes: bytes, format: format, callbackManager: nil)
    }

    /// Creates a private key from signed bytes in PEM or DER format using a passphrase callback.
    ///
    /// - Parameters:
    ///   - buffer: The key bytes.
    ///   - format: The format of the key to load, either DER or PEM.
    ///   - passphraseCallback: A callback that supplies the passphrase for encrypted keys.
    /// - SeeAlso: ``NIOSSLPrivateKey/init(bytes:format:passphraseCallback:)``
    @available(*, deprecated, renamed: "NIOSSLPrivateKey.init(bytes:format:passphraseCallback:)")
    public convenience init<T: Collection>(
        buffer: [Int8],
        format: NIOSSLSerializationFormats,
        passphraseCallback: @escaping NIOSSLPassphraseCallback<T>
    ) throws where T.Element == UInt8 {
        try self.init(bytes: buffer.map(UInt8.init), format: format, passphraseCallback: passphraseCallback)
    }

    /// Creates a private key from bytes in PEM or DER format using a passphrase callback.
    ///
    /// - Parameters:
    ///   - bytes: The key bytes.
    ///   - format: The format of the key to load, either DER or PEM.
    ///   - passphraseCallback: A callback that supplies the passphrase for encrypted keys.
    public convenience init<T: Collection>(
        bytes: [UInt8],
        format: NIOSSLSerializationFormats,
        passphraseCallback: @escaping NIOSSLPassphraseCallback<T>
    ) throws where T.Element == UInt8 {
        let manager = BoringSSLPassphraseCallbackManager(userCallback: passphraseCallback)
        try self.init(bytes: bytes, format: format, callbackManager: manager)
    }

    /// Creates a private key backed by a custom private key implementation.
    ///
    /// `customPrivateKey` must conform to both ``NIOSSLCustomPrivateKey`` and `Hashable` because
    /// ``NIOSSLPrivateKey`` conforms to `Hashable`.
    ///
    /// - Parameters:
    ///   - customPrivateKey: The custom private key to use with the TLS certificate.
    @inlinable
    public init<CustomKey: NIOSSLCustomPrivateKey & Hashable>(customPrivateKey: CustomKey) {
        self.representation = .custom(AnyNIOSSLCustomPrivateKey(customPrivateKey))
    }

    /// Creates a private key wrapping an owned BoringSSL `EVP_PKEY` pointer.
    ///
    /// Avoid this method when possible because it takes ownership without incrementing BoringSSL's
    /// reference count or duplicating the `EVP_PKEY` object, and frees it on deinitialization.
    /// Retain or duplicate the `EVP_PKEY` first (for example, with `EVP_PKEY_up_ref`) if you need
    /// the original pointer to stay alive. Prefer the convenience initializers instead.
    static internal func fromUnsafePointer(takingOwnership pointer: OpaquePointer) -> NIOSSLPrivateKey {
        NIOSSLPrivateKey(withReference: pointer)
    }

    deinit {
        switch self.representation {
        case .native(let ref):
            EVP_PKEY_free(ref)
        case .custom:
            // Merely dropping the ref is enough.
            ()
        }
    }
}

// NIOSSLPrivateKey is publicly immutable and we do not internally mutate it after initialisation.
// It is therefore Sendable.
extension NIOSSLPrivateKey: @unchecked Sendable {}

// MARK:- Utilities
extension NIOSSLPrivateKey {
    /// Calls the given body function with a temporary buffer containing the DER-encoded bytes of this
    /// private key. This function does allocate for these bytes, but there is no way to avoid doing so with the
    /// X509 API in BoringSSL.
    ///
    /// The pointer provided to the closure is not valid beyond the lifetime of this method call.
    ///
    /// This method is only safe to call on native private keys.
    private static func withUnsafeDERBuffer<T>(
        of ref: OpaquePointer,
        _ body: (UnsafeRawBufferPointer) throws -> T
    ) throws -> T {
        guard let bio = BIO_new(BIO_s_mem()) else {
            fatalError("Failed to malloc for a BIO handler")
        }

        defer {
            BIO_free(bio)
        }

        let rc = i2d_PrivateKey_bio(bio, ref)
        guard rc == 1 else {
            let errorStack = BoringSSLError.buildErrorStack()
            throw BoringSSLError.unknownError(errorStack)
        }

        var dataPtr: UnsafeMutablePointer<CChar>? = nil
        let length = BIO_get_mem_data(bio, &dataPtr)

        guard let bytes = dataPtr.map({ UnsafeRawBufferPointer(start: $0, count: length) }) else {
            fatalError("Failed to map bytes from a private key")
        }

        return try body(bytes)
    }

    /// The custom signing algorithms required by this private key, if any.
    ///
    /// Is `nil` when the key is a native key, as this is handled by BoringSSL.
    internal var customSigningAlgorithms: [SignatureAlgorithm]? {
        switch self.representation {
        case .native:
            return nil
        case .custom(let customKey):
            return customKey.signatureAlgorithms
        }
    }

    /// The DER-encoded bytes for this private key.
    public var derBytes: [UInt8] {
        get throws {
            switch self.representation {
            case .native(let evpKey):
                return try Self.withUnsafeDERBuffer(of: evpKey) { Array($0) }
            case .custom(let custom):
                return custom.derBytes
            }
        }
    }
}

extension NIOSSLPrivateKey: Equatable {
    public static func == (lhs: NIOSSLPrivateKey, rhs: NIOSSLPrivateKey) -> Bool {
        switch (lhs.representation, rhs.representation) {
        case (.native, .native):
            // Annoyingly, EVP_PKEY_cmp does not have a traditional return value pattern. 1 means equal, 0 means non-equal,
            // negative means error. Here we treat "error" as "not equal", because we have no error reporting mechanism from this call site,
            // and anyway, BoringSSL considers "these keys aren't of the same type" to be an error, which is in my mind pretty ludicrous.
            return lhs.withUnsafeMutableEVPPKEYPointer { lhsRef in
                rhs.withUnsafeMutableEVPPKEYPointer { rhsRef in
                    EVP_PKEY_cmp(lhsRef, rhsRef) == 1
                }
            }

        case (.custom(let lhsCustom), .custom(let rhsCustom)):
            return lhsCustom == rhsCustom

        case (.native, .custom), (.custom, .native):
            return false
        }
    }
}

extension NIOSSLPrivateKey: Hashable {
    public func hash(into hasher: inout Hasher) {
        switch self.representation {
        case .native(let ref):
            // Sadly, BoringSSL doesn't provide us with a nice key hashing function, so we serialize the key into DER and
            // feed that into the hasher. We serialize the public key: `==` (EVP_PKEY_cmp) only compares public keys,
            // and unlike i2d_PrivateKey, which only supports RSA, EC and DSA keys, i2d_PUBKEY supports every key type
            // that NIOSSL can load. This incurs an allocation.
            hasher.combine(0)
            var der: UnsafeMutablePointer<UInt8>? = nil
            let length = withExtendedLifetime(self) {
                i2d_PUBKEY(ref, &der)
            }
            // A native key always has a public key that BoringSSL can encode.
            precondition(length > 0, "Failed to encode the public key of a private key")
            defer {
                OPENSSL_free(der)
            }
            hasher.combine(bytes: UnsafeRawBufferPointer(start: der, count: Int(length)))
        case .custom(let custom):
            hasher.combine(1)
            custom.hash(into: &hasher)
        }
    }
}

@available(*, unavailable)
extension NIOSSLPrivateKey.Representation: Sendable {}
