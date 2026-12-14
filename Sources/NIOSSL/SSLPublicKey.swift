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

/// A ``NIOSSLPublicKey`` is an abstract handle to a public key owned by BoringSSL.
///
/// This object is of minimal utility, as it cannot be used for very many operations
/// in ``NIOSSL``. Its primary purpose is to allow extracting public keys from
/// ``NIOSSLCertificate`` objects to be serialized, so that they can be passed to
/// general-purpose cryptography libraries.
public final class NIOSSLPublicKey {
    private let ref: OpaquePointer  // <EVP_PKEY>

    fileprivate init(withOwnedReference ref: OpaquePointer) {
        self.ref = ref
    }

    deinit {
        EVP_PKEY_free(self.ref)
    }
}

// NIOSSLPublicKey is publicly immutable and we do not internally mutate it after initialisation.
// It is therefore Sendable.
extension NIOSSLPublicKey: @unchecked Sendable {}

// MARK:- Helpful initializers
extension NIOSSLPublicKey {
    /// Create a ``NIOSSLPublicKey`` object from an internal `EVP_PKEY` pointer.
    ///
    /// This method expects `pointer` to be passed at +1, and consumes that reference.
    ///
    /// - parameters:
    ///    - pointer: A pointer to an `EVP_PKEY` structure containing the public key.
    /// - returns: An `NIOSSLPublicKey` wrapping the pointer.
    internal static func fromInternalPointer(takingOwnership pointer: OpaquePointer) -> NIOSSLPublicKey {
        NIOSSLPublicKey(withOwnedReference: pointer)
    }

    /// Create a ``NIOSSLPublicKey`` from a DER or PEM encoded SubjectPublicKeyInfo.
    ///
    /// The SubjectPublicKeyInfo format is defined in RFC 5280. Any key type that BoringSSL supports is
    /// accepted.
    ///
    /// DER input must be exactly one SubjectPublicKeyInfo, without trailing bytes. PEM input must contain
    /// exactly one block, labelled `PUBLIC KEY` and without headers. Text before or after the block is ignored.
    ///
    /// - parameters:
    ///     - bytes: The SubjectPublicKeyInfo bytes.
    ///     - format: The format of the bytes, either DER or PEM.
    /// - throws: ``NIOSSLExtraError/failedToLoadPublicKey`` if the bytes can't be parsed as a public key of a
    ///     type that BoringSSL supports.
    internal convenience init(bytes: [UInt8], format: NIOSSLSerializationFormats) throws {
        // BoringSSL reports parsing failures through the thread's error queue, and we report them by throwing.
        // Start from an empty queue, so that any error on it is ours, and don't leave anything behind for the next
        // BoringSSL call on this thread to trip over.
        ERR_clear_error()
        defer {
            ERR_clear_error()
        }

        let key: OpaquePointer
        switch format {
        case .der:
            key = try NIOSSLPublicKey.decodeSubjectPublicKeyInfo(fromDER: bytes)
        case .pem:
            key = try NIOSSLPublicKey.decodeSubjectPublicKeyInfo(fromPEM: bytes)
        }

        self.init(withOwnedReference: key)
    }

    /// Decodes a DER encoded SubjectPublicKeyInfo, which must not be followed by any other bytes.
    ///
    /// The caller owns the returned `EVP_PKEY`.
    private static func decodeSubjectPublicKeyInfo(fromDER der: [UInt8]) throws -> OpaquePointer {
        try der.withUnsafeBufferPointer { buffer -> OpaquePointer in
            var cbs = CBS()
            CBS_init(&cbs, buffer.baseAddress, buffer.count)

            guard let key = EVP_parse_public_key(&cbs) else {
                // A well-formed key of a type that BoringSSL doesn't support fails as an unsupported algorithm.
                if ERR_equals(ERR_peek_last_error(), CInt(ERR_LIB_EVP), EVP_R_UNSUPPORTED_ALGORITHM) == 1 {
                    throw NIOSSLExtraError.failedToLoadPublicKey(reason: "unsupported key type")
                }
                throw NIOSSLExtraError.failedToLoadPublicKey(reason: "malformed DER")
            }

            // `EVP_parse_public_key` only consumes the SubjectPublicKeyInfo.
            if CBS_len(&cbs) != 0 {
                EVP_PKEY_free(key)
                throw NIOSSLExtraError.failedToLoadPublicKey(reason: "malformed DER")
            }

            return key
        }
    }

    /// Decodes a SubjectPublicKeyInfo from PEM input that contains exactly one block, labelled `PUBLIC KEY`.
    ///
    /// The caller owns the returned `EVP_PKEY`, and is responsible for clearing the error queue.
    private static func decodeSubjectPublicKeyInfo(fromPEM pem: [UInt8]) throws -> OpaquePointer {
        try pem.withUnsafeBufferPointer { buffer -> OpaquePointer in
            guard let bio = BIO_new_mem_buf(buffer.baseAddress, buffer.count) else {
                fatalError("Failed to malloc for a BIO handler")
            }

            defer {
                BIO_free(bio)
            }

            // We can't use PEM_read_bio_PUBKEY here: it skips blocks with other labels,
            // and it ignores everything after the first PUBLIC KEY block. We want to ensure that
            // this file only contains one key.
            guard let block = NIOSSLPublicKey.readPEMBlock(from: bio) else {
                throw NIOSSLExtraError.failedToLoadPublicKey(reason: "no valid PEM block")
            }

            // Compare the label byte for byte: String equality would accept labels that are
            // only canonically equivalent.
            guard block.label.utf8.elementsEqual(PEM_STRING_PUBLIC.utf8) else {
                throw NIOSSLExtraError.failedToLoadPublicKey(reason: "PEM label isn't PUBLIC KEY")
            }

            // BoringSSL treats everything up to a blank line in the block as headers, and only decodes what follows.
            // RFC 7468 doesn't allow headers in a PUBLIC KEY block, and ignoring them would let the block show a
            // different key than the one we load.
            if block.hasHeaders {
                throw NIOSSLExtraError.failedToLoadPublicKey(reason: "PEM block has headers")
            }

            // There must not be a second block. Running out of input is the only acceptable reason
            // for the next read to fail. Check the read's error (the newest one) with `ERR_peek_last_error`.
            let hasNoSecondBlock = NIOSSLPublicKey.readPEMBlock(from: bio) == nil
            let isEndOfInput = ERR_equals(ERR_peek_last_error(), CInt(ERR_LIB_PEM), PEM_R_NO_START_LINE) == 1
            guard hasNoSecondBlock && isEndOfInput else {
                throw NIOSSLExtraError.failedToLoadPublicKey(reason: "more than one PEM block")
            }

            return try NIOSSLPublicKey.decodeSubjectPublicKeyInfo(fromDER: block.contents)
        }
    }

    /// Reads the next PEM block from `bio`, or returns `nil` if there isn't one or it can't be decoded.
    private static func readPEMBlock(
        from bio: OpaquePointer
    ) -> (label: String, hasHeaders: Bool, contents: [UInt8])? {
        var name: UnsafeMutablePointer<CChar>? = nil
        var header: UnsafeMutablePointer<CChar>? = nil
        var data: UnsafeMutablePointer<UInt8>? = nil
        var length: CLong = 0

        guard PEM_read_bio(bio, &name, &header, &data, &length) == 1 else {
            return nil
        }

        // When the function returns 1 these will be assigned.
        assert(name != nil)
        assert(header != nil)
        assert(data != nil)

        // On success all three belong to us.
        defer {
            OPENSSL_free(name)
            OPENSSL_free(header)
            OPENSSL_free(data)
        }

        return (
            String(cString: name!),
            header!.pointee != 0,
            Array(UnsafeBufferPointer(start: data, count: Int(length)))
        )
    }
}

extension NIOSSLPublicKey {
    /// Extracts the bytes of this public key in the SubjectPublicKeyInfo format.
    ///
    /// The SubjectPublicKeyInfo format is defined in RFC 5280. In addition to the raw key bytes, it also
    /// provides an identifier of the algorithm, ensuring that the key can be unambiguously decoded.
    ///
    /// - returns: The DER-encoded SubjectPublicKeyInfo bytes for this public key.
    /// - throws: If an error occurred while serializing the key.
    public func toSPKIBytes() throws -> [UInt8] {
        guard let bio = BIO_new(BIO_s_mem()) else {
            fatalError("Failed to malloc for a BIO handler")
        }

        defer {
            BIO_free(bio)
        }

        let rc = i2d_PUBKEY_bio(bio, self.ref)
        guard rc == 1 else {
            let errorStack = BoringSSLError.buildErrorStack()
            throw BoringSSLError.unknownError(errorStack)
        }

        var dataPtr: UnsafeMutablePointer<CChar>? = nil
        let length = BIO_get_mem_data(bio, &dataPtr)

        guard let bytes = dataPtr.map({ UnsafeMutableRawBufferPointer(start: $0, count: length) }) else {
            fatalError("Failed to map bytes from a public key")
        }

        return Array(bytes)
    }
}

extension NIOSSLPublicKey: Equatable {
    /// Compares two keys, rather than the bytes they were created from.
    ///
    /// Keys that were created from different encodings of the same key, such as an EC point in compressed or
    /// uncompressed form, are equal.
    public static func == (lhs: NIOSSLPublicKey, rhs: NIOSSLPublicKey) -> Bool {
        // 1 means equal, and 0 means not equal, which includes keys of different types.
        EVP_PKEY_eq(lhs.ref, rhs.ref) == 1
    }
}

extension NIOSSLPublicKey: Hashable {
    /// Hashes the DER encoding of the SubjectPublicKeyInfo of this key.
    ///
    /// BoringSSL encodes equal keys to the same bytes, however they were encoded when they were created.
    public func hash(into hasher: inout Hasher) {
        // If we can't get the bytes, this is a fatal error as we have no way to recover from it.
        hasher.combine(try! self.toSPKIBytes())
    }
}
