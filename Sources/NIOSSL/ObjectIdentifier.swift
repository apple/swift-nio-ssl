//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2022 Apple Inc. and the SwiftNIO project authors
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

/// A representation of an ASN.1 object identifier (OID).
public struct NIOSSLObjectIdentifier {
    private enum Storage {
        final class Deallocator {
            var reference: OpaquePointer!

            init(takeOwnershipOf reference: OpaquePointer!) {
                self.reference = reference
            }

            deinit {
                ASN1_OBJECT_free(self.reference)
            }
        }

        case owned(Deallocator)
        case borrowed(reference: OpaquePointer!, owner: AnyObject)

        init(takeOwnershipOf reference: OpaquePointer!) {
            self = .owned(.init(takeOwnershipOf: reference))
        }

        init(borrowing reference: OpaquePointer!, owner: AnyObject) {
            self = .borrowed(reference: reference, owner: owner)
        }

        /// Runs `body` while keeping the memory owner alive so `reference` stays valid.
        ///
        /// Accessing `reference` after its owner is freed causes undefined behavior.
        internal func withReference<Result>(
            _ body: (OpaquePointer?) throws -> Result
        ) rethrows -> Result {
            try withExtendedLifetime(self) {
                switch self {
                case .owned(let deallocator):
                    return try body(deallocator.reference)
                case .borrowed(let reference, _):
                    return try body(reference)
                }
            }
        }
    }

    private let storage: Storage

    /// Creates an object identifier (OID) from its dotted decimal string representation.
    ///
    /// - Parameter string: The textual dotted representation of an OID, for example `1.2.3`.
    public init?(_ string: String) {
        let result = string.withCString { string in
            // If no_name (the last parameter of OBJ_txt2obj) is 0 then long names and
            // short names will be interpreted as well as numerical forms.
            // If no_name is 1 only the numerical form is acceptable.
            // source: https://www.openssl.org/docs/manmaster/man3/OBJ_txt2obj.html
            OBJ_txt2obj(string, 1)
        }
        guard let reference = result else {
            return nil
        }
        self.storage = .init(takeOwnershipOf: reference)
    }

    /// Creates an object identifier (OID) taking ownership of an OpenSSL reference.
    ///
    /// > Note: Initializing an ``NIOSSLObjectIdentifier`` with this initializer takes ownership of
    /// > `reference` and frees it when the reference count reaches zero.
    ///
    /// - Parameter reference: A valid OpenSSL OID (`ASN1_OBJECT`) reference.
    internal init(takingOwnershipOf reference: OpaquePointer!) {
        self.storage = .init(takeOwnershipOf: reference)
    }

    /// Creates an object identifier (OID) borrowing an OpenSSL reference owned by another object.
    ///
    /// > Note: This initializer doesn't take ownership of `reference`; instead, it retains `owner`
    /// > for the lifetime of the ``NIOSSLObjectIdentifier``.
    ///
    /// - Parameters:
    ///   - reference: A valid OpenSSL OID (`ASN1_OBJECT`) reference.
    ///   - owner: The object owning the memory that `reference` points to.
    internal init(borrowing reference: OpaquePointer!, owner: AnyObject) {
        self.storage = .init(borrowing: reference, owner: owner)
    }

    /// Creates a copy of an object identifier (OID) from an OpenSSL reference.
    ///
    /// - Parameter reference: A valid OpenSSL OID (`ASN1_OBJECT`) reference.
    internal init(copyOf reference: OpaquePointer!) {
        self.init(takingOwnershipOf: OBJ_dup(reference))
    }
}

// NIOSSLObjectIdentifier is immutable and therefore Sendable
extension NIOSSLObjectIdentifier: @unchecked Sendable {}

extension NIOSSLObjectIdentifier: Equatable {
    public static func == (lhs: NIOSSLObjectIdentifier, rhs: NIOSSLObjectIdentifier) -> Bool {
        lhs.storage.withReference { lhsReference in
            rhs.storage.withReference { rhsReference in
                OBJ_cmp(lhsReference, rhsReference) == 0
            }
        }
    }
}

extension NIOSSLObjectIdentifier: Hashable {
    public func hash(into hasher: inout Hasher) {
        self.storage.withReference { reference in
            let length = OBJ_length(reference)
            let data = OBJ_get0_data(reference)
            let buffer = UnsafeRawBufferPointer(start: data, count: length)
            hasher.combine(bytes: buffer)
        }
    }
}

extension NIOSSLObjectIdentifier: LosslessStringConvertible {
    public var description: String {
        self.storage.withReference { reference in
            var failed = false
            let oid = String(customUnsafeUninitializedCapacity: 80) { buffer in
                // OBJ_obj2txt() is awkward and messy to use: it doesn't follow the convention of other OpenSSL functions where the buffer can be set to NULL to determine the amount of data that should be written. Instead buf must point to a valid buffer and buf_len should be set to a positive value. A buffer length of 80 should be more than enough to handle any OID encountered in practice.
                // source: https://linux.die.net/man/3/obj_obj2txt
                let result = buffer.withMemoryRebound(to: CChar.self) { buffer in
                    // If no_name (the last argument of OBJ_obj2txt) is 0 then
                    // if the object has a long or short name then that will be used,
                    // otherwise the numerical form will be used.
                    // If no_name is 1 then the numerical form will always be used.
                    // source: https://www.openssl.org/docs/manmaster/man3/OBJ_obj2txt.html
                    OBJ_obj2txt(buffer.baseAddress, Int32(buffer.count), reference, 1)
                }
                guard result >= 0 else {
                    // result of -1 indicates an error
                    failed = true
                    return 0
                }
                return Int(result)
            }
            guard !failed else {
                return "failed to convert OID to string"
            }
            return oid
        }
    }
}
