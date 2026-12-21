//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

@_implementationOnly import CNIOBoringSSL

// BoringSSL owns the ClientHello, and it is only valid until the early callback returns. We can't retain it, so the
// types in this file borrow it instead. They are non-copyable and non-escapable, and each one's lifetime depends on the
// span it came from, so the compiler checks that none of them outlives the early callback. They read the ClientHello
// through RawSpan, which checks that every read is in bounds.

/// A ClientHello, borrowed from BoringSSL's early callback.
@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
internal struct ClientHello: ~Copyable, ~Escapable {
    private let extensionBytes: RawSpan

    /// Borrows a ClientHello. The result can't escape the scope that holds `clientHello`.
    @_lifetime(borrow clientHello)
    init(borrowing clientHello: UnsafePointer<SSL_CLIENT_HELLO>) {
        let extensionBytes = RawSpan(_unsafeBytes: Self.extensionsBuffer(of: clientHello))
        self.extensionBytes = _overrideLifetime(extensionBytes, borrowing: clientHello)
    }

    /// The extensions in this ClientHello.
    var extensions: Extensions {
        // The compiler synthesizes a `read` accessor for this getter, because it returns a non-copyable type. In release
        // builds with `-enable-testing`, Swift 6.3 crashes in CrossModuleOptimization if the getter is inlined into that
        // accessor. Keeping the getter out of line avoids that. Swift 6.4 fixes the crash
        // (https://github.com/swiftlang/swift/pull/87905), so this can go once we drop Swift 6.3.
        @inline(never)
        @_lifetime(copy self)
        get {
            Extensions(self.extensionBytes)
        }
    }
}

@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
extension ClientHello {
    /// The extensions in a ClientHello, borrowed from the ClientHello.
    struct Extensions: ~Copyable, ~Escapable {
        private let bytes: RawSpan

        @_lifetime(copy bytes)
        fileprivate init(_ bytes: RawSpan) {
            self.bytes = bytes
        }

        /// The `supported_versions` extension, if the client sent one.
        var supportedVersions: SupportedVersionsExtension? {
            // See `ClientHello.extensions` for why this is `@inline(never)`.
            @inline(never)
            @_lifetime(copy self)
            get {
                guard let body = self.find(type: UInt16(TLSEXT_TYPE_supported_versions)) else {
                    return nil
                }
                return SupportedVersionsExtension(body)
            }
        }

        /// The `pre_shared_key` extension, if the client sent one.
        var preSharedKey: PreSharedKeyExtension? {
            // See `ClientHello.extensions` for why this is `@inline(never)`.
            @inline(never)
            @_lifetime(copy self)
            get {
                guard let body = self.find(type: UInt16(TLSEXT_TYPE_pre_shared_key)) else {
                    return nil
                }
                return PreSharedKeyExtension(body)
            }
        }
    }

    /// A `supported_versions` extension, borrowed from a ClientHello.
    struct SupportedVersionsExtension: ~Copyable, ~Escapable {
        private let body: RawSpan

        @_lifetime(copy body)
        fileprivate init(_ body: RawSpan) {
            self.body = body
        }
    }

    /// A `pre_shared_key` extension, borrowed from a ClientHello.
    struct PreSharedKeyExtension: ~Copyable, ~Escapable {
        private let body: RawSpan

        @_lifetime(copy body)
        fileprivate init(_ body: RawSpan) {
            self.body = body
        }
    }
}

@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
extension ClientHello {
    /// The extensions block of a ClientHello.
    private static func extensionsBuffer(of clientHello: UnsafePointer<SSL_CLIENT_HELLO>) -> UnsafeRawBufferPointer {
        UnsafeRawBufferPointer(start: clientHello.pointee.extensions, count: clientHello.pointee.extensions_len)
    }
}

@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
extension ClientHello.Extensions {
    /// Finds the extension of the given type.
    ///
    /// BoringSSL checks that the extensions are well formed, with no duplicates, before the early callback runs. We
    /// check every length anyway, and treat a malformed extension block as not containing the extension.
    ///
    /// - returns: The extension's body, or `nil` if the client didn't send the extension or the extensions are
    ///     malformed.
    @_lifetime(copy self)
    private func find(type: UInt16) -> RawSpan? {
        var rest = self.bytes
        while !rest.isEmpty {
            // struct { ExtensionType extension_type; opaque extension_data<0..2^16-1>; } Extension;
            guard let extensionType = rest.readUInt16(),
                let body = rest.readLengthPrefixedSlice(as: UInt16.self)
            else {
                return nil
            }

            if extensionType == type {
                return body
            }
        }
        return nil
    }
}

@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
extension ClientHello.SupportedVersionsExtension {
    /// The TLS 1.3 protocol version.
    fileprivate static let tls13: UInt16 = 0x0304

    /// Whether the client offers TLS 1.3. `false` if the extension is malformed.
    var offersTLS13: Bool {
        // struct { ProtocolVersion versions<2..254>; } SupportedVersions;
        var rest = self.body
        guard var versions = rest.readLengthPrefixedSlice(as: UInt8.self, minimumLength: 2),
            rest.isEmpty && versions.byteCount % 2 == 0
        else {
            return false
        }

        while let version = versions.readUInt16() {
            if version == Self.tls13 {
                return true
            }
        }
        return false
    }
}

@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
extension ClientHello.PreSharedKeyExtension {
    /// The RFC 9258 HKDF-SHA256 target KDF. BoringSSL supports this and ``hkdfSHA384TargetKDF``.
    private static let hkdfSHA256TargetKDF: UInt16 = 0x0001

    /// The RFC 9258 HKDF-SHA384 target KDF.
    private static let hkdfSHA384TargetKDF: UInt16 = 0x0002

    /// The RFC 9258 imported identities offered for TLS 1.3, de-duplicated across target KDFs, in the order they were
    /// offered.
    ///
    /// Identities that are not RFC 9258 imported identities for TLS 1.3 with a supported target KDF (for example,
    /// session tickets) are ignored. `nil` if the extension is malformed.
    var offeredImportedIdentities: [NIOTLS13PreSharedKey.Identity]? {
        // struct { PskIdentity identities<7..2^16-1>; PskBinderEntry binders<33..2^16-1>; } OfferedPsks;
        var rest = self.body
        guard var identities = rest.readLengthPrefixedSlice(as: UInt16.self, minimumLength: 7),
            var binders = rest.readLengthPrefixedSlice(as: UInt16.self, minimumLength: 33),
            rest.isEmpty
        else {
            return nil
        }

        // Validate the binders first. This needs no allocations, and bounds the number of identities we parse.
        // opaque PskBinderEntry<32..255>;
        var binderCount = 0
        while !binders.isEmpty {
            guard binders.readLengthPrefixedSlice(as: UInt8.self, minimumLength: 32) != nil else {
                return nil
            }
            binderCount += 1
        }

        // struct { opaque identity<1..2^16-1>; uint32 obfuscated_ticket_age; } PskIdentity;
        var result: [NIOTLS13PreSharedKey.Identity] = []
        var seen = Set<NIOTLS13PreSharedKey.Identity>()
        var identityCount = 0
        while !identities.isEmpty {
            guard identityCount < binderCount,
                let identity = identities.readLengthPrefixedSlice(as: UInt16.self, minimumLength: 1),
                identities.readUInt32() != nil
            else {
                return nil
            }
            identityCount += 1

            if let imported = Self.parseImportedIdentity(identity), seen.insert(imported).inserted {
                result.append(imported)
            }
        }

        guard identityCount == binderCount else {
            return nil
        }

        return result
    }

    /// Parses an RFC 9258 `ImportedIdentity` targeting TLS 1.3 with a supported KDF, or returns `nil` if the identity
    /// is not one.
    private static func parseImportedIdentity(_ identity: RawSpan) -> NIOTLS13PreSharedKey.Identity? {
        // struct {
        //   opaque external_identity<1...2^16-1>;
        //   opaque context<0..2^16-1>;
        //   uint16 target_protocol;
        //   uint16 target_kdf;
        // } ImportedIdentity;
        var rest = identity
        guard let externalIdentity = rest.readLengthPrefixedSlice(as: UInt16.self, minimumLength: 1),
            let context = rest.readLengthPrefixedSlice(as: UInt16.self),
            let targetProtocol = rest.readUInt16(),
            let targetKDF = rest.readUInt16(),
            rest.isEmpty,
            targetProtocol == ClientHello.SupportedVersionsExtension.tls13
                && (targetKDF == Self.hkdfSHA256TargetKDF || targetKDF == Self.hkdfSHA384TargetKDF)
        else {
            return nil
        }

        return NIOTLS13PreSharedKey.Identity(
            externalIdentity: externalIdentity.copyBytes(),
            context: context.copyBytes()
        )
    }
}

@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
extension RawSpan {
    /// Removes a length-prefixed slice from the front of this span and returns it.
    ///
    /// - parameters:
    ///     - minimumLength: The fewest bytes the slice may hold.
    /// - returns: The slice, or `nil` if there are too few bytes or the slice is shorter than `minimumLength`, in
    ///     which case this span is unchanged.
    @_lifetime(copy self)
    fileprivate mutating func readLengthPrefixedSlice<Length: FixedWidthInteger & BitwiseCopyable>(
        as: Length.Type,
        minimumLength: Int = 0
    ) -> RawSpan? {
        var rest = self
        let length: Length? = rest.readInteger()
        guard let length, Int(length) >= minimumLength, rest.byteCount >= Int(length) else {
            return nil
        }
        self = rest.extracting(droppingFirst: Int(length))
        return rest.extracting(first: Int(length))
    }

    /// Removes a big-endian `UInt16` from the front of this span and returns it, or returns `nil` if there are too few
    /// bytes.
    fileprivate mutating func readUInt16() -> UInt16? {
        self.readInteger()
    }

    /// Removes a big-endian `UInt32` from the front of this span and returns it, or returns `nil` if there are too few
    /// bytes.
    fileprivate mutating func readUInt32() -> UInt32? {
        self.readInteger()
    }

    /// Removes a big-endian integer from the front of this span and returns it.
    ///
    /// - returns: The integer, or `nil` if there are too few bytes, in which case this span is unchanged.
    fileprivate mutating func readInteger<Integer: FixedWidthInteger & BitwiseCopyable>() -> Integer? {
        let size = MemoryLayout<Integer>.size
        guard self.byteCount >= size else {
            return nil
        }
        // The load is bounds checked, and every bit pattern is a valid integer, so it is safe.
        let value = Integer(bigEndian: self.unsafeLoadUnaligned(as: Integer.self))
        self = self.extracting(droppingFirst: size)
        return value
    }

    /// Copies the bytes in this span into an array.
    fileprivate func copyBytes() -> [UInt8] {
        self.withUnsafeBytes { Array($0) }
    }
}
