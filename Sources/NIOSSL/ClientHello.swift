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
// types in this file borrow it instead. They are non-copyable, and they read the ClientHello through RawSpan, which
// checks that every read is in bounds.
//
// On Swift 6.2 and later they are also non-escapable, and each one's lifetime depends on the span it came from, so the
// compiler checks that none of them outlives the early callback. Swift 6.1 has neither, so it builds the same code
// against a stand-in RawSpan (see RawSpanCompatibility.swift), without the lifetime checks.
//
// `#if` can't wrap part of an inheritance clause or an accessor's attributes, so each type's stored properties,
// initializer and view-returning getters are declared once per compiler, as is the RawSpan helper that returns a span.
// Everything else is shared.

#if compiler(>=6.2)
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
            @_lifetime(copy self)
            get {
                guard let found = self.find(type: UInt16(TLSEXT_TYPE_supported_versions)) else {
                    return nil
                }
                return SupportedVersionsExtension(self.bytes.extracting(found.body))
            }
        }

        /// The `pre_shared_key` extension, if the client sent one.
        var preSharedKey: PreSharedKeyExtension? {
            @_lifetime(copy self)
            get {
                guard let found = self.find(type: UInt16(TLSEXT_TYPE_pre_shared_key)) else {
                    return nil
                }
                return PreSharedKeyExtension(self.bytes.extracting(found.body), isLastExtension: found.isLast)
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

        /// Whether this is the last extension in the ClientHello, as TLS 1.3 requires.
        let isLastExtension: Bool

        @_lifetime(copy body)
        fileprivate init(_ body: RawSpan, isLastExtension: Bool) {
            self.body = body
            self.isLastExtension = isLastExtension
        }
    }
}

@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
extension RawSpan {
    /// Removes a length-prefixed slice from the front of this span and returns it.
    ///
    /// - returns: The slice, or `nil` if there are too few bytes, in which case this span is unchanged.
    @_lifetime(copy self)
    fileprivate mutating func readLengthPrefixedSlice<Length: FixedWidthInteger & BitwiseCopyable>(
        as: Length.Type
    ) -> RawSpan? {
        var rest = self
        let length: Length? = rest.readInteger()
        guard let length, rest.byteCount >= Int(length) else {
            return nil
        }
        self = rest.extracting(droppingFirst: Int(length))
        return rest.extracting(first: Int(length))
    }
}
#else
/// A ClientHello, borrowed from BoringSSL's early callback.
@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
internal struct ClientHello: ~Copyable {
    private let extensionBytes: RawSpan

    /// Borrows a ClientHello. It is not retained, so it must outlive this value.
    init(borrowing clientHello: UnsafePointer<SSL_CLIENT_HELLO>) {
        self.extensionBytes = RawSpan(_unsafeBytes: Self.extensionsBuffer(of: clientHello))
    }

    /// The extensions in this ClientHello.
    var extensions: Extensions {
        Extensions(self.extensionBytes)
    }
}

@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
extension ClientHello {
    /// The extensions in a ClientHello, borrowed from the ClientHello.
    struct Extensions: ~Copyable {
        private let bytes: RawSpan

        fileprivate init(_ bytes: RawSpan) {
            self.bytes = bytes
        }

        /// The `supported_versions` extension, if the client sent one.
        var supportedVersions: SupportedVersionsExtension? {
            guard let found = self.find(type: UInt16(TLSEXT_TYPE_supported_versions)) else {
                return nil
            }
            return SupportedVersionsExtension(self.bytes.extracting(found.body))
        }

        /// The `pre_shared_key` extension, if the client sent one.
        var preSharedKey: PreSharedKeyExtension? {
            guard let found = self.find(type: UInt16(TLSEXT_TYPE_pre_shared_key)) else {
                return nil
            }
            return PreSharedKeyExtension(self.bytes.extracting(found.body), isLastExtension: found.isLast)
        }
    }

    /// A `supported_versions` extension, borrowed from a ClientHello.
    struct SupportedVersionsExtension: ~Copyable {
        private let body: RawSpan

        fileprivate init(_ body: RawSpan) {
            self.body = body
        }
    }

    /// A `pre_shared_key` extension, borrowed from a ClientHello.
    struct PreSharedKeyExtension: ~Copyable {
        private let body: RawSpan

        /// Whether this is the last extension in the ClientHello, as TLS 1.3 requires.
        let isLastExtension: Bool

        fileprivate init(_ body: RawSpan, isLastExtension: Bool) {
            self.body = body
            self.isLastExtension = isLastExtension
        }
    }
}

@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
extension RawSpan {
    /// Removes a length-prefixed slice from the front of this span and returns it.
    ///
    /// - returns: The slice, or `nil` if there are too few bytes, in which case this span is unchanged.
    fileprivate mutating func readLengthPrefixedSlice<Length: FixedWidthInteger & BitwiseCopyable>(
        as: Length.Type
    ) -> RawSpan? {
        var rest = self
        let length: Length? = rest.readInteger()
        guard let length, rest.byteCount >= Int(length) else {
            return nil
        }
        self = rest.extracting(droppingFirst: Int(length))
        return rest.extracting(first: Int(length))
    }
}
#endif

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
    /// - returns: The offsets of the extension's body in the extension block and whether it's the last extension, or
    ///     `nil` if the client didn't send the extension or the extensions are malformed.
    private func find(type: UInt16) -> (body: Range<Int>, isLast: Bool)? {
        var rest = self.bytes
        while !rest.isEmpty {
            // struct { ExtensionType extension_type; opaque extension_data<0..2^16-1>; } Extension;
            guard let extensionType = rest.readUInt16(),
                let body = rest.readLengthPrefixedSlice(as: UInt16.self)
            else {
                return nil
            }

            if extensionType == type {
                // `rest` is the end of the extension block, so the body ends where `rest` starts.
                let end = self.bytes.byteCount - rest.byteCount
                return ((end - body.byteCount)..<end, rest.isEmpty)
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
        guard var versions = rest.readLengthPrefixedSlice(as: UInt8.self),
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
        guard var identities = rest.readLengthPrefixedSlice(as: UInt16.self),
            var binders = rest.readLengthPrefixedSlice(as: UInt16.self),
            !identities.isEmpty && !binders.isEmpty && rest.isEmpty
        else {
            return nil
        }

        // Validate the binders first. This needs no allocations, and bounds the number of identities we parse.
        // opaque PskBinderEntry<32..255>;
        var binderCount = 0
        while !binders.isEmpty {
            guard let binder = binders.readLengthPrefixedSlice(as: UInt8.self), binder.byteCount >= 32 else {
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
                let identity = identities.readLengthPrefixedSlice(as: UInt16.self),
                identities.readUInt32() != nil,
                !identity.isEmpty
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
        guard let externalIdentity = rest.readLengthPrefixedSlice(as: UInt16.self),
            let context = rest.readLengthPrefixedSlice(as: UInt16.self),
            let targetProtocol = rest.readUInt16(),
            let targetKDF = rest.readUInt16(),
            !externalIdentity.isEmpty && rest.isEmpty,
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

// Swift 6.2 can't infer the lifetime of a mutating method on a span if it has parameters, and Swift 6.1 can't parse
// lifetime annotations, so these shared readers have no parameters.
@available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
extension RawSpan {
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
