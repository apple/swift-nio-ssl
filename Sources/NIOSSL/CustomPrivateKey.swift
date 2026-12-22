//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2021 Apple Inc. and the SwiftNIO project authors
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

/// An interface for custom, non-BoringSSL private keys.
///
/// Use ``NIOSSLCustomPrivateKey`` when a TLS private key lives in hardware or high-security
/// storage (such as a smart card) and can't be represented directly as raw bytes for BoringSSL.
///
/// Conforming types declare their supported ``signatureAlgorithms`` and implement the handshake
/// operations they need:
/// - For elliptic curve keys, implement ``NIOSSLCustomPrivateKey/sign(channel:algorithm:data:)``.
/// - For RSA keys, implement ``NIOSSLCustomPrivateKey/sign(channel:algorithm:data:)``, and also
///   implement ``NIOSSLCustomPrivateKey/decrypt(channel:data:)`` if supporting RSA key exchange in
///   TLS versions earlier than 1.3.
///
/// When multiple channels share one ``NIOSSLCustomPrivateKey`` instance, SwiftNIO imposes no
/// synchronization; calls arrive on event loop threads, so add synchronization if needed. Never
/// block in these methods --- offload blocking operations to another thread.
public protocol NIOSSLCustomPrivateKey: _NIOPreconcurrencySendable {
    /// The signature algorithms supported by this key.
    var signatureAlgorithms: [SignatureAlgorithm] { get }

    /// The DER-encoded bytes for this private key.
    ///
    /// Defaults to an empty array.
    var derBytes: [UInt8] { get }

    /// Signs unhashed handshake data using the specified signature algorithm.
    ///
    /// The `data` buffer isn't pre-hashed; your implementation must hash `data` according to
    /// `algorithm` before signing. SwiftNIO SSL always invokes this method on `channel.eventLoop`.
    /// Implement this method for both elliptic curve and RSA keys.
    ///
    /// - Parameters:
    ///   - channel: The `Channel` representing the connection for which the signature is generated.
    ///   - algorithm: The ``SignatureAlgorithm`` to use.
    ///   - data: The unhashed data to sign.
    /// - Returns: An `EventLoopFuture` fulfilled with a `ByteBuffer` containing the signature bytes,
    ///   or failed with an error if signing fails.
    func sign(channel: Channel, algorithm: SignatureAlgorithm, data: ByteBuffer) -> EventLoopFuture<ByteBuffer>

    /// Decrypts raw RSA data without padding during RSA key exchange.
    ///
    /// SwiftNIO SSL always invokes this method on `channel.eventLoop`. Implement this method only
    /// for RSA keys supporting RSA key exchange in TLS versions earlier than 1.3; TLS 1.3 never
    /// calls it.
    ///
    /// - Parameters:
    ///   - channel: The `Channel` representing the connection for which decryption runs.
    ///   - data: The data to decrypt.
    /// - Returns: An `EventLoopFuture` fulfilled with a `ByteBuffer` containing the decrypted bytes,
    ///   or failed with an error if decryption fails.
    func decrypt(channel: Channel, data: ByteBuffer) -> EventLoopFuture<ByteBuffer>
}

extension NIOSSLCustomPrivateKey {
    @inlinable public var derBytes: [UInt8] { [] }
}

/// This is a type-erased wrapper that can be used to encapsulate a NIOSSLCustomPrivateKey and provide it with
/// hashability and equatability.
///
/// While generally speaking type-erasure has some nasty performance problems, we need the type-erasure for Hashable conformance.
@usableFromInline
internal struct AnyNIOSSLCustomPrivateKey: NIOSSLCustomPrivateKey, Hashable {
    @usableFromInline let _value: NIOSSLCustomPrivateKey

    @usableFromInline let _equalsFunction: @Sendable (NIOSSLCustomPrivateKey) -> Bool
    @usableFromInline let _hashFunction: @Sendable (inout Hasher) -> Void

    @inlinable init<CustomKey: NIOSSLCustomPrivateKey & Hashable>(_ key: CustomKey) {
        self._value = key
        self._equalsFunction = { ($0 as? CustomKey) == key }
        self._hashFunction = { $0.combine(key) }
    }

    // This method does not need to be @inlinable for performance, but it needs to be _at least_
    // @usableFromInline as it's a protocol requirement on a @usableFromInline type.
    @inlinable var signatureAlgorithms: [SignatureAlgorithm] {
        self._value.signatureAlgorithms
    }

    @inlinable var derBytes: [UInt8] {
        self._value.derBytes
    }

    // This method does not need to be @inlinable for performance, but it needs to be _at least_
    // @usableFromInline as it's a protocol requirement on a @usableFromInline type.
    @inlinable func sign(
        channel: Channel,
        algorithm: SignatureAlgorithm,
        data: ByteBuffer
    ) -> EventLoopFuture<ByteBuffer> {
        self._value.sign(channel: channel, algorithm: algorithm, data: data)
    }

    // This method does not need to be @inlinable for performance, but it needs to be _at least_
    // @usableFromInline as it's a protocol requirement on a @usableFromInline type.
    @inlinable func decrypt(channel: Channel, data: ByteBuffer) -> EventLoopFuture<ByteBuffer> {
        self._value.decrypt(channel: channel, data: data)
    }

    // This method does not need to be @inlinable for performance, but it needs to be _at least_
    // @usableFromInline as it's a protocol requirement on a @usableFromInline type.
    @inlinable func hash(into hasher: inout Hasher) {
        self._hashFunction(&hasher)
    }

    // This method does not need to be @inlinable for performance, but it needs to be _at least_
    // @usableFromInline as it's a protocol requirement on a @usableFromInline type.
    @inlinable static func == (lhs: AnyNIOSSLCustomPrivateKey, rhs: AnyNIOSSLCustomPrivateKey) -> Bool {
        lhs._equalsFunction(rhs._value)
    }
}

extension SSLConnection {
    fileprivate var customKey: NIOSSLCustomPrivateKey? {
        let source = self.currentOverride?.privateKey ?? self.parentContext.configuration.privateKey
        guard case .some(.privateKey(let key)) = source,
            case .custom(let customKey) = key.representation
        else {
            return nil
        }

        return customKey
    }

    fileprivate func customPrivateKeySign(
        signatureAlgorithm: UInt16,
        in: UnsafeBufferPointer<UInt8>
    ) -> ssl_private_key_result_t {
        precondition(self.customPrivateKeyResult == nil)

        guard let customKey = self.customKey else {
            preconditionFailure()
        }

        let wrappedAlgorithm = SignatureAlgorithm(rawValue: signatureAlgorithm)
        guard customKey.signatureAlgorithms.contains(wrappedAlgorithm) else {
            return ssl_private_key_failure
        }

        // This force-unwrap pair is safe: we can only handshake while we're in a pipeline.
        let channel = self.parentHandler!.channel!
        var inputBytes = channel.allocator.buffer(capacity: `in`.count)
        inputBytes.writeBytes(`in`)

        let result = customKey.sign(channel: channel, algorithm: wrappedAlgorithm, data: inputBytes)
        result.hop(to: channel.eventLoop).assumeIsolated().whenComplete { signingResult in
            self.storeCustomPrivateKeyResult(signingResult, channel: channel)
        }

        return ssl_private_key_retry
    }

    fileprivate func customPrivateKeyDecrypt(
        in: UnsafeBufferPointer<UInt8>
    ) -> ssl_private_key_result_t {
        precondition(self.customPrivateKeyResult == nil)

        guard let customKey = self.customKey else {
            preconditionFailure()
        }

        // This force-unwrap pair is safe: we can only handshake while we're in a pipeline.
        let channel = self.parentHandler!.channel!
        var inputBytes = channel.allocator.buffer(capacity: `in`.count)
        inputBytes.writeBytes(`in`)

        let result = customKey.decrypt(channel: channel, data: inputBytes)
        result.hop(to: channel.eventLoop).assumeIsolated().whenComplete { decryptionResult in
            self.storeCustomPrivateKeyResult(decryptionResult, channel: channel)
        }

        return ssl_private_key_retry
    }

    fileprivate func customPrivateKeyComplete(out: inout UnsafeMutableBufferPointer<UInt8>) -> ssl_private_key_result_t
    {
        switch self.customPrivateKeyResult {
        case .none:
            return ssl_private_key_retry
        case .some(.failure):
            return ssl_private_key_failure
        case .some(.success(let signingResult)):
            guard signingResult.readableBytes <= out.count else {
                return ssl_private_key_failure
            }

            let (_, lastIndex) = out.initialize(from: signingResult.readableBytesView)
            out = UnsafeMutableBufferPointer(rebasing: out[..<lastIndex])
            return ssl_private_key_success
        }
    }

    private func storeCustomPrivateKeyResult(_ result: Result<ByteBuffer, Error>, channel: Channel) {
        // When we complete here we need to set our result state, and then ask to respin the handshake.
        // If we can't respin the handshake because we've dropped the parent handler, that's fine, no harm no foul.
        // For that reason, we tolerate both the verify manager and the parent handler being nil.
        channel.eventLoop.assumeIsolated().execute {
            precondition(self.customPrivateKeyResult == nil)
            self.customPrivateKeyResult = result
            self.parentHandler?.resumeHandshake()
        }
    }
}

// We heap-allocate the SSL_PRIVATE_KEY_METHOD we need because we can't define a static stored property with fixed address
// in Swift.
nonisolated(unsafe) internal let customPrivateKeyMethod: UnsafePointer<SSL_PRIVATE_KEY_METHOD> =
    buildCustomPrivateKeyMethod()

private func buildCustomPrivateKeyMethod() -> UnsafePointer<SSL_PRIVATE_KEY_METHOD> {
    let pointer = UnsafeMutablePointer<SSL_PRIVATE_KEY_METHOD>.allocate(capacity: 1)
    pointer.pointee = .init(sign: customKeySign, decrypt: customKeyDecrypt, complete: customKeyComplete)
    return UnsafePointer(pointer)
}

/// This is our entry point from BoringSSL when we've been asked to do a sign.
private func customKeySign(
    ssl: OpaquePointer?,
    out: UnsafeMutablePointer<UInt8>?,
    outLen: UnsafeMutablePointer<Int>?,
    maxOut: size_t,
    signatureAlgorithm: UInt16,
    in: UnsafePointer<UInt8>?,
    inLen: Int
) -> ssl_private_key_result_t {
    guard let ssl = ssl, out != nil, let outLen = outLen, let `in` = `in` else {
        preconditionFailure()
    }

    let connection = SSLConnection.loadConnectionFromSSL(ssl)
    let inBuffer = UnsafeBufferPointer(start: `in`, count: inLen)

    // We never return anything here.
    outLen.pointee = 0

    return connection.customPrivateKeySign(signatureAlgorithm: signatureAlgorithm, in: inBuffer)
}

/// This is our entry point from BoringSSL when we've been asked to do a decrypt.
private func customKeyDecrypt(
    ssl: OpaquePointer?,
    out: UnsafeMutablePointer<UInt8>?,
    outLen: UnsafeMutablePointer<Int>?,
    maxOut: Int,
    in: UnsafePointer<UInt8>?,
    inLen: Int
) -> ssl_private_key_result_t {
    guard let ssl = ssl, out != nil, let outLen = outLen, let `in` = `in` else {
        preconditionFailure()
    }

    let connection = SSLConnection.loadConnectionFromSSL(ssl)
    let inBuffer = UnsafeBufferPointer(start: `in`, count: inLen)

    // We never return anything here.
    outLen.pointee = 0

    return connection.customPrivateKeyDecrypt(in: inBuffer)
}

/// When BoringSSL is asking if we're done with our key operation, we come here.
private func customKeyComplete(
    ssl: OpaquePointer?,
    out: UnsafeMutablePointer<UInt8>?,
    outLen: UnsafeMutablePointer<Int>?,
    maxOut: Int
) -> ssl_private_key_result_t {
    guard let ssl = ssl, let out = out, let outLen = outLen else {
        preconditionFailure()
    }

    let connection = SSLConnection.loadConnectionFromSSL(ssl)
    var outBuffer = UnsafeMutableBufferPointer(start: out, count: maxOut)
    let result = connection.customPrivateKeyComplete(out: &outBuffer)

    if result != ssl_private_key_success {
        // We need to set outLen to zero here.
        outLen.pointee = 0
    } else {
        outLen.pointee = outBuffer.count
    }

    return result
}
