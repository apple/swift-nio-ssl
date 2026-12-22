//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2017-2021 Apple Inc. and the SwiftNIO project authors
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

/// A single error reported by BoringSSL.
public struct BoringSSLInternalError: Equatable, CustomStringConvertible, Sendable {
    private enum Backing: Hashable {
        case boringSSLErrorInfo(UInt32, String, UInt)
        case synthetic(String)
    }

    private var backing: Backing

    private var errorMessage: String? {
        switch self.backing {
        case .boringSSLErrorInfo(let errorCode, let filepath, let line):
            // TODO(cory): This should become non-optional in the future, as it always succeeds.
            var scratchBuffer = [CChar](repeating: 0, count: 512)
            return scratchBuffer.withUnsafeMutableBufferPointer { pointer in
                ERR_error_string_n(errorCode, pointer.baseAddress!, pointer.count)
                let errorString = String(cString: pointer.baseAddress!)
                return "\(errorString) at \(filepath):\(line)"
            }
        case .synthetic(let description):
            return description
        }
    }

    private var errorCode: String {
        switch self.backing {
        case .boringSSLErrorInfo(let code, _, _):
            return String(code, radix: 10)
        case .synthetic:
            return ""
        }
    }

    public var description: String {
        "Error: \(errorCode) \(errorMessage ?? "")"
    }

    init(errorCode: UInt32, filename: String, line: UInt) {
        self.backing = .boringSSLErrorInfo(errorCode, filename, line)
    }

    private init(syntheticErrorDescription description: String) {
        self.backing = .synthetic(description)
    }

    /// Received EOF during the TLS handshake.
    public static let eofDuringHandshake = Self(syntheticErrorDescription: "EOF during handshake")

    /// Received EOF during additional certificate chain verification.
    public static let eofDuringAdditionalCertficiateChainValidation = Self(
        syntheticErrorDescription: "EOF during addition certificate chain validation"
    )
}

/// A representation of BoringSSL's internal error stack: a list of BoringSSL errors.
public typealias NIOBoringSSLErrorStack = [BoringSSLInternalError]

/// Errors that can be raised by NIO's BoringSSL wrapper.
public enum NIOSSLError: Error {
    case writeDuringTLSShutdown
    @available(*, deprecated, message: "unableToAllocateBoringSSLObject can no longer be thrown")
    case unableToAllocateBoringSSLObject
    case noSuchFilesystemObject
    case failedToLoadCertificate
    case failedToLoadPrivateKey
    case handshakeFailed(BoringSSLError)
    case shutdownFailed(BoringSSLError)
    case cannotMatchULabel
    case noCertificateToValidate
    case unableToValidateCertificate
    case cannotFindPeerIP
    case readInInvalidTLSState
    /// The TLS connection closed without a `close_notify` alert.
    ///
    /// TLS authenticates application data, but TCP FIN and RST packets are not authenticated.
    /// A well behaved peer sends an encrypted `close_notify` so the other side can distinguish a
    /// genuine close from a truncation attack. This error is reported when the TCP connection ends
    /// without that alert (a ragged EOF).
    ///
    /// Whether this is a security problem depends on the application protocol:
    ///
    /// - HTTP/2 and WebSocket are always framed, so this error is safe to ignore.
    /// - HTTP/1.1 with a `Content-Length` header or `Transfer-Encoding: chunked` is also framed,
    ///   so this error is safe to ignore.
    /// - HTTP/1 with EOF framing (neither `Content-Length` nor chunked encoding) is not safe to
    ///   ignore: the message ends at connection close, so a truncation attack cannot be told apart
    ///   from a complete response.
    ///
    /// NIOSSL reports this error because it does not know which protocol you are speaking.
    /// Higher level clients that understand framing can suppress it except for EOF framed HTTP/1.
    case uncleanShutdown
}

extension NIOSSLError: Equatable {}

/// An error indicating that orderly TLS shutdown timed out and the channel closed uncleanly.
public struct NIOSSLCloseTimedOutError: Error {}

/// Individual error codes reported by BoringSSL.
public enum BoringSSLError: Error {
    case noError
    case zeroReturn
    case wantRead
    case wantWrite
    case wantConnect
    case wantAccept
    case wantX509Lookup
    case wantCertificateVerify
    case syscallError
    case sslError(NIOBoringSSLErrorStack)
    case unknownError(NIOBoringSSLErrorStack)
    case invalidSNIName(NIOBoringSSLErrorStack)
    case failedToSetALPN(NIOBoringSSLErrorStack)
}

extension BoringSSLError: Equatable {}

extension BoringSSLError {
    static func fromSSLGetErrorResult(_ result: CInt) -> BoringSSLError? {
        switch result {
        case SSL_ERROR_NONE:
            return .noError
        case SSL_ERROR_ZERO_RETURN:
            return .zeroReturn
        case SSL_ERROR_WANT_READ:
            return .wantRead
        case SSL_ERROR_WANT_WRITE:
            return .wantWrite
        case SSL_ERROR_WANT_CONNECT:
            return .wantConnect
        case SSL_ERROR_WANT_ACCEPT:
            return .wantAccept
        case SSL_ERROR_WANT_CERTIFICATE_VERIFY:
            return .wantCertificateVerify
        case SSL_ERROR_WANT_X509_LOOKUP:
            return .wantX509Lookup
        case SSL_ERROR_SYSCALL:
            return .syscallError
        case SSL_ERROR_WANT_PRIVATE_KEY_OPERATION:
            // This is a terrible hack: we can't add cases to this enum, so we can't represent
            // this directly. In all cases this should be the same as wantCertificateVerify, so we'll just use that.
            return .wantCertificateVerify
        case SSL_ERROR_PENDING_CERTIFICATE:
            // As above, we can't add a case for this. It's semantically equivalent to waiting for a certificate
            // lookup, so we use that.
            return .wantX509Lookup
        case SSL_ERROR_SSL:
            return .sslError(buildErrorStack())
        default:
            return .unknownError(buildErrorStack())
        }
    }

    static func buildErrorStack() -> NIOBoringSSLErrorStack {
        var errorStack = NIOBoringSSLErrorStack()

        while true {
            var file: UnsafePointer<CChar>? = nil
            var line: CInt = 0
            let errorCode = ERR_get_error_line(&file, &line)
            if errorCode == 0 { break }
            let fileAsString = String(cString: file!)
            errorStack.append(BoringSSLInternalError(errorCode: errorCode, filename: fileAsString, line: UInt(line)))
        }

        return errorStack
    }
}

/// Errors that can occur when unwrapping TLS from a connection.
public enum NIOTLSUnwrappingError: Error {
    /// The TLS channel is already closed and can't be unwrapped.
    case alreadyClosed

    /// The handler's internal state can't process the unwrapping request.
    case invalidInternalState

    /// A close request arrived during TLS unwrapping, leaving the connection closed rather than unwrapped.
    case closeRequestedDuringUnwrap

    /// A write failed because the channel unwrapped before the write flushed.
    case unflushedWriteOnUnwrap
}

/// An extensible error type for errors added after the original SSL error enumeration.
///
/// Contains errors added to SwiftNIO SSL after ``NIOSSLError`` shipped, allowing new error cases
/// without breaking source compatibility.
public struct NIOSSLExtraError: Error {
    private var baseError: NIOSSLExtraError.BaseError

    private var _description: String?

    private init(baseError: NIOSSLExtraError.BaseError, description: String?) {
        self.baseError = baseError
        self._description = description
    }
}

extension NIOSSLExtraError {
    private enum BaseError: Equatable {
        case failedToValidateHostname
        case serverHostnameImpossibleToMatch
        case cannotUseIPAddressInSNI
        case invalidSNIHostname
        case unknownPrivateKeyFileType
        case noForwardProgress
        case invalidTLS13PreSharedKey
        case invalidTLS13PreSharedKeyConfiguration
        case failedToLoadPublicKey
    }
}

extension NIOSSLExtraError {
    /// SwiftNIO SSL couldn't validate the hostname presented by the remote peer.
    public static let failedToValidateHostname = NIOSSLExtraError(
        baseError: .failedToValidateHostname,
        description: nil
    )

    /// The provided server hostname contains invalid characters and can't match any name in the certificate.
    public static let serverHostnameImpossibleToMatch = NIOSSLExtraError(
        baseError: .serverHostnameImpossibleToMatch,
        description: nil
    )

    /// IP addresses aren't allowed in Server Name Indication (SNI).
    public static let cannotUseIPAddressInSNI = NIOSSLExtraError(baseError: .cannotUseIPAddressInSNI, description: nil)

    /// The provided SNI hostname doesn't meet SNI requirements.
    ///
    /// > Note: If the provided SNI hostname is an IP address, SwiftNIO SSL throws
    /// > ``cannotUseIPAddressInSNI`` instead.
    ///
    /// A hostname fails these requirements if:
    /// - Its UTF-8 encoding exceeds 255 bytes.
    /// - It is empty.
    /// - It contains the `0` Unicode scalar (which encodes as an unsupported `0` byte).
    public static let invalidSNIHostname = NIOSSLExtraError(baseError: .invalidSNIHostname, description: nil)

    /// The private key file for the TLS configuration has an unknown type.
    public static let unknownPrivateKeyFileType = NIOSSLExtraError(
        baseError: .unknownPrivateKeyFileType,
        description: nil
    )

    /// No forward progress is being made.
    ///
    /// This can happen when the `NIOSSLHandler` is unbuffering actions and gets into a state where
    /// it would potentially spin loop indefinitely.
    static let noForwardProgress = NIOSSLExtraError(baseError: .noForwardProgress, description: nil)

    /// A ``NIOTLS13PreSharedKey`` could not be created because its parameters are invalid.
    public static let invalidTLS13PreSharedKey = NIOSSLExtraError(
        baseError: .invalidTLS13PreSharedKey,
        description: nil
    )

    /// The TLS 1.3 pre-shared key settings of a ``TLSConfiguration`` conflict with other settings.
    public static let invalidTLS13PreSharedKeyConfiguration = NIOSSLExtraError(
        baseError: .invalidTLS13PreSharedKeyConfiguration,
        description: nil
    )

    @inline(never)
    internal static func invalidTLS13PreSharedKey(reason: String) -> NIOSSLExtraError {
        let description = "Invalid TLS 1.3 pre-shared key: \(reason)"
        return NIOSSLExtraError(baseError: .invalidTLS13PreSharedKey, description: description)
    }

    @inline(never)
    internal static func invalidTLS13PreSharedKeyConfiguration(reason: String) -> NIOSSLExtraError {
        let description = "Invalid TLS 1.3 pre-shared key configuration: \(reason)"
        return NIOSSLExtraError(baseError: .invalidTLS13PreSharedKeyConfiguration, description: description)
    }

    /// The bytes couldn't be parsed as a supported public key.
    internal static let failedToLoadPublicKey = NIOSSLExtraError(baseError: .failedToLoadPublicKey, description: nil)

    @inline(never)
    internal static func failedToValidateHostname(expectedName: String) -> NIOSSLExtraError {
        let description = "Couldn't find \(expectedName) in certificate from peer"
        return NIOSSLExtraError(baseError: .failedToValidateHostname, description: description)
    }

    @inline(never)
    internal static func serverHostnameImpossibleToMatch(hostname: String) -> NIOSSLExtraError {
        let description = "The server hostname \(hostname) cannot be matched due to containing non-DNS characters"
        return NIOSSLExtraError(baseError: .serverHostnameImpossibleToMatch, description: description)
    }

    @inline(never)
    internal static func cannotUseIPAddressInSNI(ipAddress: String) -> NIOSSLExtraError {
        let description = "IP addresses cannot validly be used for Server Name Indication, got \(ipAddress)"
        return NIOSSLExtraError(baseError: .cannotUseIPAddressInSNI, description: description)
    }

    @inline(never)
    internal static func unknownPrivateKeyFileType(path: String) -> NIOSSLExtraError {
        let description = "Unknown private key file type for \(path)"
        return NIOSSLExtraError(baseError: .unknownPrivateKeyFileType, description: description)
    }

    @inline(never)
    internal static func failedToLoadPublicKey(reason: String) -> NIOSSLExtraError {
        let description = "Couldn't load the public key: \(reason)"
        return NIOSSLExtraError(baseError: .failedToLoadPublicKey, description: description)
    }
}

extension NIOSSLExtraError: CustomStringConvertible {
    public var description: String {
        let formattedDescription = self._description.map { ": " + $0 } ?? ""
        return "NIOSSLExtraError.\(String(describing: self.baseError))\(formattedDescription)"
    }
}

extension NIOSSLExtraError: Equatable {
    public static func == (lhs: NIOSSLExtraError, rhs: NIOSSLExtraError) -> Bool {
        lhs.baseError == rhs.baseError
    }
}
