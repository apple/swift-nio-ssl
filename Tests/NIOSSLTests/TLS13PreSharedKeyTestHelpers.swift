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
import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
import NIOTLS
import Testing

@testable import NIOSSL

func randomKeyBytes(count: Int = 32) -> [UInt8] {
    (0..<count).map { _ in UInt8.random(in: .min ... .max) }
}

func randomKey(count: Int = 32) -> NIOSSLSecureBytes {
    NIOSSLSecureBytes(randomKeyBytes(count: count))
}

func makePSK(
    _ identity: String,
    context: [UInt8] = [],
    key: NIOSSLSecureBytes? = nil,
    hashFunction: NIOTLS13PreSharedKey.HashFunction = .sha256
) -> NIOTLS13PreSharedKey {
    try! NIOTLS13PreSharedKey(
        identity: .init(externalIdentity: identity.utf8, context: context),
        key: key ?? randomKey(),
        hashFunction: hashFunction
    )
}

let preSharedKeyExtensionType: UInt16 = 41

let supportedVersionsExtensionType: UInt16 = 43

struct ClientHelloExtension {
    var type: UInt16
    var body: [UInt8]
}

func importedIdentity(
    _ identity: [UInt8],
    context: [UInt8] = [],
    targetProtocol: UInt16 = 0x0304,
    targetKDF: UInt16 = 0x0001
) -> [UInt8] {
    var bytes: [UInt8] = []
    bytes.appendU16LengthPrefixed(identity)
    bytes.appendU16LengthPrefixed(context)
    bytes.appendU16(targetProtocol)
    bytes.appendU16(targetKDF)
    return bytes
}

/// Builds the body of a `pre_shared_key` extension, with a placeholder binder for each identity.
func preSharedKeyExtension(identities: [[UInt8]], binderCount: Int? = nil) -> [UInt8] {
    var identityList: [UInt8] = []
    for identity in identities {
        identityList.appendU16LengthPrefixed(identity)
        identityList.appendU32(0)
    }
    var binderList: [UInt8] = []
    for _ in 0..<(binderCount ?? identities.count) {
        binderList.append(32)
        binderList.append(contentsOf: Array(repeating: 0xAB, count: 32))
    }
    var bytes: [UInt8] = []
    bytes.appendU16LengthPrefixed(identityList)
    bytes.appendU16LengthPrefixed(binderList)
    return bytes
}

extension [UInt8] {
    mutating func appendU16(_ value: UInt16) {
        self.append(UInt8(value >> 8))
        self.append(UInt8(value & 0xFF))
    }

    mutating func appendU32(_ value: UInt32) {
        self.appendU16(UInt16(value >> 16))
        self.appendU16(UInt16(value & 0xFFFF))
    }

    mutating func appendU16LengthPrefixed(_ bytes: [UInt8]) {
        self.appendU16(UInt16(bytes.count))
        self.append(contentsOf: bytes)
    }
}

let pskTestCertAndKey = generateSelfSignedCert()
let pskTestUntrustedCertAndKey = generateSelfSignedCert()

func bestEffortHashValue(_ configuration: TLSConfiguration) -> Int {
    var hasher = Hasher()
    configuration.bestEffortHash(into: &hasher)
    return hasher.finalize()
}

struct TestCallbackError: Error, Equatable {}

func pskClientConfiguration(
    _ keys: [NIOTLS13PreSharedKey],
    policy: NIOTLS13PreSharedKeyPolicy = .preSharedKeyOnly
) -> TLSConfiguration {
    pskClientConfiguration({ _, promise in promise.succeed(.init(preSharedKeys: keys)) }, policy: policy)
}

func pskClientConfiguration(
    _ callback: @escaping NIOTLS13PreSharedKeyClientCallback,
    policy: NIOTLS13PreSharedKeyPolicy = .preSharedKeyOnly
) -> TLSConfiguration {
    var configuration = TLSConfiguration.makeTLS13PreSharedKeyClientConfiguration(preSharedKeyCallback: callback)
    configuration.tls13PreSharedKeyPolicy = policy
    configuration.trustRoots = .certificates([pskTestCertAndKey.0])
    return configuration
}

func pskServerConfiguration(_ callback: @escaping NIOTLS13PreSharedKeyServerCallback) -> TLSConfiguration {
    TLSConfiguration.makeTLS13PreSharedKeyServerConfiguration(preSharedKeyCallback: callback)
}

func mixedServerConfiguration(
    _ callback: @escaping NIOTLS13PreSharedKeyServerCallback,
    certificateAndKey: (NIOSSLCertificate, NIOSSLPrivateKey) = pskTestCertAndKey
) -> TLSConfiguration {
    var configuration = TLSConfiguration.makeServerConfiguration(
        certificateChain: [.certificate(certificateAndKey.0)],
        privateKey: .privateKey(certificateAndKey.1)
    )
    configuration.tls13PreSharedKeyServerCallback = callback
    configuration.tls13PreSharedKeyPolicy = .preSharedKeyOrCertificate
    return configuration
}

func assertInvalidConfiguration(
    _ configuration: TLSConfiguration,
    containing text: String,
    sourceLocation: SourceLocation = #_sourceLocation
) {
    let error = #expect(
        throws: NIOSSLExtraError.invalidTLS13PreSharedKeyConfiguration,
        sourceLocation: sourceLocation
    ) {
        try NIOSSLContext(configuration: configuration)
    }
    if let error {
        #expect(String(describing: error).contains(text), "\(error)", sourceLocation: sourceLocation)
    }
}

/// The response to a PSK callback, which the callback helpers below create from a list of keys.
protocol PreSharedKeyCallbackResponse: Sendable {
    init(preSharedKeys: [NIOTLS13PreSharedKey])
}

extension NIOTLS13PreSharedKeyClientResponse: PreSharedKeyCallbackResponse {}

extension NIOTLS13PreSharedKeyServerResponse: PreSharedKeyCallbackResponse {}

/// Records the invocations of a PSK callback, and completes each one with the same result.
final class CallbackRecorder<Context: Sendable, Response: PreSharedKeyCallbackResponse>: Sendable {
    private let _invocations = NIOLockedValueBox<[Context]>([])
    private let result: Result<Response, TestCallbackError>

    var invocations: [Context] {
        self._invocations.withLockedValue { $0 }
    }

    init(returning keys: [NIOTLS13PreSharedKey]) {
        self.result = .success(Response(preSharedKeys: keys))
    }

    init(failing error: TestCallbackError) {
        self.result = .failure(error)
    }

    var callback: @Sendable (Context, EventLoopPromise<Response>) -> Void {
        { context, promise in
            self._invocations.withLockedValue { $0.append(context) }
            promise.completeWith(self.result.mapError { $0 as any Error })
        }
    }
}

typealias ClientCallbackRecorder = CallbackRecorder<
    NIOTLS13PreSharedKeyClientContext, NIOTLS13PreSharedKeyClientResponse
>
typealias ServerCallbackRecorder = CallbackRecorder<
    NIOTLS13PreSharedKeyServerContext, NIOTLS13PreSharedKeyServerResponse
>

final class DeferredCallback<Context: Sendable, Response: PreSharedKeyCallbackResponse>: Sendable {
    private let promise = NIOLockedValueBox<EventLoopPromise<Response>?>(nil)

    var pendingPromise: EventLoopPromise<Response>? {
        self.promise.withLockedValue { $0 }
    }

    var callback: @Sendable (Context, EventLoopPromise<Response>) -> Void {
        { _, promise in
            self.promise.withLockedValue { $0 = promise }
        }
    }
}

typealias DeferredClientCallback = DeferredCallback<
    NIOTLS13PreSharedKeyClientContext, NIOTLS13PreSharedKeyClientResponse
>
typealias DeferredServerCallback = DeferredCallback<
    NIOTLS13PreSharedKeyServerContext, NIOTLS13PreSharedKeyServerResponse
>

/// Swallows and records errors, so that a handshake failure on one side doesn't stop the test.
///
/// It also records the pre-shared key identity the TLS handler reports when each error is caught, as a failed
/// handshake must never report one.
final class ErrorRecorder: ChannelInboundHandler {
    typealias InboundIn = Any
    private(set) var errors: [any Error] = []
    private(set) var identitiesWhenErrorsWereCaught: [Result<NIOTLS13PreSharedKey.Identity?, any Error>] = []

    func errorCaught(context: ChannelHandlerContext, error: any Error) {
        self.errors.append(error)
        self.identitiesWhenErrorsWereCaught.append(
            Result { try context.pipeline.syncOperations.nioSSL_tls13PreSharedKeyIdentity() }
        )
    }

    var text: String {
        self.errors.map { String(describing: $0) }.joined(separator: "\n")
    }
}

/// Unlike the shared `WaitForHandshakeHandler`, this fails the promise on any error, not just handshake failures,
/// and when the channel closes, so a failed connection can't leave a test waiting forever.
final class HandshakeResultHandler: ChannelInboundHandler, Sendable {
    typealias InboundIn = Any
    private let promise: EventLoopPromise<Void>

    init(promise: EventLoopPromise<Void>) {
        self.promise = promise
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if let event = event as? TLSUserEvent, case .handshakeCompleted = event {
            self.promise.succeed(())
        }
        context.fireUserInboundEventTriggered(event)
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) {
        self.promise.fail(error)
        context.fireErrorCaught(error)
    }

    func channelInactive(context: ChannelHandlerContext) {
        self.promise.fail(ChannelError.alreadyClosed)
        context.fireChannelInactive()
    }
}

/// Records the state of the connection when the handshake completes.
///
/// This is captured when the handshake completes, as the TLS handler is removed from the pipeline when the
/// channel closes. Errors reading the state are recorded too, so that assertions can't pass vacuously.
final class HandshakeOutcomeRecorder: ChannelInboundHandler {
    typealias InboundIn = Any

    struct Outcome {
        var preSharedKeyIdentity: NIOTLS13PreSharedKey.Identity?
        var peerCertificate: NIOSSLCertificate?
        var tlsVersion: TLSVersion?
    }

    struct HandshakeNotCompleted: Error {}

    private var result: Result<Outcome, any Error>?

    var handshakeSucceeded: Bool {
        self.result != nil
    }

    func outcome() throws -> Outcome {
        guard let result = self.result else {
            throw HandshakeNotCompleted()
        }
        return try result.get()
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if let event = event as? TLSUserEvent, case .handshakeCompleted = event {
            let operations = context.pipeline.syncOperations
            self.result = Result {
                Outcome(
                    preSharedKeyIdentity: try operations.nioSSL_tls13PreSharedKeyIdentity(),
                    peerCertificate: try operations.nioSSL_peerCertificate(),
                    tlsVersion: try operations.nioSSL_tlsVersion()
                )
            }
        }
        context.fireUserInboundEventTriggered(event)
    }
}

final class InMemoryHandshake {
    let b2b = BackToBackEmbeddedChannel()
    let clientErrors = ErrorRecorder()
    let serverErrors = ErrorRecorder()
    let clientCompletion = HandshakeOutcomeRecorder()
    let serverCompletion = HandshakeOutcomeRecorder()

    init(clientHandler: NIOSSLClientHandler, serverHandler: NIOSSLServerHandler) throws {
        try self.b2b.client.pipeline.syncOperations.addHandlers([
            clientHandler, self.clientCompletion, self.clientErrors,
        ])
        try self.b2b.server.pipeline.syncOperations.addHandlers([
            serverHandler, self.serverCompletion, self.serverErrors,
        ])
    }

    convenience init(
        client: NIOSSLContext,
        server: NIOSSLContext,
        serverHostname: String? = "localhost"
    ) throws {
        try self.init(
            clientHandler: try NIOSSLClientHandler(context: client, serverHostname: serverHostname),
            serverHandler: NIOSSLServerHandler(context: server)
        )
    }

    convenience init(
        client: TLSConfiguration,
        server: TLSConfiguration,
        serverHostname: String? = "localhost"
    ) throws {
        try self.init(
            client: try NIOSSLContext(configuration: client),
            server: try NIOSSLContext(configuration: server),
            serverHostname: serverHostname
        )
    }

    func connect() throws {
        try self.activate()
        self.interact()
    }

    /// Connects the client and server, without exchanging any data.
    func activate() throws {
        let address = try SocketAddress(unixDomainSocketPath: "/tmp/psk-tests")
        _ = self.b2b.client.connect(to: address)
        self.b2b.server.pipeline.fireChannelActive()
        self.b2b.run()
    }

    func interact() {
        var workToDo = true
        while workToDo {
            workToDo = false
            self.b2b.run()

            if let clientDatum = try? self.b2b.client.readOutbound(as: IOData.self) {
                _ = try? self.b2b.server.writeInbound(clientDatum)
                workToDo = true
            }
            if let serverDatum = try? self.b2b.server.readOutbound(as: IOData.self) {
                _ = try? self.b2b.client.writeInbound(serverDatum)
                workToDo = true
            }
        }
    }
}

func certificateServerConfiguration(maximumTLSVersion: TLSVersion? = nil) -> TLSConfiguration {
    var configuration = TLSConfiguration.makeServerConfiguration(
        certificateChain: [.certificate(pskTestCertAndKey.0)],
        privateKey: .privateKey(pskTestCertAndKey.1)
    )
    configuration.maximumTLSVersion = maximumTLSVersion
    return configuration
}

func certificateClientConfiguration(maximumTLSVersion: TLSVersion? = nil) -> TLSConfiguration {
    var configuration = TLSConfiguration.makeClientConfiguration()
    configuration.trustRoots = .certificates([pskTestCertAndKey.0])
    configuration.maximumTLSVersion = maximumTLSVersion
    return configuration
}

/// The servers that look up pre-shared keys, for tests that expect the same behaviour from each.
enum PreSharedKeyServer: CaseIterable {
    case preSharedKeyOnly
    case mixed

    func configuration(_ callback: @escaping NIOTLS13PreSharedKeyServerCallback) -> TLSConfiguration {
        switch self {
        case .preSharedKeyOnly:
            return pskServerConfiguration(callback)
        case .mixed:
            return mixedServerConfiguration(callback)
        }
    }
}

extension InMemoryHandshake {
    convenience init(
        client: TLSConfiguration,
        server: NIOSSLContext,
        serverHostname: String? = "localhost"
    ) throws {
        try self.init(client: try NIOSSLContext(configuration: client), server: server, serverHostname: serverHostname)
    }
}

struct BoringSSLCredentialError: Error {}

/// A server that only knows `keys` because they were added straight to its BoringSSL context.
///
/// Testing clients against this server, rather than against NIOSSL servers, catches mistakes that NIOSSL clients and
/// servers would share, such as using the wrong digest for a hash function.
func boringSSLPreSharedKeyServerContext(_ keys: [NIOTLS13PreSharedKey]) throws -> NIOSSLContext {
    var configuration = TLSConfiguration.makePreSharedKeyConfiguration()
    configuration.minimumTLSVersion = .tlsv13
    let context = try NIOSSLContext(configuration: configuration)
    for key in keys {
        let digest: OpaquePointer?
        switch key.hashFunction {
        case .sha256:
            digest = EVP_sha256()
        case .sha384:
            digest = EVP_sha384()
        default:
            preconditionFailure("Unknown hash function \(key.hashFunction)")
        }
        let keyBytes = Array(key.key)
        let added = keyBytes.withUnsafeBufferPointer { keyPointer in
            key.identity.externalIdentity.withUnsafeBufferPointer { identityPointer in
                key.identity.context.withUnsafeBufferPointer { contextPointer in
                    guard
                        let credential = SSL_CREDENTIAL_new_pre_shared_key(
                            keyPointer.baseAddress,
                            keyPointer.count,
                            identityPointer.baseAddress,
                            identityPointer.count,
                            digest,
                            contextPointer.baseAddress,
                            contextPointer.count
                        )
                    else {
                        return CInt(0)
                    }
                    defer { SSL_CREDENTIAL_free(credential) }
                    return context._testOnly_withUnsafeSSLContext { SSL_CTX_add1_credential($0, credential) }
                }
            }
        }
        guard added == 1 else {
            throw BoringSSLCredentialError()
        }
    }
    return context
}

func outcomes(
    _ handshake: InMemoryHandshake,
    sourceLocation: SourceLocation
) -> (client: HandshakeOutcomeRecorder.Outcome, server: HandshakeOutcomeRecorder.Outcome)? {
    do {
        return (try handshake.clientCompletion.outcome(), try handshake.serverCompletion.outcome())
    } catch {
        Issue.record(
            error,
            Comment(
                rawValue: "handshake outcome unavailable\nclient: \(handshake.clientErrors.text)\n"
                    + "server: \(handshake.serverErrors.text)"
            ),
            sourceLocation: sourceLocation
        )
        return nil
    }
}

func assertCertificateHandshake(
    _ handshake: InMemoryHandshake,
    sourceLocation: SourceLocation = #_sourceLocation
) {
    #expect(handshake.clientErrors.errors.isEmpty, "\(handshake.clientErrors.text)", sourceLocation: sourceLocation)
    #expect(handshake.serverErrors.errors.isEmpty, "\(handshake.serverErrors.text)", sourceLocation: sourceLocation)
    guard let outcomes = outcomes(handshake, sourceLocation: sourceLocation) else {
        return
    }
    #expect(outcomes.client.preSharedKeyIdentity == nil, sourceLocation: sourceLocation)
    #expect(outcomes.server.preSharedKeyIdentity == nil, sourceLocation: sourceLocation)
    #expect(outcomes.client.tlsVersion == .tlsv13, sourceLocation: sourceLocation)
    #expect(outcomes.client.peerCertificate == pskTestCertAndKey.0, sourceLocation: sourceLocation)
}

func assertHandshakeFailed(
    _ handshake: InMemoryHandshake,
    client clientText: String,
    server serverText: String,
    sourceLocation: SourceLocation = #_sourceLocation
) {
    #expect(!handshake.clientCompletion.handshakeSucceeded, sourceLocation: sourceLocation)
    #expect(!handshake.serverCompletion.handshakeSucceeded, sourceLocation: sourceLocation)
    #expect(
        handshake.clientErrors.text.contains(clientText),
        "client errors did not contain \(clientText): \(handshake.clientErrors.text)",
        sourceLocation: sourceLocation
    )
    #expect(
        handshake.serverErrors.text.contains(serverText),
        "server errors did not contain \(serverText): \(handshake.serverErrors.text)",
        sourceLocation: sourceLocation
    )
    for (side, errors) in [("client", handshake.clientErrors), ("server", handshake.serverErrors)] {
        for identity in errors.identitiesWhenErrorsWereCaught {
            switch identity {
            case .success(let identity):
                #expect(
                    identity == nil,
                    "\(side) reported an identity for a failed handshake",
                    sourceLocation: sourceLocation
                )
            case .failure(let error):
                Issue.record(error, "\(side) couldn't report its identity", sourceLocation: sourceLocation)
            }
        }
    }
}

func assertDataExchange(
    _ handshake: InMemoryHandshake,
    sourceLocation: SourceLocation = #_sourceLocation
) throws {
    handshake.b2b.client.writeAndFlush(ByteBuffer(string: "ping"), promise: nil)
    handshake.b2b.server.writeAndFlush(ByteBuffer(string: "pong"), promise: nil)
    handshake.interact()
    let serverReceived = try handshake.b2b.server.readInbound(as: ByteBuffer.self)
    let clientReceived = try handshake.b2b.client.readInbound(as: ByteBuffer.self)
    #expect(serverReceived == ByteBuffer(string: "ping"), sourceLocation: sourceLocation)
    #expect(clientReceived == ByteBuffer(string: "pong"), sourceLocation: sourceLocation)
}

/// Asserts that the client completed a handshake authenticated by the pre-shared key with `identity`.
///
/// This only checks the identity the client reports, so the server may be one that doesn't report identities.
func assertClientPSKHandshake(
    _ handshake: InMemoryHandshake,
    identity: NIOTLS13PreSharedKey.Identity,
    sourceLocation: SourceLocation = #_sourceLocation
) {
    #expect(handshake.clientErrors.errors.isEmpty, "\(handshake.clientErrors.text)", sourceLocation: sourceLocation)
    #expect(handshake.serverErrors.errors.isEmpty, "\(handshake.serverErrors.text)", sourceLocation: sourceLocation)
    guard let outcomes = outcomes(handshake, sourceLocation: sourceLocation) else {
        return
    }
    #expect(outcomes.client.preSharedKeyIdentity == identity, sourceLocation: sourceLocation)
    #expect(outcomes.client.tlsVersion == .tlsv13, sourceLocation: sourceLocation)
    #expect(outcomes.server.tlsVersion == .tlsv13, sourceLocation: sourceLocation)
    #expect(outcomes.client.peerCertificate == nil, sourceLocation: sourceLocation)
    #expect(outcomes.server.peerCertificate == nil, sourceLocation: sourceLocation)
}

struct MalformedClientHello: Error {}

/// Rewrites the extensions of a ClientHello carried in a single TLS record, fixing up all the lengths.
func rewritingClientHelloExtensions(
    _ record: ByteBuffer,
    _ transform: (inout [ClientHelloExtension]) -> Void
) throws -> ByteBuffer {
    var record = record
    guard let (contentType, recordVersion, _) = record.readMultipleIntegers(as: (UInt8, UInt16, UInt16).self),
        let (messageType, lengthHigh, lengthLow) = record.readMultipleIntegers(as: (UInt8, UInt8, UInt16).self),
        var body = record.readSlice(length: Int(lengthHigh) << 16 | Int(lengthLow)),
        contentType == 22 && messageType == 1 && record.readableBytes == 0
    else {
        throw MalformedClientHello()
    }

    // legacy_version, random, legacy_session_id, cipher_suites, and legacy_compression_methods are unchanged.
    let original = body
    guard body.readSlice(length: 2 + 32) != nil,
        body.readLengthPrefixedSlice(as: UInt8.self) != nil,
        body.readLengthPrefixedSlice(as: UInt16.self) != nil,
        body.readLengthPrefixedSlice(as: UInt8.self) != nil,
        var prefix = original.getSlice(at: original.readerIndex, length: body.readerIndex - original.readerIndex),
        var extensionsBuffer = body.readLengthPrefixedSlice(as: UInt16.self),
        body.readableBytes == 0
    else {
        throw MalformedClientHello()
    }

    var extensions: [ClientHelloExtension] = []
    while extensionsBuffer.readableBytes > 0 {
        guard let type = extensionsBuffer.readInteger(as: UInt16.self),
            let extensionBody = extensionsBuffer.readLengthPrefixedSlice(as: UInt16.self)
        else {
            throw MalformedClientHello()
        }
        extensions.append(ClientHelloExtension(type: type, body: Array(extensionBody.readableBytesView)))
    }

    transform(&extensions)

    var newExtensions = ByteBuffer()
    for clientHelloExtension in extensions {
        newExtensions.writeInteger(clientHelloExtension.type)
        newExtensions.writeInteger(UInt16(clientHelloExtension.body.count))
        newExtensions.writeBytes(clientHelloExtension.body)
    }
    prefix.writeInteger(UInt16(newExtensions.readableBytes))
    prefix.writeBuffer(&newExtensions)

    var result = ByteBuffer()
    result.writeInteger(contentType)
    result.writeInteger(recordVersion)
    result.writeInteger(UInt16(4 + prefix.readableBytes))
    result.writeInteger(messageType)
    result.writeInteger(UInt8(prefix.readableBytes >> 16))
    result.writeInteger(UInt16(prefix.readableBytes & 0xFFFF))
    result.writeBuffer(&prefix)
    return result
}

func connectRewritingClientHello(
    _ handshake: InMemoryHandshake,
    _ transform: (inout [ClientHelloExtension]) -> Void
) throws {
    try handshake.activate()
    let outbound = try handshake.b2b.client.readOutbound(as: IOData.self)
    guard case .byteBuffer(let clientHello) = try #require(outbound) else {
        throw MalformedClientHello()
    }
    try handshake.b2b.server.writeInbound(try rewritingClientHelloExtensions(clientHello, transform))
    handshake.interact()
}

/// Asserts that both peers completed a handshake authenticated by the pre-shared key with `identity`.
func assertPSKHandshake(
    _ handshake: InMemoryHandshake,
    identity: NIOTLS13PreSharedKey.Identity,
    sourceLocation: SourceLocation = #_sourceLocation
) {
    assertClientPSKHandshake(handshake, identity: identity, sourceLocation: sourceLocation)
    if let server = try? handshake.serverCompletion.outcome() {
        #expect(server.preSharedKeyIdentity == identity, sourceLocation: sourceLocation)
    }
}
