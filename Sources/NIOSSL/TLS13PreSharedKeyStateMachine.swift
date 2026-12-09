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
import NIOCore

/// Tracks the TLS 1.3 external pre-shared keys of a single connection.
///
/// Clients and servers both get their pre-shared keys from a user callback, add them to the connection, and then
/// record which one authenticated the handshake, if any. They only differ in when they call the callback. Clients
/// call it before they send the ClientHello. Servers call it from BoringSSL's early callback, once they've seen the
/// identities the client offered.
///
/// This type owns all of that state. ``SSLConnection`` performs the actions it returns.
internal struct TLS13PreSharedKeyStateMachine {
    private enum State {
        /// The connection doesn't use TLS 1.3 pre-shared keys.
        case disabled

        /// We haven't called the user callback yet.
        case idle

        /// We've called the user callback, and are waiting for it to complete the promise.
        case lookingUp

        /// The user callback has completed the promise, but we haven't applied the result yet.
        case lookupComplete(Result<[NIOTLS13PreSharedKey], any Error>)

        /// The handshake is in progress. These are the credentials we added to the connection, which may be none.
        case handshaking([TLS13PreSharedKeyCredential])

        /// We couldn't set up the pre-shared keys, so the handshake will fail with this error.
        case failed(any Error)

        /// The handshake has completed, authenticated by the pre-shared key with this identity, if any.
        case handshakeComplete(NIOTLS13PreSharedKey.Identity?)
    }

    /// What the connection must do next.
    enum Action {
        /// Nothing to do: carry on with the handshake.
        case proceed

        /// Call the user callback, then call ``lookupStarted()``. Servers may instead call ``lookupSkipped()`` if the
        /// client doesn't offer any pre-shared keys.
        case lookUp

        /// Wait for the user callback to complete the promise.
        case wait

        /// Add these credentials to the connection, then carry on with the handshake. If adding them fails, call
        /// ``addingCredentialsFailed(_:)``.
        case addCredentials([TLS13PreSharedKeyCredential])

        /// There are no pre-shared keys: do what the policy says.
        case withoutPreSharedKeys(WithoutPreSharedKeys)

        /// Fail the handshake with this error.
        case fail(any Error)
    }

    /// What the connection must do when it has no pre-shared keys.
    enum WithoutPreSharedKeys {
        /// The policy allows certificate handshakes: carry on with one.
        case proceed

        /// The policy requires a pre-shared key: fail the handshake.
        case reject
    }

    private var state: State

    /// Whether every handshake must be authenticated with a pre-shared key.
    private let requiresPreSharedKey: Bool

    /// A state machine for a connection that doesn't use TLS 1.3 pre-shared keys.
    static var disabled: TLS13PreSharedKeyStateMachine {
        TLS13PreSharedKeyStateMachine(state: .disabled, requiresPreSharedKey: false)
    }

    /// A state machine for a connection with the given role, created from a context with the given settings.
    ///
    /// The connection only uses pre-shared keys if the context has a callback for its role. If the context has a
    /// callback for the other role only, the connection must not handshake: see
    /// ``SSLConnection/tls13PreSharedKeyRoleError``.
    init(settings: TLSConfiguration.TLS13PreSharedKeySettings?, role: SSLConnection.ConnectionRole) {
        let hasCallback: Bool
        switch role {
        case .client:
            hasCallback = settings?.clientCallback != nil
        case .server:
            hasCallback = settings?.serverCallback != nil
        }

        if let settings, hasCallback {
            self.init(state: .idle, requiresPreSharedKey: settings.requiresPreSharedKey)
        } else {
            self = .disabled
        }
    }

    private init(state: State, requiresPreSharedKey: Bool) {
        self.state = state
        self.requiresPreSharedKey = requiresPreSharedKey
    }

    /// The identity of the pre-shared key that authenticated the handshake, if any.
    var negotiatedIdentity: NIOTLS13PreSharedKey.Identity? {
        guard case .handshakeComplete(let identity) = self.state else {
            return nil
        }
        return identity
    }

    /// The error that stopped us setting up the pre-shared keys, if any.
    var lookupError: (any Error)? {
        guard case .failed(let error) = self.state else {
            return nil
        }
        return error
    }

    /// Called whenever the handshake needs the pre-shared keys. Clients call this before every handshake step, and
    /// servers call it from every run of the early callback.
    mutating func preSharedKeysNeeded() -> Action {
        switch self.state {
        case .disabled, .handshaking, .handshakeComplete:
            return .proceed

        case .idle:
            return .lookUp

        case .lookingUp:
            return .wait

        case .lookupComplete(.failure(let error)):
            self.state = .failed(error)
            return .fail(error)

        case .lookupComplete(.success(let preSharedKeys)):
            let credentials: [TLS13PreSharedKeyCredential]
            do {
                credentials = try Self.makeCredentials(preSharedKeys)
            } catch {
                self.state = .failed(error)
                return .fail(error)
            }

            self.state = .handshaking(credentials)
            if credentials.isEmpty {
                return .withoutPreSharedKeys(self.withoutPreSharedKeys)
            }
            return .addCredentials(credentials)

        case .failed(let error):
            return .fail(error)
        }
    }

    /// Called when the connection has called the user callback.
    mutating func lookupStarted() {
        guard case .idle = self.state else {
            preconditionFailure("Started a TLS 1.3 pre-shared key lookup in state \(self.state).")
        }
        self.state = .lookingUp
    }

    /// Called by servers instead of calling the user callback, when the client doesn't offer any pre-shared keys.
    mutating func lookupSkipped() -> WithoutPreSharedKeys {
        guard case .idle = self.state else {
            preconditionFailure("Skipped a TLS 1.3 pre-shared key lookup in state \(self.state).")
        }
        self.state = .handshaking([])
        return self.withoutPreSharedKeys
    }

    /// Called when the user callback completes the promise.
    mutating func lookupCompleted(_ result: Result<[NIOTLS13PreSharedKey], any Error>) {
        // The promise completes once, and nothing else moves us out of the lookingUp state.
        guard case .lookingUp = self.state else {
            preconditionFailure("Completed a TLS 1.3 pre-shared key lookup in state \(self.state).")
        }
        self.state = .lookupComplete(result)
    }

    /// Called when adding the credentials from ``Action/addCredentials(_:)`` to the connection fails.
    mutating func addingCredentialsFailed(_ error: any Error) {
        guard case .handshaking = self.state else {
            preconditionFailure("Failed to add TLS 1.3 pre-shared key credentials in state \(self.state).")
        }
        self.state = .failed(error)
    }

    /// Called when the handshake completes, with the credential BoringSSL selected for it.
    mutating func handshakeCompleted(selectedCredential: borrowing SelectedCredential) {
        switch self.state {
        case .handshaking(let credentials):
            var negotiatedIdentity: NIOTLS13PreSharedKey.Identity? = nil
            for credential in credentials where credential.isSelected(selectedCredential) {
                negotiatedIdentity = credential.identity
                break
            }
            self.state = .handshakeComplete(negotiatedIdentity)

        case .idle:
            // Servers leave the lookup idle for ClientHellos that BoringSSL will reject anyway. If one of those ever
            // completes a handshake, it didn't use a pre-shared key, because we didn't add any.
            self.state = .handshakeComplete(nil)

        case .disabled:
            ()

        case .handshakeComplete:
            // BoringSSL reports each handshake once, and TLS 1.3 has no renegotiation. Keep the first result.
            assertionFailure("Completed a second handshake on a connection using TLS 1.3 pre-shared keys.")

        case .lookingUp, .lookupComplete, .failed:
            // BoringSSL can't complete a handshake while the lookup is unfinished or has failed. If it ever does, the
            // handshake can't have used a pre-shared key, because we haven't added any.
            assertionFailure("Completed a handshake in TLS 1.3 pre-shared key state \(self.state).")
            self.state = .handshakeComplete(nil)
        }
    }

    private var withoutPreSharedKeys: WithoutPreSharedKeys {
        self.requiresPreSharedKey ? .reject : .proceed
    }

    private static func makeCredentials(
        _ preSharedKeys: [NIOTLS13PreSharedKey]
    ) throws -> [TLS13PreSharedKeyCredential] {
        var seen = Set<NIOTLS13PreSharedKey.Identity>()
        for key in preSharedKeys {
            guard seen.insert(key.identity).inserted else {
                throw NIOSSLExtraError.invalidTLS13PreSharedKeyConfiguration(
                    reason: "the TLS 1.3 pre-shared key callback returned duplicate identity \(key.identity)"
                )
            }
        }
        return try preSharedKeys.map { try TLS13PreSharedKeyCredential($0) }
    }
}

// MARK: - Driving the state machine

/// The result of a TLS 1.3 pre-shared key callback.
internal protocol TLS13PreSharedKeyResponse: Sendable {
    /// The pre-shared keys to add to the connection.
    var preSharedKeys: [NIOTLS13PreSharedKey] { get }
}

extension NIOTLS13PreSharedKeyClientResponse: TLS13PreSharedKeyResponse {}

extension NIOTLS13PreSharedKeyServerResponse: TLS13PreSharedKeyResponse {}

extension SSLConnection {
    /// The identity of the TLS 1.3 pre-shared key that authenticated this connection, if any.
    internal var negotiatedTLS13PreSharedKey: NIOTLS13PreSharedKey.Identity? {
        self.tls13PreSharedKeys.negotiatedIdentity
    }

    /// The error that stopped this connection setting up its TLS 1.3 pre-shared keys, if any.
    internal var tls13PreSharedKeyLookupError: (any Error)? {
        self.tls13PreSharedKeys.lookupError
    }

    /// An error explaining why the TLS 1.3 pre-shared key settings of the parent context can't be used with this
    /// connection's role, if they can't.
    internal var tls13PreSharedKeyRoleError: NIOSSLExtraError? {
        guard let role = self.role else {
            return nil
        }
        return self.parentContext.tls13PreSharedKeySettings?.roleError(for: role)
    }

    /// Whether a connection is ready for its next handshake step, as far as TLS 1.3 pre-shared keys are concerned.
    enum TLS13PreSharedKeyReadiness {
        case ready
        case pending
        case failed(any Error)
    }

    /// Gets the TLS 1.3 pre-shared keys ready for the next handshake step. Must be called before every step.
    ///
    /// Clients look up their pre-shared keys here, before they send the ClientHello. Servers look up theirs in
    /// ``selectTLS13PreSharedKeys(clientHello:)``, once they have the ClientHello, so for them this only checks that
    /// the context can be used by servers.
    func prepareTLS13PreSharedKeys() -> TLS13PreSharedKeyReadiness {
        if let roleError = self.tls13PreSharedKeyRoleError {
            return .failed(roleError)
        }
        guard self.role == .client else {
            return .ready
        }

        switch self.tls13PreSharedKeys.preSharedKeysNeeded() {
        case .proceed, .withoutPreSharedKeys(.proceed):
            return .ready

        case .lookUp:
            guard let callback = self.parentContext.tls13PreSharedKeySettings?.clientCallback else {
                preconditionFailure("Client connections only look up TLS 1.3 pre-shared keys if there's a callback.")
            }
            let context = NIOTLS13PreSharedKeyClientContext(serverHostname: self.expectedHostname)
            self.startTLS13PreSharedKeyLookup { promise in
                callback(context, promise)
            }
            return .pending

        case .wait:
            return .pending

        case .addCredentials(let credentials):
            do {
                try self.addTLS13PreSharedKeyCredentials(credentials)
                return .ready
            } catch {
                return .failed(error)
            }

        case .withoutPreSharedKeys(.reject):
            return .failed(
                NIOSSLExtraError.invalidTLS13PreSharedKeyConfiguration(
                    reason: "tls13PreSharedKeyClientCallback returned no pre-shared keys, but the policy is "
                        + "preSharedKeyOnly"
                )
            )

        case .fail(let error):
            return .failed(error)
        }
    }

    /// Runs the server-side TLS 1.3 pre-shared key lookup from the BoringSSL early callback.
    ///
    /// This may be called multiple times: when it returns `ssl_select_cert_retry`, the handshake is suspended and
    /// BoringSSL calls it again when the handshake resumes.
    @available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
    func selectTLS13PreSharedKeys(clientHello: borrowing ClientHello) -> ssl_select_cert_result_t {
        switch self.tls13PreSharedKeys.preSharedKeysNeeded() {
        case .lookUp:
            return self.startServerTLS13PreSharedKeyLookup(clientHello: clientHello)

        case .wait:
            return ssl_select_cert_retry

        case .addCredentials(let credentials):
            do {
                try self.addTLS13PreSharedKeyCredentials(credentials)
                return ssl_select_cert_success
            } catch {
                return ssl_select_cert_error
            }

        case .withoutPreSharedKeys(let action):
            return Self.selectCertificateResult(action)

        case .fail:
            return ssl_select_cert_error

        case .proceed:
            // BoringSSL runs the early callback once per handshake, including when it sends a HelloRetryRequest.
            // If a BoringSSL update changes that, we want to know. In release builds, carrying on is safe: this
            // result never authenticates a peer by itself, and only the credentials we already added can.
            assertionFailure("BoringSSL ran the early callback again after the TLS 1.3 pre-shared key lookup finished.")
            return ssl_select_cert_success
        }
    }

    @available(macOS 10.14.4, iOS 12.2, watchOS 5.2, tvOS 12.2, visionOS 1.0, *)
    private func startServerTLS13PreSharedKeyLookup(clientHello: borrowing ClientHello) -> ssl_select_cert_result_t {
        guard let callback = self.parentContext.tls13PreSharedKeySettings?.serverCallback else {
            preconditionFailure("The TLS 1.3 pre-shared key early callback is only installed if there's a callback.")
        }

        let extensions = clientHello.extensions

        // Clients that don't offer TLS 1.3 can't use TLS 1.3 pre-shared keys. BoringSSL rejects them during version
        // negotiation with the correct alert, so we leave the lookup idle.
        guard let supportedVersions = extensions.supportedVersions, supportedVersions.offersTLS13 else {
            return ssl_select_cert_success
        }

        guard let preSharedKey = extensions.preSharedKey else {
            return Self.selectCertificateResult(self.tls13PreSharedKeys.lookupSkipped())
        }

        // If the pre_shared_key extension is malformed, BoringSSL rejects the ClientHello with the correct alert, so we
        // leave that to BoringSSL rather than invoking the callback. BoringSSL also rejects it if the extension isn't
        // the last one, but only after this callback, so we invoke the callback in that case.
        guard let offeredIdentities = preSharedKey.offeredImportedIdentities else {
            return ssl_select_cert_success
        }
        guard !offeredIdentities.isEmpty else {
            return Self.selectCertificateResult(self.tls13PreSharedKeys.lookupSkipped())
        }

        let context = NIOTLS13PreSharedKeyServerContext(
            offeredIdentities: offeredIdentities,
            serverHostname: self.requestedServerHostname
        )
        self.startTLS13PreSharedKeyLookup { promise in
            callback(context, promise)
        }
        return ssl_select_cert_retry
    }

    /// Calls the user callback via `invokeCallback`, and resumes the handshake when it completes the promise.
    private func startTLS13PreSharedKeyLookup<Response: TLS13PreSharedKeyResponse>(
        _ invokeCallback: (EventLoopPromise<Response>) -> Void
    ) {
        guard let eventLoop = self.eventLoop else {
            preconditionFailure("Started a TLS 1.3 pre-shared key lookup without an event loop. Please file an issue.")
        }

        self.tls13PreSharedKeys.lookupStarted()
        let promise = eventLoop.makePromise(of: Response.self)

        // Attach our completion handling before we call out to user code.
        promise.futureResult.assumeIsolated().whenComplete { result in
            // Always resume on a later tick, to ensure we've suspended before we resume.
            eventLoop.assumeIsolated().execute {
                self.tls13PreSharedKeys.lookupCompleted(result.map(\.preSharedKeys))
                self.parentHandler?.resumeHandshake()
            }
        }

        invokeCallback(promise)
    }

    private func addTLS13PreSharedKeyCredentials(_ credentials: [TLS13PreSharedKeyCredential]) throws {
        do {
            for credential in credentials {
                try self.add(credential)
            }
        } catch {
            self.tls13PreSharedKeys.addingCredentialsFailed(error)
            throw error
        }
    }

    private static func selectCertificateResult(
        _ action: TLS13PreSharedKeyStateMachine.WithoutPreSharedKeys
    ) -> ssl_select_cert_result_t {
        switch action {
        case .proceed:
            return ssl_select_cert_success
        case .reject:
            return ssl_select_cert_error
        }
    }

    /// Records which TLS 1.3 pre-shared key, if any, was used to authenticate the connection.
    ///
    /// Must be called from the `SSL_CB_HANDSHAKE_DONE` info callback, as the selected credential is only
    /// available while the handshake is in progress.
    func recordNegotiatedTLS13PreSharedKey() {
        self.withSelectedCredential { selectedCredential in
            self.tls13PreSharedKeys.handshakeCompleted(selectedCredential: selectedCredential)
        }
    }
}
