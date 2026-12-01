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
