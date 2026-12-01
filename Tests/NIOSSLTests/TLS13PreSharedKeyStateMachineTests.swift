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

import NIOCore
import Testing

@testable import NIOSSL

/// A state machine action, reduced to something tests can compare.
private enum ActionSummary: Equatable {
    case proceed
    case lookUp
    case wait
    case addCredentials([NIOTLS13PreSharedKey.Identity])
    case withoutPreSharedKeys(TLS13PreSharedKeyStateMachine.WithoutPreSharedKeys)
    case fail(String)

    init(_ action: TLS13PreSharedKeyStateMachine.Action) {
        switch action {
        case .proceed:
            self = .proceed
        case .lookUp:
            self = .lookUp
        case .wait:
            self = .wait
        case .addCredentials(let credentials):
            self = .addCredentials(credentials.map(\.identity))
        case .withoutPreSharedKeys(let action):
            self = .withoutPreSharedKeys(action)
        case .fail(let error):
            self = .fail(String(describing: error))
        }
    }
}

extension TLS13PreSharedKeyStateMachine {
    fileprivate mutating func nextAction() -> ActionSummary {
        ActionSummary(self.preSharedKeysNeeded())
    }

    /// Runs a lookup that completes with `result`, returning the action that follows.
    fileprivate mutating func lookUp(completingWith result: Result<[NIOTLS13PreSharedKey], any Error>) -> ActionSummary
    {
        #expect(self.nextAction() == .lookUp)
        self.lookupStarted()
        #expect(self.nextAction() == .wait)
        self.lookupCompleted(result)
        return self.nextAction()
    }
}

/// The settings of a context with a callback for `role` only.
private func preSharedKeySettings(
    callbackFor role: SSLConnection.ConnectionRole,
    policy: NIOTLS13PreSharedKeyPolicy = .preSharedKeyOnly
) -> TLSConfiguration.TLS13PreSharedKeySettings {
    let clientCallback: NIOTLS13PreSharedKeyClientCallback = { _, promise in promise.succeed(.init(preSharedKeys: [])) }
    let serverCallback: NIOTLS13PreSharedKeyServerCallback = { _, promise in promise.succeed(.init(preSharedKeys: [])) }
    return TLSConfiguration.TLS13PreSharedKeySettings(
        policy: policy,
        clientCallback: role == .client ? clientCallback : nil,
        serverCallback: role == .server ? serverCallback : nil
    )
}

/// A state machine for a connection with `role`, from a context with a callback for that role.
private func stateMachine(
    role: SSLConnection.ConnectionRole,
    policy: NIOTLS13PreSharedKeyPolicy = .preSharedKeyOnly
) -> TLS13PreSharedKeyStateMachine {
    TLS13PreSharedKeyStateMachine(settings: preSharedKeySettings(callbackFor: role, policy: policy), role: role)
}

@Suite
struct TLS13PreSharedKeyStateMachineTests {
    @Test(arguments: [SSLConnection.ConnectionRole.client, .server])
    func testDisabledWithoutACallbackForTheRole(role: SSLConnection.ConnectionRole) {
        let otherRole: SSLConnection.ConnectionRole = role == .client ? .server : .client
        let machines = [
            TLS13PreSharedKeyStateMachine.disabled,
            TLS13PreSharedKeyStateMachine(settings: nil, role: role),
            // A context with a callback for the other role only.
            TLS13PreSharedKeyStateMachine(settings: preSharedKeySettings(callbackFor: otherRole), role: role),
        ]
        for var machine in machines {
            #expect(machine.nextAction() == .proceed)
            machine.handshakeCompleted(selectedCredential: SelectedCredential(borrowing: nil))
            #expect(machine.nextAction() == .proceed)
            #expect(machine.negotiatedIdentity == nil)
            #expect(machine.lookupError == nil)
        }
    }

    @Test(arguments: [SSLConnection.ConnectionRole.client, .server])
    func testLookupAddsCredentialsInOrder(role: SSLConnection.ConnectionRole) {
        let a = makePSK("a")
        let b = makePSK("b")
        var machine = stateMachine(role: role)
        #expect(machine.lookUp(completingWith: .success([a, b])) == .addCredentials([a.identity, b.identity]))

        // The credentials are only added once.
        #expect(machine.nextAction() == .proceed)
        #expect(machine.negotiatedIdentity == nil)
        #expect(machine.lookupError == nil)
    }

    @Test
    func testFailedLookupFailsEveryStep() {
        var machine = stateMachine(role: .client)
        let failure = ActionSummary.fail(String(describing: TestCallbackError()))
        #expect(machine.lookUp(completingWith: .failure(TestCallbackError())) == failure)
        #expect(machine.lookupError is TestCallbackError)
        #expect(machine.nextAction() == failure)
    }

    @Test
    func testDuplicateIdentitiesFail() {
        var machine = stateMachine(role: .server)
        let action = machine.lookUp(completingWith: .success([makePSK("id"), makePSK("id")]))
        guard case .fail(let description) = action else {
            Issue.record("Unexpected action \(action)")
            return
        }
        #expect(description.contains("duplicate identity"), "\(description)")
        #expect(machine.lookupError as? NIOSSLExtraError == .invalidTLS13PreSharedKeyConfiguration)
    }

    @Test
    func testIdentitiesDifferingOnlyInContextAreDistinct() {
        let a = makePSK("id")
        let b = makePSK("id", context: [1])
        var machine = stateMachine(role: .client)
        #expect(machine.lookUp(completingWith: .success([a, b])) == .addCredentials([a.identity, b.identity]))
    }

    @Test(
        arguments: [
            (NIOTLS13PreSharedKeyPolicy.preSharedKeyOnly, TLS13PreSharedKeyStateMachine.WithoutPreSharedKeys.reject),
            (.preSharedKeyOrCertificate, .proceed),
        ]
    )
    func testLookupReturningNoKeysFollowsThePolicy(
        policy: NIOTLS13PreSharedKeyPolicy,
        expected: TLS13PreSharedKeyStateMachine.WithoutPreSharedKeys
    ) {
        var machine = stateMachine(role: .client, policy: policy)
        #expect(machine.lookUp(completingWith: .success([])) == .withoutPreSharedKeys(expected))
        #expect(machine.nextAction() == .proceed)
    }

    @Test(
        arguments: [
            (NIOTLS13PreSharedKeyPolicy.preSharedKeyOnly, TLS13PreSharedKeyStateMachine.WithoutPreSharedKeys.reject),
            (.preSharedKeyOrCertificate, .proceed),
        ]
    )
    func testSkippedLookupFollowsThePolicy(
        policy: NIOTLS13PreSharedKeyPolicy,
        expected: TLS13PreSharedKeyStateMachine.WithoutPreSharedKeys
    ) {
        // Servers skip the lookup when the client offers no identities.
        var machine = stateMachine(role: .server, policy: policy)
        #expect(machine.nextAction() == .lookUp)
        #expect(machine.lookupSkipped() == expected)
        #expect(machine.nextAction() == .proceed)

        machine.handshakeCompleted(selectedCredential: SelectedCredential(borrowing: nil))
        #expect(machine.negotiatedIdentity == nil)
    }

    @Test
    func testFailingToAddCredentialsFailsTheHandshake() {
        var machine = stateMachine(role: .client)
        let key = makePSK("id")
        #expect(machine.lookUp(completingWith: .success([key])) == .addCredentials([key.identity]))

        machine.addingCredentialsFailed(TestCallbackError())
        #expect(machine.lookupError is TestCallbackError)
        #expect(machine.nextAction() == .fail(String(describing: TestCallbackError())))
    }

    @Test
    func testHandshakeWithoutAPreSharedKey() {
        // Handshakes that BoringSSL authenticates with one of our credentials are tested end to end, as only BoringSSL
        // can select a credential.
        var machine = stateMachine(role: .client, policy: .preSharedKeyOrCertificate)
        let key = makePSK("id")
        #expect(machine.lookUp(completingWith: .success([key])) == .addCredentials([key.identity]))

        machine.handshakeCompleted(selectedCredential: SelectedCredential(borrowing: nil))
        #expect(machine.negotiatedIdentity == nil)
        #expect(machine.nextAction() == .proceed)
    }

    @Test
    func testHandshakeWithoutALookup() {
        // Servers leave the lookup idle for ClientHellos that BoringSSL rejects.
        var machine = stateMachine(role: .server)
        machine.handshakeCompleted(selectedCredential: SelectedCredential(borrowing: nil))
        #expect(machine.negotiatedIdentity == nil)
        #expect(machine.nextAction() == .proceed)
    }

    @Test(arguments: [NIOTLS13PreSharedKey.HashFunction.sha256, .sha384])
    func testCredentials(hashFunction: NIOTLS13PreSharedKey.HashFunction) throws {
        let key = makePSK("id", context: [1], hashFunction: hashFunction)
        let credential = try TLS13PreSharedKeyCredential(key)
        #expect(credential.identity == key.identity)
        // `#expect` can't take a non-copyable argument.
        let isSelected = credential.isSelected(SelectedCredential(borrowing: nil))
        #expect(!isSelected)
    }
}
