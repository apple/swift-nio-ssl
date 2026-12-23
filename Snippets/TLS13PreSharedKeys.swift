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

// snippet.hide
import NIOSSL

struct ExampleKeyStore: Sendable {
    func keys(for hostname: String?) -> [NIOTLS13PreSharedKey] { [] }
    func keys(for identities: [NIOTLS13PreSharedKey.Identity]) -> [NIOTLS13PreSharedKey] { [] }
}

func configureClient(keyStore: ExampleKeyStore) {
    // snippet.show
    // snippet.client
    let configuration = TLSConfiguration.makeTLS13PreSharedKeyClientConfiguration { context, promise in
        promise.succeed(.init(preSharedKeys: keyStore.keys(for: context.serverHostname)))
    }
    // snippet.end
    _ = configuration
}

func configureServer(keyStore: ExampleKeyStore) {
    // snippet.server
    let configuration = TLSConfiguration.makeTLS13PreSharedKeyServerConfiguration { context, promise in
        promise.succeed(.init(preSharedKeys: keyStore.keys(for: context.offeredIdentities)))
    }
    // snippet.end
    _ = configuration
}
