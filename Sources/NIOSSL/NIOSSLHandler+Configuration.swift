//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2023 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//
extension NIOSSLHandler {
    /// Configuration for an individual TLS handler instance, either client or server.
    ///
    /// Unlike ``TLSConfiguration``, which configures TLS protocol settings, this type controls how
    /// ``NIOSSLHandler`` operates.
    public struct Configuration: Hashable, Sendable {
        /// The maximum capacity, in bytes, to preserve in the handler's outbound buffer.
        ///
        /// ``NIOSSLHandler`` reuses its outbound buffer across the lifetime of the connection
        /// rather than deallocating it. After an unusually large peak write, the buffer can remain
        /// larger than needed.
        ///
        /// Lower this value to limit retained memory. Doing so causes ``NIOSSLHandler`` to
        /// reallocate memory more frequently, which can reduce performance, so lower it only when
        /// you're experiencing memory pressure attributed to ``NIOSSLHandler``.
        public var maximumPreservedOutboundBufferCapacity: Int

        public init() {
            self.maximumPreservedOutboundBufferCapacity = .max
        }
    }
}
