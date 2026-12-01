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

#if !compiler(>=6.2)
/// A stand-in for the standard library's `RawSpan`, which Swift 6.1 doesn't have.
///
/// It has the same API and bounds checks as the parts of `RawSpan` that this module uses, so the same code builds with
/// every compiler. It is escapable, so it doesn't check lifetimes: builds with Swift 6.2 and later check them instead.
internal struct RawSpan {
    private let bytes: UnsafeRawBufferPointer

    init(_unsafeBytes buffer: UnsafeRawBufferPointer) {
        self.bytes = buffer
    }

    var byteCount: Int {
        self.bytes.count
    }

    var isEmpty: Bool {
        self.bytes.isEmpty
    }

    func extracting(_ bounds: Range<Int>) -> RawSpan {
        // UnsafeRawBufferPointer only checks bounds in debug builds, but RawSpan always does.
        precondition(bounds.lowerBound >= 0 && bounds.upperBound <= self.byteCount, "Byte offset range out of bounds")
        return RawSpan(_unsafeBytes: UnsafeRawBufferPointer(rebasing: self.bytes[bounds]))
    }

    func extracting(first maxLength: Int) -> RawSpan {
        precondition(maxLength >= 0, "Can't have a prefix of negative length")
        return self.extracting(0..<min(maxLength, self.byteCount))
    }

    func extracting(droppingFirst k: Int) -> RawSpan {
        precondition(k >= 0, "Can't drop a negative number of bytes")
        return self.extracting(min(k, self.byteCount)..<self.byteCount)
    }

    func unsafeLoadUnaligned<T: BitwiseCopyable>(fromByteOffset offset: Int = 0, as type: T.Type) -> T {
        precondition(
            offset >= 0 && MemoryLayout<T>.size <= self.byteCount - offset,
            "Byte offset range out of bounds"
        )
        return self.bytes.loadUnaligned(fromByteOffset: offset, as: T.self)
    }

    func withUnsafeBytes<Result>(_ body: (UnsafeRawBufferPointer) throws -> Result) rethrows -> Result {
        try body(self.bytes)
    }
}
#endif
