// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Minimal stream endpoint contract used by `LocalTCPBridge`, allowing transparent
/// interception (`MitMStreamEndpoint`) on top of `TsubasaStream`.
public protocol TCPStreamEndpoint: AnyObject, Sendable {
    var availableWriteCapacity: Int { get }
    func setEventObserver(_ handler: (@Sendable () -> Void)?)
    func writeNonBlocking(_ data: Data) -> Int
    func readChunkAndState(maxBytes: Int) -> TsubasaStream.ReadAndStateResult
    func closeWrite()
    func close()
    func reset(code: UInt8)
}

extension TsubasaStream: TCPStreamEndpoint {}
