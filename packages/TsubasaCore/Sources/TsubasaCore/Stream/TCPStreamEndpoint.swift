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

/// Opens a TCP stream egressing via a rule-selected Mesh lane exit.
/// Arguments are the canonical lane spec (`NAME` or `ENTRY>NAME`, see
/// `CustomRuleEngine.canonicalLaneSpec`) and the `host:port` target.
/// Throwing fails the flow closed — a lane flow must never silently fall
/// back to the default exit the rule explicitly routed away from.
public typealias LaneTCPDialer = @Sendable (_ laneSpec: String, _ addr: String) throws -> any TCPStreamEndpoint
