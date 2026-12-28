// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os

/// Consumer-side UDP relay for the native Swift Mesh data plane.
///
/// The Go implementation terminates TUN traffic in a userspace TCP/IP stack.  On iOS the
/// TCP half is already handled by `LocalTCPBridge`, but RustDesk (and other LAN protocols)
/// also use UDP.  This bridge maps each IPv4 UDP 4-tuple to a lazily-opened Mesh datagram
/// stream (`udp::port` or `udp:host:port`), fragments application datagrams with the same
/// `MeshDatagramCodec` as the Go/macOS peers, and reassembles replies back into UDP/IPv4
/// packets for `NEPacketTunnelFlow`.
///
/// It is deliberately bounded: at most `maxFlows` conversations, one blocking reader per
/// flow, 120-second inactivity expiry, and a 4-second cap on opening a new stream.  UDP is
/// lossy by contract, so packets arriving while a stream is being opened are discarded.
public final class MeshUDPBridge: @unchecked Sendable {
    struct FlowKey: Hashable, Sendable {
        let srcIP: UInt32
        let srcPort: UInt16
        let dstIP: UInt32
        let dstPort: UInt16
    }

    struct ParsedDatagram {
        let key: FlowKey
        let payload: Data
    }

    private final class Flow: @unchecked Sendable {
        let key: FlowKey
        let stream: TsubasaStream
        let createdAt: ContinuousClock.Instant = .now
        private let activityLock = OSAllocatedUnfairLock(initialState: ContinuousClock.Instant.now)
        private let closedLock = OSAllocatedUnfairLock(initialState: false)
        var nextSeq: UInt8 = 0

        init(key: FlowKey, stream: TsubasaStream) {
            self.key = key
            self.stream = stream
        }

        func touch() {
            activityLock.withLock { $0 = .now }
        }

        func idleSeconds(now: ContinuousClock.Instant = .now) -> Double {
            let delta = now - activityLock.withLock { $0 }
            return Double(delta.components.seconds) + Double(delta.components.attoseconds) * 1e-18
        }

        func close() {
            guard closedLock.withLock({ let old = $0; $0 = true; return !old }) else { return }
            stream.close()
        }

        var isClosed: Bool { closedLock.withLock { $0 } }
    }

    private struct State {
        var flows: [FlowKey: Flow] = [:]
        var stopped: Bool = false
    }

    private static let maxFlows = 96
    private static let maxPayloadPerStreamDatagram = 1000
    private static let idleExpireSeconds = 120.0

    private let state = OSAllocatedUnfairLock(initialState: State())
    private let queue = DispatchQueue(label: "com.yamabiko.mesh.udp-bridge", qos: .userInitiated)
    private let openDatagramStream: @Sendable (String) throws -> TsubasaStream
    private let deliverToTUN: @Sendable ([Data]) -> Void
    private let logger: @Sendable (String) -> Void

    public init(
        openDatagramStream: @escaping @Sendable (String) throws -> TsubasaStream,
        deliverToTUN: @escaping @Sendable ([Data]) -> Void,
        logger: @escaping @Sendable (String) -> Void
    ) {
        self.openDatagramStream = openDatagramStream
        self.deliverToTUN = deliverToTUN
        self.logger = logger
    }

    /// Queues outbound IPv4 UDP packets already classified by `MeshManager` as peer/behind traffic.
    public func interceptOutbound(_ packets: [Data]) {
        for pkt in packets {
            guard let dg = Self.parseUDP(pkt) else { continue }
            queue.async { [weak self] in self?.send(dg) }
        }
    }

    public func stop() {
        let old: [Flow] = state.withLock { st in
            st.stopped = true
            let all = Array(st.flows.values)
            st.flows.removeAll()
            return all
        }
        for f in old { f.close() }
    }

    private func send(_ dg: ParsedDatagram) {
        guard !state.withLock({ $0.stopped }) else { return }
        if let existing = state.withLock({ $0.flows[dg.key] }) {
            existing.touch()
            sendPayload(dg.payload, on: existing)
            return
        }

        let peerPort = dg.key.dstPort
        let peerHost = Self.ipv4String(dg.key.dstIP)
        let addr = "udp:\(peerHost):\(peerPort)"
        let stream: TsubasaStream
        do {
            stream = try openDatagramStream(addr)
        } catch {
            logger("mesh-udp: open \(addr) failed: \(error.localizedDescription)")
            return
        }

        let flow = Flow(key: dg.key, stream: stream)
        let accepted = state.withLock { st -> Bool in
            guard !st.stopped, st.flows[dg.key] == nil, st.flows.count < Self.maxFlows else { return false }
            st.flows[dg.key] = flow
            return true
        }
        guard accepted else {
            flow.close()
            return
        }
        logger("mesh-udp: opened \(peerHost):\(peerPort) for local port \(dg.key.srcPort)")
        startReader(flow)
        sendPayload(dg.payload, on: flow)
    }

    private func sendPayload(_ payload: Data, on flow: Flow) {
        guard !flow.isClosed, !payload.isEmpty else { return }
        guard let pieces = MeshDatagramCodec.encode(
            payload,
            maxDatagram: Self.maxPayloadPerStreamDatagram,
            nextSeq: &flow.nextSeq
        ) else { return }
        do {
            for p in pieces { try flow.stream.sendDatagram(p) }
        } catch {
            remove(flow)
        }
    }

    private func startReader(_ flow: Flow) {
        let t = Thread { [weak self, weak flow] in
            guard let self, let flow else { return }
            var reasm = MeshDatagramCodec.Reassembler()
            while !flow.isClosed {
                do {
                    let raw = try flow.stream.readDatagram(timeoutSeconds: 1.0)
                    if raw.isEmpty {
                        // A zero-length datagram is valid UDP, but an empty read from a closed
                        // stream is also how StreamConn reports EOF.
                        if flow.isClosed { break }
                        continue
                    }
                    flow.touch()
                    if let payload = reasm.push(raw), let pkt = Self.buildUDPReply(for: flow.key, payload: payload) {
                        self.deliverToTUN([pkt])
                    }
                } catch StreamError.timeout {
                    if flow.idleSeconds() >= Self.idleExpireSeconds {
                        self.remove(flow)
                        break
                    }
                } catch {
                    break
                }
            }
            self.remove(flow)
        }
        t.name = "com.yamabiko.mesh.udp.flow"
        t.qualityOfService = .utility
        t.start()
    }

    private func remove(_ flow: Flow) {
        let removed = state.withLock { st -> Bool in
            guard st.flows[flow.key] === flow else { return false }
            st.flows.removeValue(forKey: flow.key)
            return true
        }
        flow.close()
        if removed {
            logger("mesh-udp: closed local port \(flow.key.srcPort) -> \(Self.ipv4String(flow.key.dstIP)):\(flow.key.dstPort)")
        }
    }

    static func parseUDP(_ pkt: Data) -> ParsedDatagram? {
        guard pkt.count >= 28, (pkt[pkt.startIndex] >> 4) == 4 else { return nil }
        let base = pkt.startIndex
        let ihl = Int(pkt[base] & 0x0F) * 4
        guard ihl >= 20, pkt.count >= ihl + 8, pkt[base + 9] == 17 else { return nil }
        // Non-initial fragments do not contain a complete UDP header.
        let frag = (UInt16(pkt[base + 6]) << 8) | UInt16(pkt[base + 7])
        guard (frag & 0x1FFF) == 0 else { return nil }
        let totalIP = Int((UInt16(pkt[base + 2]) << 8) | UInt16(pkt[base + 3]))
        let ipEnd = min(pkt.count, totalIP >= ihl + 8 ? totalIP : pkt.count)
        let udpLen = Int((UInt16(pkt[base + ihl + 4]) << 8) | UInt16(pkt[base + ihl + 5]))
        guard udpLen >= 8, ihl + udpLen <= ipEnd else { return nil }
        let key = FlowKey(
            srcIP: be32(pkt, base + 12),
            srcPort: be16(pkt, base + ihl),
            dstIP: be32(pkt, base + 16),
            dstPort: be16(pkt, base + ihl + 2)
        )
        return ParsedDatagram(key: key, payload: Data(pkt[(base + ihl + 8)..<(base + ihl + udpLen)]))
    }

    static func buildUDPReply(for key: FlowKey, payload: Data) -> Data? {
        let udpLen = 8 + payload.count
        let total = 20 + udpLen
        guard payload.count <= 65507 - 8, total <= 65535 else { return nil }
        var out = [UInt8](repeating: 0, count: total)
        out[0] = 0x45
        out[2] = UInt8((total >> 8) & 0xFF)
        out[3] = UInt8(total & 0xFF)
        out[6] = 0x40 // don't fragment
        out[8] = 64
        out[9] = 17
        putBE32(&out, 12, key.dstIP) // reply source = Windows mesh inside IP
        putBE32(&out, 16, key.srcIP) // reply destination = original tunnel client
        var sum: UInt32 = 0
        for i in stride(from: 0, to: 20, by: 2) {
            sum += (UInt32(out[i]) << 8) | UInt32(out[i + 1])
        }
        while (sum >> 16) != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let csum = ~UInt16(sum & 0xFFFF)
        out[10] = UInt8((csum >> 8) & 0xFF)
        out[11] = UInt8(csum & 0xFF)
        // Reply ports are reversed relative to the app's outbound datagram.
        out[20] = UInt8((key.dstPort >> 8) & 0xFF)
        out[21] = UInt8(key.dstPort & 0xFF)
        out[22] = UInt8((key.srcPort >> 8) & 0xFF)
        out[23] = UInt8(key.srcPort & 0xFF)
        out[24] = UInt8((udpLen >> 8) & 0xFF)
        out[25] = UInt8(udpLen & 0xFF)
        // UDP checksum 0 means "not computed", valid for IPv4 (RFC 768).
        if !payload.isEmpty { out.replaceSubrange(28..<total, with: payload) }
        return Data(out)
    }

    private static func be16(_ d: Data, _ o: Int) -> UInt16 {
        (UInt16(d[o]) << 8) | UInt16(d[o + 1])
    }

    private static func be32(_ d: Data, _ o: Int) -> UInt32 {
        (UInt32(d[o]) << 24) | (UInt32(d[o + 1]) << 16) | (UInt32(d[o + 2]) << 8) | UInt32(d[o + 3])
    }

    private static func putBE32(_ a: inout [UInt8], _ o: Int, _ v: UInt32) {
        a[o] = UInt8((v >> 24) & 0xFF)
        a[o + 1] = UInt8((v >> 16) & 0xFF)
        a[o + 2] = UInt8((v >> 8) & 0xFF)
        a[o + 3] = UInt8(v & 0xFF)
    }

    private static func ipv4String(_ v: UInt32) -> String {
        "\((v >> 24) & 0xFF).\((v >> 16) & 0xFF).\((v >> 8) & 0xFF).\(v & 0xFF)"
    }
}
