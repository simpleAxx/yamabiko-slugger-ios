// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os

/// Resolved socket address supporting both IPv4 and IPv6 (including iOS NAT64 synthesis).
struct ResolvedAddress: Sendable {
    var storage: sockaddr_storage
    var length: socklen_t
    var family: Int32

    private static let lastKnownCache = OSAllocatedUnfairLock<[String: ResolvedAddress]>(initialState: [:])

    static func clearCache() {
        lastKnownCache.withLock { $0.removeAll(keepingCapacity: true) }
    }

    static func resolve(host: String, port: UInt16) throws -> ResolvedAddress {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_DGRAM
        hints.ai_protocol = IPPROTO_UDP

        let cacheKey = "\(host)|\(port)"
        var res: UnsafeMutablePointer<addrinfo>?
        let portStr = String(port)
        let rc = getaddrinfo(host, portStr, &hints, &res)
        guard rc == 0, let first = res else {
            if let cached = lastKnownCache.withLock({ $0[cacheKey] }) {
                return cached
            }
            let errMsg = String(cString: gai_strerror(rc))
            throw TsubasaEngineError.dnsFailed("\(host):\(port) (\(errMsg))")
        }
        defer { freeaddrinfo(res) }

        let boundIf = UDPSocketSlot.currentOutboundInterface().index
        let preferV6: Bool
        if boundIf > 0 {
            let fam = UDPSocketSlot.interfaceAddressFamilies(index: boundIf)
            preferV6 = !fam.hasV4 && fam.hasV6
        } else {
            preferV6 = false
        }

        var chosen = first
        var cur: UnsafeMutablePointer<addrinfo>? = first
        let desiredFamily = preferV6 ? AF_INET6 : AF_INET
        while let c = cur {
            if c.pointee.ai_family == desiredFamily {
                chosen = c
                break
            }
            cur = c.pointee.ai_next
        }

        // On iOS IPv6-only cellular (NAT64) after utun adds 10.9.0.42, getaddrinfo(ipv4_literal)
        // may return AF_INET instead of synthesizing NAT64. If the bound physical interface has
        // IPv6 only (no IPv4), synthesize the carrier's NAT64 IPv6 directly (RFC 7050 / 64:ff9b::/96).
        if preferV6 && chosen.pointee.ai_family == AF_INET,
           let sa = chosen.pointee.ai_addr {
            let ipv4Addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            let nat64 = Self.synthesizeNAT64(ipv4: ipv4Addr, port: port)
            lastKnownCache.withLock { cache in
                if cache.count > 64 { cache.removeAll(keepingCapacity: true) }
                cache[cacheKey] = nat64
            }
            return nat64
        }

        var storage = sockaddr_storage()
        let len = Int(chosen.pointee.ai_addrlen)
        guard len <= MemoryLayout<sockaddr_storage>.size else {
            throw TsubasaEngineError.dnsFailed("address length overflow")
        }
        memcpy(&storage, chosen.pointee.ai_addr, len)
        let resolved = ResolvedAddress(storage: storage, length: socklen_t(len), family: chosen.pointee.ai_family)
        lastKnownCache.withLock { cache in
            if cache.count > 64 { cache.removeAll(keepingCapacity: true) }
            cache[cacheKey] = resolved
        }
        return resolved
    }

    /// Synthesizes an IPv6 NAT64 address for an IPv4 target using the carrier's RFC 7050
    /// `ipv4only.arpa` /96 prefix when discoverable, falling back to RFC 6052 `64:ff9b::/96`.
    static func synthesizeNAT64(ipv4: in_addr, port: UInt16) -> ResolvedAddress {
        var sin6 = sockaddr_in6()
        sin6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        sin6.sin6_family = sa_family_t(AF_INET6)
        sin6.sin6_port = port.bigEndian

        // Default RFC 6052 Well-Known Prefix 64:ff9b::/96
        var prefix = [UInt8](repeating: 0, count: 16)
        prefix[0] = 0x00; prefix[1] = 0x64; prefix[2] = 0xFF; prefix[3] = 0x9B

        // Probe RFC 7050 ipv4only.arpa (192.0.0.170 / 192.0.0.171) for non-standard carrier PREF64.
        var hints = addrinfo()
        hints.ai_family = AF_INET6
        hints.ai_socktype = SOCK_DGRAM
        var res: UnsafeMutablePointer<addrinfo>?
        if getaddrinfo("ipv4only.arpa", nil, &hints, &res) == 0, let first = res {
            defer { freeaddrinfo(res) }
            if let sa = first.pointee.ai_addr {
                sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { p6 in
                    var raw6 = p6.pointee.sin6_addr
                    let b = withUnsafeBytes(of: &raw6) { Array($0) }
                    if b.count == 16 && b[12] == 192 && b[13] == 0 && b[14] == 0 && (b[15] == 170 || b[15] == 171) {
                        for i in 0..<12 { prefix[i] = b[i] }
                    }
                }
            }
        }

        let ipBytes = withUnsafeBytes(of: ipv4.s_addr) { Array($0) }
        if ipBytes.count == 4 {
            prefix[12] = ipBytes[0]
            prefix[13] = ipBytes[1]
            prefix[14] = ipBytes[2]
            prefix[15] = ipBytes[3]
        }
        withUnsafeMutableBytes(of: &sin6.sin6_addr) { dst in
            for i in 0..<16 { dst[i] = prefix[i] }
        }
        var storage = sockaddr_storage()
        memcpy(&storage, &sin6, MemoryLayout<sockaddr_in6>.size)
        return ResolvedAddress(storage: storage, length: socklen_t(MemoryLayout<sockaddr_in6>.size), family: AF_INET6)
    }

    func withPort(_ newPort: UInt16) -> ResolvedAddress {
        var copy = self
        withUnsafeMutablePointer(to: &copy.storage) { ptr in
            if copy.family == AF_INET {
                ptr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                    sin.pointee.sin_port = newPort.bigEndian
                }
            } else if copy.family == AF_INET6 {
                ptr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                    sin6.pointee.sin6_port = newPort.bigEndian
                }
            }
        }
        return copy
    }
}

/// Single connected non-blocking POSIX UDP socket with stepped Darwin buffer tuning,
/// GCD `DispatchSourceRead` event-driven draining, and optional `CapBack` 0-RTT flow state.
final class UDPSocketSlot: @unchecked Sendable {
    let fd: Int32
    let port: UInt16
    let addr: ResolvedAddress
    private let source: DispatchSourceRead
    private let flowShaper: (any WireShaper)?
    private let fallbackShaper: (any WireShaper)?

    private struct SlotState {
        var closed: Bool = false
        var lastCrossedWallSec: Double = CFAbsoluteTimeGetCurrent()
        var pendingHandshake: MimicClientHandshake? = nil
        var handshakeTries: Int = 0
        var heldPackets: [Data] = []
        var onSessionGone: (@Sendable () -> Void)? = nil
    }
    private let stateLock: OSAllocatedUnfairLock<SlotState>

    private static let maxHeldPackets = 64
    static let darwinIPBoundIf: Int32 = 25
    static let darwinIPv6BoundIf: Int32 = 125
    private static let darwinIPDontFrag: Int32 = 28
    private static let darwinIPv6DontFrag: Int32 = 62

    /// Optional preferred physical outbound interface index (e.g. `pdp_ip0` / `en0` on iOS)
    /// bound via `IP_BOUND_IF` / `IPV6_BOUND_IF` so POSIX UDP sockets never loop into `utun`
    /// under cellular NAT64 / IPv6-only routing tables.
    private static let outboundIfLock = OSAllocatedUnfairLock<(index: UInt32, name: String)>(initialState: (0, ""))

    static func setOutboundInterface(name: String?) {
        let trimmed = (name ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            outboundIfLock.withLock { $0 = (0, "") }
            return
        }
        let idx = trimmed.withCString { if_nametoindex($0) }
        outboundIfLock.withLock { $0 = (idx, idx > 0 ? trimmed : "") }
    }

    static func currentOutboundInterface() -> (index: UInt32, name: String) {
        outboundIfLock.withLock { $0 }
    }

    /// Inspects active global/CGNAT IPv4 and non-link-local IPv6 addresses on an interface index.
    static func interfaceAddressFamilies(index: UInt32) -> (hasV4: Bool, hasV6: Bool) {
        guard index > 0 else { return (false, false) }
        var nameBuf = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
        guard if_indextoname(index, &nameBuf) != nil else { return (false, false) }
        let targetName = String(cString: nameBuf)

        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return (false, false) }
        defer { freeifaddrs(first) }

        var hasV4 = false
        var hasV6 = false
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let node = cur {
            if let cname = node.pointee.ifa_name,
               String(cString: cname) == targetName,
               (Int32(node.pointee.ifa_flags) & IFF_UP) != 0,
               let sa = node.pointee.ifa_addr {
                let fam = Int32(sa.pointee.sa_family)
                if fam == AF_INET {
                    hasV4 = true
                } else if fam == AF_INET6 {
                    let isLinkLocal = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 -> Bool in
                        var a6 = sin6.pointee.sin6_addr
                        return withUnsafeBytes(of: &a6) { b in
                            b.count >= 2 && b[0] == 0xFE && (b[1] & 0xC0) == 0x80
                        }
                    }
                    if !isLinkLocal {
                        hasV6 = true
                    }
                }
            }
            cur = node.pointee.ifa_next
        }
        return (hasV4, hasV6)
    }

    /// Sends one UDP datagram; if the link returns `EMSGSIZE` (e.g., low-MTU cellular / CLAT),
    /// clears `IP_DONTFRAG` / `IPV6_DONTFRAG` and immediately retries once.
    @discardableResult
    static func sendWithDFRecovery(fd: Int32, family: Int32, data: Data) -> Int {
        var rc = data.withUnsafeBytes { raw in
            Darwin.send(fd, raw.baseAddress, raw.count, 0)
        }
        if rc < 0 && errno == EMSGSIZE {
            clearDontFragment(fd: fd, family: family)
            rc = data.withUnsafeBytes { raw in
                Darwin.send(fd, raw.baseAddress, raw.count, 0)
            }
        }
        return rc
    }

    /// Sets IP Don't-Fragment (`IP_DONTFRAG` / `IPV6_DONTFRAG`) on a UDP socket (`v313.05`).
    static func setDontFragment(fd: Int32, family: Int32) {
        var one: Int32 = 1
        if family == AF_INET {
            _ = setsockopt(fd, IPPROTO_IP, darwinIPDontFrag, &one, socklen_t(MemoryLayout<Int32>.size))
        } else if family == AF_INET6 {
            _ = setsockopt(fd, IPPROTO_IPV6, darwinIPv6DontFrag, &one, socklen_t(MemoryLayout<Int32>.size))
        }
    }

    /// Clears IP Don't-Fragment on a UDP socket (fallback if a low-MTU cellular/CLAT link returns `EMSGSIZE`).
    static func clearDontFragment(fd: Int32, family: Int32) {
        var zero: Int32 = 0
        if family == AF_INET {
            _ = setsockopt(fd, IPPROTO_IP, darwinIPDontFrag, &zero, socklen_t(MemoryLayout<Int32>.size))
        } else if family == AF_INET6 {
            _ = setsockopt(fd, IPPROTO_IPV6, darwinIPv6DontFrag, &zero, socklen_t(MemoryLayout<Int32>.size))
        }
    }

    @discardableResult
    private static func bindToInterface(fd: Int32, family: Int32, ifIndex: UInt32) -> Bool {
        var idx = ifIndex
        if family == AF_INET {
            return setsockopt(fd, IPPROTO_IP, darwinIPBoundIf, &idx, socklen_t(MemoryLayout<UInt32>.size)) == 0
        } else if family == AF_INET6 {
            return setsockopt(fd, IPPROTO_IPV6, darwinIPv6BoundIf, &idx, socklen_t(MemoryLayout<UInt32>.size)) == 0
        }
        return false
    }

    /// Queries the local outgoing interface MTU for a connected UDP socket (`relay/mtu_other.go`, v313.05).
    /// Returns MTU >= 576, falling back to 1500 if unavailable.
    static func routeMTU(fd: Int32, family: Int32) -> Int {
        var local = sockaddr_storage()
        var localLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
        guard withUnsafeMutablePointer(to: &local, { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getsockname(fd, sa, &localLen) == 0
            }
        }) else {
            return 1500
        }

        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let head = ifap else {
            return 1500
        }
        defer { freeifaddrs(head) }

        var matchedName: String? = nil
        var cur: UnsafeMutablePointer<ifaddrs>? = head
        while let node = cur {
            if let sa = node.pointee.ifa_addr, Int32(sa.pointee.sa_family) == family {
                if family == AF_INET {
                    let a = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr }
                    let b = withUnsafePointer(to: &local) {
                        $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr }
                    }
                    if a == b, let namePtr = node.pointee.ifa_name {
                        matchedName = String(cString: namePtr)
                        break
                    }
                } else if family == AF_INET6 {
                    let match = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 -> Bool in
                        var a6 = sin6.pointee.sin6_addr
                        return withUnsafePointer(to: &local) { lptr in
                            lptr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { l6 in
                                var b6 = l6.pointee.sin6_addr
                                return memcmp(&a6, &b6, MemoryLayout<in6_addr>.size) == 0
                            }
                        }
                    }
                    if match, let namePtr = node.pointee.ifa_name {
                        matchedName = String(cString: namePtr)
                        break
                    }
                }
            }
            cur = node.pointee.ifa_next
        }
        guard let ifName = matchedName else { return 1500 }

        var ifr = ifreq()
        withUnsafeMutablePointer(to: &ifr.ifr_name) { namePtr in
            namePtr.withMemoryRebound(to: CChar.self, capacity: Int(IFNAMSIZ)) { dst in
                _ = strlcpy(dst, ifName, Int(IFNAMSIZ))
            }
        }
        let ioctlFD = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard ioctlFD >= 0 else { return 1500 }
        defer { Darwin.close(ioctlFD) }
        // Darwin SIOCGIFMTU = _IOWR('i', 51, struct ifreq) = 0xC0206933
        let siocgifmtu: UInt = 0xC020_6933
        if Darwin.ioctl(ioctlFD, siocgifmtu, &ifr) == 0 {
            let mtu = Int(ifr.ifr_ifru.ifru_mtu)
            if mtu >= 576 {
                return mtu
            }
        }
        return 1500
    }

    static func longestWire(mtu: Int, family: Int32) -> Int {
        let ipUdpHdr = (family == AF_INET6) ? 48 : 28
        return max(PathReach.reachMin, mtu - ipUdpHdr)
    }

    static func dialRaw(to addr: ResolvedAddress, setDF: Bool = true) throws -> Int32 {
        let fd = Darwin.socket(addr.family, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            throw TsubasaEngineError.socketFailed("socket(): errno=\(errno)")
        }
        var nosigpipe: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosigpipe, socklen_t(MemoryLayout<Int32>.size))
        if setDF {
            setDontFragment(fd: fd, family: addr.family)
        }

        #if os(iOS)
        let bufLadder = [2 << 20, 1 << 20, 512 << 10]
        #else
        let bufLadder = [4 << 20, 2 << 20, 1 << 20, 512 << 10]
        #endif
        for sz in bufLadder {
            var val = Int32(sz)
            if setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &val, socklen_t(MemoryLayout<Int32>.size)) == 0 {
                break
            }
        }
        for sz in bufLadder {
            var val = Int32(sz)
            if setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &val, socklen_t(MemoryLayout<Int32>.size)) == 0 {
                break
            }
        }

        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }

        // Bind to active physical interface (e.g. pdp_ip0 / en0 on iOS) when known so POSIX UDP
        // bypasses utun even under carrier IPv6-only NAT64; gracefully fall back to unbound if
        // connect() fails due to a transient interface/address-family mismatch during handoff.
        let boundIf = currentOutboundInterface().index
        let didBind = boundIf > 0 && bindToInterface(fd: fd, family: addr.family, ifIndex: boundIf)

        var storage = addr.storage
        var rc = withUnsafePointer(to: &storage) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, addr.length)
            }
        }
        if rc != 0 && didBind {
            _ = bindToInterface(fd: fd, family: addr.family, ifIndex: 0)
            rc = withUnsafePointer(to: &storage) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.connect(fd, sa, addr.length)
                }
            }
        }
        guard rc == 0 else {
            let e = errno
            Darwin.close(fd)
            throw TsubasaEngineError.socketFailed("connect(): errno=\(e)")
        }
        return fd
    }

    init(
        fd: Int32,
        port: UInt16,
        addr: ResolvedAddress,
        queue: DispatchQueue,
        shaper: (any WireShaper)?,
        fallbackShaper: (any WireShaper)? = nil,
        pendingHandshake: MimicClientHandshake? = nil,
        onSessionGone: (@Sendable () -> Void)? = nil,
        onDatagramBatch: @escaping @Sendable ([Data]) -> Void
    ) {
        self.fd = fd
        self.port = port
        self.addr = addr
        self.flowShaper = shaper
        self.fallbackShaper = fallbackShaper
        self.stateLock = OSAllocatedUnfairLock(initialState: SlotState(
            closed: false,
            lastCrossedWallSec: CFAbsoluteTimeGetCurrent(),
            pendingHandshake: pendingHandshake,
            handshakeTries: 0,
            heldPackets: [],
            onSessionGone: onSessionGone
        ))
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        self.source = src

        final class RecvBufBox: @unchecked Sendable {
            var bytes = [UInt8](repeating: 0, count: 4096)
        }
        let recvBox = RecvBufBox()
        src.setEventHandler { [weak self] in
            guard let self else { return }
            autoreleasepool {
                var batch: [Data] = []
                batch.reserveCapacity(128)
                for _ in 0..<256 {
                    if self.stateLock.withLock({ $0.closed }) { break }
                    // MSG_TRUNC (0x10 Darwin): oversized datagrams
                    // are dropped whole, never delivered truncated.
                    let n = recvBox.bytes.withUnsafeMutableBytes { raw in
                        Darwin.recv(self.fd, raw.baseAddress, raw.count, 0x10)
                    }
                    if n > recvBox.bytes.count {
                        continue
                    }
                    if n <= 0 {
                        if n < 0 && errno == EMSGSIZE {
                            continue
                        }
                        break
                    }
                    let rawPkt = Data(bytes: recvBox.bytes, count: n)
                    if self.handlePendingHandshakeInbound(rawPkt) {
                        continue
                    }
                    if let inner = self.unwrapInbound(rawPkt) {
                        batch.append(inner)
                    }
                }
                if !batch.isEmpty {
                    let wallNow = CFAbsoluteTimeGetCurrent()
                    self.stateLock.withLock { $0.lastCrossedWallSec = wallNow }
                    onDatagramBatch(batch)
                }
            }
        }
        src.setCancelHandler {
            Darwin.close(fd)
        }
        src.resume()

        if pendingHandshake != nil {
            scheduleHandshakeResend(on: queue)
        }
    }

    private func unwrapInbound(_ rawPkt: Data) -> Data? {
        if let shp = flowShaper {
            if let inner = try? shp.unwrap(rawPkt) {
                return inner
            }
            if let fb = fallbackShaper, let inner = try? fb.unwrap(rawPkt) {
                return inner
            }
            return nil
        }
        return rawPkt
    }

    /// Offers an inbound packet to an active returning `CapBack` handshake (`lookFlow.hear`).
    /// Returns `true` if the packet was a QUIC long-header handshake packet consumed by the handshake.
    private func handlePendingHandshakeInbound(_ rawPkt: Data) -> Bool {
        guard !rawPkt.isEmpty, (rawPkt[rawPkt.startIndex] & 0x80) != 0 else { return false }
        let outcome: (secondFlight: [Data], held: [Data], goneCallback: (@Sendable () -> Void)?, consumed: Bool) = stateLock.withLock { st in
            guard !st.closed, let hs = st.pendingHandshake else {
                return ([], [], nil, false)
            }
            do {
                guard let _ = try hs.receive(rawPkt) else {
                    return ([], [], nil, true)
                }
                st.lastCrossedWallSec = CFAbsoluteTimeGetCurrent()
                let second = (try? hs.secondFlight()) ?? []
                let gone = hs.isGone
                let cb = gone ? st.onSessionGone : nil
                let held = st.heldPackets
                st.heldPackets.removeAll()
                st.pendingHandshake = nil
                st.onSessionGone = nil
                return (second, held, cb, true)
            } catch {
                let second = (try? hs.secondFlight()) ?? []
                let cb = st.onSessionGone
                let held = st.heldPackets
                st.heldPackets.removeAll()
                st.pendingHandshake = nil
                st.onSessionGone = nil
                return (second, held, cb, true)
            }
        }
        for d in outcome.secondFlight {
            _ = sendRawDatagram(d)
        }
        for pkt in outcome.held {
            _ = sendNormal(pkt)
        }
        if let goneCb = outcome.goneCallback {
            goneCb()
        }
        return outcome.consumed
    }

    private func scheduleHandshakeResend(on queue: DispatchQueue) {
        let tries = stateLock.withLock { $0.handshakeTries }
        let delayMs = 300 << min(tries, 3)
        queue.asyncAfter(deadline: .now() + .milliseconds(delayMs)) { [weak self] in
            guard let self else { return }
            let action: (resendFlight: [Data], flushHeld: [Data], scheduleMore: Bool) = self.stateLock.withLock { st in
                guard !st.closed, let hs = st.pendingHandshake else {
                    return ([], [], false)
                }
                st.handshakeTries += 1
                if st.handshakeTries > 3 {
                    let held = st.heldPackets
                    st.heldPackets.removeAll()
                    st.pendingHandshake = nil
                    return ([], held, false)
                }
                let flight = (try? hs.resend()) ?? []
                return (flight, [], true)
            }
            for d in action.resendFlight {
                _ = self.sendRawDatagram(d)
            }
            for pkt in action.flushHeld {
                _ = self.sendNormal(pkt)
            }
            if action.scheduleMore {
                self.scheduleHandshakeResend(on: queue)
            }
        }
    }

    var isWaitingHandshake: Bool {
        stateLock.withLock { !$0.closed && $0.pendingHandshake != nil }
    }

    func isFlowOver(flowOverSeconds: Double) -> Bool {
        let now = CFAbsoluteTimeGetCurrent()
        return stateLock.withLock { st in
            let silent = now - st.lastCrossedWallSec
            return silent < -1.0 || silent >= flowOverSeconds
        }
    }

    func forceRetireFlow() {
        stateLock.withLock { $0.lastCrossedWallSec = 0 }
    }

    @discardableResult
    func sendRawDatagram(_ raw: Data) -> Bool {
        // Hold the lock across the syscall so close() cannot
        // cancel/close the fd mid-send and have it reused (T7).
        let sent: Int = stateLock.withLock { st in
            guard !st.closed else { return -1 }
            return Self.sendWithDFRecovery(fd: fd, family: addr.family, data: raw)
        }
        // Audit P0-14: EAGAIN/ENOBUFS/EMSGSIZE mean the datagram
        // never entered the kernel send queue. Reporting success
        // booked it as in-flight upstream and delayed recovery to
        // PTO; report the local loss honestly.
        return sent >= 0
    }

    @discardableResult
    private func sendNormal(_ sealed: Data) -> Bool {
        let wire = flowShaper?.wrap(sealed) ?? sealed
        return sendRawDatagram(wire)
    }

    @discardableResult
    func send(_ sealed: Data, markCrossed: Bool = true) -> Bool {
        enum Mode {
            case closed
            case normal
            case early(MimicClientHandshake, MimicDataShaper)
            case buffered(accepted: Bool)
        }
        let mode: Mode = stateLock.withLock { st in
            guard !st.closed else { return .closed }
            if markCrossed {
                st.lastCrossedWallSec = CFAbsoluteTimeGetCurrent()
            }
            if let hs = st.pendingHandshake, let ds = flowShaper as? MimicDataShaper {
                if sealed.count + ds.overhead + MimicDataShaper.earlyOverhead <= MimicConstants.defaultDatagramSize {
                    return .early(hs, ds)
                }
                if st.heldPackets.count < Self.maxHeldPackets {
                    st.heldPackets.append(sealed)
                    return .buffered(accepted: true)
                }
                // Held queue full: packet dropped, say so.
                return .buffered(accepted: false)
            }
            return .normal
        }
        switch mode {
        case .closed:
            return false
        case .buffered(let accepted):
            return accepted
        case .early(let hs, let ds):
            return sendRawDatagram(hs.early(shaper: ds, packet: sealed))
        case .normal:
            return sendNormal(sealed)
        }
    }

    /// Sends a batch of sealed packets on this slot with a single lock acquisition & timestamp update
    /// instead of locking `stateLock` 3x per packet (eliminates up to 192 locks per 64-packet burst).
    @discardableResult
    func sendBatch(_ sealedBatch: [Data], markCrossed: Bool = true) -> Bool {
        guard !sealedBatch.isEmpty else { return true }
        let wallNow = markCrossed ? CFAbsoluteTimeGetCurrent() : 0
        let fastNormal: Bool = stateLock.withLock { st in
            guard !st.closed else { return false }
            if markCrossed {
                st.lastCrossedWallSec = wallNow
            }
            return st.pendingHandshake == nil
        }
        guard fastNormal else {
            var allOK = true
            for sealed in sealedBatch {
                if !send(sealed, markCrossed: markCrossed) { allOK = false }
            }
            return allOK
        }
        let shaper = flowShaper
        let sockFD = fd
        let fam = addr.family
        return stateLock.withLock { st -> Bool in
            guard !st.closed else { return false }
            var allOK = true
            for sealed in sealedBatch {
                let wire = shaper?.wrap(sealed) ?? sealed
                let sent = Self.sendWithDFRecovery(fd: sockFD, family: fam, data: wire)
                if sent < 0 {
                    allOK = false
                }
            }
            return allOK
        }
    }

    func close() {
        let alreadyClosed = stateLock.withLock { st -> Bool in
            if st.closed { return true }
            st.closed = true
            st.pendingHandshake = nil
            st.heldPackets.removeAll()
            st.onSessionGone = nil
            return false
        }
        if !alreadyClosed {
            source.cancel()
        }
    }
}

/// Multi-path UDP wire with `Cap312` short-header/shaper upgrade, `CapBack` QUIC browser-lifecycle
/// 0-RTT flow resume (`29s` flow retirement, `0xD0` early data, per-flow CID, `fieldHere` check),
/// `also=` extra server addresses, `CapPQ` two-step upgrade, and zero-drop make-before-break port hopping.
final class UDPMultiPath: @unchecked Sendable {
    public static let defaultFlowSaysSeconds: Double = 27.0
    public static let defaultFlowOverSeconds: Double = 29.0
    /// 4-port non-look UDP handshake racing constants (`relay/askports.go`, v313.05).
    public static let asksFrom = 4
    public static let asksMost = 8
    public static let askGapMs = 4

    private let baseAddr: ResolvedAddress
    private let basePort: UInt16
    /// Explicit `ports=` list (v314.03); empty = endpoint port / port-hop as before.
    private let serverPorts: [UInt16]
    private let serverKey: String
    /// Flow-cut learning key (`"<host> udp"`, upstream `Sites` kind).
    private let flowKind: String
    private let helloParam: String
    private let slotAddrs: [ResolvedAddress]
    private let psk: Data
    private let sessionID: UInt32
    private let cap312: Bool
    private let capBack: Bool
    private let peerTwoKeys: Bool
    private let peerElsewhere: Bool
    private let peerKnock: Bool
    private weak var link: TsubasaLink?
    private let flowOverSeconds: Double
    private let look: String
    private let lookName: String
    private let hopRange: (lo: UInt16, hi: UInt16)?
    private let hopIntervalSeconds: Double
    private let shaper: (any WireShaper)?
    private let ioQueue: DispatchQueue
    private let hopQueue = DispatchQueue(label: "com.theslugger.yamabiko.udp.hop", qos: .utility)
    private let onDatagramBatch: @Sendable ([Data]) -> Void
    private let onSessionGone: (@Sendable () -> Void)?
    private let onPathBackKeepalive: (@Sendable (UInt8) -> Data?)?
    private let logger: RingLogger

    private struct State {
        var slots: [UDPSocketSlot]
        var slotSites: [String] = []
        var slotBegunAt: [Date] = []
        var renewAttempt: Int = 0
        /// Upstream `v314.03`: look flow-open storm limiter (<= 12 openings/sec across all paths).
        var recentFlowOpens: [ContinuousClock.Instant] = []
        var draining: [UDPSocketSlot] = []
        var closed: Bool = false
        var idle: Bool = false
        var sleeping: Bool = false
        var lastHopAt: ContinuousClock.Instant = .now
        var hopTimer: DispatchSourceTimer?
        var nextHopPath: Int = 0
        /// Last fast re-hop per path (dead-path revival, throttled).
        var lastFastHopAt: [Int: ContinuousClock.Instant] = [:]
        /// Sole-alive path whose routine hop must defer while busy:
        /// hopping it mid-burst (2026-12-31 speedtest, path 1 dead,
        /// path 0 hopped at 15:54:54) collapses the only data path.
        var hopDeferredPath: Int?
        var hopDeferredBusy: Bool = false
    }
    private let stateLock: OSAllocatedUnfairLock<State>

    /// Returns whether `shaper` is compatible with `Cap312` `ShortHeader` + `obfs.Short` / `DataShaper.Short()`.
    /// Legacy `obfs=quic` / `obfs=dtls` (without `look`) MUST withhold `Cap312` so `v312.25` servers use legacy `obfs`.
    static func supportsCap312(shaper: (any WireShaper)?, look: String) -> Bool {
        if !look.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return true
        }
        if let obfs = shaper as? Obfuscator {
            return obfs.supportsCap312
        }
        return true
    }

    /// Upgrades `shaper` to its `Cap312` short-header variant when `session` negotiated `Cap312`.
    static func upgradeShaper(_ shaper: (any WireShaper)?, for session: TsubasaSession) -> (any WireShaper)? {
        guard session.hasCapability(TsubasaCrypto.cap312) else { return shaper }
        if let ds = shaper as? MimicDataShaper {
            return ds.short()
        }
        if let obfs = shaper as? Obfuscator, obfs.supportsCap312 {
            return obfs.short()
        }
        return shaper
    }

    /// Performs the path-0 handshake (either `-look quic` Chrome 159 1-RTT hybrid ML-KEM-768
    /// OR 1-RTT `InPieces` ML-KEM-768 + 4-port racing with clean 2-RTT `<=312.25` fallback),
    /// upgrades `shaper` to `.short()` if `Cap312` negotiated, applies `routeMTU` (`fits`),
    /// and opens paths `1..N` (promoting runner-up raced sockets and `also=` endpoints).
    static func dialAndHandshake(
        endpoint: ServerEndpoint,
        extraEndpoints: [ServerEndpoint] = [],
        serverPorts: [UInt16] = [],
        psk: Data,
        paths: Int,
        shaper: (any WireShaper)?,
        look: String = "",
        lookName: String = "",
        hello: String = "",
        fecEnabled: Bool = false,
        pqEnabled: Bool = true,
        allowCapBack: Bool = true,
        flowOverSeconds: Double = UDPMultiPath.defaultFlowOverSeconds,
        hopRange: (lo: UInt16, hi: UInt16)?,
        hopIntervalSeconds: Double,
        timeoutSeconds: Double,
        isCancelled: @Sendable () -> Bool,
        ioQueue: DispatchQueue,
        logger: RingLogger,
        makeLink: (TsubasaSession, Int, Int) throws -> TsubasaLink,
        onSessionGone: (@Sendable () -> Void)? = nil,
        onPathBackKeepalive: (@Sendable (UInt8) -> Data?)? = nil,
        onDatagramBatch: @escaping @Sendable ([Data]) -> Void
    ) throws -> (link: TsubasaLink, wire: UDPMultiPath, rttMs: Int) {
        // Endpoint/port list ceilings (T8).
        let extraEndpoints = Array(extraEndpoints.prefix(8))
        var seenPorts = Set<UInt16>()
        let serverPorts = Array(serverPorts.filter { $0 != 0 && seenPorts.insert($0).inserted }.prefix(64))
        let paths = min(max(paths, 1), TsubasaCrypto.maxPaths)
        let timeoutSeconds = SafeNumeric.seconds(timeoutSeconds, cap: 60)
        let baseAddr = try ResolvedAddress.resolve(host: endpoint.host, port: endpoint.port)
        var extraAddrs: [(addr: ResolvedAddress, port: UInt16)] = []
        for ep in extraEndpoints {
            if let resolved = try? ResolvedAddress.resolve(host: ep.host, port: ep.port) {
                extraAddrs.append((resolved, ep.port))
            }
        }
        let serverKey = "\(endpoint.host):\(endpoint.port)"
        let flowKind = "\(endpoint.host) udp"
        // Upstream v314.03 (`relay/dialports.go:goesTo`): explicit `ports=` restricts
        // UDP dialing exclusively to those ports, disabling the random port-hop range.
        let effectiveHopRange: (lo: UInt16, hi: UInt16)? = serverPorts.isEmpty ? hopRange : nil
        let initialPort = serverPorts.first ?? endpoint.port
        let lookLower = look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let rawLookName = lookName.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveLookName = lookLower == "quic"
            ? SiteChooser.shared.primarySite(given: rawLookName, psk: psk, server: serverKey, kind: flowKind, port: initialPort)
            : (rawLookName.isEmpty ? endpoint.host : rawLookName)

        let session: TsubasaSession
        let firstFD: Int32
        let firstPort: UInt16
        let rttMs: Int
        var promotedFDs: [(fd: Int32, port: UInt16, base: ResolvedAddress)] = []
        var finishedOneRTTNonLook = false

        if lookLower == "quic" {
            (session, firstFD, firstPort, rttMs) = try performMimicHandshake(
                baseAddr: baseAddr,
                basePort: initialPort,
                serverPorts: serverPorts,
                serverKey: serverKey,
                flowKind: flowKind,
                helloParam: hello,
                fecEnabled: fecEnabled,
                psk: psk,
                serverName: effectiveLookName,
                allowCapBack: allowCapBack,
                hopRange: effectiveHopRange,
                timeoutSeconds: timeoutSeconds,
                isCancelled: isCancelled
            )
            // v313.05: set IPv6 DF after look handshake completes.
            if baseAddr.family == AF_INET6 {
                UDPSocketSlot.setDontFragment(fd: firstFD, family: AF_INET6)
            }
        } else {
            let hs = try performHandshake(
                baseAddr: baseAddr,
                basePort: initialPort,
                serverPorts: serverPorts,
                psk: psk,
                pqEnabled: pqEnabled,
                fecEnabled: fecEnabled,
                wantPaths: max(1, min(paths, TsubasaCrypto.maxPaths)),
                shaper: shaper,
                hopRange: effectiveHopRange,
                timeoutSeconds: timeoutSeconds,
                isCancelled: isCancelled
            )
            session = hs.session
            firstFD = hs.fd
            firstPort = hs.port
            rttMs = hs.rttMs
            promotedFDs = hs.extraFDs.map { ($0.fd, $0.port, baseAddr) }
            finishedOneRTTNonLook = hs.oneRTTPQ
        }

        let activeShaper = upgradeShaper(shaper, for: session)
        let activeOverhead = activeShaper?.overhead ?? 0
        let hasCap312 = session.hasCapability(TsubasaCrypto.cap312)
        let hasCapBack = (lookLower == "quic") && allowCapBack && session.hasCapability(TsubasaCrypto.capBack)
        let peerTwoKeys = session.peerAnnounced(TsubasaCrypto.capTwoKeys)
        let peerElsewhere = session.peerAnnounced(TsubasaCrypto.capElsewhere)
        if !session.sparePorts.isEmpty {
            SiteChooser.shared.keepSparePorts(server: serverKey, ports: session.sparePorts)
        }

        let link: TsubasaLink
        do {
            link = try makeLink(session, rttMs, activeOverhead)
            // Apply local interface/route MTU (`routeMTU`, v313.05).
            let ifMTU = UDPSocketSlot.routeMTU(fd: firstFD, family: baseAddr.family)
            link.fits(UDPSocketSlot.longestWire(mtu: ifMTU, family: baseAddr.family))

            // Two-step CapPQ upgrade on path-0 ONLY when legacy <=312.25 peer fell back to phase 0.
            if link.isPQPending {
                try performPQUpgrade(
                    fd: firstFD,
                    shaper: activeShaper,
                    link: link,
                    rttMs: rttMs,
                    isCancelled: isCancelled
                )
            } else if finishedOneRTTNonLook {
                // v313.05 post-1-RTT confirmation packet (`l.Here(true)` = TypeNone | FlagWant).
                let hereWire = activeShaper?.wrap(link.here(want: true)) ?? link.here(want: true)
                _ = hereWire.withUnsafeBytes { raw in
                    Darwin.send(firstFD, raw.baseAddress, raw.count, 0)
                }
            }
        } catch {
            Darwin.close(firstFD)
            for p in promotedFDs { Darwin.close(p.fd) }
            throw error
        }

        let firstSlot = UDPSocketSlot(
            fd: firstFD,
            port: firstPort,
            addr: baseAddr.withPort(firstPort),
            queue: ioQueue,
            shaper: activeShaper,
            onDatagramBatch: onDatagramBatch
        )
        var slots: [UDPSocketSlot] = [firstSlot]
        var slotAddrs: [ResolvedAddress] = [baseAddr]

        let requestedPaths = max(paths, 1 + extraAddrs.count)
        let nPaths = max(1, min(requestedPaths, TsubasaCrypto.maxPaths))
        if nPaths > 1 {
            var extraFDs: [(fd: Int32, port: UInt16, base: ResolvedAddress, pathIdx: UInt8)] = []
            var nextPathIdx = 1

            // First place any `also=` extra server endpoints.
            for ea in extraAddrs {
                guard nextPathIdx < nPaths else { break }
                let setDF = (lookLower != "quic" || ea.addr.family != AF_INET6)
                if let fd = try? UDPSocketSlot.dialRaw(to: ea.addr.withPort(ea.port), setDF: setDF) {
                    extraFDs.append((fd, ea.port, ea.addr, UInt8(nextPathIdx)))
                    nextPathIdx += 1
                }
            }
            // Next promote runner-up winning sockets from 4-port racing (zero extra dials!).
            for p in promotedFDs {
                if nextPathIdx < nPaths {
                    extraFDs.append((p.fd, p.port, p.base, UInt8(nextPathIdx)))
                    nextPathIdx += 1
                } else {
                    Darwin.close(p.fd)
                }
            }
            // Fill any remaining requested paths. Ports are dispersed, not
            // independently random: with a hop range, path 1 anchors on the
            // base port (survives hop-range filtering, the jp-aliyun
            // blackhole shape) and the rest stratify across disjoint
            // segments of the hop range, avoiding ports already in use.
            while nextPathIdx < nPaths {
                let targetPort: UInt16
                if !serverPorts.isEmpty {
                    targetPort = serverPorts[nextPathIdx % serverPorts.count]
                } else if let range = effectiveHopRange {
                    let existing = Set([firstPort] + extraFDs.map(\.port))
                    targetPort = dispersedPort(
                        pathIndex: nextPathIdx, pathCount: nPaths,
                        basePort: endpoint.port, hopRange: range,
                        existingPorts: existing
                    )
                } else {
                    targetPort = endpoint.port
                }
                let setDF = (lookLower != "quic" || baseAddr.family != AF_INET6)
                do {
                    let fd = try UDPSocketSlot.dialRaw(to: baseAddr.withPort(targetPort), setDF: setDF)
                    extraFDs.append((fd, targetPort, baseAddr, UInt8(nextPathIdx)))
                    nextPathIdx += 1
                } catch {
                    break
                }
            }

            // Under `-look quic`, open every further path with a bounded parallel PathJoin handshake
            // so the path's 5-tuple begins with a Chrome QUIC Initial before sending short-header data.
            if lookLower == "quic" && !extraFDs.isEmpty {
                let pathTimeout = min(max(2.0 * (Double(rttMs) / 1000.0) + 0.300, 0.400), 1.500)
                let useOneKey = !peerTwoKeys && HelloCapabilityCache.shared.useLegacyOneKey(server: serverKey, helloParam: hello)
                performParallelPathJoin(
                    sockets: extraFDs.map { ($0.fd, $0.port, $0.pathIdx) },
                    psk: psk,
                    sid: session.id,
                    serverNameForPath: { pathIdx in
                        SiteChooser.shared.siteForPath(
                            given: rawLookName,
                            psk: psk,
                            server: serverKey,
                            path: pathIdx,
                            peerAnnouncedElsewhere: peerElsewhere,
                            kind: flowKind,
                            port: extraFDs.first(where: { $0.pathIdx == pathIdx })?.port ?? initialPort
                        )
                    },
                    fecEnabled: fecEnabled,
                    oneKey: useOneKey,
                    allowCapBack: allowCapBack,
                    timeoutSeconds: pathTimeout,
                    isCancelled: isCancelled
                )
                for entry in extraFDs where entry.base.family == AF_INET6 {
                    UDPSocketSlot.setDontFragment(fd: entry.fd, family: AF_INET6)
                }
            }

            for entry in extraFDs {
                slots.append(UDPSocketSlot(
                    fd: entry.fd,
                    port: entry.port,
                    addr: entry.base.withPort(entry.port),
                    queue: ioQueue,
                    shaper: activeShaper,
                    onDatagramBatch: onDatagramBatch
                ))
                slotAddrs.append(entry.base)
            }
        } else {
            for p in promotedFDs { Darwin.close(p.fd) }
        }

        let initialSites: [String] = slots.enumerated().map { idx, slot in
            guard lookLower == "quic" else { return "" }
            if idx == 0 { return effectiveLookName }
            return SiteChooser.shared.siteForPath(
                given: rawLookName,
                psk: psk,
                server: serverKey,
                path: UInt8(idx),
                peerAnnouncedElsewhere: peerElsewhere,
                kind: flowKind,
                port: slot.port
            )
        }
        let wire = UDPMultiPath(
            baseAddr: baseAddr,
            basePort: initialPort,
            serverPorts: serverPorts,
            serverKey: serverKey,
            flowKind: flowKind,
            initialSites: initialSites,
            helloParam: hello,
            slotAddrs: slotAddrs,
            psk: psk,
            sessionID: session.id,
            cap312: hasCap312,
            capBack: hasCapBack,
            peerTwoKeys: peerTwoKeys,
            peerElsewhere: peerElsewhere,
            peerKnock: session.peerAnnounced(TsubasaCrypto.capKnock),
            link: link,
            flowOverSeconds: flowOverSeconds,
            look: lookLower,
            lookName: rawLookName,
            slots: slots,
            hopRange: effectiveHopRange,
            hopIntervalSeconds: hopIntervalSeconds,
            shaper: activeShaper,
            ioQueue: ioQueue,
            logger: logger,
            onSessionGone: onSessionGone,
            onPathBackKeepalive: onPathBackKeepalive,
            onDatagramBatch: onDatagramBatch
        )
        return (link, wire, rttMs)
    }

    /// Synchronous path-0 two-step post-quantum KEM upgrade (`third_party/tsubasa/relay/pq.go`).
    static func performPQUpgrade(
        fd: Int32,
        shaper: (any WireShaper)?,
        link: TsubasaLink,
        rttMs: Int,
        isCancelled: @Sendable () -> Bool
    ) throws {
        let first = try link.pqInitiate()
        guard link.isPQPending else { return }

        func sendAll(_ pkts: [Data]) throws {
            for w in pkts {
                let wire = shaper?.wrap(w) ?? w
                let rc = UDPSocketSlot.sendWithDFRecovery(fd: fd, family: AF_INET, data: wire)
                if rc < 0 {
                    let e = errno
                    if e == EMSGSIZE {
                        UDPSocketSlot.clearDontFragment(fd: fd, family: AF_INET6)
                        let rc6 = wire.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, $0.count, 0) }
                        if rc6 >= 0 { continue }
                    }
                    if e != EAGAIN && e != EWOULDBLOCK && e != ENOBUFS && e != EMSGSIZE {
                        throw TsubasaEngineError.handshakeFailed("PQ UDP send failed (errno=\(e))")
                    }
                }
            }
        }

        try sendAll(first)
        let waitSec = TsubasaLink.pqWaitSeconds(rttSeconds: Double(rttMs) / 1000.0)
        let waitDur = Duration.milliseconds(max(60, Int((waitSec * 1000.0).rounded())))
        let end = ContinuousClock.now + .milliseconds(Int(TsubasaLink.pqTimeoutSeconds * 1000.0))
        var next = ContinuousClock.now + waitDur
        var recvBuf = [UInt8](repeating: 0, count: 4096)

        while link.isPQPending {
            if isCancelled() { throw TsubasaEngineError.cancelled }
            if let err = link.pqError() {
                throw TsubasaEngineError.handshakeFailed("post-quantum exchange: \(err.localizedDescription)")
            }
            let now: ContinuousClock.Instant = .now
            if now >= end {
                throw TsubasaEngineError.handshakeFailed("post-quantum exchange: no answer in time")
            }
            if now >= next {
                try sendAll(link.pqTick())
                next = now + waitDur
            }
            let until = min(next, end)
            let remMs = max(1, min(50, Int((durationSeconds(until - .now) * 1000.0).rounded())))
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = Darwin.poll(&pfd, 1, Int32(remMs))
            if ready < 0 {
                if errno == EINTR { continue }
                throw TsubasaEngineError.handshakeFailed("PQ poll errno=\(errno)")
            }
            if ready == 0 { continue }

            let n = recvBuf.withUnsafeMutableBytes { raw in
                Darwin.recv(fd, raw.baseAddress, raw.count, 0)
            }
            if n <= 0 { continue }
            let rawResp = Data(bytes: recvBuf, count: n)
            let inner: Data
            if let shp = shaper {
                guard let unwrapped = try? shp.unwrap(rawResp) else { continue }
                inner = unwrapped
            } else {
                inner = rawResp
            }
            if let evs = try? link.decode(inner) {
                for ev in evs {
                    if case .reply(let replies) = ev {
                        try sendAll(replies)
                    }
                }
            }
        }
    }

    /// Lightweight one-shot UDP connectivity + post-handshake survival probe for TCP/TLS -> UDP auto-recovery.
    static func probeUDPConnectivity(
        endpoint: ServerEndpoint,
        serverPorts: [UInt16] = [],
        psk: Data,
        shaper: (any WireShaper)?,
        look: String = "",
        lookName: String = "",
        hello: String = "",
        hopRange: (lo: UInt16, hi: UInt16)?,
        timeoutSeconds: Double = 3.5,
        isCancelled: @Sendable () -> Bool
    ) -> Bool {
        if isCancelled() { return false }
        let overallDeadline = ContinuousClock.now + .milliseconds(max(500, Int(timeoutSeconds * 1000)))
        guard let baseAddr = try? ResolvedAddress.resolve(host: endpoint.host, port: endpoint.port) else {
            return false
        }
        let hsTimeout = min(2.0, max(0.8, timeoutSeconds * 0.55))
        let serverKey = "\(endpoint.host):\(endpoint.port)"
        let flowKind = "\(endpoint.host) udp"
        // Upstream v314.03 (`relay/dialports.go:goesTo`): explicit `ports=` restricts
        // UDP dialing exclusively to those ports, disabling the random port-hop range.
        let effectiveHopRange: (lo: UInt16, hi: UInt16)? = serverPorts.isEmpty ? hopRange : nil
        let initialPort = serverPorts.first ?? endpoint.port
        let lookLower = look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let rawLookName = lookName.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveLookName = lookLower == "quic"
            ? SiteChooser.shared.primarySite(given: rawLookName, psk: psk, server: serverKey, kind: flowKind, port: initialPort)
            : (rawLookName.isEmpty ? endpoint.host : rawLookName)

        let session: TsubasaSession
        let fd: Int32
        if lookLower == "quic" {
            guard let res = try? performMimicHandshake(
                baseAddr: baseAddr,
                basePort: initialPort,
                serverPorts: serverPorts,
                serverKey: serverKey,
                flowKind: flowKind,
                helloParam: hello,
                fecEnabled: false,
                psk: psk,
                serverName: effectiveLookName,
                allowCapBack: false,
                hopRange: effectiveHopRange,
                timeoutSeconds: hsTimeout,
                isCancelled: isCancelled
            ) else { return false }
            session = res.session
            fd = res.fd
        } else {
            guard let res = try? performHandshake(
                baseAddr: baseAddr,
                basePort: initialPort,
                serverPorts: serverPorts,
                psk: psk,
                pqEnabled: false,
                fecEnabled: false,
                wantPaths: 1,
                shaper: shaper,
                hopRange: effectiveHopRange,
                timeoutSeconds: hsTimeout,
                isCancelled: isCancelled
            ) else { return false }
            session = res.session
            fd = res.fd
            for extra in res.extraFDs { Darwin.close(extra.fd) }
        }
        defer { Darwin.close(fd) }
        let activeShaper = upgradeShaper(shaper, for: session)

        func sendSealed(_ plain: Data) -> Bool {
            let sealed = session.seal(path: 0, plaintext: plain)
            let wire = activeShaper?.wrap(sealed) ?? sealed
            let rc = wire.withUnsafeBytes { raw in
                Darwin.send(fd, raw.baseAddress, raw.count, 0)
            }
            if rc < 0 {
                let e = errno
                return e == EAGAIN || e == EWOULDBLOCK || e == ENOBUFS
            }
            return true
        }

        let kaPlain = FrameCodec.buildKeepalive(padTo: 1)
        for _ in 0..<4 {
            if isCancelled() || ContinuousClock.now >= overallDeadline { return false }
            if !sendSealed(kaPlain) { return false }
            Thread.sleep(forTimeInterval: 0.025)
        }

        guard let probeReqPlain = try? FrameCodec.buildProbeReq(gen: 0, specs: [ProbeSpec(size: 64, count: 2)]) else {
            return false
        }

        let retryOffsetsMs = [0, 500, 1000]
        let probeStart: ContinuousClock.Instant = .now
        var nextSendIdx = 0
        var recvBuf = [UInt8](repeating: 0, count: 2048)

        while ContinuousClock.now < overallDeadline {
            if isCancelled() { return false }
            let now: ContinuousClock.Instant = .now
            while nextSendIdx < retryOffsetsMs.count {
                let dueAt = probeStart + .milliseconds(retryOffsetsMs[nextSendIdx])
                if now >= dueAt {
                    if !sendSealed(probeReqPlain) { return false }
                    nextSendIdx += 1
                } else {
                    break
                }
            }

            var waitUntil = overallDeadline
            if nextSendIdx < retryOffsetsMs.count {
                waitUntil = min(waitUntil, probeStart + .milliseconds(retryOffsetsMs[nextSendIdx]))
            }
            let remMs = max(1, min(50, Int(durationSeconds(waitUntil - .now) * 1000)))
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = Darwin.poll(&pfd, 1, Int32(remMs))
            if ready < 0 {
                if errno == EINTR { continue }
                return false
            }
            if ready == 0 { continue }

            let n = recvBuf.withUnsafeMutableBytes { raw in
                Darwin.recv(fd, raw.baseAddress, raw.count, 0)
            }
            if n <= 0 { continue }

            let rawResp = Data(bytes: recvBuf, count: n)
            let inner: Data
            if let shp = activeShaper {
                guard let unwrapped = try? shp.unwrap(rawResp) else { continue }
                inner = unwrapped
            } else {
                inner = rawResp
            }
            guard let (plain, _) = try? session.openPacket(inner),
                  let (body, _, _) = try? FrameCodec.splitFields(plain),
                  let parsed = try? FrameCodec.parse(body) else {
                continue
            }
            if parsed.type == .probe {
                return true
            }
        }
        return false
    }

    // MARK: - Chrome 159 QUIC 1-RTT Hybrid Mimic Handshake (PR #45 + CapTwoKeys)

    private static func performMimicHandshake(
        baseAddr: ResolvedAddress,
        basePort: UInt16,
        serverPorts: [UInt16] = [],
        serverKey: String,
        flowKind: String? = nil,
        helloParam: String,
        fecEnabled: Bool,
        psk: Data,
        serverName: String,
        allowCapBack: Bool,
        hopRange: (lo: UInt16, hi: UInt16)?,
        timeoutSeconds: Double,
        isCancelled: @Sendable () -> Bool
    ) throws -> (session: TsubasaSession, fd: Int32, port: UInt16, rttMs: Int) {
        let firstPort = serverPorts.first ?? (hopRange.map { randomPort(lo: $0.lo, hi: $0.hi) } ?? basePort)
        // IPv6 DF is deferred until after look handshake (v313.05 §4.3).
        let firstFD = try UDPSocketSlot.dialRaw(to: baseAddr.withPort(firstPort), setDF: baseAddr.family != AF_INET6)
        var mimicCaps = allowCapBack
            ? TsubasaCrypto.allCapabilities
            : (TsubasaCrypto.allCapabilities & ~TsubasaCrypto.capBack)
        if fecEnabled {
            mimicCaps |= TsubasaCrypto.capAlong
        }
        let initialOneKey = HelloCapabilityCache.shared.useLegacyOneKey(server: serverKey, helloParam: helloParam)

        let (firstHS, firstFlight) = try MimicClientHandshake.start(
            psk: psk,
            serverName: serverName,
            caps: mimicCaps,
            oneKey: initialOneKey
        )
        struct SockAttempt {
            let fd: Int32
            let port: UInt16
            let siteName: String
            let hs: MimicClientHandshake
            var lastSentAt: ContinuousClock.Instant
        }
        SiteChooser.shared.noteHelloWent(to: serverKey, name: serverName)
        var sockets: [SockAttempt] = [SockAttempt(fd: firstFD, port: firstPort, siteName: serverName, hs: firstHS, lastSentAt: .now)]
        var handedOff = false
        defer {
            if !handedOff {
                for s in sockets { Darwin.close(s.fd) }
            }
        }

        func sendRaw(_ fd: Int32, _ datagrams: [Data]) throws {
            for d in datagrams {
                let rc = UDPSocketSlot.sendWithDFRecovery(fd: fd, family: baseAddr.family, data: d)
                if rc < 0 {
                    let e = errno
                    if e != EAGAIN && e != EWOULDBLOCK && e != ENOBUFS && e != EMSGSIZE {
                        throw TsubasaEngineError.handshakeFailed("mimic UDP send failed (errno=\(e))")
                    }
                }
            }
        }

        let deadline = ContinuousClock.now + .milliseconds(Int(timeoutSeconds * 1000))
        let retryScheduleMs = [300, 600, 1200, 2400]
        var attemptIdx = 0
        var activeSockIdx = 0
        var recvBuf = [UInt8](repeating: 0, count: 4096)

        while ContinuousClock.now < deadline {
            if isCancelled() { throw TsubasaEngineError.cancelled }

            let flightToSend: [Data]
            if attemptIdx == 0 {
                flightToSend = firstFlight
            } else if serverPorts.count > 1 && attemptIdx < serverPorts.count {
                // Upstream v314.03 (`relay/dialports.go`): fail over across configured
                // `ports=` on the 0.3s/0.6s/1.2s retry cadence, re-choosing the cover
                // site for the new `(site, port)` pair.
                let nextPort = serverPorts[attemptIdx]
                let altSite = SiteChooser.shared.primarySite(
                    given: serverName,
                    psk: psk,
                    server: serverKey,
                    unanswered: attemptIdx,
                    kind: flowKind,
                    port: nextPort
                )
                if let freshFD = try? UDPSocketSlot.dialRaw(to: baseAddr.withPort(nextPort), setDF: baseAddr.family != AF_INET6),
                   let (freshHS, freshFlight) = try? MimicClientHandshake.start(
                       psk: psk,
                       serverName: altSite,
                       caps: mimicCaps,
                       oneKey: initialOneKey
                   ) {
                    SiteChooser.shared.noteHelloWent(to: serverKey, name: altSite)
                    sockets.append(SockAttempt(fd: freshFD, port: nextPort, siteName: altSite, hs: freshHS, lastSentAt: .now))
                    activeSockIdx = sockets.count - 1
                    flightToSend = freshFlight
                } else {
                    flightToSend = try sockets[activeSockIdx].hs.resend()
                }
            } else if attemptIdx == max(2, serverPorts.count) && !initialOneKey && helloParam.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() != "browser" {
                // If a previously CapTwoKeys server downgraded, also try oneKey=true on retry.
                HelloCapabilityCache.shared.recordUnanswered(server: serverKey)
                if let (fallbackHS, fallbackFlight) = try? MimicClientHandshake.start(
                    psk: psk,
                    serverName: serverName,
                    caps: mimicCaps,
                    oneKey: true
                ), let freshFD = try? UDPSocketSlot.dialRaw(to: baseAddr.withPort(sockets[activeSockIdx].port), setDF: baseAddr.family != AF_INET6) {
                    SiteChooser.shared.noteHelloWent(to: serverKey, name: serverName)
                    sockets.append(SockAttempt(fd: freshFD, port: sockets[activeSockIdx].port, siteName: serverName, hs: fallbackHS, lastSentAt: .now))
                    activeSockIdx = sockets.count - 1
                    flightToSend = fallbackFlight
                } else {
                    flightToSend = try sockets[activeSockIdx].hs.resend()
                }
            } else if attemptIdx == 3 {
                let curPort = sockets[activeSockIdx].port
                // With `ports=` set, never dial outside the configured list (spare ports included).
                let cachedSpares = SiteChooser.shared.sparePorts(server: serverKey)
                    .filter { $0 != curPort && (serverPorts.isEmpty || serverPorts.contains($0)) }
                let freshPort: UInt16? = {
                    if let sp = cachedSpares.first { return sp }
                    if let range = hopRange, range.hi > range.lo {
                        var p = randomPort(lo: range.lo, hi: range.hi)
                        if p == curPort { p = (curPort < range.hi) ? (curPort + 1) : range.lo }
                        return p
                    }
                    return nil
                }()
                let altSite = SiteChooser.shared.primarySite(
                    given: serverName,
                    psk: psk,
                    server: serverKey,
                    unanswered: SiteChooser.siteTries,
                    kind: flowKind,
                    port: freshPort ?? curPort
                )
                if let targetPort = freshPort,
                   let freshFD = try? UDPSocketSlot.dialRaw(to: baseAddr.withPort(targetPort), setDF: baseAddr.family != AF_INET6),
                   let (freshHS, freshFlight) = try? MimicClientHandshake.start(
                       psk: psk,
                       serverName: altSite,
                       caps: mimicCaps,
                       oneKey: initialOneKey
                   ) {
                    SiteChooser.shared.noteHelloWent(to: serverKey, name: altSite)
                    sockets.append(SockAttempt(fd: freshFD, port: targetPort, siteName: altSite, hs: freshHS, lastSentAt: .now))
                    activeSockIdx = sockets.count - 1
                    flightToSend = freshFlight
                } else {
                    flightToSend = try sockets[activeSockIdx].hs.resend()
                }
            } else {
                flightToSend = try sockets[activeSockIdx].hs.resend()
            }

            try sendRaw(sockets[activeSockIdx].fd, flightToSend)
            let sentAt: ContinuousClock.Instant = .now
            sockets[activeSockIdx].lastSentAt = sentAt

            let waitMs = retryScheduleMs[min(attemptIdx, retryScheduleMs.count - 1)]
            attemptIdx += 1
            let nextRetry = min(deadline, sentAt + .milliseconds(waitMs))

            while ContinuousClock.now < nextRetry {
                if isCancelled() { throw TsubasaEngineError.cancelled }
                let remMs = max(1, min(50, Int(durationSeconds(nextRetry - .now) * 1000)))
                var pfds = sockets.map { pollfd(fd: $0.fd, events: Int16(POLLIN), revents: 0) }
                let ready = Darwin.poll(&pfds, nfds_t(pfds.count), Int32(remMs))
                if ready < 0 {
                    if errno == EINTR { continue }
                    throw TsubasaEngineError.handshakeFailed("mimic poll errno=\(errno)")
                }
                if ready == 0 { continue }

                for idx in 0..<pfds.count {
                    let rev = pfds[idx].revents
                    if (rev & Int16(POLLIN | POLLERR | POLLHUP)) == 0 { continue }
                    let n = recvBuf.withUnsafeMutableBytes { raw in
                        Darwin.recv(sockets[idx].fd, raw.baseAddress, raw.count, 0)
                    }
                    if n <= 0 { continue }
                    let rawResp = Data(bytes: recvBuf, count: n)
                    do {
                        if let sess = try sockets[idx].hs.receive(rawResp) {
                            HelloCapabilityCache.shared.recordHandshakeSuccess(
                                server: serverKey,
                                peerAnnouncedTwoKeys: sess.peerAnnounced(TsubasaCrypto.capTwoKeys)
                            )
                            let winner = sockets[idx]
                            SiteChooser.shared.noteHelloAnswered(to: serverKey, name: winner.siteName)
                            if winner.siteName != serverName {
                                SiteChooser.shared.refuse(serverName)
                            }
                            if !sess.sparePorts.isEmpty {
                                SiteChooser.shared.keepSparePorts(server: serverKey, ports: sess.sparePorts)
                            }
                            let rttMs = max(1, Int((durationSeconds(.now - sockets[idx].lastSentAt) * 1000.0).rounded()))
                            if let second = try? sockets[idx].hs.secondFlight(), !second.isEmpty {
                                try? sendRaw(sockets[idx].fd, second)
                            }
                            for (otherIdx, other) in sockets.enumerated() where otherIdx != idx {
                                Darwin.close(other.fd)
                            }
                            handedOff = true
                            return (sess, winner.fd, winner.port, rttMs)
                        }
                    } catch let verErr as TsubasaCryptoError {
                        if case .unsupportedVersion = verErr {
                            throw verErr
                        }
                        throw TsubasaEngineError.handshakeFailed(verErr.localizedDescription)
                    } catch {
                        throw TsubasaEngineError.handshakeFailed(error.localizedDescription)
                    }
                }
            }
        }
        if !initialOneKey {
            HelloCapabilityCache.shared.recordUnanswered(server: serverKey)
        }
        throw TsubasaEngineError.handshakeTimeout
    }

    /// Runs parallel bounded `PathJoin` mimic handshakes on extra multi-path sockets.
    private static func performParallelPathJoin(
        sockets: [(fd: Int32, port: UInt16, pathIdx: UInt8)],
        psk: Data,
        sid: UInt32,
        serverNameForPath: (UInt8) -> String,
        fecEnabled: Bool = false,
        oneKey: Bool = false,
        allowCapBack: Bool = true,
        timeoutSeconds: Double,
        isCancelled: @Sendable () -> Bool
    ) {
        struct Entry {
            let fd: Int32
            let hs: MimicClientHandshake
            var done: Bool = false
        }
        var mimicCaps = allowCapBack
            ? TsubasaCrypto.allCapabilities
            : (TsubasaCrypto.allCapabilities & ~TsubasaCrypto.capBack)
        if fecEnabled {
            mimicCaps |= TsubasaCrypto.capAlong
        }
        var entries: [Entry] = []
        entries.reserveCapacity(sockets.count)
        for s in sockets {
            let pathSite = serverNameForPath(s.pathIdx)
            if let (hs, flight) = try? MimicClientHandshake.start(
                psk: psk,
                serverName: pathSite,
                caps: mimicCaps,
                pathJoin: PathJoin(sid: sid, path: s.pathIdx),
                oneKey: oneKey
            ) {
                for d in flight {
                    _ = d.withUnsafeBytes { Darwin.send(s.fd, $0.baseAddress, $0.count, 0) }
                }
                entries.append(Entry(fd: s.fd, hs: hs))
            }
        }
        guard !entries.isEmpty else { return }

        let deadline = ContinuousClock.now + .milliseconds(max(100, Int((timeoutSeconds * 1000.0).rounded())))
        var recvBuf = [UInt8](repeating: 0, count: 4096)

        while ContinuousClock.now < deadline {
            if isCancelled() { return }
            let pending = entries.indices.filter { !entries[$0].done }
            if pending.isEmpty { return }
            let remMs = max(1, min(40, Int(durationSeconds(deadline - .now) * 1000)))
            var pfds = pending.map { pollfd(fd: entries[$0].fd, events: Int16(POLLIN), revents: 0) }
            let ready = Darwin.poll(&pfds, nfds_t(pfds.count), Int32(remMs))
            if ready <= 0 { continue }
            for (pi, entryIdx) in pending.enumerated() {
                if (pfds[pi].revents & Int16(POLLIN)) == 0 { continue }
                let n = recvBuf.withUnsafeMutableBytes { Darwin.recv(entries[entryIdx].fd, $0.baseAddress, $0.count, 0) }
                if n <= 0 { continue }
                let raw = Data(bytes: recvBuf, count: n)
                if let _ = try? entries[entryIdx].hs.receive(raw) {
                    if let second = try? entries[entryIdx].hs.secondFlight() {
                        for d in second {
                            _ = d.withUnsafeBytes { Darwin.send(entries[entryIdx].fd, $0.baseAddress, $0.count, 0) }
                        }
                    }
                    entries[entryIdx].done = true
                }
            }
        }
    }

    // MARK: - 1-RTT PQ (`InPieces`) + 4-Port Racing Handshake (with clean <=312.25 2-RTT fallback)

    private static func performHandshake(
        baseAddr: ResolvedAddress,
        basePort: UInt16,
        serverPorts: [UInt16] = [],
        psk: Data,
        pqEnabled: Bool,
        fecEnabled: Bool,
        wantPaths: Int,
        shaper: (any WireShaper)?,
        hopRange: (lo: UInt16, hi: UInt16)?,
        timeoutSeconds: Double,
        isCancelled: @Sendable () -> Bool
    ) throws -> (session: TsubasaSession, fd: Int32, port: UInt16, rttMs: Int, extraFDs: [(fd: Int32, port: UInt16)], oneRTTPQ: Bool) {
        // Race up to `asksFrom = 4` ports on non-look UDP when hopping or multi-path is configured.
        // With `ports=` the race runs across the configured ports themselves (v314.03 goesTo).
        let raceCount: Int
        if serverPorts.count > 1 {
            raceCount = min(serverPorts.count, max(2, min(wantPaths, Self.asksMost)))
        } else if hopRange != nil || wantPaths > 1 {
            raceCount = min(Self.asksFrom, max(2, min(wantPaths, Self.asksMost)))
        } else {
            raceCount = 1
        }

        struct RacedSocket {
            let fd: Int32
            let port: UInt16
            var heard: Int = 0
        }
        var sockets: [RacedSocket] = []
        sockets.reserveCapacity(raceCount)
        var usedPorts: Set<UInt16> = []
        for i in 0..<raceCount {
            var p = serverPorts.isEmpty ? basePort : serverPorts[i % serverPorts.count]
            if serverPorts.isEmpty, let range = hopRange {
                p = randomPort(lo: range.lo, hi: range.hi)
                if usedPorts.contains(p) && range.hi > range.lo {
                    p = (p < range.hi) ? (p + 1) : range.lo
                }
            }
            usedPorts.insert(p)
            do {
                let fd = try UDPSocketSlot.dialRaw(to: baseAddr.withPort(p), setDF: true)
                sockets.append(RacedSocket(fd: fd, port: p, heard: 0))
            } catch {
                if i == 0 { throw error }
                break
            }
        }
        var handedOff = false
        defer {
            if !handedOff {
                for s in sockets { Darwin.close(s.fd) }
            }
        }

        // CRITICAL: Only negotiate Cap312 when obfs is off or uses plain/tls (`obfs.Short` compatible);
        // withhold Cap312 for legacy obfs=quic/dtls so v312.25 servers use legacy obfs seamlessly.
        let canCap312 = supportsCap312(shaper: shaper, look: "")
        let useInPieces = pqEnabled && canCap312
        let announcedCaps: UInt64 = (pqEnabled ? TsubasaCrypto.capPQ : 0)
            | TsubasaCrypto.capStream
            | TsubasaCrypto.capDatagram
            | TsubasaCrypto.cap310
            | (canCap312 ? TsubasaCrypto.cap312 : 0)
            | TsubasaCrypto.capTwoKeys
            | (fecEnabled ? TsubasaCrypto.capAlong : 0)
            | TsubasaCrypto.capWaits
            | TsubasaCrypto.capDatagramPacket
            | TsubasaCrypto.capAnyCut
            | TsubasaCrypto.capProbed

        func sendPieceBatch(fd: Int32, initiator: TsubasaInitiator, count: Int) throws {
            for _ in 0..<count {
                let hello = try initiator.makeHello()
                let wireHello = shaper?.wrap(hello) ?? hello
                let rc = UDPSocketSlot.sendWithDFRecovery(fd: fd, family: baseAddr.family, data: wireHello)
                if rc < 0 {
                    let e = errno
                    if e != EAGAIN && e != EWOULDBLOCK && e != ENOBUFS && e != EMSGSIZE {
                        throw TsubasaEngineError.handshakeFailed("UDP send failed (errno=\(e))")
                    }
                }
            }
        }

        let deadline = ContinuousClock.now + .milliseconds(Int(timeoutSeconds * 1000))
        let retryScheduleMs = [250, 500, 1000, 2000]
        var attemptIdx = 0
        var attempts: [(initiator: TsubasaInitiator, sentAt: ContinuousClock.Instant)] = []
        var partialAttemptIdx: Int? = nil
        var partialNextRetry: ContinuousClock.Instant? = nil
        var recvBuf = [UInt8](repeating: 0, count: 2048)

        while ContinuousClock.now < deadline {
            if isCancelled() { throw TsubasaEngineError.cancelled }

            if let pIdx = partialAttemptIdx, let pDue = partialNextRetry, ContinuousClock.now >= pDue {
                // Partial 1-RTT PQ response stall: send `n` more init pieces on best socket to elicit repair pieces.
                let bestSock = sockets.max(by: { $0.heard < $1.heard }) ?? sockets[0]
                let nPieces = max(1, attempts[pIdx].initiator.piecesCount)
                try sendPieceBatch(fd: bestSock.fd, initiator: attempts[pIdx].initiator, count: nPieces)
                let elapsedSec = max(0.060, durationSeconds(.now - attempts[pIdx].sentAt))
                let nextWaitSec = TsubasaLink.pqWaitSeconds(rttSeconds: min(elapsedSec, 1.0))
                partialNextRetry = .now + streamDurationFromSeconds(nextWaitSec)
            } else if partialAttemptIdx == nil {
                if attemptIdx == 3, sockets.count < Self.asksMost {
                    let freshPort: UInt16?
                    if let untried = serverPorts.first(where: { !usedPorts.contains($0) }) {
                        freshPort = untried
                    } else if serverPorts.isEmpty, let range = hopRange, range.hi > range.lo {
                        var p = randomPort(lo: range.lo, hi: range.hi)
                        if usedPorts.contains(p) {
                            p = (p < range.hi) ? (p + 1) : range.lo
                        }
                        freshPort = p
                    } else {
                        freshPort = nil
                    }
                    if let freshPort, let freshFD = try? UDPSocketSlot.dialRaw(to: baseAddr.withPort(freshPort), setDF: true) {
                        sockets.append(RacedSocket(fd: freshFD, port: freshPort, heard: 0))
                        usedPorts.insert(freshPort)
                    }
                }

                let initiator = try TsubasaInitiator(psk: psk, caps: announcedCaps, inPieces: useInPieces)
                let sentAt: ContinuousClock.Instant = .now
                let n = initiator.piecesCount
                if !useInPieces {
                    for sIdx in 0..<sockets.count {
                        try sendPieceBatch(fd: sockets[sIdx].fd, initiator: initiator, count: 1)
                        if sIdx + 1 < sockets.count {
                            let stagger = Int.random(in: 0..<Self.askGapMs)
                            if stagger > 0 { Thread.sleep(forTimeInterval: Double(stagger) / 1000.0) }
                        }
                    }
                } else if sockets.count == 1 {
                    let count = 2 * n + Int.random(in: 0...4)
                    try sendPieceBatch(fd: sockets[0].fd, initiator: initiator, count: count)
                } else {
                    // 4-port racing: all sockets to the same server IP share one `TsubasaInitiator`,
                    // each sending `n` distinct pieces staggered by `rand(0..<askGapMs)`.
                    for sIdx in 0..<sockets.count {
                        try sendPieceBatch(fd: sockets[sIdx].fd, initiator: initiator, count: n)
                        if sIdx + 1 < sockets.count {
                            let stagger = Int.random(in: 0..<Self.askGapMs)
                            if stagger > 0 { Thread.sleep(forTimeInterval: Double(stagger) / 1000.0) }
                        }
                    }
                }
                attempts.append((initiator, sentAt))
                if attempts.count > 16 {
                    attempts.removeFirst()
                }
                attemptIdx += 1
            }

            let waitMs = retryScheduleMs[min(max(0, attemptIdx - 1), retryScheduleMs.count - 1)]
            var nextWake = min(deadline, (attempts.last?.sentAt ?? .now) + .milliseconds(waitMs))
            if let pDue = partialNextRetry {
                nextWake = min(deadline, pDue)
            }

            while ContinuousClock.now < nextWake {
                if isCancelled() { throw TsubasaEngineError.cancelled }
                let remMs = max(1, min(50, Int(durationSeconds(nextWake - .now) * 1000)))
                var pfds = sockets.map { pollfd(fd: $0.fd, events: Int16(POLLIN), revents: 0) }
                let ready = Darwin.poll(&pfds, nfds_t(pfds.count), Int32(remMs))
                if ready < 0 {
                    if errno == EINTR { continue }
                    throw TsubasaEngineError.handshakeFailed("poll errno=\(errno)")
                }
                if ready == 0 { continue }

                for idx in 0..<pfds.count {
                    let rev = pfds[idx].revents
                    if (rev & Int16(POLLIN | POLLERR | POLLHUP)) == 0 { continue }

                    var drained = 0
                    while drained < 64 && ContinuousClock.now < deadline {
                        drained += 1
                        let n = recvBuf.withUnsafeMutableBytes { raw in
                            Darwin.recv(sockets[idx].fd, raw.baseAddress, raw.count, 0x10)
                        }
                        if n > recvBuf.count { continue }
                        if n <= 0 { break }

                        let rawResp = Data(bytes: recvBuf, count: n)
                        let resp: Data
                        if let shp = shaper {
                            guard let unwrapped = try? shp.unwrap(rawResp) else { continue }
                            resp = unwrapped
                        } else {
                            resp = rawResp
                        }

                        for aIdx in stride(from: attempts.count - 1, through: 0, by: -1) {
                            do {
                                let sess = try attempts[aIdx].initiator.finish(response: resp)
                                sockets[idx].heard += 1
                                let rttMs = max(1, Int((durationSeconds(.now - attempts[aIdx].sentAt) * 1000.0).rounded()))
                                // Rank sockets by heard desc (winner first), promote runner-ups to extra paths!
                                var ranked = sockets.enumerated().map { ($0.offset, $0.element) }
                                ranked.sort { a, b in
                                    if a.1.heard != b.1.heard { return a.1.heard > b.1.heard }
                                    if a.0 == idx { return true }
                                    if b.0 == idx { return false }
                                    return a.0 < b.0
                                }
                                let winner = ranked[0].1
                                let keepExtras = max(0, wantPaths - 1)
                                var extras: [(fd: Int32, port: UInt16)] = []
                                for (pos, item) in ranked.dropFirst().enumerated() {
                                    if pos < keepExtras {
                                        extras.append((fd: item.1.fd, port: item.1.port))
                                    } else {
                                        Darwin.close(item.1.fd)
                                    }
                                }
                                handedOff = true
                                return (sess, winner.fd, winner.port, rttMs, extras, sess.isUpgraded)
                            } catch TsubasaCryptoError.needMore {
                                sockets[idx].heard += 1
                                if partialAttemptIdx == nil {
                                    partialAttemptIdx = aIdx
                                    let rttSec = max(0.005, durationSeconds(.now - attempts[aIdx].sentAt))
                                    partialNextRetry = .now + streamDurationFromSeconds(TsubasaLink.pqWaitSeconds(rttSeconds: rttSec))
                                    nextWake = min(nextWake, partialNextRetry!)
                                }
                                break
                            } catch TsubasaCryptoError.authFailed, TsubasaCryptoError.shortPacket {
                                continue
                            } catch let verErr as TsubasaCryptoError {
                                if case .unsupportedVersion = verErr {
                                    throw verErr
                                }
                                throw TsubasaEngineError.handshakeFailed(verErr.localizedDescription)
                            } catch {
                                throw TsubasaEngineError.handshakeFailed(error.localizedDescription)
                            }
                        }
                    }
                }
            }
        }
        throw TsubasaEngineError.handshakeTimeout
    }

    private init(
        baseAddr: ResolvedAddress,
        basePort: UInt16,
        serverPorts: [UInt16] = [],
        serverKey: String,
        flowKind: String,
        initialSites: [String] = [],
        helloParam: String,
        slotAddrs: [ResolvedAddress],
        psk: Data,
        sessionID: UInt32,
        cap312: Bool,
        capBack: Bool,
        peerTwoKeys: Bool,
        peerElsewhere: Bool,
        peerKnock: Bool = false,
        link: TsubasaLink? = nil,
        flowOverSeconds: Double,
        look: String,
        lookName: String,
        slots: [UDPSocketSlot],
        hopRange: (lo: UInt16, hi: UInt16)?,
        hopIntervalSeconds: Double,
        shaper: (any WireShaper)?,
        ioQueue: DispatchQueue,
        logger: RingLogger,
        onSessionGone: (@Sendable () -> Void)?,
        onPathBackKeepalive: (@Sendable (UInt8) -> Data?)?,
        onDatagramBatch: @escaping @Sendable ([Data]) -> Void
    ) {
        self.baseAddr = baseAddr
        self.basePort = basePort
        self.serverPorts = serverPorts
        self.serverKey = serverKey
        self.flowKind = flowKind
        self.helloParam = helloParam
        self.slotAddrs = slotAddrs
        self.psk = psk
        self.sessionID = sessionID
        self.cap312 = cap312
        self.capBack = capBack
        self.peerTwoKeys = peerTwoKeys
        self.peerElsewhere = peerElsewhere
        self.peerKnock = peerKnock
        self.link = link
        self.flowOverSeconds = flowOverSeconds
        self.look = look
        self.lookName = lookName
        self.hopRange = hopRange
        self.hopIntervalSeconds = hopIntervalSeconds
        self.shaper = shaper
        self.ioQueue = ioQueue
        self.logger = logger
        self.onSessionGone = onSessionGone
        self.onPathBackKeepalive = onPathBackKeepalive
        self.onDatagramBatch = onDatagramBatch
        var sites = initialSites
        if sites.count < slots.count {
            sites += Array(repeating: "", count: slots.count - sites.count)
        }
        self.stateLock = OSAllocatedUnfairLock(initialState: State(
            slots: slots,
            slotSites: Array(sites.prefix(slots.count)),
            slotBegunAt: Array(repeating: Date(), count: slots.count)
        ))

        if Self.shouldScheduleRoutineHop(hasHopRange: hopRange != nil, intervalSeconds: hopIntervalSeconds) {
            scheduleNextHop()
        } else if let hopRange {
            logger.log("port-hop: range \(hopRange.lo)-\(hopRange.hi) anchored (routine rotation off; dead paths re-hop, base-port anchor kept)")
        }
    }

    var pathCount: Int {
        stateLock.withLock { $0.slots.count }
    }

    var shaperOverhead: Int {
        shaper?.overhead ?? 0
    }

    var isCapBackActive: Bool { capBack }

    /// Reports whether outbound packets will ride as 0-RTT early data behind a returning QUIC hello
    /// (leaving 8 extra bytes of `MimicDataShaper.earlyOverhead` headroom).
    var isBehindHello: Bool {
        guard capBack else { return false }
        let slots = stateLock.withLock { $0.slots }
        guard !slots.isEmpty else { return false }
        var overCount = 0
        for s in slots {
            if s.isWaitingHandshake { return true }
            if s.isFlowOver(flowOverSeconds: flowOverSeconds) { overCount += 1 }
        }
        return overCount == slots.count
    }

    /// Forces all QUIC browser flows into retired state so the next outbound send triggers
    /// a live `CapBack` returning ClientHello + 0-RTT `0xD0` early-data resume (used by tests & verification).
    func forceRetireFlowsForTesting() {
        let slots = stateLock.withLock { $0.slots }
        for s in slots {
            s.forceRetireFlow()
        }
    }

    /// Resolves the active `UDPSocketSlot` for `path`, transparently resuming a retired `CapBack`
    /// QUIC browser flow on a fresh ephemeral local port with 0-RTT early data when needed.
    private func activeSlot(for path: Int) -> UDPSocketSlot? {
        let current: UDPSocketSlot? = stateLock.withLock { st in
            guard !st.closed, !st.slots.isEmpty else { return nil }
            let idx = (path >= 0 && path < st.slots.count) ? path : 0
            return st.slots[idx]
        }
        guard let slot = current else { return nil }
        guard capBack, slot.isFlowOver(flowOverSeconds: flowOverSeconds) else {
            return slot
        }
        return resumeCapBackFlow(at: (path >= 0 && path < slotAddrs.count) ? path : 0, replacing: slot) ?? slot
    }

    /// v313.90/v314.03 (`relay/flows.go:nextFlow` / `wasCut`): when a QUIC look flow stops
    /// receiving after carrying fewer than `flowGoesOn (800)` datagrams, records the cut
    /// against its `(site, port)` in `SiteChooser`, opens a fresh returning flow in the
    /// same session, and returns any newly learned per-flow packet credit.
    /// NOTE: the fork's Engine does not call this yet. Evaluated 2026-12-31:
    /// there is no per-flow carried-datagram count (Engine/link counters are
    /// session-cumulative across hops/resumes, so feeding them would blame or
    /// credit the wrong (site, port)), no credit consumption in the send path
    /// for the returned credit, and the Engine death points (canary deadline /
    /// `onFailoverTick`) already reconnect/escalate per the Build 83 blackhole
    /// policy — renewing in-session there would either be torn down by that
    /// reconnect or have to replace its first strike. Wiring this needs slot
    /// datagram counters seeded with the handshake flight, a credit-spending
    /// send path (or a renew-then-rearm-canary policy), and real-device tests.
    func renewCutFlow(path pathIdx: Int, carried: Int) -> (renewed: Bool, credit: Int) {
        guard capBack else { return (false, 0) }
        let snap: (slot: UDPSocketSlot, site: String, begun: Date, attempt: Int)? = stateLock.withLock { st in
            guard !st.closed, pathIdx >= 0, pathIdx < st.slots.count else { return nil }
            let site = pathIdx < st.slotSites.count ? st.slotSites[pathIdx] : ""
            let begun = pathIdx < st.slotBegunAt.count ? st.slotBegunAt[pathIdx] : Date()
            st.renewAttempt &+= 1
            return (st.slots[pathIdx], site, begun, st.renewAttempt)
        }
        guard let snap else { return (false, 0) }
        if carried > 0 && carried < SiteChooser.flowGoesOn {
            SiteChooser.shared.noteFlowCut(kind: flowKind, name: snap.site, port: snap.slot.port, packets: carried, begun: snap.begun, fell: Date())
            logger.log("path \(pathIdx): flow cut after \(carried) datagrams on :\(snap.slot.port) (asked for \(SiteChooser.said(site: snap.site, given: lookName))) -> renewing in-session")
        }
        guard resumeCapBackFlow(at: pathIdx, replacing: snap.slot, attempt: snap.attempt) != nil else {
            return (false, 0)
        }
        let (cutCount, isRule) = SiteChooser.shared.far(kind: flowKind).count()
        let credit = (isRule && cutCount >= SiteChooser.flowLeast && cutCount < SiteChooser.flowGoesOn) ? cutCount : 0
        return (true, credit)
    }

    /// Notes that a flow of `pathIdx` carried enough datagrams to exceed known
    /// firewall packet cuts (`Sites.goesOn`), keyed by its `(site, port)`.
    func noteFlowHealthy(path pathIdx: Int, carried: Int) {
        guard capBack && carried >= SiteChooser.flowGoesOn else { return }
        let snap: (site: String, port: UInt16)? = stateLock.withLock { st in
            guard !st.closed, pathIdx >= 0, pathIdx < st.slotSites.count, pathIdx < st.slots.count else { return nil }
            return (st.slotSites[pathIdx], st.slots[pathIdx].port)
        }
        if let snap, !snap.site.isEmpty {
            let f = SiteChooser.shared.far(kind: flowKind)
            let at = SiteChooser.atPort(snap.site, port: snap.port)
            if !f.cuts.isEmpty && f.on[at] == nil {
                SiteChooser.shared.noteFlowWentOn(kind: flowKind, name: snap.site, port: snap.port)
            }
        }
    }

    static func localPort(fd: Int32) -> UInt16? {
        var storage = sockaddr_storage()
        var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let ok = withUnsafeMutablePointer(to: &storage) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) == 0 }
        }
        guard ok else { return nil }
        if Int32(storage.ss_family) == AF_INET {
            return withUnsafePointer(to: &storage) {
                $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt16(bigEndian: $0.pointee.sin_port) }
            }
        }
        return withUnsafePointer(to: &storage) {
            $0.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { UInt16(bigEndian: $0.pointee.sin6_port) }
        }
    }

    private func resumeCapBackFlow(at pathIdx: Int, replacing expiredSlot: UDPSocketSlot, attempt: Int = 0) -> UDPSocketSlot? {
        // Upstream v314.03 look storm limiter: cap new look flow openings to <= 12/sec so an
        // unresponsive low-latency/LAN server cannot exhaust ephemeral sockets. When the
        // limiter trips, callers fall back to the expired slot and retry on the next send.
        let allowed = stateLock.withLock { st -> Bool in
            guard !st.closed else { return false }
            let now: ContinuousClock.Instant = .now
            let cutoff = now - .seconds(1)
            st.recentFlowOpens.removeAll { $0 < cutoff }
            guard st.recentFlowOpens.count < 12 else { return false }
            st.recentFlowOpens.append(now)
            return true
        }
        guard allowed else { return nil }

        let targetAddr = pathIdx < slotAddrs.count ? slotAddrs[pathIdx] : baseAddr
        let port: UInt16
        if !serverPorts.isEmpty {
            port = serverPorts[(pathIdx + max(0, attempt)) % serverPorts.count]
        } else if let range = hopRange {
            // Renew into this path's own segment, avoiding sibling ports;
            // the anchor path (base port) renews back onto the base port.
            let existing = stateLock.withLock { Set($0.slots.map(\.port)) }
            port = Self.dispersedPort(
                pathIndex: pathIdx,
                pathCount: max(existing.count, pathIdx + 1),
                basePort: basePort, hopRange: range,
                existingPorts: existing.subtracting([expiredSlot.port])
            )
        } else {
            port = expiredSlot.port
        }
        let dialAddr = targetAddr.withPort(port)
        guard let newFD = try? UDPSocketSlot.dialRaw(to: dialAddr) else {
            return nil
        }
        let caps = TsubasaCrypto.allCapabilities
        let useOneKey = !peerTwoKeys && HelloCapabilityCache.shared.useLegacyOneKey(server: serverKey, helloParam: helloParam)
        let flowSite = SiteChooser.shared.siteForPath(
            given: lookName,
            psk: psk,
            server: serverKey,
            path: UInt8(pathIdx),
            peerAnnouncedElsewhere: peerElsewhere,
            attempt: attempt,
            kind: flowKind,
            port: port
        )
        guard let (hs, flight) = try? MimicClientHandshake.start(
            psk: psk,
            serverName: flowSite,
            caps: caps,
            pathJoin: PathJoin(sid: sessionID, path: UInt8(pathIdx), back: true),
            returns: true,
            oneKey: useOneKey
        ) else {
            Darwin.close(newFD)
            return nil
        }
        // v314.67 knock: have the server begin this renewed flow before our
        // first datagram on it, where it announced CapKnock. Ask over the
        // still-carrying old slot, wait 4xRTT+250ms (official knockSlack);
        // on timeout/refusal proceed anyway (flow may still pass).
        if peerKnock, let link, !link.knockRefused(server: port),
           let localPort = Self.localPort(fd: newFD) {
            let k = link.wantKnock(port: localPort, server: port)
            if let tell = link.tellOn(path: UInt8(pathIdx)) {
                _ = expiredSlot.send(tell)
            }
            let wait = 4 * link.handshakeRTTSeconds() + 0.250
            if link.awaitKnock(k, timeoutSeconds: wait) {
                logger.log("knock: server began renewed flow :\(port) (local \(localPort))")
            }
        }
        let flowShaper = hs.flowShaper(short: cap312)
        for d in flight {
            let rc = d.withUnsafeBytes { Darwin.send(newFD, $0.baseAddress, $0.count, 0) }
            if rc < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS {
                Darwin.close(newFD)
                return nil
            }
        }
        let newSlot = UDPSocketSlot(
            fd: newFD,
            port: port,
            addr: dialAddr,
            queue: ioQueue,
            shaper: flowShaper,
            fallbackShaper: shaper,
            pendingHandshake: hs,
            onSessionGone: onSessionGone,
            onDatagramBatch: onDatagramBatch
        )
        let swappedOld: UDPSocketSlot? = stateLock.withLock { st in
            guard !st.closed, pathIdx < st.slots.count else { return nil }
            // Avoid double-resuming if another caller already swapped this slot concurrently.
            guard st.slots[pathIdx] === expiredSlot else { return nil }
            let old = st.slots[pathIdx]
            st.slots[pathIdx] = newSlot
            if pathIdx < st.slotSites.count { st.slotSites[pathIdx] = flowSite }
            if pathIdx < st.slotBegunAt.count { st.slotBegunAt[pathIdx] = Date() }
            st.draining.append(old)
            return old
        }
        guard let old = swappedOld else {
            newSlot.close()
            return stateLock.withLock { st in
                (!st.closed && pathIdx < st.slots.count) ? st.slots[pathIdx] : nil
            }
        }
        logger.log("CapBack: path \(pathIdx) resumed with 0-RTT returning hello -> :\(port)")
        if let ka = onPathBackKeepalive?(UInt8(pathIdx)) {
            _ = newSlot.send(ka, markCrossed: true)
        }
        ioQueue.asyncAfter(deadline: .now() + 2.0) { [weak self] in
            old.close()
            self?.stateLock.withLock { st in
                st.draining.removeAll { $0 === old }
            }
        }
        return newSlot
    }

    @discardableResult
    func send(_ sealed: Data) -> Bool {
        var path = 0
        if sealed.count >= TsubasaCrypto.shortHeader {
            let base = sealed.startIndex
            if (sealed[base] | sealed[base + 1] | sealed[base + 2] | sealed[base + 3]) != 0 {
                path = Int(sealed[base + 4] & 0x7F)
            }
        }
        guard let slot = activeSlot(for: path) else { return false }
        return slot.send(sealed)
    }

    @discardableResult
    func sendBatch(_ sealedBatch: [Data]) -> Bool {
        guard !sealedBatch.isEmpty else { return true }
        // Fast path: StreamConn.flushOutq groups packets by path, so check if all share one path
        // and resolve activeSlot once (1 lock instead of 64x).
        @inline(__always)
        func pathOf(_ sealed: Data) -> Int {
            guard sealed.count >= TsubasaCrypto.shortHeader else { return 0 }
            let base = sealed.startIndex
            if (sealed[base] | sealed[base + 1] | sealed[base + 2] | sealed[base + 3]) != 0 {
                return Int(sealed[base + 4] & 0x7F)
            }
            return 0
        }
        let firstPath = pathOf(sealedBatch[0])
        var uniform = true
        for i in 1..<sealedBatch.count {
            if pathOf(sealedBatch[i]) != firstPath {
                uniform = false
                break
            }
        }
        if uniform {
            guard let slot = activeSlot(for: firstPath) else { return false }
            return slot.sendBatch(sealedBatch)
        }
        var allOK = true
        for sealed in sealedBatch {
            if !send(sealed) {
                allOK = false
            }
        }
        return allOK
    }

    func close() {
        let (slots, draining, timer) = stateLock.withLock { st -> ([UDPSocketSlot], [UDPSocketSlot], DispatchSourceTimer?) in
            st.closed = true
            let s = st.slots
            let d = st.draining
            let t = st.hopTimer
            st.slots.removeAll()
            st.draining.removeAll()
            st.hopTimer = nil
            return (s, d, t)
        }
        timer?.cancel()
        for s in slots { s.close() }
        for d in draining { d.close() }
    }

    // MARK: - Zero-Drop Make-Before-Break Port Hopping

    func setIdle(_ idle: Bool) {
        let action: (cancel: DispatchSourceTimer?, needSchedule: Bool) = stateLock.withLock { st in
            guard !st.closed, st.idle != idle else { return (nil, false) }
            st.idle = idle
            if st.idle || st.sleeping {
                let t = st.hopTimer
                st.hopTimer = nil
                return (t, false)
            }
            return (nil, st.hopTimer == nil && Self.shouldScheduleRoutineHop(hasHopRange: hopRange != nil, intervalSeconds: hopIntervalSeconds))
        }
        action.cancel?.cancel()
        if action.needSchedule {
            scheduleNextHop()
        }
    }

    func setSleeping(_ sleeping: Bool) {
        let action: (cancel: DispatchSourceTimer?, needSchedule: Bool) = stateLock.withLock { st in
            guard !st.closed, st.sleeping != sleeping else { return (nil, false) }
            st.sleeping = sleeping
            if st.idle || st.sleeping {
                let t = st.hopTimer
                st.hopTimer = nil
                return (t, false)
            }
            return (nil, st.hopTimer == nil && Self.shouldScheduleRoutineHop(hasHopRange: hopRange != nil, intervalSeconds: hopIntervalSeconds))
        }
        action.cancel?.cancel()
        if action.needSchedule {
            scheduleNextHop()
        }
    }

    /// Engine reports the sole-alive path + whether traffic is flowing,
    /// so routine port-hop never moves the only working path mid-burst.
    func setHopDeferral(pathIdx: Int?, busy: Bool) {
        stateLock.withLock { st in
            st.hopDeferredPath = pathIdx
            st.hopDeferredBusy = busy
        }
    }

    /// Fast re-hop a dead path instead of waiting for the 120s
    /// round-robin: a hop onto a carrier-filtered port otherwise
    /// leaves the path dead for minutes (2026-12-31 log id=43:
    /// path 1 hopped 15:52:46 -> dead until manual reconnect),
    /// halving throughput and leaving speedtests on one path.
    /// Throttled to once per 15s per path.
    func hopPathNow(_ idx: Int) {
        guard Self.shouldFastRehopDeadPath(hasHopRange: hopRange != nil),
              let range = hopRange else { return }
        let allowed = stateLock.withLock { st -> Bool in
            guard !st.closed, !st.idle, !st.sleeping,
                  idx >= 0, idx < st.slots.count else { return false }
            if let last = st.lastFastHopAt[idx],
               durationSeconds(.now - last) < 15.0 { return false }
            st.lastFastHopAt[idx] = .now
            return true
        }
        guard allowed else { return }
        logger.log("port-hop: dead path \(idx) fast re-hop")
        ioQueue.async { [weak self] in
            self?.performHop(range: range, overrideIdx: idx, fast: true)
        }
    }

    private func scheduleNextHop(waitOverride: Double? = nil) {
        guard Self.shouldScheduleRoutineHop(hasHopRange: hopRange != nil, intervalSeconds: hopIntervalSeconds),
              let range = hopRange else { return }
        let jitter = Double.random(in: 0.75...1.25)
        let targetInterval = max(5.0, hopIntervalSeconds * jitter)
        let elapsed = stateLock.withLock { durationSeconds(.now - $0.lastHopAt) }
        let waitSec = waitOverride ?? max(5.0, targetInterval - min(elapsed, targetInterval - 5.0))

        let timer = DispatchSource.makeTimerSource(queue: ioQueue)
        timer.schedule(deadline: .now() + waitSec, leeway: .seconds(2))
        timer.setEventHandler { [weak self] in
            self?.performHop(range: range)
        }
        let installed = stateLock.withLock { st -> Bool in
            guard !st.closed && !st.idle && !st.sleeping else { return false }
            st.hopTimer?.cancel()
            st.hopTimer = timer
            return true
        }
        if installed {
            timer.resume()
        } else {
            timer.cancel()
        }
    }

    private func performHop(range: (lo: UInt16, hi: UInt16), overrideIdx: Int? = nil, fast: Bool = false) {
        let snapshot = stateLock.withLock { st -> (skip: Bool, idx: Int, ports: [UInt16], deferBusy: Bool) in
            if st.closed || st.idle || st.sleeping || st.slots.isEmpty {
                return (true, 0, [], false)
            }
            let idx = overrideIdx ?? (st.nextHopPath % st.slots.count)
            let deferBusy = !fast && st.hopDeferredBusy && st.hopDeferredPath == idx
            return (false, idx, st.slots.map(\.port), deferBusy)
        }
        guard !snapshot.skip else { return }
        let targetIdx = snapshot.idx
        if snapshot.deferBusy {
            // Only alive path and traffic is flowing: defer the routine
            // hop and retry soon; dead paths still fast re-hop above.
            logger.log("port-hop: deferring sole-alive path \(targetIdx) while busy")
            scheduleNextHop(waitOverride: 15.0)
            return
        }
        // Never hop the base-port anchor away: it is the path that
        // survives hop-range filtering. Skip to the next path instead.
        if snapshot.ports.count > 1, snapshot.ports[targetIdx] == basePort,
           !(Int(range.lo)...Int(range.hi)).contains(Int(basePort)) {
            stateLock.withLock { $0.nextHopPath &+= 1 }
            scheduleNextHop()
            return
        }

        let targetBase = targetIdx < slotAddrs.count ? slotAddrs[targetIdx] : baseAddr
        let newPort = Self.dispersedPort(
            pathIndex: targetIdx, pathCount: snapshot.ports.count,
            basePort: basePort, hopRange: range,
            existingPorts: Set(snapshot.ports)
        )
        if look == "quic" {
            // Run bounded PathJoin off ioQueue so we never stall data I/O on active sockets.
            hopQueue.async { [weak self] in
                guard let self else { return }
                let stillOpen = self.stateLock.withLock { !$0.closed && !$0.idle && !$0.sleeping }
                guard stillOpen else { return }
                if let fd = try? UDPSocketSlot.dialRaw(to: targetBase.withPort(newPort), setDF: targetBase.family != AF_INET6) {
                    let useOneKey = !self.peerTwoKeys && HelloCapabilityCache.shared.useLegacyOneKey(server: self.serverKey, helloParam: self.helloParam)
                    Self.performParallelPathJoin(
                        sockets: [(fd, newPort, UInt8(targetIdx))],
                        psk: self.psk,
                        sid: self.sessionID,
                        serverNameForPath: { pathIdx in
                            SiteChooser.shared.siteForPath(
                                given: self.lookName,
                                psk: self.psk,
                                server: self.serverKey,
                                path: pathIdx,
                                peerAnnouncedElsewhere: self.peerElsewhere,
                                kind: self.flowKind,
                                port: newPort
                            )
                        },
                        oneKey: useOneKey,
                        allowCapBack: self.capBack,
                        timeoutSeconds: 0.75,
                        isCancelled: { [weak self] in
                            self?.stateLock.withLock { $0.closed } ?? true
                        }
                    )
                    if targetBase.family == AF_INET6 {
                        UDPSocketSlot.setDontFragment(fd: fd, family: AF_INET6)
                    }
                    let hopSite = SiteChooser.shared.siteForPath(
                        given: self.lookName,
                        psk: self.psk,
                        server: self.serverKey,
                        path: UInt8(targetIdx),
                        peerAnnouncedElsewhere: self.peerElsewhere,
                        kind: self.flowKind,
                        port: newPort
                    )
                    self.installHoppedFD(fd, newPort: newPort, addr: targetBase.withPort(newPort), site: hopSite, targetIdx: targetIdx)
                }
                self.ioQueue.async { [weak self] in
                    self?.scheduleNextHop()
                }
            }
            return
        }

        if let fd = try? UDPSocketSlot.dialRaw(to: targetBase.withPort(newPort)) {
            installHoppedFD(fd, newPort: newPort, addr: targetBase.withPort(newPort), targetIdx: targetIdx)
        }
        scheduleNextHop()
    }

    private func installHoppedFD(_ fd: Int32, newPort: UInt16, addr: ResolvedAddress, site: String = "", targetIdx: Int) {
        let newSlot = UDPSocketSlot(
            fd: fd,
            port: newPort,
            addr: addr,
            queue: ioQueue,
            shaper: shaper,
            onDatagramBatch: onDatagramBatch
        )
        let swapped: (old: UDPSocketSlot, idx: Int)? = stateLock.withLock { st in
            guard !st.closed, targetIdx >= 0, targetIdx < st.slots.count else { return nil }
            // Install into the path chosen when the hop started, not
            // whatever nextHopPath points at after the async PathJoin.
            let idx = targetIdx
            st.nextHopPath = idx + 1
            st.lastHopAt = .now
            let old = st.slots[idx]
            st.slots[idx] = newSlot
            if idx < st.slotSites.count { st.slotSites[idx] = site }
            if idx < st.slotBegunAt.count { st.slotBegunAt[idx] = Date() }
            st.draining.append(old)
            return (old, idx)
        }
        if let swapped {
            logger.log("port-hop: path \(swapped.idx) -> :\(newPort)")
            ioQueue.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                swapped.old.close()
                self?.stateLock.withLock { st in
                    st.draining.removeAll { $0 === swapped.old }
                }
            }
        } else {
            newSlot.close()
        }
    }

    /// Routine port rotation is OFF (2026-12-31): with QUIC/Chrome
    /// mimicry the cover no longer needs frequent port changes, and
    /// every routine hop gambles a live path on a fresh port that may
    /// be carrier-filtered (the sole-alive deferral only covered the
    /// busy single-path case). A configured hop range is still honored
    /// for the initial dispersed placement (base-port anchor + strata,
    /// see `dispersedPort`), CapBack flow renewal and dead-path
    /// revival (`hopPathNow`) — it just never rotates a live path on
    /// a timer. No hop configured = every path anchored on the base
    /// port, as before.
    static func shouldScheduleRoutineHop(hasHopRange: Bool, intervalSeconds: Double) -> Bool {
        _ = (hasHopRange, intervalSeconds)
        return false
    }

    /// Dead paths still re-hop fast within a configured range instead
    /// of waiting for a reconnect.
    static func shouldFastRehopDeadPath(hasHopRange: Bool) -> Bool {
        hasHopRange
    }

    static func randomPort(lo: UInt16, hi: UInt16) -> UInt16 {
        guard hi > lo else { return lo }
        return UInt16.random(in: lo...hi)
    }

    /// Dispersed destination port for `pathIndex` of `pathCount` paths.
    ///
    /// Anti-blackhole rationale (2026-12-31 jp-aliyun): carrier filtering
    /// is per destination IP+port-range / per flow, so paths only help if
    /// they are actually spread out. Independently random hop ports can
    /// cluster or collide, and if the whole hop range is filtered every
    /// path dies together while the base port still answers handshakes.
    /// So with >= 2 paths, path 1 anchors on `basePort` (when it lies
    /// outside the hop range) and the remaining paths stratify across
    /// disjoint segments of the hop range. Two paths (one hop + anchor)
    /// is the sweet spot: independent failure domains without the extra
    /// NAT mappings / flow-open exposure of 4+ paths to the same IP.
    static func dispersedPort(
        pathIndex: Int,
        pathCount: Int,
        basePort: UInt16,
        hopRange: (lo: UInt16, hi: UInt16),
        existingPorts: Set<UInt16>
    ) -> UInt16 {
        let lo = Int(hopRange.lo)
        let hi = Int(hopRange.hi)
        guard hi > lo else { return hopRange.lo }
        if pathCount >= 2, pathIndex == 1,
           !(lo...hi).contains(Int(basePort)),
           !existingPorts.contains(basePort) {
            return basePort
        }
        // Segment index among the non-anchor paths (path 0 plus 2...).
        let segments = max(1, pathCount - 1)
        let segIndex = pathIndex <= 0 ? 0 : min(pathIndex - 1, segments - 1)
        let span = hi - lo + 1
        let segLo = lo + span * segIndex / segments
        let segHi = max(segLo, lo + span * (segIndex + 1) / segments - 1)
        for _ in 0..<16 {
            let p = UInt16.random(in: UInt16(segLo)...UInt16(segHi))
            if !existingPorts.contains(p) { return p }
        }
        // Deterministic fallback scan of the segment, then the whole range.
        for p in segLo...segHi where !existingPorts.contains(UInt16(p)) {
            return UInt16(p)
        }
        for p in lo...hi where !existingPorts.contains(UInt16(p)) {
            return UInt16(p)
        }
        return UInt16(segLo)
    }
}
