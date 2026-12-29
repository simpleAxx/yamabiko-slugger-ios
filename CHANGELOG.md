# Changelog

All notable changes to **Yamabiko (`theslugger/yamabiko-slugger`)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses semantic versioning for client releases alongside vendored `tsubasa` wire-protocol generation versions.

---

## [Unreleased]

## [3.8.8] - 2026-12-30

### Server-side per-user exit enforcement (`panel.py` & `agent.py v2.6`)
- Validated Mesh exit targets against live nodes holding the `exit` right in `POST /users`, `PUT /users/<id>`, `PUT /servers/<id>`, and panel UI dropdowns (rejecting non-exit peers like `win-asu`).
- Enforced all panel-configured Mesh exits (server-level `inherit` and user-level global/per-node overrides) natively per-user in `peers.toml` via `to = "<spec>"` (automatically adding `ips` on target exit servers even when not in `allowed_server_ids`), removing `exit_out` server-wide `-out` overrides.
- Added isolated per-proxy `tsubasa-pexit-<pid>.service` sidecars + cgroupv2 `nftables` redirect rules and `porthop.nft` port exclusions in `agent.py v2.6` for user-level custom SOCKS5/HTTP exits, merging sidecar user/flow metrics into heartbeats.
- Stopped emitting `exit=` / proxy credentials in `tsubasa://` subscriptions; panels now emit `server_exit_ip=` (real public IPv4 or proxy host) and `server_exit_name=`.

### iOS node list exit display & Mesh reachability stability
- Updated `NodeConfig` (`exitLabel`, `localExitOverride`, `server_exit_name` parsing) and `VPNManager` (`exitDisplayIP` / `exitDisplayLabel`) so node rows show real public IP or node name instead of `10.x.x.x` Mesh inside IPs; prevented stale subscription-pushed `exitSpec` values from causing double-hops after upgrading.
- Fixed `MeshRuntime` PQ-first `sayHave()` timing (call `pqInitiate()` before `sayHave()`/`tell()`), canonical session stability (preventing multi-session split-brain & duplicate dials), `overHalf` + `rotateClosedTalk()` on `GONE` (preventing dead token reuse loops), wake-up talk cleanup when sessions are dropped in `setDeviceSleeping(false)`, and rate-limited drop logging in `sendTalkPacket` / `case .stream`.

## [3.8.7] - 2026-12-30

### Mesh exit routing reliability & 2-hop relay fixes
- Fixed `MeshRuntime` forced-relay exit routing (`BY>NAME.internal`): tracked `relayBy` on `TalkSpec`/`TalkBox`, added `preferredRelay` selection in `bestSessionLocked`, preserved forced-relay sessions against `hasFreshDirect` pruning in `maintenanceTick`/`completeOutboundSession`/`completeInboundSession`, proactively dialed forced relays, triggered immediate `maintenanceTick()` in `selectExit`, and lowered `MeshManager.openExitStream` timeout from `8s` to `1.5s`.
- Enabled `LocalTCPBridge` in `TsubasaEngine.establishStream` (TCP/TLS fallback) when `meshExitSpec` or `chainedProxy` is configured (`engineVersion = "3.8.7-swift"`).
- Forced full FakeIP DNS and auto-started `GoMeshBackend` in `PacketTunnelProvider` whenever `meshExitSpec` is set (both `startTunnel` and `hotSwitchTunnel`).
- Tagged exit-capable Mesh peers (`|exit`) in `GoMeshBackend.telemetryInfo()` and filtered `NodeExitPickerSheet` to exit-capable peers only (excluding non-exit devices like `win-asu`).

### Node list IP/exit display, Rules apply guard & Panel per-user exits
- Simplified `NodesView` node rows: removed protocol badges and displayed `<nodeIP>` or `<nodeIP> → <exitIP>`.
- Added `VPNManager.hasPendingRuleChanges` fingerprint guard so the `RulesView` "应用并重连" button stays disabled until rules, modules, or MitM settings change.
- Added panel per-user global exit (`exit_mode` / `exit_mesh_node` / `exit_proxy_id`) and per-node exit overrides (`node_exits_json`) in `ops/tsubasa-panel` (`db.py`, `panel.py`, `index.html`), appending `exit=`, `exit_ip=`, and `server_exit_ip=` query parameters to `tsubasa://` subscriptions.
- Extended `NodeConfig` (`exitIP`, `exit=` / `exit_ip=` / `server_exit_ip=` parsing) and `VPNManager` (`proxy_uri:` support, automatic `Entry>Exit` Mesh relay formatting, and local `exitSpec` preservation across subscription refreshes).

## [3.8.6] - 2026-12-29

### Seamless in-tunnel switching & custom proxy / Mesh exit chaining
- Added `UpstreamProxyTCPEndpoint` (non-blocking SOCKS5 RFC 1928/1929 and HTTP CONNECT adapter) and
  optional `standaloneProxy`, `chainedProxy`, and `meshExitSpec` fields on `TunnelConfig`.
- Extended `TsubasaEngine` (`3.8.6-swift`) with `setMeshExitOpener(_:)` and
  `openConfiguredProxyStream(addr:)` supporting standalone SOCKS5/HTTP nodes, chained proxy exits,
  and Mesh exit routing.
- Extended `GoMeshBackend` with `setExit(_:)` and `openExitStream(addr:)`, deferred cleanly until
  the peer map syncs.
- Implemented in-tunnel seamless hot-switching (`hotSwitchTunnel` via `"switch:<b64>"` XPC and
  `POST /switch` loopback IPC) so switching nodes or routing policies keeps `utun` and Mesh alive
  without disconnecting the VPN session.
- Extended `NodeConfig` / `SubscriptionParser` to support `socks5://` and `http://` nodes and
  per-node `exit_spec` (`mesh:<name>` / `proxy:<id>`).

### iOS UI compactness, privacy & scroll stability
- Redesigned `NodesView` with Shadowrocket-style collapsible groups (`CompactGroupHeader`), moved
  subscription management and custom proxy creation into the top-right `+` menu, removed the
  standalone reconnect-mesh button and inline copy/edit buttons, displayed full node names, and
  retained full `.contextMenu` actions (including exit selection).
- Fixed scroll position jumps on node switch and telemetry updates by giving Mesh peer rows stable
  `id: peerName` keys.
- Removed raw server URLs/addresses from `DashboardView` (showing capability and exit summary) and
  moved rule subscription URLs and diagnostic upload configuration into secondary pages.
- Moved runtime logs viewing and sanitized error log uploading into `SettingsView`, keeping
  `ActivityView` focused on live connections and error history.
- Tightened row density (`24×24` badges, `yamabikoCompactList()`) across Nodes, Rules, Connections,
  and Settings.

### Panel, Agent `v2.5`, Windows manager `v2.13` & Racknerd fix
- Added `custom_proxies` CRUD and per-server exit routing (`exit_mode`, `exit_mesh_node`,
  `exit_proxy_id`) in `ops/tsubasa-panel` (`db.py`, `panel.py`, `index.html`) plus scroll
  preservation across auto-refreshes.
- Upgraded `agent.py` to `v2.5` with `-out` Mesh exit support, stdlib `OutboundProxyForwarder`
  (`127.0.0.1:10888` + `inet tsubasa_proxy_exit`), and automatic `cgroupv2` nftables reload on
  service restarts.
- Fixed Windows `manager.ps1` (`v2.13`) HTTP 503 / 403 on node hot-switch by speaking to the
  `yamabiko-v2rayn.sock` Unix socket via `curl.exe --noproxy '*' --unix-socket`.
- Disabled legacy `tsubasa-x@01.service` on `racknerd` that conflicted with `10.9.0.1/24` on
  `tsub0`.

## [3.8.5] - 2026-12-29

### Mesh background self-healing (official `tsubasa` parity)
- Added per-session `txUnansweredSince` liveness tracking (`markTX` / `markRX` / `unansweredDuration`)
  on `MeshRuntime.PeerSession`, mirroring `TsubasaEngine`.
- Enabled `TsubasaLink.pathProbes()` and `FlagWant` keepalives (`keepaliveOn(path: 0)`) in
  `MeshRuntime.maintenanceTick()` so dead paths trigger `isSilent` within seconds instead of waiting
  for the 25s hard timeout.
- Pruned dead sessions on `isSilent` or `>= 4s` unanswered TX, preserved active `TalkBox`es across
  transient redials (matching `relay/talk.go`), accelerated UDP door recovery when `>= 2` peers fail
  or all sessions drop (`10s` cooldown), and dialed up to 2 relays concurrently via `DialKey.relayBy`.
- Retired potentially expired sessions (`lastRX >= 12s`) immediately on wake (`sleepDur >= 15s`) and
  removed the redundant `scheduleMeshRouteRefresh()` call from `PacketTunnelProvider.wake()`.
- Added immediate `nudgePeerDial(_:)` on first unavailable `openStream`, lowered `getOrCreateTalk`
  stale probe threshold from `12s` to `6s`, and capped `MeshManager.openMeshDestinationStream`
  timeout to `3s`.

### Protocol `313.70` alignment & upstream `v3.5.5` Mesh improvements
- Capped `-look quic` outbound datagram size to `1250 B` (`TsubasaEngine.lookQUICMaxWire`, matching
  official `tsubasa 313.70` `mimic.DefaultShape.Datagram`) in `dialUDP`, `applyCalibration`, and
  `.shapeCfg`.
- Updated `SiteChooser.siteNames` to the 29 Akamai HTTP/3 + PQ sites from official `tsubasa 313.70`.
- Ported upstream `v3.5.5` `WholeStreamBox` / `sendWholePacket` / `deliverWholePacket` for Mesh ICMP
  (`ip:`) forwarding and routed Mesh TUN packets by protocol (TCP -> `LocalTCPBridge`, UDP ->
  `MeshUDPBridge`, ICMP/other -> `sendWholePacket`).
- Added the 5 direct BitTorrent DHT IPv4 fallback seeds (`MeshDHTNode.bootstrapFallbackIPs`) with
  parallel 3s-bounded DNS resolution in `MeshRuntime.ensureDHTNode()`.
- Bumped `engineVersion` to `3.8.5-swift`, `runsName` to `yamabiko-ios 313.70`, and iOS app to
  `3.8.5 (Build 67)`.

## [3.8.4] - 2026-12-29

### Mesh multi-session split-brain & short stream token fixes
- Fixed client/NAT global IPv6 address advertisement in `MeshRuntime` to mark `seen: true`
  (matching upstream `door.go:263`) so public VPS peers no longer flip `makes()` and open
  competing direct sessions.
- Aligned `shouldInitiateLocked` with upstream `mesh.go:646` (accounting for peer advertised
  non-seen, non-near addresses).
- Enforced a single canonical direct session per peer in `completeOutboundSession` and
  `completeInboundSession`, retiring superseded sessions with `encodeKeepOver(anew: false)`
  and calling `astray()` on live talks.
- Added `.keepOver` and `.ack` handling plus rate-limited decode-error logging and
  `StreamConfig.log` wiring in `MeshRuntime`; raised `hasFreshDirect` redial cutoff from
  `15s` to `22s` and restricted periodic keepalive/`FieldHave` emission to the canonical
  best session.
- Sent `encodeKeepOver(anew: false)` on active peer sessions in `MeshRuntime.stop()` and
  `forceReconnectAll()`.
- Added `heardTokens` fallback in `TsubasaLink.expand(_:)` for `TypeStreamShort` frames so
  server-first stream replies never fail token expansion.
- Fixed `GoMeshBackend.telemetryInfo()` to display offline peers as `离线` instead of `中继`.

### Diagnostics completeness
- Updated `VPNManager.uploadErrorLogs()` to call `await refreshLogs()` alongside
  `await refreshFlows()` before building diagnostic reports.
- Added `/route-trace` endpoint to `TunnelIPCServer` in `PacketTunnelProvider.swift`.

## [3.8.3] - 2026-12-29

### Upstream v3.5.2–v3.5.4 selective backport (iOS data-plane, cellular UDP & 0 Hz power)
- Synced 13 core transport/link/crypto/stream files from upstream `5a2b4f9`: `TsubasaCrypto`,
  `Estimator`, `LinkFields`, `TsubasaLink`, `MimicDataShaper`, `SiteChooser`, `Obfuscator`,
  `StreamTally` (class-backed `StreamOrder` + `trimIdleCapacity`), `StreamWire`, `Frame`,
  `NodeProbe`, `TCPTLSStream`, and `UDPMultiPath` (`IP_BOUND_IF`/`IPV6_BOUND_IF`, `EMSGSIZE`
  DF recovery, `sendBatch`).
- Updated `StreamConn` with `32/16/4/14 MiB` iOS flow-control windows, `16 MiB` receive cap,
  deferred stream wakeups, `txScratch`/`ackScratch` reuse, `trimMemory(aggressive:)`, and
  `.workItem` autorelease frequency while preserving all `v3.8.2` runaway-backfill circuit
  breakers and rate-limited `fReset(stopped)`.
- Updated `LocalTCPBridge` with `512` iOS connections, `2 MiB` window/in-flight, `64/128`
  per-flow/bridge turn budgets, single-lock `interceptOutbound`, burst-coalesced pure ACKs
  and upstream flushes, batched `pumpStreamToOS`, 64-bit unaligned checksum, `120s` idle
  sweep, `setSleeping(_:)`, and `trimIdleMemory(aggressive:)`.
- Updated `TsubasaEngine` with bounded async `txQueue` (`sendStreamBatch`), `setOutboundInterface`,
  `CapBack` 0-stream `keepaliveTimerSuspended` (0 Hz idle), `trimMemory(aggressive:)`,
  `StreamConn.astray()` on wake, and `4064B` utun guards (RFC 1191 ICMPv4 PTB + SYN MSS clamp).
- Updated `PacketTunnelProvider` with `4064B` iOS `utun` MTU (keeping `GoMeshBackend` strictly
  at `1280`), pre-allocated AF_INET/AF_INET6 protocol arrays, initial & dynamic `NWPath`
  `IP_BOUND_IF` binding, RFC 6598 `100.64.0.0/10` and RFC 8215 `64:ff9b:1::/48` + carrier
  NAT64 exclusions, and Jetsam `DispatchSourceMemoryPressure` cache/buffer trimming.
- Updated `PacketDNSInterceptor` with lock-free non-UDP fast paths and full `clearCache()`.

### VoIP / DingTalk voice-call direct routing & `yuchu.tv` direct
- Replaced the blanket outbound IPv4 `UDP:443` drop (when HTTPS MitM is ready) with targeted
  `TsubasaEngine.filterOutboundMitMQUIC(...)` so only FakeIP and MitM-matched domains drop
  `UDP:443`, preventing DingTalk/ARTC/WeChat/WebRTC voice-call TURN/media from stalling ~10s
  before falling back to TCP.
- Wired `PacketDNSInterceptor.bindDomesticSocket` to `IP_BOUND_IF` on the active physical
  interface so domestic DNS resolves natively outside `utun`.
- Raised `maxGeoIPExcluded` from `1800` to `2600` (`prefixLen <= 22`) so more CN VoIP/RTC
  media ranges bypass `utun` natively.
- Updated panel `rules.json` with 33 VoIP / `yuchu.tv` direct rules and cleaned leftover
  Tailscale entries.

## [3.8.2] - 2026-12-29

### Background Mesh watchdog & instant in-tunnel reconnect
- Added an all-peers-silent UDP door watchdog in `MeshRuntime.maintenanceTick()` (after 20s
  with zero inbound Mesh packets from any peer, rebinds `MeshDoor` alternating between active
  `NWPath` physical interface binding and unbound mode to recover from silently defunct iOS
  cellular/Wi-Fi sockets).
- Replaced 60s idle talk destruction (`halves` rotation on healthy sessions) with
  `StreamConn.rest()`, preserving `talkToken` stability with Go `tsubasa 313.05` peers while
  still reclaiming scratch memory.
- Bound `MeshDoor` to the live `NWPathMonitor` active egress interface (`pdp_ip0` on 5G, `en0`
  on Wi-Fi) instead of blindly ranking `en0` first via `getifaddrs()`.
- Fast-started `GoMeshBackend` from persisted identity with async invite validation/403 check
  (eliminating the 9s blocking stall).
- Added in-tunnel `mesh:reconnect` IPC command (both XPC and loopback) plus a **重连组网**
  action row in `NodesView` so Mesh can be reset cleanly without disconnecting the main VPN.
- Refreshed active Mesh `/32` `NEIPv4Settings` routes on `PacketTunnelProvider.wake()`.

### Abnormal continuous download, log spam & Mesh row layout fixes
- Wired `reads310`, `reads312`, `owed`, and path-preserving `link.decodeWithPath` from
  `TsubasaEngine` into `StreamConn` so multi-path `TALLY` reports include up to 400 stripes
  and `fWays` instead of stalling under burst loss.
- Added `StreamConn` circuit breakers against runaway backfill (`>= 2 MiB` with `0` open
  streams), wedged receive buffer drops (`>= 128` drops over `>= 4s`), and unsolvable repair
  stripes (`>= 16`), each sending `fGone` farewell and closing cleanly.
- Re-sent rate-limited `fReset(stopped)` when late server `fStream` data arrives for closed
  client streams, sent `fGone` farewell when rotating an idle `StreamConn`, raised iOS
  receiver metadata caps (`65536` span / `1024` sets), called `StreamConn.rest()` on sleep,
  and stopped 0-stream repair chatter from keeping the 25ms `fastTimer` awake.
- Removed per-packet `MeshManager captured` log flood in `GoMeshBackend` (and only log
  `TUN SYN candidate` to Core Logs when Mesh is inactive).
- Stacked `HIGPill` latency badge and monospaced IP cleanly in a trailing `VStack` in
  `NodesView.meshPeerRow` and locked `HIGPill` to a single line with `.fixedSize` so high
  latencies never break layout.

## [3.8.1] - 2026-12-29

### Background Mesh disconnect fix
- Reweighted `MeshRuntime.sessionPreferenceScore` so a fresh session (`lastRX < 12s`) always
  outranks a stale direct session, preventing outbound traffic from black-holing into dead
  direct pinholes after iOS cellular/Wi-Fi sleep.
- Updated `MeshRuntime.setDeviceSleeping(false)` to rebind `MeshDoor` and refresh local
  IPv6/LAN addresses after sleeps `>= 15s`, immediately probe active sessions with
  `ask()` + `keepalive()`, retire closed/idle talks with `fGone` + `halves` rotation, and
  invoke `astray()` on remaining active talks.
- Replaced the never-decremented `TalkBox.openStreamCount` check in the idle talk reaper
  with `StreamConn.openStreamCount`, retired talks and rotated `halves` when all sessions
  drop or talks close, pruned stale direct sessions superseded by fresh relays, and allowed
  relay fallback dialing whenever no fresh session exists.
- Added fatal POSIX send error auto-rebind in `MeshDoor.send()`, stale-token `fGone`
  replies in `processSessionInner`, physical IPv4/global-IPv6 address signature tracking in
  `PacketTunnelProvider.NWPathMonitor`, and `defaultAction: "mesh"` labeling in
  `MeshManager.attachTUN` / `LocalTCPBridge`.

### Apple HIG UI overhaul & collapsible lists
- Introduced reusable Apple Settings HIG components in `ShinkansenTheme.swift` (`HIGIconBadge`
  29×29 pt, `HIGRow`, `HIGActionRow`, `HIGCollapsibleHeaderRow`, `HIGTextFieldRow`,
  `HIGTrailingIconButton`, `HIGPill`) with uniform icon sizing, `.insetGrouped` style,
  card corner radii, and text-aligned separators across `DashboardView`, `NodesView`,
  `RulesView`, `ActivityView`, `SettingsView`, `ModulesView`, and `MitmRewriteView`.
- Converted `组网设备`, `订阅节点`, and `手动节点` in `NodesView` into persistent
  collapsible lists (`@AppStorage`) with auto-expansion during search.

## [3.8.0] - 2026-12-29

### Mesh `tidy()` gossip storm permanent fix
- Updated `ops/tsubasa-panel/panel.py` so generated Mesh invites default to `open,leave,manage`
  instead of `own` (no longer granting `admit` to normal client devices).
- Hardened `MeshMap.tidy(now:)` to skip re-admitting nodes already signed by `selfID` and skip
  re-revoking invitations already revoked by `selfID` or any existing signer, preventing
  infinite re-revocation storms when owner-signed used invitations remain active.

### Direct routing mode & post-update VPN session fix
- Added `.direct` routing policy (`规则 / 全局 / 直连`) end-to-end across `RoutingPolicy`,
  `TunnelConfig`, `TsubasaEngine`, `LocalTCPBridge`, `PacketDNSInterceptor`, and
  `PacketTunnelProvider` so domestic/general traffic bypasses `utun` while keeping selective
  FakeIP/MitM ad-blocking and active Mesh `/32` routes.
- Fixed transient `NEVPNConnectionErrorDomain` code 12 toast/error banner on the first connect
  after an app update by tracking `lastLaunchedBuildKey`, recycling stale tunnel sessions with
  a brief delay, and quietly auto-reconnecting on initial transient failure.

### Pure-Swift cleanup (Tailscale & legacy Go 312 removed)
- Removed Tailscale integration, legacy Go 312 bridge, `third_party/tsnet-ios/`, and
  `libtsnet.a` from the iOS project and GitHub Actions workflow, keeping only the pure-Swift
  `TsubasaCore` engine (smaller IPA and faster CI builds).
- Cleaned up `FakeIPPool` default filters by removing `+.ts.net`.

### UI cleanup
- Removed Japanese theme names/kana from `ShinkansenPalette` and `SettingsView`.
- Removed `许可与致谢`, `传输内核`, Tailscale controls, and duplicate routing/upload buttons
  across `DashboardView`, `NodesView`, `RulesView`, `ActivityView`, and `SettingsView`.
- Moved custom rules and direct CIDRs into searchable/filterable secondary pages and made
  recent domain decisions collapsible.

## [3.7.1] - 2026-12-29

### Force-quit backfill/repair stop
- Added `StreamConn.farewell` (`fGone`) on client teardown, reconnect, and stale-token replies
  across `TsubasaEngine` and `MeshRuntime` (never sending `KeepOver` to older v310 servers).
- Hardened `TsubasaStream.reset` to immediately close read/write state, clear buffered queues
  and observers, and reject further data in `ingestData` once reset.
- Added `LocalTCPBridge` Zero-Window Probe (`1s` x `6`) and tightened `.closeWait` idle timeout
  to `15s`, changing `LocalTCPBridge.stop()` to send `fReset(code: stopped)`.
- Added Go server-side silent-peer repair suppression (`StreamConn.Config.Silent`, bounded dead
  PTO probes, `reaper` silent cutoff, `ackLoop`/`fecLoops` quiet-peer gating, `closeStreamsFor`,
  unknown-token `Farewell` replies, and `hub.deliverTo` gone check).

### iOS Mesh routing in Rule Mode
- Unified `protectedIncludedCIDRs` (`tunNet`, FakeIP `198.18.0.0/16` when enabled, active Mesh
  `/32` routes, and Tailscale routes) and subtracted them via `IPv4CIDR.subtract` from
  `privateLANs` as well as all Rule Mode `directCIDRs`, `customCIDRRules`, and `geoipCNCIDRs`,
  fixing imported `10.0.0.0/8` direct rules bypassing `utun` for Mesh hosts like `10.212.37.224:18080`.
- Added `dns.searchDomains = ["internal"]` when Mesh routes are active without altering Global
  mode DNS behavior.

## [3.7.0] - 2026-12-28

### iOS Mesh routing + stream reliability aligned with upstream v3.5.0
- Backported upstream `theslugger/yamabiko-slugger` v3.5.0 (`0d5e0f2`) stream reliability
  fixes into `StreamConn` and `StreamBBR`: upload/download ACK queue separation, paced pure-ACK
  reports, BBR `unheard` return-path accounting and FIFO expired-stream handling. These
  address asymmetric downstream stalls where the server retransmits while the app has
  received zero payload bytes.
- Replaced the fork's broad `10.0.0.0/8` included route with upstream's exact active Mesh
  inside `/32` routes, carved out of `10.0.0.0/8` excluded routes. NEIPv4 settings are
  refreshed whenever Mesh inside CIDRs change, so Safari private-address traffic is actually
  delivered to utun and intercepted before the proxy rule engine.

## [3.6.9] - 2026-12-28

### Persistent TUN/Mesh route trace
- Added bounded `TunnelTraceLog` (64 events + counters), independent of the chatty 120-line
  core ring: raw private SYN at utun ingress, candidate at GoMeshBackend boundary (including
  inactive state), MeshManager address match/mismatch, stream open success/failure and
  actual ipv4 included/excluded routes.
- Diagnostic upload requests `route-trace` via IPC and includes RouteTrace even after long
  uptimes, preventing background Tailscale/tunnel logs from evicting the one HTTP SYN event.

## [3.6.8] - 2026-12-28

### Mesh route classification diagnostics
- The native Mesh interceptor is evaluated before domain/IP rules; no separate `tsubasa`
  rule kind is needed or added. `10.212.37.224` should never enter the proxy rule engine.
- Log every private TCP SYN candidate at the GoMeshBackend boundary (`mesh-route: TUN SYN
  candidate ... active=true`) and when MeshManager sees a private destination but does not
  classify it as a current inside IP (`mesh-route: private SYN not a current inside IP`).
- Diagnostic upload refreshes and includes up to 16 RecentFlows with action/address/rule/bytes,
  so a phone report can prove whether the HTTP request entered Mesh or the primary proxy path.

## [3.6.7] - 2026-12-28

### Persistent desired connection / automatic recovery
- Persist explicit connect/disconnect intent. Unexpected packet-tunnel termination (including
  `NEVPNConnectionErrorDomain` code 12) now triggers bounded in-process retries (0.8 s,
  2.5 s, 6 s, at most three), with a fresh budget when the app returns to foreground.
  Explicit disconnect clears intent and cancels retries; node switches stay suppressed as
  planned teardown. On-Demand remains the background recovery mechanism.
- Build54 evidence captured the actual RustDesk target as Tailscale `100.114.24.76:21118`
  (`tailscale tcp`), with no Mesh SYN to `10.212.37.224`; this release adds no fake bypass
  and relies on the existing Mesh tracing to verify the correct destination after retest.

## [3.6.6] - 2026-12-28

### IPv6 IP-rule diagnostics
- Added `IP-CIDR6` / `IP6-CIDR` preservation in Clash rule-list and module parsers and the
  `cidr6` native rule kind, including compressed provider payload round-tripping.
- Domain/IP diagnostic now accepts IPv6 literals (`2001:db8::1`, `[2001:db8::1]:443`), matches
  ordered IPv6 CIDRs, imported IPv6 direct CIDRs and `GEOIP:PRIVATE` before final `MATCH`.
  Packet routing remains the documented IPv4-only tunnel; this extends the rule/diagnostic
  layer so IPv6 rules are visible and do not silently report as fallback.

## [3.6.5] - 2026-12-28

### Diagnostics and stability
- Domain/IP routing diagnostics now accept an IPv4 literal (with optional port), evaluate
  ordered `IP-CIDR`, `GEOIP`, imported direct-CIDR and final `MATCH` rules correctly, and
  can reuse an observed domain's cached A records for IP-rule diagnosis.
- iPhone manual connect/disconnect/node switch now marks the old tunnel teardown as planned,
  waits up to 5 s for it to settle, refuses to start a new session on top of a still-closing
  one, and records the underlying NSError domain/code for genuine unexpected disconnects.
- Transient XPC/loopback cancellation during deliberate teardown stays in IPC diagnostics
  instead of being appended to the user-visible Error Logs.
- Mesh bridge adds opt-in core-log tracing for intercepted TCP SYNs, stream opens/failures
  and UDP flow opens/failures to diagnose the remaining iPhone RustDesk reachability gap.

## [3.6.4] - 2026-12-28

### Reliability / iOS background connectivity
- Enabled a system-managed connect-on-demand rule for the packet tunnel, so an extension
  termination or transient NetworkExtension failure is recovered without waiting for the
  foreground UI. Explicit Disconnect and node switching persist `isOnDemandEnabled = false`
  before stopping the old session; a user-initiated disconnect never restarts itself.
- Stopped routine NAT keepalives from waking the 25 ms fast timer for 5.5 s each in the
  background. The mesh maintenance timer now runs at 1 Hz, pauses during NE device sleep,
  and resumes immediately on wake.

### Tsubasa Mesh / RustDesk
- Fixed stale/revoked iOS mesh identities: a persisted `out`/`late` member is archived and
  re-joins automatically with the fresh subscription invitation instead of displaying a
  misleading connected status and silently dropping traffic.
- Added a bounded iOS Mesh UDP relay (`MeshUDPBridge`) over Go-compatible datagram streams,
  complementing the existing TCP bridge. UDP to a peer's inside IP is no longer silently
  discarded, covering RustDesk's local UDP transport (21119) as well as TCP (21118).
- Disabled third-party BitTorrent-DHT background peer lookup on iOS. Direct addresses and
  mesh relays remain available, without periodic external DHT queries when a peer is absent.

---

## [3.2.0] - 2026-12-24

### Post-Quantum Hybrid Handshake (`CapPQ` / FIPS 203 ML-KEM-768)
- Implemented clean-room FIPS 203 final **ML-KEM-768** + FIPS 202 **Keccak / SHA3 / SHAKE** natively across all four clients with **zero new external dependencies**:
  - **iOS 17+ & macOS 14+ (`packages/TsubasaCore`)**: Constant-time C99 implementation in `CTsubasaGF/{keccak.c,mlkem768.c,include/CTsubasaPQ.h}` with Swift wrapper `MLKEM768.swift` and `memset_s` secret zeroization.
  - **Android (`android/tsubasa-core`)**: Pure Kotlin/JVM implementation (`Keccak.kt`, `MLKEM768.kt`), zero NDK/CGO and zero new Gradle dependencies.
  - **Windows (`windows/crates/tsubasa-core`)**: Pure Rust implementation (`crypto/{keccak.rs,mlkem768.rs}`), heap-boxed for Windows 1 MiB stack safety and volatile-zeroized on `Drop`, zero new Cargo crates.
- Verified byte-exact against Go `1.27.4` FIPS 140-3 CAST vectors (including `ByteDecode_12` `< 3329` modulus rejection and constant-time implicit reject).
- Added full **`CapPQ` (`1<<7`)** dual-phase AEAD upgrade support across all four clients: both two-step **`TypeKEM (0x0E)`** FEC-coded upgrades on `-obfs` UDP / lossless `14+13+confirm` TCP-TLS links and **1-RTT `HybridInitiator`** ML-KEM-768 + X25519 hybrid handshakes under `-look quic` / `-look tls`, with automatic phase-0 classical fallback when `CapPQ` is disabled (`Config.DisablePQ` / `pq=0`).

### Chrome 158 Browser Mimicry (`-look quic` & `-look tls`)
- Implemented native Chrome 158 QUIC v1 & TLS 1.3 mimicry across all four clients (`packages/TsubasaCore/Sources/TsubasaCore/Mimic/`, `android/tsubasa-core/.../mimic/`, `windows/crates/tsubasa-core/src/mimic/`) and `scripts/install-node.sh` (`--look quic --look-site www.cloudflare.com:443`).
- Embedded exact Chrome 158 `X25519MLKEM768`/ECH ClientHello templates (`quic_clienthello_158.hex` 1,913 B and `tls_clienthello_158.hex` 1,912 B), RFC 9001 QUIC v1 Initial protection, coalesced RX & loss recovery (`Resend`, 64 B `helloTail` recovery, `FlightRepeat`), asymmetric 9 B C→S / 1 B S→C `MimicDataShaper` (AES-128-ECB), and parallel `PathJoin` across extra UDP paths and port hops.
- Added REALITY-style raw TCP Chrome TLS 1.3 mimicry (`-look tls` / `-tcp-listen` under `-look quic`) with AES-256-CTR record framing requiring **zero local VPS TLS certificates** (unauthenticated probes are forwarded to `--look-site`, default `www.cloudflare.com:443`).

### Fake-TCP Transport (Linux Server & Desktop Clients)
- **Linux Server (`third_party/tsubasa/` & `scripts/install-node.sh`)**: Added triple-stack **`-faketcp-listen`** (`RunTripleTunServer` serving UDP + TCP/TLS + Fake-TCP simultaneously over a single shared `tunHub`, preserving `synGate` + gVisor `sitestack` active-probe forwarding under `-look quic`, plus distinct-port `RunDualUDPFakeTCPServer`) and `scripts/install-node.sh --faketcp-port <port|first-last>` (strictly validated `<= 64` ports, non-overlapping with `--port`/`--tcp-port`, firewall rules, dual share links, and `--upgrade` support).
- **Portable Fake-TCP Core**: Implemented IPv4+TCP framing/checksums, Windows-desktop stack look, RFC 5961 RST resistance, `SynToken`/`SynGate` (±2 m skew + cross-IP protection), `TLSSegments` (1,400 B segments + 5 B `RecordShaper`), and `AutoWire` (`faketcp-auto`) in Swift (`TsubasaCore/FakeTCP/`) and Rust (`tsubasa-core/src/faketcp/`).
- **macOS Root TUN Daemon (`YamabikoDaemon/FakeTCPTransport.swift`)**: Added XNU privileged backend strictly gated on `geteuid() == 0` (`SOCK_RAW` + `IP_HDRINCL` TX, kernel-filtered `/dev/bpf*` + `BIOCSETF` RX, and ref-counted `pfctl -E`/`-X` anchor RST drop that never flushes the main `pf` ruleset and cleans up on disconnect/`SIGINT`/`SIGTERM`).
- **Windows Admin Service (`yamabiko-daemon/src/faketcp_win.rs` & `service_win.rs`)**: Added dynamic `LoadLibraryExW` FFI loader for optional user-supplied official WHQL-signed **WinDivert 2.2+** (`WinDivert.dll` + `WinDivert64.sys`) staged alongside `yamabiko-daemon.exe` inside Admin-only `%ProgramFiles%\Yamabiko\Service\` (symlink/reparse rejected, zero `PATH` fallback; **never bundled** in PolyForm releases due to LGPLv3/GPLv2 licensing).
- **Graceful Fallback**: Non-root macOS Proxy Mode, non-elevated/WinDivert-absent Windows, sandboxed iOS (`NEPacketTunnelProvider`), and non-root Android (`VpnService`) gracefully fall back to UDP / TCP-TLS while retaining full Chrome 158 `-look quic` / `-look tls` + `CapPQ` support.

### Wire v2 Parity, `tsubasa://` URIs, Interop & Release Versioning
- Wired **`SayAddrs`** (`FieldAddrs4`/`FieldAddrs6`) on connect and seamless make-before-break **`SayInPlaceOf`** (`FieldPlace`) on re-handshake across Swift, Kotlin, and Rust.
- Updated `tsubasa://` URI import/export and all four native client UIs to support upstream `-link` parameters (`look=quic|tls`, `sni=`/`look_name=`, `ip=` alias for `tun=`, `faketcp=`, `pq=`, `transport=faketcp|faketcp-auto`), while preserving full backward compatibility with `obfs=quic|dtls|tls|none`.
- Expanded `third_party/tsubasa/tools/interopserver/` with 5 live v3.2.0 test endpoints (`no_pq_port`, `look_quic_port`, `look_quic_lossy_port`, `look_quic_v1_reject_port`, `look_tls_port`) verified across Swift, Kotlin, and Rust live interop suites.
- Bumped client versions to **`3.2.0`** (build **`34`** on iOS/macOS/Android) and native engine versions to `3.2.0-swift`, `3.2.0-kotlin`, and `3.2.0-rust`.

---

## [3.1.1] - 2026-12-24

### Public Release (`theslugger/yamabiko-slugger`), Unsigned iOS IPA & Quick Start Docs
- Published the repository under **`theslugger/yamabiko-slugger`** (`https://github.com/theslugger/yamabiko-slugger`) and bumped client release versions across iOS, macOS, Android, and Windows to **`3.1.1`**.
- Added **`Yamabiko-iOS-v3.1.1-unsigned.ipa`** to `.github/workflows/release.yml` (and updated `.github/workflows/build-ios.yml`) with bundled PolyForm `LICENSE`, `NOTICE`, and `THIRD_PARTY_NOTICES.md`, plus ad-hoc-embedded `Network Extensions (packet-tunnel-provider)` entitlements for direct TrollStore installation and clean re-signing with paid Apple Developer certificates (Feather / ESign / Sideloadly / Xcode).
- Made iOS bundle/extension runtime identifiers (`VPNManager.swift` & `PacketTunnelProvider.swift`) derive dynamically from `Bundle.main.bundleIdentifier` with zero hardcoded App Group dependency so self-signing across arbitrary `<your.bundle.id>` + `<your.bundle.id>.tunnel` (with or without `group.<your.bundle.id>`) works out-of-the-box without recompiling.
- Added prominent bilingual **"Quick Start: Deploy & Connect in 3 Minutes"** / **"快速开始：3 分钟自建部署与使用"** sections to `README.md` and `README.zh-CN.md`, and direct `curl` installer download commands to `docs/server-setup.md` and `docs/server-setup-guide.md`.

### Legal, Attribution & Community Health
- Added root [LICENSE](LICENSE) (**PolyForm Noncommercial License 1.0.0**, verbatim copy of `third_party/tsubasa/LICENSE`), [NOTICE](NOTICE) preserving verbatim `Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)` and transparently attributing reused `AFK-in-RL/yamabiko` icon assets alongside the unofficial-client non-endorsement disclaimer, and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (covering `AFK-in-RL/tsubasa`, `AFK-in-RL/yamabiko`, WireGuard LLC Wintun Prebuilt Binaries License, `gaoyifan/china-operator-ip` MIT, Rust crates, Go modules, and Android dependencies).
- Added [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) (Contributor Covenant 2.1), [CHANGELOG.md](CHANGELOG.md), and GitHub issue/PR templates.
- Bundled `LICENSE`, `NOTICE`, and `THIRD_PARTY_NOTICES.md` (plus Wintun `LICENSE.txt` on Windows) into macOS `.app`/`.dmg`, Windows Portable ZIP & Inno Setup installer, Android APK assets, and `/usr/local/share/doc/tsubasa/` on Linux servers, and added in-app License & Attribution sections across all four client UIs.
- Added `SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0` headers across native core libraries, `third_party/tsubasa/tools/interopserver/`, and `scripts/`.

### GeoIP Dataset Migration (`MIT License`)
- Migrated `scripts/update-rules.py`, embedded `SplitRuleData.{swift,kt,rs}`, and runtime Rule Mode updaters across Apple, Android, and Windows from `Loyalsoldier/geoip` (`CC-BY-SA-4.0`) to **`gaoyifan/china-operator-ip`** (`MIT License`, `ip-lists/china.txt`: 4,111 collapsed IPv4 CIDRs covering 285,107,711 IPv4 addresses; mobile bypass coverage `98.16%` on iOS `<= /18`, `98.89%` on Android 13+ `<= /19`, `97.19%` on Android 8–12 `<= /17`).
- Added prefix security guards rejecting prefixes `< /8`, default routes, and RFC 1918 / loopback / link-local / CGNAT / multicast ranges in both `scripts/update-rules.py` and client runtime auto-updaters.

### Server & Node Installer (`310.34-yamabiko`)
- Upgraded vendored `third_party/tsubasa/` and `scripts/install-node.sh` from `310.29-yamabiko` to **`310.34-yamabiko`** (wire-compatible Wire Protocol v2).
- Hardened `relay/masquerade.go` with bounded reverse-proxy concurrency semaphore and read/write deadlines.
- Hardened `scripts/install-node.sh`: pinned upstream `v310.34` commit SHA, Go tarball SHA-256 verification against `go.dev/dl/?mode=json`, `GOTOOLCHAIN=local`, strict CLI input validation, `mktemp -d` (`0700`) temp handling, `umask 077` secret file creation, UFW `tsub0` route allow rules, and full `--uninstall` zram/swap cleanup.

### Security Hardening (Desktop, Mobile & Repo Hygiene)
- **macOS & Windows Control API (`127.0.0.1:19301`)**: Required 256-bit cryptographically random `Authorization: Bearer` tokens stored in restricted files, strict `Host` validation, rejection of `Origin`/`Sec-Fetch-Site` headers (blocking browser CSRF & DNS rebinding), bounded HTTP body parsing (fixing negative `Content-Length` crash on macOS), and strict validation of `tunAddr`/`dns`/`server` inputs.
- **Windows Service & Driver Security**: Eliminated `cmd.exe /C` service installation injection and user-writable SYSTEM binary LPE by installing `YamabikoService` under Admin-only `%ProgramFiles%\Yamabiko\Service\` via Win32 SCM APIs, verifying `wintun.dll` SHA-256 without PATH fallback, resolving explicit `%SystemRoot%\System32\netsh.exe`, and switching Inno Setup to `PrivilegesRequired=admin`.
- **macOS Helper & Storage**: Added SHA-256 verification before privileged helper installation, graceful `launchctl bootout`, `0600` permissions on `config.json`, secret redaction in `CustomDebugStringConvertible`, and `.private` unified log redaction.
- **Android**: Added interactive Material 3 confirmation dialog before importing/activating `tsubasa://` deep links, validated `packageName` regex in `RootHelper`, redacted secrets in `NodeConfig`/`TsubasaConfig` `toString()`, and enabled fail-closed CI release signing.
- **Repo Hygiene**: Expanded `.gitignore` with certificate/key/binary/IDE/Xcode/environment patterns (`*.pem`, `*.p8`, `*.pfx`, `*.crt`, `*.ipa`, `*.dmg`, `*.exe`, `*.msi`, `*.dll`, `*.xcarchive`, `*.dSYM`, `*.xcuserstate`, `xcuserdata/`, `DerivedData/`, `.swiftpm/`, `.env`, `.env.*`, `*.log`, `Local.xcconfig`, `.vscode/`, `.idea/`, `Thumbs.db`).

### Cross-Platform Routing, DNS Privacy & Parity
- Added a canonical 61-domain overseas proxy fast-path and optional **Strict Privacy DNS** mode across Apple, Android, and Windows so common overseas domains bypass plaintext domestic DNS queries with zero probe latency.
- Unified `AAAA` (28) / `SVCB` (64) / `HTTPS` (65) suppression and truncated (`TC=1`) UDP DNS cache skipping across all three native engines.
- Fixed Windows `tsubasa://` URI parity (`hop=off|none`, `tun=`, blocking `&insecure=1` override when `sni=` is set), WinTun RFC 1918 / link-local / CGNAT bypass routes, 60 ms remote DNS buffer timer + `extract_min_ttl`, live Rule↔Global `LocalTCPBridge` DNS sync, and intermittent Rust ↔ Go interop EOF race.
- Fixed Android blocking `InetAddress.getByName` in `YamabikoVpnService` and API <33 Global Mode LAN excludes.

### CI & Documentation
- Added public-safe GitHub-hosted `.github/workflows/ci.yml` covering Go, Apple Swift, Android Kotlin, Windows Rust, script linting, and license/notice compliance checks.
- Hardened build/release/rule-update workflows (GitHub-hosted defaults, minimal `permissions`, dynamic versioning, PR-based rule updates, dynamic `CHANGELOG.md` release notes).
- Rewrote bilingual `README.md` / `README.zh-CN.md` and `docs/server-setup-guide.md` / `docs/server-setup.md` for `v3.1.0` / Wire Protocol v2 / `310.34-yamabiko`.

---

## [3.1.0] — 2026-12-23

> **Breaking Change — Wire Protocol v2**: All `v3.1.0` clients require **Wire Protocol v2** (`min=2, max=2`) and refuse connections to older Wire v1 (`v3.0.x` / `v2.x` / `v1.0.0-rc.*`) servers. Existing nodes must be upgraded with `scripts/install-node.sh --upgrade --allow-protocol-upgrade`.

### Added
- Upgraded full stack (Apple Swift, Android Kotlin, Windows Rust, vendored `third_party/tsubasa`, and `scripts/install-node.sh`) to **`tsubasa v310.29` (Wire Protocol v2)**.
- Stabilized steady stream path selection under multi-path load and added Careful Resume transfer-rate stabilization on the server.
- Tuned low-memory VPS (`<= 600 MiB` RAM) setup in `scripts/install-node.sh` with capped LZ4 zram (`128M` / `96M` `mem_limit`) and `GOMEMLIMIT=140MiB GOGC=50`.
- Added `PYTHONUTF8=1` handling for `install-node.sh --status` on non-UTF-8 VPS locales.

---

## [3.0.1] — 2026-12-20

### Changed
- Aligned full stack strictly to upstream `tsubasa 1.0.0-rc.3` rebuilt (`a17fa40`), including `v300.04`–`v301.01` `stripeCount` reap fixes, zero-allocation frame parsing, zero-copy FEC encoding, and XCTest alignment.

---

## [3.0.0] — 2026-12-20

### Added
- Upgraded full stack to `tsubasa 1.0.0-rc.3` **stripe-streams** with 4-path sharding across Swift, Kotlin, and Rust.
- Added C ARM64 NEON / EOR3 SIMD GF(256) acceleration kernel (`packages/TsubasaCore/Sources/CTsubasaGF/gf256_neon.c`) for Apple Silicon / iOS.
- Fixed Windows stripe unit test timer granularity and stamped `3.0.0` in Windows Inno Setup packaging.

---

## [2.2.8] — 2026-12-19

### Performance & Fixes
- Restored 110+ Mbps sustained throughput via 4-path sharded Streams, `utun` batch caps, TCP SACK/Timestamps in `LocalTCPBridge`, and high-loss UDP fallback fixes.
- Fixed Swift `StreamBBR` spurious-loss rollback scaling by fold bucket.

---

## [2.2.7] — 2026-12-18

### Performance
- Boosted UDP + Streams throughput to 120+ Mbps via BBRv3 fast ramp, BDP fate folding, and iOS bridge packet batching.

---

## [2.2.6] — 2026-12-18

### Fixed
- Resolved TCP/TLS speedtest disconnects, iOS NetworkExtension Jetsam memory leak, and BBR 5G cellular stall conditions.

---

## [2.2.5] — 2026-12-18

### Changed
- Upgraded full stack (Apple, Android, Windows, and vendored server) to `tsubasa v1.0.0-rc.2.5`.

---

## [2.2.0] — 2026-12-17

### Added
- Upgraded full stack to `tsubasa v1.0.0-rc.2.1` **Streams** (BBR + Tail-FEC), `LocalTCPBridge`, SplitMix64 FEC, and full-stack idle quiescence / 0 Hz adaptive timers for mobile battery life.
- Added one-click Linux server deployment script (`scripts/install-node.sh`) and initial server setup documentation.
- Added instant ICMPv6 unreachable handling (`Refuser6`) on IPv4-only tunnels and fixed `10.0.0.0/8` overlap and `StreamConn` deadlocks.

---

## [2.1.1] & [2.1.0] — 2026-12-15

### Added
- Added **Rule Mode** split routing across all clients with automated weekly rule updates, seamless handoff, and one-tap node switching.
- Added automated macOS system proxy management in Proxy Mode, `.dmg` packaging, and unified GitHub Actions release workflow.
- Added Windows native desktop client (**Rust + GPUI + `yamabiko-daemon` + WinTun**).

---

## [2.0.0] — 2026-12-15

### Added
- Rebuilt iOS and macOS around the native Swift `TsubasaCore` engine and shared `YamabikoShared` UI package (replacing the initial `v1.0.5`–`v1.0.6` iOS MyGo prototype).
- Added native Kotlin `tsubasa-core` + Jetpack Compose Material 3 Android client.
- Added multi-path cellular failover, `SHAPECFG` + Calibrator tuning, O(1) path estimator rings, and high-throughput packet batching.
