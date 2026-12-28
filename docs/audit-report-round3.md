# Build 54 新诊断证据（2026-12-28 第三轮）

## 1. 新上传报告

面板 `client_error_logs` id 14，上传时间 2026-12-28 17:24:32（Asia/Shanghai），版本 **3.6.5 (b54)**，大小 8102 字节。报告增加的结构化字段已生效：

- `Status: 已连接`；
- `Telemetry: running=true transport=udp+bbr engine=3.6.5-swift uptime=134s ... headroom_mb=32.1`；
- `Mesh: 已入网 (Swift原生) · 本机 10.47.58.195 · 3 节点`；
- `MeshPeers: ... win-asu (直连 53ms)|10.212.37.224`。

核心日志显示 17:22:16 开始当前隧道、17:22:18 Mesh 附加成功、17:22:17 UDP/PQ 会话已连接。因此本次不是隧道未连上、Mesh 未入网或 Windows 不在线。

## 2. RustDesk：手机实际连接的是 Tailscale 地址，而非 Tsubasa Mesh 地址

报告核心日志明确记录：

```text
17:22:28 tailscale tcp 100.114.24.76:21118 (cidr:100.64.0.0/10)
17:22:29 tailscale tcp 100.114.24.76:21118 (cidr:100.64.0.0/10)
```

- `100.114.24.76` 是本机 Windows 的 **Tailscale** 地址（`yamabiko-ios` 为 `100.94.255.78`）；Mesh 中 `win-asu` 是 `10.212.37.224`。
- 同期日志没有任何 `mesh-tcp: intercept SYN ... -> 10.212.37.224:21118`。Build 54 已包含该埋点，因此手机 RustDesk 实际发出的连接目标是 `100.114.24.76:21118`，被 Yamabiko 正确识别为 Tailscale 地址并转交 tsnet。
- Windows RustDesk SYSTEM 服务在 17:24:40 与 17:36:27 均记录来自 Tailscale 手机地址 `100.94.255.78` 的成功直连（连接 #961、#962）。没有来自 Mesh `10.47.58.195` 的 accept。
- 之前 macOS 独立 Swift Mesh 客户端从 `10.247.13.85` 到 `10.212.37.224:21118` 已获得 SYN-ACK，RustDesk 服务记录了真实连接 #955；因此 Mesh → Windows → RustDesk 21118 数据面可用。

### 手机端操作

1. 升级到最新 Build（56 / 3.6.7，包含通知要求的自动恢复与之前 IPv4/IPv6 诊断）。
2. 在 iPhone RustDesk 中删除或停用旧收藏/会话的 **`100.114.24.76`**，避免自动重连仍走 Tailscale。确认本次连接详情/历史目标是 **`10.212.37.224`**，不是 `100.114.24.76`、`100.94.*` 或 `100.64.0.0/10` 下的任何地址。
3. RustDesk 地址栏先填裸地址 `10.212.37.224`（默认直连端口 21118）；不要继续打开旧的 Tailscale 会话。确保 iOS 本地网络权限对 RustDesk、Yamabiko 开启。
4. 重新上传诊断：成功进入 Mesh 数据面时应出现 `mesh-tcp: intercept SYN 10.9.0.34:<port> -> 10.212.37.224:21118`，随后是 `mesh-tcp: opened stream 10.212.37.224:21118 as :21118`。若仍只出现 `tailscale tcp 100.114.24.76`，说明 RustDesk 仍在使用旧目标/自动重连，并未测试 Mesh IP。

## 3. 手动连接/断开与 NEVPNConnectionErrorDomain 12

新诊断 Error Logs：

```text
[2026-12-28T09:16:41Z] 连接失败：VPN会话失败，因为发生了内部错误。 [NEVPNConnectionErrorDomain 12]
```

- 本轮 NSError domain/code 记录生效。该条由 `fetchLastDisconnectError` 在非预期 disconnected 状态读出，不是这次立即 `startVPNTunnel()` 抛出的同步错误。
- code 12 表示 NetworkExtension 会话被系统以内部错误终止（公开工程实践里常见于扩展进程退出/被杀或更新；iOS 对扩展内存压力也可能走此路径）。仅凭该码仍不能区分 Jetsam、扩展崩溃或系统策略；Build 54 的归属诊断显示内存余量 32.1 MB，但那是新进程启动后的余量，不是被杀瞬间的峰值。
- 错误时间 17:16:41；新隧道日志从 17:22:16 开始，两者相隔约 5 分 35 秒。旧版 On-Demand 没有在用户发现错误前恢复；也可能用户回前台后才手动连接。

### Build 56 / 3.6.7 恢复增强

- 持久化用户期望连接状态 `desiredConnected`：连接前置 true，显式断开置 false 并取消重连。
- 非预期 disconnected/code 12 且仍期望连接时：提示“VPN 会话被系统中断，正在自动恢复…”，并执行最多三次退避重连（0.8 / 2.5 / 6 秒）；前台恢复时重新给予三次预算。
- 计划内节点切换继续抑制旧连接断开通知；On-Demand 仍是后台系统级恢复手段。
- 这提高系统终止后的恢复能力；若 code 12 来自重复的扩展崩溃/内存峰值，仍需下一次报告附带被杀前日志或 iOS JetsamEvent 才能消除触发源。

## 4. 状态

- RustDesk 项当前证据指向测试目标错误，不是 Mesh TCP 数据面失败；待用户改用 Mesh 地址并在 Build 56 上传带 `mesh-tcp: intercept SYN` 的记录闭环。
- 自动恢复由 Build 56 发布后真机复测。
- 面板清理、IPv4/IPv6 诊断已在 Build 55/56 保留。
- 发布回验：提交 `d22b60b`；GitHub Actions `52268997173` 结论 `success`（Swift 测试、Archive、IPA 校验、签名、OTA 全部成功）；在线页面 `版本 3.6.7 (Build 56)`，构建时间 `2026-12-28 17:58:43`。回下载 IPA 14,764,699 字节，SHA-256 `cecc850ae030deebc98677aa4ded351d4d77c24794403e771d1c16e190e59ab4`，主 App 与扩展均为 `3.6.7 / 56` 并含本地网络用途声明。留档 `dist/ios-arm64/Yamabiko-iOS-v3.6.7-b56.ipa`。
