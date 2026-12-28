# Yamabiko 项目核查与发布记录（2026-12-28）

## 1. 归档

- 原始项目快照：`C:\Users\Asu\.gemini\antigravity\brain\723f865c-088c-48ee-b21f-4b806fb84404\scratch\yamabiko-push`。
- 新工作目录：`D:\yamabiko`。完整复制 821 个文件（含 `.git`、iOS/macOS/Android/Windows、共享 Swift 包、vendored Go 服务端、脚本和文档）；只读保留原目录。
- 根目录两份实测报告已归档至 `docs/audit-input/`；原工作目录中与本项目相关的 40 份补丁/部署脚本、面板快照和测试数据归档至 `audit-intake/prior-work/`。这些资料不进入应用源码提交。

## 2. 代码核查范围

| 子系统 | 核查内容 | 本次结果 |
|---|---|---|
| Swift 核心 `packages/TsubasaCore` | PQ/QUIC/TLS 握手、UDP 多路径、FEC/HARQ、BBR/Stream、DNS、规则与 MitM 接口、Mesh | 本机 macOS 工具链 `swift build` 成功；新 UDP Mesh 帧解析/回包测试通过 GitHub macOS runner |
| iOS App / Network Extension | 隧道配置、启动/休眠/唤醒、重连、Mesh 注入、后台轮询、On-Demand、日志上传 | 改动后由 GitHub Actions xcodebuild 编译、测试、签名并上传 OTA |
| Go 节点 `third_party/tsubasa` | 服务端监听、QUIC、Streams/Tail-FEC、Mesh relay 参考实现 | 静态比对上游 `v313.05`；实际节点 jp-aliyun/de-oracle 运行版本 313.05；未修改或重新部署节点二进制 |
| Android / Rust Windows 源码 | 文件与功能入口清点、与本次故障的关联 | 只读审阅；本次运行栈为 iOS Swift + 原生 Swift Mesh + Windows Go 适配器，未改这两个平台的源码 |
| RustDesk 本机端 | TCP/UDP 监听、网卡地址、防火墙 | TCP 21118 在 `[::]:21118` 监听；经 Windows mesh 适配器地址 `10.9.9.2:21118` 可建立连接；UDP 21119 在 `0.0.0.0:21119` 监听；入站规则启用 |

## 3. 三项重点问题

### 3.1 连接/组网后的异常大流量下载

**已核实的事实**

- 手机 Build 52 上传的诊断中，FEC 记录过 `inbound 25–33% → ask 1–2/gen`、`egress overhead` 最高到 `850%`，同时业务路径表常显示 0–0.9% 丢包。入站 FEC 统计与业务路径统计口径明显不一致，值得继续专项验证。
- 原 Swift Mesh 固定 500 ms 无条件维护节拍（2 Hz），每个 tick 检查所有会话、测量、直连候选与 gossip；未建立直连的已知 peer 还会每 15 秒走公网 BitTorrent DHT 查询。HEAD `ff968ed` 已经包含此前“双中继 gossip 风暴”的修复，本次没有证据表明该风暴仍在无限放大。
- `bytesDown/bytesUp` 是交付的应用载荷口径，不包含 FEC repair、重复 UDP 包、Mesh 数据面；因此不能被当成运营商/网卡计费的等价数字。
- 实时对照：本机既有 Go 代理进程（未改它的 de-oracle 会话）8.08 秒 WLAN 接收增量 162,379 B（约 20 KB/s），同期 VPN `bytes_down` 增量 137,396 B（约 17 KB/s），不是失控下载。Windows mesh-only 新进程空闲时 `yamabiko0` 接收保持 0，约 20 秒发送仅增加约 1 KB。

**本次处理**

- iOS 不再启用第三方公网 DHT 对缺失 peer 的后台查询；直连地址与 Mesh relay 保留。
- Mesh 维护从 2 Hz 降为 1 Hz，设备 NE sleep 时暂停，wake 时立即补一次维护。
- 每 25 秒的 NAT keepalive 不再把 25 ms 快速定时器唤醒 5.5 秒，降低后台 CPU/radio 活动（同时也服务于 3.3）。

**结论与待验证项**

现有证据不足以把用户观察到的全部“大流量下载”唯一归因于恶意放大，也不能宣称 FEC 的服务端行放大已根治。确定的 iOS 额外流量源已处理。若 Build 53 仍有异常，下一轮需在关闭 Mesh 与开启 Mesh、`fecEnabled=false` 与默认、`paths=1` 与 4 三组对照下，用路由器/网关的真实字节与 UDP 五元组抓包确认是业务服务器 Stream、FEC repair、Mesh 控制面还是外部流量。手机诊断里已有的 850% 数值建议作为首要专项。

### 3.2 Tsubasa 组网下手机无法连接本地 RustDesk

**根因证据**

1. 面板审计显示 00:05–00:08 管理员撤销了全部 Mesh 节点；jp-aliyun 服务日志明确为 `this node is one of the network no longer`。Windows/手机旧缓存均为 `out`。
2. 原 `GoMeshBackend.bootstrap()` 只要 `mgr.isActive` 为真就不处理新邀请；而 `isActive` 只表示主目录存在。于是被撤销/过期的持久身份永远不会换新证书。
3. 原 iOS Mesh 数据面只截获出向 TCP。去往 peer 的 UDP 被 `interceptTUNOutbound` 从普通代理路径拿走，却没有 UDP 终端处理；Windows Go 参考实现会完整处理 TCP 与 UDP。RustDesk 本地直连同时使用 TCP 21118 与 UDP 21119，因此 UDP 路径必然不通。
4. Windows mesh 适配器地址上的 RustDesk TCP 21118 本机实测可连；端口监听和防火墙不是当前阻断点。对端必须使用手机 Mesh 节点列表展示的 Windows inside IP，而不是物理局域网 IP、普通代理 TUN `10.9.0.x` 或 `10.0.0.1`。

**修复**

- `out` / `late` 身份自动归档旧身份并用订阅接口返回的新邀请重新入网；普通有效身份与进行中的首次入网不反复重建。
- 新增 `MeshUDPBridge`：按 IPv4 UDP 四元组懒建立 Mesh datagram stream，复用 Go 兼容的 `MeshDatagramCodec`，回程重组成 IPv4/UDP 交给系统 TUN。最多 96 个会话，120 秒空闲回收，打开流超时 4 秒。
- 保留现有 TCP Mesh bridge；新测试验证 UDP 解析、分片过滤、四元组反转及 IPv4 校验和。

**已实际恢复的测试拓扑**

- 仅在 admin 用户上重新打开 `allow_mesh=1`；普通用户未开启。
- jp-aliyun 旧身份已备份归档，以新身份入网，inside IP `10.177.154.210`，对外入口 `8.209.253.31:16100`；节点代理服务恢复 active，原有参数不变。
- Windows mesh-only Go 进程以新身份入网，inside IP `10.212.37.224`，运行版本 yamabiko 313.05；没有修改系统默认路由/本地 Tailscale，也没有动其它代理节点。
- 手机端尚需安装 Build 53 后实测：从节点页确认 `win-asu` 的新 inside IP，在 RustDesk 直连该地址。源码已处理旧 `iphone-f8ef44` 撤销身份不会自动换新的阻断。

### 3.3 App 后台一段时间后断开并显示“VPN 会话失败”

**证据**

- Build 52 的多份诊断含系统级“VPN会话失败，因为发生了内部错误。”；上次报告在 03:07 上传，核心环形日志只剩启动阶段，XPC/loopback 曾同时不可用。这是扩展进程已经不在/会话被系统终止的表现，不是 App 主动调用了断开。
- 主 App 的 `scenePhase` 只停 1 Hz 遥测，不会主动停 VPN。扩展原先没有 On-Demand；系统一旦终止会话只能等用户手动重连。
- 例行 keepalive 会重新唤醒 25 ms 定时器并运行 5.5 秒才回空闲；Mesh 2 Hz 也持续活动。这增加后台 CPU/唤醒，但不是已量化的 Jetsam 峰值证据。Build 52 平均扩展内存/真实终止原因没有现成样本。

**修复**

- 连接时配置全接口 `NEOnDemandRuleConnect` 并持久启用；系统终止扩展后可重新建立。用户主动断开或切换节点前先保存 `isOnDemandEnabled=false`，避免被规则立刻拉起旧会话。
- 去掉 routine keepalive 的快速定时器唤醒；Mesh 随 NE sleep 暂停、wake 恢复。
- 没有把 On-Demand 当作内存泄漏的证明。若 Build 53 仍在后台稳定复现，应使用新构建的 On-Demand 恢复记录、iOS 设置→隐私→分析与改进中的 JetsamEvent/`PacketTunnel` 崩溃报告确认是内存上限、扩展崩溃还是系统策略终止，再做内存预算裁剪。

## 4. 发布与复核

- 应用版本：`3.6.4`，Build `53`（覆盖更新保留配置）。
- 修复提交：`ef43670`；测试修正提交：`1470c5e`（仅测试文件，已包含在同一 CI 运行）。
- GitHub Actions `Build iOS IPA` 运行：`52253047577`，结论 `success`。Swift 单元测试（含新增 Mesh UDP 测试）、Release archive、IPA 结构/权限校验、Apple 临时证书签名、OTA 上传全部成功。
- GitHub 链接到具体运行：<https://github.com/simpleAxx/yamabiko-slugger-ios/actions/runs/52253047577>。
- 在线页面复核：`版本 3.6.4 (Build 53)`，构建时间 `2026-12-28 16:14:54`。
- 已从在线页面下载回验：14,736,894 字节，SHA-256 `6bf3982d2481e50e4539a4aef54f48cc4a7070fbeff53f814fe426f7cadb0b9f`；本地留档 `dist/ios-arm64/Yamabiko-iOS-v3.6.4-b53.ipa`。CI 日志含 `Signed and deployed OTA bundle on the same runner!`。
- 在线更新页：原 `serve-sub.999330.xyz` OTA 页面；不在此文档记录上传令牌或私有 slug。

## 5. 尚需真机确认的验收项

1. 在 iPhone Safari 打开原在线更新页，一键安装覆盖 Build 53；确认显示 3.6.4 (b53)。
2. 连接节点并保持 Mesh 开关开启：节点页应自动以新身份入网并显示 `win-asu` 的 `10.212.37.224`；旧 `out` 身份不应再让 UI 误报“已入网”而实际无流量。
3. 手机 RustDesk 直连该 Windows inside IP，分别确认画面/输入正常；如果仍失败，记录 RustDesk 发起连接的时间窗以及手机诊断日志中的 `mesh-udp: opened/closed` 和 `tunnel: stopTunnel reason=`。
4. App 退后台 30–60 分钟再回前台，确认状态保持已连接或系统已自动恢复；若仍出现系统内部错误，上传新诊断并从 iOS 分析数据导出同时间窗 `JetsamEvent`/`PacketTunnel` 崩溃报告，以区分内存上限、扩展崩溃和系统策略。
5. 如异常大流量仍出现，按第 3.1 节关闭 Mesh、单路径、关 FEC 做对照，并同时记录物理网卡字节；不能只比较应用内载荷计数。
