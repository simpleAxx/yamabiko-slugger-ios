# Yamabiko Build 53 真机复测问题处理（2026-12-28 第二轮）

## 1. 输入证据

- iPhone 新上传诊断：面板 `client_error_logs` id 12（16:34:59）与 id 13（16:40:57），均为 `3.6.4 (b53)`。
- 面板 Mesh 拓扑：`iphone-f8ef44 = 10.47.58.195` 在线，`win-asu = 10.212.37.224` 在线，`jp-aliyun = 10.177.154.210` 在线；Windows API 和手机报告均显示双方直连。
- Windows RustDesk 服务日志：`Direct server listening on: Some(Ok([::]:21118))`；16:41、16:47、16:52 有来自本机 Tailscale 地址 `100.94.255.78` 的直连并进入真实 RustDesk 会话。
- 本机 RustDesk 用户级进程同时记录“启动 direct server 21118 权限不足”；端口由 SYSTEM 服务占用并正常工作，用户级重复启动失败不是服务未监听的证据。

## 2. RustDesk / Tsubasa Mesh

### 已完成的数据面验证

为使结论可复现，在 macOS 构建虚拟机使用与 iOS 同一份 `TsubasaCore` 源码编译独立 `MeshLab` 客户端，以新身份 `swift-lab` 入网，inside IP `10.247.13.85`。向 `win-asu` 的 `10.212.37.224:21118` 注入真实 IPv4/TCP SYN：

- `interceptTUNOutbound` 返回的 passthrough 为 0，说明包被 Mesh 数据面接管；
- Swift `LocalTCPBridge` 成功打开 Mesh talk，并交付 `10.212.37.224:21118 → 10.9.0.99:55123 flags=0x12` 的 SYN-ACK；
- Windows RustDesk SYSTEM 服务日志同时记录 `direct access from [::ffff:10.247.13.85]:23961`、`Connection opened from 10.247.13.85:23961`；
- 确认 Swift Mesh → Windows Go 适配器 → RustDesk 21118 的真实 TCP 通道可建立。测试身份随后已踢出并在面板清理。

### iPhone 仍失败的证据边界

- 抓取的服务日志时间窗里，手机到 RustDesk 的已接受连接只来自 Tailscale `100.94.255.78`，没有来自 Mesh inside `10.47.58.195` 的 RustDesk accept。
- 所以 Build 53 的核心阻断已不在“Swift 能否建立 Mesh TCP 流到 Windows 21118”；剩余缺口在手机端发起/路由到 Mesh 地址这一段。现有上传报告没有记录 LocalTCPBridge 是否看到目标为 `10.212.37.224:21118` 的 SYN，无法再细分是 RustDesk 未把连接送进隧道、iOS 对 RFC1918 地址的本地网络隐私限制，还是应用内地址格式。

### Build 54 的处理

- 分别在主 App 与 PacketTunnel 的 Info.plist 添加 `NSLocalNetworkUsageDescription`。此前仅有 ATS `NSAllowsLocalNetworking`，没有本地网络隐私用途声明；iOS 14+ 对局域网私网地址访问要求该声明。安装后 iOS 可以正常显示/授予本地网络权限。
- MeshManager 接通顶层日志，新增：`mesh-tcp: intercept SYN 源 → 目标`、`mesh-tcp: opened stream`、`mesh-tcp: open ... failed`、`mesh-udp: opened/closed/open failed`。诊断报告增加 Telemetry（运行内核、真实余量、载荷字节）和 Mesh/MeshPeers 状态。
- 真机测试建议：RustDesk 地址栏先只填 Windows inside IP `10.212.37.224`（不附加 `:21118`，使用其默认直连端口）；同时检查 iOS「设置 → 隐私与安全 → 本地网络」中 RustDesk 与 Yamabiko 是否允许。若仍失败，安装 Build 54 后再次在 App 内上传日志，重点看是否出现 `mesh-tcp: intercept SYN`。

## 3. IPv4 / CIDR 分流诊断

根因确认：`CustomRuleEngine.evaluate(domain:)` 只调用域名表与 MATCH，从未解析输入为 IPv4，也未执行 `IPRule`；因此任意 IP 输入都落到“兜底”。

修复：

- 接受 IPv4 与 `IPv4:port`，按完整规则顺序评估 `IP-CIDR`（含 `no-resolve` 对字面 IP 生效）、`GEOIP:CN/GOOGLE/PRIVATE`、导入的 direct CIDRs、MATCH。
- 对曾经实际解析过的域名缓存其 A 记录；测试该域名时复用最近 IPv4，从而能显示排在前面的 IP 规则命中。
- 诊断界面文案改为“域名 / IPv4”，占位示例增加 `8.8.8.8`。
- 新增 `DomainDiagnosticTests`：CIDR 优先于 MATCH、带端口、no-resolve、direct CIDR、GEOIP、域名规则隔离、已观测域名复用解析地址。GitHub macOS runner Swift 单元测试通过。

## 4. 手动连接/断开偶发报错

Build 53 报告实际记录：

- 16:25:51 系统内部错误一次；
- 16:31:04、16:35:58 是 `XPC 空响应 | Loopback 已取消`，发生于会话切换/轮询竞态。

代码核查与修复：

- 节点切换/重连时会主动停止旧隧道，但旧代码未标记这是计划内停止；旧连接的 disconnected 通知可被误判为意外故障并读取陈旧的系统错误。现在设置 `plannedStopInProgress` 与用户意图标志，旧会话停止期间禁止弹出意外断开错误。
- 等待旧会话完全 disconnected 的窗口由 3 秒增至 5 秒；仍未结束时提示稍后重试，不再把新会话叠在正在关闭的旧会话上制造内部错误。
- XPC 空响应、loopback 请求被取消属于停止扩展时的瞬时传输现象；只保留在 IPC 诊断字段，不再追加到 App 的上传 Error Logs。
- 真正非预期断开仍会上报，并在日志中附加 NSError domain/code，便于下一轮定位。

## 5. 面板：清理被踢出节点记录

代码位置：面板主机 `/opt/stacks/tsubasa-panel/{panel.py,index.html}`；修改前备份 `*.bak-meshdelete-20261228`，工作副本保存在 `ops/tsubasa-panel/`。

- 修复 `mesh show` 两列 `out` 行的解析，原先把 `out` 当成 IP 导致权限列为空。
- `GET /mesh` 支持隐藏已清理的吊销墓碑并返回 `hidden_tombstones` 数量。
- 新增 `POST /mesh/delete`，只允许清理 `out` 记录；活动节点仍必须走“踢出”，主控节点受保护。
- 面板对失效行显示“已失效 / 已踢出”和“删除记录”按钮，活动节点仍显示权限和“踢出”。
- 已实际清理 7 条历史墓碑，面板现仅显示 4 个有效成员：de-oracle、iphone-f8ef44、jp-aliyun、win-asu。
- 协议边界：Mesh 的吊销是签名 append-only 墓碑，用来防止旧密钥身份重放；物理删除本地条目会被其它节点同步回来。因此这里删除的是**面板中的失效记录**，不是伪造/破坏底层 CRDT 安全状态；界面确认框和审计日志均说明这一点。

## 6. 发布

- 版本：`3.6.5`，Build `54`；代码提交 `0c2534b`。
- GitHub Actions：`52261438056`，结论 `success`；Swift 单元测试、Release archive、IPA 权限校验、Apple 签名、OTA 上传全部成功。
- 在线页面回验：`版本 3.6.5 (Build 54)`，构建时间 `2026-12-28 17:09:32`。回下载 IPA 为 14,747,451 字节，SHA-256 `c12ec912a580b0b31724e405597a1ffea055bb9ea9b234d968245743c2f0f18a`；主 App 与扩展均为 `3.6.5 / 54` 且都包含本地网络用途声明。本地留档 `dist/ios-arm64/Yamabiko-iOS-v3.6.5-b54.ipa`。

## 7. 附带发现

本轮保持监测到 Windows Go Mesh 的 `sent` 计数持续快速增长（例如 5 秒 +170 个 map 数据报），`jp-aliyun` 的 `/v1/map` digest 约每秒变化而暴露的四个活动节点 `said` 版本不变。它是真实存在的 Mesh 控制面放大现象，可能加剧移动网络/电量消耗，也可能与后续 RustDesk 时序有关；该现象独立于本轮四项修复，仍需继续定位产生 digest 变化的具体签名记录。

## 8. 目标补全：IPv6 CIDR 诊断（3.6.6 / Build 55）

首版 Build 54 已覆盖 IPv4/IPv4:port；目标中还包括 IPv6 CIDR，因此补充：

- 新增 `IPv6CIDR` 规范化与匹配，以及原生规则种类 `cidr6`；编辑器可选“IPv6 网段”，支持 `2001:db8::/32`。
- Clash YAML、远程规则列表、Quantumult X 模块解析保留 `IP-CIDR6` / `IP6-CIDR`，不再静默丢弃；压缩 provider payload 使用代码 `6` 往返保存 IPv6 规则。
- 诊断接受 IPv6 字面量、方括号与端口（`[2001:db8::1]:443`），按顺序命中 `IP-CIDR6`、IPv6 直连网段、`GEOIP:PRIVATE`，最后才是 `MATCH`。
- 边界：Yamabiko 的隧道数据面仍是 IPv4 单栈并主动拒绝 IPv6；本轮增加的是规则导入、计数和诊断准确性，不把 IPv6 变成新的代理出口。
- 新增 IPv6 CIDR6 顺序、方括号端口、PRIVATE、不匹配回退、压缩往返测试。Core 与 YamabikoShared 均在 VM 编译成功。测试过程中修正了测试调用的压缩接口归属以及 /33–/127 IPv6 掩码的 UInt8 溢出；最终 VM 独立可执行自检输出 `DOMAIN_TEST_OK`，GitHub runner 完整 Swift 测试（含 IPv4/IPv6 新用例）通过，随后进入 Release archive。
- 最终发布提交：`60e48af`；GitHub Actions：`52266346911`，结论 `success`；发布版本 `3.6.6 (Build 55)`。
- 在线回验：`版本 3.6.6 (Build 55)`，构建时间 `2026-12-28 17:41:37`。回下载 IPA 为 14,761,842 字节，SHA-256 `5e46624f599850442f902318cd5cb1a3532ab853c410d68b7aa9cdeaa5098fee`；主 App 与扩展均为 `3.6.6 / 55`，均包含本地网络用途声明。留档 `dist/ios-arm64/Yamabiko-iOS-v3.6.6-b55.ipa`。
