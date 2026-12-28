# Build 58：持久 TUN/Mesh 路由跟踪与发布说明

## 1. Build 57 新报告

- id 20（19:39:51，Build 57）与 id 21（19:59:33，Build 57）均显示 VPN/Mesh 已连接、win-asu 直连，但普通 120 行环形核心日志未保留目标为 `10.212.37.224:18080` 的候选 SYN；RecentFlows 也没有该目标。
- 报告覆盖更长 uptime 后，Tailscale/隧道周期日志会挤掉较早事件。仅凭“环形日志中没有”还不足以区分：
  1. utun 根本没收到浏览器 SYN；
  2. 收到并在候选点记录，但记录随后被普通日志淘汰。
- Windows HTTP 服务只记录到 Windows 本机地址 `10.9.9.2` 的 GET，以及独立 Swift Mesh 探针的 SYN/重置；没有手机 Mesh `10.47.58.195` 的请求。

## 2. 为什么诊断不放在本地 macOS VM 完成完整 IPA

通过本地 2222 端口的 macOS 虚拟机仅安装了 CommandLineTools（macOS SDK），缺少完整 Xcode.app、iOS 平台 SDK 的 xcrun 注册、XcodeGen、ldid、Go、Apple 签名身份及 provisioning profiles。该 VM 适合快速编译/自检 Swift 包（本次 Core 编译成功），但生成已签名 OTA IPA 所需的 Xcode archive/sign 流程在当前 VM 中没有工具与证书。项目此前已配置 GitHub macOS runner 使用加密仓库密钥自动签名上传，因此正式包继续走该流程。此次按用户要求重新核查了 VM，结论未变。

首次重试 Build 58 的运行 `52291095069` 在 GitHub 托管 runner 队列等待满约 15 分钟后被取消，属于排队超时，并未进入代码编译。重新触发运行 `52297385539` 后立即分配到 runner。

## 3. Build 58 持久诊断

- 新增 `TunnelTraceLog`（Core）：锁保护的计数器与最多 64 条事件，独立于 RingLogger，不会被 tsnet 噪声冲掉；上传时经 `route-trace` IPC 单独获取。
- `tun-rx`：在 PacketTunnelProvider 刚从 `packetFlow.readPackets` 得到 IPv4 包时记录发往 `10.*`（排除 `10.9.*`）的 TCP SYN，含源/目标/端口与长度。
- `route-config`：记录实际下发给 iOS 的 IPv4 included routes，以及 excluded 数量与所有 `10.*` 排除项。
- `mesh-backend`：GoMeshBackend 入口记录私网 SYN 候选与 manager active 状态；即使 manager 不活跃也会留痕。
- `mesh-classify`：MeshManager 记录地址匹配成功、或私网 SYN 不是当前 inside IP。
- `mesh-open-ok/fail`：记录 Mesh stream 打开结果。
- Diagnostic 上传刷新 Flows 后，再经 XPC/loopback 获取 RouteTrace，并在报告末尾以 `RouteTrace:` 输出。
- Build 57 二进制已确认包含上一轮 ring 埋点；本次持久事件不再依赖它。

## 4. 发布

- 版本 `3.6.9 (Build 58)`；提交 `b8c902e`。
- 重试 CI：`52297385539`，结论 `success`；Swift 测试、Release archive、IPA 校验、Apple 签名、OTA 上传全部成功。
- 在线回验：`3.6.9 (Build 58)`，构建时间 `2026-12-28 20:56:04`。回下载 IPA 14,780,460 字节，SHA-256 `c2bb7601dabe07cb1b36c5362c80e4163f9174c0f4f1d1a1b0b8566d6b9eb378`；主 App 与扩展均为 `3.6.9 / 58`，扩展二进制含 `TunnelTraceLog` 符号。留档 `dist/ios-arm64/Yamabiko-iOS-v3.6.9-b58.ipa`。
