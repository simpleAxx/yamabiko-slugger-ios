# 偶发偷跑流量与 iPhone Mesh 路由的上游对齐修复（2026-12-28 第六轮）

## 1. 上游核查

- 上游 `theslugger/yamabiko-slugger` 最新为 `0d5e0f2`（v3.5.0，2026-12-28 16:08），本次通过 `git fetch upstream main` 取得，不修改上游仓库。
- 上游 iOS `PacketTunnelProvider` 直接持有 `MeshManager`：`loadAndStart()` 后把状态中的 `insideCIDRs` 逐个下发为精确的 `10.a.b.c/32` included routes；再把这些 /32 从 `10.0.0.0/8` excluded LAN blocks 中精确挖出。Mesh 拓扑变化由 `onChanged` 触发 250ms 去抖的 `setTunnelNetworkSettings` 刷新。
- 本 fork 原来使用宽泛 `10.0.0.0/8` included，并直接从 excluded 中移除整个 10/8，Mesh 启动时也没有在 inside CIDR 出现后刷新路由。这与“MeshPeers 已显示直连，但浏览器 SYN 既不进 Mesh 后端也无主代理 Flow”的现象一致。普通规则表不参与 Mesh 分类，添加 tsubasa 规则选项无济于事。

## 2. 已实施

### 2.1 iPhone Mesh 路由

- `GoMeshBackend` 新增 `onCIDRsChanged`，在 manager 拓扑变化和加载完成后发布排序后的 insideCIDRs；同一列表去重。
- `PacketTunnelProvider` 保存最近一次有效 NE 参数，收到 CIDR 变化后去抖刷新设置；IPv4 included 仅列出当前活动 Mesh `/32`。
- excluded 从 10/8（以及其它私网段）精确减去 tunNet 与所有活动 Mesh `/32`，恢复标准 LAN 直连且把 Mesh 地址送入 utun。
- 保留本 fork 的 embedded Tailscale、Go312 可选回退、诊断 flows/names/try IP、RouteTrace 和用户态 On-Demand；没有整套替换掉这些功能。

### 2.2 偶发“偷跑”实际是卡死代理流的重传放大

- 21:07 的 id22 报告在断开后仍保留事故活跃流：status.abc.ga×4 每条 up≈1536/down=0，www.nodeseek.com×7 up≈1539/down=0，config.immersivetranslate.com×2 up≈1552/down=0；全部只送出 TLS ClientHello，无下行交付。事故路径丢包 4%–6%，同窗 HARQ/FEC 应答活跃，jp-aliyun admin 记账约 1 MB/s，下行真实载荷与 App 交付严重不成比例。
- 本轮从上游 v3.5.0 回移了直接相关的可靠性修复到 fork 的 `StreamConn.swift` 与 `StreamBBR.swift`：
  - 上传/下载 ACK 队列分离，纯 ACK reports 独立限速，避免大下行时上行窗口/ACK 被反向数据挤住；
  - BBR `unheard()` 回程延迟核算，cwnd = out + unheard；
  - 新增纯 ACK report pacing 计数与 FIFO expired stream 处理；
  - 其余上游 v313.33 功能（新伪装站点等）未整套替换 fork 的 Tailscale/Go312 引擎，避免破坏已验证的本地组网。
- 这两文件与 fork 当前 `TsubasaEngine/UDPMultiPath/TCPTLSStream/TsubasaLink/Crypto` 的兼容性已由本机 macOS VM `swift build` 验证（Core 与 YamabikoShared 均成功）。

## 3. 已完成的现场止血

- 确认双击流量由两部分组成：
  1. Windows mesh-only 测试 Go 客户端与手机原生 Swift Mesh 同时在线导致 gossip 风暴；已正常停止该测试进程，jp 的 `mesh_sent` 两秒增量为 0、digest 不再变化、node Mesh 流量接近 0。
  2. 手机 admin → jp-aliyun 的约 1 MB/s 有效加密下行，是卡死代理流的重传放大；用户断开/重连清除旧 Stream 后恢复，说明问题随旧连接状态消失。
- 本地 PID1644 仍连接 de-oracle，没有参与 jp-aliyun 那笔 admin 下行；本地 Tailscale 与 jp-aliyun/面板未被重启。

## 4. 发布

- 版本 `3.7.0 (Build 60)`；功能提交 `17c808a`，构建兼容修正 `f6ffcd8`（恢复上游 StreamConn 改动后 fork 所需的 public ReadAndStateResult.init，并调整 MeshManager logger/onChanged 参数顺序）。
- CI 首次排队满 15 分钟被取消（运行 52307473341，未进入编译）；随后运行 52309139154 单元测试通过，但 Archive 发现上述两处编译兼容错误。修正后最终运行 `52311146235` 结论 `success`：Swift 测试、Archive、IPA 校验、Apple 签名及 OTA 上传全部成功。
- 在线回验：`版本 3.7.0 (Build 60)`，构建时间 `2026-12-28 22:15:48`；回下载 IPA 14,783,514 字节，SHA-256 `e918d3e342048d3103b4710b8e4f0c8328660663e8bf0196dd10f281eb36f48e`。主 App/扩展均 `3.7.0 / 60`；扩展二进制含 `TunnelTraceLog`、`route-refresh-ok`、`engineMode`、`unheard` 符号。留档 `dist/ios-arm64/Yamabiko-iOS-v3.7.0-b60.ipa`。
- Windows mesh-only 测试适配器保持停止，避免旧手机二进制再次触发风暴。安装 Build 60 后需重新开启它做 Mesh 实测；本地 PID1644、Tailscale、jp-aliyun 与面板未停止。
