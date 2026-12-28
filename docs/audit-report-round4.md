# Mesh HTTP 对照测试与 Build 57 诊断增强

## 1. 对照测试

- Windows `yamabiko` Go 适配器：`yamabiko0 = 10.9.9.2/24`，Windows inside IP = `10.212.37.224`。
- 本地 Python HTTP 服务仅绑定 `10.9.9.2:18080`，内容位于 `audit-work/www/`；防火墙仅允许 `10.0.0.0/8` 访问 TCP 18080。
- Windows 本机访问 `http://10.9.9.2:18080/` 返回 HTTP 200。访问 `http://10.212.37.224:18080/` 超时：`.224` 是虚拟 Mesh inside 地址，不在 Windows 网卡上，Windows 本机自测应使用 `.9.9.2`；手机端则使用 Windows inside IP `.10.212`。
- 使用独立 macOS Swift `mesh-probe2` 身份入网后，发给 `10.212.37.224:18080` 的 SYN 被识别并打印：
  - `mesh-tcp: intercept SYN 10.9.0.99:55123 -> 10.212.37.224:18080`
  - `mesh-tcp: opened stream 10.212.37.224:18080 as :18080`
  - SYN-ACK 成功返回；Python 服务端接受了该 Mesh 来源的 TCP 连接。探针未完成 ACK/GET，因此服务端随后记录连接重置。
- 探针身份已撤销并从面板清理。手机在内的当前有效成员仍只有 de-oracle、iphone-f8ef44、jp-aliyun、win-asu。

## 2. 新上传报告与边界

- 19:13:23、19:13:25 的 id17/id18 都是 Build 56（3.6.7）诊断；当前会话最新核心日志到 19:11:51。
- 报告显示 Mesh 正常、win-asu 直连，错误日志含 code 12；报告未出现发给 `10.212.37.224:18080` 的 Mesh 流量。
- HTTP 服务 stderr 中 `10.162.138.199` 的 ConnectionReset 对应上述独立 Swift 探针 `mesh-probe2`，不是手机。除本地 Windows 成功 GET 和探针 SYN 外，没有手机 HTTP 请求。
- 旧 Build 56 只记录 Mesh 已分类后的 SYN；无法单凭缺少该行判断请求有没有进入 GoMeshBackend。Build 57 增加分类前候选记录和 RecentFlows。

## 3. Build 57 发布

- 版本 `3.6.8 (Build 57)`，提交 `fbb8c74`，GitHub Actions `52280604576` 结论 `success`。
- 在线页面回验：版本 `3.6.8 (Build 57)`，构建时间 `2026-12-28 19:19:42`；回下载 IPA 14,770,312 字节，SHA-256 `c988a6113005d49d0b49621981da6c53288b8f3652e94c13679f1ab7af7220a8`，留档 `dist/ios-arm64/Yamabiko-iOS-v3.6.8-b57.ipa`。
- 新埋点：
  - `mesh-route: TUN SYN candidate 10.212.37.224:18080 active=true`
  - `mesh-route: MeshManager captured N/M packets`
  - `mesh-route: private SYN not a current inside IP dst=...`
- 上传诊断前会刷新 Flows，报告附带最多 16 条的 action/addr/host/rule/字节数，可直接核实网页请求是否被主引擎写成 proxy。

## 4. 下一步判定

手机升级 Build 57 后访问 `http://10.212.37.224:18080/`，保持在 Yamabiko 前台，再上传诊断：

1. 有 `TUN SYN candidate` 与 `MeshManager captured`：请求已进入 Mesh，接着查 opened/failed 和 Windows 服务端。
2. 只有 `TUN SYN candidate`，并伴随 `private SYN not a current inside IP`：Map inside 索引问题，针对手机 Map 修复。
3. 两者均无，但 RecentFlows 有 `proxy 10.212.37.224:18080`：请求在进入 GoMeshBackend 前被其它路径处理，沿 provider → native bridge 查。
4. 两者及 RecentFlows 均无：请求未经过 Yamabiko TUN（Safari 目标、网络策略或系统路由）。
