# Yamabiko 运维治理（2026-12-30）

## 启动模型（已统一）
标准模型 = 面板管理：`tsubasa-tun`（EnvironmentFile=/etc/tsubasa/tun.env，ExecStart 经 $TSUBASA_FLAGS）
+ `tsubasa-agent`（/usr/local/sbin/tsubasa-agent.py，心跳拉 peers.toml/任务）+ porthop。
5 节点现状一致（313.71，agent 哈希一致）。
- 新节点：面板生成 install_cmd，或 `scripts/install-node.sh --panel-url <面板> --agent-token <token>`
  （委托 `ops/tsubasa-panel/agent/agent_install.sh`，已从生产回灌仓库）。
- `scripts/install-node.sh` 独立模式仅保留给无面板单节点（版本锁定旧版，勿用于生产节点）。

## OTA 回滚
发布前在面板机：`scripts/ota-rollback.sh snapshot`；出问题：`ota-rollback.sh rollback`
（当前与 .prev 互换，可再次 rollback 撤销）。建议接入 sign-and-deploy workflow 上传前 snapshot。
注：iOS 不允许降级安装同 bundle 低 build，回滚主要用于停止新装/恢复 manifest 一致性，
已升级用户需发更高 build 的修复版。

## 配置漂移
`scripts/check-drift.sh` 只读对比生产面板/agent 文件与仓库哈希，exit 1=漂移。
建议每次部署后与每周早简报各跑一次。2026-12-30 实测：全部 OK（面板含未提交的删 Tailscale/UI 改动，
提交后即与仓库一致；racknerd 上有旧面板副本 /opt/stacks/tsubasa-panel，非运行实例，建议清理）。

## 监控告警
`scripts/health-check.sh`：面板本地 200、5 节点 tun/agent active、磁盘阈值（默认 85%）、tun 版本。
接入现有 07:23 早简报（输出 ALERT 行才展开）；即时告警设 ALERT_WEBHOOK（POST {"text":...}）。
心跳新鲜度以面板 DB last_seen 为准（早简报已有），本脚本做进程/磁盘层补充。
