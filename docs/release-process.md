# 发布流程（2026-12-31 起，13:04 修订）

新版本先在本地 macOS 编译打包签名，构建完立即部署 OTA；用户真机测试通过后，才做 GitHub 编译复核。GitHub 复核只验证能编译，绝不覆盖 OTA（workflow 的 OTA 部署步骤须关闭/跳过）。

1. mac 本地：全量测试（TsubasaCore/YamabikoShared）→ xcodegen → Release archive（免签名）→ 本地钥匙串重签（entitlements 取自描述文件）→ codesign --verify --deep --strict → 生成 IPA/manifest/index。
   脚本：ops/mac-build-ota.sh <build_number> <ota_slug>
2. 构建完立即部署 OTA（旧版备份）→ 公网验证 index/manifest/IPA 200 与版本号 → 立即通知用户更新测试。不要等 GitHub。
3. 用户真机测试通过后：GitHub workflow_dispatch build-ios（unsigned + build_number）做云端编译复核；复核不得部署/覆盖 OTA，若 workflow 会顺带部署，先关掉该步骤再触发。
4. 仓库只留 main 分支，合并完立刻删分支；失败/取消的 workflow runs 与旧 artifacts 定期清理。
