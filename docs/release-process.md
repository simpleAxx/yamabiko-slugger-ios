# 发布流程（2026-12-31 起）

新版本先在本地 macOS 编译打包签名发布，验证通过后再部署 GitHub 编译。

1. mac 本地：全量测试（TsubasaCore/YamabikoShared）→ xcodegen → Release archive（免签名）→ 本地钥匙串重签（entitlements 取自描述文件）→ codesign --verify --deep --strict → 生成 IPA/manifest/index → 部署 OTA（旧版备份）→ 公网验证 index/manifest/IPA 200 与版本号。
   脚本：ops/mac-build-ota.sh <build_number> <ota_slug>
2. 验证通过后：GitHub workflow_dispatch build-ios（unsigned + build_number）做云端编译复核。
3. 仓库只留 main 分支，合并完立刻删分支；失败/取消的 workflow runs 与旧 artifacts 定期清理。
