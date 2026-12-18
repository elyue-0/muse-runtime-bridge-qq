# DIFF-RECORD — 干净版重做记录

2026-12-18。主人裁定：全 root 部署、只修必修、从送审前基线重做。
旧候选树（138 文件 / 650 测试，11 轮审核）停损保留只读，本树为
独立重做：以在役 formal 基线代码为底，重新打包，只修必修，
边角保险类问题登记在 `docs/known-limitations.md`，不修。

## 必修处置

1. **部署完整性**：Node ≥22 前置检查（package.json engines +
   provision/verify 运行时检查）；Side Chat 载体创建与自检
   （`src/carrier.mjs` 占位拒绝 + carrier-check）；Hook 注册
   dry-run → enable → logs，批准前开关不创建、不自动启用；
   凭据占位拒绝启动（`src/credentials.mjs`）、重复凭据行拒绝；
   `scripts/provision.mjs` 生成配置 + `--finalize` 绑定已确认
   relation、生成 guard binding（哈希 pin 入口/guard/hooks）、
   渲染 hooks、canonical unit；finalize 不授予授权、不启用 Hook。
2. **授权不可绕过**：CLI 入口重复参数拒绝（manage、guard 各
   入口、provision、render-unit 等），第二值不得绕过载体/授权
   校验；Guard 子 argv 不转发、carrier pin 到 binding。
3. **pause 不假成功**：systemd stop 被拒时非零退出、如实报告
   持久暂停意图与服务实况，重试幂等收敛。
4. **恢复租约释放**：release 调用带 config，释放结果如实报告，
   假 token 非零退出，不再静默失败。
5. **B2 续期采用**：显式 renew 写可验证采用事实，Bridge 重启
   采用新期限/新额度/新能力范围并保留历史用量；任意 config
   修改不放宽授权。回归覆盖升档、降档、过期后续期。
6. **B3 主动请求判重**：执行前查账本已提交 `request_id`，
   已有 intent/unknown 的请求重现 inbox 只结算不重执行；
   认领 rename 后同步两侧目录。unknown 不重发。
7. **B4 并发额度**：外层发送 intent 提交前同步重验额度/子
   上限/判重，判断与占用之间无异步让出；上传额度不退款。
   媒体上传等待期间并发发送不超每日上限。
8. **全 root 部署**：文档明示仅支持全 root（Linux + systemd +
   Node ≥22）；普通账号/混合 UID/提权流程全部删除。

## 明确不做（登记残留）

时钟回拨全家桶、账本残尾修复、双故障注入、竞态微窗口、
受限 UID 兼容、所有权契约清单。见 `docs/known-limitations.md`。

## 与旧树差异概要

- 文件 138 → 本树（见 FILE-LIST.txt）；测试 650 → 本树
  （基线自带 + must-fix 回归）。
- 部署指南 2025 行 → 约 316 行；provision 1267 行 → 最小版
  （生成 + finalize）。
- 删除 heartbeat/shared-permissions/privilege-hint 等保险模块；
  first-install/carrier/credentials 为最小实现。
- frozen-28 夹具未沿用，无第三方代码；MIT，
  Copyright (c) 2026 MRB contributors；`private: true` 保留，
  待发布裁定。

## 验证

- `npm test` 全过（基线 run-tests + int-f01-01 + must-fix）。
- `node scripts/verify.mjs`：清单/哈希/脱敏扫描/测试。
- 脱敏扫描零命中；ZIP 解包复验。
- 未实测：真实 QQ、真实 systemd、Side Chat 投递、Hook 轮询、
  GitHub Actions、异人复现。未发布、未推送。

## 扫码接入增量（2026-12-18 主人指示）

- 以 QR-R01 最终候选（2026-12-14 收口，真实扫码实证一次）
  为资产源，最小增量接入：`src/qr-connect.mjs` 换为收口版
  （结果校验、单任务 flock、骨架分类闭锁、双时点资格复核、
  错误白名单、候选凭据 0600），新增 `src/qr-presentation.mjs`
  （原生图片呈现、残图清理、终态删图）。
- `provision --defer-app-id` 延迟确定 AppID 骨架
  （provision-state v2 + AUTHORIZATION-STATE 未授权通知）；
  finalize 从已确认关系回填 AppID。手动 `--app-id` 路线不变。
- 扫码 ≠ 授权：`scanCandidate` 必发配对码，扫码 OpenID 只作
  pending 与配对码发送者并存比对（observe/confirm 双检）；
  此前干净版「扫码 OpenID 直接作候选身份」已改正。
- 连接器 UNLICENSED：不声明/不打包/不分发，用户自装精确
  版本 + integrity 核验；`qrcode` 渲染包（MIT）同样自装。
  根包保持零依赖。扫码仅首次安装骨架，已有实例拒绝。
- 文档：README 扫码接入节、部署指南第 1–4 步扫码分支、
  新增 `docs/qr-scan.md`、known-limitations 更新。
- 验证：`test/qr-scan.test.mjs` 合成连接器全流程
  （defer → 扫码候选 → 配对码比对 → 显式授权 → finalize
  回填）+ 负对照。本轮未复跑真实扫码（需主人手机操作），
  如实登记；2026-12-14 实证引用实验报告。

## 发布前修正（2026-12-18 首次公开发布）

- `scripts/verify.mjs` 统一覆盖完整离线测试套件（run-tests +
  int-f01-01 + must-fix + qr-scan 四组，与 `npm test` 一致）；此前仅跑 run-tests 一组。
- 最终源码 ZIP 以 UTF-8 文件名标志（EFS）重新打包，修正
  中文文件名在 Windows 解压时的编码兼容性。
- 定位技术预览版（v0.2.0-preview.1，Pre-release），不宣称
  生产级稳定，不发布至 npm（`private: true` 保留）。
