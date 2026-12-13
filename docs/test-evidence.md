# Debian 13 验证证据（2026-08-12）

- 环境：Debian GNU/Linux 13.6，g++ 14.2.0，CMake 3.31.6，libsystemd 257，libcurl 8.14.1。
- 原生 Release 构建与 CTest 通过；当前工作树以 C++ v2 作为唯一实现和回归目标。
- 真实 journal dry-run：0.50 秒，峰值 RSS 16,800 KiB；候选硬预算修复前发现并消除了 1.23 MB spool 膨胀。
- systemd 正式 oneshot 运行成功；一次真实并发启动被 `flock` 拒绝，未出现双游标提交。
- 三轮 `install -> service run -> report/state check -> --purge --yes -> residue check` 全部通过。
- 最终正式 oneshot 报告为 2,260 字节；collector/analysis 状态为 `logsentry:logsentry 0600`，配置为 `root:logsentry 0640`，密钥为 `root:root 0400`。
- `source add` 实机验证了规范路径去重（首次 true、再次 false）、LLM 关闭时 raw/profile_retryable 回退、样本与 prompt SHA-256 和 0600 画像持久化。
- 未执行真实 LLM/公网 Webhook 调用；需在目标部署凭据和端点确定后单独验收，不能由离线测试替代。

## Telegram 通知模块（2026-08-13）

- Debian GNU/Linux 13.6 原生环境中重新配置依赖，CMake Release 构建和 `ctest --test-dir build --output-on-failure` 通过（1/1）。
- `validate-config`、路径隔离后的 `run --dry-run`、`notify status`、`notify drain` 和 `notify retry` 均通过；通知测试状态文件未写入 token。
- `systemd-analyze verify` 能解析 audit/notify service 与 timer；未安装到 `/usr/bin` 的临时目录验证仅报告预期的可执行文件缺失提示。
- 已覆盖离线消息 payload（低风险静默、medium 以上响铃、话题 ID、内容保护、关闭链接预览）、UTF-8/双向控制字符过滤、4096 字符分片、确定性事件去重、重启状态恢复和 revision 事件生成。
- 初次离线验证阶段未执行真实 Telegram Bot API；后续实机复验结果见下节。

### Telegram 实机复验（2026-08-13）

- 独立 `getMe` 返回 `ok=true`，确认 token 和 Debian 13 到 Telegram API 的网络路径均正常。
- 定位并修复 C++ token 校验缺陷：校验循环没有跳过 `:` 分隔符，导致所有正常 Bot token 都被错误归类为 `credential_invalid`。
- 修复后 CTest 通过；`notify test` 返回 `sent`，完整 Markdown 报告队列返回 `sent=1/dead=0/failed=0`，并持久化 Telegram `message_id`。测试 token、配置和远端临时目录已清理。
