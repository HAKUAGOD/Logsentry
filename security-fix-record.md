# LogSentry 安全修复与验收记录

日期：2026-08-13 至 2026-08-14

审计依据：`最终方案.md`、`测试用.md`、当前工作区全部源码、配置、Prompt、systemd 单元、安装/卸载脚本和测试文件。

## 1. 重要范围说明

`测试用.md` 中提供了测试环境登录信息、API 凭据和 Telegram 凭据。本记录不复制、不打印、不提交这些值，统一按 `[REDACTED_SECRET]` 处理。由于凭据曾经进入共享材料，正式验收前应轮换相关密码、API Key 和 Bot Token。

本次已在《测试用.md》指定的 Debian 13.6 虚拟机执行依赖安装、源码上传、Release 构建、CTest、项目安装、systemd 启动和真实 journal 审计；没有执行 purge 或删除既有系统数据。用户已明确授权真实 LLM 联调，测试中 API Key 仅通过临时 root-owned 凭据文件和 systemd `LoadCredential` 交给项目服务；调用结束后配置恢复、凭据文件清空。由于 `aapi.hakua.top` 在 VM 内解析为特殊用途地址 `198.18.0.110`，项目的公网地址 pinning 在发送 HTTP 请求前安全拒绝，报告为 `degraded_retryable`，因此 API Key 实际未发出。未发送 Telegram 消息。

真实 LLM 联调已执行到项目客户端的 endpoint 安全检查；该 endpoint 当前不能作为公网 LLM endpoint 验收通过。Telegram/Webhook 和 purge 未执行，不把它们写成已通过。

当前工作区在本次工作开始前已经存在大量用户改动。本次保留这些改动，没有执行回滚或清理；以下记录描述的是修复后的最终工作区状态。

## 2. 已修复问题

### SEC-CTRL：移除 root 常驻 Telegram 控制面

问题：旧版 `src/tg_controller.cpp` 以 root 身份常驻联网，支持配置导出/上传、运行任务、计划修改和卸载等高危操作；`bot-config` 还会把 Bot Token 输出到标准输出。旧 systemd 单元也会启动该控制器。

修复：

- 删除 `src/tg_controller.cpp` 和 `systemd/logsentry-bot.service`。
- 从 `CMakeLists.txt`、安装脚本和安装目标中移除控制器。
- 删除 `main` 的 `bot-config` 分支，不再提供凭据打印接口。
- `logsentryctl start/status` 只管理审计 timer 和通知 timer。
- 安装时停用并删除旧版本固定路径下的 Bot 单元和控制器；卸载与独立残留检查仍会检查这些旧路径。
- 配置解析不再接受 `notification.bot_control`、`bot_token`、`llm.api_key`、内联 HMAC Key 和旧 `privileged_file` 字段。

验收重点：仓库中不存在可构建的 Telegram root 控制器；Telegram 只执行出站通知，不接受远程管理命令。

### SEC-CRED：凭据文件化、fd 级读取与 systemd LoadCredential

问题：API Key、Bot Token 和 HMAC Key 可进入 YAML、进程对象或命令输出；旧读取逻辑存在 `stat` 后再 `ifstream` 的竞态，并可能跟随最终符号链接。

修复：

- 新增 `include/logsentry/credential.hpp`、`src/credential.cpp`。
- Debian 路径使用 `open(O_NOFOLLOW|O_CLOEXEC)`、`fstat` 和有上限的分块读取。
- 持久凭据要求 root-owned、普通用户/组不可写；systemd 运行时凭据允许由服务账号持有，但仍禁止组/其他写入。
- 拒绝空凭据、NUL、嵌入换行和超限内容。
- Telegram token 额外限制为无空白、单个冒号和不超过 256 字节的格式，避免把任意长值拼入 URL。
- `config/default.yaml`、`example.config.yaml` 只示范 `credential_file`、`token_file`、`hmac_key_file`。
- 安装脚本创建 root:logsentry、0440 的空占位文件，实际密钥由管理员单独写入。
- `logsentry.service` 加载 LLM/HMAC 凭据，`logsentry-notify.service` 加载 Telegram 凭据；程序优先使用 systemd 的 `CREDENTIALS_DIRECTORY`。

### SEC-DLP：扩大脱敏覆盖并避免把质量路径发给外部模型

问题：旧 `redact_basic` 只覆盖少量 password/token/cookie 形式；IPv6、邮箱、URL 查询参数、JWT、PEM、云平台 Token、数据库连接密码、MAC 和用户字段可能泄露。数据质量缺口中还可能带有本地路径。

修复：

- `src/preprocess.cpp` 增加通用键值密钥、Bearer、JWT、云 Token、AWS secret access key、PEM 私钥、连接串密码的替换。
- strict 模式增加 IPv4、压缩/非压缩 IPv6、邮箱、查询参数密钥、用户名、MAC、home 路径和主机名的稳定 HMAC 别名或占位符。
- HMAC 别名输入加入 `IP/EMAIL/HOST` 等类型域，避免不同数据类别复用同一摘要空间。
- 外部 LLM 必须使用 strict；外部通知禁止 `redaction_level: off`。
- LLM Prompt 只接收 `complete`、`truncated`、`gap_count`，不再把原始质量缺口路径发给模型。
- 报告中的质量缺口统一为 `source_data_gap`，避免把本机路径通过 Telegram/Webhook 文档带出。
- source profile 使用受限的 `stream_file` 读取并在发送前脱敏，不再使用无界 `getline`。

### SEC-PROMPT：不可信日志与修复请求隔离

问题：旧 Prompt 使用 `<logs>...</logs>` 形式包裹不可信内容，模型输出校验失败后还会把完整原始模型输出塞进 repair Prompt，造成 Prompt 注入和重复泄露风险。

修复：

- `audit.user.md`、`source-profile.user.md` 使用明确的数据字段和 JSON 字符串数组，不再使用日志 XML 标签。
- `audit.repair.md` 只接收固定错误类别 JSON 和允许的 evidence ID，不再接收 `${MODEL_OUTPUT}` 或模型可控的原始异常文本。
- `PromptRegistry` 只允许固定 Prompt 名称、固定占位符和大小上限；读写 Prompt 使用受限读取和原子写入。
- Prompt 编辑/重置只允许已注册名称。

### SEC-LLM：严格 JSON、证据 ID 和总时限

问题：LLM response callback 可能先把超限数据追加到内存；只设置 libcurl 文件大小不能替代回调硬上限；构造函数/调用签名不一致；重试和采集没有共用一个单调截止时间。

修复：

- `src/llm.cpp` 的回调在乘法溢出、追加前和响应解析后均检查大小。
- 请求关闭代理、禁止重定向、强制 TLS 校验、设置连接/请求/低速超时，并使用 `CURLOPT_RESOLVE` 固定已验证的公共 DNS 地址。
- endpoint 解析拒绝 userinfo、反斜杠、片段、非法端口、私网/环回字面量；运行时解析失败即安全失败。
- `Deadline` 从采集开始贯穿 journal、普通文件、gzip、基线、spool 和 LLM/repair；repair 最多一次，使用同一截止时间。
- JSON 解析限制嵌套深度；模型输出顶层字段、未知字段、UTF-8、控制字符、数组和文本大小均严格校验。
- 模型 evidence 只能来自实际发送的 template/evidence ID；spool 中的 ID 也会重新检查。
- 本地确定性发现会强制合并到报告，并覆盖较低模型风险；模型不得声称已经执行动作。
- 模型自身 findings 的最高严重度也会回写顶层 `risk_level`，防止模型给出高风险 finding 却把汇总风险写低。
- summary 受固定结论契约约束，最多三句，第一句必须是规定的风险结论之一。
- 降级报告也改用同一摘要契约，不再输出旧的“是否被入侵：无法确认”格式。

### SEC-NET：SSRF、DNS rebinding 和出站响应边界

问题：可配置 LLM/Webhook endpoint 可能访问内网；curl 会继承代理和重定向行为；Webhook 旧实现直接发送完整报告。

修复：

- `src/url.cpp` 统一解析 endpoint，识别私网/共享/文档保留 IPv4、IPv6、IPv4-mapped/compatible IPv6、localhost、链路本地、站点本地、保留地址和多播地址。
- Debian 运行时用 `getaddrinfo` 只选择公共地址，并将同一地址通过 `CURLOPT_RESOLVE` 固定给 curl，降低 DNS rebinding 风险。
- `CURLOPT_RESOLVE` 的 IPv6 地址使用标准方括号格式，避免把端口分隔符误解析为地址内容。
- 所有 JSON 出站请求关闭环境代理和重定向，开启证书与主机名校验，并限制请求体/响应体。
- Webhook 改为最小摘要负载，只包含版本、实例、时间、模式、风险、数据完整性、摘要和最多 32 条发现标题，不发送完整报告、证据原文或凭据。
- Telegram 文档通过 `O_NOFOLLOW` fd 读取并限制 16 MiB，避免检查后再按路径上传造成符号链接竞态。
- repair 错误只保留固定的 `field_group`；降级报告只保留超时、凭据、端点或外部模型不可用等固定类别，避免把路径、端点或异常原文带入报告和通知。

### SEC-FILE：日志、配置、状态、报告和锁的竞态修复

问题：日志读取存在 `getline` 无界分配、gzip/分块读取边界问题、符号链接和 TOCTOU；配置/状态/报告/Prompt 写入存在可预测临时文件或非原子覆盖；锁文件可能跟随符号链接。

修复：

- 普通日志使用固定缓冲的 fd reader，保留跨块的剩余字节，不丢失同一块中的下一行；最终 offset 按逻辑消费位置计算。
- 普通日志和 gzip 都限制行数、字节数、单行大小并检查 Deadline；gzip 错误变为数据质量缺口。
- journal 字段按上限直接复制，不先无界复制完整字段；修正 cursor/realtime fallback 的推进逻辑，避免跳过记录。
- 配置、Prompt、状态和凭据读取使用最终组件 `O_NOFOLLOW`；生产配置/Prompt 还要求 root-owned 且不可被组/其他写入。
- `prompt reset` 的默认模板读取也改为绝对路径、无 `..`、有大小上限的 fd 级非符号链接读取，避免通过命令参数把任意文件内容导入 Prompt。
- `FileLock` 检查父目录、使用 `O_NOFOLLOW`，并在 Windows 使用独占句柄。
- POSIX 状态/报告/Prompt 写入使用随机独占临时文件、fsync、原子 rename 和目录 fsync；写入值有 16 MiB 上限。
- spool staging/final 目录拒绝符号链接；报告 JSON/Markdown 不再先删除目标文件，也不使用固定 `.tmp`。
- 通知状态的 `report_sha256` 校验先复制字符串再遍历，修复 Debian 编译/运行时暴露的临时对象迭代器生命周期错误。

### SEC-DOS：集合、报告、状态和通知队列上限

修复：

- 本地规则、SequenceDetector、LLM findings、spool findings 均有上限。
- 聚合模板和每条样本的文本均限制为 16 KiB，避免单行上限与模板数量叠加造成内存膨胀。
- baseline template、analysis runs、notification events/rate maps 有界并淘汰旧终态或拒绝继续膨胀。
- 单次通知 drain 最多处理 32 个事件，剩余事件留到下一次 timer。
- 通知 drain 现在创建一个单调截止时间；Telegram 和 Webhook 请求都使用该轮剩余时间，超时后未处理事件留在队列中。
- profile sample、Prompt、配置、LLM 输入/输出、Webhook payload、Telegram response 均有硬上限。
- 安装后的 systemd 服务加入 `NoNewPrivileges`、空 Capability 集、`PrivateDevices`、`ProtectKernel*`、`ProtectControlGroups`、`ProtectProc`、`RestrictNamespaces`、`RestrictAddressFamilies`、`SystemCallArchitectures`、`UMask` 等约束。
- 两个服务补充 `DevicePolicy=closed`、`ProtectHostname`、`ProtectKernelLogs`、`RestrictRealtime`、`LimitCORE=0` 和 `TasksMax=128`。

### SEC-OPS：安装、调度和卸载流程

修复：

- 安装脚本不再以 root 执行 CMake/build/CTest；现在要求普通用户先构建和测试已验证的 release binary，再以 root 安装。
- 固定产品路径拒绝符号链接；调度配置使用 `mktemp`、权限设置和原子 `mv`，不再直接重定向覆盖 `schedule.conf`。
- 安装器和调度器同时拒绝固定位置上的目录/非普通文件，避免把目录误当作配置、凭据或 unit 目标。
- 调度周期只接受正整数分钟/小时/天；`add-log`、`schedule` 和 `start` 的权限与参数边界更明确。
- 卸载支持普通卸载、`--purge --dry-run`、明确的 `--purge --yes`；purge 后 user/group 删除失败会返回错误。
- `verify-uninstalled.sh` 检查旧 Bot 残留、timer drop-in、损坏符号链接、配置/状态/报告目录以及用户/组。
- Shell 脚本统一保存为 LF；实机验收发现 CRLF 安装到 Debian 后会把 `shift` 等 builtin 解析成带 `\r` 的命令，已修复并加入行尾检查。
- README 和示例配置改为与单向通知、私有凭据文件和“普通用户构建、root 安装”一致。

## 3. 回归与静态验证

已执行并通过：

- `git diff --check`
- MSYS2 UCRT64 g++ `-std=c++17 -O2 -fsyntax-only -Iinclude`：`state.cpp`、`stream.cpp`、`preprocess.cpp`、`detect.cpp`、`report.cpp`、`profile.cpp`、`prompt_registry.cpp`、`credential.cpp`、`url.cpp`、`llm.cpp`、`notify.cpp`、`pipeline.cpp`、`locking.cpp`、`notification_state.cpp`、`validate.cpp`、`baseline.cpp`、`domain.cpp`、`main.cpp`。
- MSYS2 bash `-n`：`scripts/install.sh`、`scripts/logsentryctl`、`scripts/uninstall.sh`、`scripts/verify-uninstalled.sh`。
- 脱敏探针：token、Bearer、PEM 私钥、IPv6、邮箱、MAC 和用户字段均未保留原值。
- endpoint 探针：`127.0.0.1`、IPv4-mapped IPv6 环回和文档保留 IPv6 均被拒绝；公共 HTTPS 语法被接受；本地 HTTP 只在显式测试开关下接受。
- summary/报告校验器的独立编译检查。
- 可读性扫描：源码/头文件/脚本无超过 200 字符的代码行；仅固定 Prompt 规则文本保留长行。
- Debian 13.6 实机：CMake Release 配置、核心库/主程序/测试目标链接成功，CTest `1/1` 通过；`validate-config` 和 `systemd-analyze verify` 通过。
- Debian 13.6 安装验收：`logsentryctl start` 成功，审计/通知 timer 均 `active`；真实 `logsentry.service` 和通知 drain 均 `Result=success`、`ExecMainStatus=0`。
- 实际报告 JSON 可解析，`mode=degraded`、`data_quality.complete=true`、摘要最多三句；敏感模式命中 0、绝对本机路径命中 0；报告 0600，配置 0640，凭据 0440，目录 0750。
- 真实 LLM 联调：服务 `Result=success`、`ExecMainStatus=0`，但因 endpoint 解析到 `198.18.0.110` 被 SSRF/DNS pinning 拒绝；生成 `degraded_retryable` 报告；无 API Key 出站，临时凭据已清空，配置已恢复。
- 配置拒绝验收：内联 API Key、旧 Bot 控制字段、配置符号链接、环回 HTTPS endpoint 均按预期拒绝；旧 Bot unit/controller 残留为 0。
- CLI/调度验收：`version`、`doctor`、Prompt 校验、通知状态、dry-run、`logsentryctl status` 通过；非法 `0m`、`2x`、缺参周期均拒绝；普通 `hakua` 用户执行 `logsentryctl start` 被拒绝。
- `systemd-analyze security`：`logsentry.service` 与 `logsentry-notify.service` 均为 exposure level `2.9 OK`。

CMake Release 目标已补充 `-fPIE`、PIE、Full RELRO/NOW、Fortify 和 stack protector 配置；Debian 13.6 实机已完成链接验证。

### 3.1 实机反馈与闭环修复

- Debian 最小环境起初缺少 CMake、g++、pkg-config、yaml-cpp、curl、systemd、OpenSSL、zlib 和 nlohmann-json 开发包；按项目 README 安装后继续验证。
- `--no-install-recommends` 没有安装 Make，CMake 首次配置因此失败；补装 `make`，并将构建命令改为 `set -e`，避免后续 CTest 结果覆盖前序失败。
- Debian 编译暴露 `src/config.cpp` 路径边界条件多余右括号；同时修复 `state.cpp` 的 JSON 临时对象悬空引用，并将 Windows 专用行读取函数限定在 `_WIN32`，消除 Linux 无用函数告警。
- CTest 暴露测试中的空初始化列表重载歧义；改用显式 `std::vector<logsentry::Finding>{}`。
- CTest 暴露 `report_sha256` 校验对两个临时字符串分别取迭代器的生命周期错误；改为先保存局部字符串再执行长度和十六进制校验。
- 安装后首次执行 `logsentryctl` 暴露 CRLF Shell 行尾兼容性问题；统一项目 Shell 脚本为 LF，重新安装后 `logsentryctl start` 和实际服务均通过。

当前环境边界：

- 项目部署和生产验收目标为 Debian 13；Windows 不作为运行或生产验收平台，本地 Windows 检查仅是辅助语法探针。
- Debian 13 的真实安装、systemd、journal 和一次真实 LLM 联调流程已执行；Telegram/Webhook 和 purge 尚未执行。

## 4. 剩余风险和人工决策项

以下项目没有被隐瞒为“已完成”：

1. 当前实现没有独立签名器。报告通过原子写入、状态 hash 和文件边界保护，但若要求“审计结果不可由同一服务账号修改后仍可被独立验证”，还需要 root/helper 或离线签名密钥方案；不能仅依赖当前 JSON 自身声称完整性。
2. 真实 LLM 联调已到达客户端安全检查，但 endpoint 当前解析到特殊用途地址而被拒绝；若要完成生产 LLM 验收，需要网络/DNS 管理员让 endpoint 解析到真实公共地址，不能通过放宽 SSRF 校验绕过。
3. Telegram/Webhook 和 purge 仍需单独验收；因此不宣称 ACC-01～ACC-09 全部生产验收通过。

## 5. 建议人工验收顺序

1. 轮换 `测试用.md` 中出现过的所有凭据，然后只把新值写入权限为 0400/0440 的凭据文件。
2. 以普通用户执行 README 的 CMake、build、CTest；确认构建目录不存在旧 `logsentry_tg_controller`。
3. 以 root 执行 `sh scripts/install.sh build`，检查 `systemctl cat logsentry.service logsentry-notify.service`，确认没有 root 常驻 Bot 服务。
4. 检查配置和凭据：root owner、无组/其他写权限；使用旧 `api_key`、`bot_token`、`hmac_key`、`bot_control` 的配置必须拒绝。
5. 检查 `logsentry validate-config /etc/logsentry/config.yaml`、`logsentryctl start`、journal 读取、一次 `run-now`、降级重试和通知队列。
6. 对日志文件、Prompt、状态、报告目录执行符号链接替换测试，确认读取拒绝且不读取链接目标；对超长行、超大响应、gzip 损坏和无效 cursor 检查 `data_quality`。
7. 对公共 endpoint、环回、RFC1918、IPv6 私网、非法端口、重定向和代理环境变量执行网络拒绝测试。
8. 执行 `logsentryctl uninstall --purge --dry-run`，人工审核路径清单后再执行 `logsentryctl uninstall --purge --yes`，最后执行 `/opt/logsentry/admin/verify-uninstalled.sh --purged`（若 admin 脚本尚未被 purge，需在 purge 前复制其输出或使用安装包中的脚本）。
