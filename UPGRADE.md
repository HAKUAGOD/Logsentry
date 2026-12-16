# LogSentry 2.x upgrade notes

## 签名更新的首次接入

每台机器只需接入一次。生产签名服务暂缓期间，GitHub 不可变预发布只供核验与隔离验收。生产机器须等待有效的签名目录、可信根和已批准的目标。禁止用演练根或关闭校验来安装。

1. 从对应的[不可变预发布](https://github.com/HAKUAGOD/Logsentry/releases)取得本平台的 `bootstrap-b<序号>-r<代次>-<平台>.tar.gz`。管理员从独立可信渠道核对整包和首份 TUF 根的 SHA-256，核验后分发包内的 `scripts/quick-install.sh`。引导包包含常驻切换器、独立验签程序、控制验证程序和初始化文件。常规更新包仍只有十个文件。
2. 确认系统时钟同步、系统源可用。空机仅初始化一次。普通卸载后重新接入会保留配置、密钥和版本高水位，仍须满足来源约束。旧机须有完整的 2.x 控制服务、十个入口和统一的 `/etc/logsentry/config.yaml`。更早安装先完成下文迁移。
3. 在维护窗口冻结旧更新，等任务结束，备份配置和数据库，核对证书、服务定义及原程序。对标为 local 的自编版，管理员先核对来源及六个程序，再通过 `sudo env LOGSENTRY_REVIEWED_BUILD=<原主程序的可信SHA256> sh ...` 确认。无法识别的安装停止接入。先普通节点后网关。
4. 检查实际提示词目录的 `audit.system.md` 与 `audit.repair.md`。旧模板缺少 `evidence_excerpt` 时，先备份并对照新版逐项合并，保留自定义内容。接入器不会自动替换用户模板。规则须分别通过全局和每个来源的新旧版导出对照。

将 `KIT` 指向引导包，两个摘要变量取自独立核验结果。首台试点可将末尾的 `stable` 换成明确的 `candidate/<40位SHA>/b<序号>-r<代次>`。

```bash
sudo sh scripts/quick-install.sh "$KIT" "$KIT_SHA256" /media/trusted/root.json "$ROOT_SHA256" stable
sudo logsentryctl validate
logsentry --build-identity
logsentryctl update-status
```

接入器先安装开机恢复单元，备份原入口和权限至 `/var/lib/logsentry-update/original/`，再逐项接管并记录进度。每槽位于 `/opt/logsentry/slots/<包摘要>`，整机共用 `/opt/logsentry/current`。常驻程序和根由管理员单独维护。已接入的机器禁止重跑初始化。预取只缓存稳定包，损坏时重新下载。回收保留当前、前一版、高水位和在途引用。升级缺少依赖时停止，只有新装和保留配置的重装可安装运行依赖。

## 版本约束与紧急回退

- 项目版本沿用 CMake 的三段非负整数，按数值比较。每个完整 SHA 对应一个 `build_seq`，同一 SHA 的重打包增加 `recipe`。标签为 `build-<序号>-r<代次>-<SHA>`。正常升级要求二元组严格高于历史最高成功记录、语义版本不降低、来源在清单的 `upgrade_from` 中。相同健康版本免装，编号冲突、被撤销的摘要、跨数据代次均拒绝。
- 在试点机建立 root 独写的 `/etc/logsentry/update/pilot` 标志，等新心跳后用 `/update web01 candidate/<SHA>/b<序号>-r<代次>`。网关自身的目标名为 `_gateway`。普通节点只接受 `stable`，回退另行授权。
- 未提交事务根据持久阶段自动恢复。准备切换之前恢复原定时器，写入 `prepared` 后、提交前整槽回原，已提交则核验新槽并补报。控制台可用 `sudo systemctl start logsentry-update-recover.service` 重试。原槽损坏、被撤销或验证条件不满足时保留维护门，需带外修复。禁止删除事务库或回放旧的控制数据库。
- 已提交后的回退由独立应急签名人批准。对精确字节 `LOGSENTRY-ROLLBACK-1`、一个 LF 和 UTF-8 JSON 许可正文进行 Ed25519 签名。正文仅含 `server_id`、`node_key_id`（公钥原始字节 SHA-256 前 16 位十六进制）、`source` 和 `target`（原、目标清单摘要）、`nonce`（16 个随机字节的小写十六进制）、`not_before` 和 `expires`（UTC 秒，右端不含）。网关使用控制公钥，节点使用其签名公钥。
- 将正文原始字节的 Base64 存入 `payload`，两个不同应急密钥的签名十六进制字符串组成 `signatures` 数组。外封只有这两个字段。通过私有通道将其送至网关和目标机的 `/etc/logsentry/update/permits/<nonce>.json`。网关用 `root:logsentry-gateway 0640`，节点用 `root:root 0600`。禁止把私钥、许可正文或动态码写入公开目录。
- 私聊发 `/update web01 rollback/<目标清单摘要>/<nonce>`，核对来源与目标后回复 `回退 123456`，数字换成本次的新动态码。两端核对许可、身份、撤销表和双向读写兼容性。节点消费随机数后，即使本次试运行失败也需新许可。成功回退不下调历史高水位，后续常规发版须超过原高水位。

## 发布环境与签名目录

工作流 `.github/workflows/release.yml` 只在公开仓库 `HAKUAGOD/Logsentry` 启动验证和发布。验证分支 `hakua/bundle-release` 只在临时账本上验证本次提交，无发布权限；推送到 `main` 或定时任务则按拓扑登记缺失 SHA，一次领取一个两小时租约。设置仓库变量 `LOGSENTRY_BASE_SHA` 为首次接入工作流的完整 main 提交号；创建账本后不可修改。手动输入 `rebuild` 可为已登记的 SHA 新开代次。非快进、同一标识对应不同内容或缺失测试会阻止发布。

首次领取租约时，账本把最近三个已登记发布且属于目标祖先的提交写入 `upgrade_from`，重打包时也计入同一提交。重试沿用这份列表和锁定的上一版配方与清单摘要。历史起点若没有前序发行物且之后已有成功版本，保留原失败记录并在工作流里提示，不能用后续版本充当它的前序。晋升前须确认生产机器的来源都在列表内，落后较多时先安排经过批准的过渡版本。版本和代次相同但内容变动时，保留原记录并新开代次。

| 环节 | 运维准备 |
|---|---|
| 登记 | GitHub 托管的 Ubuntu 24.04 作业读取 `release-ledger` 独立数据分支上的 `ledger.db`。上传作业用普通快进推进账本；即使构建或验收失败也会记录租约，不上传失败制品。授权工作流写入该数据分支，不要将其合入 main。 |
| 构建 | 固定镜像和软件源快照，分别构建 Debian 13、Ubuntu 22.04、24.04、26.04 的 amd64 程序和引导包。独立 Go 作业构建正式验签器和只用于验收的离线测试程序。 |
| 验收 | 每个平台分别启动 minimum 和 patched 两台无外网 systemd VM。锁定被测提交和上次发布的清单、原包及安装脚本。核对引导包内容，测试新装、保留重装、接入历史版、动态码审批、实际提交、签名回执、无许可拒绝和双签回退。临时目录和应急签名密钥只在验收机生成。 |
| 上传 | 保护 `release-upload` 环境并启用不可变发布。仅 main 上传作业持有写权限；只有 Go 核验、四个平台构建、八台 VM 与证据汇总全部通过后，才上传四份代码包、四份引导包、四份软件清单、四份验证记录和总清单。先校验草稿，再公开为预发布并匿名复取；签名服务接入前止于此，不进入稳定通道。 |
| 签名 | 保护 `release-candidate` 环境，配置 `LOGSENTRY_SIGNER_ORIGIN` 为独立 HTTPS 签名服务的源。服务验证 GitHub OIDC 的受众、仓库、main、工作流、运行和环境，并复核不可变发布。接口 `POST /v1/candidate` 接收原始清单，返回 `path`、`sha256` 和正整数 `selection`。此权限只登记候选。 |

元数据分支名为 `update-metadata`，使用 TUF 一致快照和 SHA-256 前缀目标。根与顶层 targets 各用独立的离线 Ed25519 2/3。顶层只委派下表四个同名角色，各角色密钥相互独立。根逐代轮换并满足新旧门限。先更新 `targets/` 下的目标和 `metadata/` 下版本化元数据，再发 snapshot 和 timestamp。snapshot 最长 24 小时，timestamp 每 15 分钟轮签、最长一小时。机器必须时钟同步。

| 角色 | 逻辑目标与内容 |
|---|---|
| candidate | 自动签名器只可写 `candidate/<sha>/b<seq>-r<recipe>.json`。 |
| stable | 2/3，`stable/current.json` 和 `stable/history/<摘要>.json` 均为原清单字节。 |
| revocations | 2/3，`revocations/current.json` 是被禁用的清单或包 SHA-256 数组，初始为空数组。 |
| emergency | 2/3，`emergency/keys.json` 是三个独立离线许可公钥的十六进制数组。 |

所有清单目标的 TUF `custom.selection` 必须是正整数，变更选择时递增。试点观察 24 小时并完成审计后，双人核准同一清单摘要再晋升，禁止重编。撤回时先更新撤销表再移除选择入口，并通知使用方。候选保留至少 30 天，稳定版至少 180 天且保留最近三版，有引用的资产和签名审计记录继续保留。发布、晋升和撤回都不自动下发安装命令。

## 隔离构建或旧版人工迁移所需依赖

On Debian 13 or Ubuntu 22.04 and later, install the development packages before configuring CMake. Ubuntu needs the universe repository.

```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config libssl-dev \
  libsystemd-dev libcurl4-openssl-dev nlohmann-json3-dev \
  zlib1g-dev libyaml-cpp-dev libsqlite3-dev libre2-dev ca-certificates openssl qrencode
```

## Upgrade from the Python/pre-2.0 installation

Run the installer as root after building the C++ binary. If the existing
configuration contains `llm.api_key`, `redaction.hmac_key`, or inline Telegram
tokens, the installer backs up the YAML under
`/etc/logsentry/migration-backups/`, moves secrets into private credential
files, and validates the converted configuration before replacing it.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
sudo sh scripts/install.sh build
sudo logsentryctl doctor
sudo logsentryctl validate
sudo logsentryctl start
```

If migration fails, the original configuration remains in place. Fix the
reported YAML line or secret conflict and rerun the installer.

## Manual run and notifications

`logsentryctl run-now` runs the audit as the `logsentry` service account so
state and reports remain readable by `logsentry-notify.service`.

```bash
sudo logsentryctl run-now
sudo systemctl start logsentry-notify.service
sudo logsentryctl notify-test
```

Telegram notifications remain outbound-only by default. For private administrator
commands, follow the [gateway setup guide](README.md#一个-telegram-bot-管理多台机器).
Enroll the managed nodes before the gateway. Signed updates restore the
previously active services automatically. Check `logsentryctl update-status`
on each machine before proceeding to the next group.

## Evidence review

Every evidence ID cited by a local finding is retained in the run summary.
Inspect one directly with:

```bash
sudo logsentryctl evidence 2026-08-19T04-07-49 3053db0e7e68
```

The output contains the source, normalized message, severity, count, time
range, and redacted samples needed for manual review.

## Complete removal

Keep configuration and reports:

```bash
sudo logsentryctl uninstall
```

Remove the old virtual environment, units, credentials, state and reports:

```bash
sudo logsentryctl uninstall --purge --dry-run
sudo logsentryctl uninstall --purge --yes
sudo sh scripts/verify-uninstalled.sh --purged
```
