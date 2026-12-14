# LogSentry 2.x upgrade notes

## 签名更新的首次接入

先在发布仓库准备签名目录、四个平台的运行包和可核对的引导发行物。现有机器须已具备 2.x 控制服务、十个固定入口和统一的 `/etc/logsentry/config.yaml`。更早的安装先完成下文的旧版迁移。新装机可先用 `scripts/quick-install.sh` 初始化。在维护窗口内冻结旧更新并等在途任务结束，核对旧程序来源、机器证书、服务和配置，备份配置和数据库。未知本地改版需先人工核验。先接入节点，最后接入网关。

在受信构建机上用下文的 CMake 步骤构建六个程序。用 `cmd/ls-switch/go.mod` 固定的 Go 工具链准备独立验签程序，测试后连同 `build/logsentry-control-broker`、`scripts/` 和 `systemd/` 一起通过带外配置管理分发。节点不需要 Go 或编译器来应用更新。

```bash
(cd cmd/ls-switch && go test -mod=readonly ./... && CGO_ENABLED=0 go build -trimpath -mod=readonly -o ../../build/ls-switch .)
```

运维人员须独立验证整份引导包，并从第二通道取得首份 TUF 根的 SHA-256。以下命令中的 `ROOT_SHA256` 指这个可信值。首台试点可将末尾的 `stable` 换成明确的 `candidate/<40位SHA>/b<序号>-r<代次>`。

```bash
sudo sh scripts/bootstrap-update.sh build /media/trusted/root.json "$ROOT_SHA256" stable
sudo logsentryctl validate
logsentry --build-identity
logsentryctl update-status
```

接入器先安装恢复单元，再备份十个入口至 `/var/lib/logsentry-update/original/`，将它们改为固定启动器。每槽在 `/opt/logsentry/slots/<包摘要>`，整机共用 `/opt/logsentry/current`。切换器、验证程序和根单独维护。已经接入的机器禁止重跑源码安装覆盖入口。预取单元只缓存稳定版压缩包。磁盘紧张时优先清理无引用的下载缓存，保留当前槽、救援槽和所有未决任务引用的槽。普通卸载保留信任和高水位记录，重装时应由运维核对这些记录。

## 版本约束与紧急回退

- 项目版本沿用 CMake 的三段非负整数，按数值比较。每个完整 SHA 对应一个 `build_seq`，同一 SHA 的重打包增加 `recipe`。标签为 `build-<序号>-r<代次>-<SHA>`。正常升级要求二元组严格高于历史最高成功记录、语义版本不降低、来源在清单的 `upgrade_from` 中。相同健康版本免装，编号冲突、被撤销的摘要、跨数据代次均拒绝。
- 在试点机建立 root 独写的 `/etc/logsentry/update/pilot` 标志，等新心跳后用 `/update web01 candidate/<SHA>/b<序号>-r<代次>`。网关自身的目标名为 `_gateway`。普通节点只接受 `stable`，回退另行授权。
- 未提交事务根据持久阶段自动恢复。准备切换之前恢复原定时器，写入 `prepared` 后、提交前整槽回原，已提交则核验新槽并补报。控制台可用 `sudo systemctl start logsentry-update-recover.service` 重试。原槽损坏、被撤销或验证条件不满足时保留维护门，需带外修复。禁止删除事务库或回放旧的控制数据库。
- 已提交后的回退由独立应急签名人批准。对精确字节 `LOGSENTRY-ROLLBACK-1`、一个 LF 和 UTF-8 JSON 许可正文进行 Ed25519 签名。正文仅含 `server_id`、`node_key_id`（公钥原始字节 SHA-256 前 16 位十六进制）、`source` 和 `target`（原、目标清单摘要）、`nonce`（16 个随机字节的小写十六进制）、`not_before` 和 `expires`（UTC 秒，右端不含）。网关使用控制公钥，节点使用其签名公钥。
- 将正文原始字节的 Base64 存入 `payload`，两个不同应急密钥的签名十六进制字符串组成 `signatures` 数组。外封只有这两个字段。通过私有通道将其送至网关和目标机的 `/etc/logsentry/update/permits/<nonce>.json`。网关用 `root:logsentry-gateway 0640`，节点用 `root:root 0600`。禁止把私钥、许可正文或动态码写入公开目录。
- 私聊发 `/update web01 rollback/<目标清单摘要>/<nonce>`，核对来源与目标后回复 `回退 123456`，数字换成本次的新动态码。两端核对许可、身份、撤销表和双向读写兼容性。节点消费随机数后，即使本次试运行失败也需新许可。成功回退不下调历史高水位，后续常规发版须超过原高水位。

## 发布环境与签名目录

工作流 `.github/workflows/release.yml` 仅在 `HAKUAGOD/Logsentry` 的受保护 main 上运行。外部设施需要单独部署。推送和定时任务唤醒账本，每次按拓扑登记缺失 SHA，领取一个两小时租约。基点应是首个包含这套打包工具的提交。手动输入 `rebuild` 可为已登记的 SHA 新开代次。非快进、重用不同内容或缺失测试会阻止发布。

首次领取租约时，账本把最近三个已登记发布且属于目标祖先的提交写入 `upgrade_from`，重打包时也计入同一提交。重试沿用这份列表。晋升前须确认生产机器的来源都在列表内，落后较多时先安排经过批准的过渡版本。版本和代次相同但内容变动时，保留原记录并新开代次。

| 环节 | 运维准备 |
|---|---|
| 登记 | `logsentry-ledger` 专用持久 runner，保存 `/var/lib/logsentry-release/ledger.db`。设置 `LOGSENTRY_BASE_SHA`，保护 `release-ledger` 环境。 |
| 构建 | 为 Debian 13、Ubuntu 22.04、24.04 和 26.04 各准备一次性 amd64 runner，标签见工作流。用 `LOGSENTRY_BUILD_IMAGES` JSON 映射平台名到锁定系统镜像、仓库快照和工具链的标识，与镜像的 `/etc/logsentry-build-image` 一致。准备 jq、binutils、dpkg-dev、固定 Go 工具链及下文编译依赖。 |
| 验收 | 每个平台各提供 minimum、patched 两套可销毁 systemd VM，预装运行依赖、测试用桥接槽及活动 broker，禁用生产凭据。由镜像预置 `/run/logsentry-release-test`，内容为平台名、冒号和档位。演练会切入测试包再恢复原槽。 |
| 上传 | 保护 `release-upload` 环境，打开 GitHub 不可变发布。仅上传作业持有写权限，按草稿回读、公开预发行、匿名复取的顺序核验十个文件的包、SBOM、验证记录和清单。 |
| 签名 | 保护 `release-candidate` 环境，配置 `LOGSENTRY_SIGNER_ORIGIN` 为独立 HTTPS 签名服务的源。服务验证 GitHub OIDC 的受众、仓库、main、工作流、运行和环境，并复核不可变发布。接口 `POST /v1/candidate` 接收原始清单，返回 `path`、`sha256` 和正整数 `selection`。此权限只登记候选。 |

元数据分支名为 `update-metadata`，使用 TUF 一致快照和 SHA-256 前缀目标。根与顶层 targets 各用独立的离线 Ed25519 2/3。顶层只委派下表四个同名角色，各角色密钥相互独立。根逐代轮换并满足新旧门限。先更新 `targets/` 下的目标和 `metadata/` 下版本化元数据，再发 snapshot 和 timestamp。snapshot 最长 24 小时，timestamp 每 15 分钟轮签、最长一小时。机器必须时钟同步。

| 角色 | 逻辑目标与内容 |
|---|---|
| candidate | 自动签名器只可写 `candidate/<sha>/b<seq>-r<recipe>.json`。 |
| stable | 2/3，`stable/current.json` 和 `stable/history/<摘要>.json` 均为原清单字节。 |
| revocations | 2/3，`revocations/current.json` 是被禁用的清单或包 SHA-256 数组，初始为空数组。 |
| emergency | 2/3，`emergency/keys.json` 是三个独立离线许可公钥的十六进制数组。 |

所有清单目标的 TUF `custom.selection` 必须是正整数，变更选择时递增。试点观察 24 小时并完成审计后，双人核准同一清单摘要再晋升，禁止重编。撤回时先更新撤销表再移除选择入口，并通知使用方。候选保留至少 30 天，稳定版至少 180 天且保留最近三版，有引用的资产和签名审计记录继续保留。发布、晋升和撤回都不自动下发安装命令。

## Dependencies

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
