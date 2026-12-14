# LogSentry

自动检查 Debian 和 Ubuntu 服务器日志，把可疑活动整理成中文报告。默认只在本机分析系统日志。需要 AI 分析或 Telegram 通知时，再单独开启。

## 一行安装

适用于使用 systemd 的 **Debian 13 和 Ubuntu 22.04 及以上版本**（x86-64）。

```bash
git clone --depth 1 https://github.com/HAKUAGOD/Logsentry.git && sudo sh Logsentry/scripts/quick-install.sh
```

已用 root 登录时，去掉命令中的 `sudo`。如果已下载并解压源码，在项目目录运行 `sudo sh scripts/quick-install.sh` 即可。安装时需要能访问系统软件源。Ubuntu 如果找不到 `qrencode` 或 `nlohmann-json3-dev`，请确认已启用 `universe` 软件源。

如果提示“系统正在更新”，保持终端打开即可。安装脚本每隔 5 秒重试一次，等系统更新结束后自动继续。也可以按 `Ctrl+C` 取消等待，稍后在项目目录重新运行脚本。无需删除锁文件。

脚本会补齐依赖、编译、自检、开启定时任务，并在首次安装后立即检查一次。报告保存在 `/var/log/logsentry/reports/`，直接打开 `.md` 文件即可阅读。以后每天按服务器时间 **03:30 至 03:40** 开始检查新增日志。

## 按需开启 AI 和通知

只看本地报告可以跳过本节。向导只用于首次开启，密钥输入时不会显示。已有自定义设置请用下方的手动配置方式。

### 1. 开启 AI 分析

```bash
sudo logsentryctl setup ai
```

按提示输入三项。

| 输入项 | 怎么填 |
| --- | --- |
| 接口地址 | 支持 OpenAI Chat Completions 的 HTTPS 地址。填 `https://api.example.com/v1` 会自动补上 `/chat/completions`，也可填完整地址 |
| 模型名称 | 填服务商提供的模型 ID |
| API Key | 粘贴服务商提供的密钥，按回车 |

安装时会自动生成独立的脱敏密钥，向导会沿用它。下次检查时，程序会把经过脱敏的日志摘要和样本发送到所填的 AI 服务。请确认你信任该服务。想立即试用，运行 `sudo logsentryctl run-now`。

**手动开启 AI** 时，在 `/etc/logsentry/config.yaml` 的 `llm` 下填写完整的 `endpoint`（含 `/chat/completions`）、`model` 和 `credential_file`，再把 `enabled` 改为 `true`。API Key 只放在凭据文件中。开启 AI 后实际使用 `strict`，无需手动同步修改 `redaction.level`。关闭 AI 后会恢复本地设置。

旧版本出现 `external LLM requires strict redaction` 时，请将目标机器升级至 2.4.1 或更高版本再试。用 `sudo logsentryctl doctor` 查看实际生效的 `llm_enabled` 和 `redaction_level`。旧机器默认脱敏密钥为空时，可执行 `sudo logsentryctl init-redaction` 补齐，已有非空密钥不会被覆盖。自定义密钥路径仍需自行准备。

### 2. 用 Telegram 接收结果

先启用 AI，再向自己的机器人发送一次 `/start`。运行下面的命令，依次输入**你自己的 Telegram 数字 ID** 和 **Bot Token**。

```bash
sudo logsentryctl setup telegram
sudo logsentryctl notify-test
```

第二条命令会发一条测试消息。收到后，后续 AI 审计结果会发到同一个私聊。通知不会开启远程管理。

## 一个 Telegram Bot 管理多台机器

每台机器都先安装 LogSentry。选一台能访问 Telegram 的服务器当网关，只有它需要 Bot Token。管理命令不依赖 AI，也不用先开启上面的通知功能。已配置通知时会复用现有 Token。

**第一步，在网关上开启管理。** 把 `192.168.1.10` 换成其他机器能访问的网关 IPv4 或域名，把 `123456789` 换成你的 Telegram 数字 ID。允许受管机器连接网关的 TCP 8443 端口。

```bash
sudo logsentryctl setup gateway 192.168.1.10 123456789
```

在私密终端运行后，用验证器应用扫描显示的二维码。已安装的网关可运行 `sudo logsentryctl setup qr` 再次显示原密钥的二维码，无需重新初始化。若提示缺少工具，先运行 `sudo apt install qrencode`。二维码只在本机生成，等同于密钥，请勿截图或转发。修改周期时只发送当前六位动态码。

**第二步，每加一台机器，在网关上生成专属接入包。** 例如给北京的服务器取编号 `web01`，名称“北京一号”。

```bash
sudo logsentryctl setup add web01 北京一号
```

把生成的 `/root/logsentry-web01.tar` 通过 SSH 安全复制到目标机器。接入包含该机私钥，不要发到聊天里，也不要给多台机器共用。

**第三步，在目标机器上接入。** 如果也想管理网关本机，就为它单独生成接入包并在本机执行。

```bash
sudo logsentryctl setup join /root/logsentry-web01.tar
```

私聊机器人发送 `/help`，点「选择机器」，再点机器名就能查状态、检查日志或看报告。看到机器和最近联系时间后即可删除两边的接入包。

| 私聊命令 | 作用 |
| --- | --- |
| `/help` | 打开菜单，查看每条命令的用途 |
| `/servers` 或 `/server web01` | 列出机器和 IP，或直接打开指定机器的操作面板 |
| `/versions` | 看每台机器最近上报的版本、提交号和时间，点按钮选择更新目标 |
| `/update web01` | 确认更新一台机器，需动态码 |
| `/update_gateway` | 只更新网关，需动态码 |
| `/update_all` | 一次确认更新所有符合条件的机器，需动态码 |
| `/unlinked` | 只看还没有联系过网关的机器，方便找出填错的编号 |
| `/status web01` | 查看检查周期、定时检查和 AI 的开关状态 |
| `/run 北京一号` | 现在检查这台机器的日志，结果会发到当前私聊 |
| `/result web01` | 看上次的风险等级和摘要，不重新检查 |
| `/jobs web01` | 选择日志，检查一次或添加、修改、删除定时任务 |
| `/rules web01` | 编辑规则，导入或导出整台机器的 YAML 规则文件 |
| `/sources web01` | 查看日志路径和采集状态，按编号点「停用采集」「启用采集」或「移除来源」。修改需动态码 |
| `/addlog web01 /var/log/nginx/access.log` | 添加日志文件，按提示回复动态码 |
| `/schedule web01 2h` | 改成每两小时检查，按提示回复动态码 |
| `/groups` | 给全部已启用的机器安排一次日志检查，支持 2 到 50 台，需要动态码。某台失败后，尚未领取的任务会取消 |
| `/pending` | 看我的哪些操作还在等确认、等机器接收或正在执行 |
| `/failed` | 查我最近失败或过期的任务，失败时附上查日志的命令 |
| `/cancel` | 放弃还在等动态码的操作，已提交的任务不受影响 |
| `/auditlog` | 查最近 10 条机器操作，显示时间、管理员、机器、操作和结果 |
| `/copy` | 查看当前私聊的复制设置 |
| `/copy on` 或 `/copy off` | 允许或禁止复制和转发后续管理消息 |
| `/remove web01` | 从列表移除并撤销接入，机器不用在线，需动态码 |
| `/uninstall web01` | 卸载指定机器上的 LogSentry，保留配置、密钥和报告 |

默认禁止复制。每位管理员的设置单独保存，重启后保留，历史消息不变。单机自动通知和报告附件另由配置文件中对应的 `notification.channels` 控制。要允许复制，设置 `allow_copy: true`。要恢复保护，设置 `allow_copy: false` 和 `protect_content: true`。

目标可填编号、名称或 IP，例如 `/status 192.168.1.21`。IP 是网关看到的连接地址，多台机器可能共用一个出口。重名或 IP 重复时，请用唯一编号或按钮。操作只接受网关管理员的私聊。任务排队后需要等待机器领取，默认每 15 秒检查一次。

**远程卸载只接受机器编号**。发送 `/uninstall web01`，核对机器人回复的名称、编号和 IP，5 分钟内回复 `卸载 web01 六位动态码`，把最后一项换成当前动态码。确认后无法撤回。机器接收后约 30 秒开始卸载，随后停止检查和通知，无法再通过机器人报告卸载结果。管理网关只能在本机卸载。

### 怎么添加日志文件？

在 `/servers` 选中机器，点「添加日志文件」，直接发送完整路径。核对机器和路径后，5 分钟内回复 6 位动态码。下次检查会读取这个文件。已开启 AI 分析的机器可能向配置的 AI 服务发送日志片段。

点「采集列表」可以核对配置。同一路径只会加一次，不同目录里的同名文件可以分别添加。每个动态码只能用一次，连续修改时请等下一个码。

私聊支持 `/var/log/` 下的 `.log` 文件，以及 `/var/log/syslog`、`/var/log/messages` 和 `/var/log/secure`。路径只用英文字母、数字、斜杠、点、下划线和短横线。文件必须已存在且采集账号可读，目录须由 root 管理且其他账号不可写。链接、隐藏文件和 LogSentry 自身的日志目录不支持远程添加。其他路径请在目标机器上用 `sudo logsentryctl add-log 文件路径`。

### 怎么停用、启用或移除一份日志？

发送 `/sources web01` 或在机器面板点「采集列表」。找到完整路径，点击下方同编号的按钮。比如第 2 条是 `/var/log/nginx/access.log`，点「2 · 停用采集」就只暂停这份日志的采集。

- **停用**保留路径和设置，之后可点「启用」恢复采集。
- **移除**只把这条路径从采集列表中去掉，**不会删除原日志文件**。以后要重新采集，请点「添加日志文件」。

每次修改都要核对机器、操作和完整路径，在 5 分钟内回复 6 位动态码。发 `/cancel` 可放弃待确认的操作。完成后点「刷新采集列表」查看最新状态。旧按钮失效时，重新发送 `/sources web01` 即可。

### 编号填错了，怎么从机器列表移除？

生成接入包时，网关就会登记机器。只删接入包，编号还会留在列表里。在私聊发送 `/unlinked`，选中填错的机器，点「移除登记」。也可以直接发送 `/remove web01`。核对编号后，5 分钟内回复 `移除 web01 六位动态码`，把最后一项换成当前动态码。放弃请发 `/cancel`。

如果无法使用机器人，也可以在**生成接入包的网关**上执行下面的命令，把 `web01` 换成要移除的编号。

```bash
sudo logsentryctl setup remove web01
```

重新发送 `/servers` 查看新列表。旧接入包会失效，尚未领取的任务会取消，`/auditlog` 保留历史记录。旧聊天消息不会自动更新。移除不会卸载机器上的程序。如需远程卸载，请先完成卸载，再移除编号。

Telegram 的移除记录保存在网关数据库中，机器人没有改写原始登记文件的权限。迁移或恢复网关时请同时保留 `/var/lib/logsentry-gateway/` 中的最新数据库。只恢复旧登记文件会让已移除的接入包重新生效。

向导适用于默认配置，已手动部署的用户请保留原有证书和配置。向导签发的机器及网关证书有效期为 825 天，需在到期前手动更新。

## 审计失败怎么查

先看机器人回复中的机器编号。在**执行审计的那台机器**上运行以下命令。

```bash
sudo logsentryctl logs
sudo logsentryctl validate
```

第一条显示最近 100 条审计和远程任务日志。第二条检查配置。也可以直接复制机器人给出的 `sudo logsentryctl logs 任务编号`，从最近 500 条相关日志里查看这次失败前后的错误。查询超时会自动退出。提示审计锁被占用时，等当前审计完成再试。不要把未脱敏的完整日志发到聊天里。

如果旧版报 `unrecognized option '--expand-environment=no'`，请更新目标机器上的 LogSentry，然后运行 `sudo systemctl try-restart logsentry-control-broker.service`。无需升级系统的 systemd。

旧版没有 `logs` 命令时，用 `sudo journalctl -u logsentry-control-broker -u logsentry-control-agent -u logsentry -n 100 --no-pager`。如果只有通用错误，运行 `sudo logsentryctl run-now` 在本机重新审计一次，查看终端输出。启用 AI 后，重跑可能产生费用。

## 用 Telegram 管理每份日志

网关和目标机器都要升级到 **2.4.0**。管理员在私聊中打开 `/servers`，选机器后点「定时任务和模式」。也可以发 `/jobs web01`，把 web01 换成机器编号、名称或唯一 IP。

**只检查一次**　找到日志路径，点同编号的「任务和模式」，再点 fast、balanced 或 deep。选 deep 需要动态码。系统日志有自己的入口。

**设置定时任务**　点「添加定时任务」，依次选周期和模式，核对后回复 6 位动态码。比如给同一份日志添加「每小时 fast」「每天 balanced」「每月 deep」，分别确认即可。任务名自动生成，不用手填。

**修改或删除**　点已有任务，选「修改周期和模式」或「删除任务」。修改会沿用上次读取位置。删除只移除这个任务，保留日志和报告。这里列的是这份日志的专属任务，全机默认周期仍用 `/schedule` 管理。任务来源名可使用英文字母、数字、点、短横线和下划线。

**给一份日志加规则**　点「此日志的专属规则 → 新增专属规则」。选「脱敏」「异常采样」或「高风险告警」，再发一条匹配表达式，例如 `(?i)payment refused`。也可以点「自定义 YAML」填写完整规则，当前日志名会自动填入。专属规则和全机通用规则一起生效。

**改规则**　点任意规则查看内容，可直接启用、停用或删除。告警规则还能点选风险等级。要改匹配内容等其他字段，点「编辑规则」，发送修改后的单条 YAML，不加开头的列表短横线。

**备份或迁移**　从机器面板点「预处理规则」，或发 `/rules web01`。点「导出 YAML」保存文件。在目标机器点「导入替换」，发送文件或粘贴 YAML 列表。导入会替换该机全部规则，发送 `[]` 会清空。建议先导出备份。只发送规则文件，不要上传配置或密钥。Telegram 管理支持最多 128 条规则，文件上限 48 KiB，单条编辑上限 3000 字节。导出文件沿用 `/copy` 设置。

修改任务和规则都需要动态码。请核对机器、日志和操作后，在 5 分钟内回复新动态码。同一个码不能重复使用。发 `/cancel` 可以放弃，发 `/pending` 可以核对待办。配置已变化或按钮已过期时，请重新打开列表。

## 选检查方式

| 模式 | 启用 AI 后会分析什么 | 用量 |
| --- | --- | --- |
| `fast` | 合并相似日志，分析本地筛出的摘要 | 低 |
| `balanced`（默认） | 先看摘要，再看不同类型的样本和异常前后的片段 | 中 |
| `deep` | 本次读到的每条日志都先脱敏，再按顺序分块分析 | 高 |

只检查一份日志，例如 `sudo logsentryctl run-now deep access.log`。最后一个参数是配置里的来源名，默认是文件名。用 `journal` 指定系统日志，省略来源就检查全部已启用的日志。省略模式会读取配置中的 `analysis_mode`，旧配置默认用 `balanced`。Telegram 私聊可发 `/run web01 fast` 或 `/run web01 deep`，指定 deep 需动态码。

未启用 AI 时只运行本地规则。deep 受日志保留时间、每次读取行数、字节数和运行时限约束。大日志请检查报告中的数据缺口和截断提示。

如果 deep 中途停止，消息会显示原因和已完成的块数。再次选择同一台机器、同一日志范围和 deep，验证动态码后就能继续。定时任务下次运行时也会继续。完成前，报告中的风险等级只反映本地规则的结果。

想确认模型真的完成了分析，可运行 `sudo logsentryctl run-now deep access.log`（把 `access.log` 换成已启用的来源名）。输出同时包含 `status=complete`、`mode=ai` 和 `analysis=deep` 才表示成功。即使模型失败，本地规则也会生成报告。

旧版可能在模型生成回答时提前超时，请先将执行检查的机器升级到 2.4.3 或更高版本。如果仍提示单次请求超时，可在目标机的 `/etc/logsentry/config.yaml` 中将 `llm` 下的 `timeout_seconds` 从 30 调到 120。整次检查超时，调大 `runtime` 下的 `deadline_seconds`（最多 3600 秒）。遇到 HTTP 429 请稍后重试。

报告在 `/var/log/logsentry/reports/日期/风险等级/`。日期按 UTC 计算，风险从高到低为 `critical`、`high`、`medium`、`low`、`none`。直接打开 Markdown 文件阅读。旧报告留在原处。

### 一份日志设多个检查时间

下面三个任务分别记住上次读到的位置。每小时检查不会消耗每天、每月任务的进度。按服务器本地时间整点、午夜和每月一日午夜执行，同一时间到期时依次检查。

```bash
sudo logsentryctl schedule add hourly-web hourly fast access.log
sudo logsentryctl schedule add daily-web daily balanced access.log
sudo logsentryctl schedule add monthly-web monthly deep access.log
sudo logsentryctl schedule list
```

也支持 `weekly`。删任务用 `sudo logsentryctl schedule remove hourly-web`，不删除原日志和报告。新增任务独立于安装时的默认检查，`/schedule` 只改默认检查。若已用新任务覆盖所有来源，可用 `sudo systemctl disable --now logsentry.timer` 停掉默认检查。运行 `logsentryctl start` 会重新启用它。

### 改写、停用或删除规则

先导出当前规则。第一次导出会得到可编辑的内置规则。建议留一份原样备份。

```bash
sudo logsentryctl rules export > original.yaml
cp original.yaml rules.yaml
nano rules.yaml
sudo logsentryctl rules import rules.yaml
```

导入会**整体替换**原规则，下次检查生效。删掉一项就是移除它，加入 `enabled: false` 可暂时停用。文件只写 `[]` 即清空全部模板、采样匹配和本地告警规则。要恢复备份，导入 `original.yaml`。配置中省略 `rules` 会恢复内置规则。外发前的隐私保护由 `redaction.level` 单独管理，只有纯本地使用时才能设为 `off`，启用 AI 后自动使用 `strict`。

以下是可按需合并进导出文件的例子。每行是一条规则，匹配表达式使用 RE2 写法。

```yaml
- {source: access.log, mask: 'tenant=[A-Za-z0-9-]+'}
- {source: access.log, normalize: 'order/[0-9]+', replace: 'order/<ID>'}
- {source: access.log, priority: 'upstream timeout', score: 400}
- {source: access.log, context: 'upstream timeout'}
- {source: pay.service, match: '拒绝付款', min_count: 5, title: 多次拒付需复核, severity: high}
```

`mask` 隐藏匹配到的内容，`normalize` 仅改变相似日志如何合并，`priority` 按分数调整模板保留顺序，`context` 让 balanced 关注匹配位置前后，`match` 在合并后的模板上判断是否告警。`min_count` 是本次相同模板出现的次数。带 `after` 的规则按原始日志的出现顺序判断，两个表达式各用一对捕获括号关联同一个值。省略 `source` 会应用到所有来源，也可以加 `exclude: [access.log, pay.service]` 排除指定来源。

## 常用操作

| 想做什么 | 命令 |
| --- | --- |
| 查看运行状态 | `sudo logsentryctl status` |
| 立即完整检查并显示报告路径 | `sudo logsentryctl run-now` |
| 添加一份日志 | `sudo logsentryctl add-log /var/log/nginx/access.log` |
| 查看检查时间 | `sudo logsentryctl schedule --show` |
| 改成每两小时检查一次 | `sudo logsentryctl schedule --interval 2h` |
| 检查配置 | `sudo logsentryctl validate` |

两项定时任务显示“正常”、审计服务显示“待机”，表示正在等待下一次检查。添加文件时，请确保 `logsentry` 用户有读取权限。

## 自定义设置

用 `sudo nano /etc/logsentry/config.yaml` 打开配置。参照[带注释的完整示例](example.config.yaml)，只改需要的部分。保存后运行 `sudo logsentryctl start` 检查配置并启用定时任务。

- `sources` 选择系统日志和文件，`runtime` 限制每次读取量。
- `llm` 设置接口和模型，`notification` 设置接收人、通知方式和重试次数。
- `control` 用于管理多台服务器。单机使用无需修改。自定义 AI 提示词放在 `/etc/logsentry/prompts/`。

密钥单独保存在 `/etc/logsentry/`。要更换密钥，用 `sudo nano` 打开对应文件，只保留一行新值。不要把密钥写进配置、命令行或 Git。

| 文件 | 用途 |
| --- | --- |
| `llm.key` | AI 服务密钥 |
| `telegram.token` | Telegram 机器人令牌 |
| `redaction.key` | 本地脱敏密钥，通常无需改动 |

## 更新和卸载

### 在 Telegram 更新

在私聊发送 `/versions`，点「更新 web01」「更新网关」或「更新全部」。也可直接发送 `/update_gateway`。全部更新时，网关等本批其他机器都上报目标版本后再重启。出现失败或超时，网关会取消自身更新，保持在线。核对机器编号和目标提交，5 分钟内回复一个新的 6 位动态码。尚未确认时可发 `/cancel`。已是目标版本、从未接入或还没上报版本的机器会跳过。一次最多更新 50 台。离线机器如果在任务过期前没能领取，重新上线后再更新即可。

目标版本来自 [公开仓库的 main 分支](https://github.com/HAKUAGOD/Logsentry/tree/main)，不需要 GitHub 密钥。网关和受管机器需要能访问 GitHub API，受管机器还要能访问 `codeload.github.com`。每台机器会再次核对提交号。如果确认期间公开版又有新提交，请重新发起更新。

更新会在后台编译和自检，通过后替换程序和管理脚本并短暂重启正在运行的管理服务。配置、密钥、检查周期和历史数据会保留。系统服务定义、依赖或配置格式发生变化的大版本请按升级说明手动安装。

用 `/pending` 查进度。机器人收到新版心跳后才会通知完成。更新失败时可在对应机器运行 `sudo journalctl -u logsentry-update.service -n 50 --no-pager` 查看原因。

如果提示「无法确认公开版最新提交」，更新还没开始。请在网关运行 `sudo -u logsentry-gateway /usr/bin/python3 -I /opt/logsentry/admin/update-node.py latest`。正常会输出 40 位提交号。2.4.2 起，GitHub API 超时或限流时会尝试从 GitHub 的 main 源码包读取提交号。旧版网关卡在这一步时，请先按下方步骤手动升级网关。

### 第一次升级到支持远程更新的版本

2.2.0 之前的版本无法接收更新任务。第一次请手动更新网关和各受管机器，之后就可以使用上面的按钮。网关首次升级到 2.3.0 请手动安装并重启管理服务，之后即使网关没有登记为受管机器，也可以在 Telegram 直接更新。已装 2.2.0 的普通节点可以远程更新。

在原项目目录更新。安装脚本会保留配置、密钥和历史报告。旧版本用户也可查看[升级说明](UPGRADE.md)。

```bash
git pull --ff-only && sudo sh scripts/quick-install.sh
```

使用多机管理时，网关和受管机器都要更新。等正在执行的任务结束后，在各机运行以下命令，让运行中的服务加载新版。

```bash
sudo systemctl try-restart logsentry-control-broker.service logsentry-approvald.service logsentry-gatewayd.service logsentry-control-agent.service
```

内存较小的机器可用 `sudo JOBS=1 sh scripts/quick-install.sh` 降低编译时的内存占用。

卸载程序但保留配置和报告，运行 `sudo logsentryctl uninstall`。如果还要清除全部数据，请在卸载前先预览范围，确认后再执行第二行。

```bash
sudo logsentryctl uninstall --purge --dry-run
sudo logsentryctl uninstall --purge --yes
```
