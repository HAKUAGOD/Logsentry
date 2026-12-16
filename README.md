# LogSentry

自动检查 Debian 和 Ubuntu 服务器日志，把可疑活动整理成中文报告。默认只在本机分析系统日志。需要 AI 分析或 Telegram 通知时，再单独开启。

## 快速安装预编译版

支持使用 systemd 的 **Debian 13、Ubuntu 22.04、24.04 和 26.04**（amd64）。目标机无需 Git、CMake、Go 或 C++ 编译器。

**当前仅发布预发布包，生产签名目录暂未启用。** 首次安装需由管理员分发已核验的快速安装脚本、对应平台的 `bootstrap-b…-r…-平台.tar.gz`、首份可信 `root.json` 及独立确认的两个 SHA-256。仅有 GitHub 预发布包时无法完成签名安装。缺少信任材料或校验失败时，安装停止。

在管理员提供的目录中执行下面一条命令。将 `KIT` 设为引导包路径，两个摘要变量使用独立核实的值。已有 root 权限时可去掉 `sudo`。

```bash
sudo sh scripts/quick-install.sh "$KIT" "$KIT_SHA256" root.json "$ROOT_SHA256" stable
```

空机会从系统软件源补齐运行依赖，初始化账号和配置，开启定时任务并立即执行首次本地审计。报告保存在 `/var/log/logsentry/reports/`。之后每天按服务器时间 **03:30 至 03:40** 开始检查新增日志。旧机接入和保留历史的重装使用同一入口，操作前请阅读[首次接入说明](UPGRADE.md#签名更新的首次接入)。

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
| `/rules web01` | 编辑新日志初始模板，或选择已有日志单独管理规则 |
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

**给一份日志加规则**　点「此日志的专属规则 → 新增规则」。选「脱敏」「异常采样」或「高风险告警」，再发一条匹配表达式，例如 `(?i)payment refused`。也可以点「自定义 YAML」填写完整规则。改动只影响选中的日志。系统日志请选 `journal`，同一来源的所有定时任务共用该来源的规则。

**改规则**　点任意规则查看内容，可直接启用、停用或删除。告警规则还能点选风险等级。要改匹配内容等其他字段，点「编辑规则」，发送修改后的单条 YAML，不加开头的列表短横线。

**备份或迁移**　`/rules web01` 打开新日志初始模板。要管理已有日志，点「选择已有日志 → 任务和模式 → 此日志的专属规则」。在对应页面点「导出 YAML」备份，点「导入替换」发送规则文件或粘贴列表。导入只替换当前模板或当前来源，发送 `[]` 可清空。不要上传完整配置或密钥。每份列表最多 128 条规则，Telegram 文件上限 48 KiB，单条编辑上限 3000 字节。导出文件沿用 `/copy` 设置。网关与目标机需同时更新到支持独立规则的版本。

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

风险等级取已验证的模型发现与本地规则中的最高严重度。`risk_basis` 给出一项决定评级的发现。缺少对应发现的模型总评级会写入“未解决”。`intrusion_status` 独立表示未发现入侵、可能、很可能、已确认或尚无法判断。仅本地检测和模型降级时为 `unknown`。

中档从全程候选记录中保留最多 128 条样本。只有复核材料完整覆盖全部引用记录时，复核才可替换此前的模型发现。本地规则不参与撤销。深档保留各块有依据的发现，并独立选择证据支持的最强入侵结论。报告的 `coverage` 列出汇总、抽样与分块数量。

自定义审计提示词时，`confidence` 使用 `low`、`medium` 或 `high`，正常观察和未解决项均使用字符串数组。高和极高风险发现还须提供 `evidence_excerpt`，从所引证据的脱敏样本中原样截取 8–256 字节。升级时已修改的提示词会保留，可对照 `/usr/share/logsentry/prompts/` 调整。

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

新装时，[Linux 初始规则](config/initial-rules.yaml)会写入 `/etc/logsentry/config.yaml` 顶层的 `rules`，系统日志在 `sources.journal.rules` 保存独立副本。用命令行或 Telegram 添加文件时，当前模板会复制到该文件的 `rules`。**修改模板只影响以后添加的来源。** 已有来源互不影响，重复添加同一路径不会重置规则。

例如，单独编辑 `access.log`，并备份新来源的初始模板。

```bash
sudo logsentryctl rules export > starter.yaml
sudo logsentryctl rules export access.log > original.yaml
cp original.yaml rules.yaml
nano rules.yaml
sudo logsentryctl rules import rules.yaml access.log
```

要更新初始模板，编辑 `starter.yaml` 后执行 `sudo logsentryctl rules import starter.yaml`。要让某一份旧日志采用这套规则，另执行 `sudo logsentryctl rules import starter.yaml access.log`。导入会整体替换目标列表，下次检查生效。删除一项即可移除，`enabled: false` 可停用，`rules: []` 表示明确清空。清空来源不会恢复出厂规则。外发前的隐私保护仍由 `redaction.level` 单独管理。

兼容旧配置和手写简写来源时，缺少 `rules` 的来源沿用顶层模板，顶层也缺失时才使用随版本提供的初始列表。通过命令或 Telegram 修改模板前，程序会先把旧来源当时的规则保存为独立副本。直接手写配置时也请为需要独立管理的来源填写 `rules`。配置文件总上限仍为 1 MiB。

以下是可按需合并进导出文件的例子。每行是一条规则，匹配表达式使用 RE2 写法。

```yaml
- {source: access.log, mask: 'tenant=[A-Za-z0-9-]+'}
- {source: access.log, normalize: 'order/[0-9]+', replace: 'order/<ID>'}
- {source: access.log, priority: 'upstream timeout', score: 400}
- {source: access.log, context: 'upstream timeout'}
- {source: pay.service, match: '拒绝付款', min_count: 5, title: 多次拒付需复核, severity: high}
```

`mask` 隐藏匹配内容，`normalize` 决定相似日志如何合并，`priority` 调整保留顺序，`context` 让 balanced 关注匹配位置前后。`source` 和 `exclude` 在当前列表内进一步按来源名筛选，journal 记录优先使用 systemd 单元名。省略 `source` 即可覆盖当前列表内的所有记录。

| 告警规则写法 | 匹配与分组 |
| --- | --- |
| `match` | 默认匹配归一化后的模板。`min_count` 默认为 1，按本轮相同分组计数。 |
| `field: message` | 在本地匹配归一化、截短前的原始消息。命中组合不同的记录分开，表达式恰有一个捕获组时也按其值区分，例如 HTTP 状态码。输出样本仍按配置脱敏。 |
| `field: severity` | 匹配采集器提供的等级。普通文件默认为 `info`，日志正文中的级别可用 `message` 匹配。 |
| `unless` | 对同一字段设置本条规则的排除表达式，其他规则仍可命中。 |
| `prompt_injection: true` | 对模板匹配设置提示注入标记，随这条规则一起启停。 |
| `after` 和 `match` | 在本轮、同一来源内按原始消息顺序匹配。两个表达式各用一对捕获括号关联相同的值，`min_count` 统计前序命中。后序命中结束这轮关联，引用最近前序及当前证据。 |

初始模板有 46 条匹配和关联规则、27 条保留优先级、6 条归一化规则和 1 条上下文规则。它们分开收录认证结果、审计操作、策略放行与拒绝、HTTP 与上游错误、退出状态、资源和服务故障、恢复记录及采集异常。成功登录、否定表述和已纠正错误都可查。多条规则命中同一证据时，不能把规则条数当作故障或攻击次数。

选样依据和回放范围见下表。各文件单独回放，未把场景文件名、实验地址或固定日期写入匹配条件。

| 样本 | 用于核对的事实 |
| --- | --- |
| [OTRF Linux](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/linux) 与 [Linux 代理日志](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/Log4Shell) | 18 条 auditd 关联行，50 条 AUOMS 中 23 条失败和 27 条成功。93 条 Sysmon 记录按记录号区分，16 条转义疑点和 1 条未闭合进入复核。 |
| [Splunk Linux 样本](https://github.com/splunk/attack_data/tree/b9dd4333b240f17a61eebbb5dc0c1ff3c66f2237/datasets/attack_techniques) | 抽取元数据明确的 13 份日志共 6,336 行，另有 3 份仅路径指向 Linux 的日志共 80 行。检查数字和文字审计类型、sudo、计划任务、服务管理、进程崩溃与日志丢失。 |
| [Loghub Linux](https://github.com/logpai/loghub/tree/dd61d0952749ee7963bde24220d1be5ede023033/Linux) 和 [OpenSSH](https://github.com/logpai/loghub/tree/dd61d0952749ee7963bde24220d1be5ede023033/OpenSSH) | 各 2,000 行。Linux 会话开启、关闭各 123 行。OpenSSH 中的密码失败、成功及会话分别匹配。 |
| [Apache](https://github.com/logpai/loghub/tree/dd61d0952749ee7963bde24220d1be5ede023033/Apache) 和 [OpenStack](https://github.com/logpai/loghub/tree/dd61d0952749ee7963bde24220d1be5ede023033/OpenStack) | 各 2,000 行，仅作服务日志回放。核对错误字样和 INFO 中的 41 条 404。 |

24 份文件共 14,577 行。关闭模型逐文件回放，`basic` 和 `strict` 均有 9,087 行至少命中一条规则，分别归为 771 和 729 个有报告引用的分组。已核对 OpenSSH 的 520 行密码失败和 OpenStack 的 41 行 INFO 404。选样中没有策略放行、策略变更及通用格式异常规则的正例，这三项使用 [C++ 构造用例](tests/tests.cpp) 验证。收录行数包含正常审计和成功记录，不能用来估算生产召回率。

<details>
<summary>复核用的 Splunk 文件清单</summary>

从上表固定版本的 `datasets/attack_techniques` 取以下目录中的 .log 文件，读取 Git LFS 原始内容。仅从路径判断的三份为 `linux_path_cron.log`、`linux_path_sudoers.log` 和 `linux_services_restart.log`。

| 目录 | 文件 |
| --- | --- |
| `T1053.002/linux_auditd_at` | `linux_auditd_at_execution.log` |
| `T1053.003/auditd_path_cron` | `path_cron.log` |
| `T1053.003/linux_auditd_cron_file_audited` | `linux_auditd_cron_file_audited2.log`、`linux_path_cron.log` |
| `T1053.003/linux_auditd_crontab_edit_new` | `linux_auditd_new_crontab.log` |
| `T1053.006/linux_services_restart` | `auditd_proctitle_service_restart.log`、`linux_services_restart.log` |
| `T1068/linux_auditd_copy_fail` | `auth.log`、`kern.log`、`linux_auditd.log` |
| `T1016/linux_auditd_net_tool_new` | `linux_auditd_net_tool_bucket_new.log` |
| `T1548.003/linux_auditd_sudo_su` | `auditd_proctitle_sudo.log`、`linux_auditd_sudo_su.log` |
| `T1548.003/linux_auditd_sudoers_access` | `linux_auditd_sudoers_access.log`、`linux_path_sudoers.log` |
| `T1033/linux_auditd_whoami_new` | `linux_auditd_new_whoami.log` |

</details>

规则按行提取证据。Sysmon 的转义和闭合检查属于文本筛查，auditd 的多行记录仍需按审计编号核对。现有报告最多列 256 项发现，聚合器最多保留 4,096 个模板，每组只展示部分样本。超限时请检查 `data_quality.truncated`。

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

远程更新需要先在每台机器上[接入签名更新](UPGRADE.md#签名更新的首次接入)。网关和节点均需时钟同步，并能通过 HTTPS 访问 `raw.githubusercontent.com`、`github.com` 及 `release-assets.githubusercontent.com`。签名目录、撤销表或对应平台包不可用时保留原版。

1. 私聊发 `/versions` 查看版本、提交、构建序号和配方代次。用 `/update web01` 更新单机，`/update_all` 包含网关，`/update_gateway` 只更新网关。默认选择签名稳定目录。普通 main 提交不会改变当前选择。
2. 核对目标机器、平台、版本、提交、清单和包摘要，5 分钟内回复新的 6 位动态码，也可用 `/cancel` 取消待确认操作。确认时和切换前都会再次核对。若有机器未接入、心跳过期或协议不兼容，整批暂停，可单独选择就绪机器。
3. 一批最多 50 台。每波最多 5 台，注册表中具有相同 `group:名称` 标签的机器分波。只有上一波的节点都交回匹配的签名回执并上报新版心跳，下一波才能领取任务。网关最后更新，失败、超时或验收不明会阻止继续派发。普通节点和网关的授权从预览时分别计时 600 秒和 4500 秒，预览列出实际 UTC 窗口。剩余时间不足时停止派发，按原范围重发命令并用新动态码确认剩余目标。
4. 每台机器独立验证预编译包，在维护窗口内等待审计、通知和命令自然结束，最长 300 秒。切换只覆盖程序和管理脚本，配置、密钥、提示词、报告、游标、数据库和服务定义保留原状。缺少运行库、规则发生变化或不兼容的数据迁移需另行维护。

如需限定时段，在 `/update web01 stable` 或 `/update_all` 之后加上 UTC 开始与结束时间，例如 `2026-12-16T12:01:00Z 2026-12-16T12:08:00Z`。时间必须在本次授权有效期内，窗口长度须超过 45 秒。

用 `/pending`、`/failed` 或本机 `logsentryctl update-status` 查看结果。排障可运行以下命令。

```bash
sudo journalctl -u 'logsentry-update@*.service' -u logsentry-update-recover.service -n 80 --no-pager
```

试点选版和已提交后的紧急回退均限单机。回退还需要离线许可和单独的动态码确认，详见[升级与恢复](UPGRADE.md#版本约束与紧急回退)。

### 卸载

卸载程序但保留配置和报告，运行 `sudo logsentryctl uninstall`。如果还要清除全部数据，请在卸载前先预览范围，确认后再执行第二行。

```bash
sudo logsentryctl uninstall --purge --dry-run
sudo logsentryctl uninstall --purge --yes
```
