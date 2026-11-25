# 使用指南

Tailpaw 是一个静态二进制，拷到哪台机器上就能跑。设备侧是 `tailpaw agent …`，你（或 AI agent）所在的机器上是 `tailpaw <命令>` 和 `tailpaw mcp`。支持 Windows 与 Linux（amd64）。

## 1. 五分钟上手

**设备上**（要被调试的那台）：

```console
$ tailpaw agent run
Tailpaw agent "bench-01", data in C:\Users\u\AppData\Roaming\tailpaw\agent
Host key: SHA256:…
On the LAN: SSH on port 47474, the LAN relay on port 47475.
No client has paired yet.
Pair a client with `tailpaw agent pair` in another terminal. Press Ctrl-C to stop.
```

另开一个终端：

```console
$ tailpaw agent pair
Pairing is open for 9m59s.

To pair from anywhere, scan this with `tailpaw add`, or paste the string under it.
It is a credential: whoever holds it can reach this device.

█▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀█
…（二维码）…
tailpaw://v1?n=bench-01&a=tc…

To pair a client on this LAN, run `tailpaw add --lan` there and give it this code:

  Pairing code: 482913

The code works once, until 14:05:33.
Each key that asks with the code is shown here first. The client prints the same
key: approve it only when the two match.

Waiting for the window to close. Ctrl-C closes it now.
```

**你的机器上**（与设备同一局域网）：

```console
$ tailpaw add --lan
This computer's key: SHA256:…
The device shows the same key when it is asked. Approve it there only if the two match.

Device "bench-01" at 192.168.1.20:
Pairing code (shown by `tailpaw agent pair` on the device): 482913
Paired "bench-01". It answers over lan-direct: try `tailpaw info bench-01`.
```

不在同一局域网时，用配对串而不是 `--lan`：`tailpaw add --stdin`（粘贴后回车），或 `tailpaw add 'tailpaw://v1?…'`。

然后：

```console
$ tailpaw info                          # 先看设备：平台、shell、限额
$ tailpaw exec bench-01 -- "git status"  # 命令用设备默认 shell 的语法写
$ tailpaw exec --shell cmd bench-01 -- "dir"
```

## 2. 连接是怎么建立的

本地同时尝试三条路，谁先完成握手就用谁：局域网直连 SSH（`lan-direct`）、经设备内嵌中继的隧道（`tunnel-lan`）、经公网中继的隧道（`tunnel-wan`）。你通常不用管它；要限定时有三个全局标志：

| 标志 | 作用 |
|---|---|
| `--path lan-direct,tunnel-lan` | 只走这些路 |
| `--offline` | 不用公网中继（断外网的局域网） |
| `--no-discover` | 不向局域网探测设备在哪 |

局域网里找设备：`tailpaw discover`。广播只在同一广播域内有效；跨网段靠记住的地址或 `<主机名>.local`。

## 3. 日常命令

| 命令 | 做什么 |
|---|---|
| `tailpaw devices` | 已配对的设备与上次成功的路径 |
| `tailpaw info [设备]` | 平台、shell、用户、限额、怎么能连上 |
| `tailpaw ping [设备]` | 通不通，走的哪条路，往返时间 |
| `tailpaw exec <设备> -- <命令>` | 跑命令，等它结束 |
| `tailpaw start <设备> -- <命令>` | 启动后台任务，立刻返回任务 id |
| `tailpaw tasks [设备]` | 列出任务 |
| `tailpaw output <设备> <任务> [--follow]` | 读任务输出；`--offset` 从指定字节续读 |
| `tailpaw write <设备> <任务>` | 把标准输入送给任务的 stdin；`--close` 关闭它 |
| `tailpaw kill <设备> <任务>` | 连同它启动的一切一起结束 |
| `tailpaw ls` / `cat` / `put` / `get` | 文件（路径用设备自己的写法，如 `C:\log.txt`） |
| `tailpaw forward <设备> [本地:]远端端口…` | 把设备的回环服务映射到本地 |
| `tailpaw ssh <设备> [命令]` | 交互终端 |
| `tailpaw remove <设备>` | 忘记一台设备 |

只配对了一台设备时，设备参数可以省略。

**`exec` 的移交**。命令在 `--wait`（默认 10 秒）内没结束，不会被杀，也不会被重复提交：它返回「仍在运行」和任务 id，之后用 `output --follow` 跟到结束。退出码是命令自己的。

```console
$ tailpaw exec bench-01 -- "sleep 30"
[still running as task q7m2k…: follow it with `tailpaw output bench-01 q7m2k… --follow`, stop it with `tailpaw kill bench-01 q7m2k…`]
$ tailpaw output bench-01 q7m2k… --follow
```

**输出编码**。设备默认用它自己的代码页（中文 Windows 是 GBK），本地按行解码（先 UTF-8，否则 GB18030），`--json` 的结果里标注实际编码。`--encoding utf8` 让 Windows 的 shell 切到 UTF-8，代价是系统工具改说英语。

**文件**。`put` 不加 `--overwrite` 不会覆盖已存在的文件；上传先写临时名再原子改名。网络共享路径（`\\server\share`）不可达，映射成盘符或用 `exec` 复制。

## 4. `--json`：给程序与 AI agent

每个命令都支持 `--json`，输出一个对象：

```json
{"ok": true, "data": {"outcome": "success", "exit_code": 0, "stdout": {"text": "hi\n", "encoding": "utf-8"}, …}}
{"ok": false, "error": {"code": "unreachable", "message": "cannot reach \"bench-01\"", "hint": "…", "retryable": true, "detail": […]}}
```

错误码是稳定的，程序应按 `error.code` 分支，不要匹配文字：`device_not_found`、`unreachable`、`host_key_mismatch`、`auth_failed`、`pairing_required`、`timeout`、`remote_error`、`too_many_tasks`、`unsupported`、`invalid_request`、`file_error`、`canceled`。`ok` 与退出码总是一致。

## 5. 接入 MCP（Claude Code、Cursor 等）

```console
$ claude mcp add tailpaw -- tailpaw mcp     # Claude Code
$ claude mcp add -s user tailpaw -- tailpaw mcp   # 所有项目
```

Cursor 在 `.cursor/mcp.json` 里写 `{"mcpServers": {"tailpaw": {"command": "tailpaw", "args": ["mcp"]}}}`。

共 23 个工具：`list_devices`、`discover_devices`、`device_info`；`exec`、`task_start/status/output/write/kill/list`；`list_dir`、`read_file`、`write_file`、`stat`、`upload`、`download`；`forward`、`unforward`；`pty_open/read/write/resize/close`。返回的就是上面的信封；失败是带同一份 JSON 的工具错误。先配对（`tailpaw add`），服务器启动时读一次设备列表。`upload`/`download` 的本地路径是相对于**运行 MCP 服务器的机器**。

## 6. 设备端管理

| 命令 | 做什么 |
|---|---|
| `tailpaw agent run` | 前台运行；给的选项会被记住，登录自启时照此运行 |
| `tailpaw agent start` / `stop` | 后台启动（Windows 上经无窗口的控制台宿主）/ 停止 |
| `tailpaw agent status` | 状态；不显示任何凭据 |
| `tailpaw agent pair [--yes]` | 开配对窗口：配对串 + 二维码 + 配对码 |
| `tailpaw agent devices` / `revoke <名>` | 已登记的客户端；吊销。`revoke --all` 重新开始 |
| `tailpaw agent logs [--lines N]` | 最近的日志 |
| `tailpaw agent install [--mode user\|service]` | 开机自启 + 防火墙规则 |
| `tailpaw agent uninstall` | 撤销上面这些，保留数据 |
| `tailpaw agent doctor` | 用浅显的话检查并解释问题 |
| `tailpaw agent firewall [--remove]` | 只管防火墙规则 |

`agent run` 的常用选项：`--name`、`--ssh-port`、`--relay-port`、`--lan-mode direct|both|tunnel`、`--discovery open|hidden|off`、`--no-wan`（不连公网中继）、`--derp-region`、`--derpmap-url`。

**关于安装**。默认的 `user` 模式不需要管理员：Windows 写当前用户的 Run 键，Linux 写 systemd 用户单元。`--mode service` 注册系统服务（需要管理员/root），运行在会话 0 / 没有桌面，调不了有界面的程序。Windows 的防火墙规则需要管理员；没有管理员时它们被跳过，Windows 会在 agent 第一次监听时弹出「允许访问」——**点「允许」**。点「取消」会让 Windows 生成阻止规则，之后局域网完全连不上，`doctor` 能认出来。

直连网线、手机热点常被 Windows 归为「公用」网络，而规则默认只含专用+域；`doctor` 会指出来，这时用 `tailpaw agent install --firewall-profile any`（规则仍只限本子网）。

## 7. 环境变量与数据目录

| 变量 | 作用 |
|---|---|
| `TAILPAW_HOME` | 同时重定向两端的数据目录：agent 在其下的 `agent/`，本地工具在其根下 |
| `TAILPAW_TEST_PTY=1` | 跑需要真实终端的测试 |
| `TAILPAW_TEST_START=1` | 跑真实后台启动 agent 的测试 |

默认位置：Windows `%APPDATA%\tailpaw\agent\` 与 `%APPDATA%\tailpaw\`；Linux `~/.config/tailpaw/agent/` 与 `~/.config/tailpaw/`。设备侧的数据是身份所在，删掉它等于恢复出厂——所有客户端都要重新配对。

## 8. 排错

| 现象 | 看哪里 |
|---|---|
| `cannot reach` | 设备开着吗（`tailpaw agent run` / `status`）？同一个局域网？`tailpaw discover` 找得到吗？设备被准入拒绝从外面看和离线一样，所以要确认已配对且没被吊销（设备上 `tailpaw agent devices`） |
| `auth_failed` | 本机的钥匙没登记或被吊销：设备上 `tailpaw agent pair`，本地 `tailpaw add --lan` |
| `host_key_mismatch` | 回答的不是配对过的那台设备。**不要**直接重新配对，先到设备上核对它的主机密钥（`tailpaw agent status`） |
| `too_many_tasks` | 设备上有 4 个任务在跑：`tailpaw tasks`，结束几个 |
| 命令输出是乱码 | `--encoding utf8`，或在命令里自己设定编码 |
| 局域网连不上但 `discover` 找得到 | 多半是防火墙：设备上 `tailpaw agent doctor` |
| 跨网络连不上 | 公共中继没有 SLA、部分地区不可达；同一局域网不受影响 |
| MCP 工具都说 `device_not_found` | 服务器启动时读的设备列表：先 `tailpaw add` 再启动客户端；确认客户端与本工具用的是同一个 `TAILPAW_HOME` |

## 9. 构建

```console
$ scripts/build.sh v0.1.0        # bin/tailpaw-windows-amd64.exe 与 bin/tailpaw-linux-amd64
$ go test ./...               # 常规测试；需要真实终端时加 TAILPAW_TEST_PTY=1
```

## 10. 已知限制

- Windows 上自启用的 `conhost --headless` 是未公开的用法，只在 Windows 11 上验证过；Windows 10 上不行的话用 `tailpaw agent start --plain`。
- Windows 上非交互命令通过 PowerShell 的 `-EncodedCommand` 下发，在开了严格脚本监控的环境里可能触发告警。
- 经公网中继时，端口转发与文件传输的速度受中继限速影响。
- 同一条输出流里混用两种编码无法正确解码。
