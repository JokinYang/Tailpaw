# 使用指南

Tailpaw 是一个静态二进制，拷到哪台机器上就能跑。设备侧是 `tailpaw agent …`，你（或 AI agent）所在的机器上是 `tailpaw <命令>` 和 `tailpaw mcp`。支持 Windows、Linux（amd64）与 macOS（Apple 芯片与 Intel）。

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

设备给每把钥匙起一个名字。`--name` 给的名字（不给就是这台电脑的主机名）已经被别的钥匙占着时——这台电脑的钥匙丢了、重新开始，或者两台机器同名——设备把这把登记成 `名字-2`，`add` 会说一句 `The device calls this computer "laptop-2", since it already has a client called "laptop".`；`--json` 的结果里是 `paired_as`。

然后：

```console
$ tailpaw info                          # 先看设备：平台、shell、限额
$ tailpaw exec bench-01 -- "git status"  # 命令用设备默认 shell 的语法写
$ tailpaw exec --shell cmd bench-01 -- "dir"
```

## 2. 连接是怎么建立的

本地同时尝试三条路，谁先完成握手就用谁：局域网直连 SSH（`lan-direct`）、经设备内嵌中继的隧道（`tunnel-lan`）、经公网中继的隧道（`tunnel-wan`）。你通常不用管它；要限定时有这几个全局标志：

| 标志 | 作用 |
|---|---|
| `--path lan-direct,tunnel-lan` | 只走这些路 |
| `--offline` | 不用公网中继（断外网的局域网） |
| `--no-discover` | 不向局域网探测设备在哪 |
| `--multicast` | 探测时也向组播组 `239.255.47.47` 发探针；设备上的 agent 也要带 `--multicast` 才应答。给广播过不去的网络用，默认关着（Wi-Fi 上组播丢得比广播多）。这一项目前只在回环上测过，还没有在两台真机器之间验证到 |

局域网里找设备：`tailpaw discover`。广播只在同一广播域内有效；跨网段靠记住的地址或 `<主机名>.local`。一个探针就是一个 UDP 数据报，会丢：每轮收集到一半时，还没人应答的探针再发一次。它听 `--timeout` 这么久（默认 1.5 秒），本机上跑着的 agent 也会被找到。一台设备有几个网络连接，就从几个地址各应答一次：屏幕上、`--json` 里和 MCP 的 `discover_devices` 都是**一台设备一条**，它的各个地址列在 `answers`（MCP 里是 `addresses`）里，最快应答的在前。

**设备的地址变了**，不用重新配对。本地记住每台设备最近的几个地址；连接时如果上次成功已是 10 分钟前，就一边连接一边在局域网上探测，连不上且设备没有应答，就按探测到的新地址再连一次，新地址排到最前面。代价是地址变化之后的第一条命令慢 2–4 秒。`tailpaw mcp` 的连接也是这样：设备换了地址之后，下一次工具调用自己找过去，不用重启 MCP 服务器。两个限制：设备换到另一个广播域时，只能靠记住的地址或 `<主机名>.local` 找；`--no-discover` 会把探测关掉。

这几个时长旗标——`exec --timeout`、`exec --wait`、`output --wait`、`discover --timeout`——写法相同：裸数字是秒，也接受 `250ms`、`2m` 这样带单位的；不能为负，大得放不下的数字按最长计。`exec --timeout` 不给就是设备的默认值（1 小时，上限 7 天）。

## 3. 日常命令

| 命令 | 做什么 |
|---|---|
| `tailpaw devices` | 已配对的设备与上次成功的路径 |
| `tailpaw info [设备]` | 平台、shell、用户、限额、怎么能连上 |
| `tailpaw ping [设备]` | 通不通，走的哪条路，往返时间 |
| `tailpaw exec <设备> -- <命令>` | 跑命令，等它结束 |
| `tailpaw start <设备> -- <命令>` | 启动后台任务，立刻返回任务 id |
| `tailpaw tasks [设备]` | 列出任务 |
| `tailpaw output <设备> <任务> [--follow]` | 读任务输出；`--offset` 从指定字节续读，`--stream` 选 stdout（默认）、stderr 或 tty，`--max-bytes` 读完多少就停；`--follow` 时每次没等到新输出先等 `--wait`（默认 5 秒）再问一次 |
| `tailpaw write <设备> <任务>` | 把标准输入送给任务的 stdin；`--close` 关闭它 |
| `tailpaw kill <设备> <任务>` | 连同它启动的一切一起结束 |
| `tailpaw ls` / `cat` / `put` / `get` | 文件（路径用设备自己的写法，如 `C:\log.txt`） |
| `tailpaw forward <设备> [本地:]远端端口…` | 把设备的回环服务映射到本地 |
| `tailpaw ssh <设备> [命令]` | 交互终端 |
| `tailpaw remove <设备>` | 忘记一台设备 |

只配对了一台设备时，`info`、`ping`、`tasks`、`ls`、`cat`、`forward` 的设备参数可以省略。其余命令都不替你猜：`exec`、`start`、`ssh` 把第一个参数无条件当作设备名（`tailpaw exec -- "git status"` 会去找一台叫 `git` 的设备），这三个要省只能用 `-d`/`--device`；`output`、`write`、`kill` 要设备和任务各就各位，只给任务时用 `-d`；`put`、`get` 也认第一个参数为设备名，省略时同样用 `-d`，这时只给路径就行。

别名：`tailpaw tasks` 也可以写成 `tailpaw ps`，`tailpaw agent devices` 也可以写成 `tailpaw agent clients`。`--path` 除了 `lan-direct`、`tunnel-lan`、`tunnel-wan`，还认 `lan`、`direct`（即 `lan-direct`）、`lan-tunnel`（即 `tunnel-lan`）、`wan`、`tunnel`（即 `tunnel-wan`）。

**交互终端**里跑的是设备用户的 shell，会加载它的配置。和用户自己开的终端有两点不同：PowerShell 不显示「历史预测」（那行灰字对读终端的 agent 来说等于已经输入的命令）；在 Tailpaw 的终端里敲的命令不写进设备用户自己的 shell 历史。

**`exec` 的移交**。命令在 `--wait`（默认 10 秒；裸数字就是秒，也接受 `250ms`、`2m` 这样的写法）内没结束，不会被杀，也不会被重复提交：它返回「仍在运行」和任务 id，之后用 `output --follow` 跟到结束。`--wait 0` 就是不等：立刻拿回任务 id，和 MCP `exec` 的 `wait_s: 0` 一样；不给 `--wait` 才是默认的 10 秒。`--wait` 再长也不会超过 300 秒，设备把它截到那里。设备同时运行 4 个任务，第 5 个起排队（`status: queued`），前面的结束一个就自动启动一个；排队中的任务对 `exec` 来说和别的没结束的任务一样，`--wait` 到点就移交。文本模式下退出码是命令自己的；`--json` 下命令的成败不影响进程的退出码，看 `data.outcome` 和 `data.exit_code`。旗标写在设备名之前，设备名之后的一切都属于命令：

```console
$ tailpaw exec --wait 1 bench-01 -- "sleep 30"
[still running as task q7m2k…: follow it with `tailpaw output bench-01 q7m2k… --follow`, stop it with `tailpaw kill bench-01 q7m2k…`]
$ tailpaw output bench-01 q7m2k… --follow
```

**输出编码**。设备默认用它自己的代码页（中文 Windows 是 GBK），本地按行解码（先 UTF-8，否则 GB18030），`--json` 的结果里标注实际编码：`utf-8` 或 `gb18030`；只有同一条流里确实混了两种编码才标 `mixed`。`--encoding utf8` 让 Windows 的 shell 读写都用 UTF-8，代价是系统工具改说英语。

**标准输入的编码**同理，但有个前提。默认模式下 PowerShell 按设备的代码页读任务的 stdin：往中文 Windows 上送 UTF-8 的中文会读成乱码。`--encoding utf8` 只对**带 stdin 的任务**才改变这件事，也就是 `--encoding utf8` 和 `--stdin` 要一起给（`start`、`exec` 都有这两个旗标，MCP 的 `task_start` 是 `encoding` 加 `stdin`），之后 `write` 送去的 UTF-8 文本就被原样读进去。这样启动的任务有一条要留意：命令编码后超过 cmd 一行能放下的长度时，PowerShell 会把 stdin 一直读到 EOF 才退出，读到一半就停的程序也要等，所以用完记得 `write --close`。

**关闭任务的 stdin**。`write --close` 给任务输入的结束，读到 EOF 为止的程序（`sort`、`wc`、`cat`）才会自己结束。MCP 里是 `task_write` 的 `close`。`write` 是把本地 stdin 全部读完再一次性送出，不是边读边送。关闭要的是「输入到头了」这个状态：任务已经结束、或者 stdin 已经关了，再关一次也不算错；还在排队的任务在启动那一刻就拿到 EOF。往这样的任务上**写**数据则会被拒绝，错误里说明原因。

**文件**。`put` 不加 `--overwrite` 不会覆盖已存在的文件；上传先写临时名再原子改名。网络共享路径（`\\server\share`）不可达，映射成盘符或用 `exec` 复制。

## 4. 用自己的 `ssh`、`sftp`、`scp`

设备上跑的是标准的 SSH 服务端：exec、SFTP、只到设备自身回环地址的端口转发。配对过的机器可以直接用系统自带的 OpenSSH 客户端连它，不必经过 `tailpaw`，用的就是 `tailpaw` 的那把钥匙和配对时核对过的主机密钥。

```console
$ tailpaw info bench-01                                  # SSH 端口（默认 47474）和主机密钥的指纹
$ ssh-keyscan -p 47474 192.168.1.20 | ssh-keygen -lf -   # 和上面的指纹一致才继续
$ ssh -i ~/.config/tailpaw/id_ed25519 -p 47474 me@192.168.1.20
$ sftp -i ~/.config/tailpaw/id_ed25519 -P 47474 me@192.168.1.20
$ scp -i ~/.config/tailpaw/id_ed25519 -P 47474 log.txt me@192.168.1.20:/tmp/
$ ssh -i ~/.config/tailpaw/id_ed25519 -p 47474 -N -L 8080:127.0.0.1:8080 me@192.168.1.20
```

- **私钥**在本地数据目录下，叫 `id_ed25519`，是 OpenSSH 格式：Windows 上是 `%APPDATA%\tailpaw\id_ed25519`，Linux 上是 `~/.config/tailpaw/id_ed25519`，macOS 上是 `~/Library/Application Support/tailpaw/id_ed25519`；设了 `TAILPAW_HOME` 就在它下面。OpenSSH 要求私钥只有你自己能读，放在默认位置时继承来的权限正好如此。
- **主机密钥**只认配对时钉住的那一个。把 `ssh-keyscan` 取到的密钥写进一个 `known_hosts` 文件，先确认它的指纹和 `tailpaw info` 显示的一致，再用 `StrictHostKeyChecking=yes` 连；不一致就说明回答的不是那台设备。端口不是 22 时 `ssh-keyscan` 输出的行本来就是 `[主机]:端口 类型 密钥`，原样写进去即可。
- **用户名**随意：设备认的是钥匙。
- **端口转发**只能到设备自己的回环地址，和 `tailpaw forward` 一样；别的目标一律被拒，`ssh` 那边看到的是 `open failed: administratively prohibited: tailpaw: only this device's own loopback services can be forwarded to`。所以只绑在设备某个局域网地址上（而不是 `0.0.0.0`）的开发服务器转发不到：让它监听 `0.0.0.0`，或者在同一个局域网里直接连它的局域网地址。`tailpaw info` 的 `forwarding` 一行和 `device_info` 的 `forwarding` 字段说的就是这个。
- 这样连只走**局域网直连**这一条路：隧道在 `tailpaw` 进程里面，没有对外的代理或端口，系统 ssh 进不去。只能经隧道到达的设备，先 `tailpaw forward <设备> 0:47474`，再用 `ssh -p` 连它打印出来的本地端口。写 `0:` 是因为不带本地端口时本地与远端同号，本机也跑着 agent 的话 47474 已被占用，`0:` 让它挑一个空闲的。`known_hosts` 里记的是设备的地址时，加 `-o HostKeyAlias=<设备地址>:47474`。
- **Windows 设备上的绝对路径**写成 `/C:/Users/x`。OpenSSH 9 起的 `scp` 默认走 SFTP 协议，设备这边也给 `C:/…`、`C:\…` 补上了开头的斜杠，所以 `scp log.txt me@设备:C:/temp/` 能用；Linux 上的 `sftp` 客户端却把 `C:/…` 当成相对路径，在客户端自己那一侧拼上远端工作目录，设备管不了，对它一律写 `/C:/…`。

**普通 `ssh` 会话的几条规矩**，`tailpaw ssh` 也一样：

- 这样的会话不是任务：不进任务表，输出不保存，客户端断开或关掉会话就结束，设备上的整棵进程树跟着一起结束；客户端发来的中断信号也一样。
- 同时最多 4 个。超了的会话一连上就被结束，退出码 126，stderr 上写着 `too many sessions are running`。命令超过 8 KiB 也是 126；命令在设备上起不来是 127。
- 不带终端的 `shell` 请求会被拒（`interactive shells are not available yet; run a command instead`）：`ssh -T 设备` 这种不要终端又不给命令的连法不行，要给命令或者要终端。
- 会话里设置的环境变量，设备原样传给命令。
- 带命令的会话，在 Windows 设备上交给 PowerShell 时带 `-NoProfile -NonInteractive -ExecutionPolicy Bypass`，并关掉进度条；在 Linux 和 macOS 设备上是非登录的 shell（`$SHELL -c`，没设就是 `/bin/sh`），不读 profile，环境里没有 locale 时设 `LANG=C.UTF-8`。不带命令、只要一个终端的会话才是用户的交互 shell，会加载它的配置，见上面「交互终端」一段。

## 5. `--json`：给程序与 AI agent

除了下面点名的例外，每个命令都支持 `--json`，输出一个对象：

```json
{"ok": true, "data": {"outcome": "success", "exit_code": 0, "stdout": {"text": "hi\n", "encoding": "utf-8"}, …}}
{"ok": false, "error": {"code": "unreachable", "message": "cannot reach \"bench-01\"", "hint": "…", "retryable": true, "detail": […]}}
```

例外：`agent run`、`ssh` 和 `forward` 的前台输出是给人看的，不因 `--json` 改变；`mcp` 的 stdout 是 MCP 协议本身；`output --json` 每读一页输出一个对象，一行一个。

错误码是稳定的，程序应按 `error.code` 分支，不要匹配文字：`device_not_found`、`unreachable`、`host_key_mismatch`、`auth_failed`、`pairing_required`、`timeout`、`remote_error`、`unsupported`、`invalid_request`、`file_error`、`canceled`。设备上的任务满额时不会报错，新任务排队，见 `exec` 的移交。`ok` 与退出码总是一致；设备上的命令失败不算调用失败，`exec --json` 仍是 `ok: true`、以 0 退出。

`-v` 是全局旗标，对 `exec`、`start` 要写在设备名之前，设备名之后的都归命令。它把设备是怎么被找到、每条路各是什么结果写到 stderr，`-vv` 再加上隧道自身的诊断；stdout 上的 `--json` 不受影响。`tailpaw mcp` 不看这两个旗标：它本来就把连接过程写到 stderr，隧道自身的诊断在它下面没有。`--no-discover` 对它同样有效（关掉之后设备换了地址就得重启 MCP 服务器）；默认情况下 MCP 的连接和命令行一样，连不上时在局域网上找一次再试。`discover_devices` 工具则是显式的发现。

## 6. 接入 MCP（Claude Code、Cursor 等）

```console
$ claude mcp add tailpaw -- tailpaw mcp     # Claude Code
$ claude mcp add -s user tailpaw -- tailpaw mcp   # 所有项目
```

Cursor 在 `.cursor/mcp.json` 里写 `{"mcpServers": {"tailpaw": {"command": "tailpaw", "args": ["mcp"]}}}`。

共 23 个工具：`list_devices`、`discover_devices`、`device_info`；`exec`、`task_start/status/output/write/kill/list`；`list_dir`、`read_file`、`write_file`、`stat`、`upload`、`download`；`forward`、`unforward`；`pty_open/read/write/resize/close`。返回的就是上面的信封；失败是带同一份 JSON 的工具错误。先配对（`tailpaw add`），服务器启动时读一次设备列表。`upload`/`download` 的本地路径是相对于**运行 MCP 服务器的机器**。

终端用完就 `pty_close`，任务是任务，不随 MCP 会话结束：一个开着不管的终端会一直占到它的超时（默认一小时）或运行名额（4 个），之后新建的任务排在它后面。各工具的上限、MCP `forward` 挑空闲端口的写法，见 [protocol.md](protocol.md) 的「MCP 工具」一节。

## 7. 设备端管理

| 命令 | 做什么 |
|---|---|
| `tailpaw agent run` | 前台运行；给的选项会被记住，登录自启时照此运行 |
| `tailpaw agent start` / `stop` | 后台启动（Windows 上经无窗口的控制台宿主）/ 停止 |
| `tailpaw agent status` | 状态；不显示任何凭据 |
| `tailpaw agent pair [--yes]` | 开配对窗口：配对串 + 二维码 + 配对码。`--minutes` 定窗口多长（1–60，默认 10） |
| `tailpaw agent devices` / `revoke <名>` | 已登记的客户端；吊销。`revoke --all` 重新开始 |
| `tailpaw agent logs [--lines N]` | 最近的日志 |
| `tailpaw agent install [--mode user\|service]` | 开机自启 + 防火墙规则；装完若 agent 没在跑就顺手把它启动起来 |
| `tailpaw agent uninstall` | 撤销上面这些，保留数据 |
| `tailpaw agent doctor` | 用浅显的话检查并解释问题 |
| `tailpaw agent firewall [--remove]` | 只管防火墙规则，只在 Windows 上有用 |

`agent run` 的常用选项：`--name`、`--ssh-port`、`--relay-port`、`--lan-mode direct|both|tunnel`、`--discovery open|hidden|off`、`--no-wan`（不连公网中继）、`--derp-region`、`--derpmap-url`。其余的：`--data-dir` 换数据目录，`--bind` 只在某个网络地址上服务，`--discover-port` 换发现的 UDP 端口，`--multicast` 也应答组播探针（本地要加 `tailpaw --multicast discover` 才会发），`--shell` 指定普通 SSH 会话用的 shell，`--verbose` 打印隧道的诊断。三个监听和公网中继全关掉的组合会被拒绝：那样没有任何东西能连上它。

`install`、`uninstall`、`firewall` 都带 `--dry-run`：只打印将要做什么，不改动任何东西。`install` 和 `firewall` 另有 `--ssh-port`、`--relay-port`（Windows 的防火墙规则覆盖的是这两个端口之间的整段，所以前者不能大于后者）和 `--firewall-profile`：默认 `private,domain`，`any` 表示所有网络，也可以给 `public`、`private`、`domain` 的逗号列表。`--mode service` 在 Linux 上还可以用 `--service-user` 指定服务跑在哪个账户下（默认 root）。`doctor` 接受同一组旗标（`--mode`、`--firewall-profile`、两个端口、`--data-dir`），按它们来判断，它给出的安装命令也原样带上这些设置。

**关于安装**。默认的 `user` 模式不需要管理员：Windows 写当前用户的 Run 键，Linux 写 systemd 用户单元，macOS 写 LaunchAgent。`--mode service` 注册系统服务（需要管理员/root），Windows 上以 SYSTEM、Linux 和 macOS 上以 root 的身份运行，在会话 0 / 没有桌面，调不了有界面的程序。Windows 的防火墙规则需要管理员；没有管理员时它们被跳过，Windows 会在 agent 第一次监听时弹出「允许访问」——**点「允许」**。点「取消」会让 Windows 生成阻止规则，之后局域网完全连不上，`doctor` 能认出来。

**服务模式的数据在别处**。服务跑在它自己的账户下，数据不放在你这个账户的目录里：Windows 上是 `C:\ProgramData\tailpaw\agent`，Linux 上是 `/var/lib/tailpaw`，macOS 上是 `/var/db/tailpaw`（都可以用 `--data-dir` 改）。要给这样一台设备配对、看它的状态或停掉它，得指明这个目录，并且带上相应的权限——管理员窗口里的 `tailpaw agent pair --data-dir "C:\ProgramData\tailpaw\agent"`，或者 `sudo tailpaw agent pair --data-dir /var/lib/tailpaw`；`doctor` 同理（`tailpaw agent doctor --mode service`），否则它只能说服务在运行，问不到 agent 本身。Windows 的服务没有终端，它报告的东西写在数据目录下的 `agent.log` 里；Linux 的服务照常写到标准错误，在日志里看（`sudo journalctl -u tailpaw`）。Windows 的服务被列成「正在运行」时，agent 的监听已经都起来了；起不来的话它很快就显示「已停止」，`install` 把这次安装判为失败，原因在 `agent.log` 里。启动和停止服务走系统的服务管理器：`Start-Service Tailpaw` / `Stop-Service Tailpaw`，`sudo systemctl start tailpaw` / `sudo systemctl stop tailpaw`；`tailpaw agent start` 碰到装成了服务的设备会提醒你这一点，而不是再起一个进程。Windows 上这个目录如果是安装时新建的，只有 SYSTEM 和管理员能读（`ProgramData` 默认让所有用户可读，安装时把它收紧了）。

**崩溃之后**。Linux 的单元写了 `Restart=on-failure`：agent 自己退出（不是被 `systemctl stop` 停掉的）3 秒后被重新拉起，两种模式都是。Windows 上没有这样的设置：登录自启的 agent 只在登录时启动，系统服务崩了也停在原地，要到下一次开机或者手动 `Start-Service Tailpaw`。要让它失败后自己起来，在管理员窗口里设一次：`sc.exe failure Tailpaw reset= 86400 actions= restart/5000/restart/5000/restart/5000`（安装器不替你设；删除服务时这个设置一并消失）。两种系统上，起不来的 agent 为什么起不来，Linux 看 `journalctl`，Windows 的服务看数据目录下的 `agent.log`。

`install` 装完不等你下次登录：agent 没在跑就把它启动起来，已经在跑的不动；`--json` 的结果里 `agent_running` 说它现在是否在跑，启动失败时另有 `start_error`。

Linux 上用户模式的单元随你登录而启动，也**随你登出而停止**，除非给这个用户开了 linger（`sudo loginctl enable-linger <用户>`，需要 root）；`install` 和 `doctor` 都会提醒。以 root 身份跑用户模式的 `install` 会被拒绝（`--dry-run` 除外）：用户单元要装给登录桌面的那个账户，请用那个账户来跑，或者改用 service 模式。`agent firewall` 在 Linux 上不改任何东西，只说明当前是 ufw 还是 firewalld 在管、该放行哪两个端口；`doctor` 也只认这两个，不检查手写的 iptables 或 nftables 规则。

**macOS**。安装的是一个 launchd 任务，标签 `com.tailpaw.agent`：

- 用户模式写 `~/Library/LaunchAgents/com.tailpaw.agent.plist`，在你登录桌面时运行，登出即停；agent 报告的东西在 `~/Library/Logs/tailpaw-agent.log`。请不要加 `sudo`。只经 SSH 登录、没人登录桌面时也能装，下次登录桌面时生效。
- 服务模式写 `/Library/LaunchDaemons/com.tailpaw.agent.plist`，开机即运行，日志是 `/var/db/tailpaw/agent.log`。手动启动：`sudo launchctl kickstart system/com.tailpaw.agent`。
- agent 崩溃后由 launchd 重新拉起（约 10 秒）；`tailpaw agent stop` 停掉的不会。重复 `install` 不打断正在运行的 agent，除非安装的内容变了。
- `uninstall` 两种模式都会清理；系统服务那一份需要 `sudo tailpaw agent uninstall`。
- 防火墙默认是关的。开着的时候，放行 tailpaw 需要管理员：`sudo tailpaw agent firewall`。`doctor` 会说明它是否挡着。
- 发布件没有经过 Apple 公证。从浏览器下载的会被系统拦下，确认来源之后用 `xattr -d com.apple.quarantine <文件>` 解除。
- Mac 睡眠时连不上；无人值守的机器请在系统设置里关掉自动睡眠。访问「桌面」「文稿」等受保护的目录时，macOS 可能要求授权。

`doctor` 的退出码：文本输出下只要有一条 `error` 级的发现就以 1 退出；`--json` 下恒为 0，`data.worst` 是最严重的级别。

直连网线、手机热点常被 Windows 归为「公用」网络，而规则默认只含专用+域。`doctor` 按**设备当前所在的网络**判断规则够不够用，并给出在这台机器上能用的安装命令：`tailpaw agent install --firewall-profile any`（规则仍只限本子网）。规则只在一部分网络上生效时——比如专用局域网之外还有一块带着流量的公用虚拟网卡（代理、VPN）——它是一条提醒而不是错误：局域网进得来，只是从那块网卡过来的进不来。安装时空跑计划和真实安装都会在公用网络上提醒这一点，包括没有管理员、防火墙规则被跳过的那一种。

`agent install` 会删掉所有名为 `Tailpaw` 的规则再重建（名字不分大小写），包括你当初在 Windows 的「允许访问」提示里点出来、名为 `tailpaw` 的那两条；`uninstall` 只删不还原。

## 8. 环境变量与数据目录

| 变量 | 作用 |
|---|---|
| `TAILPAW_HOME` | 同时重定向两端的数据目录：agent 在其下的 `agent/`，本地工具在其根下 |
| `TAILPAW_TEST_PTY=1` | 跑需要真实终端的测试 |
| `TAILPAW_TEST_START=1` | 跑真实后台启动 agent 的测试 |
| `TAILPAW_TEST_PUBLIC_DERP=1` | 让隧道的测试真的去连 Tailscale 的公共中继；默认不连 |
| `TAILPAW_SPIKE=1` | 跑测量用的测试（真实网卡上的发现、真实桌面上的进程），会动到这台机器的网络和窗口 |

后四个只给测试和测量用，程序本身只认 `TAILPAW_HOME`。

默认位置：Windows `%APPDATA%\tailpaw\agent\` 与 `%APPDATA%\tailpaw\`；Linux `~/.config/tailpaw/agent/` 与 `~/.config/tailpaw/`；macOS `~/Library/Application Support/tailpaw/agent/` 与 `~/Library/Application Support/tailpaw/`。以系统服务运行时 agent 的数据不在这里：Windows 上是 `C:\ProgramData\tailpaw\agent\`，Linux 上是 `/var/lib/tailpaw/`，macOS 上是 `/var/db/tailpaw/`（见上面「服务模式的数据在别处」）。设备侧的数据是身份所在，删掉它等于恢复出厂——所有客户端都要重新配对。

## 9. 排错

| 现象 | 看哪里 |
|---|---|
| `cannot reach` | 设备开着吗（`tailpaw agent run` / `status`）？同一个局域网？`tailpaw discover` 找得到吗？设备被准入拒绝从外面看和离线一样，所以要确认已配对且没被吊销（设备上 `tailpaw agent devices`） |
| `auth_failed` | 本机的钥匙没登记或被吊销：设备上 `tailpaw agent pair`，本地 `tailpaw add --lan` |
| `host_key_mismatch` | 回答的不是配对过的那台设备。**不要**直接重新配对，先到设备上核对它的主机密钥（`tailpaw agent status`） |
| 任务一直 `queued`，不开始 | 设备同时只跑 4 个任务，多出来的排队：`tailpaw tasks` 看哪几个占着名额，`kill` 掉几个 |
| `ssh` 一连上就退出，退出码 126 | 经典会话（普通 `ssh`、`tailpaw ssh`）也有 4 个的上限，或命令超过 8 KiB：退出码 127 则是命令在设备上起不来 |
| 命令输出是乱码 | `--encoding utf8`，或在命令里自己设定编码 |
| 局域网连不上但 `discover` 找得到 | 多半是防火墙：设备上 `tailpaw agent doctor` |
| 跨网络连不上 | 公共中继没有 SLA、部分地区不可达；同一局域网不受影响 |
| MCP 工具都说 `device_not_found` | 服务器启动时读的设备列表：先 `tailpaw add` 再启动客户端；确认客户端与本工具用的是同一个 `TAILPAW_HOME` |

## 10. 构建

```console
$ scripts/build.sh v0.1.0        # bin/ 下的 tailpaw-windows-amd64.exe、tailpaw-linux-amd64、tailpaw-darwin-arm64、tailpaw-darwin-amd64
$ go test ./...               # 常规测试；需要真实终端时加 TAILPAW_TEST_PTY=1
$ scripts/smoke.sh bin/tailpaw-linux-amd64 --mcp     # 对发布件做一遍冒烟（见下）
```

`scripts/smoke.sh <发布件> [--mcp]` 在 Linux 和 macOS（Apple 芯片）上跑过。它用来在一台什么都没装的机器上检查发布件：在临时目录里起一台只监听回环地址的设备，与之配对，再把日常命令逐项检查一遍，每项打印 `PASS` 或 `FAIL`；带 `--mcp` 且机器上有 `python3` 时，把 MCP 工具也各跑一遍。它自己把 `TAILPAW_HOME` 指到临时目录，不碰你的数据目录，结束时把设备和目录都清掉。

MCP 这一遍（`scripts/mcp-smoke.py`，也可以单独对一个配对好的设备跑）在**设备**上写文件时只用它自己的 `tailpaw-mcp-smoke/` 目录，并且只删自己知道名字的文件，所以在一台设备上连着跑也不会撞上一次留下的东西；`--remote` 指的是这个目录的父目录，盘符根目录会被拒绝。设备上没有 python 或 vi 的那几段打印 `SKIP`，不算失败。在终端里启动的解释器和编辑器拿到一个临时的主目录、不带会话状态，不往设备用户自己的历史里写。这台机器上已经有 agent 在跑时，冒烟用的设备会因为发现端口被占着起不来，脚本会把原因直接说出来。

## 11. 已知限制

- Windows 上自启用的 `conhost --headless` 是未公开的用法，只在 Windows 11 上验证过；Windows 10 上不行的话用 `tailpaw agent start --plain`。
- Windows 上非交互命令通过 PowerShell 的 `-EncodedCommand` 下发，在开了严格脚本监控的环境里可能触发告警。
- 经公网中继时，端口转发与文件传输的速度受中继限速影响。
- 同一条输出流里混用两种编码无法正确解码。
- **两台设备同名时只能留一台。** 本地按名字记住设备，`tailpaw exec <名字>` 也按名字找：`discover` 会列出两行同名的，给第二台配对（`add --lan` 或配对串）会悄悄顶掉第一台的条目，本地工具就忘了它（设备那边仍然认这台电脑的钥匙）。所以给每台设备起一个局域网里唯一的名字：`tailpaw agent run --name <名字>`。设备名默认取主机名，克隆出来的虚拟机很容易撞。
- 隧道的客户端用完后，设备要到最后一次会话约 9 分钟后才回收它在 WireGuard 里的那部分（上游 wireguard-go 的回收周期），期间每条连接占着两个 goroutine。不再累积，但也不是立刻还回去。
