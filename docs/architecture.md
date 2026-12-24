# 架构

Tailpaw 让 AI agent（或人）调试远程设备：跑命令、跟后台任务、读写文件、转发端口、驱动交互终端。设备侧是 `tailpaw agent`，本地侧是 `tailpaw <命令>` 与 `tailpaw mcp`，同一个二进制的两组子命令。

## 1. 总览

```
┌──────────── 本地（AI agent 所在机器）────────────┐         ┌──────────────── 远端设备 ────────────────┐
│ Claude Code / Cursor / 人                       │         │ tailpaw agent（设备上常驻）             │
│   │ MCP(stdio)                 │ shell         │         │                                        │
│   ▼                           ▼               │         │ ┌────────────┐  ┌────────────────────┐  │
│ tailpaw mcp ────────── tailpaw <cmd> --json     │         │ │ SSH 服务端  │◄─┤ tailcat.Server ①   │  │
│   └──────────────┬───────────────────┘          │         │ │（自研）    │  │ 公网 DERP           │  │
│                  ▼                              │         │ │            │◄─┤ tailcat.Server ②   │  │
│        client 核心（拨号 + 内置 SSH 客户端）      │         │ │            │  │ 内嵌 DERP（无外网） │  │
│   设备注册表 / 隧道 dialer / 局域网发现           │         │ └─────┬──────┘  └─────────┬──────────┘  │
└──────────┬───────────────────────┬──────────────┘         │  ③    │  ②                │ ①          │
           │ ① tailcat 隧道        │ ③ 局域网直连 SSH      │       │    └────────────────┘             │
           │ ② tailcat 隧道        │ 47474/tcp            │  TCP 47474 直连监听   内嵌 DERP+STUN  │
           │    （内嵌中继）        │                      │       │                47475/tcp+udp     │
           ▼                      │ ④ UDP 发现            │  同一套 handler ◄──── 内嵌中继      │
      WireGuard + PSK              │    47474/udp         │                                       │
                                    └────────────────────►│  UDP 47474 应答                       │
                                               SSH 加密（主机密钥钉扎 + 公钥认证）             │
└────────────────────────────────────────────────┘
```

三条路径汇入**同一个** SSH 服务端，对上层完全透明：

| 路径 | 适用 | 预算 | 需放行的入站 |
|---|---|---|---|
| ③ `lan-direct`：SSH 直连 | 同网段，最快 | 2 秒 | TCP 47474 |
| ② `tunnel-lan`：经设备内嵌中继的隧道 | 同网段但不想暴露 SSH 端口 | 8 秒 | TCP+UDP 47475 |
| ① `tunnel-wan`：经公网中继的隧道 | 跨网络 | 15 秒 | 无（只需主动出站） |

隧道路径的预算不低于 6 秒：并发下偶发握手丢包，WireGuard 5 秒后才重传（见 `spikes.md`）。

## 2. 包结构

| 包 | 职责 |
|---|---|
| `cmd/tailpaw` | 入口 |
| `internal/cli` | cobra 命令行；各命令输出文本或同一套 JSON 信封（例外见使用指南第 5 节） |
| `internal/mcp` | MCP server（stdio），把 `client` 暴露成 23 个工具 |
| `internal/client` | 本地核心：设备注册表、三路拨号赛跑、内置 SSH 客户端、SFTP、转发、终端、输出解码、连接池、按设备归并的发现结果 |
| `internal/registry` | `devices.json`：已配对设备与本地 SSH 密钥 |
| `internal/pairing` | 配对串 `tailpaw://v1?…` 的编码与解析 |
| `internal/agent` | 设备端装配：身份、`clients.json`、控制通道、发现应答、日志环、单实例锁 |
| `internal/agentinstall` | 安装：自启（Windows Run 键 / systemd 用户单元 / macOS LaunchAgent）、服务模式（系统服务、它自己的数据目录）、防火墙规则、`doctor` |
| `internal/winsvc` | agent 作为 Windows 服务运行：向服务管理器报到、保持「正在运行」的状态、响应停止请求 |
| `internal/sshserver` | SSH 服务端：主机密钥、认证决策、会话（exec / 终端 / SFTP / 转发 / 子系统）、审计 |
| `internal/sftpwire` | SFTP 请求的路径改写：Windows 上把 `C:/x`、`C:\x` 补成服务端认的 `/C:/x`，系统自带的 SFTP 客户端（OpenSSH 9 起的 `scp`）按习惯的写法就能用 |
| `internal/tasks` | 任务注册表：环形缓冲 + 落盘、限额与保留 |
| `internal/shellrun` | 按设备平台选择 shell（PowerShell / cmd / sh）并拼出启动参数 |
| `internal/winproc` | 进程启动：Windows 挂起创建 + Job Object + ConPTY；Unix 新会话 + 进程组 + pty |
| `internal/protocol` | `tailpaw` 子系统与控制通道共用的 JSON-RPC 2.0（按行分隔） |
| `internal/discover` | 局域网发现：UDP 探针与单播应答，广播为主、组播可选；每个单播目的地一个 nonce，被代理中转的应答也认得出是哪个探针的；过半没人应答的探针再问一次，一个数据报丢了不至于找不到设备 |
| `internal/clients` | `clients.json`：已登记的客户端公钥与配对窗口 |
| `internal/tunnel` | tailcat 的唯一封装：身份文件、双实例、内嵌 DERP、地址合成、按 URL 记账的中继表缓存、用完即忘的客户端节点、本地隧道客户端 |
| `internal/audit` | 审计日志（JSONL） |
| `internal/qr` | 用终端字符画二维码，`tailpaw agent pair` 显示配对串用 |

依赖方向：`cli` → `{client, mcp, agent, agentinstall, qr}`；`mcp` → `client`；`client` → `{registry, pairing, protocol, sshserver(常量), tunnel, discover}`；`agent` → `{sshserver, tasks, clients, discover, protocol, audit, tunnel, shellrun}`；`sshserver` → `{sftpwire, shellrun, audit}`。远端与本地代码按包隔离，只有 `protocol`、`discover`、`pairing`、`tunnel` 两端共用。`github.com/tailscale/tailcat` 的网络栈只在 `internal/tunnel` 里用；此外只有两处导入它，都只是为了 `tailcat.Addr` 这个地址字符串类型：`internal/pairing` 把它作为配对串里 `a=` 的字段类型，`internal/agent/control.go` 把地址转成这个类型去拼配对串。

## 3. 一次连接：赛跑

`client.Connect` 不猜设备在哪，而是把三条路同时发起，谁先完成「SSH 握手 + 主机密钥校验 + 公钥认证 + ping」就用谁，其余立刻取消：

- **候选**：③ 设备的每个局域网地址；② 任一局域网地址 + 设备身份（公钥与预共享密钥）+ 内嵌中继的端口与证书钉扎，地址由 `tunnel.RelayAddr` 现场合成（最多试 3 个地址）；① 注册表里的公网地址原样。
- **延后**：存在 ③ 候选时，② 晚 100 毫秒、① 晚 300 毫秒启动；上次成功的路径不延后。
- **建隧道前先看中继**：② 会先用 1.5 秒探一下内嵌中继的 TCP 端口——设备关机时该端口不通，若直接建隧道客户端会一直重连到预算用完。
- **设备明确拒绝就立即结束**：任何一条路报 `auth_failed`，其余路不再等预算。`auth_failed` 只给设备亲口说「认不出这把钥匙」的情形（握手错误 `unable to authenticate`）；握手超时或连接被切断是网络的事，报 `timeout` 或 `unreachable`，并且可重试——把它们当成拒绝，会让一条慢隧道把眼看要成功的直连一起取消（`spikes.md` 第 29 项）。
- **注册表过期**（上次成功超过 10 分钟）时，赛跑期间后台向局域网发一次发现探针；赛跑失败且设备沉默时，用探针找到的地址再赛跑一次。`--no-discover` 关掉这一切，`--path`/`--offline` 限定路径。MCP 服务器的连接池重连时走的是同一套，所以设备的地址变了之后，下一次工具调用自己找得到（`spikes.md` 第 57 项）。

失败时返回稳定错误码：`device_not_found`、`unreachable`、`host_key_mismatch`、`auth_failed`、`timeout`、`unsupported` 等，`detail` 列出每条路的结果（隧道路由不带地址——那是凭据）。被设备拒绝与设备离线在外部无法区分，`unreachable` 的提示里总会写上「在设备上运行 `tailpaw agent pair`」。

## 4. 信任与准入

- **隧道层**：WireGuard + 预共享密钥（在配对串/`identity.json` 里）。能建起隧道即证明持有配对串。准入只靠它：服务端的 `AllowClient` 钩子对谁都放行，设它只是为了在客户端第一次宣告时被叫到一声，好把节点记下来、用完之后忘掉（见下面「隧道的服务端记着谁」）。
- **SSH 层**：只认公钥 + 主机密钥钉扎。本地永远核对设备的主机密钥指纹，不一致即 `host_key_mismatch` 硬错误。

| 连接来源 | 设备状态 | 方式 | 结果 |
|---|---|---|---|
| 隧道（①/②） | 从未配对过 | 未知公钥 | 放行并登记（「首日」） |
| 隧道 | 已配对，配对窗口关闭 | 未知公钥 | 拒 + 审计 |
| 隧道 | 已配对，配对窗口开启 | 未知公钥 | 设备端批准才登记（终端逐个确认，或 `--yes`） |
| 局域网直连 | 窗口开启 | 配对码 | **受限会话**：只能 `ping`、`device.info`、`device.enroll` |
| 局域网直连 | 任意 | 已登记公钥 | 放行 |
| 局域网直连 | 其余 | — | 拒 |

两条与最初计划不同、更安全的规定：

- **「已配对」是粘性的**。吊销最后一个客户端不会让设备回到「未配对」，否则被吊销的客户端（它仍持有配对串）经隧道即可重新登记。只有 `tailpaw agent revoke --all` 才重新开始。
- **配对窗口期间经隧道来的未知公钥也要设备批准**。否则任何一次 `tailpaw agent pair` 都是被吊销客户端的回头路。

局域网上配对（`tailpaw add --lan`）没有隧道可依靠，靠的是设备显示的配对码和它宣告的主机密钥：握手验证设备持有这把钥匙，配对码由设备的操作者当着配对的人输入。设备从它的每个地址各应答一次，本地按设备归并、从最快的地址试起；不可达，或应答的是另一台设备（现有的主机密钥不是它的——带 TUN 的代理的地址上，应答的其实是本机自己的 agent），就换下一个地址（`spikes.md` 第 32、47、48 项）。

详见 `security.md`。

## 5. 设备端

### 启动顺序（`agent run`）

1. 载入/创建身份 `identity.json`（节点密钥、预共享密钥、固定的公网中继区域、内嵌中继证书）。
2. 隧道层：内嵌 DERP + STUN（47475/tcp+udp）→ LAN 实例 `Listen(":22")`。公网实例在后台启动：预算 5 秒，失败每 30 秒重试，不拖住局域网路径。首次有外网时用 `PickBestRegion` 选区域并写入身份文件固定。
3. 直连 SSH 监听（47474）。
4. 控制通道（回环 TCP + 数据目录里的令牌文件）。
5. 发现应答（UDP 47474）。
6. 等待停止（Ctrl-C 或 `agent stop`）。

数据目录里的东西：`identity.json`、`derpmap.json` 和旁边记着它来自哪个 URL、对应 ETag 的 `derpmap.etag`、`ssh_host_ed25519_key`、`clients.json`、`config.json`（上次 `agent run` 的选项——是 agent 自己写的记录，登录自启不带旗标启动它时照这个来；不给人编辑，要改设置就带新的旗标再跑一次 `agent run` 或 `agent install`。实施计划的数据目录清单里写的是 `config.yaml`，没有做成那样的配置文件）、`tasks/`、`audit.jsonl`、`control.json`（运行期间）。Linux 上还有 `agent.lock`，单实例锁锁在它上面；Windows 上没有这个文件，单实例靠一个命名互斥量。

### 作为系统服务运行（`--mode service`）

服务模式给无人值守的机器用，有三处和登录自启不同：

- **数据目录是服务自己的**，不在某个用户的配置目录里：Windows 上 `C:\ProgramData\tailpaw\agent`，Linux 上 `/var/lib/tailpaw`，macOS 上 `/var/db/tailpaw`。服务的命令行（Windows 的 `binPath`、Linux 的 `ExecStart`）总是带上 `--data-dir`。Linux 的系统服务没有 `HOME`，不指明的话 agent 连默认目录都找不到。Windows 上这个目录如果是安装时新建的，访问控制列表只给 SYSTEM 和 Administrators，并且不继承上级的（`ProgramData` 默认让所有用户可读）；Linux 上由 systemd 的 `StateDirectory=` 以 0700 建立、归服务账户所有，macOS 上由安装器照样建立。
- **Windows 上 agent 要向服务管理器报到**（`internal/winsvc`）：被服务管理器启动的进程得说自己开始启动、再说自己在运行，并响应停止请求。不报到的进程半分钟后被服务管理器判为启动失败，列表里显示已停止而进程还在跑，`sc stop` 也停不了它。登录自启的 agent 不经过这条路。
- **「正在运行」说的是实话**：agent 等自己的监听都起来了才说在运行，所以列成正在运行的 Windows 服务就是在服务的；死在第一个监听上的服务不会被报成启动成功，`agent install` 等不到「正在运行」就把安装判为失败。启动过程中也接受停止，启动得太久可以叫停；停止时先说「停止进行中」，等 agent 真的结束才说「已停止」。
- **Windows 上它没有终端**，报告的东西写进数据目录下的 `agent.log`（带时间戳；超过 4 MiB 时下一次启动把它换成 `agent.log.1`）；起不来的原因也写在这里，服务管理器只记一个退出码。Linux 的服务照常写到标准错误，systemd 收进日志：`sudo journalctl -u tailpaw`。macOS 上由 launchd 写进数据目录下的 `agent.log`，不轮转。

因为这个数据目录不是当前账户的默认位置，给它配对、看状态、做体检都要带上 `--data-dir` 和相应的权限；`agent start` 发现已注册服务时会指引用服务管理器去启动。

### 隧道的服务端记着谁（`internal/tunnel`）

tailcat 的服务端从客户端第一次宣告起就记着这个节点，直到有人调 `DisconnectClient`，别的路径都不会移除它。而每个 Tailpaw 客户端都是新节点（硬规则）：放着不管，设备跑过的每一条隧道连接都留下一个对端和两个 goroutine，找数据包的对端又要遍历这张表，越来越慢（`spikes.md` 第 40 项）。所以设备的两个服务端各带一份记账（`peers.go`）：

- 节点在第一次宣告时被记下，从此有 30 秒去开连接——一条路端到端最多 15 秒。赛跑中输掉的那条路宣告了就再也不连接，30 秒后被忘掉。
- 经监听器接受的连接按**节点**计数。只要还有一条开着，节点就不动：`DisconnectClient` 不重置连接，只是让它们停到超时。
- 最后一条连接结束 10 秒后才忘：隧道的 TCP 栈就在本进程里，刚关的连接还要发 FIN、还要在 TIME-WAIT 里待 5 秒，都要这个对端。问服务端时先放开记账的锁，否则和一条正在关闭的连接互相等死（`spikes.md` 第 41 项）。

WireGuard 设备里惰性建出来的对端是另一回事：wireguard-go 自己在最后一次会话 540 秒后回收它们，tailcat 没有把「节点已移除」通知到设备这一层。所以连接结束后那两个 goroutine 要到那时才降回来，但不再累积。

### 会话与任务

- **经典会话**（普通 `ssh`、`tailpaw ssh`）绑定在通道上：客户端断开连接或关闭会话通道即结束。上限 4 个并发（`sshserver.Options.MaxSessions`），超了的会话一连上就以退出码 126 结束。客户端是否还在用每秒探一次（`sessionGone`）：只关通道不断连接的多路复用客户端也能被察觉。
- **任务**（`exec`、`task.start`、终端）与通道解耦，记在注册表里；`exec` 等待超时即**移交**——不杀、不重复提交，返回 `task_id`，用 `task.output` 续读。同样最多 4 个同时**运行**，但多出来的不拒绝而是排队（`status: queued`），前面的结束一个就自动启动一个；两个上限各算各的，互不占用。
- 任务的结束以**主进程退出**为准，而不是管道 EOF；随后结束整棵进程树（Windows：Job Object；Unix：进程组）。
- **stdin**：`task.write` 往开着 stdin 的任务里写，`task.close_input` 给它 EOF。关闭要的是「输入到头了」这个状态——stdin 已经关了、或任务已经结束，都照常成功；排队中的任务在启动那一刻拿到 EOF。往已结束、已关闭或还没启动的任务上写则被拒绝，错误里说明是哪种（`spikes.md` 第 43 项）。
- **输出分页**在行与字符的边界上切：一页优先停在行尾，行比页长时停在字符边界；程序刚写出半个字符时先扣住不发。按 `max_bytes` 任意截断会让按行判断编码的读端读到半行、让中文输出从切点起全是乱码（`spikes.md` 第 46 项）。
- **审计**记每一条命令，子系统启动的也在内：命令全文（至多 2 KiB）、任务的 id，在它启动的那一刻写入，不等调用返回；退出状态发出之前先记下这条会话怎么结束的。
- **SFTP** 服务的是该用户用命令就能到达的文件系统，相对路径从主目录算起。服务端是 `github.com/pkg/sftp`，它按 Unix 的规矩判断绝对路径：Windows 上要写成 `/C:/x`。Windows 上设备的请求先经 `internal/sftpwire`，把不带斜杠的 `C:/x` 补成它，这样 OpenSSH 9 起默认走 SFTP 的 `scp` 用 `scp 文件 设备:C:/x` 也能连（`spikes.md` 第 35 项）。

### 进程（`internal/winproc`）

统一两条调用顺序，弄反会丢输出或卡死：

- 管道子进程：`Wait` → `Kill`（只结束剩余的）→ 读到 EOF → `Close`。
- 终端子进程：`Wait` → `Kill` → `EndOutput` → 读到 EOF → `Close`。Windows 上终端的最后几句是 conhost 在程序退出之后才写的，`EndOutput` 关闭伪控制台让它交出来；输出管道的读端自己读到 EOF 后关闭，尾巴不会丢。

Windows 上终端子进程**不带** `CREATE_NEW_PROCESS_GROUP`：该标志让新进程组对 Ctrl-C 免疫，带上后中断字节到不了程序。管道子进程仍带它。

进程退出后还留在管道里的输出是命令写过的，读方一个字节都不能少。所以两端的管道都归 `winproc` 自己管、到 `Close` 才关：Unix 上不能用 `exec.Cmd` 的 `StdoutPipe` 一类，它们在 `Wait` 看到进程退出时就关掉读端（见 `spikes.md` 第 26 项）。

Windows 上一棵进程树由两样东西结束：

- **Job Object**（`KILL_ON_JOB_CLOSE`）：子进程在挂起状态被赋进去，它和它的一切后代都在里面。
- **按父子关系逐个结束，先冻住**：经「应用执行别名」启动的程序（`WindowsApps` 下的 `py.exe`、`python.exe`、`winget.exe`、`ubuntu.exe` 等）**不进**这个 Job——Windows 把它放进系统自己的一个 Job。所以 `Kill` 和 `Close` 都先把主进程之下还活着的进程**挂起**（主进程自己还在跑的也一起挂起），按父进程号把找到的逐个挂起，再一遍遍找，直到下面没有新的（至多 4 遍）；然后才结束 Job，剩下的通过手里攥着的句柄结束。不先冻住不行：手工结束一个进程，它的父进程接着跑命令的下一行，可能又启动别的；别名正在启动的东西也还没出现在表里。这个遍历只在主进程的句柄还握着时做：那时它的进程号不可能被别的进程用走（`spikes.md` 第 27、49 项）。

  `Close` 事后把主进程恢复运行：它只收走 Job 以外的东西，不动还在跑的任务。

  找不到的只有一种：别名启动它的那个父进程已经自己退了的进程，比如一个立刻退出的 `cmd.exe` 留下的 `py.exe`。父子表里它不挂在任何人下面。在 Job 里的随 Job 结束；经别名启动的会留下。

### 终端里的 shell（`internal/shellrun`）

不带命令的终端跑设备用户的交互 shell，加载它的配置。两处是有意不同于用户自己开的终端的：

- **PowerShell 不显示历史预测**。PSReadLine 默认把历史里的最后一条当「下一条命令」用灰色画在提示符后面；对读终端的程序（agent）来说那和已经输入的命令没有区别。
- **不往设备用户自己的 shell 历史里写**。在 Tailpaw 的终端里敲命令的常常是程序，测试也在这里敲；PowerShell 上是 `HistorySaveStyle SaveNothing`，Unix 上给出 `HISTFILE=/dev/null`（配置文件里自己指定了历史文件的 shell 以配置为准）。

## 6. 输出与编码

原始字节走完 SSH、RPC 与偏移全程，解码只在本地：按行先试 UTF-8，否则按 GB18030。纯 ASCII 的行不打标签，其余标注 `utf-8` 或 `gb18030`，只有同一条流里确实混了两种编码才标 `mixed`。设备默认不碰代码页；`encoding: utf8` 让 Windows 的 shell 切到 UTF-8（代价是原生工具改说英语）。

**stdin** 走的是另一条路。PowerShell 按**启动时**读定的代码页解码 stdin，命令里再设无效。所以 UTF-8 模式下带 stdin 的任务不把脚本交给 stdin：`chcp 65001` 之后把脚本放进命令行，过长的经环境变量加一段引导代码带过去，stdin 留给之后 `write` 送来的 UTF-8 文本（`spikes.md` 第 28 项）。命令看到的环境和写在命令行上时一样：环境变量在它启动前就被删掉，引导代码自己的变量是私有的，传给它的 stdin 作为参数进去、第一条语句就撤掉（`spikes.md` 第 50 项）。

## 7. 限额

| 项 | 值 |
|---|---|
| 并发任务 / 经典会话 | 各 4；任务超了排队，经典会话超了拒绝 |
| 任务超时 | 默认 1 小时，上限 7 天 |
| 每流内存缓冲 / 落盘上限 | 1 MiB / 64 MiB |
| 结束的任务保留 | 最近 100 个或 24 小时 |
| 内联输出 | 每流 64 KiB（头尾各半），上限 320 KiB |
| 命令长度 | 8 KiB |
| SSH 握手 / 配对码 / 配对窗口 | 15 秒 / 5 分钟且单次 / 默认 10 分钟 |
| 协议单帧 | 1 MiB |
