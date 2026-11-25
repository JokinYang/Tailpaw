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
| `internal/cli` | cobra 命令行；每个命令输出文本或同一套 JSON 信封 |
| `internal/mcp` | MCP server（stdio），把 `client` 暴露成 23 个工具 |
| `internal/client` | 本地核心：设备注册表、三路拨号赛跑、内置 SSH 客户端、SFTP、转发、终端、输出解码、连接池 |
| `internal/registry` | `devices.json`：已配对设备与本地 SSH 密钥 |
| `internal/pairing` | 配对串 `tailpaw://v1?…` 的编码与解析 |
| `internal/agent` | 设备端装配：身份、`clients.json`、控制通道、发现应答、日志环、单实例锁 |
| `internal/agentinstall` | 安装：自启（Windows Run 键 / systemd 用户单元）、服务模式、防火墙规则、`doctor` |
| `internal/sshserver` | SSH 服务端：主机密钥、认证决策、会话（exec / 终端 / SFTP / 转发 / 子系统）、审计 |
| `internal/tasks` | 任务注册表：环形缓冲 + 落盘、限额与保留 |
| `internal/shellrun` | 按设备平台选择 shell（PowerShell / cmd / sh）并拼出启动参数 |
| `internal/winproc` | 进程启动：Windows 挂起创建 + Job Object + ConPTY；Unix 新会话 + 进程组 + pty |
| `internal/protocol` | `tailpaw` 子系统与控制通道共用的 JSON-RPC 2.0（按行分隔） |
| `internal/discover` | 局域网发现：UDP 探针与单播应答 |
| `internal/clients` | `clients.json`：已登记的客户端公钥与配对窗口 |
| `internal/tunnel` | tailcat 的唯一封装：身份文件、双实例、内嵌 DERP、地址合成、本地隧道客户端 |
| `internal/audit` | 审计日志（JSONL） |

依赖方向：`cli` → `{client, mcp, agent, agentinstall}`；`mcp` → `client`；`client` → `{registry, pairing, protocol, sshserver(常量), tunnel, discover}`；`agent` → `{sshserver, tasks, clients, discover, protocol, audit, tunnel}`。远端与本地代码按包隔离，只有 `protocol`、`discover`、`pairing`、`tunnel` 两端共用。`internal/tunnel` 之外没有任何文件导入 `github.com/tailscale/tailcat`。

## 3. 一次连接：赛跑

`client.Connect` 不猜设备在哪，而是把三条路同时发起，谁先完成「SSH 握手 + 主机密钥校验 + 公钥认证 + ping」就用谁，其余立刻取消：

- **候选**：③ 设备的每个局域网地址；② 任一局域网地址 + 设备身份（公钥与预共享密钥）+ 内嵌中继的端口与证书钉扎，地址由 `tunnel.RelayAddr` 现场合成（最多试 3 个地址）；① 注册表里的公网地址原样。
- **延后**：存在 ③ 候选时，② 晚 100 毫秒、① 晚 300 毫秒启动；上次成功的路径不延后。
- **建隧道前先看中继**：② 会先用 1.5 秒探一下内嵌中继的 TCP 端口——设备关机时该端口不通，若直接建隧道客户端会一直重连到预算用完。
- **设备明确拒绝就立即结束**：任何一条路报 `auth_failed`（这只可能在主机密钥校验通过之后发生，所以确实是设备说的），其余路不再等预算。
- **注册表过期**（上次成功超过 10 分钟）时，赛跑期间后台向局域网发一次发现探针；赛跑失败且设备沉默时，用探针找到的地址再赛跑一次。`--no-discover` 关掉这一切，`--path`/`--offline` 限定路径。

失败时返回稳定错误码：`device_not_found`、`unreachable`、`host_key_mismatch`、`auth_failed`、`timeout`、`unsupported` 等，`detail` 列出每条路的结果（隧道路由不带地址——那是凭据）。被设备拒绝与设备离线在外部无法区分，`unreachable` 的提示里总会写上「在设备上运行 `tailpaw agent pair`」。

## 4. 信任与准入

- **隧道层**：WireGuard + 预共享密钥（在配对串/`identity.json` 里）。能建起隧道即证明持有配对串。`AllowClient` 留空——见下面的硬规则。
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

详见 `security.md`。

## 5. 设备端

### 启动顺序（`agent run`）

1. 载入/创建身份 `identity.json`（节点密钥、预共享密钥、固定的公网中继区域、内嵌中继证书）。
2. 隧道层：内嵌 DERP + STUN（47475/tcp+udp）→ LAN 实例 `Listen(":22")`。公网实例在后台启动：预算 5 秒，失败每 30 秒重试，不拖住局域网路径。首次有外网时用 `PickBestRegion` 选区域并写入身份文件固定。
3. 直连 SSH 监听（47474）。
4. 控制通道（回环 TCP + 数据目录里的令牌文件）。
5. 发现应答（UDP 47474）。
6. 等待停止（Ctrl-C 或 `agent stop`）。

数据目录里的东西：`identity.json`、`derpmap.json`、`ssh_host_ed25519_key`、`clients.json`、`config.json`（上次 `agent run` 的选项）、`tasks/`、`audit.jsonl`、`control.json`（运行期间）。

### 会话与任务

- **经典会话**（普通 `ssh`、`tailpaw ssh`）绑定在通道上：客户端断开连接或关闭会话通道即结束。上限 4 个并发（`sshserver.Options.MaxSessions`）。客户端是否还在用每秒探一次（`sessionGone`）：只关通道不断连接的多路复用客户端也能被察觉。
- **任务**（`exec`、`task.start`、终端）与通道解耦，记在注册表里；`exec` 等待超时即**移交**——不杀、不重复提交，返回 `task_id`，用 `task.output` 续读。
- 任务的结束以**主进程退出**为准，而不是管道 EOF；随后结束整棵进程树（Windows：Job Object；Unix：进程组）。

### 进程（`internal/winproc`）

统一两条调用顺序，弄反会丢输出或卡死：

- 管道子进程：`Wait` → `Kill`（只结束剩余的）→ 读到 EOF → `Close`。
- 终端子进程：`Wait` → `Kill` → `EndOutput` → 读到 EOF → `Close`。Windows 上终端的最后几句是 conhost 在程序退出之后才写的，`EndOutput` 关闭伪控制台让它交出来；输出管道的读端自己读到 EOF 后关闭，尾巴不会丢。

Windows 上终端子进程**不带** `CREATE_NEW_PROCESS_GROUP`：该标志让新进程组对 Ctrl-C 免疫，带上后中断字节到不了程序。管道子进程仍带它。

## 6. 输出与编码

原始字节走完 SSH、RPC 与偏移全程，解码只在本地：按行先试 UTF-8，否则按 GB18030，结果标注 `utf-8 | gb18030 | mixed`。设备默认不碰代码页；`encoding: utf8` 让 Windows 的 shell 切到 UTF-8（代价是原生工具改说英语）。

## 7. 限额

| 项 | 值 |
|---|---|
| 并发任务 / 经典会话 | 各 4 |
| 任务超时 | 默认 1 小时，上限 7 天 |
| 每流内存缓冲 / 落盘上限 | 1 MiB / 64 MiB |
| 结束的任务保留 | 最近 100 个或 24 小时 |
| 内联输出 | 每流 64 KiB（头尾各半），上限 320 KiB |
| 命令长度 | 8 KiB |
| SSH 握手 / 配对码 / 配对窗口 | 15 秒 / 5 分钟且单次 / 默认 10 分钟 |
| 协议单帧 | 1 MiB |
