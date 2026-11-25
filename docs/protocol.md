# 协议

Tailpaw 有四种线格式，都版本化、都两端共用（`internal/protocol`、`internal/discover`、`internal/pairing`）：

| 格式 | 用途 | 载体 |
|---|---|---|
| JSON-RPC 2.0 | 本地 ↔ 设备的 `tailpaw` 子系统；设备 ↔ 自己的命令行（控制通道） | SSH 会话通道 / 回环 TCP，按行分隔 |
| 发现报文 | 局域网里找设备 | UDP 47474 |
| 配对串 | 把设备的隧道身份交给一个客户端 | 文本 / 二维码 |
| 命令行 JSON 信封 | CLI `--json` 与 MCP 工具的返回 | stdout / MCP |

## 1. JSON-RPC

- 一行一条消息，UTF-8，`jsonrpc` 必须是 `"2.0"`；`id` 必须是整数（通知没有 `id`，也不被回答）。
- 单帧上限 1 MiB（超限的帧被丢弃并回 `-32700`）。一条响应超过它就永远送不到，所以输出分页：`task.start` 的内联输出每流最多 320 KiB，`task.output` 每页最多 384 KiB。
- 两端对等：`protocol.Conn` 既应答对方的请求，也能发起请求。
- 时间是 RFC 3339；`[]byte` 在线上是 base64；**偏移永远是字节偏移**（解码前的），解码只在本地。
- 协议版本 `protocol.Version = 1`，由 `ping` 报告；只在某条消息改变含义时才变。

### 错误码

标准码 `-32700`（解析）、`-32600`（无效请求）、`-32601`（方法不存在）、`-32602`（参数无效）、`-32603`（内部错误）；应用码：

| 码 | 名称 | 含义 |
|---|---|---|
| 1001 | `task_not_found` | 没有这个任务 |
| 1002 | `too_many_tasks` | 并发任务已满 |
| 1003 | `forbidden` | 这个会话不许调该方法（如配对码会话调 `task.*`） |
| 1004 | `pairing_required` | 设备端无人批准这把钥匙 |
| 1005 | `spawn_error` | 命令无法启动 |
| 1006 | `unsupported` | 平台不支持（如无终端时调 `task.resize`） |

### 方法

**任何会话**（包括配对码换来的受限会话）：

| 方法 | 参数 | 结果 |
|---|---|---|---|
| `ping` | — | `{server_time, version, protocol}` |
| `device.info` | — | `{name, id, host_key, os, arch, version, user, home, hostname, shells{default,available}, code_page{oem,ansi}, lan{ips,ssh_port,derp_port,stun_port,lan_mode}, tunnel{wan_addr,lan_addr,wan_ready,lan_ready,derp_cert,wan_error}, paired_as, limits{…}}` |
| `device.enroll` | `{name, public_key}` | `{name, host_key, tunnel{…}}`。**只对受限会话开放**，别处返回 `forbidden` |

**仅已登记公钥的会话**：

| 方法 | 参数 | 结果 |
|---|---|---|
| `device.pair_open` | `{minutes}` | `{expires_at}` |
| `task.start` | `{command, shell?, dir?, env?, encoding?, stdin?, tty?, cols?, rows?, timeout_s?, wait_s?, inline_bytes?}` | `{task, output?}` |
| `task.list` | — | `{tasks: [TaskInfo…]}`，最新的在前 |
| `task.get` | `{id, wait_s?}` | `TaskInfo`（长轮询：`wait_s` 内结束即返回，否则返回当前状态） |
| `task.output` | `{id, stream: stdout\|stderr\|tty, offset, max_bytes?, wait_s?}` | `{data, start, next, reset, eof}` |
| `task.write` | `{id, data}` | `{written}` |
| `task.close_input` | `{id}` | `{}`，给任务的标准输入 EOF |
| `task.resize` | `{id, cols, rows}` | `{}` |
| `task.kill` | `{id}` | `TaskInfo` |
| `task.remove` | `{id}` | `{}`，只能删已结束的 |
| `pty.open` / `pty.read` / `pty.write` / `pty.resize` / `pty.close` | 终端在协议层的别名 | 同对应的 `task.*` |

**`TaskInfo`**：`{id, status: queued\|running\|finished, outcome: success\|error\|timeout\|killed, exit_code, command, shell, dir, started_at, finished_at, timed_out, tty, stdout_bytes, stderr_bytes, error}`。

**`task.start` 的移交语义**：`wait_s` 内结束则 `output` 带着头尾各 `inline_bytes` 的输出一次返回；没结束则不带 `output`、`task.status` 是 `running`，任务继续跑，**不会被重复提交**。之后用 `task.output` 从偏移续读（`reset: true` 表示该偏移已被环形缓冲覆盖，`start` 是仍持有的最老字节）。

**终端任务**：`tty: true` 的任务只有一条流 `tty`（终端把 stderr 并进了 stdout），输入经 `task.write`（一行以 `\r` 结尾），Ctrl-C 是写入字节 `0x03`。`command` 留空即运行设备的默认交互 shell。

## 2. 控制通道

设备的命令行（`tailpaw agent status` 等）不读数据文件，而是连 `127.0.0.1:<随机端口>`（地址与令牌在数据目录的 `control.json`，0600）。连接的第一行是令牌，之后就是上面的 JSON-RPC：

| 方法 | 方向 | 用途 |
|---|---|---|
| `agent.status` | 命令行 → agent | 名称、数据目录、监听地址、进程号、设备描述（不含隧道地址）、客户端、配对窗口状态 |
| `agent.pair` | → | `{minutes, yes}` → `{code, code_expires_at, window_until, pairing_string}` |
| `agent.confirm_enroll` | agent → 命令行 | `{name, fingerprint, remote}`，终端上的人回答 `{approved}` |
| `agent.clients` | → | 已登记的客户端 |
| `agent.revoke` | → | `{name \| fingerprint \| all}` |
| `agent.logs` | → | `{lines}` → 最近 N 行日志 |
| `agent.stop` | → | 停止 agent |

`agent.pair` 不带 `yes` 时，命令行必须留在那里回答 `agent.confirm_enroll`；它一断，窗口就关。带 `yes` 的窗口在命令返回后继续有效。

## 3. 局域网发现

UDP 47474。头部 20 字节：魔数 `TAILPAW`（7）+ 类型（1）+ 版本 `1`（1）+ 标志 `0`（1）+ nonce（16）。非法魔数、未知版本、超长（> 2048 字节）一律丢弃。

| 类型 | 载荷 | 方向 |
|---|---|---|
| `1` 探针 | 32 字节：请求方 SSH 公钥的 SHA-256 | 客户端广播（定向广播 + `255.255.255.255` + 注册表历史地址 + `<主机名>.local`） |
| `2` 应答 | `uint16` 小端长度 + JSON（≤ 1 KiB），nonce 原样回显 | agent **单播回源** |

应答的 JSON：`{id, name, os, arch, ver, ssh, derp?, stun?, derp_cert?, hk, pair, known, lan_mode}`——`id` 是设备的 tailcat 节点公钥文本，`hk` 是主机密钥指纹，`pair` 说窗口开着，`known` 说请求方的钥匙已登记，`lan_mode` 是 `both | direct | tunnel | off`。**应答里没有任何凭据**，也不证明什么：它只是线索，设备仍要用主机密钥证明自己。

客户端每个 IPv4 地址绑一个 socket，收集 1.5 秒，按 `id` 去重。组播（`239.255.47.47`）默认关闭。设备侧 `discovery.mode`：`open`（默认，全答）/ `hidden`（只答单播）/ `off`。应答限速每秒 25 条。

## 4. 配对串

```
tailpaw://v1?n=<设备名>&a=<tailcat 地址>&hk=<SHA256:主机密钥指纹>&p=<直连 SSH 端口>[&d=<中继端口>&s=<STUN 端口>&c=<中继证书 SHA-256，64 位小写十六进制>]
```

- `a=` 是 tailcat 地址，内嵌节点公钥与**预共享密钥**，所以整串是凭据。`d`/`s`/`c` 三者要么全有要么全无。
- `p=0` 表示设备不在局域网上直连 SSH（只经中继）。
- 地址里的中继区域最多带两个节点——每多一个节点，二维码就大一圈。
- 解析是严格的：scheme 与版本必须逐字相符，未知/重复参数一律拒绝；错误信息只点名参数，绝不回显值。

设备的公网中继区域写在 `identity.json` 里固定；通过局域网路径连上后，`device.info` 返回设备**当前**的公网地址，本地顺手更新注册表，所以设备换了区域不用重新配对。

## 5. 命令行与 MCP 的返回

CLI 的 `--json` 与 MCP 工具返回同一套结构：

```json
{"ok": true,  "data": {…}}
{"ok": false, "error": {"code": "unreachable", "message": "…", "detail": […], "hint": "…", "retryable": true}}
```

错误码（本地侧，稳定）：`device_not_found`、`unreachable`、`host_key_mismatch`、`auth_failed`、`pairing_required`、`timeout`、`remote_error`、`too_many_tasks`、`rate_limited`、`unsupported`、`invalid_request`、`file_error`、`canceled`。

MCP 里失败是工具错误（`isError: true`），其文本与结构化内容都是这个信封；连 SDK 自己拦下的参数错误也被包进信封（`invalid_request`）。

### MCP 工具（23 个）

| 类别 | 工具 | 标注 |
|---|---|---|
| 设备 | `list_devices`、`discover_devices`、`device_info` | 只读 |
| 执行 | `exec`、`task_start`、`task_status`、`task_output`、`task_write`、`task_kill`、`task_list` | `task_status`/`task_output`/`task_list` 只读；`task_kill` 破坏性+幂等；`task_write` 破坏性；`exec`/`task_start` 破坏性 |
| 文件 | `list_dir`、`read_file`、`stat`、`write_file`、`upload`、`download` | 前三个只读；`write_file`/`download` 破坏性+幂等；`upload` 破坏性 |
| 转发 | `forward`、`unforward` | `unforward` 破坏性 |
| 终端 | `pty_open`、`pty_read`、`pty_write`、`pty_resize`、`pty_close` | `pty_read` 只读；`pty_open`/`pty_write`/`pty_close` 破坏性 |

每个工具的 `device` 参数在恰好只配对了一台设备时可省略。所有工具都对网络另一头的设备操作，`openWorldHint` 一律为真。
