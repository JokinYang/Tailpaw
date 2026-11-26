# M0 技术验证记录

日期：2026-11-24。对应的验证代码在 `internal/tunnel`（`tunnel_test.go`、`cost_test.go`）与 `internal/winproc`（`proc_test.go`、`proc_*_test.go`、`spike_windows_test.go`）。

## 环境

- Windows 11 Pro 26100，简体中文，系统代码页 OEM=936 / ANSI=936。
- Go 1.27.4（`E:\Program Files\Go`），tailcat v0.8.0（依赖 tailscale.com `v1.105.0-pre.0.20261118173401-6a92f86aceb2`）。
- Linux：WSL2 Ubuntu 20.04。把 `GOOS=linux` 交叉编译出的静态测试程序放进去运行，不需要在 Linux 侧装 Go。
- 本机当时有 5 个虚拟网卡（Mihomo、Tailscale、WSL、Hyper-V），默认路由经代理；Wi-Fi 被 Windows 归为“公用”网络。

复现：

```sh
go test ./internal/tunnel/ ./internal/winproc/ -count=1            # 常规测试，全部走回环
TAILPAW_TEST_PUBLIC_DERP=1 go test ./internal/tunnel/ -run TestPublicDERP   # 连一次 Tailscale 公共中继
TAILPAW_SPIKE=1 go test ./internal/winproc/ -run 'TestConhostHeadless|TestEncodingMatrix'  # 需要真实桌面
```

## 结论一览

| # | 验证项 | 结论 | 对设计的影响 |
|---|---|---|---|
| 1 | 工具链与构建 | 依赖首次下载 2 分 17 秒；裁剪构建（tailcat 的 74 个 `ts_omit_*` 标签 + `-trimpath -ldflags "-s -w"`）后 **Windows 10.6 MB / Linux 10.5 MB**，不裁剪 27.4 MB；每个平台冷编译约 30 秒 | 发布用裁剪构建 |
| 2 | 回环隧道（内嵌 DERP + 证书钉扎） | 可用。服务端 `Start()` 后 4–6 毫秒在中继注册；新建客户端的一次拨号 **Windows 约 215–240 毫秒，Linux 约 8 毫秒**；长连接客户端之后的拨号 0.5–0.7 毫秒 | 见第 10 项 |
| 3 | 自签证书钉扎 | 钉扎正确 → 握手成功；钉扎值错误 → 拒绝；不钉扎 → 拒绝（未知 CA）；`InsecureForTests` 对照组成功 | **用钉扎，不用 `InsecureForTests`**。注意：必须只出示一张自签叶子证书；证书的 DNS SAN 必须等于节点的 `HostName`（客户端会做 `VerifyHostname`） |
| 4 | 地址合成 | 身份与 PSK 完整保留；区域 ID 往返后被归一化为 1（无功能影响，测试不要断言它）；地址 326 字节；服务端 `TailcatAddr()` 与从身份文件合成的地址逐字节相同 | 配对串可由身份文件重建 |
| 5 | `Listen(":22")` + `PeerKey` | 所有连接都解析出对端节点公钥，无“无公钥”连接 | SSH 入口用 `Listen`，不用 `OnTCP` |
| 6 | 就绪检测 | 内嵌中继：`IsClientConnectedForTest` 4–6 毫秒。公网：`Status().Self.Relay` 在 `Start()` 之后约 0.37–0.53 秒给出区域码（本机选到 `sfo`，因为流量走了代理）；客户端 `Ping` 在 `Start()` 之后约 4.1–4.9 秒完成（meow 往返 1.2–1.3 秒）；随后的回显 2.7 毫秒；`DiscoPing` 显示已升级为局域网直连，并带出对端局域网 IP | `Relay` 只用于状态显示；拨号预算见第 8 项 |
| 7 | 断外网时 `Start()` | 无缓存：**1 毫秒内报错**，不会挂住。有缓存：Linux 2–5 毫秒，Windows 210–480 毫秒。缓存过期且中继表服务器黑洞：等 5.0–5.2 秒后回退到缓存（代码上限 10 秒） | 公网实例放最后启动、独立预算、后台重试（计划已有） |
| 8 | 同密钥双服务端实例 | **成立**，前提见下。8 路并发 × 12 次拨号、每次新密钥：96/96 成功，中位数 Linux 14 毫秒 / Windows 414 毫秒 | 架构保留；新增一条硬规则，见下 |
| 9 | 内存占用 | 2 个中继 + 2 个服务端 + 2 个客户端：常驻内存 +20 MB，约 390 个 goroutine | 可忽略 |
| 10 | Windows 启动开销 | `netmon.New` 约 215 毫秒，其中 94% 是系统的 `GetAdaptersAddresses` 调用（枚举本机网卡）。Linux 上同一处只要 0.5 毫秒 | Windows 上经隧道的一次性命令约有 0.3 秒固定开销；局域网直连路径不经过它 |
| 11 | 进程树管理 | Windows：挂起创建 → 赋入 Job → 恢复，可行；`Kill` 能结束孙进程；`Close` 能结束命令留下的残留；ConPTY 与挂起创建、Job 的组合可行。Unix：新会话 + 按进程组杀，可行；`Close` 清理残留 | `internal/winproc` 作为任务运行器的地基 |
| 12 | `conhost --headless` 自启 | 在当前 Windows 11 上可用：命令执行了，可见窗口 0 个（对照组 `cmd.exe`：1 个） | 自启项用 `conhost.exe --headless tailpaw.exe agent run`；Windows 10 目标机上仍需验证 |
| 13 | 编码矩阵 | 见下表。任何一格都没有出现混合编码 | “原始字节过链路、本地先 UTF-8 后 GB18030”的策略成立 |

## 客户端节点密钥的硬规则

tailcat 服务端为每个客户端节点公钥只维护一条路径。由此测出两件事：

- **并发的多个客户端共用一把密钥时，握手永远完不成。** 8 个并发客户端里 3 个一个握手回应都没收到，其余也反复重试。这是确定性的。
- 一个客户端复用已关闭客户端的密钥时，会继承服务端尚在信任期内的旧路径，Windows 上每次卡约 5 秒（12 次里 11 次）；Linux 上没有复现。

所以 **Tailpaw 永远不设置 `tailcat.Client.Key`**：每构造一个客户端就是一个新节点。由此：

- 本地身份里不再有持久节点密钥，只有 SSH 密钥。
- “按节点公钥准入并在 SSH 认证时钉扎”的设计取消。隧道层的安全本来就靠 PSK；`AllowClient` 不拿来准入（这个钩子对谁都放行，只是借它在客户端宣告时被叫到一声，好把节点记下来、用完忘掉，见第 40 项）。`clients.json` 只记录 SSH 公钥。
- 同一条规则的另一面：每条连接都是一个新节点，设备就得在客户端用完之后忘掉它，否则对端只增不减（第 40 项）。
- 计划里“已配对设备的未知节点公钥”那条负例测试随之取消。

另外，并发拨号中出现过一次 5.13 秒的离群值（Linux，96 次里 1 次）：直连发现阶段丢了一个握手包，WireGuard 要 5 秒后才重传。**拨号预算因此不能低于 6 秒。**

## 编码矩阵（本机，OEM/ANSI = 936）

| 外壳 | 设置 | PowerShell 字符串 | 原生工具（ping / ipconfig） |
|---|---|---|---|
| PowerShell 5.1 | 默认 | GBK | GBK，中文，无乱码 |
| PowerShell 5.1 | 强制 UTF-8 | UTF-8 | UTF-8，**改用英文输出**，无乱码 |
| pwsh 7.6 | 默认 | GBK | GBK，中文，无乱码 |
| pwsh 7.6 | 强制 UTF-8 | UTF-8 | UTF-8，改用英文输出，无乱码 |
| cmd | 默认 | — | GBK，中文 |
| cmd | `chcp 65001>nul &` + 原生工具 | — | UTF-8，英文 |
| cmd | `chcp 65001>nul &` + `echo 中文` | GBK | — |

要点：

- 默认设置下整条流是一致的 GBK，本地按 GB18030 回退解码是无损的。
- 强制 UTF-8 的代价不是乱码，而是系统工具变成英文输出——文档要说明。
- `cmd` 内建的 `echo` 在 `chcp 65001 &` 之后同一行里仍然输出 GBK（命令行在读入时就已经编码了）。
- 没有控制台的子进程（`CREATE_NO_WINDOW`），其 `Console.OutputEncoding` 代码页是 936。

## 读输出时的陷阱

命令退出后，它启动的孙进程仍然握着 stdout 管道的写端，管道要等孙进程结束才到 EOF。Linux 上的测试因为“先读完输出再等进程”而卡死。**任务运行器必须以主进程退出为输出终点，不能等管道 EOF**，之后再 `Close` 清掉残留。

## 尚未验证（留到后续里程碑）

当时的清单，现状见下一节：

- **Windows 防火墙提示与“公用”网络**：需要用真实的 agent 二进制绑定 `0.0.0.0`，届时会弹出系统提示，需人工配合。本机当前 Wi-Fi 正好是“公用”配置文件。（提示已经出现并被点过“允许”：机器上那两条名为 `tailpaw` 的规则就是它留下的；`agent install` 在公用网络上的真实验收仍未做。另见第 33 项，测试程序自己也触发过这个提示。）
- **Linux systemd 用户单元**：需要一个真实的 Linux 主机（WSL 里没有 systemd 用户会话）。（仍未做）
- **Linux 伪终端**（`creack/pty`）：属于交互终端里程碑。（已完成，见第 23 项）
- **`conhost --headless` 在 Windows 10 上**是否同样可用。（仍未做）
- **从真正不同的网络经公网中继互连**：本机流量走了代理，时序数据不代表普通宽带。（仍未做）

## M1–M9 期间的实测结论

日期：2026-11-25。对应代码在 `internal/winproc`（`proc_windows_test.go` 的 `TestConPTYCtrlCReachesProgram`）、`internal/sshserver`（`pty_test.go`、`gone_test.go`）、`internal/tunnel`（`node_test.go`）、`internal/qr`（`qr_test.go`）、`internal/client`（`e2e_test.go`、`e2e_pty_test.go`）、`internal/cli`（`cli_*_test.go`）。

| # | 验证项 | 结论 | 对实现的影响 |
|---|---|---|---|
| 14 | Windows 终端里的 Ctrl-C | `winproc` 原先给所有子进程加 `CREATE_NEW_PROCESS_GROUP` 标志。该标志的语义就是“让新进程组对 Ctrl-C 免疫”：带上它，写进伪控制台输入的中断字节（0x03）**到不了程序**（装了处理程序的同一子进程、同一伪控制台，三次独立测量一致）；去掉它，`ping` 在 Ctrl-C 之后 8 毫秒结束，状态码 `0xC000013A`（STATUS_CONTROL_C_EXIT） | 只有**管道**子进程带该标志；终端子进程不带 |
| 15 | 终端输出的收尾 | `Wait` 返回时 conhost 还没写完最后一句：命令的最后一行是在程序退出**之后**才写出的。立刻关闭伪控制台会截掉它（4 次里丢 3 次）。`ClosePseudoConsole` 会等 conhost 把输出交出来，但此前 `Close` 紧接着就关闭了输出管道的读端，尾巴同样可能丢 | 新增 `Process.EndOutput`：关闭伪控制台但让读端自己读到 EOF 再关闭。顺序统一为 `Wait` → `Kill` → `EndOutput` → 读到 EOF → `Close` |
| 16 | Ctrl-C 之后的按键 | 控制台处理 Ctrl-C 时会清空输入缓冲，紧跟着到达的按键被丢弃 | 交互测试在发完中断后先等程序停下再键入 |
| 17 | 会话通道被单独关闭 | 只关会话通道、不断连接（多路复用客户端）时，连接的 ctx 不会结束，命令会一直跑下去 | `sshserver.sessionGone`：每秒发一个要应答的通道请求，通道关闭后它返回 EOF |
| 18 | 设备已明确拒绝 | 设备拒绝本机钥匙（`auth_failed` 只可能在主机密钥校验之后发生）时，其余路不必等预算 | 赛跑在第一个 `auth_failed` 处先取消再收尾；实测一次拒绝从 8.2 秒降到 3 秒以内 |
| 19 | 设备关机时的内嵌中继 | 设备不在时中继端口是关的，但隧道客户端会一直重连到预算用完 | 建隧道前先花至多 1.5 秒看一眼中继端口 |
| 20 | 配对地址与二维码 | 中继区域 1/2/3/4 个节点时地址分别 238/320/401/482 字符；地址裁到两个节点后二维码从 53 行降到 45 行 × 89 列 | `Identity.WANAddr` 固定最多带两个节点 |
| 21 | Windows 设备的 SFTP 路径 | 设备的 SFTP 服务端按 Unix 语义判断绝对路径：`C:\x`、`C:/x` 被当成相对路径拼到工作目录后面，只有 `/C:/x` 能用（当时测得如此；第 35 项之后设备自己给这类路径补上了斜杠，`C:/x` 也能用了） | 客户端把盘符路径规范成 `/C:/…`，回显时再转回 `C:\…` |
| 22 | 二进制尺寸 | 带 tailcat 的 74 个裁剪标签：Windows 30.7 MB / Linux 30.4 MB（2026-11-26 的构建；最初测得 30.6 / 30.3）；不带标签 34.4 MB。隧道层（gVisor 网络栈、WireGuard、DERP 客户端）约占 18–20 MB | 发布用 `scripts/build.sh` |
| 23 | Linux 伪终端 | WSL Ubuntu 20.04：17 个测试程序全部通过（终端测试开启）。经终端任务驱动 `python3 -i`（输入的表达式被求值、调整尺寸后程序读到新尺寸）与 `vim`（插入、保存、干净退出）均成功 | `tasks` 对终端的支持改为问 `winproc.ConsoleSupported()`（此前在非 Windows 平台写死为 false） |
| 24 | 真实后台启动 | Windows 11：测试程序自身经 `conhost --headless` 再启动一次作为 agent，能被找到、配对、执行命令、停止，进程随之结束 | `tailpaw agent start` |
| 25 | 真实 MCP 客户端 | Claude Code 2.1.332 以一次性 `--mcp-config` 接入，`list_devices` → `device_info` → `exec` 全部成功 | M4 验收 |

第二轮（同日稍后）：用真实的发布二进制，在 Windows 11 主机与 WSL2 Ubuntu 20.04 这两套系统之间做实机验收，下面是它暴露出来的问题与结论。对应的代码与测试在各行的最后一列。

| # | 验证项 | 结论 | 对实现的影响 |
|---|---|---|---|
| 26 | Linux 上命令退出后的输出 | 用 `exec.Cmd.StdoutPipe()` 时，`Wait()` 一返回父端管道就被关闭，缓冲里还没读完的字节丢了：读到管道只剩最后一段时停下、等进程退出再读，读到的是空 | 管道由 `winproc` 自己创建，父端只在 `Close()` 时关闭（`proc_unix.go`，`TestOutputOutlivesTheProcess`）。“主进程退出就是输出的终点”这条不变 |
| 27 | 应用执行别名逃出 Job Object | 经 `WindowsApps\py.exe` 这样的别名启动的进程不在调用方的 Job 里，`TerminateJobObject` 杀不到它和它的后代 | 结束进程时按系统的父子进程表找后代，叶子先杀，用创建时间判断归属（`tree_windows.go`） |
| 28 | PowerShell 怎么读 stdin | 按 `[Console]::InputEncoding` 解码，这个值在启动时读定，命令里再设无效，`Invoke-Expression`、点源 `$input` 都绕不过去；只有启动前 `chcp 65001` 有效 | UTF-8 模式下带 stdin 的任务：`chcp 65001`，并把脚本放进命令行（过长的经环境变量加一段引导代码）而不是 stdin（`shell_windows.go`） |
| 29 | 握手超时不是钥匙被拒 | `x/crypto/ssh` 对任何握手失败都只报 `handshake failed`。把它当成 `auth_failed` 会让赛跑取消还在握手中的其它路径 | 只有 `unable to authenticate` 才算设备拒绝；其余按不可达、可重试处理（`client.go`，`TestClassifyHandshake`） |
| 30 | 公网实例的默认中继表 | tailcat 的 `FetchDERPMap` 只有在**不**传 `DERPMapURL` 选项时才用默认地址；多传一个选项，新设备的公网实例就永远起不来 | 只在有缓存或显式 URL 时才追加选项（`tunnel/node.go` 的 `mapFetchOptions`，`TestNodeWithDefaultRelayMap`） |
| 31 | 终端不该动用户自己的历史 | 交互式 PowerShell 的 PSReadLine 会显示“历史预测”（对读终端的程序来说等于已经输入的命令），并把敲进去的命令存进用户的历史；oh-my-zsh 无条件设置 `HISTFILE`；`python3 -i` 写 `~/.python_history`，`vim` 写 `~/.viminfo` | 交互 shell 启动时关闭 PSReadLine 的预测与历史保存；没有 `HISTFILE` 时设为 `/dev/null`；测试包 `internal/testenv` 把 `ZDOTDIR` 指到空目录，终端测试给解释器临时 HOME、给编辑器 `-i NONE` |
| 32 | 一台设备多个地址的发现 | 每个地址各应答一次发现探针；带 TUN 的代理（本机的 Mihomo）还会把应答中转得以本机地址为来源。以前 `add --lan` 把它们当成多台设备 | 发现结果按设备归并、按往返时间排序，配对从最快的地址开始，只有不可达才换下一个（`pair.go` 的 `HeardPerDevice`、`PairLANAt`） |
| 33 | 防火墙提示的另一个来源：测试程序 | `internal/agent` 的测试把 SSH 监听开在 `[::]:随机端口` 上。Windows 对每一个新的可执行文件路径弹一次“允许访问”，而 `go test` 每次都把测试程序放到新的临时目录——本机为此积累了 66 条指向 `agent.test.exe` 的规则 | 测试一律只监听 `127.0.0.1`（`startAgent`）。隧道层在 `cli`、`client`、`mcp`、`tunnel` 四个包的测试里会绑 UDP 的通配地址（tailscale 的 magicsock 写死了 `:%d`，tailcat 没有暴露改它的钩子）；这台机器上它们从没有留下过规则 |
| 34 | 两套系统之间的验收 | 见下表 | — |
| 35 | 系统自带的 OpenSSH 客户端对接设备 | 见下表。其中一个缺陷：OpenSSH 9 起的 `scp` 默认走 SFTP 协议，把远端路径原样发出；设备的 SFTP 服务端把不带前导斜杠的 `C:/…` 当成相对路径，`scp 文件 设备:C:/目录/` 报 `dest open: Failure` | 新包 `internal/sftpwire` 在请求到达服务端之前给这类路径补上斜杠，只在 Windows 上接入（`sshserver/session.go`） |
| 36 | Windows 上密钥文件的保护 | Go 的 0600 在 Windows 上只影响只读属性，实际的保护来自目录继承的访问控制列表。OpenSSH 客户端要求私钥只有本人可读，否则以“权限过宽”拒用：在给文件多加了一条用户组的沙箱会话里，系统 `ssh` 正是这样拒用的 | 默认位置（用户配置目录下）继承到的只有本人、SYSTEM 和 Administrators，满足要求；`docs/security.md` 如实说明 |
| 37 | 审计漏掉了子系统启动的命令 | 计划要求「每条命令」都进审计，但命令全文只有经典会话才记：`tailpaw exec`、`start` 和 MCP 工具启动的任务只留下一条 `subsystem tailpaw` 的会话事件。是一次文档审计发现的 | 经子系统启动的每条命令记一条 `task` 事件：客户端、命令的前 2 KiB、任务的 id，在它启动的那一刻就写入，不等一个可能要等很久的调用返回；启动不成的带原因（`sshserver.CommandEvent`，`internal/agent` 的 `startTask`，`TestCommandsAreOnRecord`） |
| 38 | 退出状态与审计记录的先后 | 设备先给客户端发退出状态，再写「这条会话怎么结束的」审计记录。客户端一收到退出状态就去读审计，八次里约有一次还读不到 | 先记审计，再发退出状态；退出状态仍早于关闭通道（`session.go`、`terminal.go` 三处） |
| 39 | Windows 上的交互程序 | 经终端任务驱动 `py -i`（Python 3.14 的新交互界面）与 `nvim` 0.11：提示符、回显与求值、键入后保存退出都对；调整到 137×41 后 `shutil.get_terminal_size()` 报的就是这个尺寸。新旧两种界面、调整后立刻键入还是等一秒，四种组合都不丢按键。经 `py` 别名启动的 python 不在任务的 Job 里，终端关闭后被父子表清理收掉 | M8 在 Windows 上的验收（`e2e_pty_windows_test.go`）。读 Python 3.13 起的输出要先去掉转义序列；等结果时不能等提示符，因为回显的命令本身就以提示符开头 |

第 34、35 项的数据。环境：Windows 11 Pro 26100（简体中文，OpenSSH_for_Windows 9.5p1）作主机，WSL2 Ubuntu 20.04（OpenSSH 8.2p1）作第二套系统，两边各自运行发布件。涉及断外网的场景里，删掉了 WSL 的默认路由。

**两套系统之间**（第 34 项）：

| 场景 | 结果 |
|---|---|
| M6：WSL 断外网，`discover` → `add --lan` → `exec` | 发现到 Windows 设备并配对；`exec` 经 `lan-direct`，往返 6 毫秒 |
| M7：关掉设备的直连端口（`--lan-mode tunnel`） | 只剩内嵌中继一条路，`exec` 经 `tunnel-lan`，往返 245 毫秒；限定 `--path lan-direct` 时报不可达 |
| M5：新设备按默认选项启动 | 公网中继就绪；配对串 406 字符，二维码可显示（第 30 项修之前，新设备的公网实例起不来） |
| Linux 设备：WSL 断外网，不带 `--no-wan` 冷启动 | 不阻塞；Windows 客户端对它 `discover`、`add`、`exec`、文件读写、端口转发都通过 |
| 移交：`exec --wait 1` 跑一条 4 秒的命令 | 返回“仍在运行”和任务 id；`output --follow` 跟到结束；任务只提交了一次 |
| 结束进程树 | 任务里用 `Start-Process` 留下的孙进程，`kill` 之后不复存在 |
| 文件：3 MB 往返 | `put` 再 `get`，sha256 一致 |
| MCP：`scripts/mcp-smoke.py` 的 49 项 | Linux↔Linux、Linux→Windows、Windows→Windows、Windows→Linux 四种组合全部通过（2026-11-26 修复之后是 50 项，见第 54 项） |
| 发布件冒烟：`scripts/smoke.sh` | Linux 发布件，命令行 13 项 + MCP 49 项全部通过 |

**2026-11-26 修复之后的复验**（两边的发布件都用最后的代码重新构建；Windows 版 sha256 `8b2a7df3…`，Linux 版 `b8cc6912…`）：

| 场景 | 结果 |
|---|---|
| 自动化（最后一遍，开着 `TAILPAW_TEST_PTY=1`、`TAILPAW_TEST_START=1`） | Windows 全量 18 个包、Linux 全量 18 个包（二进制都是现编的）、用系统自带 OpenSSH 的对接 3 项、Windows 上的竞态检测 14 个包、Linux 上的竞态检测 5 个包，全部通过；`gofmt`、`go vet` 干净 |
| OpenSSH 9.5（Windows）→ Windows 设备；OpenSSH 8.2（Linux）→ Windows 设备 | 各 10 段全部通过：命令、stdin、`sftp`、两种协议的 `scp`、盘符路径的两种写法、到回环的转发；到非回环的转发被拒。主机密钥都与配对时钉住的一致 |
| `discover --json` | 一台设备一条：Windows 客户端看到 `win-bench` 的 6 个地址，WSL 的客户端看到 4 个 |
| MCP：`scripts/mcp-smoke.py`，Windows 客户端 → Windows 设备；Linux 客户端 → Windows 设备 | 各 50 项通过、0 失败、0 跳过。Windows 上连跑两遍，第二遍带着第一遍留下的文件 |
| `scripts/smoke.sh --mcp`，Linux 发布件 | 命令行 13 项 + MCP 50 项全部通过 |
| 设备用完客户端之后忘掉它 | 客户端限定 `tunnel-lan` 连着执行三条命令；agent（`--verbose`）的日志里「收到宣告」9 次，12 秒后「忘掉客户端」9 次 |
| 用户自己的历史文件 | WSL 的 `.zsh_history`、`.python_history`、`.viminfo`、`.bash_history` 和 Windows 的 `.python_history`、`.viminfo`、`ConsoleHost_history.txt`、nvim 的 shada，在全部测试、竞态检测和这几遍冒烟前后逐字节相同 |

**2026-11-26 第四轮之后的复验**（两边的发布件都用提交 `c56b861` 重新构建；Windows 版 sha256 `8e520ee3…`，Linux 版 `9d606eca…`）。这一轮的验收不止做了一遍：第一次配对就抓到第 66、67 项，修完之后又从 `-v` 的诊断里看到第 68 项。下表是最后一遍：

| 场景 | 结果 |
|---|---|
| 自动化（最后一遍，开着 `TAILPAW_TEST_PTY=1`、`TAILPAW_TEST_START=1`） | Windows 全量 19 个包、Linux 全量 18 个包（二进制都是现编的；`winsvc` 只有 Windows 的测试）、用系统自带 OpenSSH 的对接 3 项、Windows 上的竞态检测 15 个包、Linux 上的竞态检测 5 个包，全部通过；`gofmt`、`go vet` 干净 |
| OpenSSH 9.5（Windows）→ Windows 设备；OpenSSH 8.2（Linux）→ Windows 设备 | Windows 上 10 段、Linux 上 9 段（8.2 没有 SFTP 协议的 `scp`）全部通过，Linux 那一遍另核对了主机密钥与配对时钉住的指纹一致；到非回环的转发被拒 |
| `discover --json` | 一台设备一条：Windows 客户端看到 `win-bench` 的 6 个地址，WSL 的客户端看到 4 个 |
| MCP：`scripts/mcp-smoke.py`，Windows 客户端 → Windows 设备；Linux 客户端 → Windows 设备 | 各 50 项通过、0 失败、0 跳过。MCP 的连接现在默认会探测（第 57 项），这两遍走的就是这条默认路径 |
| `scripts/smoke.sh --mcp`，Linux 发布件 | 命令行 13 项 + MCP 50 项全部通过 |
| `tailpaw info` 与 `device.info` | 文字多一行「只转发到设备自己的回环服务」；JSON 里是 `forwarding{loopback_only, note}`（第 61 项） |
| 设备用完客户端之后忘掉它 | 客户端限定 `tunnel-lan` 连着执行三条命令；agent（`--verbose`）的日志里「收到宣告」9 次，12 秒后「忘掉客户端」9 次 |
| 探针丢了再问一次（第 66、68 项） | WSL → 主机：没有记住任何地址的新客户端 40 轮全部找得到；已配对的客户端 40 轮与 60 轮全部找得到，靠广播应答的分别是 38 轮与 57 轮，其余靠记住的地址。已配对的客户端每一轮都有一个记住的地址问不到应答，再问一次也问不到，设备这边没有丢（那段时间它的日志里没有限速的记录）。Windows 客户端探自己这台设备时相反：`-v` 下每轮都有「再问一次才应答」，设备的日志里同时有「over the reply rate」（第 68 项）。修之前，同样的 WSL 客户端 12 轮里有 2 轮连广播的应答都没有。隔了二十多分钟没探测之后的第一轮，这一次抓包是 2 个探针、34 毫秒后 2 个应答。这段轮数统计用的是 `6526312` 的发布件：探测的逻辑与最终提交相同，之后只改了日志 |
| 组播发现（第 60 项） | 这台机器上一次组播应答也没有观察到：Windows 客户端带 `--multicast` 探自己这台设备三轮，应答全部来自单播（记住的地址和回环）；WSL 带两轮，应答来自单播和广播 |
| `add --lan` 名字被占（第 67 项） | 没有在发布件上重做这一幕（WSL 的客户端已经配过对）；它由两个自动化测试钉住 |
| 用户自己的历史文件 | 两遍验收脚本各自在前后算了哈希：Windows 的 `.python_history`、`.viminfo`、`ConsoleHost_history.txt`、nvim 的 shada，WSL 的 `.zsh_history`、`.python_history`、`.viminfo`、`.bash_history`，都没有变 |
| 最后一个提交（`cb0bc83`，第 69 项）之后 | 没有再跑全量：`gofmt`、`go vet` 干净，discover、client、mcp、cli 四个包在 Windows 和 Linux 上各自通过；用它的发布件（Windows 版 sha256 `09793eff…`，Linux 版 `9731009e…`）跑 `scripts/smoke.sh --mcp`，13 + 50 全部通过。它只改了测试从哪些接口探测，产品行为的默认值没变 |

**系统自带的 OpenSSH 客户端**（第 35 项，M1）。客户端用的都是 Tailpaw 本地工具的私钥；设备的主机密钥先与配对时钉住的指纹核对过；传输的文件逐字节相同。

| 客户端 → 设备 | `ssh` 命令、stdin | `sftp` | `scp`（SFTP 协议） | `scp`（旧协议） | `-L` 到设备回环 | `-L` 到非回环 |
|---|---|---|---|---|---|---|
| OpenSSH 8.2（Linux）→ Windows | 通过 | 通过 | 8.2 没有这种模式 | 通过，含递归目录 | 通过（`127.0.0.1`、`localhost`） | 被拒 |
| OpenSSH 9.5（Windows）→ Windows | 通过 | 通过 | 修复前失败，修复后通过，含递归目录 | 通过 | 通过 | 被拒 |
| OpenSSH 9.5（Windows）→ Linux | 通过 | 通过 | 通过，含递归目录 | 通过 | 通过 | 被拒 |

两处要知道的：

- Windows 设备上，Windows 自带的 `sftp` 客户端会先把 `C:/…`（和 `C:\…`）规范成 `/C:/…` 再发出，两种写法都能用；Linux 上的 `sftp` 却把 `C:/…` 当成相对路径，在客户端一侧拼上远端工作目录——服务端管不了，对它只能写 `/C:/…`。
- 被拒的转发，`ssh` 那边看到的是 `open failed: administratively prohibited: tailpaw: only this device's own loopback services can be forwarded to`。

第三轮（2026-11-26）：三路代码评审（设备与隧道、本地客户端与命令行、安装）各自交来原型和测量，下面的前几项由此而来；其余是随后的回归测试和写文档时对出来的。

| # | 验证项 | 结论 | 对实现的影响 |
|---|---|---|---|
| 40 | 设备为每个隧道客户端留一个对端 | tailcat 的服务端从客户端第一次宣告起就记着这个节点，直到 `DisconnectClient`，没有别的路径会移除它；每个 Tailpaw 客户端又都是新节点。回环上实测：60 个一次性客户端之后对端数是 60，goroutine 从 98 涨到 218（每个对端 2 个）；再让 60 个只宣告、不连接的客户端各宣告一次（赛跑中输掉的那条路就是这样），又多 60 个。tailcat 找数据包的对端时要遍历这张表，所以越积越慢 | 设备的两个服务端都记下每个客户端节点，在它最后一条连接结束 10 秒后、或宣告后 30 秒内没开连接之后忘掉它（`tunnel/peers.go`，`TestClientsAreLetGoAfterTheirConnections`、`TestAnnouncedClientIsGivenTimeToConnect`）。30 秒是因为一条路端到端最多 15 秒，丢包时光宣告就可能占 10 秒；10 秒是因为 TCP 栈在本进程里，刚关的连接还要发 FIN、还要在 TIME-WAIT 里待 5 秒 |
| 41 | 忘掉对端的两个前提 | **按节点计数**：`DisconnectClient` 不重置连接，只让它们停到超时。同一节点开着两条连接时忘掉它，另一条就永远停住。**延时，并且不在记账的锁里问服务端**：在连接的 `Close()` 里同步调 `DisconnectClient`，它要拿网络栈的锁，而另一条正在关闭的连接握着那把锁等记账——两者互相等死。评审的原型只在监听器上计数，只宣告不连接的那 60 个对端它收不回来 | 按节点计数、延时、先放锁再调（`TestClientIsKeptWhileItHasAConnection`；把这三条逐个弄坏，对应的测试都会失败）。WireGuard 设备里惰性建出的对端由 wireguard-go 自己在最后一次会话 540 秒后回收：修复后 120 个连接加 60 个只宣告的客户端跑完，37 秒时记账归零，近十分钟（592 秒）后对端数和 goroutine 都回到起点（98） |
| 42 | 中继表缓存不分 URL | tailcat 是按 URL 问缓存的，磁盘上却只有一份，也不记来自哪个 URL：数据目录里存着公共中继表的设备改用自家中继的表，一小时内拿到的仍是公共那张 | 缓存旁边记下 URL 和 ETag，不是这个 URL 的不算命中；修复前留下的旧记录谁的也不算（`tunnel/mapcache.go`，`TestRelayMapCacheIsPerURL`） |
| 43 | 给已经结束的任务关 stdin | `task_write` 带 `close` 是先写后关：读一行就自己退出的程序，常常在两步之间就结束了，于是「关」报错，agent 以为写失败了。排队中的任务更糟：关不掉，启动之后 stdin 一直开着 | 关闭要的是「输入到头了」这个状态，已经到头就不算错；排队中的任务在启动那一刻拿到 EOF。往已结束、已关闭或还没启动的任务上写仍然拒绝，并说明是哪种（`tasks.Task.CloseInput`，`TestClosingTheInput`、`TestClosingTheInputOfAFinishedTask`） |
| 44 | 时长旗标的两个角落 | 裸数字大到放不进 `time.Duration` 时溢出成负数，`exec --wait` 把负数读作「立刻移交」；而 `--wait 0` 反而是默认的 10 秒（要立刻得写 `--wait=-1`），和 MCP 的 `wait_s: 0` 正相反 | 时长旗标不接受负数，放不下的按最长计；`--wait 0` 就是不等（`cli/flags.go`、`local_exec.go`，`TestDurationFlag`） |
| 45 | 防火墙规则只覆盖一部分网络 | 规则按流量到达的那条连接的配置文件套用。专用局域网外加一块带流量的公用虚拟网卡（代理、VPN）的机器上，专用+域的规则让局域网进得来，`doctor` 却报成「整台机器在公用网络上、局域网进不来」；还有一种写法把「TCP 覆盖一个网络、UDP 覆盖另一个」当成没问题 | `doctor` 按每个活动网络上 TCP、UDP 是否都有规则生效来判断：全都不通才是错，部分通是提醒。它给出的安装命令带上 `--firewall-profile any`、非默认端口和数据目录（以前 `doctor --firewall-profile any` 建议的却是不带这个旗标的安装）。未提权的真实安装在公用网络上也提醒（以前只有空跑和提权之后提醒）。`tailpaw agent firewall --remove --dry-run` 只打印计划，什么都不问（`agentinstall`） |
| 46 | 输出分页切在行与字符的边界 | 按 `max_bytes` 分页时，页在任意字节处截断：切在行中间，按行判断编码的读端读到半行就判错；切在多字节字符中间，两页都不是合法 UTF-8，中文输出从切点起全是乱码。内联输出的头尾也切在行中间 | 页优先停在行尾（8 KiB 内有行尾就停），否则停在字符边界；程序刚写出半个字符时先扣住不发；内联输出的头是整行、尾从整行开始（`agent/rpc.go`，`TestOutputIsCutWhereTextReadsWhole`、`TestCharacterBeingWrittenIsKeptBack`） |
| 47 | 被中转的应答回的是哪个探针 | 带 TUN 的代理把发现应答中转得以本机地址为来源（第 32 项）。应答只带着探针的 nonce，按来源对不上「这是发给哪个地址的探针」，归并设备时就把代理的地址当成设备的一个地址 | 每个单播目的地一个 nonce，应答回显的是哪个就知道问的是哪；单播应答的来源记探针的目的地，不记数据报的来源（`discover/prober.go`，`TestProbeAnswerHandedBackFromElsewhere`）。实测：WSL 里一个全新的客户端只发现到 `172.27.96.1` 一处，代理地址不再自己冒出来。注册表里**已经**记下它的不会消失——那是一条「记住的地址」，以后每次都被单播探测，客户端和 agent 在同一台机器上时设备在那个地址上也应答，于是它一直留着；重新配对（先 `remove`）才没有 |
| 48 | 配对时另一个设备在同一个地址上应答 | 代理的地址上应答的是本机自己的 agent。`PairLANAt` 原先只在不可达时才换下一个地址，遇到别的设备就直接失败 | 现有的主机密钥不是这台设备的，同样说明这个地址不是它的，换下一个（`client/pair.go`，`TestPairLANAtGoesOnWhenAnotherDeviceAnswers`）。`PairLAN` 的拨号预算是 6 秒，等操作者批准期间可以延长，批准之后到登记之前重新计时 |
| 49 | 结束命令时别名留下的、还在启动的进程 | 第 27 项的父子表遍历会漏掉正在启动的：`pwsh` 下面的 `cmd.exe` 下面的 `py.exe`、`python.exe`，七次里漏六次——手工结束一个进程，它的父进程接着跑命令的下一行，可能又启动别的；别名正在启动的东西也还没出现在表里 | 找到的先挂起，再一遍遍找，直到下面没有新的（至多 4 遍，每遍间隔 20 毫秒）；然后结束 Job，剩下的通过攥着的句柄结束（句柄开着，进程号不会被复用）。`Close` 先挂起主进程、事后恢复，它只收走 Job 以外的东西。找不到的只有「启动它的父进程已经自己退了」的那一种，例如立刻退出的 `cmd.exe` 留下的 `py.exe`（`winproc/tree_windows.go`，`TestEndsWhatAnAliasStartedBelowAnotherCommand`、`TestFreezeTreeHoldsWhatIsBelow`） |
| 50 | 引导代码在命令眼里留下的东西 | UTF-8 模式下超过 cmd 一行上限的命令经环境变量带过去，靠一段引导代码取出来。引导代码的变量留在命令的作用域里：`$s` 里是整条命令，严格模式下还多出一个未定义的参数 | 引导代码的变量改成私有的，传进去的 stdin 作为参数、由命令的第一条语句撤掉；环境变量在命令启动前删除（`shellrun/shell_windows.go`，`TestPowerShellCarriedCommandSeesNothingOfTheBootstrap`） |
| 51 | 局域网上还没有地址的设备 | 用配对串添加的设备，注册表里只有公网这一条路。限定只要局域网路径时，没有路可赛跑：被当成「有一个对端没应答」，一个空错误被拆开读，进程带着 Go 的栈崩掉 | 没有候选的路就是不可达，带稳定的错误码（`client/client.go`，`TestDeviceWithNoAddressOnTheLANYet`） |
| 52 | `discover --json` 与 `discover_devices` 一址一条 | 屏幕上已经是按设备一行（第 32 项），`--json` 和 MCP 工具却还是每个地址一条：有几个连接的设备看起来就像几台设备，`jq length` 数出来的是地址数 | 两处都按设备归并，一条里带着它应答的各个地址（`answers` / `addresses`），最快的在前（`client.DiscoverHeard`，`TestHeardAsJSON`、`TestDiscoverDevicesIsPerDevice`） |
| 53 | `add --lan` 先问配对码，后说设备是哪台 | 问配对码的时候屏幕上还没有设备名和地址，「在哪配对的」那一行要配对成功之后才打印 | 交互时先打印设备名和应答的地址，再问配对码；带 `--code` 时和以前一样，配对成功后打印在哪配对的（`cli/local.go`，`TestPairOverLANWithSeveralAddresses`） |
| 54 | 冒烟脚本动了设备用户的历史 | `scripts/mcp-smoke.py` 在设备上起 `py -i -q` 和不带 `-i NONE` 的 `nvim`：解释器把敲进去的三行写进用户自己的 `.python_history`。它的 `--remote` 指向哪个目录就递归删哪个目录 | 解释器拿到一个临时的主目录（Windows 上改 `USERPROFILE`，实测 `py` 启动器照样找得到 Python）；编辑器带 `-u NONE -N -i NONE -n`；`--remote` 当作父目录，脚本只用它下面自己的 `tailpaw-mcp-smoke/`，并且只删自己知道名字的文件，盘符根目录和带引号的路径直接拒绝。设备上没有 python 或 vi 时跳过对应那一段并打印 `SKIP`，不再中止。`scripts/smoke.sh` 在发现端口被别的 agent 占着时直接说出原因（第 31、33 项）。改完之后的第一次复验又抓到自己的一处：清理旧文件的命令把几个路径一个接一个地递给 `Remove-Item`，PowerShell 只取了第一个，第二次在同一台设备上跑就撞见自己上一次留下的文件。现在路径作为一个列表给出，「上一轮留下的文件已经不在了」本身也是一项检查（所以 MCP 冒烟是 50 项了） |
| 55 | 命令行的诊断从几个 goroutine 里写同一个 stderr | Linux 上的竞态检测抓到：连接的三条路各在自己的 goroutine 里经 `-v` 写诊断，赛跑返回之后输掉的那条还在写。写的是终端时每一行是一次写调用，不会串行；但 `Options.Stderr` 是调用方给的，测试给的是一个缓冲区 | 诊断写 stderr 的出口一次只让一个写者进（`state.stderrLine`），MCP 服务器与 agent 的日志也走它；测试夹具的两个缓冲区改成带锁的 |
| 56 | 探测器在同一轮里读写 nonce 表 | 给每个单播目的地一个 nonce（第 47 项）之后，套接字的目的地是逐个算的，算完一个就启动它的收包协程：第一个套接字已经开始收应答、读这一轮的 nonce 表，主协程还在为下一个套接字算目的地、往表里写。Linux 上的竞态检测抓到；Go 的 map 这样同时读写是致命错误，不只是竞争 | 所有套接字的目的地先全部算完，再启动任何一个（`discover/prober.go`）。第 55、56 两项是同一次检测的收获：修完一处抓到的问题要再跑一遍，第二遍才抓到这一处 |

第 54 项还有一条教训。给 Linux 交叉编译测试程序时，MSYS 的路径转换让产物落进了仓库的 `tmp/`，一次「全量回归」跑的其实是几个小时前的旧测试程序：结果不算数，旧的测试还往用户的 `~/.zsh_history` 里写了 5 行、又写了一次 `~/.viminfo`（没有清理，留给用户决定）。跑测试之前先确认二进制是刚编译的。

第四轮（2026-11-26，夜里）：回过头对照实施计划逐条核对，加上两个提问——设备换了地址能不能感知、两台设备同名怎么区分。上一轮收尾时说的是「都完成了」，这一轮查出来的下面几项说明那句话说早了。最要紧的是服务模式：它只拿服务管理器的替身测过，真机器上的那一面从来没有接通过。第 64、65 项是复验这一轮改动时又读代码与文档抓到的；第 66、67 项是用重新构建的发布件在两套系统之间重做验收时抓到的——自动化全绿，可一次真的 `add --lan` 就失败了；第 68 项是修完第 66 项之后看 `-v` 的诊断输出时看到的；第 69 项是收尾时数防火墙规则才发现的。

| # | 验证项 | 结论 | 对实现的影响 |
|---|---|---|---|
| 57 | MCP 服务器里设备换了地址 | `tailpaw mcp` 为了不让调用等探测，连接时从不探测局域网，`devices.json` 也只在启动时读一次。设备换了地址之后连接池里的旧连接断了，下一次工具调用只往旧地址连，一直报 `unreachable`，直到有人用命令行 ping 一次让注册表更新、再重启 MCP 服务器。计划 4.8 写的是「拨号失败、上次成功超过 10 分钟或显式 `discover` 时重新探测」，MCP 这条路漏了 | MCP 的连接和命令行走同一套：连得上时一次探测都不用等（过期的注册表只在后台探测），连不上且设备沉默时才探测后重试，`--no-discover` 对它同样有效。实测里让同一台设备（保留身份和端口）改到另一个地址上应答，下一次调用 2.1 秒后成功，之后的调用走连接池（`mcp/moved_test.go`） |
| 58 | 服务模式下 agent 不向服务管理器报到 | `agent run` 被服务管理器启动后，跑的完全是前台那一套代码，从不调用 `StartServiceCtrlDispatcher`。服务管理器等半分钟等不到报到，就把这次启动判为失败：服务列表里显示已停止而进程还在跑，`sc stop` 停不了它；`tailpaw agent install --mode service` 自己等着「服务报告在运行」，等 35 秒后报错 | 新增 `internal/winsvc`：被服务管理器启动的 `agent run` 向它报到（启动中；agent 的监听都起来之后才说运行中，接受停止和关机），停止请求变成 agent 上下文的结束，先报「停止进行中」，agent 自己结束时把结果报给服务管理器。处理器的状态机对着两根管道测，12 个用例（`service_windows_test.go`）；在不是服务的进程里调用 `Run` 立刻以 1063 被拒。真正向服务管理器报到的那一步要管理员权限，留了 `TestManualRealService`，还没有人跑过，见「待实机验证」 |
| 59 | 服务模式的数据目录 | 服务跑在它自己的账户下，而服务的命令行里不带 `--data-dir`，agent 的默认数据目录是从这个账户的 `HOME` / `APPDATA` 推出来的。Windows 上落进 SYSTEM 的配置目录，管理员很难说出这个路径，没法给它配对；Linux 上系统服务的环境里没有 `HOME`，agent 连默认目录都找不到，起不来。计划第 5 节写了服务模式用 `%ProgramData%\tailpaw\`，没有做。另外 `ProgramData` 默认让所有用户可读，agent 写文件的 0600 在 Windows 上只是只读属性，设备的密钥会变成人人可读 | 服务的命令行总是带 `--data-dir`：Windows 上 `C:\ProgramData\tailpaw\agent`，Linux 上 `/var/lib/tailpaw`（单元里 `StateDirectory=tailpaw`、`StateDirectoryMode=0700`，systemd 按服务账户建好目录）。Windows 上安装时如果这个目录是新建的，访问控制列表设成只有 SYSTEM 和 Administrators、不从上级继承；已经存在的目录不动。安装完的提示写明数据在哪、怎么给它配对；`doctor` 从没有权限的账户问服务时说清楚怎么办（去哪里读 agent 的报告：Windows 是数据目录里的 `agent.log`，Linux 是日志）；`agent start` 发现已注册的服务时指向服务管理器。Windows 的服务没有终端，报告写进数据目录下的 `agent.log`，起不来的原因也在那里。实测：在临时目录上建出来的目录只有两条授权（`S-1-5-18`、`S-1-5-32-544`），受保护、不继承，写进去的文件继承这一份，原有的目录原样不动（`native_servicedir_windows_test.go`，要管理员权限）。systemd 的单元在这台机器上跑不了 |
| 60 | 发现的组播只有设备一端有开关 | 计划 4.7 写组播默认关、`--multicast` 开启。agent 这端做了，探测器这端也有，可是本地工具没有任何地方能把它打开：从来没有一个探针发到组播组过，设备上的 `--multicast` 等于没用 | 全局旗标 `tailpaw --multicast`，`discover`、连接时的探测、MCP 的 `discover_devices` 都认（`client/prober_test.go`）。组播本身只在回环上自动化测过（`TestProberMulticastLoopback`，两个系统都通过）；这台机器上一次组播应答也没有观察到（见下面的复验表），所以它在真实链路上还没有验证到，列在「待实机验证」里 |
| 61 | `device.info` 不说转发只能到回环 | 计划 4.10：只绑在局域网地址上的开发服务器转发不到，`device.info` 要说明。协议里没有这个字段 | `device.info` 多了 `forwarding{loopback_only,note}`，`tailpaw info` 多一行 |
| 62 | 子进程进不了 Job 时没人知道 | 计划 4.5：赋 Job 失败时降级为只杀直接子进程并写审计。降级做了，审计那一半没有：这个事实只到 `winproc` 为止，上层没有人问过。结束这样的任务会留下它启动的进程，没有任何记录 | 任务启动时如果进程不在 Job 里，注册表通知 agent，agent 写一条 `task` 审计事件和一行日志（`tasks.Registry.Degraded`，`TestDegradedTreeIsToldOf`）。这种情况在测试里造不出来，测试换掉的是判断函数本身 |
| 63 | 两台设备同名 | 设备靠身份区分（节点密钥、主机密钥），冒名的顶替不了；但本地注册表和命令行都按名字来，一个名字只能记一台。给第二台同名设备配对会顶掉第一台的条目，没有任何提示。`add --lan` 遇到两台同名设备按名字选不出，只能用 `--device <id>`，而 `id` 只有 `--json` 里才看得到 | 先如实写进使用指南的已知限制：给每台设备用 `--name` 起一个局域网里唯一的名字。要不要在顶掉同名设备时报错、要不要支持本地别名，没有定 |
| 64 | 服务把「正在运行」报得太早 | 第 58 项的第一版修法里，进程一被服务管理器拉起来就报运行中，agent 才开始建监听。端口被占着（比如登录自启的 agent 正在跑）时服务在一秒内死掉，而 `agent install` 恰好在那一瞬间看到「运行中」，把安装报成成功。停止时也不说「停止进行中」，在等 agent 结束的那段时间里服务看起来还在运行、不理会停止。这一条和下面一条都是复验这一轮改动时又读了一遍代码与文档抓到的，没有一次是真的在服务管理器上跑出来的 | agent 等监听都起来才说运行中（`agent.Config.Serving`），死在第一个监听上的服务报成启动失败；启动过程中也接受停止；停止先报「停止进行中」，期间被问就照实回答。`agent install` 等的是「运行中」，并且只在一连两次看到「已停止」之后才把服务当真停了——`QueryServiceStatus` 报的是服务最后一次告诉管理器的状态，刚启动时新进程可能还没开口（`TestStartingTheServiceWaitsForWhatIsTrue`）。服务的 `agent.log` 里写下起不来的原因，服务管理器只记一个退出码 |
| 65 | 这一轮自己的回归 | 第 59 项的修法在 Linux 上跑全量时挂了五个测试：按目标系统算出来的 Windows 路径用了主机的分隔符（`C:\ProgramData/tailpaw/agent`）——函数收的是 `goos`，拼接却用了 `filepath.Join`。同一个函数的提示文案和 `doctor` 还让 Linux 上的人去读 `agent.log`，而 Linux 上没有任何东西写这个文件（agent 写标准错误，systemd 收进日志） | 路径按目标系统拼（`pathFor`）；Linux 上的提示改指日志（`sudo journalctl -u tailpaw`），两个平台各有一条测试钉住「去哪里读 agent 的报告」 |
| 66 | 探针只发一次，丢了就是这一轮找不到 | 一个探测就是一个 UDP 数据报。探测器发一轮探针、收集 1.5 秒，可探针只发一次。用发布件在两套系统之间做验收时抓到四次，都是 WSL 里的客户端隔了几分钟没探测之后的第一轮：两次是 `tailpaw add --lan` 报 unreachable（提示还是「设备开着吗？」），两次是 `discover` 一无所获；紧接着再试一次就好。一个没有记住任何地址的客户端探测 60 轮，59 轮找得到，漏的正是第一轮。设备那边没有丢任何应答（`--verbose` 的日志里应答限速一行都没有），丢的是路上那一个数据报。为什么偏偏是闲置之后的第一轮，没有查出来 | 收集到一半（750 毫秒）时，没人应答的探针再发一次，应答过的、从这里根本发不出去的都不再发：网络不丢包时探针数和以前一样，往返时间仍从第一个探针算起。修完之后同一条路径上新客户端 40 轮、已配对的客户端 100 轮全部找得到；闲置之后的第一轮这一次第一次就问到了。只有第二次真的问到了才记一行日志（`discover/prober.go`，`TestProberAsksAgainWhatWasNotAnswered`、`TestProberAsksTwiceAtMost`、`TestProberAsksAgainOnlyTheSilent`）；数字见下面的复验表 |
| 67 | 名字被别的钥匙占着 | 设备给每把钥匙一个名字，名字被占着时新钥匙登记成「名字-2」，登记结果里也写了。可 `add --lan` 登记之后核对的是请求的那个名字：登记成功、钥匙也好用，配对却以 auth_failed 收场（「设备收下了登记却不认这把钥匙」）。验收时把 WSL 客户端的数据目录清掉、重新配对，撞上的就是它；一台电脑的钥匙丢了重新开始、两台机器共用一个主机名，都会走到这里 | 核对设备在登记结果里给出的名字；`add --lan` 之后问一次 `device.info`，起了别的名字时说一句（`--json` 里是 `paired_as`）。第二个客户端用同一个名字配对成功，两边各自是 `laptop` 与 `laptop-2`（`client/e2e_test.go` 的 `TestPairOverLANWithATakenName`，`cli/cli_pair_test.go`） |
| 68 | 一台多网卡的客户端，一轮探针就超过设备应答限速的突发量 | 设备的应答限速是对所有探测者合在一起的：突发 10 条、每秒 25 条。Windows 主机上同时有 WLAN、Mihomo、Tailscale、Hyper-V、WSL 几块网卡时，一个客户端一轮里发得出去的探针就有十来个，agent（`--verbose`）的日志里接着就是「over the reply rate」，连回环上的那一个都时常被丢掉。第 66 项的第二次询问正好把它们补了回来（日志里「再问一次才应答」）。同一个诊断里还有二十几行「network unreachable」：绑在某个地址上的套接字发不到这台机器别的连接上的地址，每个这样的探针一行，问第二次时还照样再发一遍 | 限速没有动：按来源限速，还是把突发量调大，没有定。发不出去的探针记在每个套接字上，只汇总成一行，也不再问第二次（`TestTransmitSaysOnceWhatCouldNotBeSent`、`TestSilentIsWhatWasSentAndNotAnswered`） |
| 69 | 测试的探测器在真实的网卡上发探针 | client、cli、mcp 的测试经 `testutil.NewClient` 和 cli 的测试夹具建客户端时没有替换探测器，`testutil.Find` 每一次都在这台机器每一块真实的网卡上绑 UDP 套接字、往那些网络上发广播。Windows 对绑在非回环地址上的每个新的测试程序弹一次「允许访问」：今晚的全量跑过之后，防火墙里多了四条指向 `go-build` 临时目录的规则（`client.test.exe` 与 `mcp.test.exe` 各一条 TCP、一条 UDP，都是「允许」），是有人点了「允许」留下的 | `discover.LoopbackOnly()` 只列出回环接口，测试的探测器都用上它；`client.Config` 与 `cli.Options` 多一项 `DiscoverInterfaces`，默认不变。实测：跑 client 的两个配对测试时反复采样，测试程序绑定过的 UDP 本地地址只有 `127.0.0.1` 和隧道层自己的 `0.0.0.0`。隧道层（tailscale 的 magicsock）绑的 UDP 通配地址不在改动之内 |

对照计划还查出一处没有做的，没有动：计划的安全模型写了直连 SSH「默认只接受私网来源」，实现不按来源地址限制。带公网地址的局域网和用 IPv6 全局地址的局域网都不少见，一刀切会把它们挡在门外；写在了 `security.md` 里，要不要加一个可选的来源限制留给你定。

## 待实机验证

需要另一台物理机器、管理员权限或人工操作，尚未做：

- **服务模式在真机器上的验收**（第 58、59 项，要管理员 / root）。两步，第二步依赖第一步：
  1. agent 向服务管理器报到的那一步。它会注册、启动两次、停止并删除一个临时服务，别的什么都不碰：
     ```powershell
     # 管理员 PowerShell，仓库根目录
     $env:TAILPAW_TEST_SERVICE=1
     go test ./internal/winsvc/ -run TestManualRealService -v
     ```
     这个测试写好之后还没有人跑过。
  2. `tailpaw agent install --mode service`，Windows 和 Linux 各一次：服务是否报告「正在运行」，停掉之后能否重新起来，数据目录的权限，`tailpaw agent pair --data-dir …` 能否配对，Windows 的 `agent.log` 里有什么、Linux 的 `journalctl -u tailpaw` 里有什么。Linux 的系统单元（`StateDirectory=`、没有 `HOME` 的环境）同样只对着字符串测过。下面是照着走的步骤，每一步都应当如实报告；`uninstall` 之前先用 `--dry-run` 看一眼要删什么。

     Windows（管理员 PowerShell，在放 `tailpaw.exe` 的目录里；网络被归为「公用」时防火墙规则要带 `--firewall-profile any`）：

     ```powershell
     .\tailpaw.exe agent install --mode service --firewall-profile any --dry-run
     .\tailpaw.exe agent install --mode service --firewall-profile any
     Get-Service Tailpaw                                   # Status 应为 Running
     Get-Content C:\ProgramData\tailpaw\agent\agent.log
     .\tailpaw.exe agent status --data-dir C:\ProgramData\tailpaw\agent
     .\tailpaw.exe agent doctor --mode service
     .\tailpaw.exe agent pair --data-dir C:\ProgramData\tailpaw\agent   # 另一台机器上 tailpaw add --stdin，再 tailpaw exec
     Stop-Service Tailpaw; Start-Service Tailpaw; Get-Service Tailpaw
     .\tailpaw.exe agent uninstall --data-dir C:\ProgramData\tailpaw\agent --dry-run
     ```

     Linux（Ubuntu 20.04 以上，root 或 `sudo`）：

     ```console
     $ sudo ./tailpaw agent install --mode service --dry-run
     $ sudo ./tailpaw agent install --mode service
     $ systemctl status tailpaw --no-pager
     $ sudo journalctl -u tailpaw -n 50 --no-pager
     $ sudo ./tailpaw agent status --data-dir /var/lib/tailpaw
     $ sudo ./tailpaw agent pair --data-dir /var/lib/tailpaw
     $ sudo systemctl stop tailpaw; sudo systemctl start tailpaw
     $ sudo ./tailpaw agent uninstall --data-dir /var/lib/tailpaw --dry-run
     ```
- **`tailpaw agent install` 的真实验收**（自启项、防火墙在专用与公用配置文件下各一次）。自动化覆盖到：确切的 netsh 命令、`--dry-run`、`doctor` 的全部判断；真实安装留给用户自己运行。
- **两台物理机器、断外网的同网段**：`discover` → `add --lan` → `exec`。Windows 主机与 WSL2 之间已经跑通（第 34 项），但那是 NAT 网络：真实的广播、对方机器上的防火墙，只有两台物理机器才能验到。
- **跨网络经公网中继**两机互连；`TAILPAW_TEST_PUBLIC_DERP=1` 的单机测试和新设备的公网就绪除外。
- **组播发现**（第 60 项）：两台物理机器上，设备带 `--multicast` 启动，另一台 `tailpaw --multicast discover --json`，看 `answers` 里有没有 `via: "multicast"`。开关两头都接上了，回环上的自动化测试在两个系统上都通过；这台机器上没有观察到一次组播应答（Windows 客户端探自己这台设备、WSL 探主机），原因没有查。
- **Linux systemd 用户单元**（需要真实主机会话，WSL 里没有 systemd）。
- **Windows 10**：`conhost --headless`、ConPTY 与挂起创建的组合。
- **带界面的程序**在登录自启的会话里能否调试。

## 竞态检测（`go test -race`）

- Windows 上能带 `-race` 的是 `agent`、`agentinstall`、`audit`、`clients`、`discover`、`pairing`、`protocol`、`qr`、`registry`、`sftpwire`、`shellrun`、`sshserver`、`tasks`、`winproc`、`winsvc` 十五个包，连跑多轮通过（`shellrun` 的竞态构建有两次在 `go test` 的临时目录里还没打开就不见了，多半是杀毒软件；用 `go test -race -c` 构建到别处再直接运行，是通过的）。`tunnel`、`cli`、`client`、`mcp` 四个只能在 Linux 上做：竞态检测构建出的程序没有 Windows 清单，上游的 `wingoes` 库一发 HTTP 请求（包括对本地中继的延迟探测）就 panic——不只是隧道包，凡是会建隧道的包都是这样。这四个包在 Linux 上带 `-race` 通过（Linux 的工具链用 `go mod download golang.org/toolchain@…linux-amd64` 取进模块缓存后在 WSL 里直接运行）。
- 竞态检测抓到并已修复的真实缺陷：
  - `winproc`：`Close` 与并发的 `Resize`/`Kill` 争用进程与终端句柄。句柄现在由一把锁保护，`Close` 先把句柄取走再关闭，并发调用看到的是“已关闭”而不是一个可能已被系统复用的句柄。
  - `internal/agent` 控制通道：校验令牌时用了一个随后被丢弃的缓冲读取器。令牌行与第一条请求若恰好一起到达，请求会落进那个缓冲区，服务端于是永远等不到，客户端等到超时。现在协议复用同一个缓冲读取器。
  - `internal/cli`：连接的几条路径在各自的 goroutine 里往同一个 stderr 写 `-v` 诊断，赛跑输掉的那条在命令结束之后还在写（第 55 项）。诊断的出口现在一次只放一个写者。
  - `internal/discover`：一轮探测里，套接字的目的地边算边启动，nonce 表被一个协程读的同时被另一个写（第 56 项）。现在先全部算完再启动。
- 检测还抓到两处测试自身的问题（同一个缓冲区被两个流的拷贝协程并发写；假时钟变量未加锁），已改正。
- 顺带修掉一个与竞态无关的缺陷：自动派生的客户端名曾取自 base64 指纹，其中的 `+` `/` 过不了名称校验，现改用公钥哈希的十六进制前缀。
