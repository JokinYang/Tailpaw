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
- “按节点公钥准入并在 SSH 认证时钉扎”的设计取消。隧道层的安全本来就靠 PSK；`AllowClient` 留空。`clients.json` 只记录 SSH 公钥。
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

- **Windows 防火墙提示与“公用”网络**：需要用真实的 agent 二进制绑定 `0.0.0.0`，届时会弹出系统提示，需人工配合。本机当前 Wi-Fi 正好是“公用”配置文件。（仍未做）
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
| 21 | Windows 设备的 SFTP 路径 | 设备的 SFTP 服务端按 Unix 语义判断绝对路径：`C:\x`、`C:/x` 被当成相对路径拼到工作目录后面，只有 `/C:/x` 能用 | 客户端把盘符路径规范成 `/C:/…`，回显时再转回 `C:\…` |
| 22 | 二进制尺寸 | 带 tailcat 的 74 个裁剪标签：Windows 30.6 MB / Linux 30.3 MB；不带标签 34.4 MB。隧道层（gVisor 网络栈、WireGuard、DERP 客户端）约占 18–20 MB | 发布用 `scripts/build.sh` |
| 23 | Linux 伪终端 | WSL Ubuntu 20.04：17 个测试程序全部通过（终端测试开启）。经终端任务驱动 `python3 -i`（输入的表达式被求值、调整尺寸后程序读到新尺寸）与 `vim`（插入、保存、干净退出）均成功 | `tasks` 对终端的支持改为问 `winproc.ConsoleSupported()`（此前在非 Windows 平台写死为 false） |
| 24 | 真实后台启动 | Windows 11：测试程序自身经 `conhost --headless` 再启动一次作为 agent，能被找到、配对、执行命令、停止，进程随之结束 | `tailpaw agent start` |
| 25 | 真实 MCP 客户端 | Claude Code 2.1.332 以一次性 `--mcp-config` 接入，`list_devices` → `device_info` → `exec` 全部成功 | M4 验收 |

## 待实机验证

需要第二台机器、管理员权限或人工操作，尚未做：

- **`tailpaw agent install` 的真实验收**（自启项、防火墙在专用与公用配置文件下各一次）。自动化覆盖到：确切的 netsh 命令、`--dry-run`、`doctor` 的全部判断；真实安装留给用户自己运行。
- **断外网的同网段两机**：`discover` → `add --lan` → `exec`。同机回环覆盖了同样的代码路径，但没有真实的广播与防火墙。
- **跨网络经公网中继**两机互连；`TAILPAW_TEST_PUBLIC_DERP=1` 的单机测试除外。
- **Linux systemd 用户单元**（需要真实主机会话，WSL 里没有 systemd）。
- **Windows 10**：`conhost --headless`、ConPTY 与挂起创建的组合。
- **带界面的程序**在登录自启的会话里能否调试。

## 竞态检测（`go test -race`）

- 除 `internal/tunnel` 外的全部包在 Windows 上带 `-race` 连跑多轮通过。隧道包不能这样测：竞态检测构建出的程序没有 Windows 清单，上游的 `wingoes` 库在初始化时直接 panic。隧道包的竞态检测放到 Linux 的 CI 上。
- 竞态检测抓到并已修复的真实缺陷：
  - `winproc`：`Close` 与并发的 `Resize`/`Kill` 争用进程与终端句柄。句柄现在由一把锁保护，`Close` 先把句柄取走再关闭，并发调用看到的是“已关闭”而不是一个可能已被系统复用的句柄。
  - `internal/agent` 控制通道：校验令牌时用了一个随后被丢弃的缓冲读取器。令牌行与第一条请求若恰好一起到达，请求会落进那个缓冲区，服务端于是永远等不到，客户端等到超时。现在协议复用同一个缓冲读取器。
- 检测还抓到两处测试自身的问题（同一个缓冲区被两个流的拷贝协程并发写；假时钟变量未加锁），已改正。
- 顺带修掉一个与竞态无关的缺陷：自动派生的客户端名曾取自 base64 指纹，其中的 `+` `/` 过不了名称校验，现改用公钥哈希的十六进制前缀。
