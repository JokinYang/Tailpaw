# Tailpaw

让 AI agent（Claude Code、Cursor，或任何支持 MCP 或 shell 的 agent）在远程设备上调试软件：跑命令、跟后台任务、读写文件、转发端口、驱动交互终端。连接走 SSH，可以直连局域网，也可以经 [tailcat](https://github.com/tailscale/tailcat) 隧道——没有广域网的局域网里也能连、也能自动发现设备。

一个静态二进制，两组子命令：`tailpaw agent …` 跑在设备上，其余跑在你或 AI agent 所在的机器上。支持 Windows、Linux（amd64）与 macOS（Apple 芯片与 Intel）。

## 为什么不用 ssh

| 需求 | 系统 ssh | Tailpaw |
|---|---|---|
| AI agent 执行命令 | 包装 ssh、解析输出、处理超时 | `exec` 返回结构化结果，超时**自动移交**为后台任务（不杀、不重复提交） |
| 本地没装 ssh 客户端 | 装不了就用不了 | 内置 SSH 客户端，单文件 |
| 无外网的局域网 | 需要自建跳板 | 直连 SSH + 内嵌中继隧道 + UDP 自动发现 |
| 设备在另一网络 | 开端口或配 VPN | 经公网中继的隧道，设备只需主动出站 |
| 命令输出是中文 Windows 编码 | 终端里能看，程序里是乱码 | 原始字节过链路，本地按行解码并标注编码 |

## 上手

设备上：

```console
$ tailpaw agent run            # 另开终端：
$ tailpaw agent pair          # 二维码 / 配对串 / 配对码
```

你的机器上：

```console
$ tailpaw add --lan            # 同一局域网；或 tailpaw add --stdin
$ tailpaw info                 # 先看平台与 shell
$ tailpaw exec mydevice -- "git status"
$ claude mcp add tailpaw -- tailpaw mcp
```

见 [docs/usage.md](docs/usage.md)。

## 它能做什么

- **执行**：`exec` 等待并在超时后移交；`start`/`tasks`/`output`/`write`/`kill` 管理后台任务；输出可按字节偏移续读，连接断了也不丢。
- **文件**：`ls`、`cat`、`put`、`get`（SFTP），路径用设备自己的写法。
- **标准的 SSH 服务端**：配对过的机器也能用系统自带的 `ssh`、`sftp`、`scp` 直接连设备，只到设备自身回环地址的端口转发。
- **端口转发**：`forward`，把设备的回环服务映射到本地。
- **交互终端**：`tailpaw ssh`；对 agent 提供分步驱动的终端任务。
- **MCP**：23 个工具，stdio 传输，返回与 CLI `--json` 相同的结构。
- **安装与自检**：`agent install`（登录自启 + 防火墙；`--mode service` 装成系统服务，给无人值守的机器）、`doctor`。

## 文档

- [架构](docs/architecture.md) —— 三条连接路径、包结构、设备端启动顺序、进程模型
- [安全模型](docs/security.md) —— 信任链、准入规则、暴露面、凭据保管
- [协议](docs/protocol.md) —— JSON-RPC 方法、发现报文、配对串、MCP 工具
- [使用指南](docs/usage.md) —— 命令、MCP 接入、安装、排错
- [技术验证记录](docs/spikes.md) —— 设计背后的实测数据

## 开发

```console
$ go test ./...                               # 常规测试
$ TAILPAW_TEST_PTY=1 go test ./...            # 加上需要真实终端的测试
$ scripts/build.sh v0.1.0                     # 发布构建：bin/tailpaw-{windows,linux}-amd64、bin/tailpaw-darwin-{arm64,amd64}
```

需要 Go 1.27.4。首次构建会下载 tailcat 的依赖，约两分钟。

## 状态

功能里程碑 M0–M9 的实现与自动化测试已完成，并用发布件在 Windows 11 主机与 WSL2 Ubuntu 20.04 两套系统之间做了实机验收——局域网直连与内嵌中继隧道、发现与配对、后台任务、文件、终端、MCP、系统自带的 OpenSSH 客户端对接——数据与结论见 [docs/spikes.md](docs/spikes.md)。**还没有在真机器上验收过的两处**：一是以系统服务运行（`agent install --mode service`）。它对着服务管理器的替身和手写的状态机测过，但 agent 向真正的服务管理器报到、systemd 的系统单元这两步需要有管理员权限的人来跑，步骤在 spikes.md 的「待实机验证」一节里；在那之前请用默认的登录自启。二是组播发现（`--multicast`）：两头都接上了，回环上的测试在两个系统上都通过，但在真机器上还没有观察到一次组播应答。其余还需要人来做的验证——真实的 `tailpaw agent install`、两台物理机器断外网互连、跨网络经公网中继、systemd 用户单元、Windows 10、登录自启的会话里能否调试带界面的程序——也在那一节。
