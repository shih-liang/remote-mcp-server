# Arch Remote MCP

面向 Arch Linux 和 macOS 的单用户 Streamable HTTP MCP 服务。客户端通过 `https://你的域名/mcp` 调用工具。服务监听 `127.0.0.1:8080`，由 Tailscale 或其他 HTTPS 反向代理转发。使用支持 OAuth 授权码、PKCE S256 和自动注册或预注册客户端凭据的 MCP 客户端。

| 工具 | 默认权限 |
| --- | --- |
| `list_files` | 列出工作区目录，隐藏策略禁止的路径和符号链接 |
| `read_file` | 读取工作区内的 UTF-8 文本 |
| `write_file` | 经本机 系统弹窗或管理页批准后原子写入或覆盖，单次最多 64 KiB |
| `run_shell` | 普通命令经本机 系统弹窗或管理页批准后执行。内置识别的少数只读命令可按策略直接执行 |

## 安装与初始化

Arch Linux 安装依赖用 `sudo pacman -S git uv bubblewrap zenity libnotify`。macOS 安装 Git 和 uv（例如 `brew install uv`）。macOS 使用原生 Seatbelt 和系统审批对话框，无需 Docker。请使用普通桌面用户运行。

```bash
# 已有本地仓库时直接进入项目目录
git clone https://github.com/shih-liang/remote-mcp-server.git ~/Documents/arch-mcp
cd ~/Documents/arch-mcp
uv sync --locked
uv run --locked python setup_local.py
mcp_config="${XDG_CONFIG_HOME:-$HOME/.config}/arch-remote-mcp"
uv run --locked python remote_shell_mcp.py --check-sandbox
uv run --locked --env-file "$mcp_config/service.env" python remote_shell_mcp.py
```

首次运行 `setup_local.py` 会生成随机 Client ID、Client Secret 和授权口令，写入私有的 `service.env`。重复运行保留原文件。**默认不共享任何目录。** 启动服务后从管理页「访问位置」添加目录并设置权限。可用 `OAUTH_REDIRECT_URIS` 预先登记回调，也可在首次连接时批准新回调。

### 多台设备

每台独立运行初始化程序，设置自己的 `PUBLIC_BASE_URL`，在客户端按设备名添加各自的 HTTPS 地址。同一台设备重启无需更换 ID。不要在设备间同步 `service.env`、授权数据库或私有配置。ChatGPT CIMD 使用同一个官方客户端标识，每台服务器分别授权。Claude 和 Gemini 使用各服务器的独立动态注册。

### macOS 登录启动

关闭前台实例后执行以下命令。修改服务环境配置后再次执行第一条命令即可重启。可双击仓库内的 `desktop/Arch MCP 管理.command` 打开管理页。

```bash
uv run --locked python setup_local.py --launch-agent
.venv/bin/python remote_shell_mcp.py --admin
# 停止本次登录的服务
# launchctl bootout "gui/$(id -u)/org.arch-remote-mcp.server"
```

macOS 可能要求授权访问「文稿」等受保护位置。如登录启动时无法读取项目，可将项目放到 `~/Developer` 下，重新执行安装命令。服务使用系统 Bash、原路径、独立临时目录和默认离线的 Seatbelt 策略。每个进程首次运行 Shell 前会检查目录隔离和只读限制。系统缺少已弃用的 `sandbox-exec` 或检查失败时，Shell 不会退回裸机运行。文件工具仍可用。Linux 的 /proc、DRM、宿主 passwd、SSH 配置挂载和 tmpfs 容量选项不适用于 macOS。

### 连通性检查

另开终端检查。第一个请求应返回 `200`，第二个应返回带 OAuth 发现地址的 `401`。

```bash
curl -i http://127.0.0.1:8080/healthz
curl -i -X POST http://127.0.0.1:8080/mcp \
  -H 'Accept: application/json, text/event-stream' \
  -H 'Content-Type: application/json' -d '{}'
```

## 远程连接

将 `PUBLIC_BASE_URL` 改为代理的 HTTPS origin，例如 `https://arch.example.ts.net`，然后重启服务。对同一 tailnet 内的客户端使用 Serve。Gemini 等从公网访问的客户端可使用 Funnel。保持代理从根路径转发，使 `/mcp` 和 OAuth 端点均可发现。

```bash
# 私有 tailnet
tailscale serve --bg 8080

# 需要公网 HTTPS 时，在同一 HTTPS 端口使用 Funnel
tailscale funnel --bg 8080
```

将完整的 `https://arch.example.ts.net/mcp` 填入客户端。手动注册时再填写环境文件里的 Client ID 和 Client Secret。若客户端询问 scope，填 `workspace`。通过浏览器打开授权页，输入 `ADMIN_PIN`。从远端请求 `/healthz` 及 `/.well-known/oauth-protected-resource/mcp` 可检查代理连通性与资源地址。[Tailscale Funnel 命令](https://tailscale.com/docs/reference/tailscale-cli/funnel)

设置 `PROVIDER_DCR=1` 并重启服务后，Claude 选择 OAuth → Automatic registration (DCR)。Gemini 网页版中，在 Settings → Connected Apps → Custom apps 添加 MCP URL，保持 Advanced features 凭据为空。仅接受 Claude 官方固定回调和 Gemini 的 user_bound_custom-mcp- 回调，每个注册绑定一个精确地址。未完成授权的注册最多保留一小时，达到容量上限时先淘汰最早的待授权注册，已授权的注册跨重启保存。Gemini 的自定义应用入口受账号与地区资格限制。 [Gemini 自定义应用帮助](https://support.google.com/gemini/answer/17209137?hl=en) · [Google OAuth 指南](https://developers.google.com/connected-apps/mcp/oauth)

## Arch Linux systemd 用户服务与审批

提供的单元从 `~/Documents/arch-mcp` 运行程序。共享目录通过本机管理界面登记，读写仍受当前 Linux 用户及底层文件系统权限限制。目录变更不需要调整服务单元。服务参数、权限策略和 OAuth 客户端登记放在 `$XDG_CONFIG_HOME/arch-remote-mcp`，默认是 `~/.config/arch-remote-mcp`。令牌数据库和审计日志放在 XDG 状态目录。

关闭前台启动的实例后，在当前桌面终端运行：

```bash
install -D -m 644 systemd/arch-remote-mcp.service ~/.config/systemd/user/arch-remote-mcp.service
install -D -m 644 desktop/arch-remote-mcp-admin.desktop ~/.local/share/applications/arch-remote-mcp-admin.desktop
systemctl --user daemon-reload
systemctl --user enable --now arch-remote-mcp.service
journalctl --user -u arch-remote-mcp.service -n 30 --no-pager
```

## 本机管理界面

从应用菜单打开「Arch MCP 管理」，或在项目目录执行：

```bash
.venv/bin/python remote_shell_mcp.py --admin
```

浏览器连接只监听回环地址的管理端口 `127.0.0.1:8081`，可在环境文件中设定 `ADMIN_PORT`。HTTPS 反向代理继续指向 MCP 端口 8080。启动器通过仅当前用户可用的本机套接字申请一次性票据。票据有效期 60 秒，浏览器登录后服务会清除票据。空闲 12 小时或服务重启后，从应用菜单重新打开即可。远程客户端已有的 OAuth 令牌仍独立有效。

需要确认的工具调用会打开 系统弹窗，显示命令、宿主路径、沙盒模式和客户端身份。在弹窗或浏览器「审批」页可选择允许一次、允许并记住或拒绝。「允许并记住」按弹窗显示的目录和权限保存规则。默认审批时限为 45 秒，可在「设置」中修改。若系统无法打开 Zenity，仍可在浏览器处理同一个请求。

### OAuth 客户端

在「OAuth 客户端」可复制 MCP URL、发现地址、授权和令牌端点、Scope、客户端 ID、密钥和授权口令。可创建使用密钥的客户端，或创建使用 PKCE S256 的公开客户端。默认客户端继续使用环境文件中的 ID 和密钥。

客户端把自己的回调地址随 OAuth 请求送来。首次出现的地址会显示在「审批」的 OAuth 新回调中。批准刚发起的连接后，回到原授权页提交授权口令，OAuth 授权码会随回调自动交给客户端。也可在「OAuth 客户端」维护 HTTPS、本机 HTTP 和应用专用 URI。对本机 HTTP 可开启动态端口，主机、路径与查询参数仍需匹配。

设置 `CHATGPT_CIMD=1` 后，ChatGPT 可以通过官方客户端元数据识别自己。在 ChatGPT 插件配置里选择 OAuth 和客户端元数据（CIMD），Client ID 与 Client Secret 留空。首次连接仍需在 Arch MCP 授权页输入授权口令。服务验证 ChatGPT 发布的客户端元数据，并使用其中的固定回调地址。

客户端和回调更改立即生效。移除新增客户端会撤销其令牌访问。客户端登记保存在私有配置目录中的 `oauth-clients.json`。

### 目录权限

在「访问位置」统一管理共享文件夹和子目录规则。每项显示设置值、实际生效值和继承来源。「添加共享文件夹」可浏览宿主目录，填写别名并同时设置读、写、Shell 权限。新目录默认允许读取，写入和 Shell 每次确认。保存后下一次工具调用即使用新配置。

以别名 `project` 为例，文件工具可用 `project/notes.txt`，Shell 的 `subdir` 可用 `project` 或 `project/src`。`@folders/project/notes.txt` 仍可用于既有客户端。升级时原工作区作为共享位置保留，原来相对于工作区的路径仍可使用。第一版策略升级前会备份到 `policy.json.v1.bak`。旧 Shell 专用挂载中的安全目录会迁移为普通共享目录，默认确认读和 Shell，拒绝写入。无法迁移的路径可在概览查看。

在「设置」中可预览某条命令的权限和沙盒读写模式。全局禁用、禁止路径和 Shell 拒绝规则优先于目录许可。若子树内有禁止读取或禁止 Shell 的目录，命令需要指定到获准的子目录。也可在私有配置目录的 `policy.json` 中维护规则，例如：

```json
{
  "version": 2,
  "folders": {"project": "/mnt/data/my-project"},
  "directories": {"project": {"read": "allow", "write": "allow", "shell": "ask"}}
}
```

将这些字段合并到现有策略。

### Shell 沙盒设置

在「沙盒」选择需要配置的访问位置。保存后，新启动的 Shell 按调用的 `subdir` 选取配置，命令中的 `cd` 只改变沙盒内的工作目录。每一项可继承上级目录，Linux 根目录使用下表的默认值。环境变量整组继承，填写 `{}` 会清空该组设置。

| 项目 | 默认值 | 可调权限 |
| --- | --- | --- |
| 工作区挂载 | 由目录读写授权决定 | 强制只读，限制所选目录。下级只读规则也会限制包含它的父级挂载 |
| 宿主 `/etc/passwd` | 关闭 | 继承、关闭、只读挂载到沙盒内的同一路径 |
| Shell 网络 | 离线 | 继承、离线、使用本机网络。下级显式设为离线时，也会限制包含它的上级 Shell |
| SSH 目标 | 关闭 | 继承、关闭或选择已登记的目标。需要开启 Shell 网络和宿主 `/etc/passwd` |
| `/proc` | 显示沙盒进程 | 隐藏 |
| 临时空间 | 私有 `/tmp`，64 MiB | 8–256 MiB |
| 设备 | 基础虚拟设备 | 附加宿主的 DRM 渲染节点 |
| 环境变量 | `PATH=/usr/bin`、`HOME=/tmp`、`LANG=C.UTF-8` | 显式添加 `NAME=VALUE`，外部服务环境保持隔离 |

文件工具和 Shell 使用同一个共享目录列表。文件工具和 Shell 的 `subdir` 都可使用配置内的绝对路径或别名。每次命令只开放所选目录或子目录，在原绝对路径执行，不能借此进入未共享的兄弟目录。

开启「使用本机网络」后，可连接互联网、局域网和本机端口，并使用本机的 DNS 和证书配置。IPC、进程和用户命名空间始终独立。设备选项可增加 DRM render 节点。

使用 Tailscale SSH 等由网络身份提供认证的目标，可以在私有配置目录的 `ssh/<别名>/` 中登记精简的 `ssh_config` 和事先核验的 `known_hosts`。两份文件会只读挂载。配置中的 `UserKnownHostsFile` 指向沙盒内的 `/etc/ssh/arch-mcp-known-hosts`，启用 `StrictHostKeyChecking yes`，并设置 `IdentityAgent none` 和 `IdentityFile none`。

## 配置与边界

- `policy.json` 在每次工具调用时重新读取，缺失或无效时拒绝调用。目录规则保存在 `directories`，全局工具禁用与 Shell 禁止规则优先。内置只读命令按默认策略放行，其他命令按目录规则放行或请求本机审批。
- Bubblewrap 为命令提供私有进程命名空间、只读 `/usr` 和所选工作区目录，默认隔离网络。Shell 能读取所挂载目录内的隐藏文件，文件名过滤由文件工具执行。所选目录内应只放可共享的数据，避免存放密钥、跨目录硬链接、宿主挂载和服务 socket。
- 审计默认写入 `~/.local/state/arch-remote-mcp/audit.jsonl`，记录审批、执行状态和文件路径，并用 SHA-256 标识命令和写入内容。经过审批的 Shell 命令原文、网络模式和审批结果另存于同一私有目录的 `shell-approvals.jsonl`，在「审批 → 审批历史」可查阅。
- 访问和刷新令牌的 SHA-256 摘要与过期时间保存在同一私有状态目录的 `oauth.sqlite3`。重启后仍可使用有效令牌。访问令牌默认一小时，刷新令牌默认七天。更换客户端凭据、授权口令或服务地址后，需要重新授权。
- `MAX_CONCURRENT` 默认 2，可设为 1–128，另可排队 4 个调用。等待审批的调用占用并发名额。systemd 单元的内存上限是物理内存的 80%。
- 省略 Shell 的 `timeout`、传 `null` 或空字符串时，服务端不设执行时限。传入 1–120 的整数可为单次执行设定秒数。`MAX_OUTPUT_CHARS` 同时限制目录列表长度和命令、文件读取抓取的字节数。其他选项见 `.env.example`。

```bash
uv run --locked python -m unittest discover -s tests -v
RUN_SANDBOX_TESTS=1 uv run --locked python -m unittest discover -s tests -v
```

## 许可证

本项目采用 [GNU General Public License v3.0 only](LICENSE)（SPDX 标识符 `GPL-3.0-only`）。
