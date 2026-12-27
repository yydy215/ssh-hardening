# SSH Hardening for VPS

一个用于加固 Linux VPS 的 SSH 登录脚本：创建普通管理员用户、上传公钥、修改 SSH 端口，并关闭 root 登录与密码登录，防止 VPS 被暴力破解。

脚本界面为**中文交互菜单**，运行后按数字选择即可；同时保留命令行参数模式，方便自动化调用。

> **先说清楚：改端口本身不是安全措施**，它只能减少扫描噪音。真正起作用的是「只允许公钥登录 + 只允许指定用户 + 防火墙/安全组收紧来源」。本脚本把这几件事一次做完，并尽量避免把自己锁在门外。

## 它做了什么

| 措施 | 说明 |
| --- | --- |
| 普通用户登录 | 创建（或复用）一个普通管理员用户并授予 `sudo`；默认会让你设置一个**仅用于 sudo 的密码**（SSH 密码登录依然关闭），这样即使私钥泄露，提权到 root 还需要一道密码 |
| 禁止 root 登录 | `PermitRootLogin no`（比 `prohibit-password` 更严格；如确需 root 公钥登录可用 `--allow-root-key` 切回 `prohibit-password`） |
| 修改登录端口 | 自定义端口（1024–65535），并处理两个容易踩的坑：其它配置文件里残留的 `Port` 指令（`Port` 是累加的，不清理的话旧端口还会继续监听）、Ubuntu ≥ 22.10 的 `ssh.socket` socket 激活（端口由 socket 决定） |
| 只允许公钥登录 | `PubkeyAuthentication yes`、`PasswordAuthentication no`、`KbdInteractiveAuthentication no`、`AuthenticationMethods publickey`、`PermitEmptyPasswords no` |
| 公钥存储 | `AuthorizedKeysFile .ssh/authorized_keys`，并强制 `~/.ssh` 为 `700`、`authorized_keys` 为 `600`（`StrictModes yes`） |
| 只允许指定用户 | `AllowUsers <user>`；可加 `--allow-from <IP/CIDR>` 进一步限定来源地址 |
| 抗爆破参数 | `MaxAuthTries 3`、`LoginGraceTime 30`、`MaxStartups 10:30:60`、`MaxSessions 5`、空闲超时断开 |
| 缩小攻击面 | 关闭 X11 转发、Agent 转发、隧道、用户环境变量、rhosts 等；TCP 转发默认只允许本地（`-L`），不允许远程（`-R`） |
| 防火墙（默认开启） | 自动安装并启用主机防火墙：Debian/Ubuntu 用 ufw，RHEL 系用 firewalld。默认拒绝所有入站、允许出站，只放行新 SSH 端口（配合 `--allow-from` 时只放行指定来源）以及你明确保留的端口。旧 SSH 端口会先保留，脚本会等你在第二个终端测试新登录成功、按下回车后，再把它从防火墙里关掉 |
| SELinux | Enforcing 模式下自动给新端口打 `ssh_port_t` 标签，否则 sshd 可能无法绑定端口 |
| fail2ban（可选） | `--fail2ban` 安装并配置：10 分钟内失败 3 次封禁 1 小时。注意在只允许公钥登录后它只是纵深防御，不是主力 |
| 防锁死 | 修改前做完整校验（用户名、端口占用、公钥合法性、RSA 密钥长度）；配置写入独立 drop-in 文件并备份原配置；`sshd -t` 校验语法、`sshd -T` 校验**实际生效**的配置；重启或校验失败自动回滚 |

特意**不做**的事：不写死 `Ciphers` / `MACs` / `KexAlgorithms` 列表。现代 OpenSSH 的默认算法已经足够强，网上流传的旧列表反而可能削弱安全性或导致客户端连不上。

## 快速开始

### 1. 在本地生成密钥（不要在服务器上生成私钥）

```bash
ssh-keygen -t ed25519 -a 100 -C "your-name@vps"
cat ~/.ssh/id_ed25519.pub   # 这是公钥，可以上传；私钥 id_ed25519 永远不要外传
```

优先用 Ed25519；RSA 至少 3072 位（脚本会拒绝更短的 RSA 公钥）。也可以用硬件密钥（`sk-ssh-ed25519@openssh.com`）。

### 2. 在 VPS 上运行脚本（一条命令）

```bash
curl -fsSL https://raw.githubusercontent.com/yydy215/ssh-hardening/main/install.sh | sudo bash
```

这一条命令会把脚本安装为系统命令 `ssh-hardening` 并直接进入中文菜单。以后再用只需：

```bash
sudo ssh-hardening
```

更新到最新版：重新运行上面的安装命令，或在菜单里选 `8) 更新脚本到最新版`。

不想安装、只想下载脚本文件运行，也是一条命令：

```bash
curl -fsSL https://raw.githubusercontent.com/yydy215/ssh-hardening/main/harden-ssh.sh -o harden-ssh.sh && chmod +x harden-ssh.sh && sudo ./harden-ssh.sh
```

注意不要用 `curl .../harden-ssh.sh | sudo bash` 直接管道运行主脚本：管道会占用标准输入，菜单就读不到你的选择。上面的安装命令没这个问题，安装器会把菜单的输入切回终端。

想先看代码再运行（推荐的安全习惯）：

```bash
git clone https://github.com/yydy215/ssh-hardening.git
cd ssh-hardening
less harden-ssh.sh          # 先看一遍再以 root 运行
chmod +x harden-ssh.sh
sudo ./harden-ssh.sh        # 进入中文交互菜单
```

菜单长这样，第一次使用选 `1` 一键加固，脚本会依次询问用户名、端口、公钥添加方式、sudo 方式、来源限制、防火墙放行端口等；之后也可以单独使用其它功能：

```text
========================================
        VPS SSH 加固工具
========================================
  1) 一键加固（推荐）：添加用户 + 改端口 + 公钥 + 防火墙
  2) 添加管理员用户
  3) 修改 SSH 登录端口
  4) 添加公钥
  5) 配置防火墙
  6) 查看当前 SSH 状态
  7) 关闭旧 SSH 端口（防火墙）
  8) 更新脚本到最新版
  9) 检测已用端口并一键放行
 10) fail2ban 管理（关闭/开启/解封 IP）
 11) 防火墙开关（关闭放行所有端口 / 重新开启）
  0) 退出
========================================
请选择 [0-11]:
```

非交互式示例：

```bash
sudo ./harden-ssh.sh \
  --user alice \
  --port 2222 \
  --pubkey-file ./id_ed25519.pub \
  --allow-from 203.0.113.10/32 \
  --allow-port 80/tcp,443/tcp \
  --fail2ban \
  --yes
```

先演练一遍（只校验输入、打印计划，不做任何修改）：

```bash
./harden-ssh.sh --user alice --port 2222 --pubkey-file ./id_ed25519.pub --dry-run
```

### 3. 测试新登录（关键一步）

**不要关闭当前 SSH 会话。** 脚本运行到最后会停下来等你：新开一个终端测试新登录，成功后回到原终端按回车，脚本就会把旧 SSH 端口从主机防火墙里关掉。

```bash
ssh -p 2222 alice@<服务器IP>
sudo -i    # 确认 sudo 可用
```

如果当时没确认（或用了非交互模式），事后手动关旧端口：

```bash
sudo ./harden-ssh.sh --close-old-ssh-port            # 默认关 22
sudo ./harden-ssh.sh --close-old-ssh-port --old-port 2200
```

确认无误后，再做收尾：

1. 在云厂商**安全组**里放行新端口、**关闭 22 端口**（脚本管不到安全组，这是最容易忘的一步）；
2. 看一眼主机防火墙规则是否符合预期：`sudo ufw status numbered` 或 `sudo firewall-cmd --list-all`；
3. 把私钥安全备份。密码和 root 登录都已关闭，私钥 + 云控制台就是最后的入口。

日常登录可以在本地 `~/.ssh/config` 里写：

```sshconfig
Host my-vps
    HostName <服务器IP>
    Port 2222
    User alice
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes
```

## 选项

运行 `./harden-ssh.sh --help` 查看全部选项。常用的：

- `--user NAME` / `--port PORT` / `--pubkey "..."` / `--pubkey-file PATH`
- `--allow-from IP/CIDR`：只允许该来源登录（可重复或逗号分隔）。**家庭宽带是动态 IP 时慎用**，IP 变了就会被锁在外面；更稳妥的做法是在云安全组里做来源限制并保留控制台入口。
- `--passwordless-sudo`：sudo 免密。方便，但私钥一旦泄露就等于 root，默认不开启。
- `--no-sudo`：不授予 sudo。
- `--allow-root-key`：`PermitRootLogin prohibit-password`（允许 root 用公钥登录）。默认是更严格的 `no`。
- `--fail2ban`：安装并配置 fail2ban。如果还没确认新登录方式能用，建议先关掉 fail2ban 测试登录，确认无误后再开启，避免失败尝试把自己封掉：菜单 `10) fail2ban 管理` 里可以关闭/开启/解封 IP；手动命令是 `sudo systemctl disable --now fail2ban`（关闭）和 `sudo systemctl enable --now fail2ban`（开启）。
- `--allow-agent-forwarding` / `--allow-tcp-forwarding`：按需放开转发。
- `--dry-run`：只校验和打印计划。

防火墙相关（默认启用）：

- `--allow-port 80/tcp,443/tcp`：额外放行的入站端口（可重复或逗号分隔），比如 Web 服务。端口段（如 Hysteria2 端口跳跃的 UDP 段）请手动放行：ufw 用冒号写法 `sudo ufw allow 36787:37787/udp`，firewalld 用横线写法 `sudo firewall-cmd --permanent --add-port=36787-37787/udp && sudo firewall-cmd --reload`；云安全组也要同步放行该 UDP 段。
- 菜单 `9) 检测已用端口并一键放行`：自动检测 VPS 上所有对外监听的 TCP/UDP 端口及对应进程，列出来后直接回车即可全部放行到防火墙，也可输入序号只放行所选；防火墙未启用时会询问是否同时启用（默认拒绝其它入站）。注意端口跳跃的端口段检测不到，因为服务实际只监听其中一个端口，端口段需按上一条用防火墙命令手动放行。
- `--keep-listening-ports`：把当前正在监听的端口全部保留放行。交互模式下脚本检测到已有服务（比如 80/443）会主动问你；非交互模式下必须明确选择这一项、`--allow-port` 或 `--firewall-ssh-only`，脚本不会默默把你的网站关掉。
- `--firewall-ssh-only`：入站只放行 SSH，其它服务将不可达。
- `--no-firewall`：跳过防火墙（自己管理 nftables/iptables 时用）。
- 菜单 `11) 防火墙开关`：临时排障时可一键关闭所有主机防火墙、放行所有端口（ufw/firewalld 规则保留，重新开启时恢复，开启前会自动先放行当前 SSH 端口防锁死）。手动命令：`sudo ufw disable` 和 `sudo systemctl disable --now firewalld`；重新开启：`sudo ufw --force enable` 或 `sudo systemctl enable --now firewalld`。注意云安全组是独立一层，脚本改不了，排障时也要在云控制台放行，恢复时记得收紧。
- `--close-old-ssh-port [--old-port N]`：独立模式，只把旧 SSH 端口从防火墙移除，测试新登录成功后运行。

几点说明：

- 脚本**不会**执行 `ufw reset`，也不会删除你已有的防火墙规则，只会收紧默认策略并添加需要的规则。所以如果以前放行过某些端口，它们还会继续放行——跑完后请用 `ufw status numbered` / `firewall-cmd --list-all` 检查一遍。
- firewalld 的默认 zone 通常自带 `ssh`（22）和 `dhcpv6-client` 服务；关闭旧端口时脚本会把 `ssh` 服务一并移除。
- 主机防火墙和云安全组是两层，**两层都要配**：安全组放行新端口、关闭旧端口，缺一不可。能只放行你自己的 IP 就不要放行 `0.0.0.0/0`。

## 它生成的配置

脚本把配置写到 `/etc/ssh/sshd_config.d/00-hardening.conf`，并确保主配置第一行 `Include` 这个目录——因为 sshd 大多数选项是**先出现的值生效**，这样可以压过 cloud-init 等 drop-in 里可能残留的 `PasswordAuthentication yes`。核心内容：

```text
Port <自定义端口>
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
PermitEmptyPasswords no
AuthorizedKeysFile .ssh/authorized_keys
AllowUsers <user>
MaxAuthTries 3
LoginGraceTime 30
MaxStartups 10:30:60
```

原配置备份在 `/root/.ssh-hardening-backups/<时间戳>/`。脚本是幂等的：重复运行不会重复添加公钥或用户。

## 兼容性

- Debian / Ubuntu（含 socket 激活的版本）、RHEL / CentOS / Rocky / AlmaLinux / Fedora 等使用 OpenSSH + `useradd`/`usermod` 的发行版。
- 需要以 root 运行；需要已安装 OpenSSH server。
- Alpine 等使用 BusyBox 工具链的系统暂未支持。

## 被锁在外面了怎么办

1. 先用云厂商的**控制台 / VNC / 救援模式**登录；
2. 查看备份：`/root/.ssh-hardening-backups/`，把原 `sshd_config` 等文件恢复回去；
3. `sshd -t` 校验后重启 `ssh`/`sshd` 服务；
4. 检查安全组是否放行了新端口——这是最常见的原因。

## 进一步加固（脚本之外）

- 云安全组只放行你自己的 IP（或用 Tailscale / WireGuard 把 SSH 放进内网，公网完全不暴露）；
- 保持系统与 OpenSSH 更新（`unattended-upgrades` / `dnf-automatic`）；
- 关闭不需要的服务和端口；开启自动安全更新后定期看一眼登录日志（`journalctl -u ssh`，脚本已设 `LogLevel VERBOSE` 记录公钥指纹）；
- 私钥设强口令并离线备份；重要服务器考虑硬件密钥。

## License

MIT
