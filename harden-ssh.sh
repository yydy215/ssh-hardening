#!/usr/bin/env bash
#
# harden-ssh.sh - Harden SSH access on a Linux VPS.
#
# What it does:
#   * creates (or reuses) a normal admin user and grants sudo
#   * installs one or more SSH public keys for that user
#   * moves SSH to a custom port
#   * disables root SSH login and all SSH password authentication
#   * allows only the named user (optionally only from given IP/CIDR ranges)
#   * installs/enables a host firewall (ufw or firewalld), default-deny
#     incoming, allowing the new SSH port and any ports you choose to keep
#   * validates the effective sshd configuration before/after restarting
#   * keeps timestamped backups and rolls the sshd config back on failure
#
# Changing the port only reduces scan noise. The real protection is
# key-only authentication plus a narrow AllowUsers rule.
#
# Supported: Debian/Ubuntu and RHEL-family systems (and similar distros
# using OpenSSH + useradd/usermod). Run it as root on the VPS.
#
set -Eeuo pipefail
umask 077

readonly SSHD_CONFIG="/etc/ssh/sshd_config"
readonly SSHD_DROPIN_DIR="/etc/ssh/sshd_config.d"
readonly SSHD_DROPIN="${SSHD_DROPIN_DIR}/00-hardening.conf"

SSH_USER=""
SSH_PORT=""
PUBKEY_INPUT=""
PUBKEY_FILE=""
ALLOW_FROM_RAW=""
EXTRA_PORTS_RAW=""
SUDO_MODE="password"          # password | nopasswd | none
ROOT_MODE="no"                # no | prohibit-password
FAIL2BAN=0
FIREWALL=1                    # install/enable ufw or firewalld by default
KEEP_LISTENING_PORTS=0
FIREWALL_SSH_ONLY=0
CLOSE_OLD_SSH_PORT=0
OLD_PORT_TO_CLOSE="22"
ALLOW_AGENT_FORWARDING=0
ALLOW_TCP_FORWARDING=0
ASSUME_YES=0
DRY_RUN=0
MENU=0
WIZARD=0

declare -a PUBKEYS=()
declare -a ALLOW_FROM=()
declare -a EXTRA_PORTS=()       # normalized "80/tcp" entries from --allow-port
declare -a DETECTED_PORTS=()    # currently listening non-SSH ports
declare -A DETECTED_PROCESS=()  # "port/proto" -> process name, if known
declare -a OLD_SSH_PORTS=()     # SSH ports in use before the change
FIREWALL_BACKEND=""
OLD_PORTS_CLOSED=0
BACKUP_DIR=""
CONFIG_CHANGED=0
SOCKET_UNIT=""
SERVICE_UNIT=""

log()  { printf '[+] %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }
die()  { printf '[x] %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
用法：
  sudo ./harden-ssh.sh              进入中文交互菜单（推荐）
  sudo ./harden-ssh.sh --menu       进入中文交互菜单
  sudo ./harden-ssh.sh [选项]       命令行模式（适合自动化/脚本调用）

交互菜单包含：一键加固、添加管理员用户、修改登录端口、添加公钥、
配置防火墙、查看当前状态、关闭旧端口。

命令行示例：
  sudo ./harden-ssh.sh \
    --user alice \
    --port 2222 \
    --pubkey-file ./id_ed25519.pub \
    --allow-from 203.0.113.10/32 \
    --allow-port 80/tcp,443/tcp \
    --fail2ban \
    --yes

选项：
  --menu                   中文交互菜单。
  --user 名称              要创建/使用的普通管理员用户（不能是 root）。
  --port 端口              新 SSH 端口，1024-65535。
  --pubkey "公钥内容"      例如 "ssh-ed25519 AAAA... 注释"。
  --pubkey-file 路径       存放公钥的文件，每行一把。
  --allow-from IP/CIDR     只允许该来源地址登录，可重复或逗号分隔。
                           注意：家庭宽带动态 IP 慎用，会把自己锁在外面。
  --passwordless-sudo      sudo 免密（私钥泄露即等于 root，不推荐）。
                           默认设置一个仅用于 sudo 的密码，SSH 密码登录仍关闭。
  --no-sudo                不给该用户 sudo 权限。
  --allow-root-key         PermitRootLogin prohibit-password（允许 root 公钥登录）。
                           默认是更严格的 no（禁止 root 登录）。
  --fail2ban               安装并配置 fail2ban（纵深防御）。
  --allow-agent-forwarding 允许 SSH Agent 转发（默认禁止）。
  --allow-tcp-forwarding   允许本地+远程 TCP 转发（默认仅本地转发）。

防火墙（默认启用；Debian/Ubuntu 用 ufw，RHEL 系用 firewalld；
默认拒绝入站、允许出站、放行新 SSH 端口，旧端口等你确认新登录后再关）：
  --firewall               启用防火墙步骤（默认）。
  --no-firewall            跳过防火墙（别名 --skip-firewall）。
  --allow-port 端口[/协议] 额外放行入站端口，如 80/tcp、443/tcp，可重复。
  --keep-listening-ports   保留当前所有正在监听的端口放行。
  --firewall-ssh-only      入站只放行 SSH，其它服务将不可达。
  --close-old-ssh-port     独立模式：只把旧 SSH 端口从防火墙移除
                           （默认 22，见 --old-port），新登录测试成功后运行。
  --old-port 端口          --close-old-ssh-port 要关闭的旧端口。

  --dry-run                只校验输入并打印计划，不做任何修改。
  --yes                    跳过确认提示。
  -h, --help               显示本帮助。

重要：新登录测试成功之前，不要关闭当前 SSH 会话。
EOF
}

# ---------------------------------------------------------------- validation

validate_username() {
    local name="$1"
    [[ "$name" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || return 1
    [[ "$name" != "root" ]] || return 1
    return 0
}

validate_port() {
    local port="$1"
    [[ "$port" =~ ^[0-9]+$ ]] || return 1
    (( port >= 1024 && port <= 65535 )) || return 1
    return 0
}

validate_ip_or_cidr() {
    local value="$1" addr prefix octet
    local -a octets=()
    addr="${value%%/*}"
    if [[ "$value" == */* ]]; then
        prefix="${value##*/}"
        [[ "$prefix" =~ ^[0-9]+$ ]] || return 1
    else
        prefix=""
    fi

    if [[ "$addr" == *:* ]]; then
        # IPv6 (basic structural check; sshd does the final validation).
        [[ "$addr" =~ ^[0-9a-fA-F:]+$ ]] || return 1
        [[ -z "$prefix" ]] || (( prefix <= 128 )) || return 1
        return 0
    fi

    IFS='.' read -r -a octets <<< "$addr"
    [[ ${#octets[@]} -eq 4 ]] || return 1
    for octet in "${octets[@]}"; do
        [[ "$octet" =~ ^[0-9]+$ ]] || return 1
        (( octet <= 255 )) || return 1
    done
    [[ -z "$prefix" ]] || (( prefix <= 32 )) || return 1
    return 0
}

# Validates "80", "80/tcp" or "53/udp"; prints the normalized "port/proto".
validate_allow_port() {
    local value="$1" port proto
    port="${value%%/*}"
    if [[ "$value" == */* ]]; then
        proto="${value##*/}"
    else
        proto="tcp"
    fi
    [[ "$port" =~ ^[0-9]+$ ]] || return 1
    (( port >= 1 && port <= 65535 )) || return 1
    [[ "$proto" == "tcp" || "$proto" == "udp" ]] || return 1
    printf '%s/%s\n' "$port" "$proto"
}

# array_contains <value> <items...>
array_contains() {
    local needle="$1" item
    shift
    for item in "$@"; do
        [[ "$item" == "$needle" ]] && return 0
    done
    return 1
}

# Prints "<bits> <type>" for a valid public key line, fails otherwise.
pubkey_info() {
    local line="$1" tmp info
    tmp="$(mktemp)"
    printf '%s\n' "$line" > "$tmp"
    if ! info="$(ssh-keygen -l -f "$tmp" 2>/dev/null)"; then
        rm -f "$tmp"
        return 1
    fi
    rm -f "$tmp"
    # ssh-keygen -l output: "<bits> SHA256:<fp> <comment> (<TYPE>)"
    local bits type
    bits="$(awk '{print $1}' <<< "$info")"
    type="$(sed -n 's/.*(\([A-Za-z0-9-]*\))$/\1/p' <<< "$info")"
    printf '%s %s\n' "$bits" "$type"
}

validate_pubkey_line() {
    local line="$1" info bits type key_type
    key_type="$(awk '{print $1}' <<< "$line")"
    case "$key_type" in
        ssh-ed25519|sk-ssh-ed25519@openssh.com|\
        ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|\
        sk-ecdsa-sha2-nistp256@openssh.com|ssh-rsa)
            ;;
        *)
            warn "不支持或无效的公钥类型： ${key_type:-<empty>}"
            warn "建议使用 Ed25519 密钥：ssh-keygen -t ed25519 -a 100"
            return 1
            ;;
    esac
    info="$(pubkey_info "$line")" || { warn "公钥未通过 ssh-keygen 校验。"; return 1; }
    bits="${info%% *}"
    type="${info##* }"
    if [[ "$key_type" == "ssh-rsa" ]] && (( bits < 3072 )); then
        warn "RSA 密钥只有 ${bits} 位；至少需要 3072 位，更推荐 Ed25519。"
        return 1
    fi
    log "公钥校验通过：${type}，${bits} 位。"
    return 0
}

collect_pubkeys() {
    local line
    if [[ -n "$PUBKEY_INPUT" ]]; then
        PUBKEYS+=("$PUBKEY_INPUT")
    fi
    if [[ -n "$PUBKEY_FILE" ]]; then
        [[ -f "$PUBKEY_FILE" ]] || die "公钥文件不存在： $PUBKEY_FILE"
        while IFS= read -r line || [[ -n "$line" ]]; do
            line="${line#"${line%%[![:space:]]*}"}"   # trim leading space
            [[ -z "$line" || "$line" == \#* ]] && continue
            PUBKEYS+=("$line")
        done < "$PUBKEY_FILE"
    fi
    [[ ${#PUBKEYS[@]} -gt 0 ]] || die "未提供公钥。请使用 --pubkey 或 --pubkey-file。切勿粘贴私钥。"
    for line in "${PUBKEYS[@]}"; do
        [[ "$line" != *"PRIVATE KEY"* ]] || die "这看起来是私钥！只能上传 .pub 公钥。"
        validate_pubkey_line "$line" || die "公钥无效；在做任何修改前已中止。"
    done
}

# ------------------------------------------------------------------- helpers

is_tty() { [[ -t 0 && -t 1 ]]; }

prompt_missing() {
    local suggested input choice
    if [[ -z "$SSH_USER" ]]; then
        is_tty || die "缺少 --user（且没有终端可供输入）。"
        while true; do
            read -r -p "请输入管理员用户名（不能是 root）: " SSH_USER
            validate_username "$SSH_USER" && break
            warn "用户名无效：只能用小写字母/数字/_/-，以字母或 _ 开头，且不能是 root。"
        done
    fi
    if [[ -z "$SSH_PORT" ]]; then
        is_tty || die "缺少 --port（且没有终端可供输入）。"
        suggested=$((20000 + RANDOM % 40000))
        while true; do
            read -r -p "请输入新的 SSH 登录端口 [${suggested}]: " input
            SSH_PORT="${input:-$suggested}"
            validate_port "$SSH_PORT" && break
            warn "端口无效：请选择 1024-65535。"
        done
    fi
    if [[ -z "$PUBKEY_INPUT" && -z "$PUBKEY_FILE" ]]; then
        is_tty || die "缺少 --pubkey/--pubkey-file（且没有终端可供输入）。"
        printf '添加公钥的方式：\n'
        printf '  1) 粘贴公钥内容（推荐）\n'
        printf '  2) 指定公钥文件路径\n'
        read -r -p "请选择 [1/2，默认 1]: " choice
        if [[ "$choice" == "2" ]]; then
            read -r -p "请输入公钥文件路径: " PUBKEY_FILE
        else
            printf '请粘贴公钥内容（例如 ~/.ssh/id_ed25519.pub 的内容，切勿粘贴私钥）:\n'
            IFS= read -r PUBKEY_INPUT
        fi
    fi

    # 向导模式下继续询问可选设置（均可直接回车跳过/选默认）。
    if [[ "$WIZARD" -eq 1 ]] && is_tty; then
        printf '\nsudo 权限方式：\n'
        printf '  1) sudo 需要密码（推荐，私钥泄露也不能直接提权）\n'
        printf '  2) sudo 免密（方便，但私钥泄露即等于 root）\n'
        printf '  3) 不给 sudo 权限\n'
        read -r -p "请选择 [1/2/3，默认 1]: " choice
        case "$choice" in
            2) SUDO_MODE="nopasswd" ;;
            3) SUDO_MODE="none" ;;
            *) SUDO_MODE="password" ;;
        esac

        if [[ -z "$ALLOW_FROM_RAW" ]]; then
            read -r -p "只允许哪些 IP/CIDR 登录？（多个用逗号分隔，直接回车=不限制；动态 IP 慎填）: " ALLOW_FROM_RAW
        fi
        if [[ -z "$EXTRA_PORTS_RAW" ]]; then
            read -r -p "防火墙还要放行哪些端口？（如 80/tcp,443/tcp，直接回车=不额外放行）: " EXTRA_PORTS_RAW
        fi
        read -r -p "是否同时安装 fail2ban 防爆破？[y/N]: " choice
        [[ "$choice" =~ ^[Yy]$ ]] && FAIL2BAN=1
    fi
}

install_package() {
    local pkg="$1"
    if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y "$pkg" \
            || { apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "$pkg"; }
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y "$pkg"
    elif command -v yum >/dev/null 2>&1; then
        yum install -y "$pkg"
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache "$pkg"
    elif command -v pacman >/dev/null 2>&1; then
        pacman -S --noconfirm "$pkg"
    elif command -v zypper >/dev/null 2>&1; then
        zypper --non-interactive install "$pkg"
    else
        return 1
    fi
}

# Record a file's original state so the sshd config can be rolled back.
record_backup() {
    local path="$1" stored
    [[ -n "$BACKUP_DIR" ]] || return 0
    stored="${BACKUP_DIR}/files/${path//\//_}"
    grep -qxF "$path" "${BACKUP_DIR}/manifest" 2>/dev/null && return 0
    printf '%s\n' "$path" >> "${BACKUP_DIR}/manifest"
    if [[ -e "$path" ]]; then
        cp -a "$path" "$stored"
    else
        : > "${stored}.absent"
    fi
}

rollback_config() {
    local path stored
    warn "正在从 ${BACKUP_DIR} 回滚 sshd 配置……"
    while IFS= read -r path; do
        stored="${BACKUP_DIR}/files/${path//\//_}"
        if [[ -e "${stored}.absent" ]]; then
            rm -f "$path"
        elif [[ -e "$stored" ]]; then
            cp -a "$stored" "$path"
        fi
    done < "${BACKUP_DIR}/manifest"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
    fi
    restart_ssh || warn "回滚后重启也失败了。请使用云控制台/救援模式；备份在 ${BACKUP_DIR}。"
}

sshd_bin() {
    if [[ -x /usr/sbin/sshd ]]; then
        printf '/usr/sbin/sshd\n'
    else
        command -v sshd || true
    fi
}

detect_ssh_units() {
    SERVICE_UNIT=""
    SOCKET_UNIT=""
    command -v systemctl >/dev/null 2>&1 || return 0
    [[ -d /run/systemd/system ]] || return 0
    local unit
    for unit in ssh.service sshd.service; do
        if systemctl cat "$unit" >/dev/null 2>&1; then
            SERVICE_UNIT="$unit"
            break
        fi
    done
    for unit in ssh.socket sshd.socket; do
        if systemctl is-active --quiet "$unit" 2>/dev/null \
            || systemctl is-enabled --quiet "$unit" 2>/dev/null; then
            SOCKET_UNIT="$unit"
            break
        fi
    done
}

restart_ssh() {
    detect_ssh_units
    if [[ -n "$SOCKET_UNIT" ]]; then
        # Socket-activated sshd (e.g. Ubuntu >= 22.10): the socket owns the
        # listening port, so restarting it is what applies the new port.
        systemctl daemon-reload
        systemctl restart "$SOCKET_UNIT"
    elif [[ -n "$SERVICE_UNIT" ]]; then
        systemctl restart "$SERVICE_UNIT"
    elif command -v service >/dev/null 2>&1; then
        service ssh restart 2>/dev/null || service sshd restart
    else
        warn "无法检测 sshd 的重启方式，请手动重启。"
        return 1
    fi
}

# ------------------------------------------------------------------ firewall

os_family() {
    local id="" like=""
    if [[ -r /etc/os-release ]]; then
        id="$(grep -E '^ID=' /etc/os-release | head -1 | cut -d= -f2 | tr -d '"')"
        like="$(grep -E '^ID_LIKE=' /etc/os-release | head -1 | cut -d= -f2 | tr -d '"')"
    fi
    case " ${id} ${like} " in
        *" debian "*|*" ubuntu "*) printf 'debian\n' ;;
        *" rhel "*|*" centos "*|*" fedora "*|*" rocky "*|*" almalinux "*) printf 'rhel\n' ;;
        *" arch "*) printf 'arch\n' ;;
        *" suse "*|*" opensuse "*) printf 'suse\n' ;;
        *" alpine "*) printf 'alpine\n' ;;
        *) printf 'unknown\n' ;;
    esac
}

# Picks ufw vs firewalld: prefer whichever is already active, then the
# distro-native one. Sets FIREWALL_BACKEND (may stay empty if neither
# is installed and the family is unknown).
detect_firewall_backend() {
    FIREWALL_BACKEND=""
    if command -v ufw >/dev/null 2>&1 \
        && ufw status 2>/dev/null | grep -qi '^Status: active'; then
        FIREWALL_BACKEND="ufw"
        return 0
    fi
    if command -v firewall-cmd >/dev/null 2>&1 \
        && [[ "$(firewall-cmd --state 2>/dev/null || true)" == "running" ]]; then
        FIREWALL_BACKEND="firewalld"
        return 0
    fi
    case "$(os_family)" in
        debian|arch|alpine) FIREWALL_BACKEND="ufw" ;;
        rhel|suse)          FIREWALL_BACKEND="firewalld" ;;
        *)
            if command -v ufw >/dev/null 2>&1; then
                FIREWALL_BACKEND="ufw"
            elif command -v firewall-cmd >/dev/null 2>&1; then
                FIREWALL_BACKEND="firewalld"
            fi
            ;;
    esac
}

# Fills DETECTED_PORTS with non-localhost listening ports other than SSH.
detect_listening_ports() {
    DETECTED_PORTS=()
    DETECTED_PROCESS=()
    command -v ss >/dev/null 2>&1 || return 0
    local proto local_addr addr port entry process_info process_name old
    while read -r proto _ _ _ local_addr _ process_info; do
        [[ "$proto" == "tcp" || "$proto" == "udp" ]] || continue
        addr="${local_addr%:*}"
        port="${local_addr##*:}"
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        # Localhost-only listeners need no firewall rule.
        case "$addr" in
            127.*|"[::1]"|"::1") continue ;;
        esac
        entry="${port}/${proto}"
        [[ -n "$SSH_PORT" && "$port" == "$SSH_PORT" ]] && continue
        # Old SSH ports are handled separately (kept temporarily).
        for old in "${OLD_SSH_PORTS[@]+"${OLD_SSH_PORTS[@]}"}"; do
            [[ "$port" == "$old" ]] && entry=""
        done
        [[ -n "$entry" ]] || continue
        if ! array_contains "$entry" "${DETECTED_PORTS[@]+"${DETECTED_PORTS[@]}"}"; then
            DETECTED_PORTS+=("$entry")
            process_name="$(sed -n 's/.*users:(("\([^"]*\)".*/\1/p' <<< "$process_info")"
            DETECTED_PROCESS["$entry"]="${process_name:-未知进程}"
        fi
    done < <(ss -H -lntup 2>/dev/null || true)
    if [[ ${#DETECTED_PORTS[@]} -gt 1 ]]; then
        local -a sorted=()
        local line
        while read -r line; do
            sorted+=("$line")
        done < <(printf '%s\n' "${DETECTED_PORTS[@]}" | sort -t/ -k1,1n -k2,2)
        DETECTED_PORTS=("${sorted[@]}")
    fi
}

# Fills OLD_SSH_PORTS from the current sshd config and this session.
detect_old_ssh_ports() {
    OLD_SSH_PORTS=()
    local port bin
    bin="$(sshd_bin)"
    if [[ -n "$bin" ]]; then
        while read -r _ port; do
            [[ "$port" =~ ^[0-9]+$ && "$port" != "$SSH_PORT" ]] || continue
            array_contains "$port" "${OLD_SSH_PORTS[@]+"${OLD_SSH_PORTS[@]}"}" \
                || OLD_SSH_PORTS+=("$port")
        done < <("$bin" -T 2>/dev/null | grep -iE '^port [0-9]+$' || true)
    fi
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        port="$(awk '{print $4}' <<< "$SSH_CONNECTION")"
        if [[ "$port" =~ ^[0-9]+$ && "$port" != "$SSH_PORT" ]]; then
            array_contains "$port" "${OLD_SSH_PORTS[@]+"${OLD_SSH_PORTS[@]}"}" \
                || OLD_SSH_PORTS+=("$port")
        fi
    fi
    # If we could not detect anything, assume the standard port may be in
    # use; keeping it allowed until the new login is tested is the safe side.
    if [[ ${#OLD_SSH_PORTS[@]} -eq 0 && "$SSH_PORT" != "22" ]]; then
        OLD_SSH_PORTS=("22")
    fi
}

# ------------------------------------------------------------------ preflight

preflight() {
    validate_username "$SSH_USER" \
        || die "用户名 '${SSH_USER}' 无效。只能用小写字母/数字/_/-，以字母或 _ 开头，且不能是 root。"
    validate_port "$SSH_PORT" \
        || die "端口 '${SSH_PORT}' 无效。请选择 1024-65535（避开常用端口）。"

    local cidr
    if [[ -n "$ALLOW_FROM_RAW" ]]; then
        local -a parts=()
        IFS=',' read -r -a parts <<< "$ALLOW_FROM_RAW"
        for cidr in "${parts[@]}"; do
            [[ -n "$cidr" ]] || continue
            validate_ip_or_cidr "$cidr" || die "--allow-from 值无效：${cidr}（应为 IP 或 CIDR）。"
            ALLOW_FROM+=("$cidr")
        done
    fi

    if [[ -n "$EXTRA_PORTS_RAW" ]]; then
        local -a raw_ports=()
        local raw normalized
        IFS=',' read -r -a raw_ports <<< "$EXTRA_PORTS_RAW"
        for raw in "${raw_ports[@]}"; do
            [[ -n "$raw" ]] || continue
            normalized="$(validate_allow_port "$raw")" \
                || die "--allow-port 值无效：${raw}（例如 80/tcp 或 53/udp）。"
            array_contains "$normalized" "${EXTRA_PORTS[@]+"${EXTRA_PORTS[@]}"}" \
                || EXTRA_PORTS+=("$normalized")
        done
    fi

    collect_pubkeys

    detect_old_ssh_ports
    if [[ "$FIREWALL" -eq 1 ]]; then
        detect_firewall_backend
        detect_listening_ports
        # Existing services must not silently become unreachable when the
        # default-deny firewall turns on.
        local -a uncovered=()
        local entry
        for entry in "${DETECTED_PORTS[@]+"${DETECTED_PORTS[@]}"}"; do
            array_contains "$entry" "${EXTRA_PORTS[@]+"${EXTRA_PORTS[@]}"}" \
                || uncovered+=("$entry")
        done
        if [[ ${#uncovered[@]} -gt 0 \
            && "$KEEP_LISTENING_PORTS" -eq 0 && "$FIREWALL_SSH_ONLY" -eq 0 ]]; then
            if [[ "$DRY_RUN" -eq 1 ]]; then
                warn "当前正在监听（需要 --keep-listening-ports 或 --allow-port 才能继续访问）： ${uncovered[*]}"
            elif is_tty; then
                local answer
                printf '检测到正在监听的服务端口：%s\n' "${uncovered[*]}"
                read -r -p "在防火墙中保留这些端口放行吗？[Y/n] " answer
                if [[ "$answer" =~ ^[Nn]$ ]]; then
                    FIREWALL_SSH_ONLY=1
                else
                    KEEP_LISTENING_PORTS=1
                fi
            else
                die "检测到监听端口（${uncovered[*]}）。请加 --keep-listening-ports 保留、--allow-port 指定放行，或 --firewall-ssh-only 只放行 SSH 后重试。"
            fi
        fi
    fi

    if [[ "$DRY_RUN" -eq 0 && "$EUID" -ne 0 ]]; then
        die "请在 VPS 上以 root 运行本脚本（sudo ./harden-ssh.sh）。"
    fi
    if [[ ! -f "$SSHD_CONFIG" ]]; then
        [[ "$DRY_RUN" -eq 1 ]] \
            && warn "本机未找到 ${SSHD_CONFIG}（dry-run 没关系；VPS 上必须有）。" \
            || die "未找到 ${SSHD_CONFIG}。是否已安装 OpenSSH 服务器？"
    fi
    if [[ -z "$(sshd_bin)" ]]; then
        [[ "$DRY_RUN" -eq 1 ]] \
            && warn "本机未找到 sshd 程序（dry-run 没关系；VPS 上必须有）。" \
            || die "未找到 sshd 程序。请先安装 openssh-server。"
    fi

    # Existing user must be a normal user, not a system account.
    if id "$SSH_USER" >/dev/null 2>&1; then
        local uid
        uid="$(id -u "$SSH_USER")"
        (( uid >= 1000 )) || die "用户 '${SSH_USER}' 已存在但属于系统账号（uid ${uid}），请换一个普通用户名。"
        log "用户 '${SSH_USER}' 已存在（uid ${uid}），将复用该用户。"
    fi

    # Is the target port free (or already used by sshd)?
    if command -v ss >/dev/null 2>&1; then
        local listeners
        listeners="$(ss -H -ltnp "sport = :${SSH_PORT}" 2>/dev/null || true)"
        if [[ -n "$listeners" ]] && ! grep -q 'sshd' <<< "$listeners"; then
            if [[ "$EUID" -eq 0 ]]; then
                die "端口 ${SSH_PORT} 已被其它进程占用：${listeners}"
            else
                warn "端口 ${SSH_PORT} 似乎已被占用，请以 root 重新检查。"
            fi
        fi
    fi

    # SELinux: sshd may only bind ports labelled ssh_port_t.
    if command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce)" == "Enforcing" ]]; then
        command -v semanage >/dev/null 2>&1 \
            || die "SELinux 为 Enforcing 模式但缺少 semanage。请先安装 policycoreutils-python-utils，否则 sshd 可能无法绑定端口 ${SSH_PORT}。"
    fi

    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        local client_ip server_port
        client_ip="$(awk '{print $1}' <<< "$SSH_CONNECTION")"
        server_port="$(awk '{print $4}' <<< "$SSH_CONNECTION")"
        log "你当前从 ${client_ip} 连接到端口 ${server_port}。当前会话不会断开；请先在第二个终端测试新登录，再关闭它。"
        if [[ ${#ALLOW_FROM[@]} -gt 0 ]]; then
            warn "请确认 ${client_ip} 在 --allow-from（${ALLOW_FROM[*]}）范围内，否则会把自己锁在外面。"
        fi
    fi

    if grep -RqsE '^[[:space:]]*Match[[:space:]]' "$SSHD_CONFIG" "$SSHD_DROPIN_DIR" 2>/dev/null; then
        warn "sshd 配置中存在 Match 块，可能覆盖这些设置。最后的实际生效配置检查会针对用户 '${SSH_USER}' 验证。"
    fi
}

firewall_plan_line() {
    if [[ "$FIREWALL" -eq 0 ]]; then
        printf '跳过（--no-firewall）\n'
        return 0
    fi
    local backend="${FIREWALL_BACKEND:-ufw/firewalld}"
    local extra=""
    if [[ "$KEEP_LISTENING_PORTS" -eq 1 && ${#DETECTED_PORTS[@]} -gt 0 ]]; then
        extra="保留监听端口： ${DETECTED_PORTS[*]}"
    fi
    if [[ ${#EXTRA_PORTS[@]} -gt 0 ]]; then
        [[ -n "$extra" ]] && extra+="; "
        extra+="额外放行： ${EXTRA_PORTS[*]}"
    fi
    [[ -n "$extra" ]] || extra="无其它入站端口"
    printf '%s，默认拒绝入站；放行 SSH 的 %s/tcp（%s）；旧 SSH 端口 %s 保留到确认新登录为止\n' \
        "$backend" "$SSH_PORT" "$extra" "${OLD_SSH_PORTS[*]:-none}"
}

print_plan() {
    local allow_users="$SSH_USER" cidr
    if [[ ${#ALLOW_FROM[@]} -gt 0 ]]; then
        allow_users=""
        for cidr in "${ALLOW_FROM[@]}"; do
            allow_users+="${SSH_USER}@${cidr} "
        done
        allow_users="${allow_users% }"
    fi
    cat <<EOF

执行计划：
  管理员用户        : ${SSH_USER}（sudo 模式：${SUDO_MODE}）
  SSH 端口          : ${SSH_PORT}
  root 登录         : PermitRootLogin ${ROOT_MODE}
  密码登录          : 已禁用（仅公钥登录）
  允许登录用户      : ${allow_users}
  公钥数量          : ${#PUBKEYS[@]} 把
  fail2ban          : $([[ "$FAIL2BAN" -eq 1 ]] && echo 是 || echo 否)
  防火墙            : $(firewall_plan_line)

EOF
}

confirm() {
    [[ "$ASSUME_YES" -eq 1 || "$DRY_RUN" -eq 1 ]] && return 0
    is_tty || die "没有终端可供确认；确认计划无误后请加 --yes 重试。"
    local answer
    read -r -p "确认执行吗？新登录测试成功前请保持当前会话打开。[y/N] " answer
    [[ "$answer" =~ ^[Yy]$ ]] || die "用户已取消。"
}

# --------------------------------------------------------------------- user

setup_user() {
    local shell="/bin/sh"
    [[ -x /bin/bash ]] && shell="/bin/bash"

    if ! id "$SSH_USER" >/dev/null 2>&1; then
        log "正在创建用户 '${SSH_USER}'……"
        useradd --create-home --shell "$shell" "$SSH_USER"
    else
        local current_shell
        current_shell="$(getent passwd "$SSH_USER" | cut -d: -f7)"
        case "$current_shell" in
            */nologin|*/false|"")
                log "用户 shell 为 '${current_shell:-无}'，改为 ${shell}。"
                usermod --shell "$shell" "$SSH_USER"
                ;;
        esac
    fi

    # Password state: SSH password auth is disabled regardless. A password is
    # only useful here as a second factor for sudo.
    local shadow_field=""
    shadow_field="$(getent shadow "$SSH_USER" 2>/dev/null | cut -d: -f2 || true)"
    case "$SUDO_MODE" in
        password)
            case "$shadow_field" in
                ""|"!"|"!!"|"*")
                    if is_tty; then
                        log "请为 '${SSH_USER}' 设置一个强密码。它仅用于服务器上的 sudo；SSH 密码登录仍然关闭。"
                        passwd "$SSH_USER" \
                            || die "密码未设置成功；在修改 sshd 前已中止。请重新运行脚本重试。"
                    else
                        die "用户 '${SSH_USER}' 没有密码且无终端可设置。请先执行 passwd ${SSH_USER}，或使用 --passwordless-sudo / --no-sudo。"
                    fi
                    ;;
            esac
            ;;
        nopasswd|none)
            case "$shadow_field" in
                ""|"!"|"!!")
                    # '*' = no password login, but the account is not "locked"
                    # in a way that could block public-key login.
                    usermod --password '*' "$SSH_USER"
                    ;;
            esac
            ;;
    esac

    [[ "$SUDO_MODE" == "none" ]] && return 0

    if ! command -v sudo >/dev/null 2>&1; then
        log "正在安装 sudo……"
        install_package sudo || die "sudo 安装失败。请手动安装，或加 --no-sudo 重试。"
    fi

    if [[ "$SUDO_MODE" == "nopasswd" ]]; then
        warn "已启用 sudo 免密：任何人偷到 SSH 私钥即可直接获得 root。"
        write_sudoers "${SSH_USER} ALL=(ALL:ALL) NOPASSWD: ALL"
        return 0
    fi

    local group=""
    if getent group sudo >/dev/null 2>&1; then
        group="sudo"
    elif getent group wheel >/dev/null 2>&1; then
        group="wheel"
    fi
    if [[ -n "$group" ]]; then
        usermod --append --groups "$group" "$SSH_USER"
        log "已将 '${SSH_USER}' 加入 '${group}' 组。"
    else
        write_sudoers "${SSH_USER} ALL=(ALL:ALL) ALL"
    fi
}

write_sudoers() {
    local line="$1" file="/etc/sudoers.d/90-${SSH_USER}" tmp
    mkdir -p /etc/sudoers.d
    tmp="$(mktemp)"
    printf '%s\n' "$line" > "$tmp"
    if command -v visudo >/dev/null 2>&1; then
        visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; die "生成的 sudoers 条目未通过校验。"; }
    fi
    install -o root -g root -m 0440 "$tmp" "$file"
    rm -f "$tmp"
    log "已写入 ${file}。"
}

install_pubkeys() {
    local home_dir primary_group ssh_dir auth_file key blob
    home_dir="$(getent passwd "$SSH_USER" | cut -d: -f6)"
    primary_group="$(id -gn "$SSH_USER")"
    [[ -n "$home_dir" && "$home_dir" != "/" ]] || die "无法确定用户 '${SSH_USER}' 的家目录。"
    ssh_dir="${home_dir}/.ssh"
    auth_file="${ssh_dir}/authorized_keys"

    install -d -o "$SSH_USER" -g "$primary_group" -m 0700 "$ssh_dir"
    if [[ -f "$auth_file" ]]; then
        cp -a "$auth_file" "${BACKUP_DIR}/authorized_keys.before"
    else
        install -o "$SSH_USER" -g "$primary_group" -m 0600 /dev/null "$auth_file"
    fi

    for key in "${PUBKEYS[@]}"; do
        blob="$(awk '{print $2}' <<< "$key")"
        if awk -v b="$blob" '$2 == b {found=1} END {exit !found}' "$auth_file"; then
            log "公钥已存在于 authorized_keys，跳过。"
        else
            printf '%s\n' "$key" >> "$auth_file"
            log "已将公钥添加到 ${auth_file}。"
        fi
    done
    chown "${SSH_USER}:${primary_group}" "$auth_file"
    chmod 0600 "$auth_file"
    chmod 0700 "$ssh_dir"
}

# ------------------------------------------------------------------- system

# Ports that must stay reachable besides SSH, per user choices.
firewall_extra_ports() {
    local entry
    for entry in "${EXTRA_PORTS[@]+"${EXTRA_PORTS[@]}"}"; do
        printf '%s\n' "$entry"
    done
    if [[ "$KEEP_LISTENING_PORTS" -eq 1 ]]; then
        for entry in "${DETECTED_PORTS[@]+"${DETECTED_PORTS[@]}"}"; do
            array_contains "$entry" "${EXTRA_PORTS[@]+"${EXTRA_PORTS[@]}"}" \
                || printf '%s\n' "$entry"
        done
    fi
}

setup_firewall_ufw() {
    if ! command -v ufw >/dev/null 2>&1; then
        log "正在安装 ufw……"
        install_package ufw || die "ufw 安装失败。请手动安装，或加 --no-firewall 自行管理 nftables/iptables。"
    fi

    # Existing rules are kept (no 'ufw reset'); we only tighten defaults
    # and add what SSH needs. Pre-existing allow rules stay in effect.
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw logging low >/dev/null 2>&1 || true

    if [[ ${#ALLOW_FROM[@]} -gt 0 ]]; then
        local cidr
        for cidr in "${ALLOW_FROM[@]}"; do
            ufw allow from "$cidr" to any port "$SSH_PORT" proto tcp \
                comment 'SSH (hardened)' >/dev/null
        done
        log "ufw：仅允许 ${ALLOW_FROM[*]} 访问 ${SSH_PORT}/tcp。"
    else
        ufw allow "${SSH_PORT}/tcp" comment 'SSH (hardened)' >/dev/null
        log "ufw：已放行 ${SSH_PORT}/tcp。"
    fi

    local entry old
    while read -r entry; do
        [[ -n "$entry" ]] || continue
        ufw allow "$entry" comment 'kept by harden-ssh' >/dev/null
        log "ufw：已放行 ${entry}。"
    done < <(firewall_extra_ports)

    for old in "${OLD_SSH_PORTS[@]+"${OLD_SSH_PORTS[@]}"}"; do
        ufw allow "${old}/tcp" comment 'SSH old port (temporary)' >/dev/null
    done
    if [[ ${#OLD_SSH_PORTS[@]} -gt 0 ]]; then
        log "ufw：旧 SSH 端口 ${OLD_SSH_PORTS[*]} 保留放行，直到确认新登录成功。"
    fi

    ufw --force enable >/dev/null
    log "ufw 已启用（默认拒绝入站、允许出站）。"
    if [[ -r /etc/default/ufw ]] && grep -qiE '^IPV6=no' /etc/default/ufw; then
        warn "ufw 的 IPv6 管理已禁用（/etc/default/ufw: IPV6=no），IPv6 流量可能未被过滤。"
    fi
}

setup_firewall_firewalld() {
    if ! command -v firewall-cmd >/dev/null 2>&1; then
        log "正在安装 firewalld……"
        install_package firewalld || die "firewalld 安装失败。请手动安装，或加 --no-firewall 自行管理 nftables/iptables。"
    fi
    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        systemctl enable --now firewalld >/dev/null 2>&1 \
            || die "firewalld 启动失败。检查：systemctl status firewalld"
    fi
    [[ "$(firewall-cmd --state 2>/dev/null || true)" == "running" ]] \
        || die "firewalld 未运行；请先启动它，或加 --no-firewall 重试。"

    local zone
    zone="$(firewall-cmd --get-default-zone)"
    # Default-deny: anything not explicitly allowed is dropped.
    firewall-cmd --permanent --zone="$zone" --set-target=DROP >/dev/null 2>&1 || true

    if [[ ${#ALLOW_FROM[@]} -gt 0 ]]; then
        local cidr family
        for cidr in "${ALLOW_FROM[@]}"; do
            family="ipv4"
            [[ "$cidr" == *:* ]] && family="ipv6"
            firewall-cmd --permanent --zone="$zone" \
                --add-rich-rule="rule family=\"${family}\" source address=\"${cidr}\" port port=\"${SSH_PORT}\" protocol=\"tcp\" accept" >/dev/null
        done
        log "firewalld：仅允许 ${ALLOW_FROM[*]} 访问 ${SSH_PORT}/tcp（zone ${zone}）。"
    else
        firewall-cmd --permanent --zone="$zone" --add-port="${SSH_PORT}/tcp" >/dev/null
        log "firewalld：已放行 ${SSH_PORT}/tcp（zone ${zone}）。"
    fi

    local entry old
    while read -r entry; do
        [[ -n "$entry" ]] || continue
        firewall-cmd --permanent --zone="$zone" --add-port="$entry" >/dev/null
        log "firewalld：已放行 ${entry}。"
    done < <(firewall_extra_ports)

    for old in "${OLD_SSH_PORTS[@]+"${OLD_SSH_PORTS[@]}"}"; do
        firewall-cmd --permanent --zone="$zone" --add-port="${old}/tcp" >/dev/null
    done
    if [[ ${#OLD_SSH_PORTS[@]} -gt 0 ]]; then
        log "firewalld：旧 SSH 端口 ${OLD_SSH_PORTS[*]} 保留放行，直到确认新登录成功。"
    fi

    firewall-cmd --reload >/dev/null
    log "firewalld 已启用（zone ${zone}，默认 DROP）。"
    warn "注意：firewalld 默认 zone 可能还放行 ssh（22）或 dhcpv6-client 等服务。已有服务已保留；检查命令：firewall-cmd --zone=${zone} --list-all"
}

setup_firewall() {
    if [[ "$FIREWALL" -eq 0 ]]; then
        warn "已跳过防火墙步骤；请确保 ${SSH_PORT}/tcp 可达且其它端口已被过滤（主机防火墙 + 云安全组）。"
        return 0
    fi
    detect_firewall_backend
    case "$FIREWALL_BACKEND" in
        ufw)       setup_firewall_ufw ;;
        firewalld) setup_firewall_firewalld ;;
        *)
            die "无法确定该发行版的防火墙后端（ufw/firewalld）。请安装其中之一，或加 --no-firewall 自行管理 nftables/iptables。"
            ;;
    esac
    warn "提醒：云安全组是另一层——也要在安全组放行 ${SSH_PORT}/tcp，测试成功后在安全组关闭旧 SSH 端口。"
}

# Remove one old SSH port from whichever firewall is active.
remove_old_ssh_port() {
    local port="$1" removed=0
    if command -v ufw >/dev/null 2>&1 \
        && ufw status 2>/dev/null | grep -qi '^Status: active'; then
        ufw --force delete allow "${port}/tcp" >/dev/null 2>&1 || true
        if [[ "$port" == "22" ]]; then
            ufw --force delete allow OpenSSH >/dev/null 2>&1 || true
        fi
        log "ufw：已删除 ${port}/tcp 的放行规则（如存在）。"
        removed=1
    fi
    if command -v firewall-cmd >/dev/null 2>&1 \
        && [[ "$(firewall-cmd --state 2>/dev/null || true)" == "running" ]]; then
        local zone
        zone="$(firewall-cmd --get-default-zone)"
        firewall-cmd --permanent --zone="$zone" --remove-port="${port}/tcp" >/dev/null 2>&1 || true
        if [[ "$port" == "22" ]]; then
            firewall-cmd --permanent --zone="$zone" --remove-service=ssh >/dev/null 2>&1 || true
        fi
        firewall-cmd --reload >/dev/null
        log "firewalld：已从 zone ${zone} 删除 ${port}/tcp 和 ssh 服务（如存在）。"
        removed=1
    fi
    [[ "$removed" -eq 1 ]] \
        || die "未找到正在运行的 ufw/firewalld，无规则可删除。请检查云安全组。"
}

# After sshd is verified on the new port, let the user test the login in a
# second terminal and only then close the old port in the firewall.
maybe_close_old_ports() {
    [[ "$FIREWALL" -eq 1 ]] || return 0
    [[ ${#OLD_SSH_PORTS[@]} -gt 0 ]] || return 0
    if is_tty; then
        local answer
        printf '\n现在打开第二个终端（保持当前会话打开）测试新登录：\n'
        printf '    ssh -p %s %s@<服务器IP>\n' "$SSH_PORT" "$SSH_USER"
        read -r -p "新登录成功了吗？按回车关闭防火墙中的旧 SSH 端口 ${OLD_SSH_PORTS[*]}，输入 s 暂时保留：" answer
        if [[ "$answer" =~ ^[SsNn]$ ]]; then
            warn "旧 SSH 端口仍在防火墙中放行。稍后关闭：sudo ./harden-ssh.sh --close-old-ssh-port"
            return 0
        fi
    else
        warn "旧 SSH 端口 ${OLD_SSH_PORTS[*]} 仍在防火墙中放行。测试新登录成功后关闭：sudo ./harden-ssh.sh --close-old-ssh-port"
        return 0
    fi
    local old
    for old in "${OLD_SSH_PORTS[@]}"; do
        remove_old_ssh_port "$old"
    done
    OLD_PORTS_CLOSED=1
    log "旧 SSH 端口已在防火墙中关闭。记得也在云安全组中关闭。"
}

label_selinux_port() {
    command -v getenforce >/dev/null 2>&1 || return 0
    [[ "$(getenforce)" == "Enforcing" ]] || return 0
    if semanage port -l 2>/dev/null | grep -E '^ssh_port_t[[:space:]]+tcp[[:space:]]' | grep -qw "$SSH_PORT"; then
        log "SELinux：端口 ${SSH_PORT} 已标记为 ssh_port_t。"
        return 0
    fi
    semanage port -a -t ssh_port_t -p tcp "$SSH_PORT" 2>/dev/null \
        || semanage port -m -t ssh_port_t -p tcp "$SSH_PORT" \
        || die "SELinux 端口 ${SSH_PORT} 标记失败。"
    log "SELinux：已将 ${SSH_PORT}/tcp 标记为 ssh_port_t。"
}

# Ensure our drop-in is read first and no other Port directive remains.
ensure_include_and_comment_ports() {
    mkdir -p "$SSHD_DROPIN_DIR"
    record_backup "$SSHD_CONFIG"
    record_backup "$SSHD_DROPIN"

    # Our drop-in must be read first: for most sshd options the FIRST value
    # obtained wins. Put the Include at the very top of sshd_config and name
    # the drop-in 00-*.conf so it also wins over e.g. cloud-init drop-ins
    # that may re-enable password authentication.
    local tmp
    tmp="$(mktemp)"
    {
        printf 'Include %s/*.conf\n' "$SSHD_DROPIN_DIR"
        grep -vE "^[[:space:]]*Include[[:space:]]+${SSHD_DROPIN_DIR}/\*\.conf[[:space:]]*$" "$SSHD_CONFIG" || true
    } > "$tmp"
    install -o root -g root -m 0644 "$tmp" "$SSHD_CONFIG"
    rm -f "$tmp"

    # 'Port' is cumulative: any other Port directive would keep the old port
    # listening too. Comment those out (backups are kept).
    local file
    for file in "$SSHD_CONFIG" "$SSHD_DROPIN_DIR"/*.conf; do
        [[ -e "$file" && "$file" != "$SSHD_DROPIN" ]] || continue
        if grep -qE '^[[:space:]]*Port[[:space:]]+[0-9]+' "$file"; then
            record_backup "$file"
            sed -i -E 's/^([[:space:]]*Port[[:space:]]+[0-9]+.*)$/# disabled by harden-ssh: \1/' "$file"
            log "已注释 ${file} 中的旧 Port 指令。"
        fi
    done
}

write_sshd_config() {
    ensure_include_and_comment_ports

    local allow_users="$SSH_USER" cidr
    if [[ ${#ALLOW_FROM[@]} -gt 0 ]]; then
        allow_users=""
        for cidr in "${ALLOW_FROM[@]}"; do
            allow_users+="${SSH_USER}@${cidr} "
        done
        allow_users="${allow_users% }"
    fi

    local tmp
    tmp="$(mktemp)"
    cat > "$tmp" <<EOF
# Managed by harden-ssh.sh - edit with care, then run: sshd -t
Port ${SSH_PORT}

# Authentication: public key only, no root, one named user.
PermitRootLogin ${ROOT_MODE}
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
PermitEmptyPasswords no
AuthorizedKeysFile .ssh/authorized_keys
AllowUsers ${allow_users}

# Brute-force / abuse resistance.
MaxAuthTries 3
LoginGraceTime 30
MaxStartups 10:30:60
MaxSessions 5
ClientAliveInterval 300
ClientAliveCountMax 2

# Reduce attack surface.
StrictModes yes
HostbasedAuthentication no
IgnoreRhosts yes
PermitUserEnvironment no
X11Forwarding no
AllowAgentForwarding $([[ "$ALLOW_AGENT_FORWARDING" -eq 1 ]] && echo yes || echo no)
AllowTcpForwarding $([[ "$ALLOW_TCP_FORWARDING" -eq 1 ]] && echo yes || echo local)
GatewayPorts no
PermitTunnel no
UseDNS no
LogLevel VERBOSE
EOF
    install -o root -g root -m 0644 "$tmp" "$SSHD_DROPIN"
    rm -f "$tmp"
    CONFIG_CHANGED=1
    log "已写入 ${SSHD_DROPIN}。"
}

configure_socket_activation() {
    detect_ssh_units
    [[ -n "$SOCKET_UNIT" ]] || return 0
    local override_dir="/etc/systemd/system/${SOCKET_UNIT}.d"
    local override="${override_dir}/override.conf"
    mkdir -p "$override_dir"
    record_backup "$override"
    local tmp
    local tmp
    tmp="$(mktemp)"
    cat > "$tmp" <<EOF
# Managed by harden-ssh.sh: socket-activated sshd listens here.
[Socket]
ListenStream=
ListenStream=${SSH_PORT}
EOF
    install -o root -g root -m 0644 "$tmp" "$override"
    rm -f "$tmp"
    CONFIG_CHANGED=1
    log "已配置 ${SOCKET_UNIT} 监听端口 ${SSH_PORT}（${override}）。"
}

validate_sshd() {
    local bin
    bin="$(sshd_bin)"
    # Debian/Ubuntu sshd needs its privilege-separation directory.
    [[ -d /run/sshd ]] || mkdir -p /run/sshd
    # Generate host keys if this is a fresh install without any.
    if ! compgen -G '/etc/ssh/ssh_host_*_key' >/dev/null; then
        ssh-keygen -A >/dev/null
    fi
    "$bin" -t -f "$SSHD_CONFIG"
}

verify_effective() {
    local bin effective
    bin="$(sshd_bin)"
    effective="$("$bin" -T -f "$SSHD_CONFIG" -C "user=${SSH_USER},host=localhost,addr=127.0.0.1" 2>/dev/null)" \
        || return 1
    local ok=1
    check() {
        local key="$1" expected="$2"
        if ! grep -qix "${key} ${expected}" <<< "$effective"; then
            warn "实际生效配置不符：期望 '${key} ${expected}'，实际： $(grep -i "^${key} " <<< "$effective" || echo '<缺失>')"
            ok=0
        fi
    }
    check port "$SSH_PORT"
    check permitrootlogin "$ROOT_MODE"
    check pubkeyauthentication yes
    check passwordauthentication no
    check kbdinteractiveauthentication no
    check authenticationmethods publickey
    if ! grep -qiE "^allowusers .*\\b${SSH_USER}\\b" <<< "$effective"; then
        warn "实际生效配置不符：AllowUsers 不包含 ${SSH_USER}。"
        ok=0
    fi
    [[ "$ok" -eq 1 ]]
}

verify_listening() {
    command -v ss >/dev/null 2>&1 || return 0
    if [[ -z "$(ss -H -ltn "sport = :${SSH_PORT}" 2>/dev/null)" ]]; then
        warn "重启后端口 ${SSH_PORT} 无进程监听。"
        return 1
    fi
    log "sshd 正在监听端口 ${SSH_PORT}。"
    if [[ "$SSH_PORT" != "22" ]] \
        && ss -H -ltnp "sport = :22" 2>/dev/null | grep -q 'sshd'; then
        warn "仍有 sshd 在监听 22 端口。请检查是否有第二个 sshd 实例，或 ssh.service 与 ssh.socket 同时启用；新登录成功后在安全组关闭 22。"
    fi
    return 0
}

setup_fail2ban() {
    [[ "$FAIL2BAN" -eq 1 ]] || return 0
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        log "正在安装 fail2ban……"
        if ! install_package fail2ban; then
            warn "fail2ban 安装失败（RHEL 系可能需要 EPEL）。不影响 SSH 加固本身。"
            return 0
        fi
    fi
    mkdir -p /etc/fail2ban/jail.d
    local jail="/etc/fail2ban/jail.d/sshd-hardening.local" tmp
    local tmp
    tmp="$(mktemp)"
    cat > "$tmp" <<EOF
# Managed by harden-ssh.sh
[sshd]
enabled = true
port = ${SSH_PORT}
maxretry = 3
findtime = 10m
bantime = 1h
EOF
    install -o root -g root -m 0644 "$tmp" "$jail"
    rm -f "$tmp"
    if fail2ban-client -t >/dev/null 2>&1; then
        if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
            systemctl enable fail2ban >/dev/null 2>&1 || true
            systemctl restart fail2ban || warn "fail2ban 重启失败；检查：systemctl status fail2ban"
        else
            service fail2ban restart || warn "fail2ban 重启失败。"
        fi
        log "fail2ban 已配置 sshd 端口 ${SSH_PORT}（10 分钟失败 3 次封禁 1 小时）。"
    else
        warn "fail2ban 配置测试失败；已保留 ${jail} 供检查。运行：fail2ban-client -t"
    fi
}

# ---------------------------------------------------------- 中文交互菜单

init_backup_dir() {
    BACKUP_DIR="/root/.ssh-hardening-backups/$(date +%Y%m%d-%H%M%S)"
    mkdir -p "${BACKUP_DIR}/files"
    chmod 0700 "/root/.ssh-hardening-backups" "$BACKUP_DIR"
    : > "${BACKUP_DIR}/manifest"
    log "备份保存在 ${BACKUP_DIR}。"
}

require_root() {
    [[ "$EUID" -eq 0 ]] || die "此操作需要 root 权限，请用 sudo 运行：sudo ./harden-ssh.sh"
}

# 当前 sshd 实际监听的第一个端口（检测不到时输出空）。
current_ssh_port() {
    local bin
    bin="$(sshd_bin)"
    [[ -n "$bin" ]] || return 0
    "$bin" -T 2>/dev/null | awk 'tolower($1)=="port" {print $2; exit}'
}

menu_show_status() {
    printf '\n========== 当前 SSH 状态 ==========\n'
    local bin effective key value
    bin="$(sshd_bin)"
    if [[ -z "$bin" || ! -f "$SSHD_CONFIG" ]]; then
        warn "未检测到 OpenSSH 服务器（sshd 或 ${SSHD_CONFIG} 不存在）。"
    else
        effective="$("$bin" -T 2>/dev/null || true)"
        if [[ -z "$effective" ]]; then
            warn "无法读取 sshd 实际生效配置（可能需要 root 权限，或配置有误）。"
        else
            for key in port permitrootlogin pubkeyauthentication \
                       passwordauthentication kbdinteractiveauthentication \
                       authenticationmethods allowusers maxauthtries; do
                value="$(awk -v k="$key" 'tolower($1)==k {sub(/^[^ ]+ /,""); print; exit}' <<< "$effective")"
                printf '  %-28s %s\n' "$key" "${value:-（未设置）}"
            done
        fi
    fi
    if [[ -f "$SSHD_DROPIN" ]]; then
        printf '  加固配置文件：%s（存在）\n' "$SSHD_DROPIN"
    else
        printf '  加固配置文件：不存在（尚未运行一键加固）\n'
    fi
    if command -v ufw >/dev/null 2>&1 \
        && ufw status 2>/dev/null | grep -qi '^Status: active'; then
        printf '  防火墙：ufw（已启用）\n'
    elif command -v firewall-cmd >/dev/null 2>&1 \
        && [[ "$(firewall-cmd --state 2>/dev/null || true)" == "running" ]]; then
        printf '  防火墙：firewalld（运行中，默认 zone：%s）\n' \
            "$(firewall-cmd --get-default-zone 2>/dev/null || echo 未知)"
    elif command -v ufw >/dev/null 2>&1 || command -v firewall-cmd >/dev/null 2>&1; then
        printf '  防火墙：已安装但未启用\n'
    else
        printf '  防火墙：未安装 ufw/firewalld\n'
    fi
    if command -v ss >/dev/null 2>&1; then
        printf '  sshd 监听情况：\n'
        ss -H -ltnp 2>/dev/null | grep -E 'sshd' | sed 's/^/    /' \
            || printf '    （未检测到 sshd 监听，或需要 root 权限查看）\n'
    fi
    printf '==================================\n'
}

menu_add_user() {
    require_root
    printf '\n--- 添加管理员用户 ---\n'
    while true; do
        read -r -p "请输入用户名（不能是 root）: " SSH_USER
        validate_username "$SSH_USER" && break
        warn "用户名无效：只能用小写字母/数字/_/-，以字母或 _ 开头，且不能是 root。"
    done
    if id "$SSH_USER" >/dev/null 2>&1; then
        local uid
        uid="$(id -u "$SSH_USER")"
        (( uid >= 1000 )) || die "用户 '${SSH_USER}' 是系统账号（uid ${uid}），请换一个用户名。"
        log "用户 '${SSH_USER}' 已存在，将复用并确认 sudo 权限。"
    fi
    local choice
    printf 'sudo 权限方式：\n'
    printf '  1) sudo 需要密码（推荐）\n'
    printf '  2) sudo 免密（私钥泄露即等于 root）\n'
    printf '  3) 不给 sudo 权限\n'
    read -r -p "请选择 [1/2/3，默认 1]: " choice
    case "$choice" in
        2) SUDO_MODE="nopasswd" ;;
        3) SUDO_MODE="none" ;;
        *) SUDO_MODE="password" ;;
    esac
    setup_user
    log "用户 '${SSH_USER}' 已就绪。下一步可在菜单中为该用户添加公钥。"
}

menu_add_pubkey() {
    require_root
    printf '\n--- 添加公钥 ---\n'
    while true; do
        read -r -p "请输入要添加公钥的用户名: " SSH_USER
        validate_username "$SSH_USER" && break
        warn "用户名无效：只能用小写字母/数字/_/-，以字母或 _ 开头，且不能是 root。"
    done
    if ! id "$SSH_USER" >/dev/null 2>&1; then
        local answer
        read -r -p "用户 '${SSH_USER}' 不存在，是否创建该用户？[Y/n]: " answer
        [[ "$answer" =~ ^[Nn]$ ]] && die "已取消。"
        SUDO_MODE="password"
        setup_user
    fi
    local choice
    printf '添加公钥的方式：\n'
    printf '  1) 粘贴公钥内容（推荐）\n'
    printf '  2) 指定公钥文件路径\n'
    read -r -p "请选择 [1/2，默认 1]: " choice
    if [[ "$choice" == "2" ]]; then
        read -r -p "请输入公钥文件路径: " PUBKEY_FILE
    else
        printf '请粘贴公钥内容（例如 ~/.ssh/id_ed25519.pub 的内容，切勿粘贴私钥）:\n'
        IFS= read -r PUBKEY_INPUT
    fi
    collect_pubkeys
    init_backup_dir
    install_pubkeys
    local port
    port="$(current_ssh_port)"
    log "公钥添加完成。测试登录：ssh -p ${port:-22} ${SSH_USER}@<服务器IP>"
}

menu_change_port() {
    require_root
    printf '\n--- 修改 SSH 登录端口 ---\n'
    local current suggested input answer
    current="$(current_ssh_port)"
    [[ -n "$current" ]] && printf '当前 SSH 端口：%s\n' "$current"
    suggested=$((20000 + RANDOM % 40000))
    while true; do
        read -r -p "请输入新的 SSH 端口 [${suggested}]: " input
        SSH_PORT="${input:-$suggested}"
        validate_port "$SSH_PORT" || { warn "端口无效：请选择 1024-65535。"; continue; }
        [[ "$SSH_PORT" != "$current" ]] || { warn "新端口与当前端口相同。"; continue; }
        break
    done
    if command -v ss >/dev/null 2>&1; then
        local listeners
        listeners="$(ss -H -ltnp "sport = :${SSH_PORT}" 2>/dev/null || true)"
        if [[ -n "$listeners" ]] && ! grep -q 'sshd' <<< "$listeners"; then
            die "端口 ${SSH_PORT} 已被其它进程占用：${listeners}"
        fi
    fi
    read -r -p "是否同步配置防火墙（放行新端口，确认新登录后再关旧端口）？[Y/n]: " answer
    [[ "$answer" =~ ^[Nn]$ ]] && FIREWALL=0
    read -r -p "确认将 SSH 端口改为 ${SSH_PORT}？保持当前会话打开，测试成功前不要关闭。[y/N]: " answer
    [[ "$answer" =~ ^[Yy]$ ]] || die "已取消。"

    detect_old_ssh_ports
    init_backup_dir
    setup_firewall
    label_selinux_port
    ensure_include_and_comment_ports
    if [[ -f "$SSHD_DROPIN" ]] && grep -qE '^[[:space:]]*Port[[:space:]]+[0-9]+' "$SSHD_DROPIN"; then
        sed -i -E "s/^[[:space:]]*Port[[:space:]]+[0-9]+.*/Port ${SSH_PORT}/" "$SSHD_DROPIN"
    elif [[ -f "$SSHD_DROPIN" ]]; then
        printf '\nPort %s\n' "$SSH_PORT" >> "$SSHD_DROPIN"
    else
        warn "尚未运行一键加固，本次仅修改端口，不改变认证方式。建议之后运行菜单 1 完成完整加固。"
        printf '# 由 harden-ssh.sh 菜单写入：仅修改端口\nPort %s\n' "$SSH_PORT" > "$SSHD_DROPIN"
        chmod 0644 "$SSHD_DROPIN"
    fi
    CONFIG_CHANGED=1
    configure_socket_activation
    if ! validate_sshd; then
        rollback_config
        die "sshd 配置校验失败，已恢复原配置。"
    fi
    if ! restart_ssh; then
        rollback_config
        die "sshd 重启失败，已恢复原配置。检查：journalctl -u ssh -u sshd --no-pager -n 50"
    fi
    if [[ "$(current_ssh_port)" != "$SSH_PORT" ]] || ! verify_listening; then
        rollback_config
        die "sshd 未在新端口 ${SSH_PORT} 监听，已恢复原配置。"
    fi
    log "SSH 端口已改为 ${SSH_PORT}。"
    # 从已有加固配置中取 AllowUsers 的第一个用户，用于测试命令提示。
    if [[ -f "$SSHD_DROPIN" ]]; then
        SSH_USER="$(awk 'tolower($1)=="allowusers" {print $2; exit}' "$SSHD_DROPIN" | cut -d@ -f1)"
    fi
    [[ -n "$SSH_USER" ]] || SSH_USER="<用户名>"
    maybe_close_old_ports
    warn "记得在云安全组放行 ${SSH_PORT}/tcp，并在测试成功后关闭旧端口。"
}

menu_configure_firewall() {
    require_root
    printf '\n--- 配置防火墙 ---\n'
    local current input answer
    current="$(current_ssh_port)"
    read -r -p "SSH 端口 [${current:-22}]: " input
    SSH_PORT="${input:-${current:-22}}"
    [[ "$SSH_PORT" =~ ^[0-9]+$ ]] && (( SSH_PORT >= 1 && SSH_PORT <= 65535 )) \
        || die "端口无效：${SSH_PORT}"
    OLD_SSH_PORTS=()
    detect_listening_ports
    if [[ ${#DETECTED_PORTS[@]} -gt 0 ]]; then
        printf '检测到正在监听的其它服务端口：\n'
        local detected_entry
        for detected_entry in "${DETECTED_PORTS[@]}"; do
            printf '    %-16s %s\n' "$detected_entry" "${DETECTED_PROCESS[$detected_entry]:-未知进程}"
        done
        read -r -p "保留这些端口放行吗？[Y/n]: " answer
        [[ "$answer" =~ ^[Nn]$ ]] || KEEP_LISTENING_PORTS=1
    fi
    read -r -p "还要额外放行哪些端口？（如 80/tcp,443/tcp，直接回车=无）: " EXTRA_PORTS_RAW
    if [[ -n "$EXTRA_PORTS_RAW" ]]; then
        local -a raw_ports=()
        local raw normalized
        IFS=',' read -r -a raw_ports <<< "$EXTRA_PORTS_RAW"
        for raw in "${raw_ports[@]}"; do
            [[ -n "$raw" ]] || continue
            normalized="$(validate_allow_port "$raw")" \
                || die "端口格式无效：${raw}（例如 80/tcp 或 53/udp）。"
            array_contains "$normalized" "${EXTRA_PORTS[@]+"${EXTRA_PORTS[@]}"}" \
                || EXTRA_PORTS+=("$normalized")
        done
    fi
    printf '将启用防火墙：默认拒绝入站、允许出站，放行 SSH 端口 %s' "$SSH_PORT"
    [[ "$KEEP_LISTENING_PORTS" -eq 1 && ${#DETECTED_PORTS[@]} -gt 0 ]] \
        && printf '，保留 %s' "${DETECTED_PORTS[*]}"
    [[ ${#EXTRA_PORTS[@]} -gt 0 ]] && printf '，额外放行 %s' "${EXTRA_PORTS[*]}"
    printf '。\n'
    read -r -p "确认执行？[y/N]: " answer
    [[ "$answer" =~ ^[Yy]$ ]] || die "已取消。"
    FIREWALL=1
    setup_firewall
    log "防火墙配置完成。检查规则：ufw status numbered 或 firewall-cmd --list-all"
}

menu_close_old_port() {
    require_root
    printf '\n--- 关闭旧 SSH 端口（防火墙）---\n'
    local input answer
    read -r -p "要关闭的旧 SSH 端口 [22]: " input
    OLD_PORT_TO_CLOSE="${input:-22}"
    [[ "$OLD_PORT_TO_CLOSE" =~ ^[0-9]+$ ]] \
        && (( OLD_PORT_TO_CLOSE >= 1 && OLD_PORT_TO_CLOSE <= 65535 )) \
        || die "端口无效：${OLD_PORT_TO_CLOSE}"
    read -r -p "确认已能用新端口登录，并关闭防火墙中的 ${OLD_PORT_TO_CLOSE}/tcp？[y/N]: " answer
    [[ "$answer" =~ ^[Yy]$ ]] || die "已取消。"
    remove_old_ssh_port "$OLD_PORT_TO_CLOSE"
    log "完成。如云安全组中也放行了端口 ${OLD_PORT_TO_CLOSE}，请一并关闭。"
}

menu_detect_and_allow_ports() {
    require_root
    printf '\n--- 检测已用端口并一键放行 ---\n'
    command -v ss >/dev/null 2>&1 \
        || die "未找到 ss 命令（iproute2），无法检测监听端口。"
    # 这里要检测全部已用端口，包括 SSH 本身。
    SSH_PORT=""
    OLD_SSH_PORTS=()
    detect_listening_ports
    if [[ ${#DETECTED_PORTS[@]} -eq 0 ]]; then
        warn "未检测到对外监听的端口（仅本机 127.0.0.1 监听的服务不需要放行）。"
        return 0
    fi
    printf '检测到以下对外监听端口：\n'
    local i entry
    for i in "${!DETECTED_PORTS[@]}"; do
        entry="${DETECTED_PORTS[$i]}"
        printf '  %2d) %-16s %s\n' "$((i + 1))" "$entry" "${DETECTED_PROCESS[$entry]:-未知进程}"
    done
    printf '说明：端口跳跃的端口段（如 Hysteria2 的 UDP 端口段）不会出现在这里，\n'
    printf '      因为服务实际只监听其中一个端口；端口段请用 ufw/firewalld 命令手动放行。\n'

    local selection
    printf '\n直接回车 = 一键全部放行；输入序号（逗号分隔）= 只放行所选；输入 0 = 取消。\n'
    read -r -p "请选择: " selection
    [[ "$selection" == "0" ]] && die "已取消。"

    local -a selected=()
    if [[ -z "$selection" ]]; then
        selected=("${DETECTED_PORTS[@]}")
    else
        local -a numbers=()
        local n
        IFS=',' read -r -a numbers <<< "$selection"
        for n in "${numbers[@]}"; do
            n="${n//[[:space:]]/}"
            [[ "$n" =~ ^[0-9]+$ ]] && (( n >= 1 && n <= ${#DETECTED_PORTS[@]} )) \
                || die "序号无效：${n}"
            entry="${DETECTED_PORTS[$((n - 1))]}"
            array_contains "$entry" "${selected[@]+"${selected[@]}"}" \
                || selected+=("$entry")
        done
    fi
    [[ ${#selected[@]} -gt 0 ]] || die "未选择任何端口。"
    printf '将放行：%s\n' "${selected[*]}"

    # 防火墙已启用：只添加规则，不改变现有默认策略。
    if command -v ufw >/dev/null 2>&1 \
        && ufw status 2>/dev/null | grep -qi '^Status: active'; then
        for entry in "${selected[@]}"; do
            ufw allow "$entry" comment 'detected by harden-ssh' >/dev/null
            log "ufw：已放行 ${entry}（${DETECTED_PROCESS[$entry]:-未知进程}）。"
        done
        log "完成。检查规则：ufw status numbered"
        return 0
    fi
    if command -v firewall-cmd >/dev/null 2>&1 \
        && [[ "$(firewall-cmd --state 2>/dev/null || true)" == "running" ]]; then
        local zone
        zone="$(firewall-cmd --get-default-zone)"
        for entry in "${selected[@]}"; do
            firewall-cmd --permanent --zone="$zone" --add-port="$entry" >/dev/null
            log "firewalld：已放行 ${entry}（${DETECTED_PROCESS[$entry]:-未知进程}）。"
        done
        firewall-cmd --reload >/dev/null
        log "完成。检查规则：firewall-cmd --list-all"
        return 0
    fi

    # 防火墙未启用：询问是否同时启用（默认拒绝其它入站）。
    local answer
    printf '当前防火墙未启用。\n'
    printf '  1) 启用防火墙并放行所选端口（默认拒绝其它入站，推荐）\n'
    printf '  2) 仅添加放行规则，暂不启用防火墙\n'
    printf '  0) 取消\n'
    read -r -p "请选择 [1/2/0，默认 1]: " answer
    case "$answer" in
        0) die "已取消。" ;;
        2)
            detect_firewall_backend
            if [[ "$FIREWALL_BACKEND" == "ufw" ]]; then
                command -v ufw >/dev/null 2>&1 || install_package ufw \
                    || die "ufw 安装失败。"
                for entry in "${selected[@]}"; do
                    ufw allow "$entry" comment 'detected by harden-ssh' >/dev/null
                    log "ufw：已添加放行规则 ${entry}（防火墙启用后生效）。"
                done
            elif [[ "$FIREWALL_BACKEND" == "firewalld" ]] \
                && command -v firewall-offline-cmd >/dev/null 2>&1; then
                for entry in "${selected[@]}"; do
                    firewall-offline-cmd --add-port="$entry" >/dev/null
                    log "firewalld：已添加放行规则 ${entry}（防火墙启用后生效）。"
                done
            else
                die "当前后端不支持离线添加规则，请选择启用防火墙。"
            fi
            ;;
        *)
            # 启用防火墙：SSH 端口单独放行，其余所选端口一并放行。
            SSH_PORT="$(current_ssh_port)"
            [[ -n "$SSH_PORT" ]] || SSH_PORT="22"
            EXTRA_PORTS=()
            for entry in "${selected[@]}"; do
                [[ "$entry" == "${SSH_PORT}/tcp" ]] && continue
                EXTRA_PORTS+=("$entry")
            done
            OLD_SSH_PORTS=()
            FIREWALL=1
            setup_firewall
            log "防火墙已启用，所选端口已放行。记得在云安全组同步放行。"
            ;;
    esac
}

menu_fail2ban() {
    require_root
    printf '\n--- fail2ban 管理 ---\n'
    printf '  1) 查看状态\n'
    printf '  2) 关闭并禁用（先停用，确认能登录后再开启）\n'
    printf '  3) 开启并设为开机自启\n'
    printf '  4) 解封 IP\n'
    printf '  0) 返回\n'
    local choice
    read -r -p "请选择 [0-4]: " choice
    case "$choice" in
        1)
            if ! command -v fail2ban-client >/dev/null 2>&1; then
                warn "fail2ban 未安装。"
                return 0
            fi
            if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
                systemctl status fail2ban --no-pager -n 5 || true
            fi
            fail2ban-client status sshd 2>/dev/null \
                || warn "fail2ban 未运行，或 sshd jail 未启用。"
            if [[ -f /etc/fail2ban/jail.d/sshd-hardening.local ]]; then
                printf '当前 jail 配置（/etc/fail2ban/jail.d/sshd-hardening.local）：\n'
                sed 's/^/    /' /etc/fail2ban/jail.d/sshd-hardening.local
            fi
            ;;
        2)
            if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
                systemctl disable --now fail2ban
            else
                service fail2ban stop || true
            fi
            log "fail2ban 已关闭并禁用开机自启，已有的封禁规则随之移除。"
            log "现在在新终端测试登录：ssh -p $(current_ssh_port || echo 22) <用户名>@<服务器IP>"
            log "确认能登录后，回到菜单选择开启 fail2ban。"
            ;;
        3)
            SSH_PORT="$(current_ssh_port)"
            [[ -n "$SSH_PORT" ]] || SSH_PORT="22"
            FAIL2BAN=1
            setup_fail2ban
            if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
                systemctl enable --now fail2ban >/dev/null 2>&1 || true
            fi
            fail2ban-client status sshd 2>/dev/null \
                || warn "fail2ban 已尝试开启，但 sshd jail 状态读取失败，请检查：systemctl status fail2ban"
            log "fail2ban 已开启（监控 SSH 端口 ${SSH_PORT}）并设为开机自启。"
            ;;
        4)
            local ip
            read -r -p "请输入要解封的 IP: " ip
            if [[ "$ip" == */* ]] || ! validate_ip_or_cidr "$ip"; then
                die "IP 格式无效：${ip}"
            fi
            if fail2ban-client ping >/dev/null 2>&1; then
                fail2ban-client set sshd unbanip "$ip" \
                    && log "已解封 ${ip}。" \
                    || warn "解封失败，该 IP 可能未被封禁。"
            else
                warn "fail2ban 未运行，封禁规则不生效，无需解封。"
            fi
            ;;
        0)
            return 0
            ;;
        *)
            warn "无效选择，请输入 0-4。"
            ;;
    esac
}

menu_firewall_switch() {
    require_root
    printf '\n--- 防火墙开关 ---\n'
    printf '  1) 查看防火墙状态\n'
    printf '  2) 关闭所有防火墙，放行所有端口（临时排障用）\n'
    printf '  3) 重新开启防火墙（恢复之前的规则）\n'
    printf '  0) 返回\n'
    local choice
    read -r -p "请选择 [0-3]: " choice
    case "$choice" in
        1)
            if command -v ufw >/dev/null 2>&1; then
                printf 'ufw 状态：\n'
                ufw status verbose 2>/dev/null | sed 's/^/    /' || true
            else
                printf 'ufw：未安装\n'
            fi
            if command -v firewall-cmd >/dev/null 2>&1; then
                printf 'firewalld 状态：%s\n' \
                    "$(firewall-cmd --state 2>/dev/null || echo 未运行)"
            else
                printf 'firewalld：未安装\n'
            fi
            warn "云安全组是独立的一层，脚本无法查看或修改，请在云厂商控制台确认。"
            ;;
        2)
            local answer
            warn "关闭防火墙后所有端口都会暴露在公网，包括 SSH 和其它服务。"
            warn "仅建议临时排障使用，确认能登录后请立即重新开启。"
            read -r -p "确认关闭所有防火墙、放行所有端口？[y/N]: " answer
            [[ "$answer" =~ ^[Yy]$ ]] || die "已取消。"
            if command -v ufw >/dev/null 2>&1; then
                ufw disable >/dev/null 2>&1 || true
                log "ufw 已关闭（规则保留，重新开启时恢复）。"
            fi
            if command -v firewall-cmd >/dev/null 2>&1; then
                if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
                    systemctl disable --now firewalld >/dev/null 2>&1 || true
                else
                    service firewalld stop >/dev/null 2>&1 || true
                fi
                log "firewalld 已关闭并禁用开机自启（永久规则保留）。"
            fi
            if ! command -v ufw >/dev/null 2>&1 \
                && ! command -v firewall-cmd >/dev/null 2>&1; then
                warn "未检测到 ufw/firewalld，主机防火墙本来就没有启用。"
            fi
            warn "注意：手动添加的 iptables/nftables 规则和 Docker 的规则不会被清除；云安全组也不会被修改，如仍连不上请检查安全组。"
            log "现在所有主机端口均已放行。请在新终端测试登录，确认无误后回到菜单重新开启防火墙。"
            ;;
        3)
            local port
            port="$(current_ssh_port)"
            [[ -n "$port" ]] || port="22"
            detect_firewall_backend
            case "$FIREWALL_BACKEND" in
                ufw)
                    command -v ufw >/dev/null 2>&1 || die "ufw 未安装，请先用菜单 5 配置防火墙。"
                    # 开启前先确保 SSH 端口放行，避免把自己锁在外面。
                    ufw allow "${port}/tcp" comment 'SSH (hardened)' >/dev/null
                    ufw --force enable >/dev/null
                    log "ufw 已重新开启，之前的规则已恢复，SSH 端口 ${port}/tcp 已放行。"
                    ufw status numbered 2>/dev/null | sed 's/^/    /' || true
                    ;;
                firewalld)
                    command -v firewall-cmd >/dev/null 2>&1 || die "firewalld 未安装，请先用菜单 5 配置防火墙。"
                    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
                        systemctl enable --now firewalld >/dev/null 2>&1 \
                            || die "firewalld 启动失败。检查：systemctl status firewalld"
                    else
                        service firewalld start || die "firewalld 启动失败。"
                    fi
                    local zone
                    zone="$(firewall-cmd --get-default-zone)"
                    firewall-cmd --permanent --zone="$zone" --add-port="${port}/tcp" >/dev/null
                    firewall-cmd --reload >/dev/null
                    log "firewalld 已重新开启并设为开机自启，之前的永久规则已恢复，SSH 端口 ${port}/tcp 已放行。"
                    ;;
                *)
                    die "未检测到 ufw/firewalld，请先用菜单 5 配置防火墙。"
                    ;;
            esac
            warn "记得把云安全组也恢复为只放行需要的端口。"
            ;;
        0)
            return 0
            ;;
        *)
            warn "无效选择，请输入 0-3。"
            ;;
    esac
}

menu_update_script() {
    printf '\n--- 更新脚本 ---\n'
    local url="https://raw.githubusercontent.com/zivonan/ssh-hardening/main/harden-ssh.sh"
    local self tmp answer
    self="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
    [[ -w "$self" ]] || die "当前脚本文件不可写（${self}），请用 sudo 运行后再更新，或重新运行安装命令。"
    read -r -p "从 GitHub 下载最新版并覆盖 ${self}？[y/N]: " answer
    [[ "$answer" =~ ^[Yy]$ ]] || die "已取消。"
    tmp="$(mktemp)"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$tmp" || { rm -f "$tmp"; die "下载失败：${url}"; }
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$tmp" "$url" || { rm -f "$tmp"; die "下载失败：${url}"; }
    else
        rm -f "$tmp"
        die "未找到 curl 或 wget，请先安装其中之一。"
    fi
    if ! bash -n "$tmp" || ! grep -q 'VPS SSH 加固工具' "$tmp"; then
        rm -f "$tmp"
        die "下载内容校验失败，未覆盖当前脚本。"
    fi
    install -m 0755 "$tmp" "$self"
    rm -f "$tmp"
    log "更新完成。请退出菜单后重新运行脚本使用新版。"
}

# 在子 shell 中运行菜单动作，失败不退出菜单。
run_menu_action() {
    ( "$@" ) || warn "操作未完成，已返回菜单（当前 SSH 会话不受影响）。"
    printf '\n按回车返回菜单……'
    read -r _ || true
}

interactive_menu() {
    local choice
    while true; do
        printf '\n========================================\n'
        printf '        VPS SSH 加固工具\n'
        printf '========================================\n'
        printf '  1) 一键加固（推荐）：添加用户 + 改端口 + 公钥 + 防火墙\n'
        printf '  2) 添加管理员用户\n'
        printf '  3) 修改 SSH 登录端口\n'
        printf '  4) 添加公钥\n'
        printf '  5) 配置防火墙\n'
        printf '  6) 查看当前 SSH 状态\n'
        printf '  7) 关闭旧 SSH 端口（防火墙）\n'
        printf '  8) 更新脚本到最新版\n'
        printf '  9) 检测已用端口并一键放行\n'
        printf ' 10) fail2ban 管理（关闭/开启/解封 IP）\n'
        printf ' 11) 防火墙开关（关闭放行所有端口 / 重新开启）\n'
        printf '  0) 退出\n'
        printf '========================================\n'
        if [[ "$EUID" -ne 0 ]]; then
            warn "当前不是 root：除查看状态外，其它操作需要用 sudo 运行。"
        fi
        read -r -p "请选择 [0-11]: " choice || return 0
        case "$choice" in
            1) WIZARD=1; run_menu_action run_full ;;
            2) run_menu_action menu_add_user ;;
            3) run_menu_action menu_change_port ;;
            4) run_menu_action menu_add_pubkey ;;
            5) run_menu_action menu_configure_firewall ;;
            6) run_menu_action menu_show_status ;;
            7) run_menu_action menu_close_old_port ;;
            8) run_menu_action menu_update_script ;;
            9) run_menu_action menu_detect_and_allow_ports ;;
            10) run_menu_action menu_fail2ban ;;
            11) run_menu_action menu_firewall_switch ;;
            0) printf '再见。\n'; return 0 ;;
            *) warn "无效选择，请输入 0-11。" ;;
        esac
        # 每个动作使用独立的全局状态，避免相互影响。
        SSH_USER=""; SSH_PORT=""; PUBKEY_INPUT=""; PUBKEY_FILE=""
        ALLOW_FROM_RAW=""; EXTRA_PORTS_RAW=""; WIZARD=0
        PUBKEYS=(); ALLOW_FROM=(); EXTRA_PORTS=(); DETECTED_PORTS=(); DETECTED_PROCESS=()
        OLD_SSH_PORTS=(); KEEP_LISTENING_PORTS=0; FIREWALL=1
        SUDO_MODE="password"; FAIL2BAN=0; BACKUP_DIR=""
    done
}

# ---------------------------------------------------------------------- main

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --user)            SSH_USER="${2:?--user needs a value}"; shift 2 ;;
            --port)            SSH_PORT="${2:?--port needs a value}"; shift 2 ;;
            --pubkey)          PUBKEY_INPUT="${2:?--pubkey needs a value}"; shift 2 ;;
            --pubkey-file)     PUBKEY_FILE="${2:?--pubkey-file needs a value}"; shift 2 ;;
            --allow-from)
                [[ -n "$ALLOW_FROM_RAW" ]] && ALLOW_FROM_RAW+=","
                ALLOW_FROM_RAW+="${2:?--allow-from needs a value}"; shift 2 ;;
            --passwordless-sudo) SUDO_MODE="nopasswd"; shift ;;
            --no-sudo)           SUDO_MODE="none"; shift ;;
            --allow-root-key)    ROOT_MODE="prohibit-password"; shift ;;
            --fail2ban)          FAIL2BAN=1; shift ;;
            --allow-agent-forwarding) ALLOW_AGENT_FORWARDING=1; shift ;;
            --allow-tcp-forwarding)   ALLOW_TCP_FORWARDING=1; shift ;;
            --firewall)          FIREWALL=1; shift ;;
            --no-firewall|--skip-firewall) FIREWALL=0; shift ;;
            --allow-port)
                [[ -n "$EXTRA_PORTS_RAW" ]] && EXTRA_PORTS_RAW+=","
                EXTRA_PORTS_RAW+="${2:?--allow-port needs a value}"; shift 2 ;;
            --keep-listening-ports) KEEP_LISTENING_PORTS=1; shift ;;
            --firewall-ssh-only)    FIREWALL_SSH_ONLY=1; shift ;;
            --close-old-ssh-port)   CLOSE_OLD_SSH_PORT=1; shift ;;
            --old-port)             OLD_PORT_TO_CLOSE="${2:?--old-port needs a value}"; shift 2 ;;
            --menu)              MENU=1; shift ;;
            --dry-run|--check-only) DRY_RUN=1; shift ;;
            --yes|-y)            ASSUME_YES=1; shift ;;
            -h|--help)           usage; exit 0 ;;
            *)                   die "未知选项：$1（见 --help）" ;;
        esac
    done
}

run_full() {
    if [[ "$CLOSE_OLD_SSH_PORT" -eq 1 ]]; then
        [[ "$EUID" -eq 0 ]] || die "请以 root 运行 --close-old-ssh-port（sudo）。"
        [[ "$OLD_PORT_TO_CLOSE" =~ ^[0-9]+$ ]] \
            && (( OLD_PORT_TO_CLOSE >= 1 && OLD_PORT_TO_CLOSE <= 65535 )) \
            || die "--old-port 值无效：${OLD_PORT_TO_CLOSE}"
        remove_old_ssh_port "$OLD_PORT_TO_CLOSE"
        log "完成。如云安全组中也放行了端口 ${OLD_PORT_TO_CLOSE}，请一并关闭。"
        return 0
    fi
    prompt_missing
    preflight
    print_plan
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log "仅为演练（dry-run），未做任何修改。"
        return 0
    fi
    confirm

    init_backup_dir

    setup_user
    install_pubkeys
    setup_firewall
    label_selinux_port
    write_sshd_config
    configure_socket_activation

    if ! validate_sshd; then
        rollback_config
        die "sshd 配置校验失败，已恢复原配置。"
    fi
    log "sshd 配置语法校验通过。"

    if ! restart_ssh; then
        rollback_config
        die "sshd 重启失败，已恢复原配置。检查：journalctl -u ssh -u sshd --no-pager -n 50"
    fi
    log "sshd 已重启。"

    if ! verify_effective; then
        rollback_config
        die "实际生效的 sshd 设置与计划不符（可能被 Match 块或其它 drop-in 覆盖），已恢复原配置。"
    fi
    log "实际生效的 sshd 设置已验证（端口、root 登录、仅公钥认证、AllowUsers）。"

    if ! verify_listening; then
        rollback_config
        die "sshd 未在新端口监听，已恢复原配置。"
    fi

    setup_fail2ban
    maybe_close_old_ports

    cat <<EOF

完成。今后使用以下命令登录：

    ssh -p ${SSH_PORT} ${SSH_USER}@<服务器IP>

最后检查清单：
  1. 确保云安全组已放行 ${SSH_PORT}/tcp，并在安全组中关闭旧 SSH 端口$( [[ "$OLD_PORTS_CLOSED" -eq 1 ]] && echo "（主机防火墙中已关闭）" || echo "" )。
  2. 检查一遍主机防火墙规则：$( [[ "$FIREWALL_BACKEND" == "firewalld" ]] && echo "firewall-cmd --list-all" || echo "ufw status numbered" )
  3. 妥善备份私钥——密码和 root 登录均已禁用，私钥（加云控制台）是唯一的入口。

原配置备份位置：${BACKUP_DIR}
EOF
}

main() {
    if [[ $# -eq 0 ]] && is_tty; then
        interactive_menu
        return 0
    fi
    parse_args "$@"
    if [[ "$MENU" -eq 1 ]]; then
        interactive_menu
        return 0
    fi
    run_full
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
