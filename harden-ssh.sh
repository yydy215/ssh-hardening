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

declare -a PUBKEYS=()
declare -a ALLOW_FROM=()
declare -a EXTRA_PORTS=()       # normalized "80/tcp" entries from --allow-port
declare -a DETECTED_PORTS=()    # currently listening non-SSH ports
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
Usage:
  sudo ./harden-ssh.sh [options]

Interactive (recommended for the first run):
  sudo ./harden-ssh.sh

Non-interactive example:
  sudo ./harden-ssh.sh \
    --user alice \
    --port 2222 \
    --pubkey-file ./id_ed25519.pub \
    --allow-from 203.0.113.10/32 \
    --fail2ban \
    --yes

Options:
  --user NAME              Normal admin user to create/use (never root).
  --port PORT              New SSH port, 1024-65535.
  --pubkey "KEY"           Public key content, e.g. "ssh-ed25519 AAAA... comment".
  --pubkey-file PATH       File containing public key(s), one per line.
  --allow-from IP/CIDR     Only allow this user from this address/range.
                           Repeatable, or comma-separated. Beware dynamic IPs.
  --passwordless-sudo      sudo without a password (key compromise = root).
                           Default instead prompts for a sudo-only password;
                           SSH password login stays disabled either way.
  --no-sudo                Do not grant sudo to the user.
  --allow-root-key         PermitRootLogin prohibit-password instead of no.
                           Default is the safer "no".
  --fail2ban               Install/configure fail2ban for sshd (defence in depth).
  --allow-agent-forwarding Allow SSH agent forwarding (default: no).
  --allow-tcp-forwarding   Allow local+remote TCP forwarding
                           (default: local forwarding only).

Firewall (enabled by default; ufw on Debian/Ubuntu, firewalld on
RHEL-family; default-deny incoming, allow outgoing, allow the new SSH
port, and keep the old SSH port open until you confirm the new login):
  --firewall               Enable the firewall step (this is the default).
  --no-firewall            Skip the firewall entirely (alias: --skip-firewall).
  --allow-port PORT[/PROTO]
                           Also allow this inbound port, e.g. 80/tcp or
                           443/tcp. Repeatable, or comma-separated.
  --keep-listening-ports   Also allow every port that is currently
                           listening (existing web/other services).
  --firewall-ssh-only      Allow only SSH inbound; other listening
                           services will become unreachable.
  --close-old-ssh-port     Standalone mode: only remove the old SSH port
                           (default 22, see --old-port) from the firewall.
                           Run this after the new login is tested.
  --old-port PORT          Old SSH port for --close-old-ssh-port.
  --dry-run                Validate inputs and print the plan; change nothing.
  --yes                    Skip the confirmation prompt.
  -h, --help               Show this help.

IMPORTANT: keep your current SSH session open until you have successfully
logged in through the new port/user in a second terminal.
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
            warn "Unsupported or invalid public key type: ${key_type:-<empty>}"
            warn "Use an Ed25519 key if possible: ssh-keygen -t ed25519 -a 100"
            return 1
            ;;
    esac
    info="$(pubkey_info "$line")" || { warn "Public key failed ssh-keygen validation."; return 1; }
    bits="${info%% *}"
    type="${info##* }"
    if [[ "$key_type" == "ssh-rsa" ]] && (( bits < 3072 )); then
        warn "RSA key is only ${bits} bits; use at least 3072, preferably Ed25519."
        return 1
    fi
    log "Public key OK: ${type}, ${bits} bits."
    return 0
}

collect_pubkeys() {
    local line
    if [[ -n "$PUBKEY_INPUT" ]]; then
        PUBKEYS+=("$PUBKEY_INPUT")
    fi
    if [[ -n "$PUBKEY_FILE" ]]; then
        [[ -f "$PUBKEY_FILE" ]] || die "Public key file not found: $PUBKEY_FILE"
        while IFS= read -r line || [[ -n "$line" ]]; do
            line="${line#"${line%%[![:space:]]*}"}"   # trim leading space
            [[ -z "$line" || "$line" == \#* ]] && continue
            PUBKEYS+=("$line")
        done < "$PUBKEY_FILE"
    fi
    [[ ${#PUBKEYS[@]} -gt 0 ]] || die "No public key supplied. Use --pubkey or --pubkey-file. Never paste a private key."
    for line in "${PUBKEYS[@]}"; do
        [[ "$line" != *"PRIVATE KEY"* ]] || die "That looks like a PRIVATE key. Only ever upload the .pub public key."
        validate_pubkey_line "$line" || die "Invalid public key; aborting before making changes."
    done
}

# ------------------------------------------------------------------- helpers

is_tty() { [[ -t 0 && -t 1 ]]; }

prompt_missing() {
    local suggested input
    if [[ -z "$SSH_USER" ]]; then
        is_tty || die "Missing --user (and no terminal to prompt on)."
        read -r -p "Admin username to create/use (not root): " SSH_USER
    fi
    if [[ -z "$SSH_PORT" ]]; then
        is_tty || die "Missing --port (and no terminal to prompt on)."
        suggested=$((20000 + RANDOM % 40000))
        read -r -p "New SSH port [${suggested}]: " input
        SSH_PORT="${input:-$suggested}"
    fi
    if [[ -z "$PUBKEY_INPUT" && -z "$PUBKEY_FILE" ]]; then
        is_tty || die "Missing --pubkey/--pubkey-file (and no terminal to prompt on)."
        printf 'Paste the PUBLIC key (contents of e.g. ~/.ssh/id_ed25519.pub):\n'
        IFS= read -r PUBKEY_INPUT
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
    warn "Rolling back sshd configuration from ${BACKUP_DIR} ..."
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
    restart_ssh || warn "Rollback restart also failed. Use your cloud console / rescue mode; backups are in ${BACKUP_DIR}."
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
        warn "Could not detect how to restart sshd; restart it manually."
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
    command -v ss >/dev/null 2>&1 || return 0
    local proto local_addr addr port entry
    while read -r proto _ _ _ local_addr _ _; do
        [[ "$proto" == "tcp" || "$proto" == "udp" ]] || continue
        addr="${local_addr%:*}"
        port="${local_addr##*:}"
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        # Localhost-only listeners need no firewall rule.
        case "$addr" in
            127.*|"[::1]"|"::1") continue ;;
        esac
        entry="${port}/${proto}"
        [[ "$port" == "$SSH_PORT" ]] && continue
        # Old SSH ports are handled separately (kept temporarily).
        local old
        for old in "${OLD_SSH_PORTS[@]+"${OLD_SSH_PORTS[@]}"}"; do
            [[ "$port" == "$old" ]] && entry=""
        done
        [[ -n "$entry" ]] || continue
        array_contains "$entry" "${DETECTED_PORTS[@]+"${DETECTED_PORTS[@]}"}" \
            || DETECTED_PORTS+=("$entry")
    done < <(ss -H -lntu 2>/dev/null || true)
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
        || die "Invalid username '${SSH_USER}'. Use lowercase letters/digits/_/-, starting with a letter or _, and never 'root'."
    validate_port "$SSH_PORT" \
        || die "Invalid port '${SSH_PORT}'. Choose 1024-65535 (avoid well-known ports)."

    local cidr
    if [[ -n "$ALLOW_FROM_RAW" ]]; then
        local -a parts=()
        IFS=',' read -r -a parts <<< "$ALLOW_FROM_RAW"
        for cidr in "${parts[@]}"; do
            [[ -n "$cidr" ]] || continue
            validate_ip_or_cidr "$cidr" || die "Invalid --allow-from value: ${cidr} (expected IP or CIDR)."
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
                || die "Invalid --allow-port value: ${raw} (expected e.g. 80/tcp or 53/udp)."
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
                warn "Currently listening (would need --keep-listening-ports or --allow-port to stay reachable): ${uncovered[*]}"
            elif is_tty; then
                local answer
                printf 'Detected listening services on: %s\n' "${uncovered[*]}"
                read -r -p "Keep these ports open in the firewall? [Y/n] " answer
                if [[ "$answer" =~ ^[Nn]$ ]]; then
                    FIREWALL_SSH_ONLY=1
                else
                    KEEP_LISTENING_PORTS=1
                fi
            else
                die "Listening ports detected (${uncovered[*]}). Re-run with --keep-listening-ports to keep them reachable, --allow-port to list exactly what to open, or --firewall-ssh-only to allow only SSH."
            fi
        fi
    fi

    if [[ "$DRY_RUN" -eq 0 && "$EUID" -ne 0 ]]; then
        die "Run this script as root on the VPS (sudo ./harden-ssh.sh)."
    fi
    if [[ ! -f "$SSHD_CONFIG" ]]; then
        [[ "$DRY_RUN" -eq 1 ]] \
            && warn "${SSHD_CONFIG} not found on this machine (fine for a dry run; required on the VPS)." \
            || die "${SSHD_CONFIG} not found. Is OpenSSH server installed?"
    fi
    if [[ -z "$(sshd_bin)" ]]; then
        [[ "$DRY_RUN" -eq 1 ]] \
            && warn "sshd binary not found on this machine (fine for a dry run; required on the VPS)." \
            || die "sshd binary not found. Install openssh-server first."
    fi

    # Existing user must be a normal user, not a system account.
    if id "$SSH_USER" >/dev/null 2>&1; then
        local uid
        uid="$(id -u "$SSH_USER")"
        (( uid >= 1000 )) || die "User '${SSH_USER}' exists but is a system account (uid ${uid}); pick a normal username."
        log "User '${SSH_USER}' already exists (uid ${uid}); it will be reused."
    fi

    # Is the target port free (or already used by sshd)?
    if command -v ss >/dev/null 2>&1; then
        local listeners
        listeners="$(ss -H -ltnp "sport = :${SSH_PORT}" 2>/dev/null || true)"
        if [[ -n "$listeners" ]] && ! grep -q 'sshd' <<< "$listeners"; then
            if [[ "$EUID" -eq 0 ]]; then
                die "Port ${SSH_PORT} is already used by another process: ${listeners}"
            else
                warn "Port ${SSH_PORT} appears to be in use; re-check as root."
            fi
        fi
    fi

    # SELinux: sshd may only bind ports labelled ssh_port_t.
    if command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce)" == "Enforcing" ]]; then
        command -v semanage >/dev/null 2>&1 \
            || die "SELinux is enforcing but 'semanage' is missing. Install policycoreutils-python-utils first, or sshd may fail to bind port ${SSH_PORT}."
    fi

    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        local client_ip server_port
        client_ip="$(awk '{print $1}' <<< "$SSH_CONNECTION")"
        server_port="$(awk '{print $4}' <<< "$SSH_CONNECTION")"
        log "You are connected from ${client_ip} to port ${server_port}. This session stays up; test the new login in a second terminal before closing it."
        if [[ ${#ALLOW_FROM[@]} -gt 0 ]]; then
            warn "Make sure ${client_ip} is covered by --allow-from (${ALLOW_FROM[*]}), or you will lock yourself out."
        fi
    fi

    if grep -RqsE '^[[:space:]]*Match[[:space:]]' "$SSHD_CONFIG" "$SSHD_DROPIN_DIR" 2>/dev/null; then
        warn "Existing 'Match' blocks found in sshd config; they can override these settings. The effective-config check at the end will catch that for user '${SSH_USER}'."
    fi
}

firewall_plan_line() {
    if [[ "$FIREWALL" -eq 0 ]]; then
        printf 'skipped (--no-firewall)\n'
        return 0
    fi
    local backend="${FIREWALL_BACKEND:-ufw/firewalld}"
    local extra=""
    if [[ "$KEEP_LISTENING_PORTS" -eq 1 && ${#DETECTED_PORTS[@]} -gt 0 ]]; then
        extra="keep listening: ${DETECTED_PORTS[*]}"
    fi
    if [[ ${#EXTRA_PORTS[@]} -gt 0 ]]; then
        [[ -n "$extra" ]] && extra+="; "
        extra+="also allow: ${EXTRA_PORTS[*]}"
    fi
    [[ -n "$extra" ]] || extra="no other inbound ports"
    printf '%s, default-deny incoming; allow %s/tcp for SSH (%s); old SSH port(s) %s kept until new login is confirmed\n' \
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

Plan:
  Admin user        : ${SSH_USER} (sudo mode: ${SUDO_MODE})
  SSH port          : ${SSH_PORT}
  Root SSH login    : PermitRootLogin ${ROOT_MODE}
  Password login    : disabled (public key only)
  AllowUsers        : ${allow_users}
  Public keys       : ${#PUBKEYS[@]} key(s)
  fail2ban          : $([[ "$FAIL2BAN" -eq 1 ]] && echo yes || echo no)
  Firewall          : $(firewall_plan_line)

EOF
}

confirm() {
    [[ "$ASSUME_YES" -eq 1 || "$DRY_RUN" -eq 1 ]] && return 0
    is_tty || die "No terminal for confirmation; re-run with --yes if you have reviewed the plan."
    local answer
    read -r -p "Proceed? Keep this session open until the new login is tested. [y/N] " answer
    [[ "$answer" =~ ^[Yy]$ ]] || die "Aborted by user."
}

# --------------------------------------------------------------------- user

setup_user() {
    local shell="/bin/sh"
    [[ -x /bin/bash ]] && shell="/bin/bash"

    if ! id "$SSH_USER" >/dev/null 2>&1; then
        log "Creating user '${SSH_USER}' ..."
        useradd --create-home --shell "$shell" "$SSH_USER"
    else
        local current_shell
        current_shell="$(getent passwd "$SSH_USER" | cut -d: -f7)"
        case "$current_shell" in
            */nologin|*/false|"")
                log "User shell is '${current_shell:-none}'; changing to ${shell}."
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
                        log "Set a strong password for '${SSH_USER}'. It is ONLY for sudo on the server; SSH password login remains disabled."
                        passwd "$SSH_USER" \
                            || die "Password was not set; aborting before touching sshd. Re-run the script to try again."
                    else
                        die "User '${SSH_USER}' has no password and there is no terminal to set one. Set it first (passwd ${SSH_USER}), or pass --passwordless-sudo / --no-sudo."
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
        log "Installing sudo ..."
        install_package sudo || die "Could not install sudo. Install it manually, or re-run with --no-sudo."
    fi

    if [[ "$SUDO_MODE" == "nopasswd" ]]; then
        warn "Passwordless sudo enabled: anyone who steals the SSH private key gets root immediately."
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
        log "Added '${SSH_USER}' to the '${group}' group."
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
        visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; die "Generated sudoers entry failed validation."; }
    fi
    install -o root -g root -m 0440 "$tmp" "$file"
    rm -f "$tmp"
    log "Wrote ${file}."
}

install_pubkeys() {
    local home_dir primary_group ssh_dir auth_file key blob
    home_dir="$(getent passwd "$SSH_USER" | cut -d: -f6)"
    primary_group="$(id -gn "$SSH_USER")"
    [[ -n "$home_dir" && "$home_dir" != "/" ]] || die "Could not determine home directory for '${SSH_USER}'."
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
            log "Public key already present in authorized_keys; skipping."
        else
            printf '%s\n' "$key" >> "$auth_file"
            log "Added public key to ${auth_file}."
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
        log "Installing ufw ..."
        install_package ufw || die "Could not install ufw. Install it manually, or re-run with --no-firewall and manage nftables/iptables yourself."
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
        log "ufw: allowed ${SSH_PORT}/tcp only from ${ALLOW_FROM[*]}."
    else
        ufw allow "${SSH_PORT}/tcp" comment 'SSH (hardened)' >/dev/null
        log "ufw: allowed ${SSH_PORT}/tcp."
    fi

    local entry old
    while read -r entry; do
        [[ -n "$entry" ]] || continue
        ufw allow "$entry" comment 'kept by harden-ssh' >/dev/null
        log "ufw: allowed ${entry}."
    done < <(firewall_extra_ports)

    for old in "${OLD_SSH_PORTS[@]+"${OLD_SSH_PORTS[@]}"}"; do
        ufw allow "${old}/tcp" comment 'SSH old port (temporary)' >/dev/null
    done
    if [[ ${#OLD_SSH_PORTS[@]} -gt 0 ]]; then
        log "ufw: old SSH port(s) ${OLD_SSH_PORTS[*]} kept open until the new login is confirmed."
    fi

    ufw --force enable >/dev/null
    log "ufw enabled (default deny incoming, allow outgoing)."
    if [[ -r /etc/default/ufw ]] && grep -qiE '^IPV6=no' /etc/default/ufw; then
        warn "ufw IPv6 management is disabled (/etc/default/ufw: IPV6=no); IPv6 traffic may not be filtered."
    fi
}

setup_firewall_firewalld() {
    if ! command -v firewall-cmd >/dev/null 2>&1; then
        log "Installing firewalld ..."
        install_package firewalld || die "Could not install firewalld. Install it manually, or re-run with --no-firewall and manage nftables/iptables yourself."
    fi
    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        systemctl enable --now firewalld >/dev/null 2>&1 \
            || die "Could not start firewalld. Check: systemctl status firewalld"
    fi
    [[ "$(firewall-cmd --state 2>/dev/null || true)" == "running" ]] \
        || die "firewalld is not running; start it or re-run with --no-firewall."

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
        log "firewalld: allowed ${SSH_PORT}/tcp only from ${ALLOW_FROM[*]} (zone ${zone})."
    else
        firewall-cmd --permanent --zone="$zone" --add-port="${SSH_PORT}/tcp" >/dev/null
        log "firewalld: allowed ${SSH_PORT}/tcp (zone ${zone})."
    fi

    local entry old
    while read -r entry; do
        [[ -n "$entry" ]] || continue
        firewall-cmd --permanent --zone="$zone" --add-port="$entry" >/dev/null
        log "firewalld: allowed ${entry}."
    done < <(firewall_extra_ports)

    for old in "${OLD_SSH_PORTS[@]+"${OLD_SSH_PORTS[@]}"}"; do
        firewall-cmd --permanent --zone="$zone" --add-port="${old}/tcp" >/dev/null
    done
    if [[ ${#OLD_SSH_PORTS[@]} -gt 0 ]]; then
        log "firewalld: old SSH port(s) ${OLD_SSH_PORTS[*]} kept open until the new login is confirmed."
    fi

    firewall-cmd --reload >/dev/null
    log "firewalld enabled (zone ${zone}, default target DROP)."
    warn "Note: firewalld's default zone may also allow services such as 'ssh' (port 22) or 'dhcpv6-client'. Existing services were kept; review with: firewall-cmd --zone=${zone} --list-all"
}

setup_firewall() {
    if [[ "$FIREWALL" -eq 0 ]]; then
        warn "Firewall step skipped; make sure ${SSH_PORT}/tcp is reachable and other ports are filtered (host firewall + cloud security group)."
        return 0
    fi
    detect_firewall_backend
    case "$FIREWALL_BACKEND" in
        ufw)       setup_firewall_ufw ;;
        firewalld) setup_firewall_firewalld ;;
        *)
            die "Could not determine a firewall backend (ufw/firewalld) for this distro. Install one of them, or re-run with --no-firewall and manage nftables/iptables yourself."
            ;;
    esac
    warn "Reminder: the cloud security group is a separate layer - open ${SSH_PORT}/tcp there too, and close the old SSH port there after testing."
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
        log "ufw: removed allow rule for ${port}/tcp (if it existed)."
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
        log "firewalld: removed ${port}/tcp and the 'ssh' service from zone ${zone} (if present)."
        removed=1
    fi
    [[ "$removed" -eq 1 ]] \
        || die "No active ufw/firewalld found, so there was nothing to remove. Check your cloud security group instead."
}

# After sshd is verified on the new port, let the user test the login in a
# second terminal and only then close the old port in the firewall.
maybe_close_old_ports() {
    [[ "$FIREWALL" -eq 1 ]] || return 0
    [[ ${#OLD_SSH_PORTS[@]} -gt 0 ]] || return 0
    if is_tty; then
        local answer
        printf '\nNow open a SECOND terminal (keep this session open) and test:\n'
        printf '    ssh -p %s %s@<server-ip>\n' "$SSH_PORT" "$SSH_USER"
        read -r -p "Did the new login work? Press Enter to close old SSH port(s) ${OLD_SSH_PORTS[*]} in the firewall, or type s to keep them for now: " answer
        if [[ "$answer" =~ ^[SsNn]$ ]]; then
            warn "Old SSH port(s) left open in the firewall. Close them later with: sudo ./harden-ssh.sh --close-old-ssh-port"
            return 0
        fi
    else
        warn "Old SSH port(s) ${OLD_SSH_PORTS[*]} left open in the firewall. After testing the new login, close them with: sudo ./harden-ssh.sh --close-old-ssh-port"
        return 0
    fi
    local old
    for old in "${OLD_SSH_PORTS[@]}"; do
        remove_old_ssh_port "$old"
    done
    OLD_PORTS_CLOSED=1
    log "Old SSH port(s) closed in the firewall. Remember to close them in the cloud security group too."
}

label_selinux_port() {
    command -v getenforce >/dev/null 2>&1 || return 0
    [[ "$(getenforce)" == "Enforcing" ]] || return 0
    if semanage port -l 2>/dev/null | grep -E '^ssh_port_t[[:space:]]+tcp[[:space:]]' | grep -qw "$SSH_PORT"; then
        log "SELinux: port ${SSH_PORT} already labelled ssh_port_t."
        return 0
    fi
    semanage port -a -t ssh_port_t -p tcp "$SSH_PORT" 2>/dev/null \
        || semanage port -m -t ssh_port_t -p tcp "$SSH_PORT" \
        || die "Failed to label port ${SSH_PORT} for SELinux."
    log "SELinux: labelled ${SSH_PORT}/tcp as ssh_port_t."
}

write_sshd_config() {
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
            log "Commented out old Port directive in ${file}."
        fi
    done

    local allow_users="$SSH_USER" cidr
    if [[ ${#ALLOW_FROM[@]} -gt 0 ]]; then
        allow_users=""
        for cidr in "${ALLOW_FROM[@]}"; do
            allow_users+="${SSH_USER}@${cidr} "
        done
        allow_users="${allow_users% }"
    fi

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
    log "Wrote ${SSHD_DROPIN}."
}

configure_socket_activation() {
    detect_ssh_units
    [[ -n "$SOCKET_UNIT" ]] || return 0
    local override_dir="/etc/systemd/system/${SOCKET_UNIT}.d"
    local override="${override_dir}/override.conf"
    mkdir -p "$override_dir"
    record_backup "$override"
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
    log "Configured ${SOCKET_UNIT} to listen on port ${SSH_PORT} (${override})."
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
            warn "Effective config mismatch: expected '${key} ${expected}', got: $(grep -i "^${key} " <<< "$effective" || echo '<missing>')"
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
        warn "Effective config mismatch: AllowUsers does not contain ${SSH_USER}."
        ok=0
    fi
    [[ "$ok" -eq 1 ]]
}

verify_listening() {
    command -v ss >/dev/null 2>&1 || return 0
    if [[ -z "$(ss -H -ltn "sport = :${SSH_PORT}" 2>/dev/null)" ]]; then
        warn "Nothing is listening on port ${SSH_PORT} after the restart."
        return 1
    fi
    log "sshd is listening on port ${SSH_PORT}."
    if [[ "$SSH_PORT" != "22" ]] \
        && ss -H -ltnp "sport = :22" 2>/dev/null | grep -q 'sshd'; then
        warn "Something (sshd) is STILL listening on port 22. Check for a second sshd instance or an enabled ssh.service alongside ssh.socket, and close port 22 in the security group once the new login works."
    fi
    return 0
}

setup_fail2ban() {
    [[ "$FAIL2BAN" -eq 1 ]] || return 0
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        log "Installing fail2ban ..."
        if ! install_package fail2ban; then
            warn "fail2ban installation failed (on RHEL-family it may need EPEL). SSH hardening itself is unaffected."
            return 0
        fi
    fi
    mkdir -p /etc/fail2ban/jail.d
    local jail="/etc/fail2ban/jail.d/sshd-hardening.local" tmp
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
            systemctl restart fail2ban || warn "fail2ban restart failed; check: systemctl status fail2ban"
        else
            service fail2ban restart || warn "fail2ban restart failed."
        fi
        log "fail2ban configured for sshd on port ${SSH_PORT} (3 failures / 10 min -> 1 h ban)."
    else
        warn "fail2ban config test failed; left ${jail} in place for inspection. Run: fail2ban-client -t"
    fi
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
            --dry-run|--check-only) DRY_RUN=1; shift ;;
            --yes|-y)            ASSUME_YES=1; shift ;;
            -h|--help)           usage; exit 0 ;;
            *)                   die "Unknown option: $1 (see --help)" ;;
        esac
    done
}

main() {
    parse_args "$@"
    if [[ "$CLOSE_OLD_SSH_PORT" -eq 1 ]]; then
        [[ "$EUID" -eq 0 ]] || die "Run --close-old-ssh-port as root (sudo)."
        [[ "$OLD_PORT_TO_CLOSE" =~ ^[0-9]+$ ]] \
            && (( OLD_PORT_TO_CLOSE >= 1 && OLD_PORT_TO_CLOSE <= 65535 )) \
            || die "Invalid --old-port value: ${OLD_PORT_TO_CLOSE}"
        remove_old_ssh_port "$OLD_PORT_TO_CLOSE"
        log "Done. Also close port ${OLD_PORT_TO_CLOSE} in your cloud security group if it is open there."
        return 0
    fi
    prompt_missing
    preflight
    print_plan
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log "Dry run only; nothing was changed."
        return 0
    fi
    confirm

    BACKUP_DIR="/root/.ssh-hardening-backups/$(date +%Y%m%d-%H%M%S)"
    mkdir -p "${BACKUP_DIR}/files"
    chmod 0700 "/root/.ssh-hardening-backups" "$BACKUP_DIR"
    : > "${BACKUP_DIR}/manifest"
    log "Backups will be kept in ${BACKUP_DIR}."

    setup_user
    install_pubkeys
    setup_firewall
    label_selinux_port
    write_sshd_config
    configure_socket_activation

    if ! validate_sshd; then
        rollback_config
        die "sshd configuration validation failed; original config restored."
    fi
    log "sshd configuration syntax is valid."

    if ! restart_ssh; then
        rollback_config
        die "sshd restart failed; original config restored. Check: journalctl -u ssh -u sshd --no-pager -n 50"
    fi
    log "sshd restarted."

    if ! verify_effective; then
        rollback_config
        die "Effective sshd settings do not match the plan (a Match block or another drop-in may be overriding them); original config restored."
    fi
    log "Effective sshd settings verified (port, root login, key-only auth, AllowUsers)."

    if ! verify_listening; then
        rollback_config
        die "sshd is not listening on the new port; original config restored."
    fi

    setup_fail2ban
    maybe_close_old_ports

    cat <<EOF

Done. Login from now on with:

    ssh -p ${SSH_PORT} ${SSH_USER}@<server-ip>

Final checklist:
  1. Make sure ${SSH_PORT}/tcp is open in the cloud security group, and
     close the old SSH port there$( [[ "$OLD_PORTS_CLOSED" -eq 1 ]] && echo " (already closed in the host firewall)" || echo "" ).
  2. Review the host firewall rules once: $( [[ "$FIREWALL_BACKEND" == "firewalld" ]] && echo "firewall-cmd --list-all" || echo "ufw status numbered" )
  3. Keep the private key backed up safely - password and root SSH login
     are now disabled, so the key (plus your cloud console) is the way in.

Backups of the previous configuration: ${BACKUP_DIR}
EOF
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
