#!/usr/bin/env bash
# Unit tests for the pure validation helpers in harden-ssh.sh.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
# shellcheck source=../harden-ssh.sh
source ./harden-ssh.sh

failures=0
expect_ok() {
    local desc="$1"; shift
    if "$@" >/dev/null 2>&1; then
        printf 'ok   - %s\n' "$desc"
    else
        printf 'FAIL - %s (expected success)\n' "$desc"
        failures=$((failures + 1))
    fi
}
expect_fail() {
    local desc="$1"; shift
    if "$@" >/dev/null 2>&1; then
        printf 'FAIL - %s (expected failure)\n' "$desc"
        failures=$((failures + 1))
    else
        printf 'ok   - %s\n' "$desc"
    fi
}

expect_ok   "valid username"            validate_username alice
expect_ok   "username with dash/underscore" validate_username alice_ops-1
expect_fail "root is rejected"          validate_username root
expect_fail "uppercase username"        validate_username Alice
expect_fail "username with space"       validate_username "al ice"
expect_fail "empty username"            validate_username ""

expect_ok   "valid port"                validate_port 2222
expect_ok   "max port"                  validate_port 65535
expect_fail "privileged port"           validate_port 22
expect_fail "port too large"            validate_port 70000
expect_fail "non-numeric port"          validate_port ssh

expect_ok   "IPv4 CIDR"                 validate_ip_or_cidr 203.0.113.10/32
expect_ok   "IPv4 network"              validate_ip_or_cidr 192.168.0.0/16
expect_ok   "bare IPv4"                 validate_ip_or_cidr 198.51.100.7
expect_ok   "IPv6 CIDR"                 validate_ip_or_cidr 2001:db8::/32
expect_fail "bad octet"                 validate_ip_or_cidr 999.1.1.1/32
expect_fail "bad IPv4 prefix"           validate_ip_or_cidr 203.0.113.0/33
expect_fail "bad IPv6 prefix"           validate_ip_or_cidr 2001:db8::/129
expect_fail "hostname is not accepted"  validate_ip_or_cidr example.com

expect_ok   "allow-port tcp"            validate_allow_port 80/tcp
expect_ok   "allow-port udp"            validate_allow_port 53/udp
expect_ok   "allow-port bare = tcp"     validate_allow_port 443
expect_fail "allow-port bad proto"      validate_allow_port 80/sctp
expect_fail "allow-port zero"           validate_allow_port 0/tcp
expect_fail "allow-port too large"      validate_allow_port 70000/tcp
expect_fail "allow-port garbage"        validate_allow_port http

if command -v ssh-keygen >/dev/null 2>&1; then
    tmpdir="$(mktemp -d)"
    trap 'rm -rf "$tmpdir"' EXIT
    ssh-keygen -q -t ed25519 -N '' -f "$tmpdir/id_ed25519"
    expect_ok   "ed25519 public key"    validate_pubkey_line "$(cat "$tmpdir/id_ed25519.pub")"
    expect_fail "garbage key"           validate_pubkey_line "ssh-ed25519 not-base64!! comment"
    expect_fail "unknown key type"      validate_pubkey_line "ssh-dss AAAA comment"
    ssh-keygen -q -t rsa -b 2048 -N '' -f "$tmpdir/id_rsa"
    expect_fail "short RSA key"         validate_pubkey_line "$(cat "$tmpdir/id_rsa.pub")"
fi

# Dry run must not need root and must not change anything.
drykey="$(mktemp)"
if command -v ssh-keygen >/dev/null 2>&1; then
    ssh-keygen -q -t ed25519 -N '' -f "${drykey}.key"
    cp "${drykey}.key.pub" "$drykey"
    if ./harden-ssh.sh --user alice --port 2222 --pubkey-file "$drykey" \
        --allow-port 80/tcp,443/tcp --keep-listening-ports --dry-run >/dev/null 2>&1; then
        printf 'ok   - dry run succeeds\n'
    else
        printf 'FAIL - dry run succeeds\n'
        failures=$((failures + 1))
    fi
    rm -f "$drykey" "${drykey}.key" "${drykey}.key.pub"
fi

# Chinese interactive menu: exit immediately, and view status then exit.
menu_out="$(printf '0\n' | ./harden-ssh.sh --menu 2>/dev/null)"
if grep -q '一键加固' <<< "$menu_out"; then
    printf 'ok   - Chinese menu shows and exits\n'
else
    printf 'FAIL - Chinese menu shows and exits\n'
    failures=$((failures + 1))
fi
menu_out="$(printf '6\n\n0\n' | ./harden-ssh.sh --menu 2>/dev/null)"
if grep -q '当前 SSH 状态' <<< "$menu_out"; then
    printf 'ok   - menu status view\n'
else
    printf 'FAIL - menu status view\n'
    failures=$((failures + 1))
fi
if grep -q '检测已用端口并一键放行' <<< "$menu_out"; then
    printf 'ok   - menu has detect-and-allow ports option\n'
else
    printf 'FAIL - menu has detect-and-allow ports option\n'
    failures=$((failures + 1))
fi
if grep -q 'fail2ban 管理' <<< "$menu_out"; then
    printf 'ok   - menu has fail2ban management option\n'
else
    printf 'FAIL - menu has fail2ban management option\n'
    failures=$((failures + 1))
fi
if grep -q '防火墙开关' <<< "$menu_out"; then
    printf 'ok   - menu has firewall switch option\n'
else
    printf 'FAIL - menu has firewall switch option\n'
    failures=$((failures + 1))
fi
help_out="$(./harden-ssh.sh --help 2>/dev/null)"
if grep -q '中文交互菜单' <<< "$help_out"; then
    printf 'ok   - Chinese help\n'
else
    printf 'FAIL - Chinese help\n'
    failures=$((failures + 1))
fi

# install.sh: install from a local file:// source into a temp path.
install_tmp="$(mktemp -d)"
if SSH_HARDENING_SOURCE_URL="file://$PWD/harden-ssh.sh" \
   SSH_HARDENING_INSTALL_PATH="$install_tmp/ssh-hardening" \
   SSH_HARDENING_NO_RUN=1 \
   bash install.sh >/dev/null 2>&1 \
   && [[ -x "$install_tmp/ssh-hardening" ]] \
   && grep -q 'VPS SSH 加固工具' "$install_tmp/ssh-hardening"; then
    printf 'ok   - install.sh installs executable command\n'
else
    printf 'FAIL - install.sh installs executable command\n'
    failures=$((failures + 1))
fi
rm -rf "$install_tmp"

if [[ "$failures" -gt 0 ]]; then
    printf '\n%d test(s) failed.\n' "$failures"
    exit 1
fi
printf '\nAll tests passed.\n'
