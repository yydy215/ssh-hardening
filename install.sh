#!/usr/bin/env bash
#
# install.sh - 一条命令安装 ssh-hardening 并进入中文菜单。
#
# 用法（在 VPS 上）：
#   curl -fsSL https://raw.githubusercontent.com/zivonan/ssh-hardening/main/install.sh | sudo bash
#
# 安装后以后直接运行：sudo ssh-hardening
# 再次运行上面的安装命令即可更新到最新版。
#
set -Eeuo pipefail

SOURCE_URL="${SSH_HARDENING_SOURCE_URL:-https://raw.githubusercontent.com/zivonan/ssh-hardening/main/harden-ssh.sh}"
INSTALL_PATH="${SSH_HARDENING_INSTALL_PATH:-/usr/local/bin/ssh-hardening}"

log()  { printf '[+] %s\n' "$*"; }
die()  { printf '[x] %s\n' "$*" >&2; exit 1; }

if [[ "$INSTALL_PATH" == /usr/local/bin/* && "$EUID" -ne 0 ]]; then
    die "需要 root 权限安装到 ${INSTALL_PATH}，请使用：curl -fsSL https://raw.githubusercontent.com/zivonan/ssh-hardening/main/install.sh | sudo bash"
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

log "正在下载最新版脚本……"
if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$SOURCE_URL" -o "$tmp" || die "下载失败：${SOURCE_URL}"
elif command -v wget >/dev/null 2>&1; then
    wget -qO "$tmp" "$SOURCE_URL" || die "下载失败：${SOURCE_URL}"
else
    die "未找到 curl 或 wget，请先安装其中之一。"
fi

# 安装前做基本校验，避免把错误页面/损坏文件装成命令。
bash -n "$tmp" || die "下载的脚本语法校验失败，已中止安装。"
grep -q 'VPS SSH 加固工具' "$tmp" || die "下载内容不像 ssh-hardening 脚本，已中止安装。"

install -m 0755 "$tmp" "$INSTALL_PATH"
log "已安装到 ${INSTALL_PATH}。以后运行：sudo ssh-hardening"
log "再次运行安装命令即可更新到最新版。"

if [[ "${SSH_HARDENING_NO_RUN:-0}" == "1" ]]; then
    exit 0
fi

# 通过管道运行时 stdin 被占用，菜单需要从终端读取选择。
if [[ -e /dev/tty ]]; then
    exec "$INSTALL_PATH" < /dev/tty
else
    exec "$INSTALL_PATH"
fi
