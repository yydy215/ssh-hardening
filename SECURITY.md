# Security Policy

This project hardens SSH on a Linux VPS, so security reports are taken seriously.

## Reporting a vulnerability

Please do **not** open a public issue for a vulnerability that could put users'
servers at risk. Instead, use GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on this repository.

Please include:

- What the issue is and which part of `harden-ssh.sh` it affects
- Your distribution and OpenSSH version (`sshd -V`, `cat /etc/os-release`)
- Steps to reproduce, ideally with `--dry-run` output
- The impact you believe it has (e.g. lockout, weaker-than-intended config)

## Scope

In scope: the script generating a weaker configuration than documented,
locking the legitimate admin out, or firewall rules that expose more than
intended.

Out of scope: cloud security-group configuration, private-key handling on
your own machine, and distributions listed as unsupported in the README.

## Supported versions

Only the latest commit on `main` is supported. Fixes land there first.
