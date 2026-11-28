# VPN Connect

A Linux desktop application and command-line manager around `sing-box` for proxy-based VPNs (VLESS, VMess, Trojan, Shadowsocks).

## Workspace Crates

- `vpnc-core`: Domain model, validation, error contract, redacting logger, XDG paths, and engine/environment management.
- `vpnc-cli`: Command-line client (`vpnconnect`).
- `vpnc-helper`: Privileged helper daemon (`vpnconnecthelper`).
- `vpnc-gui`: Desktop GUI (`vpnconnect-gui`).
- `vpnc-testkit`: Test fakes and fixtures (dev-only).

## Checks

Run formatting, linting, and workspace tests:

```bash
./scripts/check.sh
```
