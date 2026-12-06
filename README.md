# mihomo-autobypass

[![CI](https://github.com/vitunne/mihomo-autobypass/actions/workflows/ci.yml/badge.svg)](https://github.com/vitunne/mihomo-autobypass/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/vitunne/mihomo-autobypass)](https://github.com/vitunne/mihomo-autobypass/releases)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-22c55e)](#-build-from-source)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Lightweight, zero-dependency Go daemon (~7 MB static binary) with an embedded Web UI for **Keenetic routers (Entware + xkeen + Mihomo)**.

It monitors traffic via Mihomo's API in real time and **automatically detects domains that fail to open over `DIRECT`** — due to SNI/IP blocks, TCP RSTs, TLS blackholes, or 16 KB mid-stream DPI freezes. After verifying reachability through your proxy, it atomically updates a Mihomo `rule-provider`, hot-reloads rules via the REST API, and closes stuck `DIRECT` sockets so open browser tabs recover immediately.

---

## Features

- **Zero external dependencies (Go stdlib only)** — minimal RAM and CPU footprint on embedded router hardware.
- **Four real-time detection signals**:
  1. Initial connection stall / TLS blackhole (`download <= 200 B` for longer than `3.5s`).
  2. Mid-stream 16 KB DPI freeze (`10 KB <= download <= 32 KB` with zero progress across consecutive polls).
  3. Rapid retry bursts (`burst attempts`) with no healthy active connection.
  4. Instant Mihomo `/logs` stream parsing (NDJSON + built-in RFC 6455 WebSocket fallback) for `dial DIRECT ... error:` events.
- **Dual-path verification (`DIRECT` vs `PROXY`)**:
  - Confirms `DIRECT` failure with an optional deep HTTP check (up to 48 KB body read, HTTP 451 detection, and ISP block-page redirect detection).
  - Caches reachable sites as `DIRECT OK` and puts sites that fail over both `DIRECT` and `PROXY` into a temporary `cooldown`.
- **Smart root-domain collapsing**: `cdn.example.com` -> `+.example.com`, aware of multi-part TLDs (`co.uk`, `spb.ru`, `com.ua`) and shared hosting/CDN suffixes (`github.io`, `pages.dev`, `cloudfront.net`, `vercel.app`, etc.).
- **Works with proxy groups and standalone proxies**: `proxy_group: "auto"` discovers `PROXY` / `Selector` / `URLTest` groups or falls back to the first standalone proxy node.
- **Embedded Web UI & HTTP rule-provider endpoints**: manage bypassed domains, configure permanent `DIRECT` exceptions, run manual probes, inspect live `autobypass.list` / `autobypass.yaml`, and review recent events.

---

## Architecture

```mermaid
flowchart LR
    Client["LAN Device"] -->|"TProxy (DIRECT via MATCH)"| Mihomo["Mihomo (xkeen)"]
    Mihomo -->|"GET /connections & /logs"| Detector["mihomo-autobypass"]
    Detector -->|"Compare DIRECT vs PROXY"| Prober["Dual-Path Prober"]
    Prober -->|"DIRECT failed, PROXY OK"| Store["autobypass.list + state.json"]
    Store -->|"PUT /providers/rules/autobypass"| Mihomo
    Detector -->|"DELETE /connections/{id}"| Mihomo
```

---

## Choosing a Binary for Keenetic

Check your router's architecture over SSH with `uname -m`:

| `uname -m` | Go Target | Binary Name | Example Keenetic Models |
|---|---|---|---|
| `aarch64` | `linux/arm64` | `mihomo-autobypass-linux-arm64` | Hopper (KN-1811), Sprinter SE, Peak, Titan, Ultra (KN-1812) |
| `mips` / `mipsel` | `linux/mipsle` (`softfloat`) | `mihomo-autobypass-linux-mipsle` | Giga (KN-1010/1011), Ultra (KN-1810), Viva (KN-1910), Speedster |
| `armv7l` | `linux/armv7` | `mihomo-autobypass-linux-armv7` | 32-bit ARMv7 models |
| `x86_64` | `linux/amd64` | `mihomo-autobypass-linux-amd64` | Linux x86_64 server / VM |

---

## Quick Install on Keenetic (Entware + xkeen)

### 1. One-command install (recommended)

Run via SSH on your router — the installer automatically detects the CPU architecture, verifies `SHA256SUMS`, creates `/opt/etc/mihomo-autobypass/config.yaml`, sets up `/opt/etc/init.d/S99mihomo-autobypass`, and starts the service:

```sh
curl -fsSL https://raw.githubusercontent.com/vitunne/mihomo-autobypass/main/install.sh | sh
```

Or with `wget`:

```sh
wget -qO- https://raw.githubusercontent.com/vitunne/mihomo-autobypass/main/install.sh | sh
```

Optional overrides and uninstall:

```sh
# Pin a specific release or override detected architecture
VERSION=v0.1.0 ARCH=mipsle curl -fsSL https://raw.githubusercontent.com/vitunne/mihomo-autobypass/main/install.sh | sh

# Uninstall binary and init script (keeps config & state)
curl -fsSL https://raw.githubusercontent.com/vitunne/mihomo-autobypass/main/install.sh | sh -s -- --uninstall
```

> Adjust `storage.rule_file` or `mihomo.proxy_group` in `/opt/etc/mihomo-autobypass/config.yaml` if needed (`"auto"` works out of the box). For manual installation, download the matching binary from [Releases](https://github.com/vitunne/mihomo-autobypass/releases).

### 2. Configure `/opt/etc/mihomo/config.yaml`

Enable `external-controller`, set `log-level: warning`, add the `autobypass` rule-provider, and place the `RULE-SET` rule above `MATCH,DIRECT` (see [configs/mihomo-snippet.yaml](configs/mihomo-snippet.yaml)):

```yaml
external-controller: 127.0.0.1:9090
log-level: warning

rule-providers:
  autobypass:
    type: file
    behavior: domain
    format: text
    path: ./rule-sets/autobypass.list

rules:
  # ... your existing rules ...
  - RULE-SET,autobypass,PROXY
  - MATCH,DIRECT
```

> Replace `PROXY` with the exact name of your proxy group or proxy node in `config.yaml`.

### 3. Start the services

```sh
mihomo -t -d /opt/etc/mihomo -f /opt/etc/mihomo/config.yaml
xkeen -restart
/opt/etc/init.d/S99mihomo-autobypass start
```

Open the Web UI at **`http://<router-ip>:8099`** (typically `http://192.168.1.1:8099`).

Service management:

```sh
/opt/etc/init.d/S99mihomo-autobypass {start|stop|restart|status}
tail -f /opt/var/log/mihomo-autobypass.log
```

---

## Build from Source

Requires **Go 1.22+**:

```bash
git clone https://github.com/vitunne/mihomo-autobypass.git
cd mihomo-autobypass

# Run tests
make test

# Build static binaries for all Keenetic architectures into ./dist/
make build-keenetic
```

---

## CLI Flags

| Flag | Description |
|---|---|
| `-config <path>` | Path to YAML/JSON configuration file |
| `-probe <domain/url>` | Probe a single domain (`DIRECT` vs `PROXY`) and print JSON result |
| `-add` | Used with `-probe` to add the domain if `PROXY` succeeds |
| `-print-default-config` | Print the default YAML configuration to stdout |
| `-version` | Print version and commit hash |

Example CLI probe:

```sh
/opt/bin/mihomo-autobypass -config /opt/etc/mihomo-autobypass/config.yaml -probe https://example.com -add
```

---

## REST API & HTTP Endpoints

When `web.auth_token` is set, all `/api/*` endpoints require `Authorization: Bearer <token>`.

| Method & Path | Description |
|---|---|
| `GET /` | Embedded Web UI |
| `GET /provider/autobypass.list` | Plain-text rule list (`+.domain`) |
| `GET /provider/autobypass.yaml` | YAML rule-provider payload |
| `GET /api/status` | Mihomo connection status, runtime metrics, and recent events |
| `GET /api/domains?q=...` | Bypassed domains and ignore list |
| `POST /api/domains` | Manually add a domain (`{"domain":"...","collapse":true}`) |
| `DELETE /api/domains?domain=...` | Remove a domain from the bypass list |
| `POST /api/ignore` | Add a domain to the ignore list (always `DIRECT`) |
| `DELETE /api/ignore?domain=...` | Remove a domain from the ignore list |
| `POST /api/probe` | Probe `DIRECT` vs `PROXY` (`{"domain":"...","auto_add":true}`) |
| `POST /api/reload` | Sync rule file and reload provider in Mihomo |

---

## License

[MIT](LICENSE)
