# Changelog

## [v0.1.0] - 2026-12-06

### Added
- Real-time monitoring of active Mihomo `DIRECT` connections (`GET /connections`) and log stream (`/logs`, NDJSON + RFC 6455 WebSocket fallback).
- Detection of initial TLS/connection stalls, rapid retry bursts (`burst_attempts`), `dial DIRECT` log errors, and mid-stream 16 KB DPI freezes.
- Dual-path (`DIRECT` vs `PROXY`) prober with deep HTTP checks (HTTP 451, ISP block redirects, and body reads up to 48 KB).
- Domain normalization and root-domain collapsing (`RootDomain`) with multi-part TLD and shared platform support (`github.io`, `pages.dev`, `cloudfront.net`, etc.).
- Atomic rule-provider file generation (`text` or `yaml`), hot reload via `PUT /providers/rules/{name}`, and automatic closing of stuck `DIRECT` sockets.
- Embedded Web UI and REST API (`0.0.0.0:8099`) with bypass management, ignore list, live rule preview, and HTTP provider endpoints.
- Entware init script (`S99mihomo-autobypass`) and setup helper for Keenetic routers running `xkeen`.
