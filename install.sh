#!/bin/sh
set -eu

REPO="${REPO:-vitunne/mihomo-autobypass}"
VERSION="${VERSION:-latest}"
ARCH="${ARCH:-}"

BIN_PATH="/opt/bin/mihomo-autobypass"
INIT_SCRIPT="/opt/etc/init.d/S99mihomo-autobypass"
CONF_DIR="/opt/etc/mihomo-autobypass"
CONF_FILE="${CONF_DIR}/config.yaml"
MIHOMO_DIR="/opt/etc/mihomo"
MIHOMO_CONFIG="${MIHOMO_DIR}/config.yaml"
RULE_DIR="${MIHOMO_DIR}/rule-sets"
RULE_FILE="${RULE_DIR}/autobypass.list"
LOG_DIR="/opt/var/log"
RUN_DIR="/opt/var/run"

log() {
    printf '[autobypass-install] %s\n' "$*"
}

warn() {
    printf '[autobypass-install] WARNING: %s\n' "$*" >&2
}

err() {
    printf '[autobypass-install] ERROR: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<EOF
Usage: $0 [OPTIONS]

Install or upgrade mihomo-autobypass on a Keenetic router (Entware + xkeen).

Options:
  --uninstall    Stop daemon and remove binary and init script (keeps config & state)
  -h, --help     Show this help message and exit

Environment overrides:
  REPO           GitHub repository (default: vitunne/mihomo-autobypass)
  VERSION        Release tag or "latest" (default: latest)
  ARCH           Force target arch: arm64, mipsle, mips, armv7, amd64
EOF
}

fetch() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$dest" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        err "Neither curl nor wget is installed. Install curl first: opkg install curl"
    fi
}

detect_arch() {
    if [ -n "$ARCH" ]; then
        printf '%s\n' "$ARCH"
        return 0
    fi

    machine=$(uname -m)
    case "$machine" in
        aarch64|arm64)
            printf 'arm64\n'
            ;;
        armv7*|armhf)
            printf 'armv7\n'
            ;;
        x86_64|amd64)
            printf 'amd64\n'
            ;;
        mipsel|mipsle)
            printf 'mipsle\n'
            ;;
        mips)
            if [ -f /opt/etc/opkg.conf ]; then
                if grep -qiE 'mipsel|mipsle' /opt/etc/opkg.conf 2>/dev/null; then
                    printf 'mipsle\n'
                    return 0
                fi
                if grep -qiE 'mipssf|mips-' /opt/etc/opkg.conf 2>/dev/null; then
                    printf 'mips\n'
                    return 0
                fi
            fi
            probe_bin="/opt/bin/opkg"
            [ -r "$probe_bin" ] || probe_bin="/bin/sh"
            if command -v od >/dev/null 2>&1 && [ -r "$probe_bin" ]; then
                ei_data=$(od -An -tx1 -j5 -N1 "$probe_bin" 2>/dev/null | tr -d ' \n')
                if [ "$ei_data" = "02" ]; then
                    printf 'mips\n'
                    return 0
                fi
            fi
            printf 'mipsle\n'
            ;;
        *)
            err "Unsupported architecture: $machine (set ARCH=arm64|mipsle|mips|armv7|amd64 manually)"
            ;;
    esac
}

verify_sha256() {
    sums_file="$1"
    bin_file="$2"
    bin_name="$3"

    if ! command -v sha256sum >/dev/null 2>&1; then
        warn "sha256sum not found; skipping checksum verification"
        return 0
    fi

    expected=$(awk -v name="$bin_name" '$2 == name || $2 == ("./" name) { print $1; exit }' "$sums_file")
    if [ -z "$expected" ]; then
        warn "Checksum entry for $bin_name not found in SHA256SUMS; skipping"
        return 0
    fi

    actual=$(sha256sum "$bin_file" | awk '{print $1}')
    if [ "$expected" != "$actual" ]; then
        rm -f "$bin_file"
        err "SHA256 mismatch for $bin_name (expected $expected, got $actual)"
    fi
    log "SHA256 checksum verified ($bin_name)"
}

detect_lan_ip() {
    if command -v ip >/dev/null 2>&1; then
        ip_addr=$(ip -4 addr show br0 2>/dev/null | awk '/inet / { sub(/\/.*/, "", $2); print $2; exit }')
        if [ -n "$ip_addr" ]; then
            printf '%s\n' "$ip_addr"
            return 0
        fi
    fi
    printf '<router-ip>\n'
}

uninstall_service() {
    if [ -x "$INIT_SCRIPT" ]; then
        log "Stopping daemon..."
        "$INIT_SCRIPT" stop || true
    fi
    rm -f "$BIN_PATH" "$INIT_SCRIPT" /opt/var/run/mihomo-autobypass.pid
    log "Removed $BIN_PATH and $INIT_SCRIPT."
    log "Preserved user config and state:"
    log "  - $CONF_FILE"
    log "  - $MIHOMO_DIR/autobypass-state.json"
    log "  - $RULE_FILE"
}

check_mihomo_config() {
    if [ ! -f "$MIHOMO_CONFIG" ]; then
        warn "Mihomo config not found at $MIHOMO_CONFIG — configure rule-provider manually."
        return 0
    fi

    missing=0
    if ! grep -q '^external-controller:' "$MIHOMO_CONFIG"; then
        missing=1
    fi
    if ! grep -q 'autobypass' "$MIHOMO_CONFIG"; then
        missing=1
    fi

    if [ "$missing" -eq 1 ]; then
        cat <<EOF

----------------------------------------------------------------------
ACTION REQUIRED: Add the following to $MIHOMO_CONFIG:

external-controller: 127.0.0.1:9090
log-level: warning

rule-providers:
  autobypass:
    type: file
    behavior: domain
    format: text
    path: ./rule-sets/autobypass.list

rules:
  # Place ABOVE the final MATCH,DIRECT rule (replace PROXY with your proxy/group name):
  - RULE-SET,autobypass,PROXY
  - MATCH,DIRECT

Then validate and restart xkeen:
  mihomo -t -d $MIHOMO_DIR -f $MIHOMO_CONFIG && xkeen -restart
----------------------------------------------------------------------
EOF
    else
        log "Mihomo config ($MIHOMO_CONFIG) already references external-controller and autobypass."
    fi
}

main() {
    action="install"
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --uninstall)
                action="uninstall"
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                err "Unknown option: $1 (use --help)"
                ;;
        esac
        shift
    done

    if [ "$action" = "uninstall" ]; then
        uninstall_service
        exit 0
    fi

    if [ ! -d /opt ]; then
        err "/opt directory not found. This installer is intended for Entware on Keenetic."
    fi

    target_arch=$(detect_arch)
    case "$target_arch" in
        arm64|mipsle|mips|armv7|amd64) ;;
        *) err "Invalid ARCH=$target_arch (expected: arm64, mipsle, mips, armv7, amd64)" ;;
    esac

    if [ "$VERSION" = "latest" ]; then
        base_url="https://github.com/${REPO}/releases/latest/download"
    else
        base_url="https://github.com/${REPO}/releases/download/${VERSION}"
    fi
    raw_base="https://raw.githubusercontent.com/${REPO}/main"

    bin_name="mihomo-autobypass-linux-${target_arch}"
    tmp_dir=$(mktemp -d /tmp/mihomo-autobypass-install.XXXXXX)
    trap 'rm -rf "$tmp_dir"' EXIT HUP INT TERM

    log "Detected architecture: $target_arch (release: $VERSION)"
    mkdir -p /opt/bin "$CONF_DIR" "$RULE_DIR" /opt/etc/init.d "$LOG_DIR" "$RUN_DIR"

    log "Downloading $bin_name..."
    fetch "${base_url}/${bin_name}" "${tmp_dir}/${bin_name}"

    if fetch "${base_url}/SHA256SUMS" "${tmp_dir}/SHA256SUMS" 2>/dev/null; then
        verify_sha256 "${tmp_dir}/SHA256SUMS" "${tmp_dir}/${bin_name}" "$bin_name"
    else
        warn "Could not download SHA256SUMS; skipping checksum verification"
    fi

    if [ -x "$INIT_SCRIPT" ]; then
        log "Stopping existing service before upgrade..."
        "$INIT_SCRIPT" stop || true
    fi

    mv "${tmp_dir}/${bin_name}" "${BIN_PATH}.tmp"
    chmod 755 "${BIN_PATH}.tmp"
    mv "${BIN_PATH}.tmp" "$BIN_PATH"
    log "Installed binary: $BIN_PATH ($($BIN_PATH -version 2>/dev/null || echo ok))"

    log "Installing Entware init script: $INIT_SCRIPT"
    if ! fetch "${base_url}/S99mihomo-autobypass" "${tmp_dir}/S99mihomo-autobypass" 2>/dev/null; then
        fetch "${raw_base}/deploy/entware/S99mihomo-autobypass" "${tmp_dir}/S99mihomo-autobypass"
    fi
    chmod 755 "${tmp_dir}/S99mihomo-autobypass"
    mv "${tmp_dir}/S99mihomo-autobypass" "$INIT_SCRIPT"

    if [ ! -f "$RULE_FILE" ]; then
        printf '# Managed by mihomo-autobypass\n' > "$RULE_FILE"
        chmod 644 "$RULE_FILE"
        if grep -q '^xkeen:' /etc/group 2>/dev/null || grep -q '^xkeen:' /opt/etc/group 2>/dev/null; then
            chown root:xkeen "$RULE_FILE" 2>/dev/null || true
        fi
        log "Created rule file: $RULE_FILE"
    fi

    if [ ! -f "$CONF_FILE" ]; then
        if fetch "${base_url}/config.example.yaml" "${tmp_dir}/config.yaml" 2>/dev/null; then
            mv "${tmp_dir}/config.yaml" "$CONF_FILE"
        else
            "$BIN_PATH" -print-default-config > "$CONF_FILE"
        fi
        chmod 644 "$CONF_FILE"
        log "Created config: $CONF_FILE"
    else
        log "Keeping existing config: $CONF_FILE"
    fi

    log "Starting service..."
    "$INIT_SCRIPT" start
    "$INIT_SCRIPT" status || true

    check_mihomo_config

    lan_ip=$(detect_lan_ip)
    cat <<EOF

Installation complete!
  Web UI:  http://${lan_ip}:8099
  Config:  ${CONF_FILE}
  Rules:   ${RULE_FILE}
  Logs:    ${LOG_DIR}/mihomo-autobypass.log
  Control: ${INIT_SCRIPT} {start|stop|restart|status}
EOF
}

main "$@"
