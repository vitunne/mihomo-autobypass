#!/bin/sh
set -eu

# Initial directory and service setup script for Keenetic Entware.
# Copy the mihomo-autobypass binary to /opt/bin/mihomo-autobypass before running.

mkdir -p /opt/etc/mihomo-autobypass /opt/etc/mihomo/rule-sets /opt/var/log /opt/var/run

if [ ! -f /opt/etc/mihomo/rule-sets/autobypass.list ]; then
    echo "# Managed by mihomo-autobypass" > /opt/etc/mihomo/rule-sets/autobypass.list
fi

if [ ! -f /opt/etc/mihomo-autobypass/config.yaml ]; then
    /opt/bin/mihomo-autobypass -print-default-config > /opt/etc/mihomo-autobypass/config.yaml
    echo "Created config: /opt/etc/mihomo-autobypass/config.yaml"
fi

chmod +x /opt/bin/mihomo-autobypass
if [ -f /opt/etc/init.d/S99mihomo-autobypass ]; then
    chmod +x /opt/etc/init.d/S99mihomo-autobypass
    /opt/etc/init.d/S99mihomo-autobypass restart
fi

echo "Done. Web UI is available on port 8099 (http://<router-ip>:8099)."
