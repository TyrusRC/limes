#!/usr/bin/env bash
# Removes what scripts/install.sh installed, and keeps the data: the database, /etc/limes (configuration and the
# secret key), /var/lib/limes and the limes user that owns it. Installed packages stay too.
#
# Usage: sudo scripts/uninstall.sh
set -euo pipefail

((EUID == 0)) || { echo "error: run as root (sudo)" >&2; exit 1; }

systemctl disable --now limes-web.service limes-worker.service limes-migrate.service 2>/dev/null || true
rm -f /etc/systemd/system/limes-{web,worker,migrate}.service /usr/local/sbin/limesctl
rm -rf /opt/limes /etc/systemd/system/limes-worker.service.d
systemctl daemon-reload

echo "Limes is removed. Kept: the 'limes' database, /etc/limes, /var/lib/limes and the 'limes' user."
echo "Run scripts/install.sh again to restore the service with the same data."
