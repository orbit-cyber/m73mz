#!/bin/sh
# Installs m73mz system-wide on Debian/Ubuntu: the app, its menu entry and the
# tools it drives (ufw, ClamAV, rkhunter, chkrootkit, pkexec, python3-tk).
set -e
if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo: sudo ./install.sh" >&2
    exit 1
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PREFIX=/opt/m73mz

apt-get update
apt-get install -y python3 python3-tk ufw clamav rkhunter chkrootkit
apt-get install -y pkexec || apt-get install -y policykit-1

install -d "$PREFIX"
install -m 0644 "$SCRIPT_DIR/m73mz.py" "$SCRIPT_DIR/backend.py" "$PREFIX/"
install -m 0755 "$SCRIPT_DIR/packaging/m73mz.sh" /usr/bin/m73mz
install -m 0644 "$SCRIPT_DIR/packaging/m73mz.desktop" /usr/share/applications/m73mz.desktop
update-desktop-database 2>/dev/null || true

echo "m73mz installed. Start it from your applications menu or by running: m73mz"
