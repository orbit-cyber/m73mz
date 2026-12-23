#!/bin/sh
# Builds dist/m73mz_<version>_all.deb. Run on Debian, Ubuntu or a GitHub runner.
set -e
cd "$(dirname "$0")"

VERSION=${M73MZ_VERSION:-1.0.0}
NAME=m73mz_${VERSION}_all
ROOT="dist/$NAME"

rm -rf "$ROOT"
install -d "$ROOT/DEBIAN" "$ROOT/opt/m73mz" "$ROOT/usr/bin" "$ROOT/usr/share/applications" "$ROOT/usr/share/doc/m73mz"

install -m 0644 m73mz.py backend.py "$ROOT/opt/m73mz/"
sed -i "s/^APP_VERSION = \"[^\"]*\"/APP_VERSION = \"${VERSION}\"/" "$ROOT/opt/m73mz/backend.py"
install -m 0755 packaging/m73mz.sh "$ROOT/usr/bin/m73mz"
install -m 0644 packaging/m73mz.desktop "$ROOT/usr/share/applications/m73mz.desktop"
install -m 0644 README.md "$ROOT/usr/share/doc/m73mz/README.md"

cat > "$ROOT/DEBIAN/control" <<EOF
Package: m73mz
Version: $VERSION
Section: admin
Priority: optional
Architecture: all
Depends: python3, python3-tk, ufw, clamav, rkhunter, chkrootkit, pkexec | policykit-1
Maintainer: m73mz <m73mz@localhost>
Description: Small desktop panel for firewall, antivirus and antimalware tools
 m73mz wraps ufw, ClamAV, rkhunter and chkrootkit in one window, so common
 security tasks on a Debian desktop do not need the terminal.
EOF

dpkg-deb --build --root-owner-group "$ROOT"
echo "Built dist/${NAME}.deb"
