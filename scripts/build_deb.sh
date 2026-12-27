#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Builds a native Debian (.deb) release package for LinuxToolKit without touching the live system.
set -euo pipefail

VERSION="${1:-0.1.0}"
OUT_DIR="${2:-ai-temp/T001-P9/dist}"
if ! printf '%s' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([~+-][0-9A-Za-z.]+)?$'; then
  echo "invalid package version: $VERSION" >&2
  exit 1
fi
ARCH="amd64"
PKG_NAME="linuxtoolkit"
STAGE="${OUT_DIR}/${PKG_NAME}_${VERSION}_${ARCH}"
DEB_FILE="${OUT_DIR}/${PKG_NAME}_${VERSION}_${ARCH}.deb"

for bin in target/release/ltk-daemon target/release/ltk-worker target/release/ltk-nearby-helper; do
  if [ ! -x "$bin" ]; then
    echo "missing release binary: $bin (run cargo build --workspace --release --offline first)" >&2
    exit 1
  fi
done

rm -rf "$STAGE" "$DEB_FILE"
mkdir -p \
  "${STAGE}/DEBIAN" \
  "${STAGE}/usr/bin" \
  "${STAGE}/usr/share/doc/${PKG_NAME}" \
  "${STAGE}/usr/share/${PKG_NAME}/gnome-extension"

install -m 0755 target/release/ltk-daemon "${STAGE}/usr/bin/ltk-daemon"
install -m 0755 target/release/ltk-worker "${STAGE}/usr/bin/ltk-worker"
install -m 0755 target/release/ltk-nearby-helper "${STAGE}/usr/bin/ltk-nearby-helper"
install -m 0644 LICENSE "${STAGE}/usr/share/doc/${PKG_NAME}/LICENSE"
install -m 0644 README.md "${STAGE}/usr/share/doc/${PKG_NAME}/README.md"
install -m 0644 docs/architecture.md "${STAGE}/usr/share/doc/${PKG_NAME}/architecture.md"
mkdir -p "${STAGE}/usr/share/${PKG_NAME}/polkit"
install -m 0644 desktop/polkit/50-linuxtoolkit-nearby-helper.rules "${STAGE}/usr/share/${PKG_NAME}/polkit/50-linuxtoolkit-nearby-helper.rules"
cp -r desktop/gnome/linuxtoolkit@linuxtoolkit.local "${STAGE}/usr/share/${PKG_NAME}/gnome-extension/"
find "${STAGE}/usr/share/${PKG_NAME}/gnome-extension" -type d -exec chmod 0755 {} +
find "${STAGE}/usr/share/${PKG_NAME}/gnome-extension" -type f -exec chmod 0644 {} +

INSTALLED_SIZE=$(du -sk "$STAGE" | awk '{print $1}')

cat > "${STAGE}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: LinuxToolKit Contributors <noreply@example.invalid>
Depends: libc6 (>= 2.35), network-manager, bluez, pkexec, dnsmasq-base
Description: Pure-Rust native Linux efficiency toolkit
 Modular Linux-native productivity suite featuring file search, clipboard
 history, screenshot/OCR/translation, media recording, optional GNOME Shell 46
 bridge extension, DAG workflow automation, unified v3 settings, and
 cross-vendor MTA nearby sharing core. Optional GNOME extension is staged under
 /usr/share/linuxtoolkit/gnome-extension and never enabled silently.
EOF

dpkg-deb --root-owner-group --build "$STAGE" "$DEB_FILE"
(cd "$OUT_DIR" && sha256sum "$(basename "$DEB_FILE")" > "$(basename "$DEB_FILE").sha256")
echo "BUILT: ${DEB_FILE}"
ls -lh "$DEB_FILE"
cat "${DEB_FILE}.sha256"
