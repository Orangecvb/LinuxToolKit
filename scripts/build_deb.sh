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
if [ -z "$OUT_DIR" ] || [ "$OUT_DIR" = "/" ]; then
  echo "refusing unsafe output directory: '$OUT_DIR'" >&2
  exit 1
fi
ARCH="$(dpkg --print-architecture 2>/dev/null || true)"
if ! printf '%s' "$ARCH" | grep -Eq '^[a-z0-9][a-z0-9-]*$'; then
  echo "cannot determine Debian architecture" >&2
  exit 1
fi
PKG_NAME="linuxtoolkit"
DEB_NAME="${PKG_NAME}_${VERSION}_${ARCH}.deb"

for bin in target/release/ltk-daemon target/release/ltk-worker target/release/ltk-nearby-helper target/release/ltk-nearby-admin target/release/ltk-font-settings target/release/ltk-hub target/release/ltk-search target/release/ltk-clipboard target/release/ltk-image; do
  if [ ! -f "$bin" ] || [ ! -x "$bin" ] || [ -L "$bin" ]; then
    echo "missing or non-regular release binary: $bin (run cargo build --workspace --release --offline --features ltk-fonts/desktop-gui,ltk-ui/desktop-gui first)" >&2
    exit 1
  fi
done
if command -v desktop-file-validate >/dev/null 2>&1; then
  desktop-file-validate desktop/org.linuxtoolkit.FontSettings.desktop
  desktop-file-validate desktop/org.linuxtoolkit.Hub.desktop
fi
for required in LICENSE README.md docs/architecture.md \
  desktop/org.linuxtoolkit.FontSettings.desktop \
  desktop/org.linuxtoolkit.Hub.desktop \
  desktop/icons/org.linuxtoolkit.Hub.svg \
  desktop/polkit/50-linuxtoolkit-nearby-helper.rules \
  desktop/systemd/ltk-nearby-recover.service \
  desktop/systemd/ltk-nearby-recover.timer \
  desktop/gnome/linuxtoolkit@linuxtoolkit.local/metadata.json \
  ui/ltk-hub-gtk/ltk-hub-gtk \
  ui/ltk-hub-gtk/ltk_hub_gtk/app.py; do
  if [ ! -f "$required" ]; then
    echo "missing packaging input: $required" >&2
    exit 1
  fi
done

mkdir -p -- "$OUT_DIR"
OUT_DIR_REAL="$(realpath -m -- "$OUT_DIR")"
if [ "$OUT_DIR_REAL" = "/" ] || [ ! -d "$OUT_DIR_REAL" ]; then
  echo "invalid output directory: $OUT_DIR_REAL" >&2
  exit 1
fi
DEB_FILE="${OUT_DIR_REAL}/${DEB_NAME}"
if [ -L "$DEB_FILE" ] || [ -L "${DEB_FILE}.sha256" ]; then
  echo "refusing symlinked package output: $DEB_FILE" >&2
  exit 1
fi

# Serialise concurrent builds targeting the same output directory.
LOCK_FILE="${OUT_DIR_REAL}/.ltk-build.lock"
if [ -L "$LOCK_FILE" ] || { [ -e "$LOCK_FILE" ] && [ ! -f "$LOCK_FILE" ]; }; then
  echo "refusing unsafe build lock path: $LOCK_FILE" >&2
  exit 1
fi
exec 9>"$LOCK_FILE"
if ! flock -w 120 9; then
  echo "timed out waiting for another package build in $OUT_DIR_REAL" >&2
  exit 1
fi

# Unique private staging dir and temporary outputs per invocation: concurrent builds cannot
# collide or clean each other, and the .deb is written outside the staging tree.
STAGE="$(mktemp -d "${OUT_DIR_REAL}/.${PKG_NAME}-stage.XXXXXX")"
chmod 0755 "$STAGE"
TMP_DEB=""
TMP_SHA=""
cleanup() {
  if [ -n "${STAGE:-}" ]; then rm -rf -- "${STAGE:?}"; fi
  if [ -n "${TMP_DEB:-}" ]; then rm -f -- "${TMP_DEB:?}"; fi
  if [ -n "${TMP_SHA:-}" ]; then rm -f -- "${TMP_SHA:?}"; fi
}
trap cleanup EXIT
TMP_DEB="$(mktemp "${OUT_DIR_REAL}/.${PKG_NAME}-deb.XXXXXX")"
TMP_SHA="$(mktemp "${OUT_DIR_REAL}/.${PKG_NAME}-sha.XXXXXX")"

mkdir -p \
  "${STAGE}/DEBIAN" \
  "${STAGE}/usr/bin" \
  "${STAGE}/usr/share/applications" \
  "${STAGE}/usr/share/icons/hicolor/scalable/apps" \
  "${STAGE}/usr/share/doc/${PKG_NAME}" \
  "${STAGE}/usr/share/${PKG_NAME}/gnome-extension" \
  "${STAGE}/usr/share/${PKG_NAME}/polkit" \
  "${STAGE}/usr/share/${PKG_NAME}/ui" \
  "${STAGE}/usr/lib/systemd/system"

install -m 0755 target/release/ltk-daemon "${STAGE}/usr/bin/ltk-daemon"
install -m 0755 target/release/ltk-font-settings "${STAGE}/usr/bin/ltk-font-settings"
install -m 0755 target/release/ltk-hub "${STAGE}/usr/bin/ltk-hub"
install -m 0755 ui/ltk-hub-gtk/ltk-hub-gtk "${STAGE}/usr/bin/ltk-hub-gtk"
install -m 0755 target/release/ltk-search "${STAGE}/usr/bin/ltk-search"
install -m 0755 target/release/ltk-clipboard "${STAGE}/usr/bin/ltk-clipboard"
install -m 0755 target/release/ltk-image "${STAGE}/usr/bin/ltk-image"
install -m 0644 desktop/org.linuxtoolkit.FontSettings.desktop "${STAGE}/usr/share/applications/org.linuxtoolkit.FontSettings.desktop"
install -m 0644 desktop/org.linuxtoolkit.Hub.desktop "${STAGE}/usr/share/applications/org.linuxtoolkit.Hub.desktop"
install -m 0644 desktop/icons/org.linuxtoolkit.Hub.svg "${STAGE}/usr/share/icons/hicolor/scalable/apps/org.linuxtoolkit.Hub.svg"
cp -R ui/ltk-hub-gtk/ltk_hub_gtk "${STAGE}/usr/share/${PKG_NAME}/ui/"
find "${STAGE}/usr/share/${PKG_NAME}/ui" -type d -name '__pycache__' -exec rm -rf {} +
find "${STAGE}/usr/share/${PKG_NAME}/ui" -type d -exec chmod 0755 {} +
find "${STAGE}/usr/share/${PKG_NAME}/ui" -type f -exec chmod 0644 {} +
install -m 0755 target/release/ltk-worker "${STAGE}/usr/bin/ltk-worker"
install -m 0755 target/release/ltk-nearby-helper "${STAGE}/usr/bin/ltk-nearby-helper"
install -m 0755 target/release/ltk-nearby-admin "${STAGE}/usr/bin/ltk-nearby-admin"
install -m 0644 LICENSE "${STAGE}/usr/share/doc/${PKG_NAME}/LICENSE"
install -m 0644 README.md "${STAGE}/usr/share/doc/${PKG_NAME}/README.md"
install -m 0644 docs/architecture.md "${STAGE}/usr/share/doc/${PKG_NAME}/architecture.md"
install -m 0644 desktop/polkit/50-linuxtoolkit-nearby-helper.rules "${STAGE}/usr/share/${PKG_NAME}/polkit/50-linuxtoolkit-nearby-helper.rules"
install -m 0644 desktop/systemd/ltk-nearby-recover.service "${STAGE}/usr/lib/systemd/system/ltk-nearby-recover.service"
install -m 0644 desktop/systemd/ltk-nearby-recover.timer "${STAGE}/usr/lib/systemd/system/ltk-nearby-recover.timer"
cp -R desktop/gnome/linuxtoolkit@linuxtoolkit.local "${STAGE}/usr/share/${PKG_NAME}/gnome-extension/"
find "${STAGE}/usr/share/${PKG_NAME}/gnome-extension" -type d -exec chmod 0755 {} +
find "${STAGE}/usr/share/${PKG_NAME}/gnome-extension" -type f -exec chmod 0644 {} +

INSTALLED_SIZE=$(du -sk "$STAGE" | awk '{print $1}')

cat > "${STAGE}/DEBIAN/control" <<PKGCTL
Package: ${PKG_NAME}
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: LinuxToolKit Contributors <noreply@example.invalid>
Depends: libc6 (>= 2.39), libgcc-s1, libssl3t64, libfontconfig1, libfreetype6, libwayland-client0, libxkbcommon0, network-manager, bluez, wpasupplicant, dbus, polkitd, pkexec, dnsmasq-base, dhcpcd-base, iproute2, systemd, fontconfig, libglib2.0-bin
Recommends: gsettings-desktop-schemas, zenity, python3, python3-gi, gir1.2-gtk-4.0, gir1.2-adw-1
Suggests: tesseract-ocr, tesseract-ocr-chi-sim, tesseract-ocr-eng, ffmpeg, wl-clipboard | xclip | xsel
Description: Pure-Rust native Linux efficiency toolkit
 Modular Linux-native productivity suite featuring file search, clipboard
 history, screenshot/OCR/translation, media recording, optional GNOME Shell 46
 bridge extension, DAG workflow automation, unified v3 settings, system font settings, and
 cross-vendor MTA nearby sharing core. Optional GNOME extension is staged under
 /usr/share/linuxtoolkit/gnome-extension and never enabled silently.
PKGCTL

cat > "${STAGE}/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = "configure" ] && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now ltk-nearby-recover.timer >/dev/null 2>&1 || true
  systemctl start --no-block ltk-nearby-recover.service >/dev/null 2>&1 || true
elif [ "$1" = "abort-remove" ] && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now ltk-nearby-recover.timer >/dev/null 2>&1 || true
fi
if [ "$1" = "configure" ] && command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications >/dev/null 2>&1 || true
fi
exit 0
POSTINST

cat > "${STAGE}/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ "$1" = "remove" ]; then
  # Verify recovery first so a failure leaves the timer and remembered rules intact.
  if [ -x /usr/bin/ltk-nearby-helper ]; then
    if ! /usr/bin/ltk-nearby-helper recover --require-clean >/dev/null 2>&1; then
      sleep 2
      if ! /usr/bin/ltk-nearby-helper recover --require-clean >/dev/null 2>&1; then
        echo "LinuxToolKit: an active nearby keep-network session or unowned P2P resource blocks safe removal; finish the transfer or run 'sudo ltk-nearby-helper recover' first." >&2
        exit 1
      fi
    fi
  fi
  if [ -d /run/systemd/system ]; then
    systemctl disable --now ltk-nearby-recover.timer >/dev/null 2>&1 || true
    systemctl stop ltk-nearby-recover.service >/dev/null 2>&1 || true
  fi
  if [ -x /usr/bin/ltk-nearby-admin ]; then
    if ! /usr/bin/ltk-nearby-admin remove-polkit-rule --all >/dev/null; then
      echo "LinuxToolKit: warning: failed to remove one or more managed polkit rules under /etc/polkit-1/rules.d" >&2
    fi
  fi
  if command -v pgrep >/dev/null 2>&1 && pgrep -x ltk-daemon >/dev/null 2>&1; then
    echo "LinuxToolKit: note: running user ltk-daemon process(es) detected; stop them with 'systemctl --user stop ltk-desktop.service' if no longer needed." >&2
  fi
fi
exit 0
PRERM

cat > "${STAGE}/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  POLICY="/etc/dbus-1/system.d/zz-ltk-nearby-keepnet.conf"
  LEGACY_POLICY_SHA256="26000a600bc68eed40e51ccf826b3caed16c8ffd5611ab9aa810154b00ad2212"
  POLICY_OWNED=0
  if [ -f "$POLICY" ] && [ ! -L "$POLICY" ]; then
    if grep -q 'Managed by LinuxToolKit ltk-nearby-helper keep-network session' "$POLICY" 2>/dev/null &&
       grep -q 'send_destination="fi.w1.wpa_supplicant1"' "$POLICY" 2>/dev/null &&
       grep -q 'send_interface="fi.w1.wpa_supplicant1"' "$POLICY" 2>/dev/null &&
       grep -q 'send_member="RemoveInterface"' "$POLICY" 2>/dev/null; then
      POLICY_OWNED=1
    elif command -v sha256sum >/dev/null 2>&1 &&
         [ "$(sha256sum "$POLICY" | awk '{print $1}')" = "$LEGACY_POLICY_SHA256" ]; then
      POLICY_OWNED=1
    fi
  fi
  if [ "$POLICY_OWNED" = "1" ]; then
    rm -- "$POLICY" || true
    if [ -d /run/systemd/system ]; then
      systemctl reload dbus >/dev/null 2>&1 || true
    fi
  fi
  rmdir /run/ltk-nearby-helper 2>/dev/null || true
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
fi
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications >/dev/null 2>&1 || true
  fi
fi
exit 0
POSTRM

chmod 0755 "${STAGE}/DEBIAN/postinst" "${STAGE}/DEBIAN/prerm" "${STAGE}/DEBIAN/postrm"

dpkg-deb --root-owner-group --build "$STAGE" "$TMP_DEB" >/dev/null
chmod 0644 "$TMP_DEB"
DEB_HASH="$(sha256sum "$TMP_DEB" | awk '{print $1}')"
printf '%s  %s\n' "$DEB_HASH" "$DEB_NAME" > "$TMP_SHA"
chmod 0644 "$TMP_SHA"
mv -f -- "$TMP_DEB" "$DEB_FILE"
TMP_DEB=""
mv -f -- "$TMP_SHA" "${DEB_FILE}.sha256"
TMP_SHA=""
echo "BUILT: ${DEB_FILE}"
ls -lh "$DEB_FILE"
cat "${DEB_FILE}.sha256"
