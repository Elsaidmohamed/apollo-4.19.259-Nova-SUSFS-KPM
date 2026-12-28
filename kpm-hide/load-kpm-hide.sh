#!/system/bin/sh
# Load kpm_hide.kpm at boot (run from ksud service.d / post-fs-data.d as root).
# Prefers ksud's KPM loader; falls back to the manager CLI if present.
MOD="$(dirname "$0")/kpm_hide.kpm"
[ -f "$MOD" ] || MOD="/data/adb/kpm/kpm_hide.kpm"
[ -f "$MOD" ] || exit 0
if command -v ksud >/dev/null 2>&1; then
  ksud kpm load "$MOD" || true
elif [ -x /data/adb/ksud ]; then
  /data/adb/ksud kpm load "$MOD" || true
fi
