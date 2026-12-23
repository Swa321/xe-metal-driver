#!/bin/bash
# xe-backlight.sh — NullMoth-parity atomic 16-bit PCH PWM brightness persistence for Intel Xe.
set -euo pipefail

STATE_DIR="/Library/NMIntelXe"
LEVEL_FILE="$STATE_DIR/backlight.level"
NVRAM_KEY="7C436110-AB2A-4BBB-A880-FE41995C9F82:nmx-xe-backlight"
DRY_RUN="${XE_BACKLIGHT_DRY_RUN:-0}"
LAST_SAVED=""

parse_level() {
  local raw="$1"
  if [[ "$raw" =~ ^[0-9]{1,5}$ ]]; then
    local val=$((10#$raw))
    if [ "$val" -ge 0 ] && [ "$val" -le 65535 ]; then
      echo "$val"
      return 0
    fi
  fi
  return 1
}

save_level() {
  local raw lvl tmp
  raw="$(sysctl -n debug.nmintelfb_backlight 2>/dev/null || true)"
  lvl="$(parse_level "$raw" || true)"
  [ -n "$lvl" ] || return 0
  # Write only on delta to avoid unnecessary SPI NVRAM flash wear.
  [ "$lvl" != "$LAST_SAVED" ] || return 0
  [ ! -L "$STATE_DIR" ] && [ ! -L "$LEVEL_FILE" ] || return 1
  install -d -o root -g wheel -m 0755 "$STATE_DIR"
  tmp="$(mktemp "$STATE_DIR/.backlight.XXXXXX")"
  printf '%s\n' "$lvl" > "$tmp"
  chmod 0644 "$tmp"
  chown root:wheel "$tmp"
  mv -f "$tmp" "$LEVEL_FILE"
  nvram "${NVRAM_KEY}=${lvl}" 2>/dev/null || true
  LAST_SAVED="$lvl"
}

restore_level() {
  local raw="" lvl=""
  if [ -f "$LEVEL_FILE" ] && [ ! -L "$LEVEL_FILE" ]; then
    raw="$(head -c 16 "$LEVEL_FILE" | tr -d '[:space:]')"
    lvl="$(parse_level "$raw" || true)"
  fi
  if [ -z "$lvl" ]; then
    raw="$(nvram "$NVRAM_KEY" 2>/dev/null | awk '{print $2}' || true)"
    lvl="$(parse_level "$raw" || true)"
  fi
  [ -n "$lvl" ] || return 0
  # Clamp minimum to 5% (3277 / 65535) so a bad write never blacks out the laptop panel.
  [ "$lvl" -lt 3277 ] && lvl=3277
  if ! sysctl -w "debug.nmintelfb_backlight_restore=${lvl}" >/dev/null 2>&1; then
    echo "xe-backlight: warning: debug.nmintelfb_backlight_restore sysctl unavailable" >&2
  fi
  LAST_SAVED="$lvl"
}

if [ "$DRY_RUN" = "1" ]; then
  echo "xe-backlight: DRY_RUN OK (level_file=$LEVEL_FILE)"
  exit 0
fi

[ "$(id -u)" -eq 0 ] || { echo "xe-backlight must run as root" >&2; exit 1; }
trap 'save_level || true; exit 0' TERM INT
restore_level
while true; do
  save_level || true
  sleep 30 &
  wait $! || true
done
