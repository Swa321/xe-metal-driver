#!/bin/bash
# xe-bootguard.sh — NullMoth-parity WindowServer watchdog for Intel Xe (NMXAccel / NMIntelFB).
# Marks the boot healthy once WindowServer stays alive cleanly for WATCH_SECONDS.
# On crash-loop while debug.nmxaccel_primary=1, persists -nmxeoff (deduplicated) before rebooting.
set -euo pipefail

STATE_DIR="/Library/NMIntelXe"
LOG="$STATE_DIR/bootguard.log"
DRY_RUN="${XE_BOOTGUARD_DRY_RUN:-0}"
WATCH_SECONDS="${XE_BOOTGUARD_WATCH_SEC:-45}"
MAX_WAIT_SECONDS="${XE_BOOTGUARD_MAX_WAIT_SEC:-240}"
DIAG_DIR="/Library/Logs/DiagnosticReports"

[[ "$WATCH_SECONDS" =~ ^[0-9]+$ ]] && [ "$WATCH_SECONDS" -gt 0 ] || { echo "Invalid XE_BOOTGUARD_WATCH_SEC" >&2; exit 2; }
[[ "$MAX_WAIT_SECONDS" =~ ^[0-9]+$ ]] && [ "$MAX_WAIT_SECONDS" -ge "$WATCH_SECONDS" ] || { echo "Invalid XE_BOOTGUARD_MAX_WAIT_SEC" >&2; exit 2; }

log() {
  if [ -d "$STATE_DIR" ] && [ ! -L "$STATE_DIR" ] && [ ! -L "$LOG" ]; then
    printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >> "$LOG" 2>/dev/null || echo "$*"
  else
    echo "$*"
  fi
}

is_active() {
  [ "$(sysctl -n debug.nmxaccel_primary 2>/dev/null || echo 0)" = "1" ]
}

count_ws_ips_since() {
  local marker="$1"
  [ -d "$DIAG_DIR" ] || { echo 0; return; }
  { find "$DIAG_DIR" -maxdepth 1 -name 'WindowServer*.ips' -newer "$marker" 2>/dev/null || true; } | wc -l | tr -d ' '
}

persist_disable_flag() {
  local ok=0
  if nvram "nmx-xe-disable=1" 2>/dev/null; then
    ok=1
  fi
  local cur=""
  cur="$(nvram boot-args 2>/dev/null | sed 's/^boot-args[[:space:]]*//' | xargs || true)"
  case " $cur " in
    *" -nmxeoff "*) ok=1 ;;
    *)
      local next="${cur:+$cur }-nmxeoff"
      if nvram "boot-args=$next" 2>/dev/null; then
        ok=1
      fi
      ;;
  esac
  [ "$ok" -eq 1 ]
}

if [ "$DRY_RUN" = "1" ]; then
  echo "xe-bootguard: DRY_RUN OK (watch=${WATCH_SECONDS}s max=${MAX_WAIT_SECONDS}s active=$(is_active && echo 1 || echo 0))"
  exit 0
fi

[ "$(id -u)" -eq 0 ] || { echo "xe-bootguard must run as root" >&2; exit 1; }
[ ! -L "$STATE_DIR" ] || { echo "Refusing symlink $STATE_DIR" >&2; exit 1; }
install -d -o root -g wheel -m 0755 "$STATE_DIR"

MARKER="$(mktemp "$STATE_DIR/.bootguard.XXXXXX")"
trap 'rm -f "$MARKER"' EXIT

start_ts="$(date +%s)"
alive_since=0
last_pid=""
pid_changes=0

while true; do
  now="$(date +%s)"
  # Guard against backwards NTP jumps
  if [ "$now" -lt "$start_ts" ]; then start_ts="$now"; fi
  if [ "$alive_since" -gt "$now" ]; then alive_since="$now"; fi
  if [ $((now - start_ts)) -ge "$MAX_WAIT_SECONDS" ]; then
    log "timeout waiting for healthy WindowServer (${MAX_WAIT_SECONDS}s)"
    exit 1
  fi

  ws_pid="$(pgrep -x WindowServer 2>/dev/null | head -n1 || true)"
  if [ -n "$ws_pid" ]; then
    if [ "$ws_pid" != "$last_pid" ]; then
      last_pid="$ws_pid"
      alive_since="$now"
      pid_changes=$((pid_changes + 1))
    fi
    ips_count="$(count_ws_ips_since "$MARKER")"
    if [ "$ips_count" -ge 3 ] || [ "$pid_changes" -ge 4 ]; then
      if is_active; then
        if persist_disable_flag; then
          log "CRASH-LOOP detected (ips=$ips_count pids=$pid_changes); disable flag persisted; rebooting once"
          shutdown -r now
          exit 2
        else
          log "CRITICAL: CRASH-LOOP detected (ips=$ips_count pids=$pid_changes) but failed to persist disable flag; refusing reboot loop"
          exit 3
        fi
      fi
    fi
    if [ $((now - alive_since)) -ge "$WATCH_SECONDS" ] && [ "$ips_count" -eq 0 ]; then
      log "OK: WindowServer PID $ws_pid stayed up ${WATCH_SECONDS}s cleanly; marking boot good"
      nvram -d nmx-xe-starts 2>/dev/null || true
      nvram nmx-xe-ok=1 2>/dev/null || true
      exit 0
    fi
  else
    alive_since=0
    last_pid=""
  fi
  sleep 2
done
