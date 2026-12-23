#!/bin/bash
# xe-recover.sh — One-boot recovery & rollback trigger (NullMoth nullmoth-recover.sh parity).
set -euo pipefail

ACTION="${1:-check}"
DRY_RUN="${XE_RECOVER_DRY_RUN:-0}"

add_nmxeoff() {
  local cur next
  cur="$(nvram boot-args 2>/dev/null | sed 's/^boot-args[[:space:]]*//' | xargs || true)"
  case " $cur " in
    *" -nmxeoff "*) return 0 ;;
    *)
      next="${cur:+$cur }-nmxeoff"
      nvram "boot-args=$next"
      ;;
  esac
}

remove_nmxeoff() {
  local cur next=""
  cur="$(nvram boot-args 2>/dev/null | sed 's/^boot-args[[:space:]]*//' | xargs || true)"
  for tok in $cur; do
    [ "$tok" = "-nmxeoff" ] && continue
    next="${next:+$next }$tok"
  done
  if [ -n "$next" ]; then
    nvram "boot-args=$next"
  else
    nvram -d boot-args 2>/dev/null || true
  fi
}

if [ "$DRY_RUN" = "1" ]; then
  echo "xe-recover: DRY_RUN OK (action=$ACTION)"
  exit 0
fi

[ "$(id -u)" -eq 0 ] || { echo "xe-recover must run as root" >&2; exit 1; }

case "$ACTION" in
  check)
    flag="$(nvram nmx-xe-remove 2>/dev/null | awk '{print $2}' || true)"
    if [ "$flag" = "1" ]; then
      echo "xe-recover: nmx-xe-remove=1 detected; disabling NMXAccel/NMIntelFB"
      nvram nmx-xe-disable=1
      add_nmxeoff
      nvram -d nmx-xe-remove
      exit 0
    fi
    echo "xe-recover: no recovery flag set"
    ;;
  arm)
    echo "xe-recover: arming one-boot disable (-nmxeoff)"
    nvram nmx-xe-disable=1
    add_nmxeoff
    ;;
  clear)
    remove_nmxeoff
    nvram -d nmx-xe-disable 2>/dev/null || true
    echo "xe-recover: cleared nmx-xe-disable and -nmxeoff"
    ;;
  *)
    echo "Usage: $0 {check|arm|clear}" >&2
    exit 2
    ;;
esac
