#!/bin/bash
# xe-status.sh — Unified Intel Xe + NullMoth health & parity reporter.
set -uo pipefail

echo "=== OS & Host ==="
sw_vers
echo "Free disk (/): $(df -h / | awk 'NR==2{print $4}')"
echo "boot-args: $(nvram boot-args 2>/dev/null | sed 's/^boot-args[[:space:]]*//')"

echo ""
echo "=== Loaded Graphics Kexts ==="
kmutil showloaded --list-only 2>/dev/null | grep -iE "AppleIntelTGL|WhateverXe|NVRM|NVAccel|NMIntel|NMXAccel|NMDRM" || kextstat 2>/dev/null | grep -iE "AppleIntelTGL|WhateverXe|NVRM|NVAccel|NMIntel|NMXAccel|NMDRM" || echo "(unavailable)"

echo ""
echo "=== Driver Sysctls ==="
for k in debug.nmxaccel_primary debug.nvaccel_headless debug.nmhybrid debug.nmintelfb_step debug.nmintelfb_dmc debug.nmintelfb_dmc_want debug.nmintelfb_backlight; do
  printf "  %-28s = %s\n" "$k" "$(sysctl -n "$k" 2>/dev/null || echo unset)"
done

echo ""
echo "=== Installed Display Overrides ==="
FOUND=0
for base in "/Library/Displays/Contents/Resources/Overrides" "/Library/Displays/Overrides"; do
  if [ -d "$base" ]; then
    while IFS= read -r -d '' f; do
      FOUND=1
      echo "  $f  sha256=$(shasum -a 256 "$f" | awk '{print $1}')"
    done < <(find "$base" -type f -name 'DisplayProductID-*' -print0 2>/dev/null)
  fi
done
[ "$FOUND" -eq 0 ] && echo "  (none installed)"

echo "  Bootguard log tail:"
tail -n 3 /Library/NMIntelXe/bootguard.log 2>/dev/null || echo "    (no bootguard log yet)"
