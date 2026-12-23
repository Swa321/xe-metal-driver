#!/bin/bash
# build_plugin_intel.sh — Reproducible build & verification of Intel-patched NVMTLDriver (GPL-3.0-only)
# Copies refs/nvidia-macos-driver/plugin/ to an isolated build tree, applies nvmtl_vk_intel_tgl_windowserver.patch,
# compiles for x86_64 macOS 15.0+ (release flavor), signs, and checks all release & Intel primary markers.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
STACK_DIR="${STACK_DIR:-$ROOT_DIR/../intel_xe_stack}"
REFS_PLUGIN="${REFS_PLUGIN:-$ROOT_DIR/../refs/nvidia-macos-driver/plugin}"
VK_HEADERS="${VK_HEADERS:-$STACK_DIR/deps/Vulkan-Headers/include}"
PATCH="${PATCH:-$STACK_DIR/nvmtl_vk_intel_tgl_windowserver.patch}"
SRC="$STACK_DIR/build/plugin/src"
OUT="$STACK_DIR/build/plugin/out"

[ -d "$REFS_PLUGIN" ] || { echo "STOP: missing plugin source at $REFS_PLUGIN"; exit 1; }
[ -d "$VK_HEADERS/vulkan" ] || { echo "STOP: missing Vulkan-Headers at $VK_HEADERS"; exit 1; }
[ -f "$PATCH" ] || { echo "STOP: missing patch at $PATCH"; exit 1; }

rm -rf "$SRC" "$OUT"
mkdir -p "$SRC" "$OUT"
cp -R "$REFS_PLUGIN/." "$SRC/"
patch -p2 -d "$SRC" < "$PATCH"

cd "$SRC"
xcrun clang -arch x86_64 -mmacosx-version-min=15.0 -bundle -fobjc-arc -O1 -DNVMTL_RELEASE=1 \
  -Wno-protocol -Wno-incomplete-implementation -Werror=unguarded-availability-new \
  -I"$VK_HEADERS" \
  -o "$OUT/NVMTLDriver" NVMTLDevice.m nvmtl_dlss.c dlss/elfhost.c dlss/lnxlibc.c \
  -framework Foundation -framework Metal -framework IOSurface -framework IOKit -framework CoreFoundation -framework MetalFX -liconv \
  2>"$OUT/build.err" \
  || { echo "COMPILE FAILED:"; grep -E 'error:' "$OUT/build.err" | head -n 30; exit 1; }

D="$OUT/NVMTLDriver"
codesign -f -s - "$D"
codesign --verify --strict "$D"

minos="$(vtool -show-build "$D" | awk '/minos/{print $2; exit}')"
[ "$minos" = "15.0" ] || { echo "STOP: minos $minos != 15.0"; exit 2; }

strings -a "$D" > "$OUT/strings.txt"
grep -q 'NVMTL_FLAVOR=release' "$OUT/strings.txt" && ! grep -q 'NVMTL_FLAVOR=dev' "$OUT/strings.txt" \
  || { echo "STOP: bad flavor marker"; exit 3; }
for pat in nvmtl-dump-request nvmtl-trace-request nvmtl-noseed nvmtl-passtime-request; do
  if grep -q -- "$pat" "$OUT/strings.txt"; then echo "STOP: leaked dev marker $pat"; exit 4; fi
done
for pat in 'Intel iGPU primary mode' 'debug.nmxaccel_primary'; do
  grep -q -- "$pat" "$OUT/strings.txt" || { echo "STOP: missing Intel marker $pat"; exit 5; }
done

echo "NVMTLDriver (Intel-patched) arch=$(lipo -archs "$D") minos=$minos size=$(stat -f %z "$D") B"
echo "  sha256:   $(shasum -a 256 "$D" | awk '{print $1}')"
echo "  uuid:     $(otool -l "$D" | awk '/uuid/{print $2; exit}')"
echo "  warnings: $(grep -c ': warning:' "$OUT/build.err" || true)"
