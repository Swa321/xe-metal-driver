#!/bin/bash
# build_translator.sh — Reproducible build & verification of libnvmtl_translate.dylib (metal2vulkan, LGPL-3.0-or-later)
# Builds from refs/nvidia-macos-driver/translator WITHOUT modifying upstream refs.
# Usage: bash scripts/build_translator.sh [refs_dir] [out_dir]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REFS_DIR="${1:-$ROOT_DIR/../refs/nvidia-macos-driver}"
OUT_DIR="${2:-$ROOT_DIR/../intel_xe_stack/build/xlate}"

TRANS_DIR="$(cd "$REFS_DIR/translator" && pwd)"
CARGO_BIN="${CARGO_BIN:-$HOME/.cargo/bin/cargo}"
[ -x "$CARGO_BIN" ] || { echo "STOP: cargo not found at $CARGO_BIN"; exit 1; }
[ -f "$TRANS_DIR/wrapper/Cargo.toml" ] || { echo "STOP: missing $TRANS_DIR/wrapper/Cargo.toml"; exit 1; }

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

export RUSTFLAGS="--remap-path-prefix=$TRANS_DIR=/src --remap-path-prefix=$HOME/.cargo=/cargo --remap-path-prefix=$HOME=/build"
"$CARGO_BIN" build --offline --release \
  --manifest-path "$TRANS_DIR/wrapper/Cargo.toml" \
  --target-dir "$OUT_DIR/target"

D="$OUT_DIR/libnvmtl_translate.dylib"
cp "$OUT_DIR/target/release/libnvmtl_translate.dylib" "$D"
strip -S "$D"
install_name_tool -id @rpath/libnvmtl_translate.dylib "$D"
codesign -f -s - "$D"
codesign --verify --strict "$D"

echo "arch: $(lipo -archs "$D")"
echo "size: $(stat -f %z "$D") B"
echo "sha256: $(shasum -a 256 "$D" | awk '{print $1}')"
echo "uuid: $(otool -l "$D" | awk '/uuid/{print $2; exit}')"

miss=0
for marker in NVMTL_NO_BINDLESS_ALL NVMTL_NO_TIER2; do
  if [ "$(strings -a "$D" | grep -c -- "$marker" || true)" -lt 1 ]; then
    echo "MISSING marker: $marker"
    miss=$((miss + 1))
  fi
done
leaked="$(strings -a "$D" | grep -cE '/Users/|/Volumes/' || true)"
if [ "$leaked" -ne 0 ]; then
  echo "LEAKED $leaked host path(s) in $D"
  miss=$((miss + 1))
fi
[ "$miss" -eq 0 ] || exit 4

python3 - "$D" <<'PY'
import ctypes, sys
lib = ctypes.CDLL(sys.argv[1])
lib.nvmtl_translate_set_caps(0)
lib.nvmtl_translate_set_raster_sample_count(1)
assert hasattr(lib, "nvmtl_translate")
assert hasattr(lib, "nvmtl_translate_free")
print("dlopen smoke check: OK")
PY
