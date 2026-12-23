#!/bin/bash
# build.sh <out dir> -> <out>/NMIntelXeDRM.kext (compiles against active macOS SDK Kernel.framework)
set -euo pipefail
cd "$(dirname "$0")"
OUT="${1:-../../build/kexts}"
SDK="$(xcrun --sdk macosx --show-sdk-path)"
K="$SDK/System/Library/Frameworks/Kernel.framework/Headers"
[ -d "$K" ] || { echo "STOP: no Kernel.framework headers in $SDK"; exit 1; }
mkdir -p "$OUT/NMIntelXeDRM.kext/Contents/MacOS"
FLAGS=(-arch x86_64 -mmacosx-version-min=15.0 -fapple-kext -mkernel -nostdinc -isysroot "$SDK"
       -I"$K" -I../../include
       -DKERNEL -DKERNEL_PRIVATE -DDRIVER_PRIVATE -DAPPLE -DNeXT
       -std=c++17 -fno-rtti -fno-exceptions -fno-builtin -fno-common -O2
       -Wall -Wextra -Werror -Wno-unused-parameter -g0
       -Wno-deprecated-declarations -Wno-inconsistent-missing-override)
xcrun clang++ "${FLAGS[@]}" -c NMIntelXeDRM.cpp -o "$OUT/NMIntelXeDRM.o"
xcrun clang++ -arch x86_64 -mmacosx-version-min=15.0 -fapple-kext -nostdlib -Xlinker -kext \
  -lkmodc++ -lkmod -lcc_kext "$OUT/NMIntelXeDRM.o" -o "$OUT/NMIntelXeDRM.kext/Contents/MacOS/NMIntelXeDRM"
cp Info.plist "$OUT/NMIntelXeDRM.kext/Contents/Info.plist"
plutil -lint "$OUT/NMIntelXeDRM.kext/Contents/Info.plist"
echo "NMIntelXeDRM $(shasum -a 256 "$OUT/NMIntelXeDRM.kext/Contents/MacOS/NMIntelXeDRM" | cut -c1-16) $(stat -f %z "$OUT/NMIntelXeDRM.kext/Contents/MacOS/NMIntelXeDRM") B"
echo "  kmod_info:   $(nm "$OUT/NMIntelXeDRM.kext/Contents/MacOS/NMIntelXeDRM" | grep -c '_kmod_info')"
echo "  metaclasses: $(nm "$OUT/NMIntelXeDRM.kext/Contents/MacOS/NMIntelXeDRM" | grep -c 'gMetaClass')"
