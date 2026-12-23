# xe-metal-driver — Modern Intel Xe-LP (`8086:9A49`) Metal 3/4 + Smooth Tahoe Stack

Architecture modeled directly on **NullMoth** (`refs/nvidia-macos-driver`, `GPL-3.0-only` / `LGPL-3.0-or-later` / `MIT`) + **WhateverXe** (`refs/WhateverXe`, `BSD-3-Clause`):

```
macOS Metal 3/4 / WindowServer / CoreAnimation
   └── NVMTLDriver.bundle (reused + plugin patch)
          └── libnvmtl_translate.dylib (AIR -> SPIR-V, LGPL-3.0)
                 └── Mesa ANV (libvulkan_intel.dylib + plugin/intel_icd.json)
                        └── NMDRM + NMIntelAccel (include/nmx_xe_uapi.h)
                               └── Intel Tiger Lake 8086:9A49 GT/VDBox/VDEnc
Display v12: NMIntelFB (eDP + combo HDMI + HW VBLANK IRQ + PWM backlight) + NMIntelAGDC
```

## Status (Honest Engineering Ledger)
- **Built & test-verified TODAY (`cmake` + `ctest`):**
  - `include/nmx_xe_uapi.h` — Versioned, overflow-safe XNU ↔ ANV ioctl & `IOSurface` zero-copy ABI contract (`static_assert` verified).
  - `include/xe_caps_tgl.h` — Honest Tiger Lake `8086:9A49` Gen12 capability profile + 8 GB RAM budget scaling.
  - `include/xe_display12_core.h` — Combo HDMI wiring validator, bounded GMBUS/DDC polling, Pipe A–D VBLANK/atomic flip IRQ state machine, EDID RGB-only (`0xe2`/`0x00`) sanitizer, PCH PWM backlight clamping & 16-bit persistence.
  - `plugin/intel_icd.json` + `../intel_xe_stack/nvmtl_vk_intel_tgl_windowserver.patch` (dry-run verified against upstream `nvidia-macos-driver`).
  - `scripts/{xe-bootguard.sh,xe-backlight.sh,xe-recover.sh,xe-status.sh,xe_edid_tool.py}` — NullMoth-parity safety, brightness persistence, recovery, health, and EDID tools.
  - `kexts/{NMIntelAccel,NMIntelAGDC}/Info.plist` — matching personalities aligned with NullMoth.
  - `tests/{test_uapi_and_caps.cpp,test_display12_core.cpp,test_bridge_logic.mm}` — passing automated tests.
- **Multi-month implementation phases (not yet compiling as live kexts/ICD):**
  - Porting Linux `i915`/`xe` GT/GEM/PPGTT/GuC/HuC/SLPC into `NMIntelAccel`/`NMDRM` (`MacKernelSDK` + `Lilu` + iterative hardware testing required).
  - Cross-building Mesa `26.3.0-rc3` **ANV** (`libvulkan_intel.dylib`) for `x86_64` macOS against `nmx_xe_uapi.h` (`meson` + `rustc`/`cargo` + LLVM required).
  - Wiring real Gen12 `VDBox`/`VDEnc` HEVC encode + AV1 decode into VideoToolbox.
  - **NullMoth parity backlog (tracked from upstream docs & reviewer audit):**
    1. S3 sleep/wake display & GPU resume replay (`nm_hybrid_resume.h` / power wells, CDCLK, DPLL, combo PHY, VBT/AUX link train, GGTT PTE restore)
    2. Type-C / external DP-alt bring-up (`nm_hybrid_tc.h`, Dekel PHY, DBUF watermarks, hot-plug lifecycle)
    3. DMC firmware pinned `linux-firmware` fetch/SHA-256 verify/load pipeline
    4. Out-of-process AIR disassembler (`nvmtl-air-dis`) + isolated LLVM 21.1.8 C-only runtime
    5. Installer/uninstaller/package integrity gate (`check_package.sh`, `sums_complete.sh`), boot-picker recovery EFI tool, `LaunchDaemon` plists
    6. Telemetry CLI (`nvmtl-smi` parity over `nmx_xe_telemetry`), boost/TDP/max-power policy switches
    7. Multi-GPU / per-process GPU policy + D3cold ACPI `_OFF`/`_ON` idle power-down
    8. Display audio (HDMI/DP HDA + ELD, `NMHDA.kext`)
    9. ANV `VK_EXT_metal_surface` WSI, Safari WebGL GPU-copy workaround, flat-frame flicker guard, copy-path fallback boot-arg, step breadcrumbs
    10. PII-scrubbing crash report generator & fuzz fixtures (corrupted EDID/DMC/VBT)
