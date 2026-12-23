# Mesa `26.3.0-rc3` ANV macOS `x86_64` Build Strategy

## Why Homebrew Is NOT Installed Locally on This Machine
Checked live against `formulae.brew.sh` on 2026-12-23:
- `llvm` (`23.1.8`): bottles only for `arm64_golden_gate`, `arm64_tahoe`, `arm64_sequoia`, `arm64_linux`, `x86_64_linux` — **no `x86_64` macOS bottle**.
- `spirv-llvm-translator` (`23.1.4`): **no `x86_64` macOS bottle**.
- `pkgconf` (`3.0.11`): **no `x86_64` macOS bottle**.

Compiling LLVM 23 from source on an `i5-11300H` (4C/8T, 8 GB RAM) would thrash/OOM and take hours.

## Clean Workaround (Matches How Upstream Cross-Builds Mesa)
Mesa `src/intel/shaders/meson.build` only invokes `mesa_clc` + `vtn_bindgen2` to compile **7 small `.cl` helper files** (`dgc.cl`, `dgc_debug.cl`, `generate.cl`, `generate_draws.cl`, `generate_draws_iris.cl`, `query_copy.cl`, `util.cl`) into **architecture-independent SPIR-V** (`intel_gfx120_shaders.spv`).

1. Build `mesa_clc` + `vtn_bindgen2` **once** on a Linux `x86_64` CI runner (e.g. GitHub Actions `ubuntu-latest`) or Apple Silicon Mac where `llvm` + `spirv-llvm-translator` bottles exist, and generate `intel_gfx*_shaders_binding.{cpp,h}` (or `intel_gfx120_shaders.spv`).
2. Pass `-Dmesa-clc=system` (or pre-generated binding files) locally on this `i5-11300H` with `-Dllvm=disabled -Dintel-rt=disabled -Dzstd=disabled`.
3. Wire `mesa_anv/nmx_xe_anv_glue.{h,c}` into `src/intel/vulkan/anv_kmd_backend.c` (`INTEL_KMD_TYPE_NMX_XE`) and export `nvmtl_nvk_stage_import` + `nvmtl_nvk_surface_dirty` once Stage 5 `NMXAccel` lands.
