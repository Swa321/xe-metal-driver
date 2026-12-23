// xe_caps_tgl.h — Honest Intel Tiger Lake 8086:9A49 (Gen12 Xe-LP, Display v12) capability profile
// Used by plugin/ adapter, NMXAccel telemetry, and parity tests.
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

struct nmx_xe_gpu_profile {
    uint16_t vendor_id;
    uint16_t device_id;
    const char *name;
    uint8_t  gen;
    uint8_t  display_ver;
    uint8_t  max_eus;
    uint8_t  max_display_heads;

    // Metal API exposure (honest — never advertise unsupported HW features as native HW)
    bool supports_mac2;
    bool supports_common3;
    bool supports_metal3_via_anv;   // true ONLY when backed by Mesa ANV + translator
    bool supports_metal4_frontend;  // NVMTLMetal4.m adapter layer on macOS 26
    uint8_t argbuf_tier;            // 2 with ANV descriptor indexing
    bool supports_bc_textures;
    bool supports_32bit_msaa;
    bool supports_fp16;
    bool supports_hw_raytracing;    // false on TGL Xe-LP
    bool supports_hw_mesh_shaders;  // false on TGL Xe-LP

    // Vulkan target
    uint32_t vulkan_api_major;
    uint32_t vulkan_api_minor;

    // QuickSync / Media (Gen12 VDBox + VDEnc)
    bool hw_decode_h264;
    bool hw_decode_hevc;
    bool hw_decode_hevc10;
    bool hw_decode_vp9;             // Gen12 HW capable (pending VA/VT plugin)
    bool hw_decode_av1;             // Gen12 HW capable (pending VA/VT plugin)
    bool hw_encode_h264;
    bool hw_encode_hevc;            // Gen12 VDEnc capable (NOT in WhateverXe donor!)
    bool hw_encode_prores;          // false

    // Display v12
    bool supports_edp;
    bool supports_combo_hdmi;
    bool supports_tc_dp_alt;
    bool supports_rgb_edid_enforce;
    bool supports_hidpi;
    bool supports_hw_vblank_irq;
    bool supports_atomic_pageflip;
    bool supports_pch_pwm_backlight;
    bool supports_vrr;              // hardware supports eDP VRR where panel allows

    // Power / Firmware
    bool supports_dmc;
    bool supports_guc_slpc;
    bool supports_huc;
    bool supports_rc6;

    // Memory budgets tuned for 8 GB DDR4 laptop
    uint32_t max_working_set_mb;
    uint32_t shader_cache_cap_mb;
    uint32_t min_stolen_mem_mb;
    uint32_t recommended_stolen_mem_mb;
};

static inline struct nmx_xe_gpu_profile nmx_xe_profile_tgl_9a49(uint64_t host_ram_bytes) {
    // Scale unified working set conservatively on 8 GB hosts to prevent Tahoe WindowServer swap thrash.
    uint32_t host_mb = (uint32_t)(host_ram_bytes / (1024ull * 1024ull));
    uint32_t working_set_mb = (host_mb <= 8192u) ? 1536u :
                              (host_mb <= 16384u) ? 3072u : 6144u;
    uint32_t cache_cap_mb   = (host_mb <= 8192u) ? 256u : 512u;

    struct nmx_xe_gpu_profile p = {};
    p.vendor_id = 0x8086u;
    p.device_id = 0x9A49u;
    p.name = "Intel Iris Xe Graphics (TGL-H35 Xe-LP)";
    p.gen = 12;
    p.display_ver = 12;
    p.max_eus = 96;
    p.max_display_heads = 3;

    p.supports_mac2 = true;
    p.supports_common3 = true;
    p.supports_metal3_via_anv = true;
    p.supports_metal4_frontend = true;
    p.argbuf_tier = 2;
    p.supports_bc_textures = true;
    p.supports_32bit_msaa = true;
    p.supports_fp16 = true;
    p.supports_hw_raytracing = false;
    p.supports_hw_mesh_shaders = false;

    p.vulkan_api_major = 1;
    p.vulkan_api_minor = 3;

    p.hw_decode_h264 = true;
    p.hw_decode_hevc = true;
    p.hw_decode_hevc10 = true;
    p.hw_decode_vp9 = true;
    p.hw_decode_av1 = true;
    p.hw_encode_h264 = true;
    p.hw_encode_hevc = true;
    p.hw_encode_prores = false;

    p.supports_edp = true;
    p.supports_combo_hdmi = true;
    p.supports_tc_dp_alt = true;
    p.supports_rgb_edid_enforce = true;
    p.supports_hidpi = true;
    p.supports_hw_vblank_irq = true;
    p.supports_atomic_pageflip = true;
    p.supports_pch_pwm_backlight = true;
    p.supports_vrr = true;

    p.supports_dmc = true;
    p.supports_guc_slpc = true;
    p.supports_huc = true;
    p.supports_rc6 = true;

    p.max_working_set_mb = working_set_mb;
    p.shader_cache_cap_mb = cache_cap_mb;
    p.min_stolen_mem_mb = 60u;
    p.recommended_stolen_mem_mb = 96u;
    return p;
}

#ifdef __cplusplus
}
#endif
