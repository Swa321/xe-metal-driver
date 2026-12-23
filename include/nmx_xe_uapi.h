// nmx_xe_uapi.h — Versioned XNU <-> Mesa ANV / NVMTLDriver UAPI contract for Intel Xe-LP (Tiger Lake 8086:9A49)
// Extends NullMoth's NMDRM (/dev/dri/cardN, /dev/dri/renderD128+) with xe-compatible GT/VM/exec/sync/IOSurface ABI.
// Compiles cleanly as pure C11/C17/C23 (Mesa ANV) AND C++20 (XNU/tests) with zero implicit padding.
// SPDX-License-Identifier: GPL-3.0-only OR MIT
#pragma once

#include <stdint.h>
#include <stddef.h>
#ifndef KERNEL
#include <limits.h>
#endif

#ifdef __APPLE__
#include <sys/ioccom.h>
#endif

#if defined(__cplusplus)
#define NMX_STATIC_ASSERT(expr, msg) static_assert((expr), msg)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define NMX_STATIC_ASSERT(expr, msg) _Static_assert((expr), msg)
#else
#define NMX_STATIC_ASSERT(expr, msg) typedef char nmx_sa_dummy[(expr) ? 1 : -1]
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define NMX_XE_ABI_MAJOR        1u
#define NMX_XE_ABI_MINOR        1u
#define NMX_XE_VENDOR_INTEL     0x8086u
#define NMX_XE_DEVICE_TGL_GT2   0x9A49u

#define NMX_XE_PAGE_SIZE        4096ull
#define NMX_XE_MAX_BO_SIZE      (2048ull * 1024ull * 1024ull)   // 2 GiB safety ceiling on 8 GB RAM host
#define NMX_XE_MAX_BIND_OPS     1024u
#define NMX_XE_MAX_SYNCS        64u
#define NMX_XE_MAX_BATCHES      16u
#define NMX_XE_MAX_DIM          16384u
#define NMX_XE_MAX_PLANE_STRIDE (0x7FFu * 64u)                  // Display v12 PLANE_STRIDE max (131008 bytes)
#define NMX_XE_MAX_SYNC_WAIT_NS (5000000000ll)                  // 5 s cap per userspace wait
#define NMX_XE_PPGTT_BITS       48u
#define NMX_XE_PPGTT_LIMIT      (1ull << NMX_XE_PPGTT_BITS)

// Engine classes (matches Linux xe DRM semantics)
enum nmx_xe_engine_class {
    NMX_XE_ENGINE_RENDER  = 0,  // RCS0 (3D / compute / compositing)
    NMX_XE_ENGINE_COPY    = 1,  // BCS0 (blitter / fast clear / DMA)
    NMX_XE_ENGINE_VDECODE       = 2,  // VCS0/VCS1 (VDBox QuickSync decode & VDEnc encode)
    NMX_XE_ENGINE_VIDEO_ENHANCE = 3,  // VECS0 (Video Enhance / SFC; matches Linux xe_drm.h class 3)
    NMX_XE_ENGINE_COMPUTE       = 4,  // CCS (if present; TGL Xe-LP shares RCS)
    NMX_XE_ENGINE_COUNT   = 5
};

// Priority levels (NullMoth Game Mode / WindowServer responsiveness parity)
enum nmx_xe_queue_priority {
    NMX_XE_PRIO_LOW       = 0,
    NMX_XE_PRIO_NORMAL    = 1,
    NMX_XE_PRIO_HIGH      = 2,  // Interactive Metal / games
    NMX_XE_PRIO_REALTIME  = 3   // WindowServer / compositor only (root/privileged)
};

// BO placement & caching flags
#define NMX_XE_BO_FLAG_SYSTEM       (1u << 0)   // Unified system memory (all Xe-LP Tiger Lake)
#define NMX_XE_BO_FLAG_SCANOUT      (1u << 1)   // Eligible for Display v12 plane scanout
#define NMX_XE_BO_FLAG_WC           (1u << 2)   // Write-combined CPU mapping
#define NMX_XE_BO_FLAG_CACHED       (1u << 3)   // Write-back snooped CPU mapping
#define NMX_XE_BO_FLAG_SHARED       (1u << 4)   // Cross-process / IOSurface-backed
#define NMX_XE_BO_FLAG_VALID_MASK   0x1Fu

// VM bind operations
enum nmx_xe_vm_bind_op {
    NMX_XE_VM_BIND_MAP      = 0,
    NMX_XE_VM_BIND_UNMAP    = 1,
    NMX_XE_VM_BIND_PREFETCH = 2
};

// Syncobj flags
#define NMX_XE_SYNC_FLAG_SIGNAL     (1u << 0)
#define NMX_XE_SYNC_FLAG_TIMELINE   (1u << 1)
#define NMX_XE_SYNC_FLAG_VALID_MASK 0x03u

// IOSurface tiling modifiers
#define NMX_XE_MOD_LINEAR               0ull
#define NMX_XE_MOD_X_TILED              1ull
#define NMX_XE_MOD_Y_TILED              2ull
#define NMX_XE_MOD_Y_TILED_GEN12_RC_CCS 3ull
#define NMX_XE_MOD_Y_TILED_GEN12_MC_CCS 4ull

// Common macOS IOSurface FourCC codes
#define NMX_XE_FOURCC_BGRA  0x42475241u   // 'BGRA' (4 B/px)
#define NMX_XE_FOURCC_RGBA  0x52474241u   // 'RGBA' (4 B/px)
#define NMX_XE_FOURCC_L10R  0x6C313072u   // 'l10r' RGB10A2 (4 B/px)
#define NMX_XE_FOURCC_RGHA  0x52476841u   // 'RGhA' RGBA16F (8 B/px)
#define NMX_XE_FOURCC_420V  0x34323076u   // '420v' NV12 video-range (plane0: 1B/px, plane1: 2B/px half-res)
#define NMX_XE_FOURCC_420F  0x34323066u   // '420f' NV12 full-range
#define NMX_XE_FOURCC_X420  0x78343230u   // 'x420' P010 10-bit (plane0: 2B/px, plane1: 4B/px half-res)

// Error/reset states reported by query & telemetry
enum nmx_xe_reset_reason {
    NMX_XE_RESET_NONE       = 0,
    NMX_XE_RESET_RCS_HANG   = 1,
    NMX_XE_RESET_BCS_HANG   = 2,
    NMX_XE_RESET_VCS_HANG   = 3,
    NMX_XE_RESET_PAGE_FAULT = 4,
    NMX_XE_RESET_WATCHDOG   = 5
};

// --- ABI structs (explicit 64-bit layout, zero implicit padding on x86_64/arm64/i386) ---

struct nmx_xe_device_info {
    uint32_t abi_major;
    uint32_t abi_minor;
    uint16_t vendor_id;
    uint16_t device_id;
    uint16_t subvendor_id;
    uint16_t subdevice_id;
    uint8_t  revision_id;
    uint8_t  display_ver;       // 12 for Tiger Lake
    uint8_t  gt_type;           // 2 for TGL GT2 (96 EU max)
    uint8_t  eu_count;          // probed runtime EU count
    uint32_t flags;             // bit0: guc_active, bit1: huc_active, bit2: dmc_active, bit3: primary_ws
    uint64_t total_stolen_bytes;
    uint64_t usable_sysmem_bytes;
    uint64_t ppgtt_size_bytes;
    uint32_t engine_mask;       // bit per nmx_xe_engine_class
    uint32_t max_display_heads; // 3..4
    uint32_t min_freq_mhz;
    uint32_t max_freq_mhz;
    uint64_t timestamp_freq_hz; // CS_TIMESTAMP frequency (typically 19.2 MHz on TGL)
};

struct nmx_xe_bo_create {
    uint64_t size_bytes;        // input: page-aligned, <= NMX_XE_MAX_BO_SIZE
    uint32_t flags;             // input: NMX_XE_BO_FLAG_*
    uint32_t vm_id;             // input: 0 for shared/global, else VM ID
    uint32_t handle;            // output: opaque BO handle
    uint32_t reserved;          // must be 0
    uint64_t mmap_offset;       // output: reserved (0 on XNU; use NMX_XE_IOC_BO_MAP / BO_UNMAP)
};

struct nmx_xe_bo_map {
    uint32_t handle;            // input: BO handle owned by caller
    uint32_t flags;             // input: bit0 = read_only
    uint64_t offset;            // input: page-aligned byte offset into BO
    uint64_t length;            // input: page-aligned length, or 0 for (bo_size - offset)
    uint64_t user_addr;         // output: mapped virtual address in caller task
};

struct nmx_xe_bo_unmap {
    uint32_t handle;            // input: BO handle owned by caller
    uint32_t reserved;          // must be 0
    uint64_t user_addr;         // input: user_addr returned by NMX_XE_IOC_BO_MAP
};

struct nmx_xe_bo_destroy {
    uint32_t handle;
    uint32_t reserved;
};

struct nmx_xe_vm_create {
    uint32_t flags;             // bit0: scratch_page
    uint32_t vm_id;             // output
};

struct nmx_xe_vm_bind_entry {
    uint32_t op;                // nmx_xe_vm_bind_op
    uint32_t bo_handle;         // 0 for UNMAP
    uint64_t bo_offset;         // 0 for UNMAP
    uint64_t gpu_va;            // page-aligned, < NMX_XE_PPGTT_LIMIT
    uint64_t size_bytes;        // page-aligned, non-zero
};

struct nmx_xe_vm_bind {
    uint32_t vm_id;
    uint32_t num_entries;       // 1..NMX_XE_MAX_BIND_OPS
    uint64_t entries_ptr;       // user pointer to nmx_xe_vm_bind_entry[num_entries]
    uint32_t sync_out_handle;   // optional timeline syncobj handle (0 = none)
    uint32_t reserved;          // must be 0
    uint64_t sync_out_value;
};

struct nmx_xe_exec_queue_create {
    uint32_t vm_id;
    uint16_t engine_class;      // nmx_xe_engine_class
    uint16_t priority;          // nmx_xe_queue_priority
    uint32_t queue_id;          // output
    uint32_t flags;             // must be 0 in ABI 1.1
};

struct nmx_xe_sync {
    uint32_t handle;            // syncobj handle (non-zero)
    uint32_t flags;             // NMX_XE_SYNC_FLAG_*
    uint64_t timeline_value;
};

struct nmx_xe_exec {
    uint32_t queue_id;
    uint32_t num_batch_addrs;   // 1..NMX_XE_MAX_BATCHES
    uint64_t batch_addrs_ptr;   // user pointer to uint64_t[num_batch_addrs]
    uint32_t num_syncs;         // <= NMX_XE_MAX_SYNCS
    uint32_t flags;             // must be 0 in ABI 1.1
    uint64_t syncs_ptr;         // user pointer to nmx_xe_sync[num_syncs]
};

struct nmx_xe_syncobj_create {
    uint32_t flags;             // bit0: initial signaled
    uint32_t handle;            // output
};

struct nmx_xe_syncobj_wait {
    uint32_t handle;
    uint32_t flags;             // bit0: wait_all
    uint64_t target_value;
    int64_t  timeout_ns;        // relative ns, 0..NMX_XE_MAX_SYNC_WAIT_NS
    uint32_t signaled;          // output: 1 if signaled before timeout
    uint32_t reserved;          // must be 0
};

struct nmx_xe_vm_destroy {
    uint32_t vm_id;
    uint32_t reserved;          // must be 0
};

struct nmx_xe_queue_destroy {
    uint32_t queue_id;
    uint32_t reserved;          // must be 0
};

struct nmx_xe_syncobj_destroy {
    uint32_t handle;
    uint32_t reserved;          // must be 0
};

struct nmx_xe_syncobj_signal {
    uint32_t handle;
    uint32_t flags;             // must be 0 in ABI 1.1
    uint64_t value;             // monotonic timeline value (or >= 1 for binary)
};

// IOSurface zero-copy bridge ABI (replaces nvmtl_nvk_stage_import / nvmtl_nvk_surface_dirty for ANV)
struct nmx_xe_iosurface_import {
    uint32_t surface_id;        // IOSurfaceGetID()
    uint32_t plane;
    uint32_t width;
    uint32_t height;
    uint32_t bytes_per_row;
    uint32_t fourcc;
    uint32_t flags;             // input: 0=RO, 1=RW
    uint32_t reserved_pad;      // explicit padding; must be 0
    uint64_t modifier;          // input/output: NMX_XE_MOD_*
    uint32_t bo_handle;         // output: imported GEM handle
    uint32_t reserved;          // must be 0
};

struct nmx_xe_iosurface_dirty {
    uint32_t surface_id;
    uint32_t plane;
    uint32_t flags;             // bit0: needs_flip
    uint32_t syncobj_handle;    // optional fence to wait before WindowServer samples / scans out
    uint64_t timeline_value;
};

// NullMoth nvmtl-smi / PerformanceStatistics parity telemetry
struct nmx_xe_telemetry {
    uint32_t cur_freq_mhz;
    uint32_t req_freq_mhz;
    uint32_t gpu_util_pct;      // 0..100
    int32_t  temp_c;            // -1 if unavailable
    uint32_t power_mw;          // 0 if unavailable
    uint32_t last_reset_reason; // nmx_xe_reset_reason
    uint32_t reset_count;
    uint32_t active_clients;
    uint64_t rc6_residency_ms;
    uint64_t allocated_sysmem_bytes;
    uint64_t flip_count;
    uint64_t missed_vblank_count;
};

// Compile-time ABI layout verification (zero implicit padding)
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_device_info) == 72, "nmx_xe_device_info size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_bo_create) == 32, "nmx_xe_bo_create size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_bo_map) == 32, "nmx_xe_bo_map size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_bo_unmap) == 16, "nmx_xe_bo_unmap size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_bo_destroy) == 8, "nmx_xe_bo_destroy size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_vm_create) == 8, "nmx_xe_vm_create size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_vm_bind_entry) == 32, "nmx_xe_vm_bind_entry size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_vm_bind) == 32, "nmx_xe_vm_bind size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_exec_queue_create) == 16, "nmx_xe_exec_queue_create size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_sync) == 16, "nmx_xe_sync size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_exec) == 32, "nmx_xe_exec size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_syncobj_create) == 8, "nmx_xe_syncobj_create size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_syncobj_wait) == 32, "nmx_xe_syncobj_wait size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_vm_destroy) == 8, "nmx_xe_vm_destroy size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_queue_destroy) == 8, "nmx_xe_queue_destroy size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_syncobj_destroy) == 8, "nmx_xe_syncobj_destroy size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_syncobj_signal) == 16, "nmx_xe_syncobj_signal size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_iosurface_import) == 48, "nmx_xe_iosurface_import size");
NMX_STATIC_ASSERT(offsetof(struct nmx_xe_iosurface_import, modifier) == 32, "modifier offset");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_iosurface_dirty) == 24, "nmx_xe_iosurface_dirty size");
NMX_STATIC_ASSERT(sizeof(struct nmx_xe_telemetry) == 64, "nmx_xe_telemetry size");

// --- Inline validation helpers shared by kernel userclient & unit tests ---

static inline int nmx_xe_validate_bo_create(const struct nmx_xe_bo_create *req) {
    if (!req) return -1;
    if (req->size_bytes == 0 || req->size_bytes > NMX_XE_MAX_BO_SIZE) return -2;
    if ((req->size_bytes & (NMX_XE_PAGE_SIZE - 1u)) != 0) return -3;
    if (req->flags == 0 || (req->flags & ~NMX_XE_BO_FLAG_VALID_MASK) != 0) return -4;
    if ((req->flags & (NMX_XE_BO_FLAG_WC | NMX_XE_BO_FLAG_CACHED)) ==
        (NMX_XE_BO_FLAG_WC | NMX_XE_BO_FLAG_CACHED)) return -5;
    if (req->reserved != 0) return -6;
    if ((req->flags & NMX_XE_BO_FLAG_SCANOUT) && (req->flags & NMX_XE_BO_FLAG_CACHED)) return -7;
    return 0;
}

static inline int nmx_xe_validate_vm_bind_entry(const struct nmx_xe_vm_bind_entry *e) {
    if (!e) return -1;
    if (e->op > NMX_XE_VM_BIND_PREFETCH) return -2;
    if (e->size_bytes == 0 || (e->size_bytes & (NMX_XE_PAGE_SIZE - 1u)) != 0) return -3;
    if ((e->gpu_va & (NMX_XE_PAGE_SIZE - 1u)) != 0) return -4;
    if ((e->bo_offset & (NMX_XE_PAGE_SIZE - 1u)) != 0) return -5;
    if (e->gpu_va >= NMX_XE_PPGTT_LIMIT) return -6;
    if (e->size_bytes > NMX_XE_PPGTT_LIMIT - e->gpu_va) return -7;
    if (e->bo_offset > UINT64_MAX - e->size_bytes) return -8;
    if (e->op == NMX_XE_VM_BIND_MAP && e->bo_handle == 0) return -9;
    if (e->op == NMX_XE_VM_BIND_UNMAP && (e->bo_handle != 0 || e->bo_offset != 0)) return -10;
    if (e->op == NMX_XE_VM_BIND_PREFETCH && e->bo_handle == 0) return -11;
    return 0;
}

static inline int nmx_xe_validate_vm_bind(const struct nmx_xe_vm_bind *req) {
    if (!req) return -1;
    if (req->vm_id == 0) return -2;
    if (req->num_entries == 0 || req->num_entries > NMX_XE_MAX_BIND_OPS) return -3;
    if (req->entries_ptr == 0) return -4;
    if (req->reserved != 0) return -5;
    if (req->sync_out_handle == 0 && req->sync_out_value != 0) return -6;
    if (req->sync_out_handle != 0 && req->sync_out_value == 0) return -7;
    return 0;
}

static inline int nmx_xe_validate_exec_queue_create(const struct nmx_xe_exec_queue_create *req) {
    if (!req) return -1;
    if (req->vm_id == 0) return -2;
    if (req->engine_class >= NMX_XE_ENGINE_COUNT) return -3;
    if (req->priority > NMX_XE_PRIO_REALTIME) return -4;
    if (req->flags != 0) return -5;
    return 0;
}

static inline int nmx_xe_validate_sync(const struct nmx_xe_sync *s) {
    if (!s) return -1;
    if (s->handle == 0) return -2;
    if ((s->flags & ~NMX_XE_SYNC_FLAG_VALID_MASK) != 0) return -3;
    return 0;
}

static inline int nmx_xe_validate_exec(const struct nmx_xe_exec *req) {
    if (!req) return -1;
    if (req->queue_id == 0) return -2;
    if (req->num_batch_addrs == 0 || req->num_batch_addrs > NMX_XE_MAX_BATCHES) return -3;
    if (req->batch_addrs_ptr == 0) return -4;
    if (req->num_syncs > NMX_XE_MAX_SYNCS) return -5;
    if (req->num_syncs > 0 && req->syncs_ptr == 0) return -6;
    if (req->num_syncs == 0 && req->syncs_ptr != 0) return -7;
    if (req->flags != 0) return -8;
    return 0;
}

static inline int nmx_xe_validate_syncobj_wait(const struct nmx_xe_syncobj_wait *req) {
    if (!req) return -1;
    if (req->handle == 0) return -2;
    if (req->flags != 0) return -3;  // wait_all reserved until multi-handle wait exists
    if (req->timeout_ns < 0 || req->timeout_ns > NMX_XE_MAX_SYNC_WAIT_NS) return -4;
    if (req->reserved != 0) return -5;
    return 0;
}

static inline int nmx_xe_validate_bo_map(const struct nmx_xe_bo_map *req) {
    if (!req) return -1;
    if (req->handle == 0) return -2;
    if ((req->flags & ~1u) != 0) return -3;
    if ((req->offset & (NMX_XE_PAGE_SIZE - 1u)) != 0) return -4;
    if ((req->length & (NMX_XE_PAGE_SIZE - 1u)) != 0) return -5;
    if (req->offset >= NMX_XE_MAX_BO_SIZE) return -6;
    if (req->length > NMX_XE_MAX_BO_SIZE - req->offset) return -7;
    return 0;
}

static inline int nmx_xe_validate_bo_unmap(const struct nmx_xe_bo_unmap *req) {
    if (!req) return -1;
    if (req->handle == 0) return -2;
    if (req->reserved != 0) return -3;
    if (req->user_addr == 0) return -4;
    return 0;
}

static inline int nmx_xe_validate_syncobj_signal(const struct nmx_xe_syncobj_signal *req) {
    if (!req) return -1;
    if (req->handle == 0) return -2;
    if (req->flags != 0) return -3;
    if (req->value == 0) return -4;
    return 0;
}

static inline int nmx_xe_iosurface_min_pitch(uint32_t fourcc, uint32_t plane, uint32_t width, uint64_t *out_pitch, uint32_t *out_max_planes) {
    uint64_t bpp = 0;
    uint32_t planes = 1;
    switch (fourcc) {
        case NMX_XE_FOURCC_BGRA:
        case NMX_XE_FOURCC_RGBA:
        case NMX_XE_FOURCC_L10R: bpp = 4; planes = 1; break;
        case NMX_XE_FOURCC_RGHA: bpp = 8; planes = 1; break;
        case NMX_XE_FOURCC_420V:
        case NMX_XE_FOURCC_420F: bpp = (plane == 0) ? 1 : 2; planes = 2; break;
        case NMX_XE_FOURCC_X420: bpp = (plane == 0) ? 2 : 4; planes = 2; break;
        default: return -1;
    }
    if (plane >= planes) return -2;
    uint64_t row_w = (planes == 2 && plane == 1) ? (((uint64_t)width + 1ull) / 2ull) : (uint64_t)width;
    *out_pitch = row_w * bpp;
    *out_max_planes = planes;
    return 0;
}

static inline int nmx_xe_validate_iosurface_import(const struct nmx_xe_iosurface_import *req) {
    if (!req) return -1;
    if (req->surface_id == 0) return -2;
    if (req->width == 0 || req->height == 0 || req->width > NMX_XE_MAX_DIM || req->height > NMX_XE_MAX_DIM) return -3;
    if ((req->flags & ~1u) != 0 || req->reserved_pad != 0 || req->reserved != 0) return -4;
    if (req->modifier > NMX_XE_MOD_Y_TILED_GEN12_MC_CCS) return -5;
    uint64_t min_pitch = 0;
    uint32_t max_planes = 0;
    if (nmx_xe_iosurface_min_pitch(req->fourcc, req->plane, req->width, &min_pitch, &max_planes) != 0) return -6;
    if ((uint64_t)req->bytes_per_row < min_pitch) return -7;
    if (req->bytes_per_row > NMX_XE_MAX_PLANE_STRIDE) return -8;
    // Display v12 alignment: linear 64B, X-tiled 512B, Y-tiled/CCS 128B
    uint32_t align = (req->modifier == NMX_XE_MOD_LINEAR) ? 64u :
                     (req->modifier == NMX_XE_MOD_X_TILED) ? 512u : 128u;
    if ((req->bytes_per_row % align) != 0) return -9;
    if ((uint64_t)req->bytes_per_row * (uint64_t)req->height > NMX_XE_MAX_BO_SIZE) return -10;
    return 0;
}

static inline int nmx_xe_validate_iosurface_dirty(const struct nmx_xe_iosurface_dirty *req) {
    if (!req) return -1;
    if (req->surface_id == 0) return -2;
    if (req->plane > 1u) return -3;
    if ((req->flags & ~1u) != 0) return -4;
    return 0;
}

#ifdef __APPLE__
// DRM driver-private command range (0x40..0x7f, matching libdrm DRM_COMMAND_BASE)
#define NMX_XE_IOCTL_BASE           'd'
#define NMX_XE_IOC_DEVICE_INFO      _IOR (NMX_XE_IOCTL_BASE, 0x40, struct nmx_xe_device_info)
#define NMX_XE_IOC_BO_CREATE        _IOWR(NMX_XE_IOCTL_BASE, 0x41, struct nmx_xe_bo_create)
#define NMX_XE_IOC_BO_DESTROY       _IOW (NMX_XE_IOCTL_BASE, 0x42, struct nmx_xe_bo_destroy)
#define NMX_XE_IOC_VM_CREATE        _IOWR(NMX_XE_IOCTL_BASE, 0x43, struct nmx_xe_vm_create)
#define NMX_XE_IOC_VM_BIND          _IOW (NMX_XE_IOCTL_BASE, 0x44, struct nmx_xe_vm_bind)
#define NMX_XE_IOC_QUEUE_CREATE     _IOWR(NMX_XE_IOCTL_BASE, 0x45, struct nmx_xe_exec_queue_create)
#define NMX_XE_IOC_EXEC             _IOW (NMX_XE_IOCTL_BASE, 0x46, struct nmx_xe_exec)
#define NMX_XE_IOC_SYNCOBJ_CREATE   _IOWR(NMX_XE_IOCTL_BASE, 0x47, struct nmx_xe_syncobj_create)
#define NMX_XE_IOC_SYNCOBJ_WAIT     _IOWR(NMX_XE_IOCTL_BASE, 0x48, struct nmx_xe_syncobj_wait)
#define NMX_XE_IOC_IOSURF_IMPORT    _IOWR(NMX_XE_IOCTL_BASE, 0x49, struct nmx_xe_iosurface_import)
#define NMX_XE_IOC_IOSURF_DIRTY     _IOW (NMX_XE_IOCTL_BASE, 0x4a, struct nmx_xe_iosurface_dirty)
#define NMX_XE_IOC_TELEMETRY        _IOR (NMX_XE_IOCTL_BASE, 0x4b, struct nmx_xe_telemetry)
#define NMX_XE_IOC_VM_DESTROY       _IOW (NMX_XE_IOCTL_BASE, 0x4c, struct nmx_xe_vm_destroy)
#define NMX_XE_IOC_QUEUE_DESTROY    _IOW (NMX_XE_IOCTL_BASE, 0x4d, struct nmx_xe_queue_destroy)
#define NMX_XE_IOC_SYNCOBJ_DESTROY  _IOW (NMX_XE_IOCTL_BASE, 0x4e, struct nmx_xe_syncobj_destroy)
#define NMX_XE_IOC_SYNCOBJ_SIGNAL   _IOW (NMX_XE_IOCTL_BASE, 0x4f, struct nmx_xe_syncobj_signal)
#define NMX_XE_IOC_BO_MAP           _IOWR(NMX_XE_IOCTL_BASE, 0x50, struct nmx_xe_bo_map)
#define NMX_XE_IOC_BO_UNMAP         _IOW (NMX_XE_IOCTL_BASE, 0x51, struct nmx_xe_bo_unmap)
#endif

#ifdef __cplusplus
}
#endif
