// nmx_xe_iosurface.h — Kernel-safe zero-copy IOSurface <-> ANV / NMXAccel bridge table
// Mirrors the exact nvmtl_vram_rec ABI from refs/nvidia-macos-driver/plugin/nvmtl_vk.c:792
// used by nvmtl_nvk_stage_import() and nvmtl_nvk_surface_dirty().
// SPDX-License-Identifier: GPL-3.0-only OR MIT
#pragma once

#include <stdint.h>
#include <stddef.h>
#include "nmx_xe_uapi.h"

#ifdef __cplusplus
extern "C" {
#endif

// Exact ABI expected by NVMTLDriver (plugin/nvmtl_vk.c:792).
struct nmx_nvmtl_vram_rec {
    uint32_t version;
    uint32_t surfaceID;
    uint32_t plane;
    uint32_t pad;
    uint64_t size_B;
};

NMX_STATIC_ASSERT(sizeof(struct nmx_nvmtl_vram_rec) == 24, "nmx_nvmtl_vram_rec ABI size");
NMX_STATIC_ASSERT(offsetof(struct nmx_nvmtl_vram_rec, size_B) == 16, "size_B offset");

#ifdef __cplusplus
}

namespace xe::iosurf {

static constexpr uint32_t kMaxImportedSurfaces = 128u;
static constexpr uint32_t kVramRecVersion = 1u;

struct SurfaceEntry {
    bool     used;
    uint32_t surface_id;
    uint32_t plane;
    uint32_t bo_handle;
    uint32_t width;
    uint32_t height;
    uint32_t bytes_per_row;
    uint32_t fourcc;
    uint64_t modifier;
    uint64_t size_bytes;
    uint32_t dirty_gen;      // bumped on every markDirty()
    uint32_t consumed_gen;   // updated when WindowServer / Display v12 scans out
    uint32_t syncobj_handle; // optional timeline fence to wait before scanout
    uint64_t timeline_value;
    bool     needs_flip;
};

// Computes overflow-safe plane byte size after validating nmx_xe_iosurface_import.
// Returns 0 on success, -1 null args, -2 invalid request, -5 size out of bounds.
static inline int computePlaneSizeBytes(const nmx_xe_iosurface_import *req, uint64_t *outSizeBytes) {
    if (!req || !outSizeBytes) return -1;
    if (nmx_xe_validate_iosurface_import(req) != 0) return -2;
    uint64_t planeHeight = (req->plane == 1u &&
                            (req->fourcc == NMX_XE_FOURCC_420V ||
                             req->fourcc == NMX_XE_FOURCC_420F ||
                             req->fourcc == NMX_XE_FOURCC_X420))
                           ? (((uint64_t)req->height + 1ull) / 2ull)
                           : (uint64_t)req->height;
    uint64_t stride = (uint64_t)req->bytes_per_row;
    if (planeHeight != 0 && stride > NMX_XE_MAX_BO_SIZE / planeHeight) return -5;
    uint64_t sz = stride * planeHeight;
    if (sz == 0 || sz > NMX_XE_MAX_BO_SIZE) return -5;
    *outSizeBytes = sz;
    return 0;
}

struct BridgeTable {
    SurfaceEntry entries[kMaxImportedSurfaces];

    void clear() {
        for (uint32_t i = 0; i < kMaxImportedSurfaces; i++) entries[i] = {};
    }

    int findIndex(uint32_t surface_id, uint32_t plane) const {
        if (surface_id == 0) return -1;
        for (uint32_t i = 0; i < kMaxImportedSurfaces; i++) {
            const SurfaceEntry &e = entries[i];
            if (e.used && e.surface_id == surface_id && e.plane == plane) return (int)i;
        }
        return -1;
    }

    // Validates nmx_xe_iosurface_import + emits exact nvmtl_vram_rec size (overflow-safe).
    int importSurface(const nmx_xe_iosurface_import *req, uint32_t bo_handle, nmx_nvmtl_vram_rec *outRec) {
        if (!req || bo_handle == 0) return -1;
        if (nmx_xe_validate_iosurface_import(req) != 0) return -2;
        if (findIndex(req->surface_id, req->plane) >= 0) return -3;  // duplicate (surface_id, plane)

        int freeIdx = -1;
        for (uint32_t i = 0; i < kMaxImportedSurfaces; i++) {
            if (!entries[i].used) { freeIdx = (int)i; break; }
        }
        if (freeIdx < 0) return -4;

        uint64_t planeHeight = (req->plane == 1u &&
                                (req->fourcc == NMX_XE_FOURCC_420V ||
                                 req->fourcc == NMX_XE_FOURCC_420F ||
                                 req->fourcc == NMX_XE_FOURCC_X420))
                               ? (((uint64_t)req->height + 1ull) / 2ull)
                               : (uint64_t)req->height;
        uint64_t sz = (uint64_t)req->bytes_per_row * planeHeight;
        if (sz == 0 || sz > NMX_XE_MAX_BO_SIZE) return -5;

        SurfaceEntry &e = entries[freeIdx];
        e = {};
        e.used = true;
        e.surface_id = req->surface_id;
        e.plane = req->plane;
        e.bo_handle = bo_handle;
        e.width = req->width;
        e.height = req->height;
        e.bytes_per_row = req->bytes_per_row;
        e.fourcc = req->fourcc;
        e.modifier = req->modifier;
        e.size_bytes = sz;

        if (outRec) {
            *outRec = { kVramRecVersion, req->surface_id, req->plane, 0u, sz };
        }
        return 0;
    }

    // Mirrors nvmtl_nvk_surface_dirty(): bumps generation & records optional syncobj fence.
    int markDirty(const nmx_xe_iosurface_dirty *req, uint32_t *outDirtyGen) {
        if (!req || nmx_xe_validate_iosurface_dirty(req) != 0) return -1;
        int idx = findIndex(req->surface_id, req->plane);
        if (idx < 0) return -2;
        SurfaceEntry &e = entries[idx];
        e.dirty_gen++;
        e.syncobj_handle = req->syncobj_handle;
        e.timeline_value = req->timeline_value;
        e.needs_flip = (req->flags & 1u) != 0;
        if (outDirtyGen) *outDirtyGen = e.dirty_gen;
        return 0;
    }

    // Called by Display v12 / WindowServer compositor before scanning out a dirty surface.
    bool consumeDirty(uint32_t surface_id, uint32_t plane,
                      uint32_t *outBoHandle, bool *outNeedsFlip,
                      uint32_t *outSyncobj, uint64_t *outTimelineVal) {
        int idx = findIndex(surface_id, plane);
        if (idx < 0) return false;
        SurfaceEntry &e = entries[idx];
        if (e.consumed_gen == e.dirty_gen) return false;
        e.consumed_gen = e.dirty_gen;
        if (outBoHandle) *outBoHandle = e.bo_handle;
        if (outNeedsFlip) *outNeedsFlip = e.needs_flip;
        if (outSyncobj) *outSyncobj = e.syncobj_handle;
        if (outTimelineVal) *outTimelineVal = e.timeline_value;
        e.needs_flip = false;
        return true;
    }

    int releaseSurface(uint32_t surface_id, uint32_t plane) {
        int idx = findIndex(surface_id, plane);
        if (idx < 0) return -1;
        entries[idx] = {};
        return 0;
    }
};

}  // namespace xe::iosurf
#endif
