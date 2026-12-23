// nmx_xe_uc.h — IOUserClient selector contract for NMIntelXeUserClient (per-client teardown on XNU)
// Shares exact ABI v1.1 structs from nmx_xe_uapi.h so Mesa ANV gets zero-leak per-client lifetimes
// without relying on shared /dev/dri/renderD128 last-close semantics.
// SPDX-License-Identifier: GPL-3.0-only OR MIT
#pragma once

#include <stdint.h>
#include "nmx_xe_uapi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NMX_XE_UC_SERVICE_NAME  "NMIntelXeDRMDevice"
#define NMX_XE_UC_TYPE          0u

enum nmx_xe_uc_selector {
    NMX_XE_UC_SEL_DEVICE_INFO     = 0,
    NMX_XE_UC_SEL_BO_CREATE       = 1,
    NMX_XE_UC_SEL_BO_DESTROY      = 2,
    NMX_XE_UC_SEL_BO_MAP          = 3,
    NMX_XE_UC_SEL_BO_UNMAP        = 4,
    NMX_XE_UC_SEL_VM_CREATE       = 5,
    NMX_XE_UC_SEL_VM_DESTROY      = 6,
    NMX_XE_UC_SEL_VM_BIND         = 7,
    NMX_XE_UC_SEL_QUEUE_CREATE    = 8,
    NMX_XE_UC_SEL_QUEUE_DESTROY   = 9,
    NMX_XE_UC_SEL_SYNCOBJ_CREATE  = 10,
    NMX_XE_UC_SEL_SYNCOBJ_DESTROY = 11,
    NMX_XE_UC_SEL_SYNCOBJ_SIGNAL  = 12,
    NMX_XE_UC_SEL_SYNCOBJ_WAIT    = 13,
    NMX_XE_UC_SEL_TELEMETRY       = 14,
    NMX_XE_UC_SEL_EXEC            = 15,
    NMX_XE_UC_SEL_IOSURF_IMPORT   = 16,
    NMX_XE_UC_SEL_IOSURF_DIRTY    = 17,
    NMX_XE_UC_SEL_COUNT           = 18
};

struct nmx_xe_uc_spec {
    uint32_t selector;
    uint32_t in_size;
    uint32_t out_size;
    uint32_t reserved;
};

static inline int nmx_xe_uc_spec_for(uint32_t sel, struct nmx_xe_uc_spec *out) {
    if (!out) return -1;
    out->selector = sel;
    out->reserved = 0;
    switch (sel) {
        case NMX_XE_UC_SEL_DEVICE_INFO:
            out->in_size = 0; out->out_size = (uint32_t)sizeof(struct nmx_xe_device_info); return 0;
        case NMX_XE_UC_SEL_BO_CREATE:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_bo_create);
            out->out_size = (uint32_t)sizeof(struct nmx_xe_bo_create); return 0;
        case NMX_XE_UC_SEL_BO_DESTROY:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_bo_destroy); out->out_size = 0; return 0;
        case NMX_XE_UC_SEL_BO_MAP:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_bo_map);
            out->out_size = (uint32_t)sizeof(struct nmx_xe_bo_map); return 0;
        case NMX_XE_UC_SEL_BO_UNMAP:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_bo_unmap); out->out_size = 0; return 0;
        case NMX_XE_UC_SEL_VM_CREATE:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_vm_create);
            out->out_size = (uint32_t)sizeof(struct nmx_xe_vm_create); return 0;
        case NMX_XE_UC_SEL_VM_DESTROY:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_vm_destroy); out->out_size = 0; return 0;
        case NMX_XE_UC_SEL_VM_BIND:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_vm_bind); out->out_size = 0; return 0;
        case NMX_XE_UC_SEL_QUEUE_CREATE:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_exec_queue_create);
            out->out_size = (uint32_t)sizeof(struct nmx_xe_exec_queue_create); return 0;
        case NMX_XE_UC_SEL_QUEUE_DESTROY:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_queue_destroy); out->out_size = 0; return 0;
        case NMX_XE_UC_SEL_SYNCOBJ_CREATE:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_syncobj_create);
            out->out_size = (uint32_t)sizeof(struct nmx_xe_syncobj_create); return 0;
        case NMX_XE_UC_SEL_SYNCOBJ_DESTROY:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_syncobj_destroy); out->out_size = 0; return 0;
        case NMX_XE_UC_SEL_SYNCOBJ_SIGNAL:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_syncobj_signal); out->out_size = 0; return 0;
        case NMX_XE_UC_SEL_SYNCOBJ_WAIT:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_syncobj_wait);
            out->out_size = (uint32_t)sizeof(struct nmx_xe_syncobj_wait); return 0;
        case NMX_XE_UC_SEL_TELEMETRY:
            out->in_size = 0; out->out_size = (uint32_t)sizeof(struct nmx_xe_telemetry); return 0;
        case NMX_XE_UC_SEL_EXEC:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_exec); out->out_size = 0; return 0;
        case NMX_XE_UC_SEL_IOSURF_IMPORT:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_iosurface_import);
            out->out_size = (uint32_t)sizeof(struct nmx_xe_iosurface_import); return 0;
        case NMX_XE_UC_SEL_IOSURF_DIRTY:
            out->in_size = (uint32_t)sizeof(struct nmx_xe_iosurface_dirty); out->out_size = 0; return 0;
        default:
            return -2;
    }
}

#ifdef __cplusplus
}
#endif
