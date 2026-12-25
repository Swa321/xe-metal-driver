// nmx_xe_anv_glue.c — Pure C11 adapter bridging Mesa 26.3 ANV KMD backend onto libnmx_xe_client.a
// SPDX-License-Identifier: MIT
#include "nmx_xe_anv_glue.h"

#include <errno.h>

uint32_t nmx_anv_translate_bo_flags(uint32_t anv_flags) {
    uint32_t flags = NMX_XE_BO_FLAG_SYSTEM;
    if (anv_flags & NMX_ANV_BO_SCANOUT) flags |= NMX_XE_BO_FLAG_SCANOUT;
    if (anv_flags & NMX_ANV_BO_EXTERNAL) flags |= NMX_XE_BO_FLAG_SHARED;

    // Enforce nmx_xe_uapi.h mutual-exclusion rules:
    // SCANOUT cannot be CACHED; WC and CACHED cannot both be set.
    if ((anv_flags & NMX_ANV_BO_SCANOUT) || (anv_flags & NMX_ANV_BO_WRITE_COMBINE)) {
        flags |= NMX_XE_BO_FLAG_WC;
    } else if (anv_flags & NMX_ANV_BO_HOST_CACHED) {
        flags |= NMX_XE_BO_FLAG_CACHED;
    } else {
        flags |= NMX_XE_BO_FLAG_WC;
    }
    return flags;
}

int nmx_anv_gem_create(nmx_xe_client_t *c, uint32_t vm_id, uint64_t size,
                       uint32_t anv_flags, uint32_t *out_handle, uint64_t *out_actual_size) {
    if (!c || !out_handle || !out_actual_size) return -EINVAL;
    if (anv_flags & ~NMX_ANV_BO_VALID_MASK) return -EINVAL;
    uint64_t aligned = nmx_anv_align_up_page(size);
    if (aligned == 0 || aligned > NMX_XE_MAX_BO_SIZE) return -EINVAL;

    struct nmx_xe_bo_create req = {0};
    req.size_bytes = aligned;
    req.flags = nmx_anv_translate_bo_flags(anv_flags);
    req.vm_id = (anv_flags & NMX_ANV_BO_EXTERNAL) ? 0u : vm_id;

    int rc = nmx_xe_client_bo_create(c, &req);
    if (rc != 0) return rc;
    *out_handle = req.handle;
    *out_actual_size = req.size_bytes;
    return 0;
}

int nmx_anv_gem_close(nmx_xe_client_t *c, uint32_t handle) {
    return nmx_xe_client_bo_destroy(c, handle);
}

int nmx_anv_gem_mmap(nmx_xe_client_t *c, uint32_t handle, uint64_t offset, uint64_t size,
                     int read_only, uint64_t *out_user_addr) {
    if (!c || !out_user_addr || handle == 0) return -EINVAL;
    struct nmx_xe_bo_map req = {0};
    req.handle = handle;
    req.flags = read_only ? 1u : 0u;
    req.offset = offset;
    req.length = size;
    int rc = nmx_xe_client_bo_map(c, &req);
    if (rc == 0) *out_user_addr = req.user_addr;
    return rc;
}

int nmx_anv_gem_munmap(nmx_xe_client_t *c, uint32_t handle, uint64_t user_addr) {
    struct nmx_xe_bo_unmap req = { handle, 0, user_addr };
    return nmx_xe_client_bo_unmap(c, &req);
}

enum nmx_anv_vk_status nmx_anv_errno_to_vk_status(int rc) {
    switch (rc) {
    case 0:
        return NMX_ANV_VK_OK;
    case -ENOTSUP:
        return NMX_ANV_VK_FEATURE_NOT_PRESENT;
    case -ENOMEM:
    case -ENOSPC:
        return NMX_ANV_VK_OUT_OF_MEMORY;
    case -EINVAL:
    case -ENOENT:
    case -EPERM:
    case -EBUSY:
        return NMX_ANV_VK_INIT_FAILED;
    default:
        return NMX_ANV_VK_DEVICE_LOST;
    }
}

int nmx_anv_vm_bind_batch(nmx_xe_client_t *c, uint32_t vm_id,
                          const struct nmx_xe_vm_bind_entry *entries,
                          uint32_t num_entries,
                          uint32_t sync_out_handle, uint64_t sync_out_value) {
    if (!c || !entries || vm_id == 0 || num_entries == 0 || num_entries > NMX_XE_MAX_BIND_OPS) {
        return -EINVAL;
    }
    for (uint32_t i = 0; i < num_entries; i++) {
        if (nmx_xe_validate_vm_bind_entry(&entries[i]) != 0) {
            return -EINVAL;
        }
    }
    struct nmx_xe_vm_bind req = {0};
    req.vm_id = vm_id;
    req.num_entries = num_entries;
    req.entries_ptr = (uint64_t)(uintptr_t)entries;
    req.sync_out_handle = sync_out_handle;
    req.sync_out_value = sync_out_value;
    if (nmx_xe_validate_vm_bind(&req) != 0) {
        return -EINVAL;
    }
    return nmx_xe_client_vm_bind(c, &req);
}

int nmx_anv_vm_bind_bo(nmx_xe_client_t *c, uint32_t vm_id, uint32_t handle,
                       uint64_t bo_offset, uint64_t gpu_va, uint64_t size,
                       uint32_t sync_out_handle, uint64_t sync_out_value) {
    struct nmx_xe_vm_bind_entry entry = {0};
    entry.op = NMX_XE_VM_BIND_MAP;
    entry.bo_handle = handle;
    entry.bo_offset = bo_offset;
    entry.gpu_va = gpu_va;
    entry.size_bytes = size;
    if (nmx_xe_validate_vm_bind_entry(&entry) != 0) return -EINVAL;

    struct nmx_xe_vm_bind req = {0};
    req.vm_id = vm_id;
    req.num_entries = 1u;
    req.entries_ptr = (uint64_t)(uintptr_t)&entry;
    req.sync_out_handle = sync_out_handle;
    req.sync_out_value = sync_out_value;
    return nmx_xe_client_vm_bind(c, &req);
}

int nmx_anv_vm_unbind_range(nmx_xe_client_t *c, uint32_t vm_id,
                            uint64_t gpu_va, uint64_t size,
                            uint32_t sync_out_handle, uint64_t sync_out_value) {
    struct nmx_xe_vm_bind_entry entry = {0};
    entry.op = NMX_XE_VM_BIND_UNMAP;
    entry.bo_handle = 0;
    entry.bo_offset = 0;
    entry.gpu_va = gpu_va;
    entry.size_bytes = size;
    if (nmx_xe_validate_vm_bind_entry(&entry) != 0) return -EINVAL;

    struct nmx_xe_vm_bind req = {0};
    req.vm_id = vm_id;
    req.num_entries = 1u;
    req.entries_ptr = (uint64_t)(uintptr_t)&entry;
    req.sync_out_handle = sync_out_handle;
    req.sync_out_value = sync_out_value;
    return nmx_xe_client_vm_bind(c, &req);
}

int nmx_anv_queue_exec_stub(nmx_xe_client_t *c, const struct nmx_xe_exec *req) {
    if (!c || !req || nmx_xe_validate_exec(req) != 0) return -EINVAL;
    // Honest: real GPU command-streamer submission lands in Stage 5 bare-metal bring-up.
    return nmx_xe_client_exec(c, req);
}
