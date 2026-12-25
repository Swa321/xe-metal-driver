// nmx_xe_anv_glue.h — Pure C11 adapter mapping Mesa 26.3 ANV anv_kmd_backend semantics
// onto nmx_xe_client.h (macOS IOUserClient transport, zero libdrm dependency).
// SPDX-License-Identifier: MIT
#pragma once

#include <stdint.h>
#include <stddef.h>
#include "nmx_xe_client.h"

#ifdef __cplusplus
extern "C" {
#endif

// Subset of ANV BO alloc flags mirrored cleanly for standalone unit testing & Mesa integration.
#define NMX_ANV_BO_SCANOUT       (1u << 0)
#define NMX_ANV_BO_HOST_CACHED   (1u << 1)
#define NMX_ANV_BO_EXTERNAL      (1u << 2)
#define NMX_ANV_BO_WRITE_COMBINE (1u << 3)
#define NMX_ANV_BO_VALID_MASK    0x0Fu

static inline uint64_t nmx_anv_align_up_page(uint64_t size) {
    if (size == 0) return NMX_XE_PAGE_SIZE;
    if (size > UINT64_MAX - (NMX_XE_PAGE_SIZE - 1u)) return 0;  // overflow sentinel
    return (size + (NMX_XE_PAGE_SIZE - 1u)) & ~(NMX_XE_PAGE_SIZE - 1u);
}

// Translates ANV alloc flags -> nmx_xe_uapi.h BO flags (enforcing WC/CACHED & SCANOUT/CACHED rules).
uint32_t nmx_anv_translate_bo_flags(uint32_t anv_flags);

// Wrappers matching Mesa anv_kmd_backend vfuncs (returning negative POSIX errno on error).
int nmx_anv_gem_create(nmx_xe_client_t *c, uint32_t vm_id, uint64_t size,
                       uint32_t anv_flags, uint32_t *out_handle, uint64_t *out_actual_size);
int nmx_anv_gem_close(nmx_xe_client_t *c, uint32_t handle);
int nmx_anv_gem_mmap(nmx_xe_client_t *c, uint32_t handle, uint64_t offset, uint64_t size,
                     int read_only, uint64_t *out_user_addr);
int nmx_anv_gem_munmap(nmx_xe_client_t *c, uint32_t handle, uint64_t user_addr);
// Transport-agnostic status matching VkResult values (keeps nmx_xe_anv_glue free of Vulkan headers).
enum nmx_anv_vk_status {
    NMX_ANV_VK_OK = 0,
    NMX_ANV_VK_FEATURE_NOT_PRESENT = 1,
    NMX_ANV_VK_OUT_OF_MEMORY = 2,
    NMX_ANV_VK_INIT_FAILED = 3,
    NMX_ANV_VK_DEVICE_LOST = 4
};

enum nmx_anv_vk_status nmx_anv_errno_to_vk_status(int rc);

int nmx_anv_vm_bind_batch(nmx_xe_client_t *c, uint32_t vm_id,
                          const struct nmx_xe_vm_bind_entry *entries,
                          uint32_t num_entries,
                          uint32_t sync_out_handle, uint64_t sync_out_value);
int nmx_anv_vm_bind_bo(nmx_xe_client_t *c, uint32_t vm_id, uint32_t handle,
                       uint64_t bo_offset, uint64_t gpu_va, uint64_t size,
                       uint32_t sync_out_handle, uint64_t sync_out_value);
int nmx_anv_vm_unbind_range(nmx_xe_client_t *c, uint32_t vm_id,
                            uint64_t gpu_va, uint64_t size,
                            uint32_t sync_out_handle, uint64_t sync_out_value);
int nmx_anv_queue_exec_stub(nmx_xe_client_t *c, const struct nmx_xe_exec *req);

#ifdef __cplusplus
}
#endif
