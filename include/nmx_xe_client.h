// nmx_xe_client.h — Pure C11 userspace IOKit client wrapper for NMIntelXeUserClient
// Intended as Mesa ANV's macOS backend transport (replaces Linux drmIoctl without libdrm).
// All entrypoints use the nmx_xe_client_* prefix to avoid shadowing nmx_xe_uapi.h struct names in C++.
// SPDX-License-Identifier: MIT
#pragma once

#include <stdint.h>
#include "nmx_xe_uc.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct nmx_xe_client nmx_xe_client_t;

int nmx_xe_client_open(nmx_xe_client_t **out_client);
void nmx_xe_client_close(nmx_xe_client_t *c);
int nmx_xe_ioret_to_errno(int32_t ioret);

int nmx_xe_client_device_info(nmx_xe_client_t *c, struct nmx_xe_device_info *out);
int nmx_xe_client_bo_create(nmx_xe_client_t *c, struct nmx_xe_bo_create *req);
int nmx_xe_client_bo_destroy(nmx_xe_client_t *c, uint32_t handle);
int nmx_xe_client_bo_map(nmx_xe_client_t *c, struct nmx_xe_bo_map *req);
int nmx_xe_client_bo_unmap(nmx_xe_client_t *c, const struct nmx_xe_bo_unmap *req);
int nmx_xe_client_vm_create(nmx_xe_client_t *c, struct nmx_xe_vm_create *req);
int nmx_xe_client_vm_destroy(nmx_xe_client_t *c, uint32_t vm_id);
int nmx_xe_client_vm_bind(nmx_xe_client_t *c, const struct nmx_xe_vm_bind *req);
int nmx_xe_client_queue_create(nmx_xe_client_t *c, struct nmx_xe_exec_queue_create *req);
int nmx_xe_client_queue_destroy(nmx_xe_client_t *c, uint32_t queue_id);
int nmx_xe_client_syncobj_create(nmx_xe_client_t *c, struct nmx_xe_syncobj_create *req);
int nmx_xe_client_syncobj_destroy(nmx_xe_client_t *c, uint32_t handle);
int nmx_xe_client_syncobj_signal(nmx_xe_client_t *c, const struct nmx_xe_syncobj_signal *req);
int nmx_xe_client_syncobj_wait(nmx_xe_client_t *c, struct nmx_xe_syncobj_wait *req);
int nmx_xe_client_telemetry(nmx_xe_client_t *c, struct nmx_xe_telemetry *out);
int nmx_xe_client_exec(nmx_xe_client_t *c, const struct nmx_xe_exec *req);
int nmx_xe_client_iosurface_import(nmx_xe_client_t *c, struct nmx_xe_iosurface_import *req);
int nmx_xe_client_iosurface_dirty(nmx_xe_client_t *c, const struct nmx_xe_iosurface_dirty *req);

#ifdef __cplusplus
}
#endif
