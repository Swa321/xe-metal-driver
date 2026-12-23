/*
 * Copyright © 2026 xe-metal-driver contributors
 * SPDX-License-Identifier: MIT
 *
 * NVMTLDriver ABI exports for zero-copy IOSurface sharing with NMXAccel.
 * Exact ABI mirrored from intel_xe_stack/ANV_INTEGRATION_CONTRACT.md.
 */

#include <pthread.h>
#include <stdint.h>
#include <string.h>

#include "util/macros.h"
#include "vulkan/vulkan_core.h"

#include "anv_private.h"
#include "nmx_xe_client.h"

typedef struct {
   uint32_t version;
   uint32_t surfaceID;
   uint32_t plane;
   uint32_t pad;
   uint64_t size_B;
} nvmtl_vram_rec;

static_assert(sizeof(nvmtl_vram_rec) == 24, "nvmtl_vram_rec ABI mismatch");

PUBLIC void nvmtl_nvk_stage_import(const nvmtl_vram_rec *rec);
PUBLIC uint32_t nvmtl_nvk_surface_dirty(VkDevice dev, uint32_t surfaceID, uint32_t plane);

static pthread_mutex_t g_stage_mtx = PTHREAD_MUTEX_INITIALIZER;
static nvmtl_vram_rec g_staged_import;
static uint32_t g_has_staged_import = 0;

PUBLIC void
nvmtl_nvk_stage_import(const nvmtl_vram_rec *rec)
{
   pthread_mutex_lock(&g_stage_mtx);
   if (rec) {
      g_staged_import = *rec;
      g_has_staged_import = 1;
   } else {
      memset(&g_staged_import, 0, sizeof(g_staged_import));
      g_has_staged_import = 0;
   }
   pthread_mutex_unlock(&g_stage_mtx);
}

PUBLIC uint32_t
nvmtl_nvk_surface_dirty(VkDevice dev, uint32_t surfaceID, uint32_t plane)
{
   if (dev == VK_NULL_HANDLE || surfaceID == 0)
      return 0;

   ANV_FROM_HANDLE(anv_device, device, dev);
   nmx_xe_client_t *c = (nmx_xe_client_t *)device->nmx_client;
   if (!c)
      return 0;

   struct nmx_xe_iosurface_dirty req = { 0 };
   req.surface_id = surfaceID;
   req.plane = plane;
   int rc = nmx_xe_client_iosurface_dirty(c, &req);
   return rc == 0 ? 1u : 0u;
}
