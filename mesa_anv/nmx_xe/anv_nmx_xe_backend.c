/*
 * Copyright © 2026 xe-metal-driver contributors
 * SPDX-License-Identifier: MIT
 *
 * Mesa 26.3 ANV anv_kmd_backend implementation backed by NMIntelXeDRM.kext
 * (libnmx_xe_client.a + libnmx_xe_anv_glue.a). Zero libdrm dependency.
 */

#include <errno.h>
#include <stdlib.h>
#include <sys/mman.h>

#include "anv_kmd_backend.h"
#include "anv_private.h"
#include "nmx_xe/nmx_xe_anv.h"

#include "nmx_xe_anv_glue.h"
#include "nmx_xe_client.h"

static uint32_t
anv_flags_to_nmx_flags(enum anv_bo_alloc_flags alloc_flags)
{
   uint32_t out = 0;
   if (alloc_flags & ANV_BO_ALLOC_SCANOUT)
      out |= NMX_ANV_BO_SCANOUT;
   if (alloc_flags & ANV_BO_ALLOC_EXTERNAL)
      out |= NMX_ANV_BO_EXTERNAL;
   if (alloc_flags & ANV_BO_ALLOC_HOST_CACHED)
      out |= NMX_ANV_BO_HOST_CACHED;
   else
      out |= NMX_ANV_BO_WRITE_COMBINE;
   return out;
}

static nmx_xe_client_t *
get_client(struct anv_device *device)
{
   return device ? (nmx_xe_client_t *)device->nmx_client : NULL;
}

static uint32_t
nmx_gem_create(struct anv_device *device,
               const struct intel_memory_class_instance **regions,
               uint16_t num_regions, uint64_t size,
               enum anv_bo_alloc_flags alloc_flags,
               uint64_t *actual_size)
{
   (void)regions;
   (void)num_regions;
   nmx_xe_client_t *c = get_client(device);
   if (!c || !actual_size)
      return 0;

   uint32_t handle = 0;
   uint64_t act = 0;
   int rc = nmx_anv_gem_create(c, device->vm_id, size,
                               anv_flags_to_nmx_flags(alloc_flags),
                               &handle, &act);
   if (rc != 0)
      return 0;
   *actual_size = act;
   return handle;
}

static uint32_t
nmx_gem_create_userptr(struct anv_device *device, void *mem, uint64_t size)
{
   (void)device;
   (void)mem;
   (void)size;
   /* Userptr import lands with Stage 5 HW PPGTT binding. */
   return 0;
}

static void
nmx_gem_close(struct anv_device *device, struct anv_bo *bo)
{
   nmx_xe_client_t *c = get_client(device);
   if (!c || !bo || bo->gem_handle == 0)
      return;
   (void)nmx_anv_gem_close(c, bo->gem_handle);
}

static void *
nmx_gem_mmap(struct anv_device *device, struct anv_bo *bo,
             uint64_t offset, uint64_t size, void *placed_addr)
{
   (void)placed_addr;
   nmx_xe_client_t *c = get_client(device);
   if (!c || !bo || bo->gem_handle == 0)
      return MAP_FAILED;

   uint64_t user_addr = 0;
   int rc = nmx_anv_gem_mmap(c, bo->gem_handle, offset, size, 0, &user_addr);
   if (rc != 0 || user_addr == 0)
      return MAP_FAILED;
   return (void *)(uintptr_t)user_addr;
}

static VkResult
nmx_rc_to_vk(int rc)
{
   switch (nmx_anv_errno_to_vk_status(rc)) {
   case NMX_ANV_VK_OK:
      return VK_SUCCESS;
   case NMX_ANV_VK_FEATURE_NOT_PRESENT:
      return VK_ERROR_FEATURE_NOT_PRESENT;
   case NMX_ANV_VK_OUT_OF_MEMORY:
      return VK_ERROR_OUT_OF_DEVICE_MEMORY;
   case NMX_ANV_VK_INIT_FAILED:
      return VK_ERROR_INITIALIZATION_FAILED;
   case NMX_ANV_VK_DEVICE_LOST:
   default:
      return VK_ERROR_DEVICE_LOST;
   }
}

static VkResult
nmx_vm_bind(struct anv_device *device,
            struct anv_sparse_submission *submit,
            enum anv_vm_bind_flags flags)
{
   (void)flags;
   nmx_xe_client_t *c = get_client(device);
   if (!c || !submit)
      return VK_ERROR_DEVICE_LOST;
   if (submit->binds_len < 0 || (uint32_t)submit->binds_len > NMX_XE_MAX_BIND_OPS)
      return VK_ERROR_INITIALIZATION_FAILED;
   if (submit->binds_len == 0)
      return VK_SUCCESS;
   if (!submit->binds)
      return VK_ERROR_INITIALIZATION_FAILED;

   const uint32_t count = (uint32_t)submit->binds_len;
   struct nmx_xe_vm_bind_entry *entries =
      (struct nmx_xe_vm_bind_entry *)calloc(count, sizeof(*entries));
   if (!entries)
      return VK_ERROR_OUT_OF_DEVICE_MEMORY;

   for (uint32_t i = 0; i < count; i++) {
      const struct anv_vm_bind *b = &submit->binds[i];
      uint64_t gpu_va = intel_48b_address(b->address);
      if (b->op == ANV_VM_BIND && b->bo) {
         entries[i].op = NMX_XE_VM_BIND_MAP;
         entries[i].bo_handle = b->bo->gem_handle;
         entries[i].bo_offset = b->bo_offset;
         entries[i].gpu_va = gpu_va;
         entries[i].size_bytes = b->size;
      } else if (b->op == ANV_VM_UNBIND || (b->op == ANV_VM_BIND && !b->bo)) {
         /* Sparse NULL bindings (anv_CreateDevice / sparse heaps) map to UNMAP. */
         entries[i].op = NMX_XE_VM_BIND_UNMAP;
         entries[i].bo_handle = 0;
         entries[i].bo_offset = 0;
         entries[i].gpu_va = gpu_va;
         entries[i].size_bytes = b->size;
      } else {
         /* ANV_VM_UNBIND_ALL awaits multi-range unbind support. */
         free(entries);
         return VK_ERROR_FEATURE_NOT_PRESENT;
      }
   }

   int rc = nmx_anv_vm_bind_batch(c, device->vm_id, entries, count, 0, 0);
   free(entries);
   return nmx_rc_to_vk(rc);
}

static VkResult
nmx_vm_bind_bo(struct anv_device *device, struct anv_bo *bo)
{
   nmx_xe_client_t *c = get_client(device);
   if (!c || !bo)
      return VK_ERROR_DEVICE_LOST;
   int rc = nmx_anv_vm_bind_bo(c, device->vm_id, bo->gem_handle, 0,
                               intel_48b_address(bo->offset), bo->size, 0, 0);
   return nmx_rc_to_vk(rc);
}

static VkResult
nmx_vm_unbind_bo(struct anv_device *device, struct anv_bo *bo)
{
   nmx_xe_client_t *c = get_client(device);
   if (!c || !bo)
      return VK_ERROR_DEVICE_LOST;
   int rc = nmx_anv_vm_unbind_range(c, device->vm_id,
                                    intel_48b_address(bo->offset), bo->size,
                                    0, 0);
   return nmx_rc_to_vk(rc);
}

static VkResult
nmx_queue_exec_locked(struct anv_queue *queue,
                      uint32_t wait_count,
                      const struct vk_sync_wait *waits,
                      uint32_t cmd_buffer_count,
                      struct anv_cmd_buffer **cmd_buffers,
                      uint32_t signal_count,
                      const struct vk_sync_signal *signals,
                      struct anv_query_pool *perf_query_pool,
                      uint32_t perf_query_pass,
                      struct anv_utrace_submit *utrace_submit)
{
   (void)wait_count;
   (void)waits;
   (void)signal_count;
   (void)signals;
   (void)perf_query_pool;
   (void)perf_query_pass;
   (void)utrace_submit;
   if (!queue || !queue->device || !queue->device->nmx_client)
      return VK_ERROR_DEVICE_LOST;
   if (queue->exec_queue_id == 0)
      return VK_ERROR_INITIALIZATION_FAILED;
   if (cmd_buffer_count > NMX_XE_MAX_BATCHES)
      return VK_ERROR_INITIALIZATION_FAILED;
   if (cmd_buffer_count > 0 && !cmd_buffers)
      return VK_ERROR_INITIALIZATION_FAILED;

   struct anv_device *device = queue->device;
   nmx_xe_client_t *c = get_client(device);
   uint64_t batch_addrs[NMX_XE_MAX_BATCHES] = { 0 };
   uint32_t num_batches = 0;

   for (uint32_t i = 0; i < cmd_buffer_count; i++) {
      struct anv_cmd_buffer *cb = cmd_buffers[i];
      if (!cb || list_is_empty(&cb->batch_bos))
         return VK_ERROR_INITIALIZATION_FAILED;
      struct anv_batch_bo *first_bo =
         list_first_entry(&cb->batch_bos, struct anv_batch_bo, link);
      if (!first_bo || !first_bo->bo)
         return VK_ERROR_INITIALIZATION_FAILED;
      batch_addrs[num_batches++] = first_bo->bo->offset;
   }

   if (num_batches == 0) {
      if (!device->trivial_batch_bo)
         return VK_ERROR_FEATURE_NOT_PRESENT;
      batch_addrs[num_batches++] = device->trivial_batch_bo->offset;
   }

   struct nmx_xe_exec req = { 0 };
   req.queue_id = queue->exec_queue_id;
   req.num_batch_addrs = num_batches;
   req.batch_addrs_ptr = (uint64_t)(uintptr_t)batch_addrs;
   req.num_syncs = 0;
   req.flags = 0;
   req.syncs_ptr = 0;

   int rc = nmx_anv_queue_exec_stub(c, &req);
   return nmx_rc_to_vk(rc);
}

static VkResult
nmx_queue_exec_async(struct anv_async_submit *submit,
                     uint32_t wait_count,
                     const struct vk_sync_wait *waits,
                     uint32_t signal_count,
                     const struct vk_sync_signal *signals)
{
   (void)submit;
   (void)wait_count;
   (void)waits;
   (void)signal_count;
   (void)signals;
   return VK_ERROR_FEATURE_NOT_PRESENT;
}

static uint32_t
nmx_bo_alloc_flags_to_bo_flags(struct anv_device *device,
                               enum anv_bo_alloc_flags alloc_flags)
{
   (void)device;
   return nmx_anv_translate_bo_flags(anv_flags_to_nmx_flags(alloc_flags));
}

const struct anv_kmd_backend *
anv_nmx_xe_kmd_backend_get(void)
{
   static const struct anv_kmd_backend backend = {
      .gem_create = nmx_gem_create,
      .gem_create_userptr = nmx_gem_create_userptr,
      .gem_close = nmx_gem_close,
      .gem_mmap = nmx_gem_mmap,
      .vm_bind = nmx_vm_bind,
      .vm_bind_bo = nmx_vm_bind_bo,
      .vm_unbind_bo = nmx_vm_unbind_bo,
      .queue_exec_locked = nmx_queue_exec_locked,
      .queue_exec_async = nmx_queue_exec_async,
      .bo_alloc_flags_to_bo_flags = nmx_bo_alloc_flags_to_bo_flags,
   };
   return &backend;
}

VkResult
anv_nmx_xe_device_setup_vm(struct anv_device *device)
{
   nmx_xe_client_t *c = NULL;
   int rc = nmx_xe_client_open(&c);
   if (rc != 0 || !c)
      return VK_ERROR_INITIALIZATION_FAILED;

   struct nmx_xe_vm_create vm_req = { 0 };
   rc = nmx_xe_client_vm_create(c, &vm_req);
   if (rc != 0) {
      nmx_xe_client_close(c);
      return VK_ERROR_INITIALIZATION_FAILED;
   }
   device->nmx_client = c;
   device->vm_id = vm_req.vm_id;
   return VK_SUCCESS;
}

bool
anv_nmx_xe_device_destroy_vm(struct anv_device *device)
{
   nmx_xe_client_t *c = get_client(device);
   if (!c)
      return true;
   if (device->vm_id != 0) {
      (void)nmx_xe_client_vm_destroy(c, device->vm_id);
      device->vm_id = 0;
   }
   nmx_xe_client_close(c);
   device->nmx_client = NULL;
   return true;
}

VkResult
anv_nmx_xe_device_check_status(struct vk_device *vk_device)
{
   struct anv_device *device = container_of(vk_device, struct anv_device, vk);
   return device->nmx_client ? VK_SUCCESS : VK_ERROR_DEVICE_LOST;
}

VkResult
anv_nmx_xe_create_engine(struct anv_device *device,
                         struct anv_queue *queue,
                         const VkDeviceQueueCreateInfo *pCreateInfo)
{
   (void)pCreateInfo;
   nmx_xe_client_t *c = get_client(device);
   if (!c)
      return VK_ERROR_DEVICE_LOST;

   struct nmx_xe_exec_queue_create req = { 0 };
   req.vm_id = device->vm_id;
   req.engine_class = NMX_XE_ENGINE_RENDER;
   req.priority = NMX_XE_PRIO_NORMAL;
   req.flags = 0;
   int rc = nmx_xe_client_queue_create(c, &req);
   if (rc != 0)
      return VK_ERROR_INITIALIZATION_FAILED;
   queue->exec_queue_id = req.queue_id;
   return VK_SUCCESS;
}

void
anv_nmx_xe_destroy_engine(struct anv_device *device,
                          struct anv_queue *queue)
{
   nmx_xe_client_t *c = get_client(device);
   if (!c || !queue || queue->exec_queue_id == 0)
      return;
   (void)nmx_xe_client_queue_destroy(c, queue->exec_queue_id);
   queue->exec_queue_id = 0;
}
