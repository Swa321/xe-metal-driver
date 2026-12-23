/*
 * Copyright © 2026 xe-metal-driver contributors
 * SPDX-License-Identifier: MIT
 *
 * macOS Intel Xe (8086:9A49) KMD backend declarations for Mesa ANV.
 * Replaces Linux i915/xe DRM ioctls with NMIntelXeUserClient via libnmx_xe_client.a.
 */

#pragma once

#include <stdint.h>
#include "vulkan/vulkan_core.h"

struct anv_device;
struct anv_queue;
struct anv_kmd_backend;
struct vk_device;
struct anv_physical_device;
struct vk_instance;
struct vk_physical_device;

const struct anv_kmd_backend *anv_nmx_xe_kmd_backend_get(void);

VkResult anv_nmx_xe_device_setup_vm(struct anv_device *device);
bool anv_nmx_xe_device_destroy_vm(struct anv_device *device);
VkResult anv_nmx_xe_device_check_status(struct vk_device *vk_device);

VkResult anv_nmx_xe_create_engine(struct anv_device *device,
                                  struct anv_queue *queue,
                                  const VkDeviceQueueCreateInfo *pCreateInfo);
void anv_nmx_xe_destroy_engine(struct anv_device *device,
                               struct anv_queue *queue);
