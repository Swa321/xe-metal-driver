// nmx_xe_client.c — Pure C11 userspace IOKit transport for NMIntelXeUserClient
// SPDX-License-Identifier: MIT
#include "nmx_xe_client.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#ifdef __APPLE__
#include <IOKit/IOKitLib.h>
#include <IOKit/IOReturn.h>
#include <mach/kern_return.h>
#include <mach/mach.h>
#endif

struct nmx_xe_client {
#ifdef __APPLE__
    io_connect_t conn;
#else
    int unused;
#endif
};

int nmx_xe_ioret_to_errno(int32_t ioret) {
#ifdef __APPLE__
    switch ((IOReturn)ioret) {
        case kIOReturnSuccess:          return 0;
        case kIOReturnBadArgument:
        case kIOReturnInvalid:          return -EINVAL;
        case kIOReturnNoMemory:
        case kIOReturnNoResources:      return -ENOMEM;
        case kIOReturnNoSpace:          return -ENOSPC;
        case kIOReturnNotFound:         return -ENOENT;
        case kIOReturnNotPermitted:
        case kIOReturnNotPrivileged:    return -EPERM;
        case kIOReturnBusy:
        case kIOReturnExclusiveAccess:  return -EBUSY;
        case kIOReturnNotReady:         return -EAGAIN;
        case kIOReturnAborted:          return -EINTR;
        case kIOReturnUnsupported:      return -ENOTSUP;
        case kIOReturnNotAttached:
        case kIOReturnNotOpen:
        case kIOReturnOffline:
        case kIOReturnNoDevice:         return -ENXIO;
        case kIOReturnTimeout:          return -ETIMEDOUT;
        default: break;
    }
    switch ((kern_return_t)ioret) {
        case KERN_INVALID_ARGUMENT:     return -EINVAL;
        case KERN_NO_ACCESS:            return -EPERM;
        case KERN_RESOURCE_SHORTAGE:    return -ENOMEM;
        case KERN_NOT_SUPPORTED:        return -ENOTSUP;
        default:                        return -EIO;
    }
#else
    return ioret == 0 ? 0 : -EIO;
#endif
}

int nmx_xe_client_open(nmx_xe_client_t **out_client) {
    if (!out_client) return -EINVAL;
    *out_client = NULL;
#ifdef __APPLE__
    io_service_t svc = IOServiceGetMatchingService(
        kIOMainPortDefault, IOServiceMatching(NMX_XE_UC_SERVICE_NAME));
    if (!svc) return -ENXIO;
    io_connect_t conn = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), NMX_XE_UC_TYPE, &conn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS || conn == IO_OBJECT_NULL) {
        return nmx_xe_ioret_to_errno((int32_t)kr);
    }
    nmx_xe_client_t *c = (nmx_xe_client_t *)calloc(1, sizeof(*c));
    if (!c) {
        IOServiceClose(conn);
        return -ENOMEM;
    }
    c->conn = conn;
    *out_client = c;
    return 0;
#else
    return -ENOTSUP;
#endif
}

void nmx_xe_client_close(nmx_xe_client_t *c) {
    if (!c) return;
#ifdef __APPLE__
    if (c->conn != IO_OBJECT_NULL) {
        IOServiceClose(c->conn);
        c->conn = IO_OBJECT_NULL;
    }
#endif
    free(c);
}

static int call_struct(nmx_xe_client_t *c, uint32_t sel,
                       const void *in_buf, size_t in_sz,
                       void *out_buf, size_t out_sz) {
    if (!c) return -EINVAL;
    if ((in_sz > 0 && !in_buf) || (out_sz > 0 && !out_buf)) return -EINVAL;
#ifdef __APPLE__
    if (c->conn == IO_OBJECT_NULL) return -ENXIO;
    size_t got = out_sz;
    kern_return_t kr = IOConnectCallStructMethod(
        c->conn, sel, in_buf, in_sz, out_buf, out_buf ? &got : NULL);
    if (kr != KERN_SUCCESS) return nmx_xe_ioret_to_errno((int32_t)kr);
    if (out_buf && got != out_sz) return -EIO;
    return 0;
#else
    (void)sel;
    return -ENOTSUP;
#endif
}

int nmx_xe_client_device_info(nmx_xe_client_t *c, struct nmx_xe_device_info *out) {
    if (!out) return -EINVAL;
    struct nmx_xe_device_info tmp = {0};
    int rc = call_struct(c, NMX_XE_UC_SEL_DEVICE_INFO, NULL, 0, &tmp, sizeof(tmp));
    if (rc == 0) *out = tmp;
    return rc;
}

int nmx_xe_client_bo_create(nmx_xe_client_t *c, struct nmx_xe_bo_create *req) {
    if (!req || nmx_xe_validate_bo_create(req) != 0) return -EINVAL;
    struct nmx_xe_bo_create tmp = {0};
    int rc = call_struct(c, NMX_XE_UC_SEL_BO_CREATE, req, sizeof(*req), &tmp, sizeof(tmp));
    if (rc == 0) *req = tmp;
    return rc;
}

int nmx_xe_client_bo_destroy(nmx_xe_client_t *c, uint32_t handle) {
    if (handle == 0) return -EINVAL;
    struct nmx_xe_bo_destroy req = { handle, 0 };
    return call_struct(c, NMX_XE_UC_SEL_BO_DESTROY, &req, sizeof(req), NULL, 0);
}

int nmx_xe_client_bo_map(nmx_xe_client_t *c, struct nmx_xe_bo_map *req) {
    if (!req || nmx_xe_validate_bo_map(req) != 0) return -EINVAL;
    struct nmx_xe_bo_map tmp = {0};
    int rc = call_struct(c, NMX_XE_UC_SEL_BO_MAP, req, sizeof(*req), &tmp, sizeof(tmp));
    if (rc == 0) *req = tmp;
    return rc;
}

int nmx_xe_client_bo_unmap(nmx_xe_client_t *c, const struct nmx_xe_bo_unmap *req) {
    if (!req || nmx_xe_validate_bo_unmap(req) != 0) return -EINVAL;
    return call_struct(c, NMX_XE_UC_SEL_BO_UNMAP, req, sizeof(*req), NULL, 0);
}

int nmx_xe_client_vm_create(nmx_xe_client_t *c, struct nmx_xe_vm_create *req) {
    if (!req || (req->flags & ~1u) != 0) return -EINVAL;
    struct nmx_xe_vm_create tmp = {0};
    int rc = call_struct(c, NMX_XE_UC_SEL_VM_CREATE, req, sizeof(*req), &tmp, sizeof(tmp));
    if (rc == 0) *req = tmp;
    return rc;
}

int nmx_xe_client_vm_destroy(nmx_xe_client_t *c, uint32_t vm_id) {
    if (vm_id == 0) return -EINVAL;
    struct nmx_xe_vm_destroy req = { vm_id, 0 };
    return call_struct(c, NMX_XE_UC_SEL_VM_DESTROY, &req, sizeof(req), NULL, 0);
}

int nmx_xe_client_vm_bind(nmx_xe_client_t *c, const struct nmx_xe_vm_bind *req) {
    if (!req || nmx_xe_validate_vm_bind(req) != 0) return -EINVAL;
    return call_struct(c, NMX_XE_UC_SEL_VM_BIND, req, sizeof(*req), NULL, 0);
}

int nmx_xe_client_queue_create(nmx_xe_client_t *c, struct nmx_xe_exec_queue_create *req) {
    if (!req || nmx_xe_validate_exec_queue_create(req) != 0) return -EINVAL;
    struct nmx_xe_exec_queue_create tmp = {0};
    int rc = call_struct(c, NMX_XE_UC_SEL_QUEUE_CREATE, req, sizeof(*req), &tmp, sizeof(tmp));
    if (rc == 0) *req = tmp;
    return rc;
}

int nmx_xe_client_queue_destroy(nmx_xe_client_t *c, uint32_t queue_id) {
    if (queue_id == 0) return -EINVAL;
    struct nmx_xe_queue_destroy req = { queue_id, 0 };
    return call_struct(c, NMX_XE_UC_SEL_QUEUE_DESTROY, &req, sizeof(req), NULL, 0);
}

int nmx_xe_client_syncobj_create(nmx_xe_client_t *c, struct nmx_xe_syncobj_create *req) {
    if (!req || (req->flags & ~1u) != 0) return -EINVAL;
    struct nmx_xe_syncobj_create tmp = {0};
    int rc = call_struct(c, NMX_XE_UC_SEL_SYNCOBJ_CREATE, req, sizeof(*req), &tmp, sizeof(tmp));
    if (rc == 0) *req = tmp;
    return rc;
}

int nmx_xe_client_syncobj_destroy(nmx_xe_client_t *c, uint32_t handle) {
    if (handle == 0) return -EINVAL;
    struct nmx_xe_syncobj_destroy req = { handle, 0 };
    return call_struct(c, NMX_XE_UC_SEL_SYNCOBJ_DESTROY, &req, sizeof(req), NULL, 0);
}

int nmx_xe_client_syncobj_signal(nmx_xe_client_t *c, const struct nmx_xe_syncobj_signal *req) {
    if (!req || nmx_xe_validate_syncobj_signal(req) != 0) return -EINVAL;
    return call_struct(c, NMX_XE_UC_SEL_SYNCOBJ_SIGNAL, req, sizeof(*req), NULL, 0);
}

int nmx_xe_client_syncobj_wait(nmx_xe_client_t *c, struct nmx_xe_syncobj_wait *req) {
    if (!req || nmx_xe_validate_syncobj_wait(req) != 0) return -EINVAL;
    struct nmx_xe_syncobj_wait tmp = {0};
    int rc = call_struct(c, NMX_XE_UC_SEL_SYNCOBJ_WAIT, req, sizeof(*req), &tmp, sizeof(tmp));
    if (rc == 0) *req = tmp;
    return rc;
}

int nmx_xe_client_telemetry(nmx_xe_client_t *c, struct nmx_xe_telemetry *out) {
    if (!out) return -EINVAL;
    struct nmx_xe_telemetry tmp = {0};
    int rc = call_struct(c, NMX_XE_UC_SEL_TELEMETRY, NULL, 0, &tmp, sizeof(tmp));
    if (rc == 0) *out = tmp;
    return rc;
}

int nmx_xe_client_exec(nmx_xe_client_t *c, const struct nmx_xe_exec *req) {
    if (!req || nmx_xe_validate_exec(req) != 0) return -EINVAL;
    return call_struct(c, NMX_XE_UC_SEL_EXEC, req, sizeof(*req), NULL, 0);
}

int nmx_xe_client_iosurface_import(nmx_xe_client_t *c, struct nmx_xe_iosurface_import *req) {
    if (!req || nmx_xe_validate_iosurface_import(req) != 0) return -EINVAL;
    struct nmx_xe_iosurface_import tmp = {0};
    int rc = call_struct(c, NMX_XE_UC_SEL_IOSURF_IMPORT, req, sizeof(*req), &tmp, sizeof(tmp));
    if (rc == 0) *req = tmp;
    return rc;
}

int nmx_xe_client_iosurface_dirty(nmx_xe_client_t *c, const struct nmx_xe_iosurface_dirty *req) {
    if (!req || nmx_xe_validate_iosurface_dirty(req) != 0) return -EINVAL;
    return call_struct(c, NMX_XE_UC_SEL_IOSURF_DIRTY, req, sizeof(*req), NULL, 0);
}
