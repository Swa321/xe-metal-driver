#include "nmx_xe_client.h"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#ifdef __APPLE__
#include <IOKit/IOReturn.h>
#include <mach/kern_return.h>
#endif

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); std::abort(); } } while (0)

int main() {
    // 1. Every selector (18/18) has exact expected ABI v1.1 struct sizes
    const struct { uint32_t sel, in_sz, out_sz; } expected[NMX_XE_UC_SEL_COUNT] = {
        { NMX_XE_UC_SEL_DEVICE_INFO,      0, 72 },
        { NMX_XE_UC_SEL_BO_CREATE,       32, 32 },
        { NMX_XE_UC_SEL_BO_DESTROY,       8,  0 },
        { NMX_XE_UC_SEL_BO_MAP,          32, 32 },
        { NMX_XE_UC_SEL_BO_UNMAP,        16,  0 },
        { NMX_XE_UC_SEL_VM_CREATE,        8,  8 },
        { NMX_XE_UC_SEL_VM_DESTROY,       8,  0 },
        { NMX_XE_UC_SEL_VM_BIND,         32,  0 },
        { NMX_XE_UC_SEL_QUEUE_CREATE,    16, 16 },
        { NMX_XE_UC_SEL_QUEUE_DESTROY,    8,  0 },
        { NMX_XE_UC_SEL_SYNCOBJ_CREATE,   8,  8 },
        { NMX_XE_UC_SEL_SYNCOBJ_DESTROY,  8,  0 },
        { NMX_XE_UC_SEL_SYNCOBJ_SIGNAL,  16,  0 },
        { NMX_XE_UC_SEL_SYNCOBJ_WAIT,    32, 32 },
        { NMX_XE_UC_SEL_TELEMETRY,        0, 64 },
        { NMX_XE_UC_SEL_EXEC,            32,  0 },
        { NMX_XE_UC_SEL_IOSURF_IMPORT,   48, 48 },
        { NMX_XE_UC_SEL_IOSURF_DIRTY,    24,  0 },
    };
    for (uint32_t i = 0; i < NMX_XE_UC_SEL_COUNT; i++) {
        nmx_xe_uc_spec sp{};
        CHECK(nmx_xe_uc_spec_for(expected[i].sel, &sp) == 0);
        CHECK(sp.selector == expected[i].sel && sp.reserved == 0);
        CHECK(sp.in_size == expected[i].in_sz && sp.out_size == expected[i].out_sz);
        CHECK((sp.in_size % 8u) == 0 && (sp.out_size % 8u) == 0);
    }
    nmx_xe_uc_spec bad{};
    CHECK(nmx_xe_uc_spec_for(NMX_XE_UC_SEL_COUNT, &bad) == -2);
    CHECK(nmx_xe_uc_spec_for(0, nullptr) == -1);

    // 2. Complete IOReturn + Mach KERN_* -> errno mapping
#ifdef __APPLE__
    CHECK(nmx_xe_ioret_to_errno(kIOReturnSuccess) == 0);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnBadArgument) == -EINVAL);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnInvalid) == -EINVAL);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnNoMemory) == -ENOMEM);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnNoResources) == -ENOMEM);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnNoSpace) == -ENOSPC);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnNotFound) == -ENOENT);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnNotPermitted) == -EPERM);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnNotPrivileged) == -EPERM);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnBusy) == -EBUSY);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnExclusiveAccess) == -EBUSY);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnNotReady) == -EAGAIN);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnUnsupported) == -ENOTSUP);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnAborted) == -EINTR);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnTimeout) == -ETIMEDOUT);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnNotAttached) == -ENXIO);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnNotOpen) == -ENXIO);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnOffline) == -ENXIO);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnNoDevice) == -ENXIO);
    CHECK(nmx_xe_ioret_to_errno(kIOReturnError) == -EIO);
    CHECK(nmx_xe_ioret_to_errno(KERN_INVALID_ARGUMENT) == -EINVAL);
    CHECK(nmx_xe_ioret_to_errno(KERN_NO_ACCESS) == -EPERM);
    CHECK(nmx_xe_ioret_to_errno(KERN_RESOURCE_SHORTAGE) == -ENOMEM);
    CHECK(nmx_xe_ioret_to_errno(KERN_NOT_SUPPORTED) == -ENOTSUP);
#endif

    // 3. Null-safety across ALL 18 client wrapper functions
    CHECK(nmx_xe_client_open(nullptr) == -EINVAL);
    nmx_xe_client_close(nullptr);
    struct nmx_xe_device_info di{};
    struct nmx_xe_bo_create bc{};
    struct nmx_xe_bo_map bm{};
    struct nmx_xe_bo_unmap bu{};
    struct nmx_xe_vm_create vc{};
    struct nmx_xe_vm_bind vb{};
    struct nmx_xe_exec_queue_create qc{};
    struct nmx_xe_syncobj_create sc{};
    struct nmx_xe_syncobj_signal ss{};
    struct nmx_xe_syncobj_wait sw{};
    struct nmx_xe_telemetry tel{};
    struct nmx_xe_exec ex{};
    struct nmx_xe_iosurface_import ii{};
    struct nmx_xe_iosurface_dirty id{};
    CHECK(nmx_xe_client_device_info(nullptr, &di) == -EINVAL);
    CHECK(nmx_xe_client_bo_create(nullptr, &bc) == -EINVAL);
    CHECK(nmx_xe_client_bo_destroy(nullptr, 0) == -EINVAL);
    CHECK(nmx_xe_client_bo_map(nullptr, &bm) == -EINVAL);
    CHECK(nmx_xe_client_bo_unmap(nullptr, &bu) == -EINVAL);
    CHECK(nmx_xe_client_vm_create(nullptr, &vc) == -EINVAL);
    CHECK(nmx_xe_client_vm_destroy(nullptr, 0) == -EINVAL);
    CHECK(nmx_xe_client_vm_bind(nullptr, &vb) == -EINVAL);
    CHECK(nmx_xe_client_queue_create(nullptr, &qc) == -EINVAL);
    CHECK(nmx_xe_client_queue_destroy(nullptr, 0) == -EINVAL);
    CHECK(nmx_xe_client_syncobj_create(nullptr, &sc) == -EINVAL);
    CHECK(nmx_xe_client_syncobj_destroy(nullptr, 0) == -EINVAL);
    CHECK(nmx_xe_client_syncobj_signal(nullptr, &ss) == -EINVAL);
    CHECK(nmx_xe_client_syncobj_wait(nullptr, &sw) == -EINVAL);
    CHECK(nmx_xe_client_telemetry(nullptr, &tel) == -EINVAL);
    CHECK(nmx_xe_client_exec(nullptr, &ex) == -EINVAL);
    CHECK(nmx_xe_client_iosurface_import(nullptr, &ii) == -EINVAL);
    CHECK(nmx_xe_client_iosurface_dirty(nullptr, &id) == -EINVAL);

    // 4. Honest open failure when NMIntelXeDRM.kext is not loaded yet
    nmx_xe_client_t *c = nullptr;
    int rc = nmx_xe_client_open(&c);
    if (rc == 0) {
        CHECK(c != nullptr);
        nmx_xe_client_close(c);
    } else {
        CHECK(rc == -ENXIO && c == nullptr);
    }

    std::printf("PASS: test_xe_uc\n");
    return 0;
}
