#include "nmx_xe_anv_glue.h"
#include <cerrno>
#include <cstdio>
#include <cstdlib>

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); std::abort(); } } while (0)

int main() {
    // 1. Page alignment & overflow guard
    CHECK(nmx_anv_align_up_page(0) == NMX_XE_PAGE_SIZE);
    CHECK(nmx_anv_align_up_page(1) == NMX_XE_PAGE_SIZE);
    CHECK(nmx_anv_align_up_page(4096) == 4096);
    CHECK(nmx_anv_align_up_page(4097) == 8192);
    CHECK(nmx_anv_align_up_page(UINT64_MAX) == 0);

    // 2. BO flag translation respects nmx_xe_uapi.h mutual-exclusion rules
    struct nmx_xe_bo_create bc{};
    bc.size_bytes = 4096;

    uint32_t f_def = nmx_anv_translate_bo_flags(0);
    CHECK((f_def & NMX_XE_BO_FLAG_SYSTEM) && (f_def & NMX_XE_BO_FLAG_WC) && !(f_def & NMX_XE_BO_FLAG_CACHED));
    bc.flags = f_def; CHECK(nmx_xe_validate_bo_create(&bc) == 0);

    uint32_t f_wb = nmx_anv_translate_bo_flags(NMX_ANV_BO_HOST_CACHED);
    CHECK((f_wb & NMX_XE_BO_FLAG_CACHED) && !(f_wb & NMX_XE_BO_FLAG_WC));
    bc.flags = f_wb; CHECK(nmx_xe_validate_bo_create(&bc) == 0);

    // SCANOUT overrides HOST_CACHED -> WC (legal for Display v12 scanout)
    uint32_t f_sc = nmx_anv_translate_bo_flags(NMX_ANV_BO_SCANOUT | NMX_ANV_BO_HOST_CACHED | NMX_ANV_BO_EXTERNAL);
    CHECK((f_sc & NMX_XE_BO_FLAG_SCANOUT) && (f_sc & NMX_XE_BO_FLAG_SHARED) &&
          (f_sc & NMX_XE_BO_FLAG_WC) && !(f_sc & NMX_XE_BO_FLAG_CACHED));
    bc.flags = f_sc; CHECK(nmx_xe_validate_bo_create(&bc) == 0);

    // WC + HOST_CACHED -> WC (never violates mutual exclusion)
    uint32_t f_both = nmx_anv_translate_bo_flags(NMX_ANV_BO_WRITE_COMBINE | NMX_ANV_BO_HOST_CACHED);
    CHECK((f_both & NMX_XE_BO_FLAG_WC) && !(f_both & NMX_XE_BO_FLAG_CACHED));
    bc.flags = f_both; CHECK(nmx_xe_validate_bo_create(&bc) == 0);

    // 3. Null & validation safety on ANV glue entrypoints
    uint32_t h = 0; uint64_t actual = 0, uva = 0;
    CHECK(nmx_anv_gem_create(nullptr, 0, 4096, 0, &h, &actual) == -EINVAL);
    CHECK(nmx_anv_gem_close(nullptr, 1) == -EINVAL);
    CHECK(nmx_anv_gem_mmap(nullptr, 1, 0, 4096, 0, &uva) == -EINVAL);
    CHECK(nmx_anv_gem_munmap(nullptr, 1, 0x1000) == -EINVAL);
    CHECK(nmx_anv_vm_bind_bo(nullptr, 1, 1, 0, 0x1000, 4096, 0, 0) == -EINVAL);
    CHECK(nmx_anv_vm_unbind_range(nullptr, 1, 0x1000, 4096, 0, 0) == -EINVAL);
    struct nmx_xe_exec ex{};
    CHECK(nmx_anv_queue_exec_stub(nullptr, &ex) == -EINVAL);

    // 4. errno -> VkResult status mapping
    CHECK(nmx_anv_errno_to_vk_status(0) == NMX_ANV_VK_OK);
    CHECK(nmx_anv_errno_to_vk_status(-ENOTSUP) == NMX_ANV_VK_FEATURE_NOT_PRESENT);
    CHECK(nmx_anv_errno_to_vk_status(-ENOMEM) == NMX_ANV_VK_OUT_OF_MEMORY);
    CHECK(nmx_anv_errno_to_vk_status(-ENOSPC) == NMX_ANV_VK_OUT_OF_MEMORY);
    CHECK(nmx_anv_errno_to_vk_status(-EINVAL) == NMX_ANV_VK_INIT_FAILED);
    CHECK(nmx_anv_errno_to_vk_status(-ENOENT) == NMX_ANV_VK_INIT_FAILED);
    CHECK(nmx_anv_errno_to_vk_status(-EPERM) == NMX_ANV_VK_INIT_FAILED);
    CHECK(nmx_anv_errno_to_vk_status(-EBUSY) == NMX_ANV_VK_INIT_FAILED);
    CHECK(nmx_anv_errno_to_vk_status(-ENXIO) == NMX_ANV_VK_DEVICE_LOST);
    CHECK(nmx_anv_errno_to_vk_status(-EIO) == NMX_ANV_VK_DEVICE_LOST);

    // 5. nmx_anv_vm_bind_batch() bounds & validation checks
    struct nmx_xe_vm_bind_entry e{};
    e.op = NMX_XE_VM_BIND_MAP;
    e.bo_handle = 1;
    e.gpu_va = 0x100000ull;
    e.size_bytes = 4096ull;
    CHECK(nmx_anv_vm_bind_batch(nullptr, 1, &e, 1, 0, 0) == -EINVAL);
    CHECK(nmx_anv_vm_bind_batch((nmx_xe_client_t *)0x1, 0, &e, 1, 0, 0) == -EINVAL);
    CHECK(nmx_anv_vm_bind_batch((nmx_xe_client_t *)0x1, 1, nullptr, 1, 0, 0) == -EINVAL);
    CHECK(nmx_anv_vm_bind_batch((nmx_xe_client_t *)0x1, 1, &e, 0, 0, 0) == -EINVAL);
    CHECK(nmx_anv_vm_bind_batch((nmx_xe_client_t *)0x1, 1, &e, NMX_XE_MAX_BIND_OPS + 1u, 0, 0) == -EINVAL);
    e.size_bytes = 123ull;  // unaligned -> caught before touching client handle
    CHECK(nmx_anv_vm_bind_batch((nmx_xe_client_t *)0x1, 1, &e, 1, 0, 0) == -EINVAL);

    // 6. nmx_anv_queue_exec_stub() rejects invalid exec request before touching client handle
    ex.queue_id = 0; ex.num_batch_addrs = 1; ex.batch_addrs_ptr = 0x1000ull;
    CHECK(nmx_anv_queue_exec_stub((nmx_xe_client_t *)0x1, &ex) == -EINVAL);
    ex.queue_id = 1; ex.num_batch_addrs = NMX_XE_MAX_BATCHES + 1u;
    CHECK(nmx_anv_queue_exec_stub((nmx_xe_client_t *)0x1, &ex) == -EINVAL);

    std::printf("PASS: test_anv_glue\n");
    return 0;
}
