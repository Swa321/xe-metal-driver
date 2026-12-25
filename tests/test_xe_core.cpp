#include "nmx_xe_core.h"
#include <cstdlib>
#include <cstdio>
#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); std::abort(); } } while (0)

using namespace xe::core;

int main() {
    // 1. mmap token encode/decode safety (including uint32_t wrap & signed off_t bounds)
    uint32_t slot = 999;
    uint64_t inner = 999;
    uint64_t off0 = encodeMmapOffset(0);
    uint64_t off7 = encodeMmapOffset(7);
    CHECK(decodeMmapOffset(off0, 256, &slot, &inner) && slot == 0 && inner == 0);
    CHECK(decodeMmapOffset(off7 + 8192, 256, &slot, &inner) && slot == 7 && inner == 8192);
    CHECK(encodeMmapOffset(UINT32_MAX) == 0);                              // no uint32 wrap
    CHECK(encodeMmapOffset(0x7FFFFFFFu) == 0);                             // stays within signed off_t
    CHECK(encodeMmapOffset(0x7FFFFFFEu) <= (uint64_t)INT64_MAX);           // max valid slot
    CHECK(!decodeMmapOffset((uint64_t)INT64_MAX + 1ull, 256, &slot, &inner));
    CHECK(!decodeMmapOffset(0, 256, &slot, &inner));                       // zero bucket invalid
    CHECK(!decodeMmapOffset(off7 + 123, 256, &slot, &inner));              // unaligned
    CHECK(!decodeMmapOffset(encodeMmapOffset(256), 256, &slot, &inner));   // out-of-range slot
    CHECK(!decodeMmapOffset(off7 + NMX_XE_MAX_BO_SIZE, 256, &slot, &inner)); // >= 2 GiB inner

    // 2. PPGTT VM interval map tests
    VmIntervalTable vm{};
    vm.clear();
    // Valid map: 64 KiB BO mapped at 0x100000 (offset 4096, size 16384)
    CHECK(vm.mapRange(1, 10, 65536, 4096, 0x100000, 16384) == 0);
    // Out-of-BO bounds rejected
    CHECK(vm.mapRange(1, 10, 65536, 61440, 0x200000, 8192) == -3);
    // PPGTT limit & wrap rejected
    CHECK(vm.mapRange(1, 10, 65536, 0, NMX_XE_PPGTT_LIMIT, 4096) == -2);
    CHECK(vm.mapRange(1, 10, 65536, 0, NMX_XE_PPGTT_LIMIT - 4096, 8192) == -2);
    CHECK(vm.mapRange(1, 10, 65536, 0, NMX_XE_PPGTT_LIMIT - 4096, 4096) == 0);
    CHECK(vm.unmapExact(1, NMX_XE_PPGTT_LIMIT - 4096, 4096) == 0);
    // Overlap in same VM rejected (exact, partial start, partial end)
    CHECK(vm.mapRange(1, 11, 65536, 0, 0x100000, 4096) == -4);
    CHECK(vm.mapRange(1, 11, 65536, 0, 0x103000, 8192) == -4);
    CHECK(vm.mapRange(1, 11, 65536, 0, 0x0FF000, 8192) == -4);
    // Adjacent non-overlapping range allowed
    CHECK(vm.mapRange(1, 11, 65536, 0, 0x104000, 8192) == 0);
    // Same GPU VA in DIFFERENT VM allowed (isolated PPGTT!)
    CHECK(vm.mapRange(2, 12, 65536, 0, 0x100000, 16384) == 0);

    // Lookup translation & boundary checks
    uint32_t outBO = 0; uint64_t outOff = 0;
    CHECK(vm.lookup(1, 0x100000, 16384, &outBO, &outOff) && outBO == 10 && outOff == 4096);
    CHECK(vm.lookup(1, 0x102000, 4096, &outBO, &outOff) && outBO == 10 && outOff == 12288);
    CHECK(vm.lookup(1, 0x103FFF, 1, &outBO, &outOff) && outBO == 10 && outOff == 20479);
    CHECK(!vm.lookup(1, 0x103000, 8192, &outBO, &outOff));  // crosses into BO 11
    CHECK(!vm.lookup(0, 0x100000, 4096, &outBO, &outOff));  // vm_id == 0
    CHECK(!vm.lookup(1, 0x100000, 0, &outBO, &outOff));     // access_size == 0
    CHECK(!vm.lookup(1, UINT64_MAX - 10, 4096, &outBO, &outOff));
    CHECK(vm.hasMappingsForBO(10));
    CHECK(!vm.hasMappingsForBO(99));

    // Exact unmap + wrong-size unmap rejected + removeAllForBO across multiple VMs
    CHECK(vm.unmapExact(1, 0x100000, 4096) == -2);
    CHECK(vm.unmapExact(1, 0x100000, 16384) == 0);
    CHECK(!vm.hasMappingsForBO(10));
    CHECK(vm.mapRange(2, 11, 65536, 0, 0x200000, 4096) == 0);
    CHECK(vm.removeAllForBO(11) == 2);  // VM 1 + VM 2
    CHECK(vm.removeAllForVM(2) == 1);   // BO 12

    // Table-full (-5) & slot reuse after unmapExact
    vm.clear();
    for (uint32_t i = 0; i < kMaxVmMappings; i++) {
        CHECK(vm.mapRange(1, 10, 4096, 0, 0x100000ull + (uint64_t)i * 4096ull, 4096) == 0);
    }
    CHECK(vm.mapRange(1, 10, 4096, 0, 0x80000000ull, 4096) == -5);
    CHECK(vm.unmapExact(1, 0x100000ull, 4096) == 0);
    CHECK(vm.mapRange(1, 10, 4096, 0, 0x80000000ull, 4096) == 0);

    // 3. Monotonic timeline syncobj tests (including UINT64_MAX saturation)
    TimelineSyncState sync{};
    sync.reset(false);
    CHECK(sync.isSignaled(0));
    CHECK(!sync.isSignaled(1));
    CHECK(!sync.signal(0));
    CHECK(sync.signal(5));
    CHECK(sync.isSignaled(3) && sync.isSignaled(5) && !sync.isSignaled(6));
    CHECK(!sync.signal(5));   // non-increasing rejected
    CHECK(!sync.signal(2));   // regression rejected
    CHECK(sync.signal(UINT64_MAX));
    CHECK(sync.isSignaled(UINT64_MAX));
    CHECK(!sync.signal(UINT64_MAX));

    sync.reset(true);
    CHECK(sync.isSignaled(1) && !sync.isSignaled(2));

    // 4. UAPI v1.1 signal, BO map/unmap, VM bind, exec, syncobj wait validation
    nmx_xe_syncobj_signal sig{};
    sig.handle = 1; sig.value = 1;
    CHECK(nmx_xe_validate_syncobj_signal(&sig) == 0);
    sig.handle = 0;
    CHECK(nmx_xe_validate_syncobj_signal(&sig) == -2);
    sig.handle = 1; sig.value = 0;
    CHECK(nmx_xe_validate_syncobj_signal(&sig) == -4);
    sig.value = 1; sig.flags = 1;
    CHECK(nmx_xe_validate_syncobj_signal(&sig) == -3);

    nmx_xe_bo_map bm{};
    bm.handle = 3; bm.offset = 4096; bm.length = 8192;
    CHECK(nmx_xe_validate_bo_map(&bm) == 0);
    bm.length = 0;
    CHECK(nmx_xe_validate_bo_map(&bm) == 0);
    bm.offset = 123;
    CHECK(nmx_xe_validate_bo_map(&bm) == -4);
    bm.offset = 4096; bm.length = 123;
    CHECK(nmx_xe_validate_bo_map(&bm) == -5);
    bm.offset = NMX_XE_MAX_BO_SIZE; bm.length = 0;
    CHECK(nmx_xe_validate_bo_map(&bm) == -6);
    bm.offset = NMX_XE_MAX_BO_SIZE - 4096; bm.length = 8192;
    CHECK(nmx_xe_validate_bo_map(&bm) == -7);
    bm.offset = 4096; bm.length = 4096; bm.flags = 2;
    CHECK(nmx_xe_validate_bo_map(&bm) == -3);

    nmx_xe_bo_unmap bu{};
    bu.handle = 3; bu.user_addr = 0x100000000ull;
    CHECK(nmx_xe_validate_bo_unmap(&bu) == 0);
    bu.handle = 0;
    CHECK(nmx_xe_validate_bo_unmap(&bu) == -2);
    bu.handle = 3; bu.user_addr = 0;
    CHECK(nmx_xe_validate_bo_unmap(&bu) == -4);
    bu.user_addr = 0x1000; bu.reserved = 1;
    CHECK(nmx_xe_validate_bo_unmap(&bu) == -3);

    nmx_xe_vm_bind_entry vbe{};
    vbe.op = NMX_XE_VM_BIND_PREFETCH; vbe.bo_handle = 0; vbe.gpu_va = 0x1000; vbe.size_bytes = 4096;
    CHECK(nmx_xe_validate_vm_bind_entry(&vbe) == -11);
    vbe.bo_handle = 1;
    CHECK(nmx_xe_validate_vm_bind_entry(&vbe) == 0);

    nmx_xe_vm_bind vb{};
    vb.vm_id = 1; vb.num_entries = 1; vb.entries_ptr = 0x1000;
    vb.sync_out_handle = 0; vb.sync_out_value = 5;
    CHECK(nmx_xe_validate_vm_bind(&vb) == -6);
    vb.sync_out_handle = 2; vb.sync_out_value = 0;
    CHECK(nmx_xe_validate_vm_bind(&vb) == -7);
    vb.sync_out_value = 5;
    CHECK(nmx_xe_validate_vm_bind(&vb) == 0);

    nmx_xe_exec ex{};
    ex.queue_id = 1; ex.num_batch_addrs = 1; ex.batch_addrs_ptr = 0x1000;
    ex.num_syncs = 0; ex.syncs_ptr = 0x2000;
    CHECK(nmx_xe_validate_exec(&ex) == -7);
    ex.syncs_ptr = 0;
    CHECK(nmx_xe_validate_exec(&ex) == 0);

    nmx_xe_syncobj_wait sw{};
    sw.handle = 1; sw.flags = 1; sw.target_value = 1; sw.timeout_ns = 100;
    CHECK(nmx_xe_validate_syncobj_wait(&sw) == -3);
    sw.flags = 0;
    CHECK(nmx_xe_validate_syncobj_wait(&sw) == 0);

    // 5. EXEC batch validation + dry-run Gen12 ring emission
    vm.clear();
    CHECK(vm.mapRange(1, 10, 65536, 0, 0x200000ull, 16384) == 0);
    xe::ring::RingBuffer<256u> dryRing{};
    uint64_t okBatch[2] = { 0x200000ull, 0x201004ull };
    CHECK(validateExecBatchesAndEmit(vm, 1, okBatch, 2, &dryRing) == 0);
    CHECK(dryRing.usedDwords() == 28u);  // 2 * 14-dword exec packets

    // Unmapped batch VA -> -3
    uint64_t unmappedBatch[1] = { 0x300000ull };
    CHECK(validateExecBatchesAndEmit(vm, 1, unmappedBatch, 1, &dryRing) == -3);
    // Misaligned / zero / out-of-PPGTT batch VA -> -2
    uint64_t misalignedBatch[1] = { 0x200002ull };
    CHECK(validateExecBatchesAndEmit(vm, 1, misalignedBatch, 1, &dryRing) == -2);
    uint64_t zeroBatch[1] = { 0ull };
    CHECK(validateExecBatchesAndEmit(vm, 1, zeroBatch, 1, &dryRing) == -2);
    uint64_t oobBatch[1] = { NMX_XE_PPGTT_LIMIT };
    CHECK(validateExecBatchesAndEmit(vm, 1, oobBatch, 1, &dryRing) == -2);
    // Bad VM / queue / count / null ring -> -1
    CHECK(validateExecBatchesAndEmit(vm, 0, okBatch, 1, &dryRing) == -1);
    CHECK(validateExecBatchesAndEmit(vm, 1, okBatch, 0, &dryRing) == -1);
    CHECK(validateExecBatchesAndEmit(vm, 1, okBatch, NMX_XE_MAX_BATCHES + 1u, &dryRing) == -1);
    CHECK(validateExecBatchesAndEmit(vm, 1, okBatch, 1, (xe::ring::RingBuffer<256u> *)nullptr) == -1);
    // Max batch count (16) fits in RingBuffer<256u> (16 * 14 = 224 <= 248 free)
    uint64_t maxBatches[NMX_XE_MAX_BATCHES];
    for (uint32_t i = 0; i < NMX_XE_MAX_BATCHES; i++) {
        maxBatches[i] = 0x200000ull + (uint64_t)i * 64ull;
    }
    CHECK(validateExecBatchesAndEmit(vm, 1, maxBatches, NMX_XE_MAX_BATCHES, &dryRing) == 0);
    CHECK(dryRing.usedDwords() == NMX_XE_MAX_BATCHES * 14u);

    // Invalid queue / sync handles via UAPI validators
    nmx_xe_exec badQueue{};
    badQueue.queue_id = 0; badQueue.num_batch_addrs = 1; badQueue.batch_addrs_ptr = 0x1000;
    CHECK(nmx_xe_validate_exec(&badQueue) == -2);
    nmx_xe_sync badSync{};
    badSync.handle = 0; badSync.flags = NMX_XE_SYNC_FLAG_SIGNAL | NMX_XE_SYNC_FLAG_TIMELINE;
    CHECK(nmx_xe_validate_sync(&badSync) == -2);
    badSync.handle = 1; badSync.flags = 0x80u;
    CHECK(nmx_xe_validate_sync(&badSync) == -3);

    std::printf("PASS: test_xe_core\n");
    return 0;
}
