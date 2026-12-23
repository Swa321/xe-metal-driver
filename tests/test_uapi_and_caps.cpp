#include "nmx_xe_uapi.h"
#include "xe_caps_tgl.h"
#include <cstdlib>
#include <cstdio>
#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); std::abort(); } } while (0)

int main() {
    // 1. BO create validation
    nmx_xe_bo_create bo{};
    bo.size_bytes = 4096;
    bo.flags = NMX_XE_BO_FLAG_SYSTEM | NMX_XE_BO_FLAG_WC;
    CHECK(nmx_xe_validate_bo_create(&bo) == 0);

    bo.size_bytes = 0;
    CHECK(nmx_xe_validate_bo_create(&bo) == -2);

    bo.size_bytes = NMX_XE_MAX_BO_SIZE + 4096ull;
    CHECK(nmx_xe_validate_bo_create(&bo) == -2);

    bo.size_bytes = 4097;
    CHECK(nmx_xe_validate_bo_create(&bo) == -3);

    bo.size_bytes = 4096;
    bo.flags = 0x8000u;  // invalid unknown bit
    CHECK(nmx_xe_validate_bo_create(&bo) == -4);

    bo.flags = NMX_XE_BO_FLAG_WC | NMX_XE_BO_FLAG_CACHED;  // mutually exclusive
    CHECK(nmx_xe_validate_bo_create(&bo) == -5);

    // 2. VM bind range & overflow checks
    nmx_xe_vm_bind_entry e{};
    e.op = NMX_XE_VM_BIND_MAP;
    e.bo_handle = 1;
    e.gpu_va = 0x10000ull;
    e.size_bytes = 0x4000ull;
    CHECK(nmx_xe_validate_vm_bind_entry(&e) == 0);

    e.gpu_va = NMX_XE_PPGTT_LIMIT - 4096ull;
    e.size_bytes = 8192ull;  // crosses 48-bit PPGTT ceiling
    CHECK(nmx_xe_validate_vm_bind_entry(&e) == -7);

    e.gpu_va = 0x10000ull;
    e.bo_offset = UINT64_MAX - 4095ull;
    e.size_bytes = 8192ull;  // uint64 wrap
    CHECK(nmx_xe_validate_vm_bind_entry(&e) == -8);

    e.bo_offset = 0;
    e.bo_handle = 0;
    e.op = NMX_XE_VM_BIND_MAP;
    CHECK(nmx_xe_validate_vm_bind_entry(&e) == -9);

    e.op = NMX_XE_VM_BIND_UNMAP;
    CHECK(nmx_xe_validate_vm_bind_entry(&e) == 0);

    // 3. Exec validation
    nmx_xe_exec ex{};
    ex.queue_id = 1;
    ex.num_batch_addrs = 1;
    ex.batch_addrs_ptr = 0xdeadbeefull;
    CHECK(nmx_xe_validate_exec(&ex) == 0);

    ex.num_batch_addrs = NMX_XE_MAX_BATCHES + 1;
    CHECK(nmx_xe_validate_exec(&ex) == -3);

    ex.num_batch_addrs = 1;
    ex.num_syncs = 1;
    ex.syncs_ptr = 0;
    CHECK(nmx_xe_validate_exec(&ex) == -6);

    // 4. IOSurface import validation (incl. pitch overflow, fourcc, alignment, planar NV12, RGBA16F)
    nmx_xe_iosurface_import imp{};
    imp.surface_id = 42;
    imp.width = 1920;
    imp.height = 1080;
    imp.fourcc = NMX_XE_FOURCC_BGRA;
    imp.bytes_per_row = 1920 * 4;
    imp.modifier = NMX_XE_MOD_Y_TILED_GEN12_RC_CCS;
    CHECK(nmx_xe_validate_iosurface_import(&imp) == 0);

    imp.bytes_per_row = 100;  // too narrow
    CHECK(nmx_xe_validate_iosurface_import(&imp) == -7);

    imp.bytes_per_row = 0xFFFFFF00u;  // exceeds PLANE_STRIDE & bytes_per_row*height overflow guard
    CHECK(nmx_xe_validate_iosurface_import(&imp) == -8);

    imp.fourcc = 0;
    imp.bytes_per_row = 1920 * 4;
    CHECK(nmx_xe_validate_iosurface_import(&imp) == -6);

    // RGBA16F requires 8 B/px (7680 is too narrow for 1920px RGBA16F)
    imp.fourcc = NMX_XE_FOURCC_RGHA;
    imp.bytes_per_row = 1920 * 4;
    CHECK(nmx_xe_validate_iosurface_import(&imp) == -7);
    imp.bytes_per_row = 1920 * 8;
    CHECK(nmx_xe_validate_iosurface_import(&imp) == 0);

    // Planar NV12 ('420v') plane 0 & 1
    imp.fourcc = NMX_XE_FOURCC_420V;
    imp.modifier = NMX_XE_MOD_LINEAR;
    imp.plane = 0;
    imp.bytes_per_row = 1920;
    CHECK(nmx_xe_validate_iosurface_import(&imp) == 0);
    imp.plane = 1;
    imp.bytes_per_row = 1920;
    CHECK(nmx_xe_validate_iosurface_import(&imp) == 0);
    imp.plane = 2;
    CHECK(nmx_xe_validate_iosurface_import(&imp) == -6);

    imp.fourcc = NMX_XE_FOURCC_BGRA;
    imp.plane = 0;
    imp.bytes_per_row = 1920 * 4;
    imp.modifier = 99;
    CHECK(nmx_xe_validate_iosurface_import(&imp) == -5);

    imp.modifier = NMX_XE_MOD_LINEAR;
    imp.flags = 2;
    CHECK(nmx_xe_validate_iosurface_import(&imp) == -4);

    // UNMAP rejects non-zero bo_handle/bo_offset; syncobj_wait rejects negative/excessive timeout
    e.op = NMX_XE_VM_BIND_UNMAP;
    e.bo_handle = 1;
    CHECK(nmx_xe_validate_vm_bind_entry(&e) == -10);
    e.bo_handle = 0;
    e.bo_offset = 4096;
    CHECK(nmx_xe_validate_vm_bind_entry(&e) == -10);
    e.bo_offset = 0;
    CHECK(nmx_xe_validate_vm_bind_entry(&e) == 0);

    nmx_xe_syncobj_wait sw{};
    sw.handle = 1;
    sw.timeout_ns = -1;
    CHECK(nmx_xe_validate_syncobj_wait(&sw) == -4);
    sw.timeout_ns = NMX_XE_MAX_SYNC_WAIT_NS + 1;
    CHECK(nmx_xe_validate_syncobj_wait(&sw) == -4);
    sw.timeout_ns = 1000000ll;
    CHECK(nmx_xe_validate_syncobj_wait(&sw) == 0);

    nmx_xe_vm_bind vb{};
    vb.vm_id = 1; vb.num_entries = 1; vb.entries_ptr = 0x1000;
    CHECK(nmx_xe_validate_vm_bind(&vb) == 0);
    vb.num_entries = 0;
    CHECK(nmx_xe_validate_vm_bind(&vb) == -3);

    nmx_xe_exec_queue_create qc{};
    qc.vm_id = 1; qc.engine_class = NMX_XE_ENGINE_RENDER; qc.priority = NMX_XE_PRIO_HIGH;
    CHECK(nmx_xe_validate_exec_queue_create(&qc) == 0);
    qc.engine_class = NMX_XE_ENGINE_COUNT;
    CHECK(nmx_xe_validate_exec_queue_create(&qc) == -3);

    nmx_xe_iosurface_dirty dr{};
    dr.surface_id = 7; dr.plane = 0; dr.flags = 1;
    CHECK(nmx_xe_validate_iosurface_dirty(&dr) == 0);
    dr.plane = 2;
    CHECK(nmx_xe_validate_iosurface_dirty(&dr) == -3);

    // 5. Tiger Lake 8086:9A49 profile sanity (8 GB vs 16 GB RAM scaling)
    auto p8  = nmx_xe_profile_tgl_9a49(8ull * 1024 * 1024 * 1024);
    auto p16 = nmx_xe_profile_tgl_9a49(16ull * 1024 * 1024 * 1024);
    CHECK(p8.vendor_id == 0x8086 && p8.device_id == 0x9A49);
    CHECK(p8.gen == 12 && p8.display_ver == 12 && p8.max_eus == 96);
    CHECK(p8.max_working_set_mb == 1536u && p8.shader_cache_cap_mb == 256u);
    CHECK(p16.max_working_set_mb == 3072u && p16.shader_cache_cap_mb == 512u);
    CHECK(!p8.supports_hw_raytracing && !p8.supports_hw_mesh_shaders);
    CHECK(!p8.hw_encode_prores && p8.hw_encode_hevc && p8.hw_decode_av1);

    std::printf("PASS: test_uapi_and_caps\n");
    return 0;
}
