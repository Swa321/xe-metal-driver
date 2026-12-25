#include "nmx_xe_iosurface.h"
#include <cstdio>
#include <cstdlib>

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); std::abort(); } } while (0)

int main() {
    using namespace xe::iosurf;

    BridgeTable tbl{};
    tbl.clear();

    // 1. Valid 1080p BGRA linear surface import -> exact nvmtl_vram_rec ABI output
    nmx_xe_iosurface_import req{};
    req.surface_id = 42;
    req.plane = 0;
    req.width = 1920;
    req.height = 1080;
    req.bytes_per_row = 7680;  // 1920 * 4, 64B-aligned
    req.fourcc = NMX_XE_FOURCC_BGRA;
    req.modifier = NMX_XE_MOD_LINEAR;

    nmx_nvmtl_vram_rec rec{};
    CHECK(tbl.importSurface(&req, 7, &rec) == 0);
    CHECK(rec.version == 1 && rec.surfaceID == 42 && rec.plane == 0 && rec.pad == 0);
    CHECK(rec.size_B == 7680ull * 1080ull);

    // Duplicate (surface_id, plane) rejected
    CHECK(tbl.importSurface(&req, 8, &rec) == -3);

    // 2. NV12 chroma plane (plane 1) uses half-height sizing
    nmx_xe_iosurface_import uv{};
    uv.surface_id = 43;
    uv.plane = 1;
    uv.width = 1920;
    uv.height = 1081;  // odd height -> ceil(1081/2) = 541 rows
    uv.bytes_per_row = 1920;
    uv.fourcc = NMX_XE_FOURCC_420V;
    uv.modifier = NMX_XE_MOD_LINEAR;
    CHECK(tbl.importSurface(&uv, 9, &rec) == 0);
    CHECK(rec.size_B == 1920ull * 541ull);

    // 3. markDirty() -> consumeDirty() -> second consume returns false
    nmx_xe_iosurface_dirty d{};
    d.surface_id = 42;
    d.plane = 0;
    d.flags = 1;  // needs_flip
    d.syncobj_handle = 5;
    d.timeline_value = 99;
    uint32_t gen = 0;
    CHECK(tbl.markDirty(&d, &gen) == 0 && gen == 1);

    uint32_t bo = 0, sync = 0; uint64_t val = 0; bool flip = false;
    CHECK(tbl.consumeDirty(42, 0, &bo, &flip, &sync, &val));
    CHECK(bo == 7 && flip && sync == 5 && val == 99);
    CHECK(!tbl.consumeDirty(42, 0, &bo, &flip, &sync, &val));  // already consumed

    // Missing surface rejected
    d.surface_id = 999;
    CHECK(tbl.markDirty(&d, &gen) == -2);

    // 4. Release + re-import allowed
    CHECK(tbl.releaseSurface(42, 0) == 0);
    CHECK(tbl.releaseSurface(42, 0) == -1);
    CHECK(tbl.importSurface(&req, 10, &rec) == 0);

    // 5. Table full (-4)
    tbl.clear();
    for (uint32_t i = 0; i < kMaxImportedSurfaces; i++) {
        req.surface_id = i + 1;
        CHECK(tbl.importSurface(&req, i + 1, &rec) == 0);
    }
    req.surface_id = 9999;
    CHECK(tbl.importSurface(&req, 9999, &rec) == -4);

    // 6. computePlaneSizeBytes() & validation edge cases
    uint64_t planeBytes = 0;
    nmx_xe_iosurface_import bad{};
    bad.surface_id = 0; bad.width = 64; bad.height = 64; bad.bytes_per_row = 256;
    bad.fourcc = NMX_XE_FOURCC_BGRA; bad.modifier = NMX_XE_MOD_LINEAR;
    CHECK(computePlaneSizeBytes(&bad, &planeBytes) == -2);           // surface_id == 0
    bad.surface_id = 1; bad.width = 0;
    CHECK(computePlaneSizeBytes(&bad, &planeBytes) == -2);           // zero width
    bad.width = NMX_XE_MAX_DIM + 1u;
    CHECK(computePlaneSizeBytes(&bad, &planeBytes) == -2);           // oversized width
    bad.width = 64; bad.bytes_per_row = 260;                         // misaligned linear (not 64B)
    CHECK(computePlaneSizeBytes(&bad, &planeBytes) == -2);
    bad.bytes_per_row = 256; bad.modifier = NMX_XE_MOD_X_TILED;      // misaligned X-tiled (not 512B)
    CHECK(computePlaneSizeBytes(&bad, &planeBytes) == -2);
    bad.bytes_per_row = 512; bad.modifier = 99u;                     // invalid modifier
    CHECK(computePlaneSizeBytes(&bad, &planeBytes) == -2);
    bad.modifier = NMX_XE_MOD_LINEAR; bad.bytes_per_row = 512;
    CHECK(computePlaneSizeBytes(&bad, &planeBytes) == 0 && planeBytes == 512ull * 64ull);
    CHECK(computePlaneSizeBytes(nullptr, &planeBytes) == -1);
    CHECK(computePlaneSizeBytes(&bad, nullptr) == -1);

    std::printf("PASS: test_iosurface_bridge\n");
    return 0;
}
