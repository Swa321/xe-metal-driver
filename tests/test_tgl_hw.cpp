#include "nmx_xe_tgl_regs.h"
#include "nmx_xe_fw.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); std::abort(); } } while (0)

struct FakeMMIO {
    uint32_t gdrst = 0;
    uint32_t scratch = 0;
    uint32_t err0 = 0;
    uint32_t err1 = 0;
    uint32_t clkCtrl = 0;
    uint64_t timeNs = 0;
    unsigned pollCount = 0;

    uint32_t read32(uint32_t reg) {
        if (reg == xe::tgl::kRegGdrst) {
            pollCount++;
            return gdrst;
        }
        if (reg == xe::tgl::kRegResetScratch) return scratch;
        return 0;
    }
    void write32(uint32_t reg, uint32_t val) {
        if (reg == xe::tgl::kRegErrorMarker0) err0 = val;
        else if (reg == xe::tgl::kRegErrorMarker1) err1 = val;
        else if (reg == xe::tgl::kRegResetScratch) scratch = val;
        else if (reg == xe::tgl::kRegResetClockCtrl) clkCtrl = val;
    }
    uint64_t nowNs() const { return timeNs; }
    void delay10us() { timeNs += 10000ull; }
};

static void putLe32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

int main() {
    using namespace xe::tgl;

    // 1. GT2 fuse decoder (96 EU / 6 DSS / 8 L3 banks AND i5-11300H 80 EU / 5 DSS / 8 L3 banks)
    GtTopology gt{};
    uint32_t tgl96[5] = { 1u, 0x3Fu, 0x00u, 0x00u, ~0x00010005u };
    CHECK(decodeTglGT2Fuses(tgl96, &gt));
    CHECK(gt.slices == 1 && gt.dss == 6 && gt.nativeSubslices == 12 && gt.eus == 96);
    CHECK(gt.l3Banks == 8 && gt.urbKiB == 512 && gt.primaryVideo == VideoEngine::VCS0);

    uint32_t tgl80[5] = { 1u, 0x1Fu, 0x00u, 0x00u, ~0x00010001u };
    CHECK(decodeTglGT2Fuses(tgl80, &gt));
    CHECK(gt.dss == 5 && gt.eus == 80 && gt.l3Banks == 8 && gt.primaryVideo == VideoEngine::VCS0);

    uint32_t noVecs[5] = { 1u, 0x3Fu, 0x00u, 0x00u, ~0x00000001u };
    CHECK(!decodeTglGT2Fuses(noVecs, &gt));
    uint32_t badMmio[5] = { 1u, 0x3Fu, 0x00u, 0x00u, UINT32_MAX };
    CHECK(!decodeTglGT2Fuses(badMmio, &gt));

    // 1b. Verified GT fuse register offsets & resolveTglEuCount()
    CHECK(kRegFuseL3Disable == 0x009118u);
    CHECK(kRegFuseEuDisable == 0x009134u);
    CHECK(kRegFuseSlice     == 0x009138u);
    CHECK(kRegFuseDssMask   == 0x00913Cu);
    CHECK(kRegMediaDisable  == 0x009140u);
    CHECK(kRegFuseStatus    == 0x042000u);
    uint8_t euCount = 0;
    CHECK(resolveTglEuCount(kFuseStatusReadyMask, tgl80, &euCount) && euCount == 80);
    CHECK(resolveTglEuCount(kFuseStatusReadyMask, tgl96, &euCount) && euCount == 96);
    CHECK(!resolveTglEuCount(0u, tgl80, &euCount) && euCount == kDefaultTglGt2EuCount);
    CHECK(!resolveTglEuCount(0u, nullptr, &euCount) && euCount == kDefaultTglGt2EuCount);
    CHECK(!resolveTglEuCount(UINT32_MAX, tgl80, &euCount) && euCount == kDefaultTglGt2EuCount);
    CHECK(!resolveTglEuCount(kFuseStatusReadyMask, noVecs, &euCount) && euCount == kDefaultTglGt2EuCount);
    CHECK(!resolveTglEuCount(kFuseStatusReadyMask, badMmio, &euCount) && euCount == kDefaultTglGt2EuCount);

    // 1c. resolveTglEngineMask(): live MEDIA_DISABLE decode vs fallback mask
    uint32_t emask = 0;
    CHECK(resolveTglEngineMask(kFuseStatusReadyMask, ~0x00010001u, &emask) &&
          emask == kDefaultTglEngineMask);
    CHECK(resolveTglEngineMask(kFuseStatusReadyMask, ~0x00000001u, &emask) &&
          emask == (kEngineMaskRender | kEngineMaskCopy));  // no VECS0 => video bits cleared
    CHECK(!resolveTglEngineMask(0u, ~0x00000001u, &emask) && emask == kDefaultTglEngineMask);
    CHECK(!resolveTglEngineMask(kFuseStatusReadyMask, UINT32_MAX, &emask) && emask == kDefaultTglEngineMask);

    // 2. 48-bit PPGTT 4 KiB PTE / PDE helpers
    uint64_t pte = 0, phys = 0; bool wr = false;
    CHECK(encodePpgttPte(0x12345000ull, true, &pte));
    CHECK(decodePpgttPte(pte, &phys, &wr) && phys == 0x12345000ull && wr);
    CHECK(!encodePpgttPte(0x12345001ull, true, &pte));       // unaligned
    CHECK(!encodePpgttPte(0x8000000000ull, true, &pte));     // outside 39-bit phys mask
    CHECK(!decodePpgttPte(0x12345000ull, &phys, &wr));       // not present
    CHECK(isValidPde4K(0x12345003ull));
    CHECK(!isValidPde4K(0x12345083ull));                     // PDE PS large page rejected

    // 3. Tiger Lake CSB classifier & pointer reset mask
    CHECK(csbPointerResetWrite(11) == 0x0F0F0B0Bu);
    CHECK(classifyCsbEvent(UINT64_MAX).kind == CsbKind::Invalid);
    auto mkCsb = [](uint16_t awayId, uint8_t awayCnt, uint16_t toId, uint8_t toCnt,
                    uint8_t detail, bool newQ) -> uint64_t {
        uint32_t lo = ((uint32_t)toCnt << 26) | ((uint32_t)(toId & 0x7FFu) << 15) | (newQ ? 1u : 0u);
        uint32_t hi = ((uint32_t)awayCnt << 26) | ((uint32_t)(awayId & 0x7FFu) << 15) | (detail & 0xFu);
        return ((uint64_t)hi << 32) | (uint64_t)lo;
    };
    CHECK(classifyCsbEvent(mkCsb(0x7FF, 0, 5, 1, 0, true)).kind == CsbKind::IdleToActive);
    CHECK(classifyCsbEvent(mkCsb(5, 1, 0x7FF, 0, 5, true)).kind == CsbKind::PreemptToIdle);
    CHECK(classifyCsbEvent(mkCsb(5, 1, 5, 1, 0, true)).kind == CsbKind::LiteRestore);
    CHECK(classifyCsbEvent(mkCsb(5, 1, 6, 2, 0, true)).kind == CsbKind::NewQueueComplete);
    CHECK(classifyCsbEvent(mkCsb(5, 1, 6, 2, 0, false)).kind == CsbKind::ElementComplete);
    CHECK(classifyCsbEvent(mkCsb(5, 1, 0x7FF, 0, 0, false)).kind == CsbKind::ActiveToIdleComplete);

    // 4. Bounded GDRST reset poller (VECS0 bit 13 preserved!)
    CHECK(kGdrstVecs0 == (1u << 13));
    FakeMMIO io;
    io.gdrst = 0; io.scratch = 1;
    CHECK(pollResetMask(io, kGdrstVecs0));
    CHECK(io.err0 == 0xF0F0B1B1u && io.err1 == 0xF0F0B2B2u && io.scratch == 0);
    io.gdrst = kGdrstVecs0; io.timeNs = 0; io.pollCount = 0; io.clkCtrl = 0;
    CHECK(!pollResetMask(io, kGdrstVecs0));
    CHECK(io.clkCtrl == 0x40000u && io.pollCount <= 201u);

    // 5. Intel CSS GuC/HuC firmware header validator
    uint8_t blob[1024];
    std::memset(blob, 0, sizeof(blob));
    putLe32(blob + 0x00, xe::fw::kCssModuleTypeGuCHuC);
    putLe32(blob + 0x04, 161u);  // header_len in dwords (644 B)
    putLe32(blob + 0x0C, 0x01u); // module_id
    putLe32(blob + 0x10, xe::fw::kCssVendorIntel);
    putLe32(blob + 0x14, 0x20260115u);
    putLe32(blob + 0x18, 256u);  // total 1024 B
    putLe32(blob + 0x44, (70u << 16) | (12u << 8) | 1u);
    xe::fw::CssInfo info{};
    CHECK(xe::fw::validateIntelCssHeader(blob, sizeof(blob), 0x01u, false, &info) == 0);
    CHECK(info.header_bytes == 644u && info.total_bytes == 1024u && info.ucode_bytes == 380u);
    CHECK(info.major == 70 && info.minor == 12 && info.patch == 1);
    putLe32(blob + 0x40, (7u << 16) | (9u << 8) | 3u);
    CHECK(xe::fw::validateIntelCssHeader(blob, sizeof(blob), 0x01u, true, &info) == 0);
    CHECK(info.major == 7 && info.minor == 9 && info.patch == 3);
    CHECK(xe::fw::validateIntelCssHeader(blob, 512, 0x01u, false, &info) == -8);    // truncated
    putLe32(blob + 0x10, 0x10DEu);
    CHECK(xe::fw::validateIntelCssHeader(blob, sizeof(blob), 0x01u, false, &info) == -4); // wrong vendor

    std::printf("PASS: test_tgl_hw\n");
    return 0;
}
