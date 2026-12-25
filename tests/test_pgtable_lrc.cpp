#include "nmx_xe_pgtable_lrc.h"
#include <cstdio>
#include <cstdlib>
#include <memory>

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); std::abort(); } } while (0)

int main() {
    using namespace xe::lrc;
    using namespace xe::tgl;
    using namespace xe::elsp;

    // 1. PDE, leaf PTE (with PAT bits), and GGTT PTE encoding
    uint64_t pde = 0, pte = 0, ggtt = 0;
    CHECK(encodePpgttPde(0x00102000ull, &pde));
    CHECK(pde == (0x00102000ull | kPtePresent | kPteWritable));
    CHECK(isValidPde4K(pde));
    CHECK(!encodePpgttPde(0x00102001ull, &pde));
    CHECK(!encodePpgttPde(0x8000000000ull, &pde));
    CHECK(!encodePpgttPde(0x00102000ull, nullptr));

    CHECK(encodePpgttLeafPte(0x00345000ull, true, 5u, &pte));
    CHECK(decodePtePatIndex(pte) == 5u);  // PAT0 (bit3) + PAT2 (bit7) allowed on leaf PT
    CHECK((pte & kPtePresent) && (pte & kPteWritable));
    CHECK(!encodePpgttLeafPte(0x00345000ull, true, 8u, &pte));  // patIdx out of range

    CHECK(encodeGgttPte(0x00200000ull, true, &ggtt) && ggtt == (0x00200000ull | kGgttValidBit));
    CHECK(encodeGgttPte(0x00200000ull, false, &ggtt) && ggtt == 0ull);
    CHECK(!encodeGgttPte(0x00200100ull, true, &ggtt));

    // 2. 4-level PPGTT map + walk round-trip (heap-allocated to keep stack small)
    auto chain = std::make_unique<PpgttChain4K>();
    clearPpgttChain(chain.get());

    const uint64_t gpuVa = 0x0000000123456000ull;
    const uint64_t phys  = 0x00000002ABCD8000ull;
    CHECK(mapPage4K(chain.get(), 0x101000ull, 0x102000ull, 0x103000ull, gpuVa, phys, true, 3u));

    uint64_t outPhys = 0; bool outWr = false; uint8_t outPat = 0;
    CHECK(walk4K(chain.get(), gpuVa + 0x124ull, &outPhys, &outWr, &outPat));
    CHECK(outPhys == phys + 0x124ull && outWr && outPat == 3u);

    // Unmapped hole rejected
    CHECK(!walk4K(chain.get(), gpuVa + 0x1000ull, &outPhys, &outWr, &outPat));
    // Non-canonical high VA rejected
    CHECK(!mapPage4K(chain.get(), 0x101000ull, 0x102000ull, 0x103000ull, 0xFFFF800000000000ull, phys, true, 0u));
    CHECK(!walk4K(chain.get(), 0xFFFF800000000000ull, &outPhys, &outWr, &outPat));
    // Large-page PS bit on PDE rejected
    uint32_t i1 = (uint32_t)((gpuVa >> 21) & 0x1FFu);
    chain->pd[i1] |= kPtePdePsBit;
    CHECK(!walk4K(chain.get(), gpuVa, &outPhys, &outWr, &outPat));

    // 3. RCS0 LRC 8 KiB image builder & validator (verifying PDP0_LDW=0x2270, PDP0_UDW=0x2274, RING_TAIL=0x101C)
    auto lrc = std::make_unique<uint8_t[]>(kLrcImageBytes);
    const uint64_t pml4Phys = 0x0000000100400000ull;  // non-zero upper AND lower 32 bits!
    CHECK(buildRcs0LrcImage(lrc.get(), kLrcImageBytes, 0x00200000ull, 16384ull, 0u, 64u, pml4Phys));

    CHECK(getLe32(lrc.get(), kLrcOffRingTailReg) == kRegRcs0RingTail);
    CHECK(getLe32(lrc.get(), kLrcOffRingTailVal) == 64u);
    CHECK(getLe32(lrc.get(), kLrcOffPdp0LdwReg)  == 0x002270u);
    CHECK(getLe32(lrc.get(), kLrcOffPdp0LdwVal)  == 0x00400000u);
    CHECK(getLe32(lrc.get(), kLrcOffPdp0UdwReg)  == 0x002274u);
    CHECK(getLe32(lrc.get(), kLrcOffPdp0UdwVal)  == 0x00000001u);

    uint64_t gotPml4 = 0; uint32_t gotTail = 0;
    CHECK(validateRcs0LrcImage(lrc.get(), kLrcImageBytes, &gotPml4, &gotTail));
    CHECK(gotPml4 == pml4Phys && gotTail == 64u);

    // Invalid LRC params rejected
    CHECK(!buildRcs0LrcImage(lrc.get(), 4096u, 0x00200000ull, 16384ull, 0u, 64u, pml4Phys));  // too small
    CHECK(!buildRcs0LrcImage(lrc.get(), kLrcImageBytes, 0x00200001ull, 16384ull, 0u, 64u, pml4Phys)); // unaligned ring
    CHECK(!buildRcs0LrcImage(lrc.get(), kLrcImageBytes, 0x00200000ull, 16384ull, 0u, 62u, pml4Phys)); // odd tail
    CHECK(!buildRcs0LrcImage(lrc.get(), kLrcImageBytes, 0x00200000ull, 16384ull, 0u, 16384u, pml4Phys)); // tail >= size
    CHECK(!buildRcs0LrcImage(lrc.get(), kLrcImageBytes, 0x00200000ull, 16384ull, 0u, 64u, 0x1001ull)); // unaligned pml4

    // 4. LRC descriptor points cleanly to 4 KiB-aligned LRCA
    uint64_t desc = 0;
    CHECK(encodeGen12LrcDesc(0x00100000ull, 12u, 1u, true, &desc));
    CHECK(lrcDescCtxId(desc) == 12u && lrcDescCounter(desc) == 1u);

    std::printf("PASS: test_pgtable_lrc\n");
    return 0;
}
