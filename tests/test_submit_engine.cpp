#include "nmx_xe_submit.h"
#include <cstdio>
#include <cstdlib>
#include <memory>

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); std::abort(); } } while (0)

struct FakeSubmitIO {
    uint32_t sqLo = 0, sqHi = 0;
    uint32_t csbPtr = (11u << 8) | 11u;
    uint64_t csbBuf[xe::tgl::kCsbCapacity]{};
    uint64_t timeNs = 0;
    uint32_t pollCount = 0;
    uint32_t submits = 0;
    bool dropCompletion = false;
    bool corruptIdentity = false;

    uint32_t read32(uint32_t reg) {
        if (reg == xe::elsp::kRegRcs0CsbPtr) {
            pollCount++;
            return csbPtr;
        }
        for (uint32_t i = 0; i < xe::tgl::kCsbCapacity; i++) {
            uint32_t base = xe::elsp::csbMmioAddr(i);
            if (reg == base) return (uint32_t)(csbBuf[i] & 0xFFFFFFFFull);
            if (reg == base + 4u) return (uint32_t)(csbBuf[i] >> 32);
        }
        return 0;
    }

    void write32(uint32_t reg, uint32_t val) {
        if (reg == xe::elsp::kRegRcs0ExeclistSqLo) sqLo = val;
        else if (reg == xe::elsp::kRegRcs0ExeclistSqHi) sqHi = val;
        else if (reg == xe::elsp::kRegRcs0ExeclistCtrl && (val & xe::elsp::kElCtrlLoadBit)) {
            submits++;
            if (dropCompletion) return;
            uint64_t desc = ((uint64_t)sqHi << 32) | (uint64_t)sqLo;
            uint16_t ctxId = xe::elsp::lrcDescCtxId(desc);
            uint8_t cnt = xe::elsp::lrcDescCounter(desc);
            if (corruptIdentity) ctxId = (uint16_t)((ctxId + 1u) % 0x7FFu);
            uint32_t next = (xe::elsp::csbWritePointer(csbPtr) + 1u) % xe::tgl::kCsbCapacity;
            uint32_t evLo = (0x7FFu << 15);
            uint32_t evHi = ((uint32_t)cnt << 26) | ((uint32_t)ctxId << 15);
            csbBuf[next] = ((uint64_t)evHi << 32) | (uint64_t)evLo;
            csbPtr = (csbPtr & 0xFF00u) | next;
        } else if (reg == xe::elsp::kRegRcs0CsbPtr) {
            if (val & 0x0F000000u) csbPtr = (csbPtr & 0x00FFu) | (val & 0x0F00u);
            if (val & 0x000F0000u) csbPtr = (csbPtr & 0xFF00u) | (val & 0x000Fu);
        }
    }

    uint64_t nowNs() const { return timeNs; }
    void delay10us() { timeNs += 10000ull; }
};

int main() {
    using namespace xe::submit;
    using namespace xe::lrc;
    using namespace xe::ring;
    using namespace xe::core;

    auto lrc = std::make_unique<uint8_t[]>(kLrcImageBytes);
    auto ring = std::make_unique<RingBuffer<1024u>>();
    ring->reset();
    CHECK(buildRcs0LrcImage(lrc.get(), kLrcImageBytes, 0x00200000ull, 4096ull, 0u, 0u, 0x00104000ull));

    SubmitContext ctx{};
    ctx.lrcaGgtt4K = 0x00100000ull;
    ctx.ctxId11 = 12u;
    ctx.swCounter6 = 0u;
    ctx.csbReadPtr = xe::tgl::kCsbResetIndex;

    TimelineSyncState sync{};
    sync.reset(false);
    FakeSubmitIO io;

    // 1. Normal submit -> complete
    CHECK(submitAndWait(io, &ctx, ring.get(), lrc.get(), kLrcImageBytes,
                        0x00300000ull, 0x00301000ull, 1u, &sync) == SubmitStatus::Ok);
    CHECK(ctx.lastCompletedSeqno == 1u && ctx.swCounter6 == 1u);
    CHECK(sync.value == 1u && ring->usedDwords() == 0u);
    CHECK(getLe32(lrc.get(), kLrcOffRingTailVal) == ring->tail * 4u);

    // 2. Pre-validation rejects non-monotonic seqno BEFORE kicking ELSP
    uint32_t prevSubmits = io.submits;
    uint32_t prevTail = ring->tail;
    CHECK(submitAndWait(io, &ctx, ring.get(), lrc.get(), kLrcImageBytes,
                        0x00300000ull, 0x00301000ull, 1u, &sync) == SubmitStatus::SyncobjError);
    CHECK(io.submits == prevSubmits && ring->tail == prevTail);

    // 3. 15 more submits wrap cleanly across all 12 split-bank CSB slots (11 -> 0..11 -> 0..3)
    for (uint32_t seq = 2u; seq <= 16u; seq++) {
        CHECK(submitAndWait(io, &ctx, ring.get(), lrc.get(), kLrcImageBytes,
                            0x00300000ull, 0x00301000ull, seq, &sync) == SubmitStatus::Ok);
        CHECK(ctx.lastCompletedSeqno == seq && sync.value == seq);
        CHECK(ring->usedDwords() == 0u);
        CHECK(getLe32(lrc.get(), kLrcOffRingTailVal) == ring->tail * 4u);
    }
    CHECK(ctx.csbReadPtr == 3u && ctx.swCounter6 == 16u);

    // 4. Bounded CSB timeout rolls back BOTH ring->tail and LRC RING_TAIL (0x101C)
    uint32_t savedTail = ring->tail;
    uint32_t savedLrcTail = getLe32(lrc.get(), kLrcOffRingTailVal);
    io.dropCompletion = true;
    io.pollCount = 0;
    io.timeNs = 0;
    CHECK(submitAndWait(io, &ctx, ring.get(), lrc.get(), kLrcImageBytes,
                        0x00300000ull, 0x00301000ull, 17u, &sync) == SubmitStatus::CsbTimeout);
    CHECK(io.pollCount <= 201u && ctx.timeoutCount == 1u);
    CHECK(ring->tail == savedTail && getLe32(lrc.get(), kLrcOffRingTailVal) == savedLrcTail);
    CHECK(ctx.lastCompletedSeqno == 16u && sync.value == 16u);

    // 5. CSB identity mismatch rolls back ring->tail and LRC RING_TAIL without signaling
    io.dropCompletion = false;
    io.corruptIdentity = true;
    CHECK(submitAndWait(io, &ctx, ring.get(), lrc.get(), kLrcImageBytes,
                        0x00300000ull, 0x00301000ull, 17u, &sync) == SubmitStatus::CsbMismatch);
    CHECK(ring->tail == savedTail && getLe32(lrc.get(), kLrcOffRingTailVal) == savedLrcTail);
    CHECK(ctx.lastCompletedSeqno == 16u && sync.value == 16u);

    // 6. Bad args / invalid LRC / bad descriptor
    io.corruptIdentity = false;
    CHECK(submitAndWait(io, &ctx, ring.get(), lrc.get(), kLrcImageBytes,
                        0x00300001ull, 0x00301000ull, 17u, &sync) == SubmitStatus::BadArgs);
    CHECK(submitAndWait(io, &ctx, ring.get(), lrc.get(), 4096u,
                        0x00300000ull, 0x00301000ull, 17u, &sync) == SubmitStatus::InvalidLrc);
    ctx.lrcaGgtt4K = 0x1001ull;
    CHECK(submitAndWait(io, &ctx, ring.get(), lrc.get(), kLrcImageBytes,
                        0x00300000ull, 0x00301000ull, 17u, &sync) == SubmitStatus::BadDescriptor);

    std::printf("PASS: test_submit_engine\n");
    return 0;
}
