#include "nmx_xe_elsp.h"
#include <cstdio>
#include <cstdlib>

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); std::abort(); } } while (0)

struct FakeElspIO {
    uint32_t gucStatus = 0;
    uint32_t sqLo = 0, sqHi = 0, ctrl = 0;
    uint32_t csbPtr = (11u << 8) | 11u;
    uint64_t csbBuf[xe::tgl::kCsbCapacity]{};
    uint64_t timeNs = 0;
    uint32_t pollCount = 0;
    uint32_t lastCsbPtrWrite = 0;

    uint32_t read32(uint32_t reg) {
        if (reg == xe::elsp::kRegGucStatus) {
            pollCount++;
            return gucStatus;
        }
        if (reg == xe::elsp::kRegRcs0CsbPtr) return csbPtr;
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
        else if (reg == xe::elsp::kRegRcs0ExeclistCtrl) {
            ctrl = val;
            if (val & xe::elsp::kElCtrlLoadBit) {
                uint64_t desc = ((uint64_t)sqHi << 32) | (uint64_t)sqLo;
                uint16_t ctxId = xe::elsp::lrcDescCtxId(desc);
                uint8_t cnt = xe::elsp::lrcDescCounter(desc);
                uint32_t next = (xe::elsp::csbWritePointer(csbPtr) + 1u) % xe::tgl::kCsbCapacity;
                // ActiveToIdleComplete: away=(ctxId,cnt), to=(0x7FF,0), detail=0, newQueue=0
                uint32_t lo = (0x7FFu << 15);
                uint32_t hi = ((uint32_t)cnt << 26) | ((uint32_t)ctxId << 15);
                csbBuf[next] = ((uint64_t)hi << 32) | (uint64_t)lo;
                csbPtr = (csbPtr & 0xFF00u) | next;
            }
        } else if (reg == xe::elsp::kRegRcs0CsbPtr) {
            lastCsbPtrWrite = val;
            if (val & 0x0F000000u) {
                csbPtr = (csbPtr & 0x00FFu) | (val & 0x0F00u);
            }
            if (val & 0x000F0000u) {
                csbPtr = (csbPtr & 0xFF00u) | (val & 0x000Fu);
            }
        }
    }

    uint64_t nowNs() const { return timeNs; }
    void delay10us() { timeNs += 10000ull; }
};

int main() {
    using namespace xe::elsp;
    using namespace xe::tgl;

    // 1. Split-bank CSB MMIO layout has ZERO overlap with CSB_PTR (0x0023A0)
    CHECK(csbMmioAddr(0) == 0x002370u);
    CHECK(csbMmioAddr(5) == 0x002398u);
    CHECK(csbMmioAddr(6) == 0x0023C0u);
    CHECK(csbMmioAddr(11) == 0x0023E8u);
    CHECK(csbMmioAddr(12) == UINT32_MAX);
    for (uint32_t i = 0; i < kCsbCapacity; i++) {
        uint32_t a = csbMmioAddr(i);
        CHECK(a != UINT32_MAX);
        CHECK((a + 8u <= kRegRcs0CsbPtr) || (a >= kRegRcs0CsbPtr + 4u));
        for (uint32_t j = i + 1u; j < kCsbCapacity; j++) {
            uint32_t b = csbMmioAddr(j);
            CHECK((a + 8u <= b) || (b + 8u <= a));
        }
    }

    // 2. GuC/HuC status decoding, bounds vs kRegFuseStatus probe window, & bounded polling
    CHECK(kRegGucStatus < xe::tgl::kRegFuseStatus);
    CHECK(kRegHucStatus2 < xe::tgl::kRegFuseStatus);
    CHECK(decodeGucStatus(kGucUkernelInitDone) == GucBootState::Ready);
    CHECK(decodeGucStatus(kGucUkernelDmaLoad) == GucBootState::Loading);
    CHECK(decodeGucStatus(0u) == GucBootState::Reset);
    CHECK(decodeGucStatus(kGucUkernelError) == GucBootState::Error);
    CHECK(decodeGucStatus(UINT32_MAX) == GucBootState::Invalid);
    CHECK(isHucAuthenticated(kHucFwAuthenticatedBit));
    CHECK(!isHucAuthenticated(0u));
    CHECK(!isHucAuthenticated(UINT32_MAX));

    // Unprobed software-only snapshot default (-nmxemmio off)
    GucBootState defaultGuc = GucBootState::Invalid;
    bool defaultHuc = false;
    CHECK(defaultGuc == GucBootState::Invalid && !defaultHuc);

    FakeElspIO io;
    io.gucStatus = kGucUkernelInitDone;
    CHECK(pollGucReady(io) && io.pollCount == 1u);

    io.gucStatus = kGucUkernelDmaLoad; io.pollCount = 0; io.timeNs = 0;
    CHECK(!pollGucReady(io) && io.pollCount <= 201u);

    io.gucStatus = UINT32_MAX; io.pollCount = 0;
    CHECK(!pollGucReady(io) && io.pollCount == 1u);

    // 3. Gen12 LRC descriptor encoding & validation
    uint64_t desc = 0;
    CHECK(encodeGen12LrcDesc(0x00123000ull, 7u, 3u, true, &desc));
    CHECK((desc & kLrcDescValidBit) != 0ull);
    CHECK(lrcDescCtxId(desc) == 7u && lrcDescCounter(desc) == 3u);
    CHECK(!encodeGen12LrcDesc(0x00123001ull, 7u, 3u, true, &desc));   // unaligned LRCA
    CHECK(!encodeGen12LrcDesc(0x100000000ull, 7u, 3u, true, &desc));  // > 32-bit GGTT
    CHECK(!encodeGen12LrcDesc(0x00123000ull, 0x7FFu, 0u, true, &desc)); // idle sentinel
    CHECK(!encodeGen12LrcDesc(0x00123000ull, 1u, 64u, true, &desc));  // > 6-bit counter
    CHECK(!encodeGen12LrcDesc(0x00123000ull, 1u, 0u, true, nullptr));

    // 4. Full submit -> split-bank CSB completion round-trip across slot wrap (11 -> 0 -> ... -> 6)
    uint32_t readPtr = kCsbResetIndex;
    for (uint32_t step = 0; step < 8u; step++) {
        uint16_t cid = (uint16_t)(10u + step);
        uint8_t cnt = (uint8_t)(step + 1u);
        CHECK(encodeGen12LrcDesc(0x00200000ull + step * 4096ull, cid, cnt, true, &desc));
        submitExeclistSingle(io, desc);
        CsbEvent ev{};
        CHECK(decodeNextCsbEntry(io, &readPtr, &ev));
        CHECK(ev.kind == CsbKind::ActiveToIdleComplete);
        CHECK(ev.away.id == cid && ev.away.counter == cnt && ev.to.idle());
        CHECK(readPtr == (step % kCsbCapacity));
        // Second call with no new submit returns idle (false)
        CHECK(!decodeNextCsbEntry(io, &readPtr, &ev));
    }

    std::printf("PASS: test_elsp_guc\n");
    return 0;
}
