// nmx_xe_elsp.h — Kernel-safe Tiger Lake (8086:9A49, Gen12 Xe-LP) GuC/HuC status & ELSP/CSB helpers
// Offsets cross-checked against WhateverXe (kern_xe.cpp, kern_tgl_submit_history.hpp, kern_tgl_csb.hpp)
// and Intel TGL PRM vol.8 / vol.2c.
//
// CSB MMIO split-bank layout (verified: WhateverXe kern_tgl_csb.hpp:163-166):
//   Slots 0..5:  0x002370 + index * 8            -> 0x002370 .. 0x00239F
//   CSB_PTR:     0x0023A0 (no overlap!)
//   Slots 6..11: 0x002370 + 0x50 + (index-6) * 8 -> 0x0023C0 .. 0x0023EF
//
// Kernel-safe: pure header, no STL, no heap, no exceptions.
// SPDX-License-Identifier: BSD-3-Clause OR MIT
#pragma once

#include <stdint.h>
#include <stddef.h>
#include "nmx_xe_tgl_regs.h"

namespace xe::elsp {

// --- GuC / HuC / WOPCM BAR0 offsets (verified: WhateverXe kern_xe.cpp:3194, 3210, 18141) ---
static constexpr uint32_t kRegGucStatus          = 0x00C000u;
static constexpr uint32_t kRegGucWopcmSize       = 0x00C010u;
static constexpr uint32_t kRegDmaGucWopcmOffset  = 0x00C014u;
static constexpr uint32_t kRegGucShimControl     = 0x00C050u;
static constexpr uint32_t kRegGucShimControl2    = 0x00C064u;
static constexpr uint32_t kRegGucSendInterrupt   = 0x00C340u;
static constexpr uint32_t kRegHucStatus2         = 0x00D3B0u;

// GUC_STATUS (0x00C000) uKernel status field (bits [15:12])
static constexpr uint32_t kGucStatusUkernelMask  = 0x0000F000u;
static constexpr uint32_t kGucUkernelInitDone    = 0x0000F000u;
static constexpr uint32_t kGucUkernelDmaLoad     = 0x00001000u;
static constexpr uint32_t kGucUkernelError       = 0x00002000u;

// HUC_STATUS2 (0x00D3B0) auth bit (Gen12 TGL PRM)
static constexpr uint32_t kHucFwAuthenticatedBit = (1u << 6);  // 0x40

// --- RCS0 Execlist Submit Queue & CSB BAR0 offsets (verified: kern_tgl_submit_history.hpp:7-8) ---
static constexpr uint32_t kRegRcs0ExeclistStatusLo = 0x002234u;
static constexpr uint32_t kRegRcs0ExeclistStatusHi = 0x002238u;
static constexpr uint32_t kRegRcs0CsbBufBase       = 0x002370u;
static constexpr uint32_t kRegRcs0CsbPtr           = 0x0023A0u;
static constexpr uint32_t kRegRcs0ExeclistSqLo     = 0x002510u;
static constexpr uint32_t kRegRcs0ExeclistSqHi     = 0x002514u;
static constexpr uint32_t kRegRcs0ExeclistCtrl     = 0x002550u;
static constexpr uint32_t kElCtrlLoadBit           = (1u << 0);

// Gen12 LRC descriptor bit layout (TGL PRM vol.8)
static constexpr uint64_t kLrcDescValidBit         = (1ull << 0);
static constexpr uint64_t kLrcDescLegacy64bBit     = (1ull << 3);
static constexpr uint64_t kLrcDescAddrMask         = 0x00000000FFFFF000ull;  // 32-bit 4 KiB-aligned GGTT LRCA
static constexpr uint64_t kLrcDescCtxIdShift       = 37u;
static constexpr uint64_t kLrcDescCtxIdMask        = 0x7FFull;                // 11-bit context ID (0x7FF = idle)
static constexpr uint64_t kLrcDescCounterShift     = 48u;
static constexpr uint64_t kLrcDescCounterMask      = 0x3Full;                 // 6-bit submission counter

// Collision-free Gen12 CSB MMIO split-bank offset (avoids CSB_PTR at 0x0023A0).
// Returns UINT32_MAX when index >= xe::tgl::kCsbCapacity (12).
static inline uint32_t csbMmioAddr(uint32_t index) {
    if (index >= xe::tgl::kCsbCapacity) return UINT32_MAX;
    uint32_t rel = (index < 6u) ? (index * 8u) : (0x50u + (index - 6u) * 8u);
    return kRegRcs0CsbBufBase + rel;
}

static inline uint32_t csbWritePointer(uint32_t csbPtrReg) {
    return csbPtrReg & 0x0Fu;
}

static inline uint32_t csbReadPointer(uint32_t csbPtrReg) {
    return (csbPtrReg >> 8) & 0x0Fu;
}

static inline uint32_t csbReadPointerUpdateWrite(uint32_t newReadPtr) {
    return 0x0F000000u | ((newReadPtr & 0x0Fu) << 8);
}

enum class GucBootState : uint8_t {
    Invalid,
    Reset,
    Loading,
    Ready,
    Error
};

static inline GucBootState decodeGucStatus(uint32_t gucStatus) {
    if (gucStatus == UINT32_MAX) return GucBootState::Invalid;
    uint32_t u = gucStatus & kGucStatusUkernelMask;
    if (u == kGucUkernelInitDone) return GucBootState::Ready;
    if (u == kGucUkernelDmaLoad) return GucBootState::Loading;
    if (u == 0u) return GucBootState::Reset;
    if (u == kGucUkernelError) return GucBootState::Error;
    return GucBootState::Loading;
}

static inline bool isHucAuthenticated(uint32_t hucStatus2) {
    if (hucStatus2 == UINT32_MAX) return false;
    return (hucStatus2 & kHucFwAuthenticatedBit) != 0u;
}

// Bounded GuC readiness poller (max 201 iterations / 2 ms, matching pollResetMask).
template <typename IO>
static inline bool pollGucReady(IO &io, uint32_t maxIters = 201u, uint64_t timeoutNs = 2000000ull) {
    if (maxIters == 0u || maxIters > 201u) maxIters = 201u;
    if (timeoutNs == 0ull || timeoutNs > 2000000ull) timeoutNs = 2000000ull;
    uint64_t start = io.nowNs();
    for (uint32_t n = 0; n < maxIters; n++) {
        GucBootState st = decodeGucStatus(io.read32(kRegGucStatus));
        if (st == GucBootState::Ready) return true;
        if (st == GucBootState::Invalid || st == GucBootState::Error) return false;
        if (n + 1u == maxIters || (io.nowNs() - start) >= timeoutNs) break;
        io.delay10us();
    }
    return false;
}

// Formats a Gen12 LRC context descriptor for RCS0 ELSP submission.
static inline bool encodeGen12LrcDesc(uint64_t lrca4K, uint16_t ctxId11, uint8_t swCounter6,
                                      bool valid, uint64_t *outDesc) {
    if (!outDesc) return false;
    *outDesc = 0ull;
    if ((lrca4K & 0xFFFull) != 0ull || (lrca4K & ~kLrcDescAddrMask) != 0ull) return false;
    if (ctxId11 >= 0x7FFu) return false;  // 0x7FF is reserved idle sentinel
    if (swCounter6 > 0x3Fu) return false;
    uint64_t desc = lrca4K & kLrcDescAddrMask;
    if (valid) desc |= kLrcDescValidBit | kLrcDescLegacy64bBit;
    desc |= ((uint64_t)ctxId11 & kLrcDescCtxIdMask) << kLrcDescCtxIdShift;
    desc |= ((uint64_t)swCounter6 & kLrcDescCounterMask) << kLrcDescCounterShift;
    *outDesc = desc;
    return true;
}

static inline uint16_t lrcDescCtxId(uint64_t desc) {
    return (uint16_t)((desc >> kLrcDescCtxIdShift) & kLrcDescCtxIdMask);
}

static inline uint8_t lrcDescCounter(uint64_t desc) {
    return (uint8_t)((desc >> kLrcDescCounterShift) & kLrcDescCounterMask);
}

// Submits a single Gen12 LRC descriptor via RCS0 submit queue + EL_CTRL_LOAD.
template <typename IO>
static inline void submitExeclistSingle(IO &io, uint64_t lrcDesc) {
    io.write32(kRegRcs0ExeclistSqLo, (uint32_t)(lrcDesc & 0xFFFFFFFFull));
    io.write32(kRegRcs0ExeclistSqHi, (uint32_t)(lrcDesc >> 32));
    io.write32(kRegRcs0ExeclistCtrl, kElCtrlLoadBit);
}

// Reads and classifies the next pending CSB entry using the collision-free split-bank MMIO window.
// Returns true when a valid event was consumed; false when idle or on invalid pointer/sentinel.
template <typename IO>
static inline bool decodeNextCsbEntry(IO &io, uint32_t *inOutReadPtr, xe::tgl::CsbEvent *outEvent) {
    if (!inOutReadPtr || !outEvent) return false;
    *outEvent = {};
    uint32_t head = *inOutReadPtr;
    if (head >= xe::tgl::kCsbCapacity) return false;

    uint32_t ptrReg = io.read32(kRegRcs0CsbPtr);
    if (ptrReg == UINT32_MAX) return false;
    uint32_t tail = csbWritePointer(ptrReg);
    if (tail >= xe::tgl::kCsbCapacity || head == tail) return false;

    uint32_t next = (head + 1u == xe::tgl::kCsbCapacity) ? 0u : (head + 1u);
    uint32_t addr = csbMmioAddr(next);
    if (addr == UINT32_MAX) return false;

    uint32_t lo = io.read32(addr);
    uint32_t hi = io.read32(addr + 4u);
    uint64_t raw = ((uint64_t)hi << 32) | (uint64_t)lo;
    xe::tgl::CsbEvent ev = xe::tgl::classifyCsbEvent(raw);
    if (ev.kind == xe::tgl::CsbKind::Invalid) return false;

    *outEvent = ev;
    *inOutReadPtr = next;
    io.write32(kRegRcs0CsbPtr, csbReadPointerUpdateWrite(next));
    return true;
}

}  // namespace xe::elsp
