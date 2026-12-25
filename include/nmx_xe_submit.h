// nmx_xe_submit.h — Pure, kernel-safe Stage 5B Gen12 ELSP submission cycle:
//   pre-validate syncobj -> emit ring packet -> patch LRC RING_TAIL (0x101C) ->
//   submit via ELSP (0x2510/0x2514/0x2550) -> bounded split-bank CSB poll ->
//   signal TimelineSyncState (or roll back ring->tail + LRC RING_TAIL on failure).
//
// Zero STL, zero heap allocation, zero live MMIO (caller supplies abstract IO).
// SPDX-License-Identifier: BSD-3-Clause OR MIT
#pragma once

#include <stdint.h>
#include <stddef.h>
#include "nmx_xe_core.h"
#include "nmx_xe_ring.h"
#include "nmx_xe_pgtable_lrc.h"
#include "nmx_xe_elsp.h"

namespace xe::submit {

enum class SubmitStatus : uint8_t {
    Ok,
    BadArgs,
    InvalidLrc,
    RingFull,
    BadDescriptor,
    CsbTimeout,
    CsbMismatch,
    SyncobjError
};

struct SubmitContext {
    uint64_t lrcaGgtt4K = 0;
    uint16_t ctxId11 = 0;
    uint8_t  swCounter6 = 0;
    uint32_t csbReadPtr = xe::tgl::kCsbResetIndex;
    uint32_t lastCompletedSeqno = 0;
    uint32_t timeoutCount = 0;
};

template <uint32_t SizeDwords, typename IO>
static inline SubmitStatus submitAndWait(IO &io,
                                         SubmitContext *ctx,
                                         xe::ring::RingBuffer<SizeDwords> *ring,
                                         uint8_t *lrcBuf,
                                         size_t lrcSize,
                                         uint64_t batchGpuVa,
                                         uint64_t fenceGpuVa,
                                         uint32_t seqno,
                                         xe::core::TimelineSyncState *syncOut = nullptr,
                                         uint32_t maxIters = 201u,
                                         uint64_t timeoutNs = 2000000ull) {
    if (!ctx || !ring || !lrcBuf || seqno == 0u) return SubmitStatus::BadArgs;
    if ((batchGpuVa & 3ull) != 0ull || batchGpuVa >= NMX_XE_PPGTT_LIMIT) return SubmitStatus::BadArgs;
    if ((fenceGpuVa & 3ull) != 0ull || fenceGpuVa >= NMX_XE_PPGTT_LIMIT) return SubmitStatus::BadArgs;
    if (maxIters == 0u || maxIters > 201u) maxIters = 201u;
    if (timeoutNs == 0ull || timeoutNs > 2000000ull) timeoutNs = 2000000ull;

    // 1. Validate LRC image before mutating ring or submitting to ELSP.
    uint64_t pml4Phys = 0;
    uint32_t savedLrcTailBytes = 0;
    if (!xe::lrc::validateRcs0LrcImage(lrcBuf, lrcSize, &pml4Phys, &savedLrcTailBytes)) {
        return SubmitStatus::InvalidLrc;
    }

    // 2. Pre-validate monotonic syncobj fence BEFORE kicking ELSP.
    if (syncOut && (uint64_t)seqno <= syncOut->value) {
        return SubmitStatus::SyncobjError;
    }

    uint32_t ringCtl = xe::lrc::getLe32(lrcBuf, xe::lrc::kLrcOffRingCtlVal);
    uint32_t lrcRingSize = (ringCtl & 0x001FF000u) + (uint32_t)xe::lrc::kPageSizeBytes;
    const uint32_t ringBufBytes = SizeDwords * (uint32_t)sizeof(uint32_t);
    if (lrcRingSize > ringBufBytes) return SubmitStatus::InvalidLrc;

    // 3. Emit ring exec packet with rollback snapshot.
    const uint32_t savedTail = ring->tail;
    if (ring->emitExecPacket(batchGpuVa, fenceGpuVa, seqno) != 0) {
        ring->tail = savedTail;
        return SubmitStatus::RingFull;
    }
    const uint32_t emittedDwords = (ring->tail - savedTail) & (SizeDwords - 1u);
    const uint32_t newTailBytes = ring->tail * (uint32_t)sizeof(uint32_t);
    if (emittedDwords == 0u || (newTailBytes & 7u) != 0u || newTailBytes >= lrcRingSize) {
        ring->tail = savedTail;
        return SubmitStatus::InvalidLrc;
    }

    // 4. Encode LRC descriptor before patching RING_TAIL / kicking ELSP.
    const uint8_t cnt = (uint8_t)(ctx->swCounter6 & 0x3Fu);
    uint64_t desc = 0ull;
    if (!xe::elsp::encodeGen12LrcDesc(ctx->lrcaGgtt4K, ctx->ctxId11, cnt, true, &desc)) {
        ring->tail = savedTail;
        return SubmitStatus::BadDescriptor;
    }

    // 5. Patch RING_TAIL at LRC offset 0x101C and submit via ELSP.
    xe::lrc::putLe32(lrcBuf, xe::lrc::kLrcOffRingTailVal, newTailBytes);
    xe::elsp::submitExeclistSingle(io, desc);

    // 6. Bounded split-bank CSB completion poll (zero unbounded spins).
    auto rollback = [&]() {
        ring->tail = savedTail;
        xe::lrc::putLe32(lrcBuf, xe::lrc::kLrcOffRingTailVal, savedLrcTailBytes);
    };

    const uint64_t start = io.nowNs();
    for (uint32_t n = 0; n < maxIters; n++) {
        xe::tgl::CsbEvent ev{};
        if (xe::elsp::decodeNextCsbEntry(io, &ctx->csbReadPtr, &ev)) {
            if (ev.kind == xe::tgl::CsbKind::ActiveToIdleComplete &&
                ev.away.id == ctx->ctxId11 &&
                ev.away.counter == cnt) {
                ctx->swCounter6 = (uint8_t)((cnt + 1u) & 0x3Fu);
                ring->advanceHead(emittedDwords);
                ctx->lastCompletedSeqno = seqno;
                if (syncOut && !syncOut->signal((uint64_t)seqno)) {
                    return SubmitStatus::SyncobjError;
                }
                return SubmitStatus::Ok;
            }
            rollback();
            return SubmitStatus::CsbMismatch;
        }
        if (n + 1u == maxIters || (io.nowNs() - start) >= timeoutNs) break;
        io.delay10us();
    }

    ctx->timeoutCount++;
    rollback();
    return SubmitStatus::CsbTimeout;
}

}  // namespace xe::submit
