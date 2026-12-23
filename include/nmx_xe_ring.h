// nmx_xe_ring.h — Kernel-safe Intel Gen12 Command Streamer packet builder & ring buffer manager
// Opcode definitions match Intel TGL PRM vol.2a/vol.2c & Linux intel_gpu_commands.h.
// Note: Stage 4c provides offline/software packet emission & wrap-safe ring accounting;
//       live MMIO/ELSP/GuC CTB doorbell submission awaits Stage 5 bare-metal bring-up.
// SPDX-License-Identifier: BSD-3-Clause OR MIT
#pragma once

#include <stdint.h>
#include <stddef.h>
#include "nmx_xe_uapi.h"

namespace xe::ring {

// --- Intel Gen12 MI / 3DSTATE command opcodes (Intel TGL PRM / intel_gpu_commands.h) ---
static constexpr uint32_t kMiNoop                = 0x00000000u;
static constexpr uint32_t kMiBatchBufferEnd      = (0x0Au << 23);
static constexpr uint32_t kMiBatchBufferStartG8  = (0x31u << 23) | 1u;          // len = 3 dwords (1 + 2 addr)
static constexpr uint32_t kMiBbStartPpgtt        = (1u << 8);                   // bit 8: PPGTT vs GGTT
static constexpr uint32_t kMiStoreDataImmG4      = (0x20u << 23) | 2u;          // 1 qword addr + 1 dword val (4 dw)
static constexpr uint32_t kMiStoreDataImmUseGtt  = (1u << 22);                  // 0 = PPGTT, 1 = GGTT
static constexpr uint32_t kGfxOpPipeControl6     = (0x3u << 29) | (0x3u << 27) | (0x2u << 24) | 4u; // 6 dw

// PIPE_CONTROL dword 1 flush/stall bits (Gen12 Xe-LP)
static constexpr uint32_t kPcCsStall             = (1u << 20);
static constexpr uint32_t kPcRenderTargetFlush   = (1u << 12);
static constexpr uint32_t kPcDepthCacheFlush     = (1u << 0);
static constexpr uint32_t kPcDcFlushEnable       = (1u << 5);
static constexpr uint32_t kPcTlbInvalidate       = (1u << 18);
static constexpr uint32_t kPcStateCacheInval     = (1u << 2);
static constexpr uint32_t kPcConstCacheInval     = (1u << 3);
static constexpr uint32_t kPcVfCacheInval        = (1u << 4);
static constexpr uint32_t kPcInstCacheInval      = (1u << 11);
static constexpr uint32_t kPcTexCacheInval       = (1u << 10);

static constexpr uint32_t kRingSizeDwordsDefault = 1024u;  // 4 KiB power-of-two ring (matches 1 page)
static constexpr uint32_t kRingGuardDwords       = 8u;     // always keep tail/head distinguishable + MI_NOOP pad

template <uint32_t SizeDwords = kRingSizeDwordsDefault>
struct RingBuffer {
    static_assert(SizeDwords >= 64u && (SizeDwords & (SizeDwords - 1u)) == 0,
                  "RingBuffer size must be a power of two >= 64 dwords");

    uint32_t dwords[SizeDwords];
    uint32_t head = 0;  // consumer offset in dwords (mod SizeDwords)
    uint32_t tail = 0;  // producer offset in dwords (mod SizeDwords)

    void reset() {
        head = 0;
        tail = 0;
        for (uint32_t i = 0; i < SizeDwords; i++) dwords[i] = kMiNoop;
    }

    uint32_t usedDwords() const {
        return (tail - head) & (SizeDwords - 1u);
    }

    uint32_t freeDwords() const {
        uint32_t used = usedDwords();
        if (used + kRingGuardDwords >= SizeDwords) return 0;
        return SizeDwords - used - kRingGuardDwords;
    }

    void emitRaw(uint32_t dw) {
        dwords[tail] = dw;
        tail = (tail + 1u) & (SizeDwords - 1u);
    }

    void advanceHead(uint32_t count) {
        uint32_t used = usedDwords();
        if (count > used) count = used;
        head = (head + count) & (SizeDwords - 1u);
    }

    // Emits a 4-dword aligned Gen12 MI_BATCH_BUFFER_START (PPGTT 48-bit VA).
    int emitBatchStartPpgtt(uint64_t gpuVa) {
        if ((gpuVa & 3ull) != 0 || gpuVa >= NMX_XE_PPGTT_LIMIT) return -1;
        if (freeDwords() < 4u) return -2;
        emitRaw(kMiBatchBufferStartG8 | kMiBbStartPpgtt);
        emitRaw((uint32_t)(gpuVa & 0xFFFFFFFFull));
        emitRaw((uint32_t)((gpuVa >> 32) & 0xFFFFull));
        emitRaw(kMiNoop);  // keep ring tail 8-byte aligned
        return 0;
    }

    // Emits a 6-dword Gen12 full cache-flush + TLB-invalidate PIPE_CONTROL.
    int emitFullPipeControl(uint32_t flags) {
        if (freeDwords() < 6u) return -2;
        emitRaw(kGfxOpPipeControl6);
        emitRaw(flags);
        emitRaw(0u);
        emitRaw(0u);
        emitRaw(0u);
        emitRaw(0u);
        return 0;
    }

    // Emits a 4-dword Gen12 MI_STORE_DATA_IMM (PPGTT dword fence/breadcrumb writeback).
    int emitStoreDwordImm(uint64_t gpuVa, uint32_t value, bool useGgtt = false) {
        if ((gpuVa & 3ull) != 0 || gpuVa >= NMX_XE_PPGTT_LIMIT) return -1;
        if (freeDwords() < 4u) return -2;
        emitRaw(kMiStoreDataImmG4 | (useGgtt ? kMiStoreDataImmUseGtt : 0u));
        emitRaw((uint32_t)(gpuVa & 0xFFFFFFFFull));
        emitRaw((uint32_t)((gpuVa >> 32) & 0xFFFFull));
        emitRaw(value);
        return 0;
    }

    // Emits an atomic execbuf packet: [PIPE_CONTROL flush] + [MI_BB_START] + [MI_STORE_DATA_IMM fence] (14 dw).
    int emitExecPacket(uint64_t batchGpuVa, uint64_t fenceGpuVa, uint32_t seqno) {
        if ((batchGpuVa & 3ull) != 0 || batchGpuVa >= NMX_XE_PPGTT_LIMIT) return -1;
        if ((fenceGpuVa & 3ull) != 0 || fenceGpuVa >= NMX_XE_PPGTT_LIMIT) return -1;
        if (freeDwords() < 14u) return -2;
        uint32_t pcFlags = kPcCsStall | kPcRenderTargetFlush | kPcDepthCacheFlush |
                           kPcDcFlushEnable | kPcTlbInvalidate | kPcStateCacheInval |
                           kPcConstCacheInval | kPcVfCacheInval | kPcInstCacheInval | kPcTexCacheInval;
        emitFullPipeControl(pcFlags);
        emitBatchStartPpgtt(batchGpuVa);
        emitStoreDwordImm(fenceGpuVa, seqno, false);
        return 0;
    }

    // Emits MI_BATCH_BUFFER_END + NOOP pad (2 dw) for software-terminating a batch.
    int emitBatchEnd() {
        if (freeDwords() < 2u) return -2;
        emitRaw(kMiBatchBufferEnd);
        emitRaw(kMiNoop);
        return 0;
    }
};

}  // namespace xe::ring
