// nmx_xe_pgtable_lrc.h — Kernel-safe Tiger Lake (8086:9A49, Gen12 Xe-LP) 4-level PPGTT, GGTT & RCS0 LRC builder
// Layouts cross-checked against WhateverXe (kern_tgl_ppgtt.hpp, kern_tgl_submit_history.hpp,
// kern_tgl_same_tail.hpp, kern_xe.cpp:2599) and Intel TGL PRM vol.8 / Linux intel_lrc_reg.h.
//
// PDP0 register order (Intel Gen12 / intel_lrc_reg.h):
//   0x002270 = PDP0_LDW (lower 32 bits of 4 KiB-aligned PML4 physical address)
//   0x002274 = PDP0_UDW (upper 32 bits of 4 KiB-aligned PML4 physical address)
//
// Minimal RCS0 LRC Page 1 layout (8 KiB image = Page 0 HWSP + Page 1 Reg State):
//   0x1000: MI_NOOP
//   0x1004: MI_LRI (7 pairs -> 0x1100000D)
//   0x1008/0x100C: CTX_CTRL   (0x002244) = 0x00090009
//   0x1010/0x1014: RING_HEAD  (0x002034) = ringHead
//   0x1018/0x101C: RING_TAIL  (0x002030) = ringTail  (exact match: kern_tgl_submit_history.hpp:70)
//   0x1020/0x1024: RING_START (0x002038) = ringGgttBase4K
//   0x1028/0x102C: RING_CTL   (0x00203C) = ((ringSizeBytes - 4096) & 0x001FF000) | 1
//   0x1030/0x1034: PDP0_LDW   (0x002270) = pml4Phys4K lo32
//   0x1038/0x103C: PDP0_UDW   (0x002274) = pml4Phys4K hi32
//   0x1040:        MI_BATCH_BUFFER_END (0x05000000)
//
// Kernel-safe: pure header, no STL, no heap, no exceptions, zero MMIO.
// SPDX-License-Identifier: BSD-3-Clause OR MIT
#pragma once

#include <stdint.h>
#include <stddef.h>
#include "nmx_xe_tgl_regs.h"
#include "nmx_xe_elsp.h"

namespace xe::lrc {

static constexpr uint64_t kPageSizeBytes       = 4096ull;
static constexpr uint32_t kPageEntries         = 512u;
static constexpr uint64_t kLrcImageBytes       = 8192ull;  // Page 0 (HWSP) + Page 1 (Reg State)
static constexpr uint64_t kMinRingBytes        = 4096ull;
static constexpr uint64_t kMaxRingBytes        = 512ull * 4096ull;  // 2 MiB (RING_CTL mask)

// Gen12 PPGTT / GGTT PTE bits
static constexpr uint64_t kPtePat0Bit          = (1ull << 3);
static constexpr uint64_t kPtePat1Bit          = (1ull << 4);
static constexpr uint64_t kPtePat2Bit          = (1ull << 7);  // Leaf PT only; PS on PDE!
static constexpr uint64_t kGgttValidBit        = (1ull << 0);

// RCS0 Ring & Context registers
static constexpr uint32_t kRegRcs0RingTail     = 0x002030u;
static constexpr uint32_t kRegRcs0RingHead     = 0x002034u;
static constexpr uint32_t kRegRcs0RingStart    = 0x002038u;
static constexpr uint32_t kRegRcs0RingCtl      = 0x00203Cu;
static constexpr uint32_t kRegRcs0CtxCtrl      = 0x002244u;
static constexpr uint32_t kRegRcs0Pdp0Ldw      = 0x002270u;  // Lower 32 bits of PML4
static constexpr uint32_t kRegRcs0Pdp0Udw      = 0x002274u;  // Upper 32 bits of PML4
static constexpr uint32_t kCtxCtrlDefault      = 0x00090009u;
static constexpr uint32_t kMiNoop              = 0x00000000u;
static constexpr uint32_t kMiLri7Pairs         = 0x1100000Du;  // (0x22 << 23) | (2 * 7 - 1)
static constexpr uint32_t kMiBatchBufferEnd    = 0x05000000u;

// Page 1 LRC byte offsets
static constexpr uint32_t kLrcOffNoop          = 0x1000u;
static constexpr uint32_t kLrcOffLri           = 0x1004u;
static constexpr uint32_t kLrcOffCtxCtrlReg    = 0x1008u;
static constexpr uint32_t kLrcOffCtxCtrlVal    = 0x100Cu;
static constexpr uint32_t kLrcOffRingHeadReg   = 0x1010u;
static constexpr uint32_t kLrcOffRingHeadVal   = 0x1014u;
static constexpr uint32_t kLrcOffRingTailReg   = 0x1018u;
static constexpr uint32_t kLrcOffRingTailVal   = 0x101Cu;
static constexpr uint32_t kLrcOffRingStartReg  = 0x1020u;
static constexpr uint32_t kLrcOffRingStartVal  = 0x1024u;
static constexpr uint32_t kLrcOffRingCtlReg    = 0x1028u;
static constexpr uint32_t kLrcOffRingCtlVal    = 0x102Cu;
static constexpr uint32_t kLrcOffPdp0LdwReg    = 0x1030u;
static constexpr uint32_t kLrcOffPdp0LdwVal    = 0x1034u;
static constexpr uint32_t kLrcOffPdp0UdwReg    = 0x1038u;
static constexpr uint32_t kLrcOffPdp0UdwVal    = 0x103Cu;
static constexpr uint32_t kLrcOffBbEnd         = 0x1040u;

// Encodes a 4-level PPGTT PDE pointing to a 4 KiB-aligned child table page (present | writable, PS=0).
static inline bool encodePpgttPde(uint64_t childPhys4K, uint64_t *outPde) {
    if (!outPde) return false;
    *outPde = 0ull;
    if ((childPhys4K & 0xFFFull) != 0ull || (childPhys4K & ~xe::tgl::kPteAddrMask) != 0ull) {
        return false;
    }
    *outPde = childPhys4K | xe::tgl::kPtePresent | xe::tgl::kPteWritable;
    return true;
}

// Encodes a Gen12 leaf PT entry with optional PAT index (0..7 mapped across bits 3, 4, 7).
static inline bool encodePpgttLeafPte(uint64_t phys4K, bool writable, uint8_t patIdx, uint64_t *outPte) {
    if (!outPte) return false;
    *outPte = 0ull;
    if (patIdx > 7u) return false;
    if (!xe::tgl::encodePpgttPte(phys4K, writable, outPte)) return false;
    if (patIdx & 1u) *outPte |= kPtePat0Bit;
    if (patIdx & 2u) *outPte |= kPtePat1Bit;
    if (patIdx & 4u) *outPte |= kPtePat2Bit;
    return true;
}

static inline uint8_t decodePtePatIndex(uint64_t pte) {
    return (uint8_t)(((pte & kPtePat0Bit) ? 1u : 0u) |
                     ((pte & kPtePat1Bit) ? 2u : 0u) |
                     ((pte & kPtePat2Bit) ? 4u : 0u));
}

// Encodes a Gen12 GGTT 4 KiB PTE (system memory).
static inline bool encodeGgttPte(uint64_t phys4K, bool valid, uint64_t *outPte) {
    if (!outPte) return false;
    *outPte = 0ull;
    if (!valid) return true;
    if ((phys4K & 0xFFFull) != 0ull || (phys4K & ~xe::tgl::kPteAddrMask) != 0ull) return false;
    *outPte = phys4K | kGgttValidBit;
    return true;
}

// Caller-owned 4-level single-path PPGTT table pages (PML4, PDP, PD, PT) — zero heap allocation.
struct PpgttChain4K {
    uint64_t pml4[kPageEntries];
    uint64_t pdp[kPageEntries];
    uint64_t pd[kPageEntries];
    uint64_t pt[kPageEntries];
};

static inline void clearPpgttChain(PpgttChain4K *c) {
    if (!c) return;
    for (uint32_t i = 0; i < kPageEntries; i++) {
        c->pml4[i] = 0ull;
        c->pdp[i] = 0ull;
        c->pd[i] = 0ull;
        c->pt[i] = 0ull;
    }
}

// Links PML4 -> PDP -> PD -> PT for gpuVa and maps the leaf 4 KiB page to phys4K.
static inline bool mapPage4K(PpgttChain4K *chain,
                             uint64_t pdpPhys4K, uint64_t pdPhys4K, uint64_t ptPhys4K,
                             uint64_t gpuVa, uint64_t phys4K, bool writable, uint8_t patIdx) {
    if (!chain) return false;
    if ((gpuVa >> 47) != 0ull || (gpuVa & 0xFFFull) != 0ull) return false;

    uint64_t pdePdp = 0, pdePd = 0, pdePt = 0, leafPte = 0;
    if (!encodePpgttPde(pdpPhys4K, &pdePdp) ||
        !encodePpgttPde(pdPhys4K, &pdePd) ||
        !encodePpgttPde(ptPhys4K, &pdePt) ||
        !encodePpgttLeafPte(phys4K, writable, patIdx, &leafPte)) {
        return false;
    }

    uint32_t i3 = (uint32_t)((gpuVa >> 39) & 0x1FFu);
    uint32_t i2 = (uint32_t)((gpuVa >> 30) & 0x1FFu);
    uint32_t i1 = (uint32_t)((gpuVa >> 21) & 0x1FFu);
    uint32_t i0 = (uint32_t)((gpuVa >> 12) & 0x1FFu);

    chain->pml4[i3] = pdePdp;
    chain->pdp[i2]  = pdePd;
    chain->pd[i1]   = pdePt;
    chain->pt[i0]   = leafPte;
    return true;
}

// Walks the 4-level chain for gpuVa; rejects non-canonical VAs, large-page PDEs, and unmapped holes.
static inline bool walk4K(const PpgttChain4K *chain, uint64_t gpuVa,
                          uint64_t *outPhys, bool *outWritable, uint8_t *outPatIdx) {
    if (!chain || (gpuVa >> 47) != 0ull) return false;

    uint32_t i3 = (uint32_t)((gpuVa >> 39) & 0x1FFu);
    uint32_t i2 = (uint32_t)((gpuVa >> 30) & 0x1FFu);
    uint32_t i1 = (uint32_t)((gpuVa >> 21) & 0x1FFu);
    uint32_t i0 = (uint32_t)((gpuVa >> 12) & 0x1FFu);

    if (!xe::tgl::isValidPde4K(chain->pml4[i3]) ||
        !xe::tgl::isValidPde4K(chain->pdp[i2]) ||
        !xe::tgl::isValidPde4K(chain->pd[i1])) {
        return false;
    }
    uint64_t pte = chain->pt[i0];
    uint64_t basePhys = 0;
    bool wr = false;
    if (!xe::tgl::decodePpgttPte(pte, &basePhys, &wr)) return false;
    if (outPhys) *outPhys = basePhys | (gpuVa & 0xFFFull);
    if (outWritable) *outWritable = wr;
    if (outPatIdx) *outPatIdx = decodePtePatIndex(pte);
    return true;
}

static inline void putLe32(uint8_t *buf, uint32_t off, uint32_t val) {
    buf[off + 0] = (uint8_t)(val & 0xFFu);
    buf[off + 1] = (uint8_t)((val >> 8) & 0xFFu);
    buf[off + 2] = (uint8_t)((val >> 16) & 0xFFu);
    buf[off + 3] = (uint8_t)((val >> 24) & 0xFFu);
}

static inline uint32_t getLe32(const uint8_t *buf, uint32_t off) {
    return (uint32_t)buf[off + 0] |
           ((uint32_t)buf[off + 1] << 8) |
           ((uint32_t)buf[off + 2] << 16) |
           ((uint32_t)buf[off + 3] << 24);
}

// Builds a minimal 8 KiB RCS0 LRC image into caller-owned buffer (Page 0 HWSP + Page 1 Reg State).
static inline bool buildRcs0LrcImage(uint8_t *imgBuf, size_t imgSize,
                                     uint64_t ringGgttBase4K, uint64_t ringSizeBytes,
                                     uint32_t ringHead, uint32_t ringTail,
                                     uint64_t pml4Phys4K) {
    if (!imgBuf || imgSize < kLrcImageBytes) return false;
    if ((ringGgttBase4K & 0xFFFull) != 0ull || ringGgttBase4K > 0xFFFFF000ull) return false;
    if (ringSizeBytes < kMinRingBytes || ringSizeBytes > kMaxRingBytes || (ringSizeBytes & 0xFFFull) != 0ull) {
        return false;
    }
    if ((ringHead & 7u) != 0u || (uint64_t)ringHead >= ringSizeBytes) return false;
    if ((ringTail & 7u) != 0u || (uint64_t)ringTail >= ringSizeBytes) return false;
    if ((pml4Phys4K & 0xFFFull) != 0ull || (pml4Phys4K & ~xe::tgl::kPteAddrMask) != 0ull) return false;

    for (size_t i = 0; i < kLrcImageBytes; i++) imgBuf[i] = 0u;

    uint32_t ringCtl = ((uint32_t)(ringSizeBytes - kPageSizeBytes) & 0x001FF000u) | 1u;

    putLe32(imgBuf, kLrcOffNoop,         kMiNoop);
    putLe32(imgBuf, kLrcOffLri,          kMiLri7Pairs);
    putLe32(imgBuf, kLrcOffCtxCtrlReg,   kRegRcs0CtxCtrl);
    putLe32(imgBuf, kLrcOffCtxCtrlVal,   kCtxCtrlDefault);
    putLe32(imgBuf, kLrcOffRingHeadReg,  kRegRcs0RingHead);
    putLe32(imgBuf, kLrcOffRingHeadVal,  ringHead);
    putLe32(imgBuf, kLrcOffRingTailReg,  kRegRcs0RingTail);
    putLe32(imgBuf, kLrcOffRingTailVal,  ringTail);
    putLe32(imgBuf, kLrcOffRingStartReg, kRegRcs0RingStart);
    putLe32(imgBuf, kLrcOffRingStartVal, (uint32_t)ringGgttBase4K);
    putLe32(imgBuf, kLrcOffRingCtlReg,   kRegRcs0RingCtl);
    putLe32(imgBuf, kLrcOffRingCtlVal,   ringCtl);
    putLe32(imgBuf, kLrcOffPdp0LdwReg,   kRegRcs0Pdp0Ldw);
    putLe32(imgBuf, kLrcOffPdp0LdwVal,   (uint32_t)(pml4Phys4K & 0xFFFFFFFFull));
    putLe32(imgBuf, kLrcOffPdp0UdwReg,   kRegRcs0Pdp0Udw);
    putLe32(imgBuf, kLrcOffPdp0UdwVal,   (uint32_t)(pml4Phys4K >> 32));
    putLe32(imgBuf, kLrcOffBbEnd,        kMiBatchBufferEnd);
    return true;
}

// Validates an 8 KiB RCS0 LRC image produced by buildRcs0LrcImage().
static inline bool validateRcs0LrcImage(const uint8_t *imgBuf, size_t imgSize,
                                        uint64_t *outPml4Phys = nullptr,
                                        uint32_t *outRingTail = nullptr) {
    if (!imgBuf || imgSize < kLrcImageBytes) return false;
    if (getLe32(imgBuf, kLrcOffNoop)        != kMiNoop) return false;
    if (getLe32(imgBuf, kLrcOffLri)         != kMiLri7Pairs) return false;
    if (getLe32(imgBuf, kLrcOffCtxCtrlReg)  != kRegRcs0CtxCtrl) return false;
    if (getLe32(imgBuf, kLrcOffRingHeadReg) != kRegRcs0RingHead) return false;
    if (getLe32(imgBuf, kLrcOffRingTailReg) != kRegRcs0RingTail) return false;
    if (getLe32(imgBuf, kLrcOffRingStartReg)!= kRegRcs0RingStart) return false;
    if (getLe32(imgBuf, kLrcOffRingCtlReg)  != kRegRcs0RingCtl) return false;
    if (getLe32(imgBuf, kLrcOffPdp0LdwReg)  != kRegRcs0Pdp0Ldw) return false;
    if (getLe32(imgBuf, kLrcOffPdp0UdwReg)  != kRegRcs0Pdp0Udw) return false;
    if (getLe32(imgBuf, kLrcOffBbEnd)       != kMiBatchBufferEnd) return false;

    uint32_t tail = getLe32(imgBuf, kLrcOffRingTailVal);
    uint32_t ctl  = getLe32(imgBuf, kLrcOffRingCtlVal);
    if ((tail & 7u) != 0u || (ctl & 1u) == 0u) return false;
    uint32_t ringSize = (ctl & 0x001FF000u) + (uint32_t)kPageSizeBytes;
    if (tail >= ringSize) return false;

    uint32_t start = getLe32(imgBuf, kLrcOffRingStartVal);
    if ((start & 0xFFFu) != 0u) return false;

    uint64_t pml4 = ((uint64_t)getLe32(imgBuf, kLrcOffPdp0UdwVal) << 32) |
                     (uint64_t)getLe32(imgBuf, kLrcOffPdp0LdwVal);
    if ((pml4 & 0xFFFull) != 0ull || (pml4 & ~xe::tgl::kPteAddrMask) != 0ull) return false;

    if (outPml4Phys) *outPml4Phys = pml4;
    if (outRingTail) *outRingTail = tail;
    return true;
}

}  // namespace xe::lrc
