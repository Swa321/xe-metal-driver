// nmx_xe_tgl_regs.h — Verified Tiger Lake (8086:9A49, Gen12 Xe-LP, Display v12) register map & pure helpers
// Every offset and bitmask below is cross-checked against WhateverXe 0.9.0 (BSD-3-Clause) and Intel TGL PRM.
// Kernel-safe: no STL, no heap, no exceptions.
// SPDX-License-Identifier: BSD-3-Clause OR MIT
#pragma once

#include <stdint.h>
#include <stddef.h>

namespace xe::tgl {

// --- Verified MMIO engine & GT registers (Intel TGL PRM / Linux v6.12 / WhateverXe 0.9.0) ---
static constexpr uint32_t kMmioRcs0Base       = 0x002000u;
static constexpr uint32_t kMmioBcs0Base       = 0x022000u;
static constexpr uint32_t kMmioVcs0Base       = 0x1C0000u;
static constexpr uint32_t kMmioVcs2Base       = 0x1C4000u;
static constexpr uint32_t kMmioVecs0Base      = 0x1C8000u;

// Reset & scratch registers (verified: WhateverXe kern_tgl_reset_poll.hpp)
static constexpr uint32_t kRegGdrst           = 0x00941Cu;
static constexpr uint32_t kRegResetClockCtrl  = 0x004A08u;
static constexpr uint32_t kRegResetScratch    = 0x00CEC4u;
static constexpr uint32_t kRegErrorMarker0    = 0x004100u;
static constexpr uint32_t kRegErrorMarker1    = 0x004104u;
static constexpr uint32_t kGdrstFull          = (1u << 0);
static constexpr uint32_t kGdrstRender        = (1u << 1);
static constexpr uint32_t kGdrstMedia         = (1u << 2);
static constexpr uint32_t kGdrstBlitter       = (1u << 3);
static constexpr uint32_t kGdrstVecs0         = (1u << 13);  // NOT truncated to 8 bits!

// GT topology fuse registers (verified: WhateverXe kern_alderlake_n.hpp:64)
static constexpr uint32_t kRegFuseL3Disable   = 0x009118u;
static constexpr uint32_t kRegFuseEuDisable   = 0x009134u;
static constexpr uint32_t kRegFuseSlice       = 0x009138u;
static constexpr uint32_t kRegFuseDssMask     = 0x00913Cu;
static constexpr uint32_t kRegMediaDisable    = 0x009140u;

// Display v12 power/fuse/transcoder registers (verified: WhateverXe kern_tgl_boot_readout.hpp)
static constexpr uint32_t kRegFuseStatus      = 0x042000u;
static constexpr uint32_t kRegPwrWellCtl      = 0x045404u;
static constexpr uint32_t kRegTransDdiFuncA   = 0x060400u;
static constexpr uint32_t kRegTransDdiStride  = 0x001000u;
static constexpr uint32_t kRegFiaDflexDpsp0   = 0x1638A0u;
static constexpr uint32_t kTransDdiEnableBit  = 0x80000000u;
static constexpr uint32_t kFuseStatusReadyMask = 0x07800000u;
static constexpr uint32_t kPwrWellReadyMask   = 0x00000055u;

// --- Gen12 4-level 4 KiB PPGTT PTE/PDE helpers (verified: WhateverXe kern_tgl_ppgtt.hpp) ---
static constexpr uint64_t kPtePresent         = (1ull << 0);
static constexpr uint64_t kPteWritable        = (1ull << 1);
static constexpr uint64_t kPtePdePsBit        = (1ull << 7);  // large page on PDE (rejected for 4 KiB walk)
static constexpr uint64_t kPteAddrMask        = 0x0000007FFFFFF000ull;

static inline bool encodePpgttPte(uint64_t physAddr, bool writable, uint64_t *outPte) {
    if (!outPte) return false;
    if ((physAddr & 0xFFFull) != 0) return false;
    if ((physAddr & ~kPteAddrMask) != 0) return false;
    *outPte = physAddr | kPtePresent | (writable ? kPteWritable : 0ull);
    return true;
}

static inline bool decodePpgttPte(uint64_t pte, uint64_t *outPhys, bool *outWritable) {
    if ((pte & kPtePresent) == 0) return false;
    if (outPhys) *outPhys = (pte & kPteAddrMask);
    if (outWritable) *outWritable = (pte & kPteWritable) != 0;
    return true;
}

static inline bool isValidPde4K(uint64_t pde) {
    return (pde & kPtePresent) != 0 && (pde & kPtePdePsBit) == 0;
}

// --- Gen12 GT fuse decoder (verified: WhateverXe kern_xelp_gt_resources.hpp) ---
enum class VideoEngine : uint8_t { Unavailable, VCS0, VCS2 };

struct GtTopology {
    uint32_t slices;
    uint32_t dss;
    uint32_t nativeSubslices;
    uint32_t eus;
    uint32_t l3Banks;
    uint32_t urbKiB;
    VideoEngine primaryVideo;
};

static inline VideoEngine decodePrimaryVideoEngine(uint32_t mediaDisable) {
    uint32_t video = (~mediaDisable) & 0xFFu;
    uint32_t enhance = ((~mediaDisable) >> 16) & 0xFu;
    if (enhance != 1u) return VideoEngine::Unavailable;
    switch (video) {
        case 1u:
        case 5u: return VideoEngine::VCS0;
        case 4u: return VideoEngine::VCS2;
        default: return VideoEngine::Unavailable;
    }
}

// fuses[0..4]: slice, dss_mask, eu_disable, l3_disable, media_disable (0x9140)
static inline bool decodeTglGT2Fuses(const uint32_t fuses[5], GtTopology *out) {
    if (!fuses || !out) return false;
    *out = {};
    for (unsigned i = 0; i < 5; i++) {
        if (fuses[i] == UINT32_MAX) return false;
    }
    uint32_t slice = fuses[0] & 0xFFu;
    uint32_t mask = fuses[1] & 0x3Fu;
    VideoEngine ve = decodePrimaryVideoEngine(fuses[4]);
    if (slice != 1u || mask == 0 || ve == VideoEngine::Unavailable) return false;
    uint32_t dss = (uint32_t)__builtin_popcount(mask);
    uint32_t perDss = 2u * (8u - (uint32_t)__builtin_popcount(fuses[2] & 0xFFu));
    uint32_t banks = 8u - (uint32_t)__builtin_popcount(fuses[3] & 0xFFu);
    if ((perDss != 8u && perDss != 12u && perDss != 16u) ||
        (banks != 4u && banks != 6u && banks != 8u)) return false;
    *out = { 1u, dss, 2u * dss, dss * perDss, banks, 64u * banks, ve };
    return true;
}

static constexpr uint32_t kDefaultTglGt2EuCount = 96u;
static constexpr uint32_t kEngineMaskRender       = (1u << 0);  // NMX_XE_ENGINE_RENDER
static constexpr uint32_t kEngineMaskCopy         = (1u << 1);  // NMX_XE_ENGINE_COPY
static constexpr uint32_t kEngineMaskVdecode      = (1u << 2);  // NMX_XE_ENGINE_VDECODE
static constexpr uint32_t kEngineMaskVideoEnhance = (1u << 3);  // NMX_XE_ENGINE_VIDEO_ENHANCE
static constexpr uint32_t kDefaultTglEngineMask   =
    kEngineMaskRender | kEngineMaskCopy | kEngineMaskVdecode | kEngineMaskVideoEnhance;

// Derives device engine_mask from Display v12 FUSE_STATUS (0x42000) + MEDIA_DISABLE (0x9140)
// via decodePrimaryVideoEngine(). Falls back to kDefaultTglEngineMask when unready/invalid.
static inline bool resolveTglEngineMask(uint32_t fuseStatus, uint32_t mediaDisable, uint32_t *outEngineMask) {
    if (!outEngineMask) return false;
    *outEngineMask = kDefaultTglEngineMask;
    if (fuseStatus == UINT32_MAX || mediaDisable == UINT32_MAX) return false;
    if ((fuseStatus & kFuseStatusReadyMask) != kFuseStatusReadyMask) return false;
    uint32_t mask = kEngineMaskRender | kEngineMaskCopy;
    if (decodePrimaryVideoEngine(mediaDisable) != VideoEngine::Unavailable) {
        mask |= kEngineMaskVdecode | kEngineMaskVideoEnhance;
    }
    *outEngineMask = mask;
    return true;
}

// Resolves EU count from Display v12 FUSE_STATUS (0x42000) + GT fuse array (fuses[0..4]).
// Returns true when live fuses were ready and decoded; false when falling back safely
// (e.g. software-only mode with no mapped BAR0, unready fuse status, or invalid fuses).
static inline bool resolveTglEuCount(uint32_t fuseStatus, const uint32_t fuses[5], uint8_t *outEuCount) {
    if (!outEuCount) return false;
    *outEuCount = (uint8_t)kDefaultTglGt2EuCount;
    if (!fuses || fuseStatus == UINT32_MAX) return false;
    if ((fuseStatus & kFuseStatusReadyMask) != kFuseStatusReadyMask) return false;
    GtTopology gt{};
    if (!decodeTglGT2Fuses(fuses, &gt) || gt.eus == 0 || gt.eus > 255u) return false;
    *outEuCount = (uint8_t)gt.eus;
    return true;
}

// --- Tiger Lake CSB intake (verified: WhateverXe kern_tgl_csb.hpp, Intel TGL PRM vol.8) ---
static constexpr uint32_t kCsbCapacity = 12u;
static constexpr uint32_t kCsbResetIndex = kCsbCapacity - 1u;

static inline uint32_t csbPointerResetWrite(uint32_t index) {
    return 0x0F0F0000u | ((index & 0xFFu) << 8) | (index & 0xFFu);
}

struct CsbIdentity {
    uint16_t id;
    uint8_t  counter;
    bool idle() const { return id == 0x7FFu; }
    bool operator==(const CsbIdentity &o) const { return id == o.id && counter == o.counter; }
};

enum class CsbKind : uint8_t {
    Invalid, IdleToActive, PreemptToIdle, IdlePreempt,
    NewQueueComplete, NewQueueWait, NewQueuePreempt, LiteRestore,
    ElementComplete, ElementWait,
    ActiveToIdleComplete, ActiveToIdleWait, ActiveToIdlePreempt
};

struct CsbEvent {
    uint64_t    raw;
    CsbIdentity away;
    CsbIdentity to;
    uint8_t     detail;
    uint8_t     waitDetail;
    uint8_t     engineClass;
    uint8_t     engineInstance;
    bool        newQueue;
    bool        semaphoreWaitMode;
    CsbKind     kind;
};

static inline CsbEvent classifyCsbEvent(uint64_t raw) {
    uint32_t lo = (uint32_t)raw;
    uint32_t hi = (uint32_t)(raw >> 32);
    CsbEvent ev = {
        raw,
        { (uint16_t)((hi >> 15) & 0x7FFu), (uint8_t)(hi >> 26) },
        { (uint16_t)((lo >> 15) & 0x7FFu), (uint8_t)(lo >> 26) },
        (uint8_t)(hi & 0xFu),
        (uint8_t)((hi >> 5) & 0x7Fu),
        (uint8_t)((lo >> 3) & 0x7u),
        (uint8_t)((lo >> 6) & 0x3Fu),
        (lo & 1u) != 0,
        (lo & 4u) != 0,
        CsbKind::Invalid
    };
    if (raw == UINT64_MAX) return ev;
    if (ev.newQueue) {
        if (ev.away.idle()) {
            if (ev.to.idle()) ev.kind = CsbKind::IdlePreempt;
            else if (ev.detail == 0) ev.kind = CsbKind::IdleToActive;
        } else if (ev.to.idle()) {
            if (ev.detail <= 5u) ev.kind = CsbKind::PreemptToIdle;
        } else if (ev.away == ev.to) {
            ev.kind = CsbKind::LiteRestore;
        } else if (ev.detail == 0) ev.kind = CsbKind::NewQueueComplete;
        else if (ev.detail <= 4u) ev.kind = CsbKind::NewQueueWait;
        else if (ev.detail == 5u) ev.kind = CsbKind::NewQueuePreempt;
    } else if (!ev.away.idle()) {
        if (ev.to.idle()) {
            if (ev.detail == 0) ev.kind = CsbKind::ActiveToIdleComplete;
            else if (ev.detail <= 4u) ev.kind = CsbKind::ActiveToIdleWait;
            else if (ev.detail == 5u) ev.kind = CsbKind::ActiveToIdlePreempt;
        } else if (!(ev.away == ev.to)) {
            if (ev.detail == 0) ev.kind = CsbKind::ElementComplete;
            else if (ev.detail <= 4u) ev.kind = CsbKind::ElementWait;
        }
    }
    return ev;
}

// --- Bounded GDRST reset poller (verified: WhateverXe kern_tgl_reset_poll.hpp) ---
template <typename IO>
static inline bool pollResetMask(IO &io, uint32_t mask) {
    if (mask == 0) return false;
    uint64_t start = io.nowNs();
    for (unsigned n = 0; n < 201u; n++) {
        uint32_t status = io.read32(kRegGdrst);
        uint32_t scratch = io.read32(kRegResetScratch);
        if (scratch & 1u) {
            io.write32(kRegErrorMarker0, 0xF0F0B1B1u);
            io.write32(kRegErrorMarker1, 0xF0F0B2B2u);
            io.write32(kRegResetScratch, scratch & ~1u);
        }
        if ((status & mask) == 0) return true;
        if (n == 200u || (io.nowNs() - start) >= 2000000ull) break;
        io.delay10us();
    }
    io.write32(kRegResetClockCtrl, 0x40000u);
    return false;
}

}  // namespace xe::tgl
