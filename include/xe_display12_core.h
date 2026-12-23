// xe_display12_core.h — Pure C++20 Tiger Lake Display v12 hardware logic & validators
// Covers combo HDMI wiring, bounded GMBUS/DDC polling, synchronized Pipe A-D VBLANK/flip IRQ state,
// transactional EDID RGB-only sanitizer (gates on digital input, validates all blocks before mutation,
// strips YCbCr/DeepColor/HF-VSDB 4:2:0 flags), and overflow-safe rounded PCH PWM backlight math.
// References: Linux i915/xe display headers (MIT), WhateverXe kern_tgl_hdmi_wiring.hpp (BSD-3),
//             NullMoth NMIntelFB (GPL-3.0-only).
#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <algorithm>
#include <mutex>
#include <vector>

namespace xe::disp12 {

inline constexpr uint32_t kMaxPipes = 4u;

// --- Display v12 MMIO Register Offsets (relative to BAR0) ---
inline constexpr uint32_t kGmbus0ClockSelect = 0xC5100u;
inline constexpr uint32_t kGmbus1Command     = 0xC5104u;
inline constexpr uint32_t kGmbus2Status      = 0xC5108u;
inline constexpr uint32_t kGmbus3Data        = 0xC510Cu;
inline constexpr uint32_t kGmbus4IntMask     = 0xC5110u;

inline constexpr uint32_t kGmbus2Active      = (1u << 9);
inline constexpr uint32_t kGmbus2Nak         = (1u << 10);
inline constexpr uint32_t kGmbus2HwReady     = (1u << 11);
inline constexpr uint32_t kGmbus2HwWait      = (1u << 14);
inline constexpr uint32_t kGmbus2InUse       = (1u << 15);

// Pipe A..D frame counter & IRQ registers (caller must ensure pipe < kMaxPipes)
inline constexpr bool validPipe(uint32_t pipe)             { return pipe < kMaxPipes; }
inline constexpr uint32_t pipeFrameCountReg(uint32_t pipe) { return pipe < kMaxPipes ? (0x70040u + pipe * 0x1000u) : 0u; }
inline constexpr uint32_t planeStrideReg(uint32_t pipe)    { return pipe < kMaxPipes ? (0x70188u + pipe * 0x1000u) : 0u; }
inline constexpr uint32_t planeSurfReg(uint32_t pipe)      { return pipe < kMaxPipes ? (0x7019Cu + pipe * 0x1000u) : 0u; }
inline constexpr uint32_t planeSurfLiveReg(uint32_t pipe)  { return pipe < kMaxPipes ? (0x701ACu + pipe * 0x1000u) : 0u; }
inline constexpr uint32_t planeCtlReg(uint32_t pipe)       { return pipe < kMaxPipes ? (0x70180u + pipe * 0x1000u) : 0u; }
inline constexpr uint32_t dePipeIsrReg(uint32_t pipe)      { return pipe < kMaxPipes ? (0x44400u + pipe * 0x10u)   : 0u; }
inline constexpr uint32_t dePipeImrReg(uint32_t pipe)      { return pipe < kMaxPipes ? (0x44404u + pipe * 0x10u)   : 0u; }
inline constexpr uint32_t dePipeIirReg(uint32_t pipe)      { return pipe < kMaxPipes ? (0x44408u + pipe * 0x10u)   : 0u; }
inline constexpr uint32_t dePipeIerReg(uint32_t pipe)      { return pipe < kMaxPipes ? (0x4440Cu + pipe * 0x10u)   : 0u; }

inline constexpr uint32_t kPipeIrqVblank     = (1u << 0);
inline constexpr uint32_t kPipeIrqPlane1Flip = (1u << 3);

// PCH PWM backlight (Tiger Lake / Ice Lake / Alder Lake)
inline constexpr uint32_t kBxtBlcPwmCtl1     = 0xC8250u;
inline constexpr uint32_t kBxtBlcPwmFreq1    = 0xC8254u;
inline constexpr uint32_t kBxtBlcPwmDuty1    = 0xC8258u;
inline constexpr uint32_t kBlcPwmEnableBit   = (1u << 31);

// --- Combo HDMI wiring (20-byte LE Property `tgl-hdmi-wiring`) ---
struct ComboHdmiWiring {
    static constexpr uint32_t kComboMask = 0x7u;  // DDI0..DDI2
    uint32_t hdmi_mask = 0;
    uint32_t ddc_pin[3] = {0, 0, 0};            // pins 1..3 only; unique across active DDIs
    bool valid = false;

    static ComboHdmiWiring parse(const uint8_t *bytes, size_t len) {
        ComboHdmiWiring w;
        if (!bytes || len != 20) return w;
        uint32_t q[5]{};
        for (size_t i = 0; i < 5; ++i) {
            for (size_t j = 0; j < 4; ++j) q[i] |= uint32_t(bytes[4 * i + j]) << (8 * j);
        }
        if (q[0] != 1u || (q[1] & ~kComboMask) != 0u) return w;
        uint32_t used_pins = 0;
        for (size_t i = 0; i < 3; ++i) {
            uint32_t pin = q[2 + i];
            if (q[1] & (1u << i)) {
                if (pin < 1u || pin > 3u || (used_pins & (1u << pin))) return w;
                used_pins |= (1u << pin);
            } else if (pin != 0u) {
                return w;
            }
            w.ddc_pin[i] = pin;
        }
        w.hdmi_mask = q[1];
        w.valid = true;
        return w;
    }

    bool usesDdcPin(uint32_t pin) const {
        if (!valid) return false;
        for (size_t i = 0; i < 3; ++i) {
            if ((hdmi_mask & (1u << i)) && ddc_pin[i] == pin) return true;
        }
        return false;
    }
};

// --- Bounded GMBUS/DDC HW_RDY/NAK wait ---
enum class GmbusPollResult { Ready, Nak, Timeout };

template <typename ReadStatusFn>
inline GmbusPollResult pollGmbusReady(ReadStatusFn &&readStatus, uint32_t maxIters) {
    for (uint32_t i = 0; i < maxIters; ++i) {
        uint32_t st = readStatus();
        if (st & kGmbus2Nak) return GmbusPollResult::Nak;
        if (st & kGmbus2HwReady) return GmbusPollResult::Ready;
    }
    return GmbusPollResult::Timeout;
}

// --- Synchronized Display v12 atomic flip latch state ---
// Requires PLANE_SURFLIVE == pending_surf (never falsely completes on a stale FLIP_DONE IRQ),
// separates busy_drop_count from missed_vblank_count, and recovers cleanly if an IRQ is lost.
struct FlipState {
    mutable std::mutex lock;
    uint32_t pipe = 0;
    uint32_t pending_surf = 0;
    uint32_t active_surf = 0;
    uint64_t pending_seq = 0;
    uint64_t completed_seq = 0;
    uint64_t vblank_count = 0;
    uint64_t armed_vblank = 0;
    uint64_t busy_drop_count = 0;
    uint64_t missed_vblank_count = 0;
    uint64_t stuck_reset_count = 0;
    bool flip_in_flight = false;

    bool submit(uint32_t surf_addr_aligned, uint64_t seq) {
        std::lock_guard<std::mutex> g(lock);
        if (!validPipe(pipe) || surf_addr_aligned == 0 || (surf_addr_aligned & 0xFFFu) != 0) return false;
        if (flip_in_flight) {
            busy_drop_count++;
            return false;
        }
        pending_surf = surf_addr_aligned;
        pending_seq = seq;
        armed_vblank = vblank_count;
        flip_in_flight = true;
        return true;
    }

    // maxStuckVblanks: if a flip remains unlatched this many VBLANKs, force-clear to prevent permanent wedge.
    bool handleIrq(uint32_t iir, uint32_t surf_live_reg_val, uint64_t maxStuckVblanks = 8u) {
        std::lock_guard<std::mutex> g(lock);
        if (!validPipe(pipe)) return false;
        bool isVbl = (iir & kPipeIrqVblank) != 0;
        bool isFlipDone = (iir & kPipeIrqPlane1Flip) != 0;
        if (isVbl) vblank_count++;
        if (!flip_in_flight) return false;

        // Require PLANE_SURFLIVE to match pending_surf so stale FLIP_DONE IRQs never complete a newer flip.
        // For same-address flips, require an explicit FLIP_DONE IRQ on or after arming.
        const bool surfMatched = (surf_live_reg_val == pending_surf);
        const bool newAddrLatched = (pending_surf != active_surf) && surfMatched;
        const bool sameAddrLatched = (pending_surf == active_surf) && isFlipDone && surfMatched;
        if (newAddrLatched || sameAddrLatched) {
            active_surf = surf_live_reg_val;
            completed_seq = pending_seq;
            flip_in_flight = false;
            return true;
        }
        if (isVbl && vblank_count > armed_vblank) {
            missed_vblank_count++;
            if (maxStuckVblanks > 0 && (vblank_count - armed_vblank) >= maxStuckVblanks) {
                active_surf = surf_live_reg_val;
                flip_in_flight = false;
                stuck_reset_count++;
            }
        }
        return false;
    }
};

// --- EDID 1.3/1.4 + CEA-861 transactional RGB-only sanitizer ---
inline bool edidBlockChecksumValid(const uint8_t *blk) {
    uint32_t s = 0;
    for (size_t i = 0; i < 128; ++i) s += blk[i];
    return (s & 0xFFu) == 0u;
}

inline void edidUpdateBlockChecksum(uint8_t *blk) {
    uint32_t s = 0;
    for (size_t i = 0; i < 127; ++i) s += blk[i];
    blk[127] = static_cast<uint8_t>((256u - (s & 0xFFu)) & 0xFFu);
}

inline bool enforceRgbOnlyEdid(uint8_t *edid, size_t len, bool *changedOut = nullptr) {
    if (!edid || len < 128 || (len % 128) != 0) return false;
    static constexpr uint8_t kHeader[8] = {0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x00};
    if (std::memcmp(edid, kHeader, 8) != 0) return false;

    const uint8_t extCount = edid[0x7E];
    const size_t expectedLen = (size_t(1) + size_t(extCount)) * 128u;
    if (len != expectedLen) return false;

    // Validate ALL block checksums before mutating any byte (transactional safety).
    for (size_t bi = 0; bi <= extCount; ++bi) {
        if (!edidBlockChecksumValid(edid + bi * 128u)) return false;
    }

    // Work on a temporary copy so malformed CEA blocks never leave partial mutations.
    std::vector<uint8_t> tmp(edid, edid + len);
    bool changed = false;

    // Only mask 0x18 bits [4:3] on DIGITAL inputs (bit 7 of byte 0x14); on analog displays those bits are Display Type!
    if ((tmp[0x14] & 0x80u) != 0u && (tmp[0x18] & 0x18u) != 0u) {
        tmp[0x18] = static_cast<uint8_t>(tmp[0x18] & ~0x18u);
        edidUpdateBlockChecksum(tmp.data());
        changed = true;
    }

    for (size_t bi = 1; bi <= extCount; ++bi) {
        uint8_t *ext = tmp.data() + bi * 128u;
        if (ext[0] != 0x02u) continue;
        bool extChanged = false;
        // Byte 3 bits 5:4 = YCbCr 4:4:4 / 4:2:2
        if (ext[3] & 0x30u) {
            ext[3] = static_cast<uint8_t>(ext[3] & ~0x30u);
            extChanged = true;
        }
        const uint8_t dtd = ext[2];
        if (dtd != 0) {
            if (dtd < 4 || dtd > 127) return false;
            size_t idx = 4;
            while (idx < dtd) {
                const uint8_t hdr = ext[idx];
                const uint8_t tag = (hdr >> 5) & 0x7u;
                const uint8_t blen = hdr & 0x1Fu;
                if (idx + 1u + blen > dtd) return false;  // fail closed on truncated data block
                // HDMI 1.4 VSDB (OUI 00-0C-03): clear DC_Y444/DC_30/DC_36/DC_48 (bits 3..6)
                if (tag == 3u && blen >= 6u &&
                    ext[idx + 1] == 0x03u && ext[idx + 2] == 0x0Cu && ext[idx + 3] == 0x00u) {
                    if (ext[idx + 6] & 0x78u) {
                        ext[idx + 6] = static_cast<uint8_t>(ext[idx + 6] & ~0x78u);
                        extChanged = true;
                    }
                }
                // HDMI Forum VSDB (OUI C4-5D-D8): clear DC_30bit/36bit/48bit_420 (bits 0..2 of byte 7)
                if (tag == 3u && blen >= 7u &&
                    ext[idx + 1] == 0xC4u && ext[idx + 2] == 0x5Du && ext[idx + 3] == 0xD8u) {
                    if (ext[idx + 7] & 0x07u) {
                        ext[idx + 7] = static_cast<uint8_t>(ext[idx + 7] & ~0x07u);
                        extChanged = true;
                    }
                }
                idx += 1u + blen;
            }
        }
        if (extChanged) {
            edidUpdateBlockChecksum(ext);
            changed = true;
        }
    }

    if (changed) std::memcpy(edid, tmp.data(), len);
    if (changedOut) *changedOut = changed;
    return true;
}

// --- Overflow-safe, round-to-nearest PCH PWM Backlight persistence math ---
inline uint32_t clampBacklightDuty(uint32_t rawDuty, uint32_t pwmPeriod, uint32_t minPercent = 5u) {
    if (pwmPeriod == 0) return 0;
    uint32_t floorDuty = static_cast<uint32_t>((uint64_t(pwmPeriod) * std::min(minPercent, 100u)) / 100ull);
    if (rawDuty < floorDuty) return floorDuty;
    if (rawDuty > pwmPeriod) return pwmPeriod;
    return rawDuty;
}

inline uint16_t encodeBacklight16(uint32_t duty, uint32_t pwmPeriod) {
    if (pwmPeriod == 0) return 0;
    uint32_t clamped = std::min(duty, pwmPeriod);
    return static_cast<uint16_t>((uint64_t(clamped) * 65535ull + (pwmPeriod / 2u)) / pwmPeriod);
}

inline uint32_t decodeBacklight16(uint16_t level16, uint32_t pwmPeriod, uint32_t minPercent = 5u) {
    if (pwmPeriod == 0) return 0;
    uint32_t raw = static_cast<uint32_t>((uint64_t(level16) * pwmPeriod + 32767ull) / 65535ull);
    return clampBacklightDuty(raw, pwmPeriod, minPercent);
}

}  // namespace xe::disp12
