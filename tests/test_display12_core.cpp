#include "xe_display12_core.h"
#include <cstdlib>
#include <cstdio>
#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); std::abort(); } } while (0)
#include <cstring>
#include <array>

using namespace xe::disp12;

int main() {
    // 1. Combo HDMI wiring parser (valid 20-byte LE property matching live EFI: hdmi=2, ddc[1]=2)
    uint8_t good[20] = {
        1,0,0,0,  2,0,0,0,  0,0,0,0,  2,0,0,0,  0,0,0,0
    };
    auto w = ComboHdmiWiring::parse(good, sizeof(good));
    CHECK(w.valid && w.hdmi_mask == 2u && w.ddc_pin[1] == 2u && w.usesDdcPin(2u) && !w.usesDdcPin(1u));

    // Reject duplicate DDC pins across DDI0 and DDI1
    uint8_t dup[20] = {
        1,0,0,0,  3,0,0,0,  2,0,0,0,  2,0,0,0,  0,0,0,0
    };
    CHECK(!ComboHdmiWiring::parse(dup, sizeof(dup)).valid);

    // Reject pin outside 1..3 (TC/LSPCON not handled by combo backend)
    uint8_t badPin[20] = {
        1,0,0,0,  2,0,0,0,  0,0,0,0,  4,0,0,0,  0,0,0,0
    };
    CHECK(!ComboHdmiWiring::parse(badPin, sizeof(badPin)).valid);

    // Reject pin set on inactive DDI
    uint8_t strayPin[20] = {
        1,0,0,0,  2,0,0,0,  1,0,0,0,  2,0,0,0,  0,0,0,0
    };
    CHECK(!ComboHdmiWiring::parse(strayPin, sizeof(strayPin)).valid);

    // 2. GMBUS bounded polling (Ready, NAK, Timeout)
    int n = 0;
    CHECK(pollGmbusReady([&]() { return (++n == 3) ? kGmbus2HwReady : kGmbus2Active; }, 10) == GmbusPollResult::Ready);
    CHECK(n == 3);
    CHECK(pollGmbusReady([]() { return kGmbus2Nak; }, 10) == GmbusPollResult::Nak);
    CHECK(pollGmbusReady([]() { return kGmbus2Active; }, 5) == GmbusPollResult::Timeout);

    // 3. Pipe A-D register math & VBLANK/atomic flip IRQ state machine
    CHECK(pipeFrameCountReg(0) == 0x70040u);
    CHECK(pipeFrameCountReg(1) == 0x71040u);
    CHECK(planeSurfLiveReg(1)  == 0x711ACu);
    CHECK(dePipeIirReg(0)      == 0x44408u);
    CHECK(dePipeIirReg(2)      == 0x44428u);

    FlipState fs{};
    fs.pipe = 1;
    CHECK(!fs.submit(0x0u, 1));            // zero addr rejected
    CHECK(!fs.submit(0x1001u, 1));         // unaligned rejected
    CHECK(fs.submit(0x2000u, 1));
    CHECK(!fs.submit(0x3000u, 2));         // in-flight -> increments busy_drop_count (NOT missed_vblank)
    CHECK(fs.busy_drop_count == 1 && fs.missed_vblank_count == 0);
    // Stale FLIP_DONE IRQ showing OLD address must NOT complete pending flip 0x2000!
    CHECK(!fs.handleIrq(kPipeIrqVblank | kPipeIrqPlane1Flip, 0x1000u));
    CHECK(fs.flip_in_flight && fs.missed_vblank_count == 1);
    // Now real latch arrives matching pending_surf
    CHECK(fs.handleIrq(kPipeIrqVblank | kPipeIrqPlane1Flip, 0x2000u));
    CHECK(!fs.flip_in_flight && fs.active_surf == 0x2000u && fs.completed_seq == 1 && fs.vblank_count == 2);
    // Stuck-flip auto-recovery after maxStuckVblanks
    CHECK(fs.submit(0x4000u, 3));
    for (int i = 0; i < 8; ++i) CHECK(!fs.handleIrq(kPipeIrqVblank, 0x2000u, 8));
    CHECK(!fs.flip_in_flight && fs.stuck_reset_count == 1);
    // Out-of-range pipe guard
    CHECK(pipeFrameCountReg(4) == 0u && dePipeIirReg(9) == 0u);

    // 4. EDID RGB-only sanitizer (synthetic 2-block YCbCr + HDMI 1.4 VSDB DC=0x38 -> 0x00)
    std::array<uint8_t, 256> edid{};
    const uint8_t hdr[8] = {0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x00};
    std::memcpy(edid.data(), hdr, 8);
    edid[0x14] = 0x80;  // Digital input (REQUIRED before masking 0x18 bits [4:3]!)
    edid[0x18] = 0xEA;  // RGB + YCbCr 4:4:4
    edid[0x7E] = 1;     // 1 extension block
    edidUpdateBlockChecksum(edid.data());

    uint8_t *ext = edid.data() + 128;
    ext[0] = 0x02;      // CEA-861
    ext[1] = 0x03;
    ext[2] = 12;        // DTD offset
    ext[3] = 0xF1;      // YCbCr444 + YCbCr422 + BasicAudio + Underscan
    // HDMI 1.4 VSDB at offset 4 (tag=3, len=7 -> header=0x67)
    ext[4] = 0x67; ext[5] = 0x03; ext[6] = 0x0C; ext[7] = 0x00;
    ext[8] = 0x10; ext[9] = 0x00; ext[10] = 0x38; ext[11] = 0x44;
    edidUpdateBlockChecksum(ext);

    bool changed = false;
    CHECK(enforceRgbOnlyEdid(edid.data(), edid.size(), &changed));
    CHECK(changed);
    CHECK(edid[0x18] == 0xE2);
    CHECK(ext[3] == 0xC1);
    CHECK(ext[10] == 0x00);
    CHECK(edidBlockChecksumValid(edid.data()));
    CHECK(edidBlockChecksumValid(ext));

    // Re-running must be idempotent
    changed = true;
    CHECK(enforceRgbOnlyEdid(edid.data(), edid.size(), &changed));
    CHECK(!changed);

    // Analog display (0x14 bit 7 == 0) MUST NOT have 0x18 bits [4:3] cleared!
    std::array<uint8_t, 128> analog{};
    std::memcpy(analog.data(), hdr, 8);
    analog[0x14] = 0x00;  // analog input
    analog[0x18] = 0x08;  // RGB color display type
    edidUpdateBlockChecksum(analog.data());
    bool analogChanged = true;
    CHECK(enforceRgbOnlyEdid(analog.data(), analog.size(), &analogChanged));
    CHECK(!analogChanged && analog[0x18] == 0x08);

    // Truncated EDID (extCount=1 but only 128 bytes) must fail closed
    CHECK(!enforceRgbOnlyEdid(edid.data(), 128, &changed));

    // Corrupt checksum must fail closed
    edid[10] ^= 0xFF;
    CHECK(!enforceRgbOnlyEdid(edid.data(), edid.size(), &changed));

    // 5. PCH PWM backlight persistence, 5% floor, 32-bit overflow safety, & NO downward drift!
    CHECK(clampBacklightDuty(0, 1000, 5) == 50);
    CHECK(clampBacklightDuty(1500, 1000, 5) == 1000);
    CHECK(clampBacklightDuty(0, 100000000u, 100u) == 100000000u);  // would overflow 32-bit!
    uint16_t enc = encodeBacklight16(500, 1000);
    CHECK(enc == 32768u);
    CHECK(decodeBacklight16(0, 1000, 5) == 50);
    CHECK(decodeBacklight16(enc, 1000, 5) == 500);
    // Repeated encode/decode round-trips must stay stable (no drift!)
    uint32_t duty = 500;
    for (int i = 0; i < 20; ++i) duty = decodeBacklight16(encodeBacklight16(duty, 1000), 1000, 5);
    CHECK(duty == 500);

    std::printf("PASS: test_display12_core\n");
    return 0;
}
