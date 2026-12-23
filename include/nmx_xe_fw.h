// nmx_xe_fw.h — Pure, kernel-safe Intel GuC/HuC CSS firmware header validator
// Layout matches Intel public uC firmware CSS header specification (Linux intel_uc_fw.h / xe_uc_fw.c).
// Note: Stage 4b validates headers offline only; DMA loading & HuC auth belong to Stage 4c.
// SPDX-License-Identifier: BSD-3-Clause OR MIT
#pragma once

#include <stdint.h>
#include <stddef.h>

namespace xe::fw {

static constexpr uint32_t kCssModuleTypeGuCHuC = 6u;
static constexpr uint32_t kCssVendorIntel      = 0x8086u;
static constexpr uint32_t kCssHeaderDwords     = 32u;   // 128 bytes
static constexpr uint32_t kCssHeaderBytes      = kCssHeaderDwords * 4u;
static constexpr uint32_t kCssRsaKeyBytes      = 256u;
static constexpr uint32_t kCssModulusBytes     = 256u;
static constexpr uint32_t kCssExponentBytes    = 4u;
static constexpr uint32_t kCssSignatureBytes   = 256u;

struct CssHeader {
    uint32_t module_type;      // 6 for GuC/HuC
    uint32_t header_len;       // in dwords (includes RSA key + sig)
    uint32_t header_ver;       // major << 16 | minor
    uint32_t module_id;
    uint32_t module_vendor;    // 0x8086
    uint32_t date;             // BCD YYYYMMDD
    uint32_t size_dwords;      // total blob size in dwords (headers + ucode)
    uint32_t key_size_dwords;  // RSA public key size in dwords
    uint32_t modulus_size_dwords;
    uint32_t exponent_size_dwords;
    uint32_t sw_version;       // GuC/HuC version encoding (major/minor/patch)
};

struct CssInfo {
    uint32_t header_bytes;
    uint32_t total_bytes;
    uint32_t ucode_bytes;
    uint16_t major;
    uint16_t minor;
    uint16_t patch;
    uint32_t date_bcd;
};

static inline uint32_t readLe32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline int validateIntelCssHeader(const uint8_t *blob, size_t blobLen,
                                         uint32_t expectedModuleId, bool isHuC, CssInfo *out) {
    if (!blob || !out) return -1;
    *out = {};
    if (blobLen < kCssHeaderBytes) return -2;

    uint32_t moduleType = readLe32(blob + 0x00);
    uint32_t headerLenDw = readLe32(blob + 0x04);
    uint32_t moduleId = readLe32(blob + 0x0C);
    uint32_t vendor = readLe32(blob + 0x10);
    uint32_t dateBcd = readLe32(blob + 0x14);
    uint32_t sizeDw = readLe32(blob + 0x18);
    // Per Linux intel_uc_fw_abi.h (128-byte struct uc_css_header):
    // GuC: branch_client_version at 0x40, sw_version at 0x44. HuC: sw_version at 0x40.
    uint32_t swVer = readLe32(blob + (isHuC ? 0x40u : 0x44u));

    if (moduleType != kCssModuleTypeGuCHuC) return -3;
    if (vendor != kCssVendorIntel) return -4;
    if (expectedModuleId != 0 && moduleId != expectedModuleId) return -5;
    if (headerLenDw < kCssHeaderDwords || headerLenDw > (UINT32_MAX / 4u)) return -6;
    if (sizeDw <= headerLenDw || sizeDw > (UINT32_MAX / 4u)) return -7;

    uint64_t hdrBytes = (uint64_t)headerLenDw * 4ull;
    uint64_t totalBytes = (uint64_t)sizeDw * 4ull;
    if (totalBytes > (uint64_t)blobLen) return -8;

    out->header_bytes = (uint32_t)hdrBytes;
    out->total_bytes = (uint32_t)totalBytes;
    out->ucode_bytes = (uint32_t)(totalBytes - hdrBytes);
    out->major = (uint16_t)((swVer >> 16) & 0xFFu);
    out->minor = (uint16_t)((swVer >> 8) & 0xFFu);
    out->patch = (uint16_t)(swVer & 0xFFu);
    out->date_bcd = dateBcd;
    return 0;
}

}  // namespace xe::fw
