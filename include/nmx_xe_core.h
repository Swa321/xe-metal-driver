// nmx_xe_core.h — Kernel-safe (no STL/heap/exceptions) PPGTT VM interval map, timeline syncobj,
// and BO mmap-offset helpers shared identically by NMIntelXeDRM.kext and host unit tests.
// SPDX-License-Identifier: GPL-3.0-only OR MIT
#pragma once

#include <stdint.h>
#include <stddef.h>
#include "nmx_xe_uapi.h"
#include "nmx_xe_ring.h"

namespace xe::core {

static constexpr uint32_t kMaxVmMappings = 512u;
static constexpr uint64_t kMmapSlotStride = (1ull << 32);  // 4 GiB virtual window per BO slot (bo_size <= 2 GiB)

// Signed off_t-safe mmap token encoding (slot index in high bits, strictly non-negative on 64-bit off_t).
// Note: macOS XNU NMIntelXeDRM maps BOs via NMX_XE_IOC_BO_MAP/BO_UNMAP; these helpers are kept for libdrm shims.
static inline uint64_t encodeMmapOffset(uint32_t boSlotIdx) {
    if (boSlotIdx >= 0x7FFFFFFFu) return 0;  // prevents signed off_t overflow & uint32_t wrap
    return ((uint64_t)boSlotIdx + 1ull) * kMmapSlotStride;
}

static inline bool decodeMmapOffset(uint64_t rawOffset, uint32_t maxSlots, uint32_t *outSlot, uint64_t *outPageOffset) {
    if (rawOffset < kMmapSlotStride || rawOffset > (uint64_t)INT64_MAX) return false;
    if ((rawOffset & (NMX_XE_PAGE_SIZE - 1u)) != 0) return false;
    uint64_t bucket = rawOffset / kMmapSlotStride;
    if (bucket == 0 || bucket > (uint64_t)maxSlots) return false;
    uint64_t inner = rawOffset % kMmapSlotStride;
    if (inner >= NMX_XE_MAX_BO_SIZE) return false;
    if (outSlot) *outSlot = (uint32_t)(bucket - 1u);
    if (outPageOffset) *outPageOffset = inner;
    return true;
}

// --- Non-overlapping 48-bit PPGTT VM mapping table ---
struct VmMapping {
    bool     used;
    uint32_t vm_id;
    uint32_t bo_handle;
    uint64_t bo_offset;
    uint64_t gpu_va;
    uint64_t size_bytes;
};

static inline bool rangesOverlap(uint64_t aStart, uint64_t aSize, uint64_t bStart, uint64_t bSize) {
    // Callers guarantee non-zero, non-wrapping intervals (start + size <= PPGTT_LIMIT).
    return (aStart < bStart + bSize) && (bStart < aStart + aSize);
}

struct VmIntervalTable {
    VmMapping entries[kMaxVmMappings];

    void clear() {
        for (uint32_t i = 0; i < kMaxVmMappings; i++) entries[i] = {};
    }

    int mapRange(uint32_t vm_id, uint32_t bo_handle, uint64_t bo_size,
                 uint64_t bo_offset, uint64_t gpu_va, uint64_t size_bytes) {
        if (vm_id == 0 || bo_handle == 0) return -1;
        nmx_xe_vm_bind_entry e{};
        e.op = NMX_XE_VM_BIND_MAP;
        e.bo_handle = bo_handle;
        e.bo_offset = bo_offset;
        e.gpu_va = gpu_va;
        e.size_bytes = size_bytes;
        if (nmx_xe_validate_vm_bind_entry(&e) != 0) return -2;
        if (bo_offset > bo_size || size_bytes > bo_size - bo_offset) return -3;

        int freeIdx = -1;
        for (uint32_t i = 0; i < kMaxVmMappings; i++) {
            const VmMapping &m = entries[i];
            if (!m.used) {
                if (freeIdx < 0) freeIdx = (int)i;
                continue;
            }
            if (m.vm_id == vm_id && rangesOverlap(m.gpu_va, m.size_bytes, gpu_va, size_bytes)) {
                return -4;  // overlap
            }
        }
        if (freeIdx < 0) return -5;  // table full
        entries[freeIdx] = { true, vm_id, bo_handle, bo_offset, gpu_va, size_bytes };
        return 0;
    }

    // Exact unmap of a previously mapped range (partial split reserved for Phase 2b).
    int unmapExact(uint32_t vm_id, uint64_t gpu_va, uint64_t size_bytes) {
        if (vm_id == 0 || size_bytes == 0) return -1;
        for (uint32_t i = 0; i < kMaxVmMappings; i++) {
            VmMapping &m = entries[i];
            if (m.used && m.vm_id == vm_id && m.gpu_va == gpu_va && m.size_bytes == size_bytes) {
                m = {};
                return 0;
            }
        }
        return -2;
    }

    bool lookup(uint32_t vm_id, uint64_t gpu_va, uint64_t access_size,
                uint32_t *outBoHandle, uint64_t *outBoOffset) const {
        if (vm_id == 0 || access_size == 0 || gpu_va >= NMX_XE_PPGTT_LIMIT) return false;
        if (access_size > NMX_XE_PPGTT_LIMIT - gpu_va) return false;
        for (uint32_t i = 0; i < kMaxVmMappings; i++) {
            const VmMapping &m = entries[i];
            if (!m.used || m.vm_id != vm_id) continue;
            if (gpu_va >= m.gpu_va && (gpu_va - m.gpu_va) <= m.size_bytes &&
                access_size <= m.size_bytes - (gpu_va - m.gpu_va)) {
                if (outBoHandle) *outBoHandle = m.bo_handle;
                if (outBoOffset) *outBoOffset = m.bo_offset + (gpu_va - m.gpu_va);
                return true;
            }
        }
        return false;
    }

    bool hasMappingsForBO(uint32_t bo_handle) const {
        if (bo_handle == 0) return false;
        for (uint32_t i = 0; i < kMaxVmMappings; i++) {
            if (entries[i].used && entries[i].bo_handle == bo_handle) return true;
        }
        return false;
    }

    uint32_t removeAllForVM(uint32_t vm_id) {
        uint32_t removed = 0;
        for (uint32_t i = 0; i < kMaxVmMappings; i++) {
            if (entries[i].used && entries[i].vm_id == vm_id) {
                entries[i] = {};
                removed++;
            }
        }
        return removed;
    }

    uint32_t removeAllForBO(uint32_t bo_handle) {
        uint32_t removed = 0;
        for (uint32_t i = 0; i < kMaxVmMappings; i++) {
            if (entries[i].used && entries[i].bo_handle == bo_handle) {
                entries[i] = {};
                removed++;
            }
        }
        return removed;
    }
};

// --- Monotonic 64-bit timeline syncobj state ---
struct TimelineSyncState {
    uint64_t value = 0;

    void reset(bool initiallySignaled) { value = initiallySignaled ? 1ull : 0ull; }

    // Monotonic forward-only signal; rejects 0 or regressions.
    bool signal(uint64_t nextValue) {
        if (nextValue == 0 || nextValue <= value) return false;
        value = nextValue;
        return true;
    }

    bool isSignaled(uint64_t targetValue) const {
        return value >= targetValue;
    }
};

// Dry-run validation & Gen12 packet emission for NMX_XE_IOC_EXEC / NMX_XE_UC_SEL_EXEC.
// Caller supplies a heap/slot-owned RingBuffer (never allocate on small kernel stacks).
// Returns:
//   0  valid batches & dry-run Gen12 packets emitted (no MMIO writes/doorbells)
//  -1  bad arguments
//  -2  null, misaligned, or out-of-range batch GPU VA
//  -3  unmapped batch GPU VA in vmTable
//  -4  ring packet emission failed
template <uint32_t SizeDwords>
static inline int validateExecBatchesAndEmit(const VmIntervalTable &vmTable,
                                             uint32_t vm_id,
                                             const uint64_t *batchAddrs,
                                             uint32_t numBatches,
                                             xe::ring::RingBuffer<SizeDwords> *dryRing) {
    if (vm_id == 0 || !batchAddrs || numBatches == 0 || numBatches > NMX_XE_MAX_BATCHES || !dryRing) {
        return -1;
    }
    dryRing->reset();
    for (uint32_t i = 0; i < numBatches; i++) {
        uint64_t va = batchAddrs[i];
        if (va == 0 || (va & 3ull) != 0 || va >= NMX_XE_PPGTT_LIMIT) { dryRing->reset(); return -2; }
        if (!vmTable.lookup(vm_id, va, 4ull, nullptr, nullptr)) { dryRing->reset(); return -3; }
        // Synthetic 4-byte-aligned fence VA for offline packet encoding verification only.
        if (dryRing->emitExecPacket(va, 0x1000ull, i + 1u) != 0) { dryRing->reset(); return -4; }
    }
    return 0;
}

}  // namespace xe::core
