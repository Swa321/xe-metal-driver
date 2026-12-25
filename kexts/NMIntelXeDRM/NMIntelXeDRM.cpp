// NMIntelXeDRM.cpp — Hardened XNU DRM + per-client IOUserClient kext (v0.3.0) for Intel Tiger Lake (8086:9A49)
// Derived from NullMoth's NMDRM / NVRMLegacy pattern (GPL-3.0-only).
// Sits in its own IOMatchCategory (NMIntelXeDRM) so it NEVER competes with WhateverXe / AppleIntelTGLGraphics.
// Stage 4a (post-review hardened):
//   - NMIntelXeUserClient (IOUserClient, nmx_xe_uc.h) gives each connection its own BO/map/VM/queue/syncobj
//     state and IOLock, bounded by kMaxUserClients (64) reserved before allocation.
//   - Retained owning task (task_reference/task_deallocate), clientHasPrivilege(securityID, ...),
//     IOMemoryDescriptor::withAddressRange(..., fTask) for VM_BIND, and drained fInFlight on clientClose()/stop().
//   - Global 1536 MiB budget (gGlobalAllocBytes); per-connection 512 MiB cap; scanout contiguous cap 128 MiB.
//   - Per-slot uc_refs prevents slot reuse while any NMIntelXeUserClient remains attached.
//   - Keeps cdev (/dev/dri/cardN, /dev/dri/renderDN) for libdrm compatibility; cdevsw.d_mmap stays eno_mmap.
//   - EXEC / IOSURF_IMPORT / IOSURF_DIRTY validate strictly and return ENOTSUP / kIOReturnUnsupported until HW CS lands.
// SPDX-License-Identifier: GPL-3.0-only
#include <IOKit/IOLib.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODMACommand.h>
#include <IOKit/IOMapTypes.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/pci/IOPCIDevice.h>
#include <kern/clock.h>
#include <kern/kern_types.h>
#include <kern/task.h>
#include <libkern/version.h>
#include <mach/vm_param.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/ioccom.h>
#include <sys/kauth.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/time.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#include <mach/kmod.h>

#include "nmx_xe_uapi.h"
#include "nmx_xe_core.h"
#include "nmx_xe_iosurface.h"
#include "nmx_xe_tgl_regs.h"
#include "nmx_xe_elsp.h"
#include "nmx_xe_submit.h"
#include "nmx_xe_uc.h"

#define NMXE_LOG(fmt, ...) IOLog("NMIntelXeDRM: " fmt "\n", ##__VA_ARGS__)

// --- libdrm core ioctls (matches NMDRM) ---
struct nm_drm_version {
    int32_t version_major, version_minor, version_patchlevel;
    uint32_t pad0;
    uint64_t name_len, name;
    uint64_t date_len, date;
    uint64_t desc_len, desc;
};
struct nm_drm_unique { uint64_t unique_len, unique; };
struct nm_drm_get_cap { uint64_t capability, value; };
struct nm_drm_pciinfo {
    uint16_t domain; uint8_t bus, dev, func;
    uint16_t vendor_id, device_id, subvendor_id, subdevice_id; uint8_t revision_id;
};
#define NM_DRM_IOCTL_BASE        'd'
#define NM_DRM_IOCTL_VERSION     _IOWR(NM_DRM_IOCTL_BASE, 0x00, struct nm_drm_version)
#define NM_DRM_IOCTL_GET_UNIQUE  _IOWR(NM_DRM_IOCTL_BASE, 0x01, struct nm_drm_unique)
#define NM_DRM_IOCTL_GET_CAP     _IOWR(NM_DRM_IOCTL_BASE, 0x0c, struct nm_drm_get_cap)
#define NM_DRM_IOCTL_GET_PCIINFO _IOR(NM_DRM_IOCTL_BASE, 0x15, struct nm_drm_pciinfo)
#define NM_DRM_CAP_PRIME         0x5

static_assert(sizeof(nm_drm_version) == 64, "drm_version layout");
static_assert(sizeof(nm_drm_pciinfo) == 16, "drm_pciinfo layout");
static_assert(NMX_XE_MAX_BO_SIZE <= (vm_size_t)-1, "BO size fits vm_size_t");

// --- sysctl: debug.nmxaccel_primary (default 0; gate for ANV WindowServer primary mode) ---
static int gNmxPrimary = 0;
SYSCTL_INT(_debug, OID_AUTO, nmxaccel_primary, CTLFLAG_RD | CTLFLAG_LOCKED, &gNmxPrimary, 0,
           "1 when NMIntelXeDRM owns WindowServer primary scanout (0 until Stage 4b/4c complete)");
static bool gSysctlRegistered = false;

static constexpr int kMaxDevices = 4;
static constexpr int kRenderMinorBase = 128;
static constexpr int kMaxBOs = 256;
static constexpr int kMaxMaps = 128;
static constexpr int kMaxClientBOs = 128;
static constexpr int kMaxClientMaps = 128;
static constexpr uint32_t kMaxUserClients = 64;  // admission cap reserved before allocating ClientState
static constexpr int kMaxHandles = 64;
static constexpr int kReleaseBatch = 16;   // keeps XNU kernel stack frames small (< 512 B)
static constexpr uint64_t kMiB = 1024ull * 1024ull;
static constexpr uint64_t kGiB = 1024ull * kMiB;
static constexpr uint64_t kMinGlobalBudgetMiB = 512ull;
static constexpr uint64_t kMaxGlobalBudgetMiB = 4096ull;
static constexpr uint64_t kCloseDrainTimeoutNs = 10ull * 1000ull * 1000ull * 1000ull;  // 10 s cap

// Scaled from host RAM (max_mem) in nmxe_drm_start(); defaults are 8 GiB-safe.
static uint64_t gGlobalBudgetBytes = 1024ull * kMiB;     // 1024 MiB global (<= 10 GiB RAM)
static uint64_t gPerClientBudgetBytes = 384ull * kMiB;   // 384 MiB per-client (<= 10 GiB RAM)
static uint64_t gMaxScanoutBytes = 64ull * kMiB;         // 64 MiB contiguous wired scanout (<= 10 GiB RAM)

static void configureBudgetsFromHostRam() {
    uint64_t ram = max_mem;
    if (ram == 0 || ram <= 10ull * kGiB) {
        gGlobalBudgetBytes = 1024ull * kMiB;
        gPerClientBudgetBytes = 384ull * kMiB;
        gMaxScanoutBytes = 64ull * kMiB;
    } else if (ram <= 18ull * kGiB) {
        gGlobalBudgetBytes = 1536ull * kMiB;
        gPerClientBudgetBytes = 512ull * kMiB;
        gMaxScanoutBytes = 128ull * kMiB;
    } else {
        gGlobalBudgetBytes = 2048ull * kMiB;
        gPerClientBudgetBytes = 768ull * kMiB;
        gMaxScanoutBytes = 128ull * kMiB;
    }

    int64_t overrideMiB = 0;
    if (PE_parse_boot_argn("nmxebudget", &overrideMiB, sizeof(overrideMiB))) {
        int64_t clampedMiB = overrideMiB;
        if (clampedMiB < (int64_t)kMinGlobalBudgetMiB) clampedMiB = (int64_t)kMinGlobalBudgetMiB;
        if (clampedMiB > (int64_t)kMaxGlobalBudgetMiB) clampedMiB = (int64_t)kMaxGlobalBudgetMiB;
        gGlobalBudgetBytes = (uint64_t)clampedMiB * kMiB;
        if (gPerClientBudgetBytes > gGlobalBudgetBytes) {
            gPerClientBudgetBytes = gGlobalBudgetBytes;
        }
        if (gMaxScanoutBytes > gPerClientBudgetBytes) {
            gMaxScanoutBytes = gPerClientBudgetBytes;
        }
    }
}

static const char kDriverName[] = "nmx_xe";
static const char kDriverDate[] = "20261223";
static const char kDriverDesc[] = "Intel Xe-LP Tiger Lake XNU DRM + IOUserClient (v0.3.0)";

struct ClientId {
    uint32_t pid;
    int64_t  start_sec;
    int32_t  start_usec;
    bool sameAs(const ClientId &o) const {
        return pid == o.pid && start_sec == o.start_sec && start_usec == o.start_usec;
    }
};

static bool getCallerId(struct proc *p, ClientId *out) {
    if (!p || !out) return false;
    struct timeval tv{};
    if (proc_starttime(p, &tv) != 0) return false;
    out->pid = (uint32_t)proc_pid(p);
    out->start_sec = (int64_t)tv.tv_sec;
    out->start_usec = (int32_t)tv.tv_usec;
    return out->pid != 0;
}

struct BOEntry {
    bool used;
    bool reserved;
    uint32_t handle;
    uint32_t flags;
    uint32_t vm_id;
    ClientId owner;
    uint64_t gen;
    uint64_t size_bytes;
    IOBufferMemoryDescriptor *mem;
};

struct BOMapEntry {
    bool used;
    bool reserved;
    uint32_t bo_handle;
    ClientId owner;
    uint64_t bo_gen;
    uint64_t map_gen;
    uint64_t user_addr;
    IOMemoryMap *map;
};

struct HandleEntry {
    bool used;
    uint32_t id;
    uint32_t extra;
    uint32_t vm_id;
    uint32_t priority;
    ClientId owner;
    uint64_t gen;
};

struct DmaBlock {
    IOBufferMemoryDescriptor *buf;
    IODMACommand *cmd;
    uint64_t physAddr;
    uint8_t *va;
    size_t bytes;
};

struct SubmitHwState {
    IOLock *submitLock;
    IOMemoryMap *bar0Map;
    DmaBlock ppgttBlock;  // 4 x 4 KiB (16 KiB, 39-bit mask)
    DmaBlock lrcBlock;    // 2 x 4 KiB (8 KiB, 32-bit GGTT LRCA mask)
    DmaBlock ringBlock;   // 2 x 4 KiB (8 KiB: page 0 ring, page 1 fence page)
    xe::submit::SubmitContext ctx;
    xe::ring::RingBuffer<1024u> ring;
    uint32_t nextSeqno;
};

static void freeDmaPageBlock(DmaBlock *b) {
    if (!b) return;
    if (b->cmd) {
        b->cmd->clearMemoryDescriptor();
        b->cmd->release();
        b->cmd = nullptr;
    }
    if (b->buf) {
        b->buf->complete(kIODirectionInOut);
        b->buf->release();
        b->buf = nullptr;
    }
    b->physAddr = 0;
    b->va = nullptr;
    b->bytes = 0;
}

static bool allocDmaPageBlock(size_t bytes, uint8_t addrBits, uint64_t physMask, DmaBlock *out) {
    if (!out || bytes == 0 || (bytes & 0xFFFull) != 0) return false;
    *out = {};
    IOBufferMemoryDescriptor *buf = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task, kIODirectionInOut | kIOMemoryPhysicallyContiguous,
        (mach_vm_size_t)bytes, physMask);
    if (!buf) return false;
    if (buf->prepare(kIODirectionInOut) != kIOReturnSuccess) {
        buf->release();
        return false;
    }
    IODMACommand *cmd = IODMACommand::withSpecification(
        kIODMACommandOutputHost64, addrBits, 0, IODMACommand::kMapped,
        (UInt64)bytes, 4096u);
    if (!cmd) {
        buf->complete(kIODirectionInOut);
        buf->release();
        return false;
    }
    if (cmd->setMemoryDescriptor(buf) != kIOReturnSuccess) {
        cmd->release();
        buf->complete(kIODirectionInOut);
        buf->release();
        return false;
    }
    UInt64 offset = 0;
    IODMACommand::Segment64 seg{};
    UInt32 numSegs = 1;
    IOReturn gr = cmd->gen64IOVMSegments(&offset, &seg, &numSegs);
    if (gr != kIOReturnSuccess || numSegs != 1 || seg.fLength < bytes || (seg.fIOVMAddr & 0xFFFull) != 0) {
        cmd->clearMemoryDescriptor();
        cmd->release();
        buf->complete(kIODirectionInOut);
        buf->release();
        return false;
    }
    uint8_t *va = (uint8_t *)buf->getBytesNoCopy();
    if (!va) {
        cmd->clearMemoryDescriptor();
        cmd->release();
        buf->complete(kIODirectionInOut);
        buf->release();
        return false;
    }
    bzero(va, bytes);
    out->buf = buf;
    out->cmd = cmd;
    out->physAddr = (uint64_t)seg.fIOVMAddr;
    out->va = va;
    out->bytes = bytes;
    return true;
}

static void destroySubmitHwState(SubmitHwState *hw) {
    if (!hw) return;
    if (hw->bar0Map) {
        hw->bar0Map->release();
        hw->bar0Map = nullptr;
    }
    freeDmaPageBlock(&hw->ringBlock);
    freeDmaPageBlock(&hw->lrcBlock);
    freeDmaPageBlock(&hw->ppgttBlock);
    if (hw->submitLock) {
        IOLockFree(hw->submitLock);
        hw->submitLock = nullptr;
    }
    IOFree(hw, sizeof(*hw));
}

static SubmitHwState *createSubmitHwState(IOPCIDevice *pci) {
    if (!pci) return nullptr;
    uint16_t cmd = pci->configRead16(kIOPCIConfigCommand);
    if ((cmd & kIOPCICommandMemorySpace) == 0) {
        NMXE_LOG("submit init skipped: PCI memory space disabled (cmd=0x%04x)", (unsigned)cmd);
        return nullptr;
    }
    auto *hw = (SubmitHwState *)IOMallocZero(sizeof(SubmitHwState));
    if (!hw) return nullptr;
    hw->submitLock = IOLockAlloc();
    if (!hw->submitLock) {
        destroySubmitHwState(hw);
        return nullptr;
    }
    hw->bar0Map = pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress0, kIOMapInhibitCache);
    if (!hw->bar0Map || hw->bar0Map->getVirtualAddress() == 0 ||
        hw->bar0Map->getLength() < (IOByteCount)xe::tgl::kRegFuseStatus + sizeof(uint32_t)) {
        NMXE_LOG("submit init skipped: invalid BAR0 mapping");
        destroySubmitHwState(hw);
        return nullptr;
    }
    if (!allocDmaPageBlock(4u * 4096u, 39u, xe::tgl::kPteAddrMask, &hw->ppgttBlock) ||
        !allocDmaPageBlock(2u * 4096u, 32u, xe::elsp::kLrcDescAddrMask, &hw->lrcBlock) ||
        !allocDmaPageBlock(2u * 4096u, 32u, xe::elsp::kLrcDescAddrMask, &hw->ringBlock)) {
        NMXE_LOG("submit init skipped: DMA page block allocation failed");
        destroySubmitHwState(hw);
        return nullptr;
    }
    hw->ring.reset();
    if (!xe::lrc::buildRcs0LrcImage(hw->lrcBlock.va, hw->lrcBlock.bytes,
                                    hw->ringBlock.physAddr, 4096ull, 0u, 0u,
                                    hw->ppgttBlock.physAddr)) {
        NMXE_LOG("submit init skipped: buildRcs0LrcImage failed");
        destroySubmitHwState(hw);
        return nullptr;
    }
    hw->ctx.lrcaGgtt4K = hw->lrcBlock.physAddr;
    hw->ctx.ctxId11 = 1u;
    hw->ctx.swCounter6 = 0u;
    hw->ctx.csbReadPtr = xe::tgl::kCsbResetIndex;
    hw->nextSeqno = 1u;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return hw;
}

struct XnuBar0IO {
    IOVirtualAddress va;
    IOByteCount len;
    uint8_t *ringDmaVa;
    const uint32_t *ringSrc;
    uint32_t ringDwords;

    uint32_t read32(uint32_t off) const {
        if (!va || (IOByteCount)off + sizeof(uint32_t) > len) return UINT32_MAX;
        return *(const volatile uint32_t *)(va + (IOVirtualAddress)off);
    }
    void write32(uint32_t off, uint32_t val) const {
        if (!va || (IOByteCount)off + sizeof(uint32_t) > len) return;
        if (off == xe::elsp::kRegRcs0ExeclistCtrl && (val & xe::elsp::kElCtrlLoadBit)) {
            // Sync ring buffer dwords to wired DMA page & barrier before kicking ELSP.
            if (ringDmaVa && ringSrc && ringDwords > 0) {
                memcpy(ringDmaVa, ringSrc, (size_t)ringDwords * sizeof(uint32_t));
            }
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
        }
        *(volatile uint32_t *)(va + (IOVirtualAddress)off) = val;
    }
    uint64_t nowNs() const {
        uint64_t ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
        return ns;
    }
    void delay10us() const { IODelay(10); }
};

struct XeSlot {
    bool used;
    bool gone;
    nm_drm_pciinfo pci;
    char unique[32];
    void *cardNode;
    void *renderNode;
    uint64_t budget_bytes;
    uint64_t alloc_bytes;
    uint32_t next_bo_id;
    uint32_t next_vm_id;
    uint32_t next_queue_id;
    uint32_t next_sync_id;
    uint32_t open_refs;
    uint32_t uc_refs;      // active NMIntelXeUserClient connections attached to this slot
    uint32_t sync_waiters;
    uint8_t eu_count;
    bool eu_count_probed;
    uint32_t engine_mask;
    xe::elsp::GucBootState guc_state;
    bool huc_authenticated;
    bool submitEnabled;
    uint32_t inFlightSubmits;
    SubmitHwState *submitHw;
    BOEntry bos[kMaxBOs];
    BOMapEntry maps[kMaxMaps];
    HandleEntry vms[kMaxHandles];
    HandleEntry queues[kMaxHandles];
    HandleEntry syncobjs[kMaxHandles];
    xe::core::TimelineSyncState syncStates[kMaxHandles];
    xe::core::VmIntervalTable vmTable;
    xe::core::VmIntervalTable *stagedVm;
    xe::iosurf::BridgeTable *bridgeTable;
    xe::ring::RingBuffer<256u> dryRunRing;
};

static XeSlot gSlots[kMaxDevices];
static uint32_t gMinorOpen[2 * kMaxDevices];
static IOLock *gLock = nullptr;
static int gMajor = -1;
static volatile uint32_t gInFlight = 0;
static volatile uint32_t gUnloading = 0;
static uint32_t gActiveServices = 0;
static uint32_t gActiveUserClients = 0;
static uint64_t gGlobalAllocBytes = 0;
static uint64_t gNextGen = 1;

static int openIndex(int minor) { return minor >= kRenderMinorBase ? kMaxDevices + (minor - kRenderMinorBase) : minor; }
static int slotForMinor(int minor) {
    if (minor >= kRenderMinorBase) minor -= kRenderMinorBase;
    return (minor >= 0 && minor < kMaxDevices) ? minor : -1;
}

static bool enterCdevCall() {
    __atomic_fetch_add(&gInFlight, 1u, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&gUnloading, __ATOMIC_SEQ_CST) != 0 || !gLock) {
        __atomic_fetch_sub(&gInFlight, 1u, __ATOMIC_SEQ_CST);
        return false;
    }
    return true;
}

static void leaveCdevCall() {
    __atomic_fetch_sub(&gInFlight, 1u, __ATOMIC_SEQ_CST);
}

static uint64_t nextGenLocked() {
    uint64_t g = ++gNextGen;
    if (g == 0) g = ++gNextGen;
    return g;
}

static uint64_t nextGenGlobal() {
    return __atomic_add_fetch(&gNextGen, 1ull, __ATOMIC_SEQ_CST);
}

static bool reserveGlobalBytes(uint64_t bytes) {
    if (!gLock) return false;
    bool ok = false;
    IOLockLock(gLock);
    if (gGlobalAllocBytes <= gGlobalBudgetBytes && bytes <= gGlobalBudgetBytes - gGlobalAllocBytes) {
        gGlobalAllocBytes += bytes;
        ok = true;
    }
    IOLockUnlock(gLock);
    return ok;
}

static void releaseGlobalBytes(uint64_t bytes) {
    if (!gLock || bytes == 0) return;
    IOLockLock(gLock);
    if (gGlobalAllocBytes >= bytes) gGlobalAllocBytes -= bytes;
    else gGlobalAllocBytes = 0;
    IOLockUnlock(gLock);
}

static bool hasHandleId(const HandleEntry *arr, uint32_t id) {
    for (int i = 0; i < kMaxHandles; i++) if (arr[i].used && arr[i].id == id) return true;
    return false;
}

static bool hasBOHandle(const BOEntry *arr, int count, uint32_t h) {
    for (int i = 0; i < count; i++) if (arr[i].used && !arr[i].reserved && arr[i].handle == h) return true;
    return false;
}

static uint32_t allocUniqueBOIdLocked(uint32_t &counter, const BOEntry *arr, int count) {
    for (int attempt = 0; attempt < 1024; attempt++) {
        uint32_t id = ++counter;
        if (id != 0 && !hasBOHandle(arr, count, id)) return id;
    }
    return 0;
}

static uint32_t allocUniqueHandleIdLocked(uint32_t &counter, const HandleEntry *arr) {
    for (int attempt = 0; attempt < 1024; attempt++) {
        uint32_t id = ++counter;
        if (id != 0 && !hasHandleId(arr, id)) return id;
    }
    return 0;
}

static uint64_t allocBytesForClientLocked(const XeSlot &sl, const ClientId &cid) {
    uint64_t sum = 0;
    for (int i = 0; i < kMaxBOs; i++) {
        if (sl.bos[i].used && sl.bos[i].owner.sameAs(cid)) sum += sl.bos[i].size_bytes;
    }
    return sum;
}

static int findBOIndexIn(const BOEntry *arr, int count, uint32_t bo_handle) {
    if (bo_handle == 0) return -1;
    for (int i = 0; i < count; i++) {
        if (arr[i].used && !arr[i].reserved && arr[i].handle == bo_handle) return i;
    }
    return -1;
}

static int findHandleIndexLocked(const HandleEntry *arr, uint32_t id) {
    if (id == 0) return -1;
    for (int i = 0; i < kMaxHandles; i++) {
        if (arr[i].used && arr[i].id == id) return i;
    }
    return -1;
}

static bool vmReferencedByQueueLocked(const HandleEntry *queues, uint32_t vm_id) {
    for (int i = 0; i < kMaxHandles; i++) {
        if (queues[i].used && queues[i].vm_id == vm_id) return true;
    }
    return false;
}

static int validateExecSyncsLocked(const HandleEntry *syncobjs,
                                     const xe::core::TimelineSyncState *syncStates,
                                     const struct nmx_xe_sync *syncs,
                                     uint32_t numSyncs,
                                     bool checkOwner,
                                     const ClientId &caller) {
    for (uint32_t i = 0; i < numSyncs; i++) {
        const struct nmx_xe_sync &sy = syncs[i];
        if (nmx_xe_validate_sync(&sy) != 0) return EINVAL;
        int sidx = findHandleIndexLocked(syncobjs, sy.handle);
        if (sidx < 0) return ENOENT;
        if (checkOwner && !syncobjs[sidx].owner.sameAs(caller)) return EPERM;
        if ((sy.flags & NMX_XE_SYNC_FLAG_SIGNAL) && (sy.flags & NMX_XE_SYNC_FLAG_TIMELINE)) {
            if (sy.timeline_value == 0 || sy.timeline_value <= syncStates[sidx].value) {
                return EINVAL;
            }
        }
    }
    return 0;
}

static int validateIosurfImportLocked(const BOEntry *bos, int boCount,
                                      const struct nmx_xe_iosurface_import *req,
                                      bool checkOwner, const ClientId &caller) {
    uint64_t planeBytes = 0;
    if (xe::iosurf::computePlaneSizeBytes(req, &planeBytes) != 0) return EINVAL;
    if (req->bo_handle != 0) {
        int bidx = findBOIndexIn(bos, boCount, req->bo_handle);
        if (bidx < 0) return ENOENT;
        if (checkOwner && !bos[bidx].owner.sameAs(caller)) return EPERM;
        if (bos[bidx].size_bytes < planeBytes) return EINVAL;
    }
    return 0;
}

static int validateIosurfDirtyLocked(const HandleEntry *syncobjs,
                                     const struct nmx_xe_iosurface_dirty *req,
                                     bool checkOwner, const ClientId &caller) {
    if (nmx_xe_validate_iosurface_dirty(req) != 0) return EINVAL;
    if (req->syncobj_handle == 0) {
        return (req->timeline_value != 0) ? EINVAL : 0;
    }
    int sidx = findHandleIndexLocked(syncobjs, req->syncobj_handle);
    if (sidx < 0) return ENOENT;
    if (checkOwner && !syncobjs[sidx].owner.sameAs(caller)) return EPERM;
    return 0;
}

static bool hasLiveReservationLocked(const XeSlot &sl) {
    if (sl.sync_waiters > 0 || sl.uc_refs > 0 || sl.inFlightSubmits > 0 || sl.submitHw != nullptr) {
        return true;
    }
    for (int i = 0; i < kMaxBOs; i++) if (sl.bos[i].used) return true;
    for (int i = 0; i < kMaxMaps; i++) if (sl.maps[i].used) return true;
    return false;
}

static void releaseBatch(IOMemoryMap **maps, int mapCount, IOBufferMemoryDescriptor **bos, int boCount) {
    for (int i = 0; i < mapCount; i++) {
        if (maps[i]) maps[i]->release();  // kIOMapUnique: sole ref drop unmaps safely
    }
    for (int i = 0; i < boCount; i++) {
        if (bos[i]) bos[i]->release();
    }
}

static int detachMapsBatchIn(BOMapEntry *arr, int mapMax, uint32_t bo_handle, uint64_t bo_gen,
                             IOMemoryMap **outMaps, int maxOut) {
    int count = 0;
    for (int i = 0; i < mapMax && count < maxOut; i++) {
        BOMapEntry &m = arr[i];
        if (!m.used || m.reserved) continue;
        if (bo_handle != 0 && (m.bo_handle != bo_handle || m.bo_gen != bo_gen)) continue;
        if (m.map) outMaps[count++] = m.map;
        m = {};
    }
    return count;
}

static void wakeAllSyncobjsLocked(IOLock *lock, HandleEntry *syncobjs) {
    for (int i = 0; i < kMaxHandles; i++) {
        if (syncobjs[i].used) IOLockWakeup(lock, &syncobjs[i], false);
    }
}

static void fillDeviceInfo(const nm_drm_pciinfo &pci, uint8_t euCount, uint32_t engineMask,
                           struct nmx_xe_device_info *info) {
    bzero(info, sizeof(*info));
    info->abi_major = NMX_XE_ABI_MAJOR;
    info->abi_minor = NMX_XE_ABI_MINOR;
    info->vendor_id = pci.vendor_id;
    info->device_id = pci.device_id;
    info->subvendor_id = pci.subvendor_id;
    info->subdevice_id = pci.subdevice_id;
    info->revision_id = pci.revision_id;
    info->display_ver = 12;
    info->gt_type = 2;
    info->eu_count = euCount;
    info->flags = 0;
    info->total_stolen_bytes = 60ull * 1024ull * 1024ull;
    info->usable_sysmem_bytes = gGlobalBudgetBytes;
    info->ppgtt_size_bytes = NMX_XE_PPGTT_LIMIT;
    info->engine_mask = engineMask;
    info->max_display_heads = 3;
    info->min_freq_mhz = 100;
    info->max_freq_mhz = 1300;
    info->timestamp_freq_hz = 19200000ull;
}

static IOOptionBits cacheModeForBO(uint32_t boFlags) {
    if (boFlags & NMX_XE_BO_FLAG_WC) return kIOMapWriteCombineCache;
    if (boFlags & NMX_XE_BO_FLAG_CACHED) return kIOMapCopybackCache;
    return kIOMapDefaultCache;
}

static IOOptionBits mapOptionsForBO(uint32_t boFlags, uint32_t mapFlags) {
    IOOptionBits opts = kIOMapAnywhere | kIOMapUnique | cacheModeForBO(boFlags);
    if (mapFlags & 1u) opts |= kIOMapReadOnly;
    return opts;
}

static IOReturn errnoToIORet(int err) {
    switch (err) {
        case 0:       return kIOReturnSuccess;
        case EINVAL:  return kIOReturnBadArgument;
        case ENOMEM:  return kIOReturnNoMemory;
        case ENOSPC:  return kIOReturnNoSpace;
        case ENOENT:  return kIOReturnNotFound;
        case EPERM:   return kIOReturnNotPermitted;
        case EBUSY:   return kIOReturnBusy;
        case EINTR:   return kIOReturnAborted;
        case ENOTSUP: return kIOReturnUnsupported;
        case ENXIO:   return kIOReturnNotAttached;
        default:      return kIOReturnError;
    }
}

static void drainSlotLockedAndUnlock(int s, bool finalizeSlot) {
    for (;;) {
        IOMemoryMap *maps[kReleaseBatch];
        int mc = detachMapsBatchIn(gSlots[s].maps, kMaxMaps, 0, 0, maps, kReleaseBatch);
        if (mc == 0) break;
        IOLockUnlock(gLock);
        releaseBatch(maps, mc, nullptr, 0);
        IOLockLock(gLock);
    }
    uint64_t freedBytes = 0;
    for (;;) {
        IOBufferMemoryDescriptor *bos[kReleaseBatch];
        int bc = 0;
        for (int i = 0; i < kMaxBOs && bc < kReleaseBatch; i++) {
            BOEntry &e = gSlots[s].bos[i];
            if (e.used && !e.reserved) {
                freedBytes += e.size_bytes;
                if (e.mem) bos[bc++] = e.mem;
                e = {};
            }
        }
        if (bc == 0) break;
        IOLockUnlock(gLock);
        releaseBatch(nullptr, 0, bos, bc);
        IOLockLock(gLock);
    }
    if (gGlobalAllocBytes >= freedBytes) gGlobalAllocBytes -= freedBytes;
    else gGlobalAllocBytes = 0;

    XeSlot &sl = gSlots[s];
    uint64_t remaining = 0;
    for (int i = 0; i < kMaxBOs; i++) if (sl.bos[i].used) remaining += sl.bos[i].size_bytes;
    sl.alloc_bytes = remaining;
    sl.vmTable.clear();
    if (sl.bridgeTable) sl.bridgeTable->clear();
    wakeAllSyncobjsLocked(gLock, sl.syncobjs);
    for (int i = 0; i < kMaxHandles; i++) {
        sl.vms[i] = {};
        sl.queues[i] = {};
        sl.syncobjs[i] = {};
        sl.syncStates[i].reset(false);
    }
    xe::core::VmIntervalTable *stagedToFree = nullptr;
    xe::iosurf::BridgeTable *bridgeToFree = nullptr;
    if (finalizeSlot && sl.gone && !hasLiveReservationLocked(sl)) {
        stagedToFree = sl.stagedVm;
        sl.stagedVm = nullptr;
        bridgeToFree = sl.bridgeTable;
        sl.bridgeTable = nullptr;
        sl.used = false;
    }
    IOLockUnlock(gLock);
    if (stagedToFree) IOFree(stagedToFree, sizeof(*stagedToFree));
    if (bridgeToFree) IOFree(bridgeToFree, sizeof(*bridgeToFree));
}

static int executeDryOrHwSubmit(int s, uint64_t batchGpuVa) {
    if (s < 0 || s >= kMaxDevices || !gLock) return ENOTSUP;
    IOLockLock(gLock);
    if (!gSlots[s].used || gSlots[s].gone || !gSlots[s].submitEnabled || !gSlots[s].submitHw) {
        IOLockUnlock(gLock);
        return ENOTSUP;
    }
    gSlots[s].inFlightSubmits++;
    SubmitHwState *hw = gSlots[s].submitHw;
    IOLockUnlock(gLock);

    IOLockLock(hw->submitLock);
    uint32_t seqno = hw->nextSeqno++;
    if (seqno == 0) seqno = hw->nextSeqno++;
    uint64_t fencePhys = hw->ringBlock.physAddr + 4096ull;
    XnuBar0IO io{
        hw->bar0Map->getVirtualAddress(),
        hw->bar0Map->getLength(),
        hw->ringBlock.va,
        hw->ring.dwords,
        1024u
    };
    xe::submit::SubmitStatus st = xe::submit::submitAndWait(
        io, &hw->ctx, &hw->ring, hw->lrcBlock.va, hw->lrcBlock.bytes,
        batchGpuVa, fencePhys, seqno, nullptr);
    IOLockUnlock(hw->submitLock);

    SubmitHwState *deferredHw = nullptr;
    xe::core::VmIntervalTable *stagedToFree = nullptr;
    xe::iosurf::BridgeTable *bridgeToFree = nullptr;
    IOLockLock(gLock);
    if (gSlots[s].inFlightSubmits > 0) gSlots[s].inFlightSubmits--;
    if (gSlots[s].inFlightSubmits == 0 && !gSlots[s].submitEnabled) {
        IOLockWakeup(gLock, &gSlots[s].inFlightSubmits, false);
    }
    if (gSlots[s].gone && gSlots[s].inFlightSubmits == 0 && gSlots[s].submitHw != nullptr) {
        deferredHw = gSlots[s].submitHw;
        gSlots[s].submitHw = nullptr;
        if (gSlots[s].open_refs == 0 && !hasLiveReservationLocked(gSlots[s])) {
            stagedToFree = gSlots[s].stagedVm;
            gSlots[s].stagedVm = nullptr;
            bridgeToFree = gSlots[s].bridgeTable;
            gSlots[s].bridgeTable = nullptr;
            gSlots[s].used = false;
        }
    }
    IOLockUnlock(gLock);
    if (deferredHw) destroySubmitHwState(deferredHw);
    if (stagedToFree) IOFree(stagedToFree, sizeof(*stagedToFree));
    if (bridgeToFree) IOFree(bridgeToFree, sizeof(*bridgeToFree));

    switch (st) {
        case xe::submit::SubmitStatus::Ok:         return 0;
        case xe::submit::SubmitStatus::CsbTimeout: return ETIMEDOUT;
        case xe::submit::SubmitStatus::CsbMismatch:return EIO;
        case xe::submit::SubmitStatus::RingFull:   return ENOSPC;
        default:                                   return EINVAL;
    }
}

static uint32_t countOpenMinorsLocked(int s) {
    return gMinorOpen[s] + gMinorOpen[kMaxDevices + s];
}

static int nmx_open(dev_t dev, int flags, int devtype, struct proc *p) {
    const int m = minor((__uint32_t)dev);
    int s = slotForMinor(m);
    if (s < 0 || !enterCdevCall()) return ENXIO;
    IOLockLock(gLock);
    int err = (gSlots[s].used && !gSlots[s].gone) ? 0 : ENXIO;
    if (!err) {
        gMinorOpen[openIndex(m)]++;
        gSlots[s].open_refs = countOpenMinorsLocked(s);
    }
    IOLockUnlock(gLock);
    leaveCdevCall();
    return err;
}

static int nmx_close(dev_t dev, int flags, int devtype, struct proc *p) {
    const int m = minor((__uint32_t)dev);
    int s = slotForMinor(m);
    if (s < 0 || !enterCdevCall()) return 0;
    IOLockLock(gLock);
    int oi = openIndex(m);
    if (gMinorOpen[oi] > 0) gMinorOpen[oi]--;
    gSlots[s].open_refs = countOpenMinorsLocked(s);
    if (gSlots[s].open_refs == 0) drainSlotLockedAndUnlock(s, true);
    else IOLockUnlock(gLock);
    leaveCdevCall();
    return 0;
}

static int copyString(const char *s, uint64_t *len, uint64_t uaddr) {
    size_t n = strlen(s);
    int err = 0;
    if (uaddr && *len) err = copyout(s, (user_addr_t)uaddr, (size_t)(*len < n ? *len : n));
    if (!err) *len = n;
    return err;
}

static int nmx_ioctl_inner(int s, u_long cmd, caddr_t data, struct proc *p) {
    ClientId caller{};
    if (!getCallerId(p, &caller)) return ESRCH;

    IOLockLock(gLock);
    bool live = gSlots[s].used && !gSlots[s].gone;
    nm_drm_pciinfo pci = gSlots[s].pci;
    uint8_t euCount = gSlots[s].eu_count;
    uint32_t engineMask = gSlots[s].engine_mask;
    char unique[32];
    memcpy(unique, gSlots[s].unique, sizeof(unique));
    IOLockUnlock(gLock);
    if (!live) return ENXIO;

    switch (cmd) {
    case NM_DRM_IOCTL_VERSION: {
        auto *v = (nm_drm_version *)data;
        v->version_major = (int32_t)NMX_XE_ABI_MAJOR;
        v->version_minor = (int32_t)NMX_XE_ABI_MINOR;
        v->version_patchlevel = 0;
        int err = copyString(kDriverName, &v->name_len, v->name);
        if (!err) err = copyString(kDriverDate, &v->date_len, v->date);
        if (!err) err = copyString(kDriverDesc, &v->desc_len, v->desc);
        return err;
    }
    case NM_DRM_IOCTL_GET_UNIQUE: {
        auto *u = (nm_drm_unique *)data;
        return copyString(unique, &u->unique_len, u->unique);
    }
    case NM_DRM_IOCTL_GET_CAP: {
        auto *c = (nm_drm_get_cap *)data;
        if (c->capability == NM_DRM_CAP_PRIME) { c->value = 0; return 0; }
        return EINVAL;
    }
    case NM_DRM_IOCTL_GET_PCIINFO:
        *(nm_drm_pciinfo *)data = pci;
        return 0;

    case NMX_XE_IOC_DEVICE_INFO: {
        fillDeviceInfo(pci, euCount, engineMask, (struct nmx_xe_device_info *)data);
        return 0;
    }

    case NMX_XE_IOC_BO_CREATE: {
        auto *req = (struct nmx_xe_bo_create *)data;
        if (nmx_xe_validate_bo_create(req) != 0) return EINVAL;
        if ((req->flags & NMX_XE_BO_FLAG_SCANOUT) && !kauth_cred_issuser(kauth_cred_get())) return EPERM;
        const uint64_t reqSize = req->size_bytes;

        IOOptionBits opts = kIODirectionInOut | kIOMemoryPageable | cacheModeForBO(req->flags);
        if (req->flags & NMX_XE_BO_FLAG_SCANOUT) {
            opts = kIODirectionInOut | kIOMemoryPhysicallyContiguous | cacheModeForBO(req->flags);
        }

        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        if (req->vm_id != 0) {
            int vmIdx = findHandleIndexLocked(gSlots[s].vms, req->vm_id);
            if (vmIdx < 0) { IOLockUnlock(gLock); return ENOENT; }
            if (!gSlots[s].vms[vmIdx].owner.sameAs(caller)) { IOLockUnlock(gLock); return EPERM; }
        }
        bool overGlobal = (gGlobalAllocBytes >= gGlobalBudgetBytes) ||
                          (reqSize > gGlobalBudgetBytes - gGlobalAllocBytes);
        uint64_t clientUsed = allocBytesForClientLocked(gSlots[s], caller);
        bool overClient = (clientUsed >= gPerClientBudgetBytes) || (reqSize > gPerClientBudgetBytes - clientUsed);
        int idx = -1;
        for (int i = 0; i < kMaxBOs; i++) if (!gSlots[s].bos[i].used) { idx = i; break; }
        uint64_t myGen = 0;
        if (idx >= 0 && !overGlobal && !overClient) {
            myGen = nextGenLocked();
            gSlots[s].bos[idx] = { true, true, 0, req->flags, req->vm_id, caller, myGen, reqSize, nullptr };
            gSlots[s].alloc_bytes += reqSize;
            gGlobalAllocBytes += reqSize;
        }
        IOLockUnlock(gLock);
        if (idx < 0 || overGlobal || overClient) return ENOMEM;

        IOBufferMemoryDescriptor *mem = IOBufferMemoryDescriptor::withOptions(
            opts, (vm_size_t)reqSize, (vm_size_t)NMX_XE_PAGE_SIZE);
        bool keepMem = false;
        int retErr = 0;
        xe::core::VmIntervalTable *stagedToFree = nullptr;
        xe::iosurf::BridgeTable *bridgeToFree = nullptr;
        IOLockLock(gLock);
        BOEntry &e = gSlots[s].bos[idx];
        bool ownsSlot = e.used && e.reserved && e.gen == myGen;
        if (!mem || !ownsSlot || gSlots[s].gone || gSlots[s].open_refs == 0) {
            if (ownsSlot) {
                gSlots[s].alloc_bytes = (gSlots[s].alloc_bytes >= reqSize) ? (gSlots[s].alloc_bytes - reqSize) : 0;
                gGlobalAllocBytes = (gGlobalAllocBytes >= reqSize) ? (gGlobalAllocBytes - reqSize) : 0;
                e = {};
            }
            if (gSlots[s].gone && gSlots[s].open_refs == 0 && !hasLiveReservationLocked(gSlots[s])) {
                stagedToFree = gSlots[s].stagedVm;
                gSlots[s].stagedVm = nullptr;
                bridgeToFree = gSlots[s].bridgeTable;
                gSlots[s].bridgeTable = nullptr;
                gSlots[s].used = false;
            }
            retErr = !mem ? ENOMEM : ENXIO;
        } else {
            uint32_t h = allocUniqueBOIdLocked(gSlots[s].next_bo_id, gSlots[s].bos, kMaxBOs);
            if (h == 0) {
                gSlots[s].alloc_bytes = (gSlots[s].alloc_bytes >= reqSize) ? (gSlots[s].alloc_bytes - reqSize) : 0;
                gGlobalAllocBytes = (gGlobalAllocBytes >= reqSize) ? (gGlobalAllocBytes - reqSize) : 0;
                e = {};
                retErr = ENOSPC;
            } else {
                e.reserved = false; e.handle = h; e.mem = mem;
                req->handle = h; req->mmap_offset = 0;
                keepMem = true;
            }
        }
        IOLockUnlock(gLock);
        if (mem && !keepMem) mem->release();
        if (stagedToFree) IOFree(stagedToFree, sizeof(*stagedToFree));
        if (bridgeToFree) IOFree(bridgeToFree, sizeof(*bridgeToFree));
        return retErr;
    }

    case NMX_XE_IOC_BO_MAP: {
        auto *req = (struct nmx_xe_bo_map *)data;
        if (nmx_xe_validate_bo_map(req) != 0) return EINVAL;
        IOBufferMemoryDescriptor *mem = nullptr;
        uint64_t boGen = 0, mapGen = 0, mapLen = 0;
        uint32_t boFlags = 0;
        int mapIdx = -1, err = 0;
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        int boIdx = findBOIndexIn(gSlots[s].bos, kMaxBOs, req->handle);
        if (boIdx < 0) { IOLockUnlock(gLock); return ENOENT; }
        BOEntry &bo = gSlots[s].bos[boIdx];
        if (!bo.owner.sameAs(caller)) { IOLockUnlock(gLock); return EPERM; }
        if (!bo.mem || req->offset >= bo.size_bytes || req->length > bo.size_bytes - req->offset) {
            IOLockUnlock(gLock); return EINVAL;
        }
        for (int i = 0; i < kMaxMaps; i++) if (!gSlots[s].maps[i].used) { mapIdx = i; break; }
        if (mapIdx < 0) { IOLockUnlock(gLock); return ENOMEM; }
        boGen = bo.gen; boFlags = bo.flags;
        mapLen = req->length ? req->length : (bo.size_bytes - req->offset);
        mem = bo.mem; mem->retain();
        mapGen = nextGenLocked();
        gSlots[s].maps[mapIdx] = { true, true, req->handle, caller, boGen, mapGen, 0, nullptr };
        IOLockUnlock(gLock);

        IOMemoryMap *umap = mem->createMappingInTask(
            current_task(), 0, mapOptionsForBO(boFlags, req->flags),
            (IOByteCount)req->offset, (IOByteCount)mapLen);
        bool keepMap = false;
        xe::core::VmIntervalTable *stagedToFree = nullptr;
        xe::iosurf::BridgeTable *bridgeToFree = nullptr;
        IOLockLock(gLock);
        BOMapEntry &m = gSlots[s].maps[mapIdx];
        bool ownsMapSlot = m.used && m.reserved && m.map_gen == mapGen;
        int liveBoIdx = findBOIndexIn(gSlots[s].bos, kMaxBOs, req->handle);
        bool boStillAlive = (liveBoIdx >= 0 && gSlots[s].bos[liveBoIdx].gen == boGen &&
                             gSlots[s].bos[liveBoIdx].owner.sameAs(caller));
        if (!umap || !ownsMapSlot || !boStillAlive || gSlots[s].gone || gSlots[s].open_refs == 0) {
            if (ownsMapSlot) m = {};
            if (gSlots[s].gone && gSlots[s].open_refs == 0 && !hasLiveReservationLocked(gSlots[s])) {
                stagedToFree = gSlots[s].stagedVm; gSlots[s].stagedVm = nullptr;
                bridgeToFree = gSlots[s].bridgeTable; gSlots[s].bridgeTable = nullptr;
                gSlots[s].used = false;
            }
            err = !umap ? ENOMEM : (gSlots[s].gone ? ENXIO : ENOENT);
        } else {
            m.reserved = false; m.user_addr = (uint64_t)umap->getAddress(); m.map = umap;
            req->user_addr = m.user_addr; keepMap = true;
        }
        IOLockUnlock(gLock);
        if (umap && !keepMap) umap->release();
        mem->release();
        if (stagedToFree) IOFree(stagedToFree, sizeof(*stagedToFree));
        if (bridgeToFree) IOFree(bridgeToFree, sizeof(*bridgeToFree));
        return err;
    }

    case NMX_XE_IOC_BO_UNMAP: {
        auto *req = (struct nmx_xe_bo_unmap *)data;
        if (nmx_xe_validate_bo_unmap(req) != 0) return EINVAL;
        IOMemoryMap *toRelease = nullptr;
        int err = ENOENT;
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        for (int i = 0; i < kMaxMaps; i++) {
            BOMapEntry &m = gSlots[s].maps[i];
            if (m.used && !m.reserved && m.bo_handle == req->handle && m.user_addr == req->user_addr) {
                if (!m.owner.sameAs(caller)) { err = EPERM; break; }
                toRelease = m.map; m = {}; err = 0; break;
            }
        }
        IOLockUnlock(gLock);
        if (toRelease) toRelease->release();
        return err;
    }

    case NMX_XE_IOC_BO_DESTROY: {
        auto *req = (struct nmx_xe_bo_destroy *)data;
        if (req->handle == 0 || req->reserved != 0) return EINVAL;
        IOBufferMemoryDescriptor *boToRelease = nullptr;
        uint64_t boGen = 0;
        int err = ENOENT;
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        int idx = findBOIndexIn(gSlots[s].bos, kMaxBOs, req->handle);
        if (idx >= 0) {
            BOEntry &e = gSlots[s].bos[idx];
            if (!e.owner.sameAs(caller)) err = EPERM;
            else {
                boGen = e.gen;
                gSlots[s].vmTable.removeAllForBO(e.handle);
                boToRelease = e.mem;
                uint64_t sz = e.size_bytes;
                gSlots[s].alloc_bytes = (gSlots[s].alloc_bytes >= sz) ? (gSlots[s].alloc_bytes - sz) : 0;
                gGlobalAllocBytes = (gGlobalAllocBytes >= sz) ? (gGlobalAllocBytes - sz) : 0;
                e = {};
                err = 0;
                for (;;) {
                    IOMemoryMap *maps[kReleaseBatch];
                    int mc = detachMapsBatchIn(gSlots[s].maps, kMaxMaps, req->handle, boGen, maps, kReleaseBatch);
                    if (mc == 0) break;
                    IOLockUnlock(gLock);
                    releaseBatch(maps, mc, nullptr, 0);
                    IOLockLock(gLock);
                }
            }
        }
        IOLockUnlock(gLock);
        if (boToRelease) boToRelease->release();
        return err;
    }

    case NMX_XE_IOC_VM_CREATE: {
        auto *req = (struct nmx_xe_vm_create *)data;
        if (req->flags & ~1u) return EINVAL;
        int err = ENOMEM;
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        for (int i = 0; i < kMaxHandles; i++) {
            if (!gSlots[s].vms[i].used) {
                uint32_t id = allocUniqueHandleIdLocked(gSlots[s].next_vm_id, gSlots[s].vms);
                if (id != 0) {
                    gSlots[s].vms[i] = { true, id, req->flags, 0, 0, caller, nextGenLocked() };
                    req->vm_id = id; err = 0;
                }
                break;
            }
        }
        IOLockUnlock(gLock);
        return err;
    }

    case NMX_XE_IOC_VM_DESTROY: {
        auto *req = (struct nmx_xe_vm_destroy *)data;
        if (req->vm_id == 0 || req->reserved != 0) return EINVAL;
        int err = ENOENT;
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        int idx = findHandleIndexLocked(gSlots[s].vms, req->vm_id);
        if (idx >= 0) {
            if (!gSlots[s].vms[idx].owner.sameAs(caller)) err = EPERM;
            else if (vmReferencedByQueueLocked(gSlots[s].queues, req->vm_id)) err = EBUSY;
            else { gSlots[s].vmTable.removeAllForVM(req->vm_id); gSlots[s].vms[idx] = {}; err = 0; }
        }
        IOLockUnlock(gLock);
        return err;
    }

    case NMX_XE_IOC_VM_BIND: {
        auto *req = (struct nmx_xe_vm_bind *)data;
        if (nmx_xe_validate_vm_bind(req) != 0) return EINVAL;
        const size_t entryBytes = (size_t)req->num_entries * sizeof(struct nmx_xe_vm_bind_entry);
        auto *entries = (struct nmx_xe_vm_bind_entry *)IOMalloc(entryBytes);
        if (!entries) return ENOMEM;
        int err = copyin((user_addr_t)req->entries_ptr, entries, entryBytes);
        if (err != 0) { IOFree(entries, entryBytes); return err; }
        for (uint32_t i = 0; i < req->num_entries; i++) {
            if (nmx_xe_validate_vm_bind_entry(&entries[i]) != 0) { IOFree(entries, entryBytes); return EINVAL; }
        }
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) err = ENXIO;
        else if (!gSlots[s].stagedVm) err = ENOMEM;
        else {
            int vmIdx = findHandleIndexLocked(gSlots[s].vms, req->vm_id);
            if (vmIdx < 0) err = ENOENT;
            else if (!gSlots[s].vms[vmIdx].owner.sameAs(caller)) err = EPERM;
        }
        if (err == 0) {
            xe::core::VmIntervalTable *staged = gSlots[s].stagedVm;
            memcpy(staged, &gSlots[s].vmTable, sizeof(*staged));
            for (uint32_t i = 0; i < req->num_entries; i++) {
                const struct nmx_xe_vm_bind_entry &e = entries[i];
                if (e.op == NMX_XE_VM_BIND_MAP) {
                    int boIdx = findBOIndexIn(gSlots[s].bos, kMaxBOs, e.bo_handle);
                    if (boIdx < 0) { err = ENOENT; break; }
                    BOEntry &bo = gSlots[s].bos[boIdx];
                    if (!bo.owner.sameAs(caller)) { err = EPERM; break; }
                    if (bo.vm_id != 0 && bo.vm_id != req->vm_id) { err = EINVAL; break; }
                    int rc = staged->mapRange(req->vm_id, e.bo_handle, bo.size_bytes, e.bo_offset, e.gpu_va, e.size_bytes);
                    if (rc != 0) { err = (rc == -5) ? ENOMEM : EINVAL; break; }
                } else if (e.op == NMX_XE_VM_BIND_UNMAP) {
                    if (staged->unmapExact(req->vm_id, e.gpu_va, e.size_bytes) != 0) { err = ENOENT; break; }
                } else if (e.op == NMX_XE_VM_BIND_PREFETCH) {
                    int boIdx = findBOIndexIn(gSlots[s].bos, kMaxBOs, e.bo_handle);
                    if (boIdx < 0) { err = ENOENT; break; }
                    BOEntry &bo = gSlots[s].bos[boIdx];
                    if (!bo.owner.sameAs(caller)) { err = EPERM; break; }
                    if (bo.vm_id != 0 && bo.vm_id != req->vm_id) { err = EINVAL; break; }
                    if (e.bo_offset > bo.size_bytes || e.size_bytes > bo.size_bytes - e.bo_offset) { err = EINVAL; break; }
                }
            }
            int syncIdx = -1;
            if (err == 0 && req->sync_out_handle != 0) {
                syncIdx = findHandleIndexLocked(gSlots[s].syncobjs, req->sync_out_handle);
                if (syncIdx < 0) err = ENOENT;
                else if (!gSlots[s].syncobjs[syncIdx].owner.sameAs(caller)) err = EPERM;
                else if (!gSlots[s].syncStates[syncIdx].signal(req->sync_out_value)) err = EINVAL;
            }
            if (err == 0) {
                memcpy(&gSlots[s].vmTable, staged, sizeof(*staged));
                if (syncIdx >= 0) IOLockWakeup(gLock, &gSlots[s].syncobjs[syncIdx], false);
            }
        }
        IOLockUnlock(gLock);
        IOFree(entries, entryBytes);
        return err;
    }

    case NMX_XE_IOC_QUEUE_CREATE: {
        auto *req = (struct nmx_xe_exec_queue_create *)data;
        if (nmx_xe_validate_exec_queue_create(req) != 0) return EINVAL;
        if (req->priority == NMX_XE_PRIO_REALTIME && !kauth_cred_issuser(kauth_cred_get())) return EPERM;
        int err = ENOMEM;
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        int vmIdx = findHandleIndexLocked(gSlots[s].vms, req->vm_id);
        if (vmIdx < 0) { IOLockUnlock(gLock); return ENOENT; }
        if (!gSlots[s].vms[vmIdx].owner.sameAs(caller)) { IOLockUnlock(gLock); return EPERM; }
        for (int i = 0; i < kMaxHandles; i++) {
            if (!gSlots[s].queues[i].used) {
                uint32_t id = allocUniqueHandleIdLocked(gSlots[s].next_queue_id, gSlots[s].queues);
                if (id != 0) {
                    gSlots[s].queues[i] = { true, id, req->engine_class, req->vm_id, req->priority, caller, nextGenLocked() };
                    req->queue_id = id; err = 0;
                }
                break;
            }
        }
        IOLockUnlock(gLock);
        return err;
    }

    case NMX_XE_IOC_QUEUE_DESTROY: {
        auto *req = (struct nmx_xe_queue_destroy *)data;
        if (req->queue_id == 0 || req->reserved != 0) return EINVAL;
        int err = ENOENT;
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        int idx = findHandleIndexLocked(gSlots[s].queues, req->queue_id);
        if (idx >= 0) {
            if (!gSlots[s].queues[idx].owner.sameAs(caller)) err = EPERM;
            else { gSlots[s].queues[idx] = {}; err = 0; }
        }
        IOLockUnlock(gLock);
        return err;
    }

    case NMX_XE_IOC_SYNCOBJ_CREATE: {
        auto *req = (struct nmx_xe_syncobj_create *)data;
        if (req->flags & ~1u) return EINVAL;
        int err = ENOMEM;
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        for (int i = 0; i < kMaxHandles; i++) {
            if (!gSlots[s].syncobjs[i].used) {
                uint32_t id = allocUniqueHandleIdLocked(gSlots[s].next_sync_id, gSlots[s].syncobjs);
                if (id != 0) {
                    gSlots[s].syncobjs[i] = { true, id, req->flags, 0, 0, caller, nextGenLocked() };
                    gSlots[s].syncStates[i].reset((req->flags & 1u) != 0);
                    req->handle = id; err = 0;
                }
                break;
            }
        }
        IOLockUnlock(gLock);
        return err;
    }

    case NMX_XE_IOC_SYNCOBJ_DESTROY: {
        auto *req = (struct nmx_xe_syncobj_destroy *)data;
        if (req->handle == 0 || req->reserved != 0) return EINVAL;
        int err = ENOENT;
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        int idx = findHandleIndexLocked(gSlots[s].syncobjs, req->handle);
        if (idx >= 0) {
            if (!gSlots[s].syncobjs[idx].owner.sameAs(caller)) err = EPERM;
            else {
                gSlots[s].syncobjs[idx] = {};
                gSlots[s].syncStates[idx].reset(false);
                IOLockWakeup(gLock, &gSlots[s].syncobjs[idx], false);
                err = 0;
            }
        }
        IOLockUnlock(gLock);
        return err;
    }

    case NMX_XE_IOC_SYNCOBJ_SIGNAL: {
        auto *req = (struct nmx_xe_syncobj_signal *)data;
        if (nmx_xe_validate_syncobj_signal(req) != 0) return EINVAL;
        int err = ENOENT;
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        int idx = findHandleIndexLocked(gSlots[s].syncobjs, req->handle);
        if (idx >= 0) {
            if (!gSlots[s].syncobjs[idx].owner.sameAs(caller)) err = EPERM;
            else if (!gSlots[s].syncStates[idx].signal(req->value)) err = EINVAL;
            else { IOLockWakeup(gLock, &gSlots[s].syncobjs[idx], false); err = 0; }
        }
        IOLockUnlock(gLock);
        return err;
    }

    case NMX_XE_IOC_SYNCOBJ_WAIT: {
        auto *req = (struct nmx_xe_syncobj_wait *)data;
        if (nmx_xe_validate_syncobj_wait(req) != 0) return EINVAL;
        req->signaled = 0;
        uint64_t deadline = 0;
        if (req->timeout_ns > 0) nanoseconds_to_deadline((uint64_t)req->timeout_ns, &deadline);
        int err = 0;
        xe::core::VmIntervalTable *stagedToFree = nullptr;
        xe::iosurf::BridgeTable *bridgeToFree = nullptr;
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        int idx = findHandleIndexLocked(gSlots[s].syncobjs, req->handle);
        if (idx < 0) { IOLockUnlock(gLock); return ENOENT; }
        if (!gSlots[s].syncobjs[idx].owner.sameAs(caller)) { IOLockUnlock(gLock); return EPERM; }
        const uint64_t myGen = gSlots[s].syncobjs[idx].gen;
        gSlots[s].sync_waiters++;
        for (;;) {
            if (!gSlots[s].used || gSlots[s].gone) { err = ENXIO; break; }
            HandleEntry &he = gSlots[s].syncobjs[idx];
            if (!he.used || he.id != req->handle || he.gen != myGen) { err = ENOENT; break; }
            if (gSlots[s].syncStates[idx].isSignaled(req->target_value)) { req->signaled = 1; break; }
            if (req->timeout_ns == 0) break;
            int wr = IOLockSleepDeadline(gLock, &gSlots[s].syncobjs[idx], deadline, THREAD_INTERRUPTIBLE);
            if (wr == THREAD_INTERRUPTED) { err = EINTR; break; }
            if (wr == THREAD_TIMED_OUT) {
                if (gSlots[s].used && !gSlots[s].gone && he.used && he.id == req->handle &&
                    he.gen == myGen && gSlots[s].syncStates[idx].isSignaled(req->target_value)) {
                    req->signaled = 1;
                }
                break;
            }
        }
        if (gSlots[s].sync_waiters > 0) gSlots[s].sync_waiters--;
        if (gSlots[s].gone && gSlots[s].open_refs == 0 && !hasLiveReservationLocked(gSlots[s])) {
            stagedToFree = gSlots[s].stagedVm; gSlots[s].stagedVm = nullptr;
            bridgeToFree = gSlots[s].bridgeTable; gSlots[s].bridgeTable = nullptr;
            gSlots[s].used = false;
        }
        IOLockUnlock(gLock);
        if (stagedToFree) IOFree(stagedToFree, sizeof(*stagedToFree));
        if (bridgeToFree) IOFree(bridgeToFree, sizeof(*bridgeToFree));
        return err;
    }

    case NMX_XE_IOC_EXEC: {
        auto *req = (struct nmx_xe_exec *)data;
        if (nmx_xe_validate_exec(req) != 0) return EINVAL;

        // Pre-check queue liveness & ownership before copying user arrays.
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        int qIdx = findHandleIndexLocked(gSlots[s].queues, req->queue_id);
        if (qIdx < 0) { IOLockUnlock(gLock); return ENOENT; }
        if (!gSlots[s].queues[qIdx].owner.sameAs(caller)) { IOLockUnlock(gLock); return EPERM; }
        IOLockUnlock(gLock);

        // Perform bounded copyin strictly outside gLock (zero stack VLAs; syncs heap-allocated).
        uint64_t batchAddrs[NMX_XE_MAX_BATCHES];
        const size_t batchBytes = (size_t)req->num_batch_addrs * sizeof(uint64_t);
        int err = copyin((user_addr_t)req->batch_addrs_ptr, batchAddrs, batchBytes);
        if (err != 0) return err;

        struct nmx_xe_sync *syncs = nullptr;
        size_t syncBytes = 0;
        if (req->num_syncs > 0) {
            syncBytes = (size_t)req->num_syncs * sizeof(struct nmx_xe_sync);
            syncs = (struct nmx_xe_sync *)IOMalloc(syncBytes);
            if (!syncs) return ENOMEM;
            err = copyin((user_addr_t)req->syncs_ptr, syncs, syncBytes);
            if (err != 0) { IOFree(syncs, syncBytes); return err; }
        }

        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) err = ENXIO;
        else {
            qIdx = findHandleIndexLocked(gSlots[s].queues, req->queue_id);
            if (qIdx < 0) err = ENOENT;
            else if (!gSlots[s].queues[qIdx].owner.sameAs(caller)) err = EPERM;
            else {
                uint32_t vmId = gSlots[s].queues[qIdx].vm_id;
                int vrc = xe::core::validateExecBatchesAndEmit(
                    gSlots[s].vmTable, vmId, batchAddrs, req->num_batch_addrs, &gSlots[s].dryRunRing);
                if (vrc == -3) err = ENOENT;
                else if (vrc != 0) err = EINVAL;
                else if (syncs) {
                    err = validateExecSyncsLocked(gSlots[s].syncobjs, gSlots[s].syncStates,
                                                  syncs, req->num_syncs, true, caller);
                }
            }
        }
        IOLockUnlock(gLock);
        if (syncs) IOFree(syncs, syncBytes);
        if (err != 0) return err;
        // Opt-in -nmxesubmit dispatches batch[0] through wired DMA + ELSP; default returns ENOTSUP.
        return executeDryOrHwSubmit(s, batchAddrs[0]);
    }
    case NMX_XE_IOC_IOSURF_IMPORT: {
        auto *req = (struct nmx_xe_iosurface_import *)data;
        uint64_t planeBytes = 0;
        if (xe::iosurf::computePlaneSizeBytes(req, &planeBytes) != 0) return EINVAL;
        int err = 0;
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) err = ENXIO;
        else {
            err = validateIosurfImportLocked(gSlots[s].bos, kMaxBOs, req, true, caller);
            if (err == 0 && req->bo_handle != 0 && gSlots[s].bridgeTable) {
                nmx_nvmtl_vram_rec rec{};
                int brc = gSlots[s].bridgeTable->importSurface(req, req->bo_handle, &rec);
                if (brc == -3) err = EEXIST;
                else if (brc == -4) err = ENOSPC;
                else if (brc != 0) err = EINVAL;
            }
        }
        IOLockUnlock(gLock);
        // Validated & tracked in BridgeTable; hardware Display v12 scanout awaits Stage 6.
        return (err == 0) ? ENOTSUP : err;
    }
    case NMX_XE_IOC_IOSURF_DIRTY: {
        auto *req = (struct nmx_xe_iosurface_dirty *)data;
        if (nmx_xe_validate_iosurface_dirty(req) != 0) return EINVAL;
        int err = 0;
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) err = ENXIO;
        else {
            err = validateIosurfDirtyLocked(gSlots[s].syncobjs, req, true, caller);
            if (err == 0 && gSlots[s].bridgeTable &&
                gSlots[s].bridgeTable->findIndex(req->surface_id, req->plane) >= 0) {
                uint32_t dirtyGen = 0;
                (void)gSlots[s].bridgeTable->markDirty(req, &dirtyGen);
            }
        }
        IOLockUnlock(gLock);
        // Validated & dirty generation recorded; hardware Display v12 flip awaits Stage 6.
        return (err == 0) ? ENOTSUP : err;
    }

    case NMX_XE_IOC_TELEMETRY: {
        auto *tel = (struct nmx_xe_telemetry *)data;
        bzero(tel, sizeof(*tel));
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        tel->temp_c = -1;
        tel->active_clients = gSlots[s].open_refs + gActiveUserClients;
        tel->allocated_sysmem_bytes = gGlobalAllocBytes;
        IOLockUnlock(gLock);
        return 0;
    }

    default:
        return ENOTTY;
    }
}

static int nmx_ioctl(dev_t dev, u_long cmd, caddr_t data, int fflag, struct proc *p) {
    int s = slotForMinor(minor((__uint32_t)dev));
    if (s < 0 || !enterCdevCall()) return ENXIO;
    int err = nmx_ioctl_inner(s, cmd, data, p);
    leaveCdevCall();
    return err;
}

static struct cdevsw gCdevsw = {
    .d_open = nmx_open,
    .d_close = nmx_close,
    .d_read = eno_rdwrt,
    .d_write = eno_rdwrt,
    .d_ioctl = nmx_ioctl,
    .d_stop = eno_stop,
    .d_reset = eno_reset,
    .d_ttys = nullptr,
    .d_select = eno_select,
    .d_mmap = eno_mmap,
    .d_strategy = eno_strat,
    .d_reserved_1 = eno_getc,
    .d_reserved_2 = eno_putc,
    .d_type = 0,
};

static uint16_t pciProp16(IOPCIDevice *d, const char *key) {
    auto *data = OSDynamicCast(OSData, d->getProperty(key));
    if (!data || data->getLength() < 2) return 0;
    const uint8_t *b = (const uint8_t *)data->getBytesNoCopy();
    if (!b) return 0;
    return (uint16_t)(b[0] | (b[1] << 8));
}

class NMIntelXeDRMDevice : public IOService {
    OSDeclareDefaultStructors(NMIntelXeDRMDevice)
    int fSlot = -1;
public:
    int slotIndex() const { return fSlot; }
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
};

OSDefineMetaClassAndStructors(NMIntelXeDRMDevice, IOService)

static const char *gucStateName(xe::elsp::GucBootState st) {
    switch (st) {
        case xe::elsp::GucBootState::Ready:   return "ready";
        case xe::elsp::GucBootState::Loading: return "loading";
        case xe::elsp::GucBootState::Reset:   return "reset";
        case xe::elsp::GucBootState::Error:   return "error";
        case xe::elsp::GucBootState::Invalid:
        default:                              return "unprobed";
    }
}

struct Bar0ProbeResult {
    uint8_t eu_count;
    bool eu_count_probed;
    uint32_t engine_mask;
    xe::elsp::GucBootState guc_state;
    bool huc_authenticated;
};

static bool probeBar0FusesReadOnly(IOPCIDevice *pci, Bar0ProbeResult *out) {
    if (!pci || !out) return false;
    *out = {
        (uint8_t)xe::tgl::kDefaultTglGt2EuCount,
        false,
        xe::tgl::kDefaultTglEngineMask,
        xe::elsp::GucBootState::Invalid,
        false,
    };

    // Read-only check: require BIOS/firmware to have already enabled Memory Space.
    // Never write PCI config space or enable bus mastering here.
    uint16_t cmd = pci->configRead16(kIOPCIConfigCommand);
    if ((cmd & kIOPCICommandMemorySpace) == 0) {
        NMXE_LOG("BAR0 probe skipped: PCI memory space disabled (cmd=0x%04x)", (unsigned)cmd);
        return false;
    }

    IOMemoryMap *bar0Map = pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress0, kIOMapInhibitCache);
    if (!bar0Map) {
        NMXE_LOG("BAR0 probe skipped: mapDeviceMemoryWithRegister(BAR0) returned null");
        return false;
    }

    bool probed = false;
    IOVirtualAddress va = bar0Map->getVirtualAddress();
    IOByteCount len = bar0Map->getLength();
    constexpr IOByteCount kMinFuseProbeLen = (IOByteCount)xe::tgl::kRegFuseStatus + sizeof(uint32_t);
    if (va != 0 && len >= kMinFuseProbeLen) {
        auto rd32 = [va](uint32_t off) -> uint32_t {
            return *(const volatile uint32_t *)(va + (IOVirtualAddress)off);
        };
        uint32_t fuseStatus = rd32(xe::tgl::kRegFuseStatus);
        uint32_t fuses[5] = {
            rd32(xe::tgl::kRegFuseSlice),
            rd32(xe::tgl::kRegFuseDssMask),
            rd32(xe::tgl::kRegFuseEuDisable),
            rd32(xe::tgl::kRegFuseL3Disable),
            rd32(xe::tgl::kRegMediaDisable),
        };
        uint32_t gucStatus = rd32(xe::elsp::kRegGucStatus);
        uint32_t hucStatus2 = rd32(xe::elsp::kRegHucStatus2);

        probed = xe::tgl::resolveTglEuCount(fuseStatus, fuses, &out->eu_count);
        out->eu_count_probed = probed;
        (void)xe::tgl::resolveTglEngineMask(fuseStatus, fuses[4], &out->engine_mask);
        out->guc_state = xe::elsp::decodeGucStatus(gucStatus);
        out->huc_authenticated = xe::elsp::isHucAuthenticated(hucStatus2);
    } else {
        NMXE_LOG("BAR0 probe skipped: invalid map (va=%p len=%llu)", (void *)va, (unsigned long long)len);
    }
    bar0Map->release();
    return probed;
}

bool NMIntelXeDRMDevice::start(IOService *provider) {
    if (!IOService::start(provider)) return false;
    auto *pci = OSDynamicCast(IOPCIDevice, provider);
    if (!pci || gMajor < 0 || !gLock) { IOService::stop(provider); return false; }

    char arg[8];
    if (PE_parse_boot_argn("-nmxeoff", arg, sizeof(arg))) {
        NMXE_LOG("disabled by -nmxeoff");
        IOService::stop(provider);
        return false;
    }

    // Opt-in read-only BAR0 fuse + GuC/HuC telemetry probe (default OFF).
    Bar0ProbeResult probe = {
        (uint8_t)xe::tgl::kDefaultTglGt2EuCount,
        false,
        xe::tgl::kDefaultTglEngineMask,
        xe::elsp::GucBootState::Invalid,
        false,
    };
    char mmioArg[8];
    if (PE_parse_boot_argn("-nmxemmio", mmioArg, sizeof(mmioArg))) {
        (void)probeBar0FusesReadOnly(pci, &probe);
    }

    // Opt-in -nmxesubmit (default OFF; requires -nmxemmio + GuC Ready).
    SubmitHwState *submitHw = nullptr;
    char submitArg[8];
    if (PE_parse_boot_argn("-nmxemmio", mmioArg, sizeof(mmioArg)) &&
        PE_parse_boot_argn("-nmxesubmit", submitArg, sizeof(submitArg)) &&
        probe.guc_state == xe::elsp::GucBootState::Ready) {
        submitHw = createSubmitHwState(pci);
    }

    auto *staged = (xe::core::VmIntervalTable *)IOMallocZero(sizeof(xe::core::VmIntervalTable));
    auto *bridge = (xe::iosurf::BridgeTable *)IOMallocZero(sizeof(xe::iosurf::BridgeTable));
    if (!staged || !bridge) {
        if (staged) IOFree(staged, sizeof(*staged));
        if (bridge) IOFree(bridge, sizeof(*bridge));
        destroySubmitHwState(submitHw);
        IOService::stop(provider);
        return false;
    }

    nm_drm_pciinfo info = {};
    info.bus = pci->getBusNumber();
    info.dev = pci->getDeviceNumber();
    info.func = pci->getFunctionNumber();
    info.vendor_id = pciProp16(pci, "vendor-id");
    info.device_id = pciProp16(pci, "device-id");
    info.subvendor_id = pciProp16(pci, "subsystem-vendor-id");
    info.subdevice_id = pciProp16(pci, "subsystem-id");
    info.revision_id = (uint8_t)pciProp16(pci, "revision-id");

    char uniqueBuf[32];
    IOLockLock(gLock);
    if (__atomic_load_n(&gUnloading, __ATOMIC_SEQ_CST) != 0) {
        IOLockUnlock(gLock); destroySubmitHwState(submitHw);
        IOFree(bridge, sizeof(*bridge)); IOFree(staged, sizeof(*staged));
        IOService::stop(provider); return false;
    }
    int s = -1;
    for (int i = 0; i < kMaxDevices; i++) if (!gSlots[i].used) { s = i; break; }
    if (s >= 0) {
        XeSlot &sl = gSlots[s];
        bzero(&sl, sizeof(sl));
        sl.used = true; sl.pci = info; sl.budget_bytes = gGlobalBudgetBytes;
        sl.stagedVm = staged; sl.bridgeTable = bridge;
        sl.eu_count = probe.eu_count;
        sl.eu_count_probed = probe.eu_count_probed;
        sl.engine_mask = probe.engine_mask;
        sl.guc_state = probe.guc_state;
        sl.huc_authenticated = probe.huc_authenticated;
        sl.submitEnabled = (submitHw != nullptr);
        sl.inFlightSubmits = 0;
        sl.submitHw = submitHw;
        sl.vmTable.clear();
        for (int i = 0; i < kMaxHandles; i++) sl.syncStates[i].reset(false);
        snprintf(sl.unique, sizeof(sl.unique), "pci:%04x:%02x:%02x.%u", info.domain, info.bus, info.dev, info.func);
        memcpy(uniqueBuf, sl.unique, sizeof(uniqueBuf));
        gActiveServices++;
    }
    IOLockUnlock(gLock);
    if (s < 0) {
        destroySubmitHwState(submitHw);
        IOFree(bridge, sizeof(*bridge));
        IOFree(staged, sizeof(*staged));
        IOService::stop(provider);
        return false;
    }

    fSlot = s;
    void *card = devfs_make_node(makedev((__uint32_t)gMajor, (__uint32_t)s), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0660, "dri/card%d", s);
    void *render = devfs_make_node(makedev((__uint32_t)gMajor, (__uint32_t)(kRenderMinorBase + s)), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "dri/renderD%d", kRenderMinorBase + s);
    if (!card || !render) {
        if (card) devfs_remove(card);
        if (render) devfs_remove(render);
        IOLockLock(gLock);
        gSlots[s].submitEnabled = false;
        gSlots[s].submitHw = nullptr;
        gSlots[s].stagedVm = nullptr; gSlots[s].bridgeTable = nullptr; gSlots[s].used = false;
        if (gActiveServices > 0) gActiveServices--;
        IOLockUnlock(gLock);
        destroySubmitHwState(submitHw);
        IOFree(bridge, sizeof(*bridge));
        IOFree(staged, sizeof(*staged)); fSlot = -1; IOService::stop(provider); return false;
    }
    IOLockLock(gLock);
    gSlots[s].cardNode = card; gSlots[s].renderNode = render;
    IOLockUnlock(gLock);
    NMXE_LOG("attached %04x:%04x (%s) -> /dev/dri/card%d, /dev/dri/renderD%d + IOUserClient (budget=%llu MiB, eu_count=%u %s, engine_mask=0x%x, guc=%s, huc_auth=%u)",
             info.vendor_id, info.device_id, uniqueBuf, s, kRenderMinorBase + s,
             (unsigned long long)(gGlobalBudgetBytes / kMiB),
             (unsigned)probe.eu_count,
             probe.eu_count_probed ? "probed" : "fallback",
             (unsigned)probe.engine_mask,
             gucStateName(probe.guc_state),
             (unsigned)probe.huc_authenticated);
    registerService();
    return true;
}

void NMIntelXeDRMDevice::stop(IOService *provider) {
    if (fSlot >= 0 && gLock) {
        void *card = nullptr, *render = nullptr;
        SubmitHwState *hwToFree = nullptr;
        uint64_t deadline = 0;
        nanoseconds_to_deadline(kCloseDrainTimeoutNs, &deadline);

        IOLockLock(gLock);
        XeSlot &sl = gSlots[fSlot];
        card = sl.cardNode; render = sl.renderNode;
        sl.cardNode = sl.renderNode = nullptr;
        sl.gone = true;
        sl.submitEnabled = false;
        bool timedOut = false;
        while (sl.inFlightSubmits > 0) {
            int wr = IOLockSleepDeadline(gLock, &sl.inFlightSubmits, deadline, THREAD_UNINT);
            if (wr == THREAD_TIMED_OUT && sl.inFlightSubmits > 0) {
                timedOut = true;
                break;
            }
        }
        if (!timedOut) {
            hwToFree = sl.submitHw;
            sl.submitHw = nullptr;
        }
        wakeAllSyncobjsLocked(gLock, sl.syncobjs);
        if (sl.open_refs == 0) drainSlotLockedAndUnlock(fSlot, true);
        else IOLockUnlock(gLock);

        if (timedOut) {
            NMXE_LOG("WARNING: stop() timed out after 10s waiting for inFlightSubmits; retaining SubmitHwState to avoid UAF");
        } else {
            destroySubmitHwState(hwToFree);
        }
        if (card) devfs_remove(card);
        if (render) devfs_remove(render);
        IOLockLock(gLock);
        if (gActiveServices > 0) gActiveServices--;
        fSlot = -1;
        IOLockUnlock(gLock);
    }
    IOService::stop(provider);
}

// ============================================================================
// NMIntelXeUserClient — Isolated per-connection state with drained close/stop.
// ============================================================================

struct ClientState {
    uint64_t alloc_bytes;
    uint32_t next_bo_id;
    uint32_t next_vm_id;
    uint32_t next_queue_id;
    uint32_t next_sync_id;
    BOEntry bos[kMaxClientBOs];
    BOMapEntry maps[kMaxClientMaps];
    HandleEntry vms[kMaxHandles];
    HandleEntry queues[kMaxHandles];
    HandleEntry syncobjs[kMaxHandles];
    xe::core::TimelineSyncState syncStates[kMaxHandles];
    xe::core::VmIntervalTable vmTable;
    xe::core::VmIntervalTable *stagedVm;
    xe::iosurf::BridgeTable *bridgeTable;
    xe::ring::RingBuffer<256u> dryRunRing;
};

class NMIntelXeUserClient : public IOUserClient {
    OSDeclareDefaultStructors(NMIntelXeUserClient)
    task_t fTask = nullptr;
    bool fPrivileged = false;
    bool fRegisteredGlobal = false;
    int fSlot = -1;
    nm_drm_pciinfo fPci{};
    uint8_t fEuCount = (uint8_t)xe::tgl::kDefaultTglGt2EuCount;
    uint32_t fEngineMask = xe::tgl::kDefaultTglEngineMask;
    IOLock *fLock = nullptr;
    ClientState *fState = nullptr;
    volatile uint32_t fClosed = 0;
    uint32_t fInFlight = 0;
    bool fDraining = false;
    bool fDrained = false;
    bool fDrainTimedOut = false;

    void drainClientLockedAndUnlock();
    bool closeAndDrain();
    int dispatchSelector(uint32_t sel, const void *inBuf, void *outBuf);
public:
    bool initWithTask(task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    IOReturn clientClose() override;
    void free() override;
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
                            IOExternalMethodDispatch *dispatch, OSObject *target, void *reference) override;
};

OSDefineMetaClassAndStructors(NMIntelXeUserClient, IOUserClient)

bool NMIntelXeUserClient::initWithTask(task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties) {
    if (type != NMX_XE_UC_TYPE || !owningTask) return false;
    if (clientHasPrivilege(securityID, kIOClientPrivilegeLocalUser) != kIOReturnSuccess) return false;
    if (!IOUserClient::initWithTask(owningTask, securityID, type, properties)) return false;
    task_reference(owningTask);
    fTask = owningTask;
    fPrivileged = (clientHasPrivilege(securityID, kIOClientPrivilegeAdministrator) == kIOReturnSuccess);
    return true;
}

bool NMIntelXeUserClient::start(IOService *provider) {
    auto *dev = OSDynamicCast(NMIntelXeDRMDevice, provider);
    if (!dev || !gLock || dev->isInactive()) return false;
    if (!IOUserClient::start(provider)) return false;

    // Reserve admission slot & per-slot uc_refs BEFORE allocating ClientState / stagedVm.
    IOLockLock(gLock);
    int s = dev->slotIndex();
    bool ok = (__atomic_load_n(&gUnloading, __ATOMIC_SEQ_CST) == 0) &&
              (gActiveUserClients < kMaxUserClients) && !dev->isInactive() &&
              (s >= 0 && s < kMaxDevices && gSlots[s].used && !gSlots[s].gone);
    if (ok) {
        fSlot = s;
        fPci = gSlots[s].pci;
        fEuCount = gSlots[s].eu_count;
        fEngineMask = gSlots[s].engine_mask;
        gSlots[s].uc_refs++;
        gActiveUserClients++;
        fRegisteredGlobal = true;
    }
    IOLockUnlock(gLock);
    if (!ok) {
        IOUserClient::stop(provider);
        return false;
    }

    fLock = IOLockAlloc();
    fState = (ClientState *)IOMallocZero(sizeof(ClientState));
    if (fState) {
        fState->stagedVm = (xe::core::VmIntervalTable *)IOMallocZero(sizeof(xe::core::VmIntervalTable));
        fState->bridgeTable = (xe::iosurf::BridgeTable *)IOMallocZero(sizeof(xe::iosurf::BridgeTable));
    }
    if (!fLock || !fState || !fState->stagedVm || !fState->bridgeTable) {
        if (fState) {
            if (fState->bridgeTable) IOFree(fState->bridgeTable, sizeof(*fState->bridgeTable));
            if (fState->stagedVm) IOFree(fState->stagedVm, sizeof(*fState->stagedVm));
            IOFree(fState, sizeof(ClientState));
            fState = nullptr;
        }
        if (fLock) { IOLockFree(fLock); fLock = nullptr; }
        IOLockLock(gLock);
        if (fRegisteredGlobal) {
            if (fSlot >= 0 && fSlot < kMaxDevices && gSlots[fSlot].uc_refs > 0) gSlots[fSlot].uc_refs--;
            if (gActiveUserClients > 0) gActiveUserClients--;
            fRegisteredGlobal = false;
        }
        fSlot = -1;
        IOLockUnlock(gLock);
        IOUserClient::stop(provider);
        return false;
    }
    fState->vmTable.clear();
    if (fState->bridgeTable) fState->bridgeTable->clear();
    for (int i = 0; i < kMaxHandles; i++) fState->syncStates[i].reset(false);
    return true;
}

void NMIntelXeUserClient::drainClientLockedAndUnlock() {
    wakeAllSyncobjsLocked(fLock, fState->syncobjs);
    for (;;) {
        IOMemoryMap *maps[kReleaseBatch];
        int mc = detachMapsBatchIn(fState->maps, kMaxClientMaps, 0, 0, maps, kReleaseBatch);
        if (mc == 0) break;
        IOLockUnlock(fLock);
        releaseBatch(maps, mc, nullptr, 0);
        IOLockLock(fLock);
    }
    uint64_t freedBytes = 0;
    for (;;) {
        IOBufferMemoryDescriptor *bos[kReleaseBatch];
        int bc = 0;
        for (int i = 0; i < kMaxClientBOs && bc < kReleaseBatch; i++) {
            BOEntry &e = fState->bos[i];
            if (e.used && !e.reserved) {
                freedBytes += e.size_bytes;
                if (e.mem) bos[bc++] = e.mem;
                e = {};
            }
        }
        if (bc == 0) break;
        IOLockUnlock(fLock);
        releaseBatch(nullptr, 0, bos, bc);
        IOLockLock(fLock);
    }
    if (fState->alloc_bytes >= freedBytes) fState->alloc_bytes -= freedBytes;
    else fState->alloc_bytes = 0;
    fState->vmTable.clear();
    if (fState->bridgeTable) fState->bridgeTable->clear();
    for (int i = 0; i < kMaxHandles; i++) {
        fState->vms[i] = {};
        fState->queues[i] = {};
        fState->syncobjs[i] = {};
        fState->syncStates[i].reset(false);
    }
    IOLockUnlock(fLock);
    releaseGlobalBytes(freedBytes);
}

bool NMIntelXeUserClient::closeAndDrain() {
    __atomic_store_n(&fClosed, 1u, __ATOMIC_SEQ_CST);
    if (!fLock || !fState) return true;

    uint64_t deadline = 0;
    nanoseconds_to_deadline(kCloseDrainTimeoutNs, &deadline);

    IOLockLock(fLock);
    wakeAllSyncobjsLocked(fLock, fState->syncobjs);
    while (fInFlight > 0 || (fDraining && !fDrained)) {
        int wr = IOLockSleepDeadline(fLock, &fInFlight, deadline, THREAD_UNINT);
        if (wr == THREAD_TIMED_OUT && (fInFlight > 0 || (fDraining && !fDrained))) {
            fDrainTimedOut = true;
            uint32_t remaining = fInFlight;
            bool stillDraining = fDraining;
            IOLockUnlock(fLock);
            NMXE_LOG("WARNING: closeAndDrain timed out after 10s (fInFlight=%u, draining=%u); deferring teardown",
                     remaining, (unsigned)stillDraining);
            return false;
        }
    }
    if (!fDrained) {
        fDraining = true;
        drainClientLockedAndUnlock();
        IOLockLock(fLock);
        fDraining = false;
        fDrained = true;
        fDrainTimedOut = false;
        IOLockWakeup(fLock, &fInFlight, false);
        IOLockUnlock(fLock);
    } else {
        IOLockUnlock(fLock);
    }
    return true;
}

IOReturn NMIntelXeUserClient::clientClose() {
    (void)closeAndDrain();
    if (!isInactive()) terminate();
    return kIOReturnSuccess;
}

void NMIntelXeUserClient::stop(IOService *provider) {
    (void)closeAndDrain();
    IOUserClient::stop(provider);
}

void NMIntelXeUserClient::free() {
    if (!closeAndDrain()) {
        // Belt-and-suspenders guard (unreachable while externalMethod holds retain/release).
        // Never call IOUserClient::free() while fInFlight > 0 or teardown is still active.
        NMXE_LOG("WARNING: free() skipping IOUserClient::free() to prevent UAF on active thread");
        return;
    }
    if (fState) {
        if (fState->bridgeTable) IOFree(fState->bridgeTable, sizeof(*fState->bridgeTable));
        if (fState->stagedVm) IOFree(fState->stagedVm, sizeof(*fState->stagedVm));
        IOFree(fState, sizeof(ClientState));
        fState = nullptr;
    }
    if (fLock) {
        IOLockFree(fLock);
        fLock = nullptr;
    }
    if (fRegisteredGlobal && gLock) {
        IOLockLock(gLock);
        if (fSlot >= 0 && fSlot < kMaxDevices) {
            if (gSlots[fSlot].uc_refs > 0) gSlots[fSlot].uc_refs--;
            if (gSlots[fSlot].gone && gSlots[fSlot].open_refs == 0 && !hasLiveReservationLocked(gSlots[fSlot])) {
                xe::core::VmIntervalTable *staged = gSlots[fSlot].stagedVm;
                xe::iosurf::BridgeTable *bridge = gSlots[fSlot].bridgeTable;
                gSlots[fSlot].stagedVm = nullptr;
                gSlots[fSlot].bridgeTable = nullptr;
                gSlots[fSlot].used = false;
                if (gActiveUserClients > 0) gActiveUserClients--;
                fRegisteredGlobal = false;
                fSlot = -1;
                IOLockUnlock(gLock);
                if (bridge) IOFree(bridge, sizeof(*bridge));
                if (staged) IOFree(staged, sizeof(*staged));
                goto done_global;
            }
        }
        if (gActiveUserClients > 0) gActiveUserClients--;
        fRegisteredGlobal = false;
        fSlot = -1;
        IOLockUnlock(gLock);
    }
done_global:
    if (fTask) {
        task_deallocate(fTask);
        fTask = nullptr;
    }
    IOUserClient::free();
}

int NMIntelXeUserClient::dispatchSelector(uint32_t sel, const void *inBuf, void *outBuf) {
    ClientState &st = *fState;
    ClientId zeroOwner{};

    if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) return ENXIO;

    switch (sel) {
    case NMX_XE_UC_SEL_DEVICE_INFO:
        fillDeviceInfo(fPci, fEuCount, fEngineMask, (struct nmx_xe_device_info *)outBuf);
        return 0;

    case NMX_XE_UC_SEL_BO_CREATE: {
        struct nmx_xe_bo_create req = *(const struct nmx_xe_bo_create *)inBuf;
        if (nmx_xe_validate_bo_create(&req) != 0) return EINVAL;
        if (req.flags & NMX_XE_BO_FLAG_SCANOUT) {
            if (!fPrivileged) return EPERM;
            if (req.size_bytes > gMaxScanoutBytes) return EINVAL;
        }
        const uint64_t reqSize = req.size_bytes;

        // Reserve global budget before taking fLock to maintain strict lock order (never fLock -> gLock).
        if (!reserveGlobalBytes(reqSize)) return ENOMEM;

        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) {
            IOLockUnlock(fLock);
            releaseGlobalBytes(reqSize);
            return ENXIO;
        }
        if (req.vm_id != 0 && findHandleIndexLocked(st.vms, req.vm_id) < 0) {
            IOLockUnlock(fLock);
            releaseGlobalBytes(reqSize);
            return ENOENT;
        }
        bool overClient = (st.alloc_bytes >= gPerClientBudgetBytes) || (reqSize > gPerClientBudgetBytes - st.alloc_bytes);
        int idx = -1;
        for (int i = 0; i < kMaxClientBOs; i++) if (!st.bos[i].used) { idx = i; break; }
        uint64_t myGen = 0;
        if (idx >= 0 && !overClient) {
            myGen = nextGenGlobal();
            st.bos[idx] = { true, true, 0, req.flags, req.vm_id, zeroOwner, myGen, reqSize, nullptr };
            st.alloc_bytes += reqSize;
        }
        IOLockUnlock(fLock);
        if (idx < 0 || overClient) {
            releaseGlobalBytes(reqSize);
            return ENOMEM;
        }

        IOOptionBits opts = kIODirectionInOut | kIOMemoryPageable | cacheModeForBO(req.flags);
        if (req.flags & NMX_XE_BO_FLAG_SCANOUT) {
            opts = kIODirectionInOut | kIOMemoryPhysicallyContiguous | cacheModeForBO(req.flags);
        }
        IOBufferMemoryDescriptor *mem = IOBufferMemoryDescriptor::withOptions(
            opts, (vm_size_t)reqSize, (vm_size_t)NMX_XE_PAGE_SIZE);
        bool keepMem = false;
        int retErr = 0;
        bool refundGlobal = false;
        IOLockLock(fLock);
        BOEntry &e = st.bos[idx];
        bool owns = e.used && e.reserved && e.gen == myGen;
        if (!mem || !owns || __atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) {
            if (owns) {
                st.alloc_bytes = (st.alloc_bytes >= reqSize) ? (st.alloc_bytes - reqSize) : 0;
                e = {};
                refundGlobal = true;
            }
            retErr = !mem ? ENOMEM : ENXIO;
        } else {
            uint32_t h = allocUniqueBOIdLocked(st.next_bo_id, st.bos, kMaxClientBOs);
            if (h == 0) {
                st.alloc_bytes = (st.alloc_bytes >= reqSize) ? (st.alloc_bytes - reqSize) : 0;
                e = {};
                refundGlobal = true;
                retErr = ENOSPC;
            } else {
                e.reserved = false; e.handle = h; e.mem = mem;
                req.handle = h; req.mmap_offset = 0;
                *(struct nmx_xe_bo_create *)outBuf = req;
                keepMem = true;
            }
        }
        IOLockUnlock(fLock);
        if (refundGlobal) releaseGlobalBytes(reqSize);
        if (mem && !keepMem) mem->release();
        return retErr;
    }

    case NMX_XE_UC_SEL_BO_MAP: {
        struct nmx_xe_bo_map req = *(const struct nmx_xe_bo_map *)inBuf;
        if (nmx_xe_validate_bo_map(&req) != 0) return EINVAL;
        if (current_task() != fTask) return EPERM;
        IOBufferMemoryDescriptor *mem = nullptr;
        uint64_t boGen = 0, mapGen = 0, mapLen = 0;
        uint32_t boFlags = 0;
        int mapIdx = -1, err = 0;
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) { IOLockUnlock(fLock); return ENXIO; }
        int boIdx = findBOIndexIn(st.bos, kMaxClientBOs, req.handle);
        if (boIdx < 0) { IOLockUnlock(fLock); return ENOENT; }
        BOEntry &bo = st.bos[boIdx];
        if (!bo.mem || req.offset >= bo.size_bytes || req.length > bo.size_bytes - req.offset) {
            IOLockUnlock(fLock); return EINVAL;
        }
        for (int i = 0; i < kMaxClientMaps; i++) if (!st.maps[i].used) { mapIdx = i; break; }
        if (mapIdx < 0) { IOLockUnlock(fLock); return ENOMEM; }
        boGen = bo.gen; boFlags = bo.flags;
        mapLen = req.length ? req.length : (bo.size_bytes - req.offset);
        mem = bo.mem; mem->retain();
        mapGen = nextGenGlobal();
        st.maps[mapIdx] = { true, true, req.handle, zeroOwner, boGen, mapGen, 0, nullptr };
        IOLockUnlock(fLock);

        IOMemoryMap *umap = mem->createMappingInTask(
            fTask, 0, mapOptionsForBO(boFlags, req.flags),
            (IOByteCount)req.offset, (IOByteCount)mapLen);
        bool keepMap = false;
        IOLockLock(fLock);
        BOMapEntry &m = st.maps[mapIdx];
        bool ownsMap = m.used && m.reserved && m.map_gen == mapGen;
        int liveBoIdx = findBOIndexIn(st.bos, kMaxClientBOs, req.handle);
        bool boAlive = (liveBoIdx >= 0 && st.bos[liveBoIdx].gen == boGen);
        bool closed = (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0);
        if (!umap || !ownsMap || !boAlive || closed) {
            if (ownsMap) m = {};
            err = !umap ? ENOMEM : (closed ? ENXIO : ENOENT);
        } else {
            m.reserved = false; m.user_addr = (uint64_t)umap->getAddress(); m.map = umap;
            req.user_addr = m.user_addr;
            *(struct nmx_xe_bo_map *)outBuf = req;
            keepMap = true;
        }
        IOLockUnlock(fLock);
        if (umap && !keepMap) umap->release();
        mem->release();
        return err;
    }

    case NMX_XE_UC_SEL_BO_UNMAP: {
        const auto *req = (const struct nmx_xe_bo_unmap *)inBuf;
        if (nmx_xe_validate_bo_unmap(req) != 0) return EINVAL;
        IOMemoryMap *toRelease = nullptr;
        int err = ENOENT;
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) { IOLockUnlock(fLock); return ENXIO; }
        for (int i = 0; i < kMaxClientMaps; i++) {
            BOMapEntry &m = st.maps[i];
            if (m.used && !m.reserved && m.bo_handle == req->handle && m.user_addr == req->user_addr) {
                toRelease = m.map; m = {}; err = 0; break;
            }
        }
        IOLockUnlock(fLock);
        if (toRelease) toRelease->release();
        return err;
    }

    case NMX_XE_UC_SEL_BO_DESTROY: {
        const auto *req = (const struct nmx_xe_bo_destroy *)inBuf;
        if (req->handle == 0 || req->reserved != 0) return EINVAL;
        IOBufferMemoryDescriptor *boToRelease = nullptr;
        uint64_t boGen = 0, sz = 0;
        int err = ENOENT;
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) { IOLockUnlock(fLock); return ENXIO; }
        int idx = findBOIndexIn(st.bos, kMaxClientBOs, req->handle);
        if (idx >= 0) {
            BOEntry &e = st.bos[idx];
            boGen = e.gen; sz = e.size_bytes; boToRelease = e.mem;
            st.vmTable.removeAllForBO(e.handle);
            st.alloc_bytes = (st.alloc_bytes >= sz) ? (st.alloc_bytes - sz) : 0;
            e = {};
            err = 0;
            for (;;) {
                IOMemoryMap *maps[kReleaseBatch];
                int mc = detachMapsBatchIn(st.maps, kMaxClientMaps, req->handle, boGen, maps, kReleaseBatch);
                if (mc == 0) break;
                IOLockUnlock(fLock);
                releaseBatch(maps, mc, nullptr, 0);
                IOLockLock(fLock);
            }
        }
        IOLockUnlock(fLock);
        if (boToRelease) boToRelease->release();
        if (sz > 0) releaseGlobalBytes(sz);
        return err;
    }

    case NMX_XE_UC_SEL_VM_CREATE: {
        struct nmx_xe_vm_create req = *(const struct nmx_xe_vm_create *)inBuf;
        if (req.flags & ~1u) return EINVAL;
        int err = ENOMEM;
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) { IOLockUnlock(fLock); return ENXIO; }
        for (int i = 0; i < kMaxHandles; i++) {
            if (!st.vms[i].used) {
                uint32_t id = allocUniqueHandleIdLocked(st.next_vm_id, st.vms);
                if (id != 0) {
                    st.vms[i] = { true, id, req.flags, 0, 0, zeroOwner, nextGenGlobal() };
                    req.vm_id = id;
                    *(struct nmx_xe_vm_create *)outBuf = req;
                    err = 0;
                }
                break;
            }
        }
        IOLockUnlock(fLock);
        return err;
    }

    case NMX_XE_UC_SEL_VM_DESTROY: {
        const auto *req = (const struct nmx_xe_vm_destroy *)inBuf;
        if (req->vm_id == 0 || req->reserved != 0) return EINVAL;
        int err = ENOENT;
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) { IOLockUnlock(fLock); return ENXIO; }
        int idx = findHandleIndexLocked(st.vms, req->vm_id);
        if (idx >= 0) {
            if (vmReferencedByQueueLocked(st.queues, req->vm_id)) err = EBUSY;
            else { st.vmTable.removeAllForVM(req->vm_id); st.vms[idx] = {}; err = 0; }
        }
        IOLockUnlock(fLock);
        return err;
    }

    case NMX_XE_UC_SEL_VM_BIND: {
        const auto *req = (const struct nmx_xe_vm_bind *)inBuf;
        if (nmx_xe_validate_vm_bind(req) != 0) return EINVAL;
        // Pre-check closed & vm_id BEFORE allocating or reading user memory.
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) { IOLockUnlock(fLock); return ENXIO; }
        if (findHandleIndexLocked(st.vms, req->vm_id) < 0) { IOLockUnlock(fLock); return ENOENT; }
        IOLockUnlock(fLock);

        const size_t entryBytes = (size_t)req->num_entries * sizeof(struct nmx_xe_vm_bind_entry);
        auto *entries = (struct nmx_xe_vm_bind_entry *)IOMalloc(entryBytes);
        if (!entries) return ENOMEM;

        IOMemoryDescriptor *md = IOMemoryDescriptor::withAddressRange(
            (mach_vm_address_t)req->entries_ptr, (mach_vm_size_t)entryBytes, kIODirectionOut, fTask);
        if (!md) { IOFree(entries, entryBytes); return EINVAL; }
        IOReturn pr = md->prepare(kIODirectionOut);
        if (pr != kIOReturnSuccess) { md->release(); IOFree(entries, entryBytes); return EFAULT; }
        IOByteCount got = md->readBytes(0, entries, entryBytes);
        md->complete(kIODirectionOut);
        md->release();
        if (got != entryBytes) { IOFree(entries, entryBytes); return EFAULT; }

        for (uint32_t i = 0; i < req->num_entries; i++) {
            if (nmx_xe_validate_vm_bind_entry(&entries[i]) != 0) { IOFree(entries, entryBytes); return EINVAL; }
        }
        int err = 0;
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) err = ENXIO;
        else if (findHandleIndexLocked(st.vms, req->vm_id) < 0) err = ENOENT;
        else {
            xe::core::VmIntervalTable *staged = st.stagedVm;
            memcpy(staged, &st.vmTable, sizeof(*staged));
            for (uint32_t i = 0; i < req->num_entries; i++) {
                const struct nmx_xe_vm_bind_entry &e = entries[i];
                if (e.op == NMX_XE_VM_BIND_MAP) {
                    int boIdx = findBOIndexIn(st.bos, kMaxClientBOs, e.bo_handle);
                    if (boIdx < 0) { err = ENOENT; break; }
                    BOEntry &bo = st.bos[boIdx];
                    if (bo.vm_id != 0 && bo.vm_id != req->vm_id) { err = EINVAL; break; }
                    int rc = staged->mapRange(req->vm_id, e.bo_handle, bo.size_bytes, e.bo_offset, e.gpu_va, e.size_bytes);
                    if (rc != 0) { err = (rc == -5) ? ENOMEM : EINVAL; break; }
                } else if (e.op == NMX_XE_VM_BIND_UNMAP) {
                    if (staged->unmapExact(req->vm_id, e.gpu_va, e.size_bytes) != 0) { err = ENOENT; break; }
                } else if (e.op == NMX_XE_VM_BIND_PREFETCH) {
                    int boIdx = findBOIndexIn(st.bos, kMaxClientBOs, e.bo_handle);
                    if (boIdx < 0) { err = ENOENT; break; }
                    BOEntry &bo = st.bos[boIdx];
                    if (bo.vm_id != 0 && bo.vm_id != req->vm_id) { err = EINVAL; break; }
                    if (e.bo_offset > bo.size_bytes || e.size_bytes > bo.size_bytes - e.bo_offset) { err = EINVAL; break; }
                }
            }
            int syncIdx = -1;
            if (err == 0 && req->sync_out_handle != 0) {
                syncIdx = findHandleIndexLocked(st.syncobjs, req->sync_out_handle);
                if (syncIdx < 0) err = ENOENT;
                else if (!st.syncStates[syncIdx].signal(req->sync_out_value)) err = EINVAL;
            }
            if (err == 0) {
                memcpy(&st.vmTable, staged, sizeof(*staged));
                if (syncIdx >= 0) IOLockWakeup(fLock, &st.syncobjs[syncIdx], false);
            }
        }
        IOLockUnlock(fLock);
        IOFree(entries, entryBytes);
        return err;
    }

    case NMX_XE_UC_SEL_QUEUE_CREATE: {
        struct nmx_xe_exec_queue_create req = *(const struct nmx_xe_exec_queue_create *)inBuf;
        if (nmx_xe_validate_exec_queue_create(&req) != 0) return EINVAL;
        if (req.priority == NMX_XE_PRIO_REALTIME && !fPrivileged) return EPERM;
        int err = ENOMEM;
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) { IOLockUnlock(fLock); return ENXIO; }
        if (findHandleIndexLocked(st.vms, req.vm_id) < 0) { IOLockUnlock(fLock); return ENOENT; }
        for (int i = 0; i < kMaxHandles; i++) {
            if (!st.queues[i].used) {
                uint32_t id = allocUniqueHandleIdLocked(st.next_queue_id, st.queues);
                if (id != 0) {
                    st.queues[i] = { true, id, req.engine_class, req.vm_id, req.priority, zeroOwner, nextGenGlobal() };
                    req.queue_id = id;
                    *(struct nmx_xe_exec_queue_create *)outBuf = req;
                    err = 0;
                }
                break;
            }
        }
        IOLockUnlock(fLock);
        return err;
    }

    case NMX_XE_UC_SEL_QUEUE_DESTROY: {
        const auto *req = (const struct nmx_xe_queue_destroy *)inBuf;
        if (req->queue_id == 0 || req->reserved != 0) return EINVAL;
        int err = ENOENT;
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) { IOLockUnlock(fLock); return ENXIO; }
        int idx = findHandleIndexLocked(st.queues, req->queue_id);
        if (idx >= 0) { st.queues[idx] = {}; err = 0; }
        IOLockUnlock(fLock);
        return err;
    }

    case NMX_XE_UC_SEL_SYNCOBJ_CREATE: {
        struct nmx_xe_syncobj_create req = *(const struct nmx_xe_syncobj_create *)inBuf;
        if (req.flags & ~1u) return EINVAL;
        int err = ENOMEM;
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) { IOLockUnlock(fLock); return ENXIO; }
        for (int i = 0; i < kMaxHandles; i++) {
            if (!st.syncobjs[i].used) {
                uint32_t id = allocUniqueHandleIdLocked(st.next_sync_id, st.syncobjs);
                if (id != 0) {
                    st.syncobjs[i] = { true, id, req.flags, 0, 0, zeroOwner, nextGenGlobal() };
                    st.syncStates[i].reset((req.flags & 1u) != 0);
                    req.handle = id;
                    *(struct nmx_xe_syncobj_create *)outBuf = req;
                    err = 0;
                }
                break;
            }
        }
        IOLockUnlock(fLock);
        return err;
    }

    case NMX_XE_UC_SEL_SYNCOBJ_DESTROY: {
        const auto *req = (const struct nmx_xe_syncobj_destroy *)inBuf;
        if (req->handle == 0 || req->reserved != 0) return EINVAL;
        int err = ENOENT;
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) { IOLockUnlock(fLock); return ENXIO; }
        int idx = findHandleIndexLocked(st.syncobjs, req->handle);
        if (idx >= 0) {
            st.syncobjs[idx] = {};
            st.syncStates[idx].reset(false);
            IOLockWakeup(fLock, &st.syncobjs[idx], false);
            err = 0;
        }
        IOLockUnlock(fLock);
        return err;
    }

    case NMX_XE_UC_SEL_SYNCOBJ_SIGNAL: {
        const auto *req = (const struct nmx_xe_syncobj_signal *)inBuf;
        if (nmx_xe_validate_syncobj_signal(req) != 0) return EINVAL;
        int err = ENOENT;
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) { IOLockUnlock(fLock); return ENXIO; }
        int idx = findHandleIndexLocked(st.syncobjs, req->handle);
        if (idx >= 0) {
            if (!st.syncStates[idx].signal(req->value)) err = EINVAL;
            else { IOLockWakeup(fLock, &st.syncobjs[idx], false); err = 0; }
        }
        IOLockUnlock(fLock);
        return err;
    }

    case NMX_XE_UC_SEL_SYNCOBJ_WAIT: {
        struct nmx_xe_syncobj_wait req = *(const struct nmx_xe_syncobj_wait *)inBuf;
        if (nmx_xe_validate_syncobj_wait(&req) != 0) return EINVAL;
        req.signaled = 0;
        uint64_t deadline = 0;
        if (req.timeout_ns > 0) nanoseconds_to_deadline((uint64_t)req.timeout_ns, &deadline);
        int err = 0;
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) { IOLockUnlock(fLock); return ENXIO; }
        int idx = findHandleIndexLocked(st.syncobjs, req.handle);
        if (idx < 0) { IOLockUnlock(fLock); return ENOENT; }
        const uint64_t myGen = st.syncobjs[idx].gen;
        for (;;) {
            if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) { err = ENXIO; break; }
            HandleEntry &he = st.syncobjs[idx];
            if (!he.used || he.id != req.handle || he.gen != myGen) { err = ENOENT; break; }
            if (st.syncStates[idx].isSignaled(req.target_value)) { req.signaled = 1; break; }
            if (req.timeout_ns == 0) break;
            int wr = IOLockSleepDeadline(fLock, &st.syncobjs[idx], deadline, THREAD_INTERRUPTIBLE);
            if (wr == THREAD_INTERRUPTED) { err = EINTR; break; }
            if (wr == THREAD_TIMED_OUT) {
                if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) == 0 && he.used &&
                    he.id == req.handle && he.gen == myGen &&
                    st.syncStates[idx].isSignaled(req.target_value)) {
                    req.signaled = 1;
                }
                break;
            }
        }
        IOLockUnlock(fLock);
        if (err == 0) *(struct nmx_xe_syncobj_wait *)outBuf = req;
        return err;
    }

    case NMX_XE_UC_SEL_TELEMETRY: {
        struct nmx_xe_telemetry tel{};
        tel.temp_c = -1;
        IOLockLock(gLock);
        if (fSlot < 0 || fSlot >= kMaxDevices || !gSlots[fSlot].used || gSlots[fSlot].gone) {
            IOLockUnlock(gLock);
            return ENXIO;
        }
        // Only expose global counters to privileged callers.
        if (fPrivileged) {
            tel.active_clients = gSlots[fSlot].open_refs + gActiveUserClients;
            tel.allocated_sysmem_bytes = gGlobalAllocBytes;
        }
        IOLockUnlock(gLock);
        if (!fPrivileged) {
            IOLockLock(fLock);
            tel.active_clients = 1;
            tel.allocated_sysmem_bytes = st.alloc_bytes;
            IOLockUnlock(fLock);
        }
        *(struct nmx_xe_telemetry *)outBuf = tel;
        return 0;
    }

    case NMX_XE_UC_SEL_EXEC: {
        const auto *req = (const struct nmx_xe_exec *)inBuf;
        if (nmx_xe_validate_exec(req) != 0) return EINVAL;

        // Pre-check closed state & queue handle before copying user memory.
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) { IOLockUnlock(fLock); return ENXIO; }
        if (findHandleIndexLocked(st.queues, req->queue_id) < 0) { IOLockUnlock(fLock); return ENOENT; }
        IOLockUnlock(fLock);

        // Read user arrays strictly outside fLock via IOMemoryDescriptor (zero stack VLAs).
        uint64_t batchAddrs[NMX_XE_MAX_BATCHES];
        const size_t batchBytes = (size_t)req->num_batch_addrs * sizeof(uint64_t);
        {
            IOMemoryDescriptor *bmd = IOMemoryDescriptor::withAddressRange(
                (mach_vm_address_t)req->batch_addrs_ptr, (mach_vm_size_t)batchBytes, kIODirectionOut, fTask);
            if (!bmd) return EINVAL;
            IOReturn pr = bmd->prepare(kIODirectionOut);
            if (pr != kIOReturnSuccess) { bmd->release(); return EFAULT; }
            IOByteCount got = bmd->readBytes(0, batchAddrs, batchBytes);
            bmd->complete(kIODirectionOut);
            bmd->release();
            if (got != batchBytes) return EFAULT;
        }

        struct nmx_xe_sync *syncs = nullptr;
        size_t syncBytes = 0;
        if (req->num_syncs > 0) {
            syncBytes = (size_t)req->num_syncs * sizeof(struct nmx_xe_sync);
            syncs = (struct nmx_xe_sync *)IOMalloc(syncBytes);
            if (!syncs) return ENOMEM;
            IOMemoryDescriptor *smd = IOMemoryDescriptor::withAddressRange(
                (mach_vm_address_t)req->syncs_ptr, (mach_vm_size_t)syncBytes, kIODirectionOut, fTask);
            if (!smd) { IOFree(syncs, syncBytes); return EINVAL; }
            IOReturn pr = smd->prepare(kIODirectionOut);
            if (pr != kIOReturnSuccess) { smd->release(); IOFree(syncs, syncBytes); return EFAULT; }
            IOByteCount got = smd->readBytes(0, syncs, syncBytes);
            smd->complete(kIODirectionOut);
            smd->release();
            if (got != syncBytes) { IOFree(syncs, syncBytes); return EFAULT; }
        }

        int err = 0;
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) err = ENXIO;
        else {
            int qIdx = findHandleIndexLocked(st.queues, req->queue_id);
            if (qIdx < 0) err = ENOENT;
            else {
                uint32_t vmId = st.queues[qIdx].vm_id;
                int vrc = xe::core::validateExecBatchesAndEmit(
                    st.vmTable, vmId, batchAddrs, req->num_batch_addrs, &st.dryRunRing);
                if (vrc == -3) err = ENOENT;
                else if (vrc != 0) err = EINVAL;
                else if (syncs) {
                    err = validateExecSyncsLocked(st.syncobjs, st.syncStates,
                                                  syncs, req->num_syncs, false, zeroOwner);
                }
            }
        }
        IOLockUnlock(fLock);
        if (syncs) IOFree(syncs, syncBytes);
        if (err != 0) return err;
        // Opt-in -nmxesubmit dispatches batch[0] through wired DMA + ELSP; default returns ENOTSUP.
        return executeDryOrHwSubmit(fSlot, batchAddrs[0]);
    }
    case NMX_XE_UC_SEL_IOSURF_IMPORT: {
        const auto *req = (const struct nmx_xe_iosurface_import *)inBuf;
        uint64_t planeBytes = 0;
        if (xe::iosurf::computePlaneSizeBytes(req, &planeBytes) != 0) return EINVAL;
        int err = 0;
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) err = ENXIO;
        else {
            err = validateIosurfImportLocked(st.bos, kMaxClientBOs, req, false, zeroOwner);
            if (err == 0 && req->bo_handle != 0 && st.bridgeTable) {
                nmx_nvmtl_vram_rec rec{};
                int brc = st.bridgeTable->importSurface(req, req->bo_handle, &rec);
                if (brc == -3) err = EEXIST;
                else if (brc == -4) err = ENOSPC;
                else if (brc != 0) err = EINVAL;
            }
        }
        IOLockUnlock(fLock);
        return (err == 0) ? ENOTSUP : err;
    }
    case NMX_XE_UC_SEL_IOSURF_DIRTY: {
        const auto *req = (const struct nmx_xe_iosurface_dirty *)inBuf;
        if (nmx_xe_validate_iosurface_dirty(req) != 0) return EINVAL;
        int err = 0;
        IOLockLock(fLock);
        if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) err = ENXIO;
        else {
            err = validateIosurfDirtyLocked(st.syncobjs, req, false, zeroOwner);
            if (err == 0 && st.bridgeTable &&
                st.bridgeTable->findIndex(req->surface_id, req->plane) >= 0) {
                uint32_t dirtyGen = 0;
                (void)st.bridgeTable->markDirty(req, &dirtyGen);
            }
        }
        IOLockUnlock(fLock);
        return (err == 0) ? ENOTSUP : err;
    }
    default:
        return ENOTTY;
    }
}

IOReturn NMIntelXeUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args,
                                             IOExternalMethodDispatch *, OSObject *, void *) {
    if (!args || !fLock || !fState) return kIOReturnBadArgument;
    if (args->scalarInputCount != 0 || args->scalarOutputCount != 0 ||
        args->structureInputDescriptor != nullptr || args->structureOutputDescriptor != nullptr ||
        args->asyncWakePort != MACH_PORT_NULL || args->asyncReferenceCount != 0) {
        return kIOReturnBadArgument;
    }
    struct nmx_xe_uc_spec sp{};
    if (nmx_xe_uc_spec_for(selector, &sp) != 0) return kIOReturnUnsupported;
    if (args->structureInputSize != sp.in_size || args->structureOutputSize != sp.out_size) {
        return kIOReturnBadArgument;
    }
    if ((sp.in_size > 0 && !args->structureInput) || (sp.out_size > 0 && !args->structureOutput)) {
        return kIOReturnBadArgument;
    }

    // Hold an OSObject retain for the duration of dispatch so free() cannot run
    // out from under this thread even if closeAndDrain() hits its 10s deadline.
    retain();

    IOLockLock(fLock);
    if (__atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0 || isInactive()) {
        IOLockUnlock(fLock);
        release();
        return kIOReturnNotAttached;
    }
    fInFlight++;
    IOLockUnlock(fLock);

    int err = dispatchSelector(selector, args->structureInput, args->structureOutput);

    IOLockLock(fLock);
    if (fInFlight > 0) fInFlight--;
    if (fInFlight == 0 && __atomic_load_n(&fClosed, __ATOMIC_SEQ_CST) != 0) {
        IOLockWakeup(fLock, &fInFlight, false);
    }
    IOLockUnlock(fLock);
    release();
    return errnoToIORet(err);
}

extern "C" kern_return_t nmxe_drm_start(kmod_info_t *, void *) {
    if (version_major != 24 && version_major != 25) return KERN_FAILURE;
    configureBudgetsFromHostRam();
    gLock = IOLockAlloc();
    if (!gLock) return KERN_FAILURE;
    NMXE_LOG("budgets configured for %llu MiB host RAM: global=%llu MiB per_client=%llu MiB scanout=%llu MiB",
             (unsigned long long)(max_mem / kMiB),
             (unsigned long long)(gGlobalBudgetBytes / kMiB),
             (unsigned long long)(gPerClientBudgetBytes / kMiB),
             (unsigned long long)(gMaxScanoutBytes / kMiB));
    __atomic_store_n(&gUnloading, 0u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&gInFlight, 0u, __ATOMIC_SEQ_CST);
    gActiveServices = 0;
    gActiveUserClients = 0;
    gGlobalAllocBytes = 0;
    gMajor = cdevsw_add(-1, &gCdevsw);
    if (gMajor < 0) { IOLockFree(gLock); gLock = nullptr; return KERN_FAILURE; }
    sysctl_register_oid(&sysctl__debug_nmxaccel_primary);
    gSysctlRegistered = true;
    return KERN_SUCCESS;
}

extern "C" kern_return_t nmxe_drm_stop(kmod_info_t *, void *) {
    if (!gLock) return KERN_SUCCESS;
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&gUnloading, &expected, 1u, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
        return KERN_FAILURE;
    }
    if (__atomic_load_n(&gInFlight, __ATOMIC_SEQ_CST) != 0) {
        __atomic_store_n(&gUnloading, 0u, __ATOMIC_SEQ_CST);
        return KERN_FAILURE;
    }
    IOLockLock(gLock);
    bool busy = (gActiveServices > 0) || (gActiveUserClients > 0) ||
                (__atomic_load_n(&gInFlight, __ATOMIC_SEQ_CST) != 0);
    for (int i = 0; !busy && i < 2 * kMaxDevices; i++) if (gMinorOpen[i] > 0) busy = true;
    for (int i = 0; !busy && i < kMaxDevices; i++) {
        if (gSlots[i].used && (!gSlots[i].gone || gSlots[i].open_refs > 0 || hasLiveReservationLocked(gSlots[i]))) {
            busy = true;
        }
    }
    IOLockUnlock(gLock);
    if (busy) {
        __atomic_store_n(&gUnloading, 0u, __ATOMIC_SEQ_CST);
        return KERN_FAILURE;
    }

    if (cdevsw_remove(gMajor, &gCdevsw) < 0) {
        __atomic_store_n(&gUnloading, 0u, __ATOMIC_SEQ_CST);
        return KERN_FAILURE;
    }
    if (gSysctlRegistered) { sysctl_unregister_oid(&sysctl__debug_nmxaccel_primary); gSysctlRegistered = false; }
    gMajor = -1;
    IOLock *lockToFree = gLock;
    gLock = nullptr;
    IOLockFree(lockToFree);
    return KERN_SUCCESS;
}

extern "C" { KMOD_EXPLICIT_DECL(org.intelxe.NMIntelXeDRM, "0.3.0", nmxe_drm_start, nmxe_drm_stop) }
