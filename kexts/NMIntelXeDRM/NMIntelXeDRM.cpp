// NMIntelXeDRM.cpp — Hardened XNU DRM/render-node kext implementing nmx_xe_uapi.h v1.1 for Intel Tiger Lake (8086:9A49)
// Derived from NullMoth's NMDRM / NVRMLegacy pattern (GPL-3.0-only).
// Sits in its own IOMatchCategory (NMIntelXeDRM) so it NEVER competes with WhateverXe / AppleIntelTGLGraphics.
// Stage 2 (post-review hardened):
//   - Atomic gInFlight + gUnloading + gActiveServices unload gate (no gLock UAF; drained through release)
//   - ClientId = (pid, proc_starttime) blocks PID-reuse hijacking across exiting clients
//     (Note: true per-fd close teardown on a shared 0666 node requires migrating to IOUserClient in Stage 3.)
//   - kIOMapUnique per BO_MAP (no shared IOMemoryMap teardown under sibling callers) + matching cache mode on alloc
//   - Privileged-only NMX_XE_BO_FLAG_SCANOUT (prevents unprivileged contiguous wired memory DoS)
//   - Module-global gNextGen + sync_waiters prevent cross-device stop()->start() ABA in SYNCOBJ_WAIT
//   - Small-batch (16) teardown loop keeps XNU kernel stack frames minimal (< 512 B)
//   - Atomic VM_BIND (heap copyin + per-slot stagedVm + atomic sync_out validation/signal)
//   - EXEC / IOSURF_IMPORT / IOSURF_DIRTY validate strictly and return ENOTSUP until Stage 3 HW CS submission
// SPDX-License-Identifier: GPL-3.0-only
#include <IOKit/IOLib.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOMapTypes.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/pci/IOPCIDevice.h>
#include <kern/clock.h>
#include <kern/kern_types.h>
#include <kern/task.h>
#include <libkern/version.h>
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
           "1 when NMIntelXeDRM owns WindowServer primary scanout (0 until Phase 2/3 complete)");
static bool gSysctlRegistered = false;

static constexpr int kMaxDevices = 4;
static constexpr int kRenderMinorBase = 128;
static constexpr int kMaxBOs = 256;
static constexpr int kMaxMaps = 128;
static constexpr int kMaxHandles = 64;
static constexpr int kReleaseBatch = 16;   // keeps XNU kernel stack frames small (< 512 B)
static constexpr uint64_t kDefaultSysmemBudget = 1536ull * 1024ull * 1024ull;  // 8 GB-safe ceiling
static constexpr uint64_t kPerClientBudget = 512ull * 1024ull * 1024ull;       // prevents single-client OOM

static const char kDriverName[] = "nmx_xe";
static const char kDriverDate[] = "20261223";
static const char kDriverDesc[] = "Intel Xe-LP Tiger Lake XNU DRM (Stage 2 UAPI v1.1)";

// Non-reusable client identity preventing PID-reuse hijacking across exiting processes.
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
    bool reserved;          // true while withOptions() runs outside gLock
    uint32_t handle;        // 0 while reserved or free
    uint32_t flags;
    uint32_t vm_id;         // 0 = global/shared, else bound to this VM
    ClientId owner;
    uint64_t gen;           // module-global unique reservation token
    uint64_t size_bytes;
    IOBufferMemoryDescriptor *mem;
};

struct BOMapEntry {
    bool used;
    bool reserved;          // true while createMappingInTask() runs outside gLock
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
    uint32_t extra;         // vm: flags, queue: engine_class, syncobj: init flags
    uint32_t vm_id;         // queue: bound vm_id (prevents dangling VM_DESTROY)
    uint32_t priority;      // queue: NMX_XE_PRIO_*
    ClientId owner;
    uint64_t gen;           // module-global ABA guard for threads sleeping in SYNCOBJ_WAIT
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
    uint32_t open_refs;     // refcounted across cardN + renderDN opens
    uint32_t sync_waiters;  // threads currently blocked in SYNCOBJ_WAIT on this slot
    BOEntry bos[kMaxBOs];
    BOMapEntry maps[kMaxMaps];
    HandleEntry vms[kMaxHandles];
    HandleEntry queues[kMaxHandles];
    HandleEntry syncobjs[kMaxHandles];
    xe::core::TimelineSyncState syncStates[kMaxHandles];
    xe::core::VmIntervalTable vmTable;
    xe::core::VmIntervalTable *stagedVm;  // single per-slot heap buffer for atomic VM_BIND
};

static XeSlot gSlots[kMaxDevices];
static uint32_t gMinorOpen[2 * kMaxDevices];
static IOLock *gLock = nullptr;
static int gMajor = -1;
static volatile uint32_t gInFlight = 0;
static volatile uint32_t gUnloading = 0;
static uint32_t gActiveServices = 0;
static uint64_t gNextGen = 1;  // module-global, never reset by slot bzero()

static int openIndex(int minor) { return minor >= kRenderMinorBase ? kMaxDevices + (minor - kRenderMinorBase) : minor; }
static int slotForMinor(int minor) {
    if (minor >= kRenderMinorBase) minor -= kRenderMinorBase;
    return (minor >= 0 && minor < kMaxDevices) ? minor : -1;
}

// Atomic entry/exit bracketing EVERY cdevsw callback BEFORE touching gLock.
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

static bool hasHandleId(const HandleEntry *arr, uint32_t id) {
    for (int i = 0; i < kMaxHandles; i++) if (arr[i].used && arr[i].id == id) return true;
    return false;
}

static bool hasBOHandle(const BOEntry *arr, uint32_t h) {
    for (int i = 0; i < kMaxBOs; i++) if (arr[i].used && !arr[i].reserved && arr[i].handle == h) return true;
    return false;
}

static uint32_t allocUniqueBOIdLocked(XeSlot &sl) {
    for (int attempt = 0; attempt < 1024; attempt++) {
        uint32_t id = ++sl.next_bo_id;
        if (id != 0 && !hasBOHandle(sl.bos, id)) return id;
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

static int findBOIndexLocked(const XeSlot &sl, uint32_t bo_handle) {
    if (bo_handle == 0) return -1;
    for (int i = 0; i < kMaxBOs; i++) {
        if (sl.bos[i].used && !sl.bos[i].reserved && sl.bos[i].handle == bo_handle) return i;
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

static bool vmReferencedByQueueLocked(const XeSlot &sl, uint32_t vm_id) {
    for (int i = 0; i < kMaxHandles; i++) {
        if (sl.queues[i].used && sl.queues[i].vm_id == vm_id) return true;
    }
    return false;
}

static bool hasLiveReservationLocked(const XeSlot &sl) {
    if (sl.sync_waiters > 0) return true;
    for (int i = 0; i < kMaxBOs; i++) if (sl.bos[i].used) return true;
    for (int i = 0; i < kMaxMaps; i++) if (sl.maps[i].used) return true;
    return false;
}

static void clearBOEntryLocked(BOEntry &e) {
    e = {};
}

static void clearMapEntryLocked(BOMapEntry &m) {
    m = {};
}

static void wakeAllSyncobjsLocked(XeSlot &sl) {
    for (int i = 0; i < kMaxHandles; i++) {
        if (sl.syncobjs[i].used) {
            IOLockWakeup(gLock, &sl.syncobjs[i], false);
        }
    }
}

static void releaseBatch(IOMemoryMap **maps, int mapCount, IOBufferMemoryDescriptor **bos, int boCount) {
    for (int i = 0; i < mapCount; i++) {
        if (maps[i]) maps[i]->release();  // kIOMapUnique: releasing drops the sole ref and unmaps safely
    }
    for (int i = 0; i < boCount; i++) {
        if (bos[i]) bos[i]->release();
    }
}

// Drains up to kReleaseBatch non-reserved maps for a BO (or all when bo_handle == 0).
static int detachMapsBatchLocked(XeSlot &sl, uint32_t bo_handle, uint64_t bo_gen, IOMemoryMap **outMaps, int maxOut) {
    int count = 0;
    for (int i = 0; i < kMaxMaps && count < maxOut; i++) {
        BOMapEntry &m = sl.maps[i];
        if (!m.used || m.reserved) continue;
        if (bo_handle != 0 && (m.bo_handle != bo_handle || m.bo_gen != bo_gen)) continue;
        if (m.map) outMaps[count++] = m.map;
        clearMapEntryLocked(m);
    }
    return count;
}

// Drains all non-reserved maps and BOs in small stack batches (releases strictly outside gLock).
static void drainSlotLockedAndUnlock(int s, bool finalizeSlot) {
    for (;;) {
        IOMemoryMap *maps[kReleaseBatch];
        int mc = detachMapsBatchLocked(gSlots[s], 0, 0, maps, kReleaseBatch);
        if (mc == 0) break;
        IOLockUnlock(gLock);
        releaseBatch(maps, mc, nullptr, 0);
        IOLockLock(gLock);
    }
    for (;;) {
        IOBufferMemoryDescriptor *bos[kReleaseBatch];
        int bc = 0;
        for (int i = 0; i < kMaxBOs && bc < kReleaseBatch; i++) {
            BOEntry &e = gSlots[s].bos[i];
            if (e.used && !e.reserved) {
                if (e.mem) bos[bc++] = e.mem;
                clearBOEntryLocked(e);
            }
        }
        if (bc == 0) break;
        IOLockUnlock(gLock);
        releaseBatch(nullptr, 0, bos, bc);
        IOLockLock(gLock);
    }
    XeSlot &sl = gSlots[s];
    uint64_t remaining = 0;
    for (int i = 0; i < kMaxBOs; i++) if (sl.bos[i].used) remaining += sl.bos[i].size_bytes;
    sl.alloc_bytes = remaining;
    sl.vmTable.clear();
    wakeAllSyncobjsLocked(sl);
    for (int i = 0; i < kMaxHandles; i++) {
        sl.vms[i] = {};
        sl.queues[i] = {};
        sl.syncobjs[i] = {};
        sl.syncStates[i].reset(false);
    }
    xe::core::VmIntervalTable *stagedToFree = nullptr;
    if (finalizeSlot && sl.gone && !hasLiveReservationLocked(sl)) {
        stagedToFree = sl.stagedVm;
        sl.stagedVm = nullptr;
        sl.used = false;
    }
    IOLockUnlock(gLock);
    if (stagedToFree) IOFree(stagedToFree, sizeof(*stagedToFree));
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
    if (gSlots[s].open_refs == 0) {
        // Keeps gInFlight elevated across ALL detached map/BO releases!
        drainSlotLockedAndUnlock(s, true);
    } else {
        IOLockUnlock(gLock);
    }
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

static int nmx_ioctl_inner(int s, u_long cmd, caddr_t data, struct proc *p) {
    ClientId caller{};
    if (!getCallerId(p, &caller)) return ESRCH;

    IOLockLock(gLock);
    bool live = gSlots[s].used && !gSlots[s].gone;
    nm_drm_pciinfo pci = gSlots[s].pci;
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
        // Static Tiger Lake GT2 (8086:9A49) profile in Stage 2; runtime MMIO/fuse probing arrives in Stage 3.
        auto *info = (struct nmx_xe_device_info *)data;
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
        info->eu_count = 96;
        info->flags = 0;
        info->total_stolen_bytes = 60ull * 1024ull * 1024ull;
        info->usable_sysmem_bytes = kDefaultSysmemBudget;
        info->ppgtt_size_bytes = NMX_XE_PPGTT_LIMIT;
        info->engine_mask = (1u << NMX_XE_ENGINE_RENDER) |
                            (1u << NMX_XE_ENGINE_COPY) |
                            (1u << NMX_XE_ENGINE_VDECODE) |
                            (1u << NMX_XE_ENGINE_VIDEO_ENHANCE);
        info->max_display_heads = 3;
        info->min_freq_mhz = 100;
        info->max_freq_mhz = 1300;
        info->timestamp_freq_hz = 19200000ull;
        return 0;
    }

    case NMX_XE_IOC_BO_CREATE: {
        auto *req = (struct nmx_xe_bo_create *)data;
        if (nmx_xe_validate_bo_create(req) != 0) return EINVAL;
        // Restrict physically contiguous wired scanout allocations to privileged callers.
        if ((req->flags & NMX_XE_BO_FLAG_SCANOUT) && !kauth_cred_issuser(kauth_cred_get())) return EPERM;
        const uint64_t reqSize = req->size_bytes;

        // Match cache mode on allocation AND mapping to prevent x86_64 cache-attribute aliasing.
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
        bool overGlobal = (gSlots[s].alloc_bytes >= gSlots[s].budget_bytes) ||
                          (reqSize > gSlots[s].budget_bytes - gSlots[s].alloc_bytes);
        uint64_t clientUsed = allocBytesForClientLocked(gSlots[s], caller);
        bool overClient = (clientUsed >= kPerClientBudget) || (reqSize > kPerClientBudget - clientUsed);
        int idx = -1;
        for (int i = 0; i < kMaxBOs; i++) if (!gSlots[s].bos[i].used) { idx = i; break; }
        uint64_t myGen = 0;
        if (idx >= 0 && !overGlobal && !overClient) {
            myGen = nextGenLocked();
            gSlots[s].bos[idx].used = true;
            gSlots[s].bos[idx].reserved = true;
            gSlots[s].bos[idx].handle = 0;
            gSlots[s].bos[idx].flags = req->flags;
            gSlots[s].bos[idx].vm_id = req->vm_id;
            gSlots[s].bos[idx].owner = caller;
            gSlots[s].bos[idx].gen = myGen;
            gSlots[s].bos[idx].size_bytes = reqSize;
            gSlots[s].bos[idx].mem = nullptr;
            gSlots[s].alloc_bytes += reqSize;
        }
        IOLockUnlock(gLock);
        if (idx < 0 || overGlobal || overClient) return ENOMEM;

        IOBufferMemoryDescriptor *mem = IOBufferMemoryDescriptor::withOptions(
            opts, (vm_size_t)reqSize, (vm_size_t)NMX_XE_PAGE_SIZE);
        bool keepMem = false;
        int retErr = 0;
        xe::core::VmIntervalTable *stagedToFree = nullptr;
        IOLockLock(gLock);
        BOEntry &e = gSlots[s].bos[idx];
        bool ownsSlot = e.used && e.reserved && e.gen == myGen;
        if (!mem || !ownsSlot || gSlots[s].gone || gSlots[s].open_refs == 0) {
            if (ownsSlot) {
                if (gSlots[s].alloc_bytes >= reqSize) gSlots[s].alloc_bytes -= reqSize;
                else gSlots[s].alloc_bytes = 0;
                clearBOEntryLocked(e);
            }
            if (gSlots[s].gone && gSlots[s].open_refs == 0 && !hasLiveReservationLocked(gSlots[s])) {
                stagedToFree = gSlots[s].stagedVm;
                gSlots[s].stagedVm = nullptr;
                gSlots[s].used = false;
            }
            retErr = !mem ? ENOMEM : ENXIO;
        } else {
            uint32_t h = allocUniqueBOIdLocked(gSlots[s]);
            if (h == 0) {
                if (gSlots[s].alloc_bytes >= reqSize) gSlots[s].alloc_bytes -= reqSize;
                else gSlots[s].alloc_bytes = 0;
                clearBOEntryLocked(e);
                retErr = ENOSPC;
            } else {
                e.reserved = false;
                e.handle = h;
                e.mem = mem;
                req->handle = h;
                req->mmap_offset = 0;  // Honest: XNU maps via NMX_XE_IOC_BO_MAP, not cdevsw.d_mmap
                keepMem = true;
            }
        }
        IOLockUnlock(gLock);
        if (mem && !keepMem) mem->release();
        if (stagedToFree) IOFree(stagedToFree, sizeof(*stagedToFree));
        return retErr;
    }

    case NMX_XE_IOC_BO_MAP: {
        auto *req = (struct nmx_xe_bo_map *)data;
        if (nmx_xe_validate_bo_map(req) != 0) return EINVAL;

        IOBufferMemoryDescriptor *mem = nullptr;
        uint64_t boGen = 0, mapGen = 0, mapLen = 0;
        uint32_t boFlags = 0;
        int mapIdx = -1;
        int err = 0;

        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        int boIdx = findBOIndexLocked(gSlots[s], req->handle);
        if (boIdx < 0) { IOLockUnlock(gLock); return ENOENT; }
        BOEntry &bo = gSlots[s].bos[boIdx];
        if (!bo.owner.sameAs(caller)) { IOLockUnlock(gLock); return EPERM; }
        if (!bo.mem || req->offset >= bo.size_bytes || req->length > bo.size_bytes - req->offset) {
            IOLockUnlock(gLock);
            return EINVAL;
        }
        for (int i = 0; i < kMaxMaps; i++) {
            if (!gSlots[s].maps[i].used) { mapIdx = i; break; }
        }
        if (mapIdx < 0) { IOLockUnlock(gLock); return ENOMEM; }

        boGen = bo.gen;
        boFlags = bo.flags;
        mapLen = req->length ? req->length : (bo.size_bytes - req->offset);
        mem = bo.mem;
        mem->retain();
        mapGen = nextGenLocked();
        gSlots[s].maps[mapIdx] = { true, true, req->handle, caller, boGen, mapGen, 0, nullptr };
        IOLockUnlock(gLock);

        IOMemoryMap *umap = mem->createMappingInTask(
            current_task(), 0, mapOptionsForBO(boFlags, req->flags),
            (IOByteCount)req->offset, (IOByteCount)mapLen);
        bool keepMap = false;
        xe::core::VmIntervalTable *stagedToFree = nullptr;

        IOLockLock(gLock);
        BOMapEntry &m = gSlots[s].maps[mapIdx];
        bool ownsMapSlot = m.used && m.reserved && m.map_gen == mapGen;
        int liveBoIdx = findBOIndexLocked(gSlots[s], req->handle);
        bool boStillAlive = (liveBoIdx >= 0 && gSlots[s].bos[liveBoIdx].gen == boGen &&
                             gSlots[s].bos[liveBoIdx].owner.sameAs(caller));
        if (!umap || !ownsMapSlot || !boStillAlive || gSlots[s].gone || gSlots[s].open_refs == 0) {
            if (ownsMapSlot) clearMapEntryLocked(m);
            if (gSlots[s].gone && gSlots[s].open_refs == 0 && !hasLiveReservationLocked(gSlots[s])) {
                stagedToFree = gSlots[s].stagedVm;
                gSlots[s].stagedVm = nullptr;
                gSlots[s].used = false;
            }
            err = !umap ? ENOMEM : (gSlots[s].gone ? ENXIO : ENOENT);
        } else {
            m.reserved = false;
            m.user_addr = (uint64_t)umap->getAddress();
            m.map = umap;
            req->user_addr = m.user_addr;
            keepMap = true;
        }
        IOLockUnlock(gLock);

        if (umap && !keepMap) umap->release();
        mem->release();
        if (stagedToFree) IOFree(stagedToFree, sizeof(*stagedToFree));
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
                toRelease = m.map;
                clearMapEntryLocked(m);
                err = 0;
                break;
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
        int idx = findBOIndexLocked(gSlots[s], req->handle);
        if (idx >= 0) {
            BOEntry &e = gSlots[s].bos[idx];
            if (!e.owner.sameAs(caller)) {
                err = EPERM;
            } else {
                boGen = e.gen;
                gSlots[s].vmTable.removeAllForBO(e.handle);
                boToRelease = e.mem;
                if (gSlots[s].alloc_bytes >= e.size_bytes) gSlots[s].alloc_bytes -= e.size_bytes;
                else gSlots[s].alloc_bytes = 0;
                clearBOEntryLocked(e);
                err = 0;
                // Drain maps in small batches outside gLock before releasing BO descriptor.
                for (;;) {
                    IOMemoryMap *maps[kReleaseBatch];
                    int mc = detachMapsBatchLocked(gSlots[s], req->handle, boGen, maps, kReleaseBatch);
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
                    req->vm_id = id;
                    err = 0;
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
            else if (vmReferencedByQueueLocked(gSlots[s], req->vm_id)) err = EBUSY;
            else {
                gSlots[s].vmTable.removeAllForVM(req->vm_id);
                gSlots[s].vms[idx] = {};
                err = 0;
            }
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
        if (err != 0) {
            IOFree(entries, entryBytes);
            return err;
        }
        for (uint32_t i = 0; i < req->num_entries; i++) {
            if (nmx_xe_validate_vm_bind_entry(&entries[i]) != 0) {
                IOFree(entries, entryBytes);
                return EINVAL;
            }
        }

        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) {
            err = ENXIO;
        } else if (!gSlots[s].stagedVm) {
            err = ENOMEM;
        } else {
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
                    int boIdx = findBOIndexLocked(gSlots[s], e.bo_handle);
                    if (boIdx < 0) { err = ENOENT; break; }
                    BOEntry &bo = gSlots[s].bos[boIdx];
                    if (!bo.owner.sameAs(caller)) { err = EPERM; break; }
                    if (bo.vm_id != 0 && bo.vm_id != req->vm_id) { err = EINVAL; break; }
                    int rc = staged->mapRange(req->vm_id, e.bo_handle, bo.size_bytes,
                                              e.bo_offset, e.gpu_va, e.size_bytes);
                    if (rc != 0) { err = (rc == -5) ? ENOMEM : EINVAL; break; }
                } else if (e.op == NMX_XE_VM_BIND_UNMAP) {
                    int rc = staged->unmapExact(req->vm_id, e.gpu_va, e.size_bytes);
                    if (rc != 0) { err = ENOENT; break; }
                } else if (e.op == NMX_XE_VM_BIND_PREFETCH) {
                    int boIdx = findBOIndexLocked(gSlots[s], e.bo_handle);
                    if (boIdx < 0) { err = ENOENT; break; }
                    BOEntry &bo = gSlots[s].bos[boIdx];
                    if (!bo.owner.sameAs(caller)) { err = EPERM; break; }
                    if (bo.vm_id != 0 && bo.vm_id != req->vm_id) { err = EINVAL; break; }
                    if (e.bo_offset > bo.size_bytes || e.size_bytes > bo.size_bytes - e.bo_offset) {
                        err = EINVAL;
                        break;
                    }
                }
            }
            // Validate optional sync_out BEFORE committing staged VM table (100% atomic).
            int syncIdx = -1;
            if (err == 0 && req->sync_out_handle != 0) {
                syncIdx = findHandleIndexLocked(gSlots[s].syncobjs, req->sync_out_handle);
                if (syncIdx < 0) err = ENOENT;
                else if (!gSlots[s].syncobjs[syncIdx].owner.sameAs(caller)) err = EPERM;
                else if (!gSlots[s].syncStates[syncIdx].signal(req->sync_out_value)) err = EINVAL;
            }
            if (err == 0) {
                memcpy(&gSlots[s].vmTable, staged, sizeof(*staged));
                if (syncIdx >= 0) {
                    IOLockWakeup(gLock, &gSlots[s].syncobjs[syncIdx], false);
                }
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
                    req->queue_id = id;
                    err = 0;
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
                    req->handle = id;
                    err = 0;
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
            if (!gSlots[s].syncobjs[idx].owner.sameAs(caller)) {
                err = EPERM;
            } else {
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
            if (!gSlots[s].syncobjs[idx].owner.sameAs(caller)) {
                err = EPERM;
            } else if (!gSlots[s].syncStates[idx].signal(req->value)) {
                err = EINVAL;
            } else {
                IOLockWakeup(gLock, &gSlots[s].syncobjs[idx], false);
                err = 0;
            }
        }
        IOLockUnlock(gLock);
        return err;
    }

    case NMX_XE_IOC_SYNCOBJ_WAIT: {
        auto *req = (struct nmx_xe_syncobj_wait *)data;
        if (nmx_xe_validate_syncobj_wait(req) != 0) return EINVAL;
        req->signaled = 0;

        uint64_t deadline = 0;
        if (req->timeout_ns > 0) {
            nanoseconds_to_deadline((uint64_t)req->timeout_ns, &deadline);
        }

        int err = 0;
        xe::core::VmIntervalTable *stagedToFree = nullptr;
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
            if (gSlots[s].syncStates[idx].isSignaled(req->target_value)) {
                req->signaled = 1;
                err = 0;
                break;
            }
            if (req->timeout_ns == 0) {
                req->signaled = 0;
                err = 0;
                break;
            }
            int wr = IOLockSleepDeadline(gLock, &gSlots[s].syncobjs[idx], deadline, THREAD_INTERRUPTIBLE);
            if (wr == THREAD_INTERRUPTED) {
                err = EINTR;
                break;
            }
            if (wr == THREAD_TIMED_OUT) {
                if (gSlots[s].used && !gSlots[s].gone &&
                    he.used && he.id == req->handle && he.gen == myGen &&
                    gSlots[s].syncStates[idx].isSignaled(req->target_value)) {
                    req->signaled = 1;
                }
                err = 0;
                break;
            }
        }
        if (gSlots[s].sync_waiters > 0) gSlots[s].sync_waiters--;
        if (gSlots[s].gone && gSlots[s].open_refs == 0 && !hasLiveReservationLocked(gSlots[s])) {
            stagedToFree = gSlots[s].stagedVm;
            gSlots[s].stagedVm = nullptr;
            gSlots[s].used = false;
        }
        IOLockUnlock(gLock);
        if (stagedToFree) IOFree(stagedToFree, sizeof(*stagedToFree));
        return err;
    }

    case NMX_XE_IOC_EXEC: {
        auto *req = (struct nmx_xe_exec *)data;
        if (nmx_xe_validate_exec(req) != 0) return EINVAL;
        return ENOTSUP;
    }
    case NMX_XE_IOC_IOSURF_IMPORT: {
        auto *req = (struct nmx_xe_iosurface_import *)data;
        if (nmx_xe_validate_iosurface_import(req) != 0) return EINVAL;
        return ENOTSUP;
    }
    case NMX_XE_IOC_IOSURF_DIRTY: {
        auto *req = (struct nmx_xe_iosurface_dirty *)data;
        if (nmx_xe_validate_iosurface_dirty(req) != 0) return EINVAL;
        return ENOTSUP;
    }

    case NMX_XE_IOC_TELEMETRY: {
        auto *tel = (struct nmx_xe_telemetry *)data;
        bzero(tel, sizeof(*tel));
        IOLockLock(gLock);
        if (!gSlots[s].used || gSlots[s].gone) { IOLockUnlock(gLock); return ENXIO; }
        tel->temp_c = -1;
        tel->active_clients = gSlots[s].open_refs;
        tel->allocated_sysmem_bytes = gSlots[s].alloc_bytes;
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
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
};

OSDefineMetaClassAndStructors(NMIntelXeDRMDevice, IOService)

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

    auto *staged = (xe::core::VmIntervalTable *)IOMallocZero(sizeof(xe::core::VmIntervalTable));
    if (!staged) { IOService::stop(provider); return false; }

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
        IOLockUnlock(gLock);
        IOFree(staged, sizeof(*staged));
        IOService::stop(provider);
        return false;
    }
    int s = -1;
    for (int i = 0; i < kMaxDevices; i++) if (!gSlots[i].used) { s = i; break; }
    if (s >= 0) {
        XeSlot &sl = gSlots[s];
        bzero(&sl, sizeof(sl));
        sl.used = true;
        sl.pci = info;
        sl.budget_bytes = kDefaultSysmemBudget;
        sl.stagedVm = staged;
        sl.vmTable.clear();
        for (int i = 0; i < kMaxHandles; i++) sl.syncStates[i].reset(false);
        snprintf(sl.unique, sizeof(sl.unique), "pci:%04x:%02x:%02x.%u", info.domain, info.bus, info.dev, info.func);
        memcpy(uniqueBuf, sl.unique, sizeof(uniqueBuf));
        gActiveServices++;
    }
    IOLockUnlock(gLock);
    if (s < 0) {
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
        gSlots[s].stagedVm = nullptr;
        gSlots[s].used = false;
        if (gActiveServices > 0) gActiveServices--;
        IOLockUnlock(gLock);
        IOFree(staged, sizeof(*staged));
        fSlot = -1;
        IOService::stop(provider);
        return false;
    }
    IOLockLock(gLock);
    gSlots[s].cardNode = card;
    gSlots[s].renderNode = render;
    IOLockUnlock(gLock);
    NMXE_LOG("attached %04x:%04x (%s) -> /dev/dri/card%d, /dev/dri/renderD%d (budget=%llu MiB)",
             info.vendor_id, info.device_id, uniqueBuf, s, kRenderMinorBase + s,
             (unsigned long long)(kDefaultSysmemBudget / (1024ull * 1024ull)));
    registerService();
    return true;
}

void NMIntelXeDRMDevice::stop(IOService *provider) {
    if (fSlot >= 0 && gLock) {
        void *card = nullptr, *render = nullptr;
        IOLockLock(gLock);
        XeSlot &sl = gSlots[fSlot];
        card = sl.cardNode;
        render = sl.renderNode;
        sl.cardNode = sl.renderNode = nullptr;
        sl.gone = true;
        wakeAllSyncobjsLocked(sl);
        if (sl.open_refs == 0) {
            drainSlotLockedAndUnlock(fSlot, true);
        } else {
            IOLockUnlock(gLock);
        }
        if (card) devfs_remove(card);
        if (render) devfs_remove(render);
        IOLockLock(gLock);
        if (gActiveServices > 0) gActiveServices--;
        IOLockUnlock(gLock);
        fSlot = -1;
    }
    IOService::stop(provider);
}

extern "C" kern_return_t nmxe_drm_start(kmod_info_t *, void *) {
    if (version_major != 24 && version_major != 25) return KERN_FAILURE;
    gLock = IOLockAlloc();
    if (!gLock) return KERN_FAILURE;
    __atomic_store_n(&gUnloading, 0u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&gInFlight, 0u, __ATOMIC_SEQ_CST);
    gActiveServices = 0;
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
    bool busy = (gActiveServices > 0) || (__atomic_load_n(&gInFlight, __ATOMIC_SEQ_CST) != 0);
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

extern "C" { KMOD_EXPLICIT_DECL(org.intelxe.NMIntelXeDRM, "0.2.0", nmxe_drm_start, nmxe_drm_stop) }
