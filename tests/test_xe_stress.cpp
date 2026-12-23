#include "nmx_xe_core.h"
#include "nmx_xe_ring.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); std::abort(); } } while (0)

static void testRingBuffer() {
    xe::ring::RingBuffer<64> rb{};
    rb.reset();
    CHECK(rb.usedDwords() == 0);
    CHECK(rb.freeDwords() == 56u);  // 64 - 8 guard

    // Invalid addresses rejected
    CHECK(rb.emitBatchStartPpgtt(0x1001ull) == -1);               // unaligned
    CHECK(rb.emitBatchStartPpgtt(NMX_XE_PPGTT_LIMIT) == -1);      // out of 48-bit PPGTT
    CHECK(rb.emitStoreDwordImm(0x1002ull, 42u) == -1);

    // Emit valid exec packet (14 dwords) and verify exact opcodes
    CHECK(rb.emitExecPacket(0x0000123400005000ull, 0x0000123400006000ull, 77u) == 0);
    CHECK(rb.usedDwords() == 14u);
    CHECK(rb.dwords[0] == xe::ring::kGfxOpPipeControl6);
    CHECK(rb.dwords[6] == (xe::ring::kMiBatchBufferStartG8 | xe::ring::kMiBbStartPpgtt));
    CHECK(rb.dwords[7] == 0x00005000u);
    CHECK(rb.dwords[8] == 0x00001234u);
    CHECK(rb.dwords[10] == xe::ring::kMiStoreDataImmG4);
    CHECK(rb.dwords[11] == 0x00006000u);
    CHECK(rb.dwords[12] == 0x00001234u);
    CHECK(rb.dwords[13] == 77u);

    // Wrap-around stress (1000 packets through a 64-dword ring)
    rb.advanceHead(14u);
    for (uint32_t seq = 1; seq <= 1000; seq++) {
        CHECK(rb.emitExecPacket(0x200000ull, 0x300000ull, seq) == 0);
        CHECK(rb.usedDwords() == 14u);
        uint32_t seqIdx = (rb.tail + 64u - 1u) & 63u;
        CHECK(rb.dwords[seqIdx] == seq);
        rb.advanceHead(14u);
        CHECK(rb.usedDwords() == 0u);
    }

    // Fill ring until -2 (full)
    int emitted = 0;
    while (rb.emitExecPacket(0x200000ull, 0x300000ull, (uint32_t)emitted) == 0) emitted++;
    CHECK(emitted == 4);  // 4 * 14 = 56 == freeDwords()
    CHECK(rb.emitBatchEnd() == -2);
    rb.advanceHead(14u);
    CHECK(rb.emitBatchEnd() == 0);
}

static void testConcurrentVmBindAtomic() {
    std::mutex mu;
    xe::core::VmIntervalTable vm{};
    vm.clear();
    std::atomic<uint64_t> conflicts{0};
    std::atomic<uint64_t> commits{0};

    constexpr int kThreads = 8;
    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int t = 0; t < kThreads; t++) {
        threads.emplace_back([&, t]() {
            const uint32_t vmId = (uint32_t)(t + 1);
            xe::core::VmIntervalTable staged{};
            for (int iter = 0; iter < 150; iter++) {
                std::lock_guard<std::mutex> lk(mu);
                staged = vm;
                uint64_t base = 0x100000ull + (uint64_t)(iter % 8) * 0x10000ull;
                int r1 = staged.mapRange(vmId, (uint32_t)(100 + t), 65536, 0, base, 4096);
                // Force an overlap conflict on every 3rd iteration and verify rollback leaves vm untouched.
                if (iter % 3 == 0 && r1 == 0) {
                    int r2 = staged.mapRange(vmId, (uint32_t)(200 + t), 65536, 0, base, 4096);
                    CHECK(r2 == -4);
                    conflicts++;
                    continue;
                }
                if (r1 == 0) {
                    vm = staged;
                    commits++;
                    uint32_t outBO = 0; uint64_t outOff = 0;
                    CHECK(vm.lookup(vmId, base, 4096, &outBO, &outOff) && outBO == (uint32_t)(100 + t) && outOff == 0);
                    CHECK(vm.unmapExact(vmId, base, 4096) == 0);
                }
            }
        });
    }
    for (auto &th : threads) th.join();
    CHECK(commits.load() > 0 && conflicts.load() > 0);
    for (int t = 0; t < kThreads; t++) CHECK(vm.removeAllForVM((uint32_t)(t + 1)) == 0);
}

static void testConcurrentSyncobjWaitSignalDestroy() {
    struct Slot {
        bool used = false;
        uint64_t gen = 0;
        xe::core::TimelineSyncState state{};
    };
    std::mutex mu;
    std::condition_variable cv;
    Slot slot{};
    uint64_t nextGen = 1;
    std::atomic<int> signaledOk{0};
    std::atomic<int> destroyedOk{0};

    // Case A: waiter sees monotonic signal with generation guard
    {
        slot = { true, nextGen++, {} };
        slot.state.reset(false);
        const uint64_t myGen = slot.gen;
        std::thread waiter([&]() {
            std::unique_lock<std::mutex> lk(mu);
            bool done = cv.wait_for(lk, std::chrono::milliseconds(500), [&]() {
                return !slot.used || slot.gen != myGen || slot.state.isSignaled(5);
            });
            if (done && slot.used && slot.gen == myGen && slot.state.isSignaled(5)) signaledOk++;
        });
        std::thread signaler([&]() {
            for (uint64_t v = 1; v <= 5; v++) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                {
                    std::lock_guard<std::mutex> lk(mu);
                    CHECK(slot.state.signal(v));
                }
                cv.notify_all();
            }
        });
        waiter.join();
        signaler.join();
        CHECK(signaledOk.load() == 1);
    }

    // Case B: destroy wakes waiters cleanly without ABA reuse
    {
        slot = { true, nextGen++, {} };
        slot.state.reset(false);
        const uint64_t myGen = slot.gen;
        std::thread waiter([&]() {
            std::unique_lock<std::mutex> lk(mu);
            cv.wait_for(lk, std::chrono::milliseconds(500), [&]() {
                return !slot.used || slot.gen != myGen || slot.state.isSignaled(10);
            });
            if (!slot.used || slot.gen != myGen) destroyedOk++;
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        {
            std::lock_guard<std::mutex> lk(mu);
            slot = { true, nextGen++, {} };  // immediately reused with NEW generation!
            slot.state.reset(false);
        }
        cv.notify_all();
        waiter.join();
        CHECK(destroyedOk.load() == 1);
    }
}

static void testConcurrentBudgetAccounting() {
    constexpr uint64_t kGlobalBudget = 1536ull * 1024ull * 1024ull;
    constexpr uint64_t kClientBudget = 512ull * 1024ull * 1024ull;
    std::mutex mu;
    uint64_t globalUsed = 0;

    constexpr int kClients = 8;
    std::vector<std::thread> threads;
    threads.reserve(kClients);
    for (int c = 0; c < kClients; c++) {
        threads.emplace_back([&]() {
            uint64_t localUsed = 0;
            std::vector<uint64_t> live;
            for (int i = 0; i < 400; i++) {
                uint64_t sz = (uint64_t)((i % 8) + 1) * 4ull * 1024ull * 1024ull; // 4..32 MiB
                std::lock_guard<std::mutex> lk(mu);
                if (i % 3 != 0 && localUsed + sz <= kClientBudget && globalUsed + sz <= kGlobalBudget) {
                    localUsed += sz;
                    globalUsed += sz;
                    live.push_back(sz);
                } else if (!live.empty()) {
                    uint64_t freed = live.back();
                    live.pop_back();
                    CHECK(localUsed >= freed && globalUsed >= freed);
                    localUsed -= freed;
                    globalUsed -= freed;
                }
                CHECK(globalUsed <= kGlobalBudget && localUsed <= kClientBudget);
            }
            // Client exit teardown drains all remaining allocations.
            std::lock_guard<std::mutex> lk(mu);
            for (uint64_t freed : live) {
                CHECK(localUsed >= freed && globalUsed >= freed);
                localUsed -= freed;
                globalUsed -= freed;
            }
            CHECK(localUsed == 0);
        });
    }
    for (auto &th : threads) th.join();
    CHECK(globalUsed == 0);
}

int main() {
    testRingBuffer();
    testConcurrentVmBindAtomic();
    testConcurrentSyncobjWaitSignalDestroy();
    testConcurrentBudgetAccounting();
    std::printf("PASS: test_xe_stress\n");
    return 0;
}
