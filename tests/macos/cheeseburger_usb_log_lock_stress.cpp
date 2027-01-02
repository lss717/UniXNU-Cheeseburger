// R2.103 host stress test for split non-blocking locks and bounded logging.
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

#include "CheeseburgerUsbLogDrop.h"
#include "CheeseburgerUsbLogLock.h"
#include "UniXNULogRing.h"

static int failures = 0;
#define CHECK(x) do { if (!(x)) { \
    std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); ++failures; } } while (0)

struct Message {
    uint32_t magic;
    uint32_t worker;
    uint64_t ordinal;
    uint32_t local;
    uint32_t reserved;
    uint64_t check;
};
static_assert(sizeof(Message) == 32u, "stress message must be 32 bytes");

static uint64_t message_check(uint32_t worker, uint64_t ordinal, uint32_t local) {
    uint64_t value = 0x9e3779b97f4a7c15ULL;
    value ^= ordinal * 0xbf58476d1ce4e5b9ULL;
    value ^= ((uint64_t)worker << 32) | local;
    return value ^ (value >> 29);
}

static void make_message(Message *message, uint32_t worker, uint64_t ordinal, uint32_t local) {
    message->magic = 0x52323130u; // R210
    message->worker = worker;
    message->ordinal = ordinal;
    message->local = local;
    message->reserved = 0u;
    message->check = message_check(worker, ordinal, local);
}

int main() {
    // Same-thread reentrancy must fail without blocking, and marker/log locks
    // must be independent even though their holders can run on the same CPU.
    CheeseburgerUsbLogLock ring_lock = {};
    CheeseburgerUsbLogLock marker_lock = {};
    CHECK(CheeseburgerUsbLogLockTry(&ring_lock) == 1);
    CHECK(CheeseburgerUsbLogLockTry(&ring_lock) == 0);
    CHECK(CheeseburgerUsbLogLockTry(&marker_lock) == 1);
    CheeseburgerUsbLogLockRelease(&marker_lock);
    CheeseburgerUsbLogLockRelease(&ring_lock);
    CHECK(CheeseburgerUsbLogLockTry(&ring_lock) == 1);
    CheeseburgerUsbLogLockRelease(&ring_lock);

    // Fault injection: while the lock is held, an attempted producer must not
    // modify the ring or block; its whole record must be accounted as dropped.
    constexpr size_t ring_capacity = 1024u;
    uint8_t storage[ring_capacity] = {};
    struct UniXNULogRing ring;
    CHECK(UniXNULogRingInit(&ring, storage, sizeof(storage)) == 1);
    volatile uint64_t lock_drops = 0u;
    volatile uint64_t marker_drops = 0u;
    Message held = {};
    make_message(&held, 99u, 0xfeedu, 0u);
    CHECK(CheeseburgerUsbLogLockTry(&ring_lock) == 1);
    if (CheeseburgerUsbLogLockTry(&ring_lock) == 0) {
        CheeseburgerUsbLogDropCounterAdd(&lock_drops, sizeof(held));
    }
    CHECK(__atomic_load_n(&ring.used, __ATOMIC_RELAXED) == 0u);
    CheeseburgerUsbLogLockRelease(&ring_lock);
    CHECK(CheeseburgerUsbLogLockTry(&ring_lock) == 1);
    CHECK(UniXNULogRingWrite(&ring, (const uint8_t *)&held, sizeof(held)) == sizeof(held));
    CheeseburgerUsbLogLockRelease(&ring_lock);
    struct CheeseburgerUsbLogDropSnapshot fault_snapshot;
    CheeseburgerUsbLogDropSample(&ring.dropped_bytes, &marker_drops,
                                 &lock_drops, &fault_snapshot);
    CHECK(fault_snapshot.lock_bytes == sizeof(held));
    CHECK(fault_snapshot.ring_bytes == 0u);
    CHECK(fault_snapshot.total_bytes == sizeof(held));
    CHECK(UniXNULogRingInit(&ring, storage, sizeof(storage)) == 1);
    __atomic_store_n(&lock_drops, 0u, __ATOMIC_RELAXED);

    // Concurrent producer/consumer stress.  The producer assigns an ordinal
    // while holding the same lock it uses to append.  The consumer uses the
    // production 512-byte drain quantum and checks byte order, uniqueness and
    // record integrity.  Every attempt is accounted exactly once: consumed,
    // ring overflow, or non-blocking lock failure.
    constexpr unsigned workers = 8u;
    constexpr unsigned attempts_per_worker = 6000u;
    constexpr uint32_t kMessages = workers * attempts_per_worker;
    std::atomic<uint32_t> accepted{0u};
    std::atomic<uint32_t> attempts{0u};
    std::atomic<uint32_t> consumed{0u};
    std::atomic<bool> producers_done{false};
    std::vector<std::thread> producers;
    for (unsigned worker = 0u; worker < workers; ++worker) {
        producers.emplace_back([&, worker]() {
            for (uint32_t local = 0u; local < attempts_per_worker; ++local) {
                attempts.fetch_add(1u, std::memory_order_relaxed);
                if (!CheeseburgerUsbLogLockTry(&ring_lock)) {
                    CheeseburgerUsbLogDropCounterAdd(&lock_drops, sizeof(Message));
                    continue;
                }
                const uint64_t ordinal = accepted.fetch_add(1u, std::memory_order_relaxed);
                Message message;
                make_message(&message, worker, ordinal, local);
                UniXNULogRingWrite(&ring, (const uint8_t *)&message, sizeof(message));
                CheeseburgerUsbLogLockRelease(&ring_lock);
            }
        });
    }

    uint64_t last_ordinal = 0u;
    bool have_last = false;
    std::thread consumer([&]() {
        uint8_t drain[UNIXNU_LOG_DRAIN_CHUNK_BYTES];
        for (;;) {
            if (!CheeseburgerUsbLogLockTry(&ring_lock)) {
                std::this_thread::yield();
                continue;
            }
            const size_t amount = std::min<size_t>(ring.used, sizeof(drain));
            if (amount != 0u) {
                CHECK(UniXNULogRingPeek(&ring, drain, amount) == amount);
                UniXNULogRingConsume(&ring, amount);
            }
            CheeseburgerUsbLogLockRelease(&ring_lock);
            if (amount == 0u) {
                if (producers_done.load(std::memory_order_acquire)) break;
                std::this_thread::yield();
                continue;
            }
            CHECK((amount % sizeof(Message)) == 0u);
            for (size_t at = 0u; at + sizeof(Message) <= amount; at += sizeof(Message)) {
                Message message;
                std::memcpy(&message, drain + at, sizeof(message));
                CHECK(message.magic == 0x52323130u);
                CHECK(message.worker < workers);
                CHECK(message.local < attempts_per_worker);
                CHECK(message.check == message_check(message.worker, message.ordinal,
                                                     message.local));
                if (have_last) CHECK(message.ordinal > last_ordinal);
                last_ordinal = message.ordinal;
                have_last = true;
                consumed.fetch_add(1u, std::memory_order_relaxed);
            }
        }
    });
    for (auto &producer : producers) producer.join();
    producers_done.store(true, std::memory_order_release);
    consumer.join();

    uint64_t ring_drop_bytes = __atomic_load_n(&ring.dropped_bytes, __ATOMIC_RELAXED);
    uint64_t lock_drop_bytes = __atomic_load_n(&lock_drops, __ATOMIC_RELAXED);
    CHECK((ring_drop_bytes % sizeof(Message)) == 0u);
    CHECK((lock_drop_bytes % sizeof(Message)) == 0u);
    CHECK((ring.used % sizeof(Message)) == 0u);
    CHECK(ring.used == 0u);
    CHECK(accepted.load() + (uint32_t)(lock_drop_bytes / sizeof(Message)) ==
          attempts.load());
    CHECK(consumed.load() + (uint32_t)(ring_drop_bytes / sizeof(Message)) ==
          accepted.load());
    CHECK(attempts.load() == kMessages);
    struct CheeseburgerUsbLogDropSnapshot final_snapshot;
    CheeseburgerUsbLogDropSample(&ring.dropped_bytes, &marker_drops,
                                 &lock_drops, &final_snapshot);
    CHECK(final_snapshot.total_bytes ==
          CheeseburgerUsbLogDropSatAdd(ring_drop_bytes,
              CheeseburgerUsbLogDropSatAdd(0u, lock_drop_bytes)));

    // R2.104: two unlike lock-failure sources are counted independently but
    // folded into the legacy lock_bytes total.  Keep both locks held so every
    // concurrent try-lock must take the accounting path with no retry.
    CheeseburgerUsbLogLock held_ring = {};
    CheeseburgerUsbLogLock held_marker = {};
    volatile uint64_t split_ring_lock_drops = 0u;
    volatile uint64_t split_marker_lock_drops = 0u;
    CHECK(CheeseburgerUsbLogLockTry(&held_ring) == 1);
    CHECK(CheeseburgerUsbLogLockTry(&held_marker) == 1);
    std::vector<std::thread> split_faults;
    for (unsigned worker = 0u; worker < 4u; ++worker) {
        split_faults.emplace_back([&]() {
            for (unsigned i = 0u; i < 1000u; ++i) {
                if (!CheeseburgerUsbLogLockTry(&held_ring)) {
                    CheeseburgerUsbLogDropCounterAdd(&split_ring_lock_drops, 7u);
                } else {
                    CheeseburgerUsbLogLockRelease(&held_ring);
                }
            }
        });
        split_faults.emplace_back([&]() {
            for (unsigned i = 0u; i < 1000u; ++i) {
                if (!CheeseburgerUsbLogLockTry(&held_marker)) {
                    CheeseburgerUsbLogDropCounterAdd(&split_marker_lock_drops, 11u);
                } else {
                    CheeseburgerUsbLogLockRelease(&held_marker);
                }
            }
        });
    }
    for (auto &worker : split_faults) worker.join();
    CheeseburgerUsbLogLockRelease(&held_ring);
    CheeseburgerUsbLogLockRelease(&held_marker);
    volatile uint64_t split_ring_drops = 9u;
    volatile uint64_t split_marker_drops = 4u;
    struct CheeseburgerUsbLogDropSnapshot split_snapshot;
    CheeseburgerUsbLogDropSampleSplit(&split_ring_drops, &split_marker_drops,
                                      &split_ring_lock_drops, &split_marker_lock_drops,
                                      &split_snapshot);
    CHECK(split_snapshot.lock_ring_bytes == (uint64_t)4000u * 7u);
    CHECK(split_snapshot.lock_marker_bytes == (uint64_t)4000u * 11u);
    CHECK(split_snapshot.lock_bytes ==
          CheeseburgerUsbLogDropSatAdd(split_snapshot.lock_ring_bytes,
                                       split_snapshot.lock_marker_bytes));
    CHECK(split_snapshot.total_bytes ==
          CheeseburgerUsbLogDropSatAdd(13u, split_snapshot.lock_bytes));
    CHECK(split_snapshot.lock_split_valid == 1u);
    std::printf("lock reentry and fault injection: ok\n");
    std::printf("split ring/marker locks independent: ok\n");
    std::printf("concurrent attempts accounted without silent loss: ok\n");
    std::printf("consumer order unique and checksum-valid: ok\n");
    std::printf("split lock failure accounting and mixed totals: ok\n");
    std::printf("consumed=%u accepted=%u ring_drop=%llu lock_drop=%llu attempts=%u\n",
                consumed.load(), accepted.load(),
                (unsigned long long)ring_drop_bytes,
                (unsigned long long)lock_drop_bytes, attempts.load());
    return failures == 0 ? 0 : 1;
}