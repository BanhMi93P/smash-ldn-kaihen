#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "worker_set.h"

static const uint64_t ALLOC_BASE = 0x100000000ULL;

static KhWorkerSet make_set(void) {
    KhWorkerSet set;
    assert(kh_worker_set_init(&set, ALLOC_BASE, KH_WORKER_SESSION_BYTES) == 0);
    return set;
}

static void prepare(KhWorkerSet *set, uint32_t index, uint32_t calls) {
    assert(kh_worker_set_frame(set, index, calls) == 0);
    assert(kh_worker_set_start(set, index, 0x1000 + index * 8, KH_FRAME_SENTINEL) == 0);
}

static void test_layout(void) {
    KhWorkerSet set = make_set();
    assert(set.count == KH_WORKER_COUNT);
    assert(set.workers[0].base == ALLOC_BASE + 0x100000);
    assert(set.workers[0].slot == ALLOC_BASE + 0x2000);
    assert(set.workers[0].snapshot == ALLOC_BASE + 0x500000);
    assert(set.workers[12].base == ALLOC_BASE + 0x100000 + 12 * 0x40000);
    assert(set.workers[12].slot == ALLOC_BASE + 0x2000 + 12 * 0x10);
    assert(set.workers[12].snapshot == ALLOC_BASE + 0x500000 + 12 * 0x40000);
    for (uint32_t i = 0; i < KH_WORKER_COUNT; i++) {
        assert(set.workers[i].role == i);
        assert(set.workers[i].slot + 16 <= set.workers[i].base);
        assert(!set.workers[i].started && !set.workers[i].joined);
    }

    KhWorkerSet small;
    assert(kh_worker_set_init(&small, ALLOC_BASE, KH_WORKER_LAYOUT_BYTES - 1) == -1);
    assert(kh_worker_set_init(&small, ALLOC_BASE, KH_WORKER_LAYOUT_BYTES) == 0);
    assert(kh_worker_set_init(&small, ALLOC_BASE + 1, KH_WORKER_SESSION_BYTES) == -1);
    assert(kh_worker_set_init(NULL, ALLOC_BASE, KH_WORKER_SESSION_BYTES) == -1);
    assert(!kh_worker_set_complete(&set));
}

static void test_start_join(void) {
    KhWorkerSet set = make_set();
    /* A frame must be attached first; its exit slot is the last result. */
    assert(kh_worker_set_start(&set, 0, 8, KH_FRAME_SENTINEL) == -1);
    assert(kh_worker_set_frame(&set, 0, 0) == -1);
    assert(kh_worker_set_frame(&set, 0, KH_WORKER_RESULTS_MAX + 1) == -1);
    assert(kh_worker_set_frame(&set, KH_WORKER_COUNT, 4) == -1);
    assert(kh_worker_set_frame(&set, 0, 8) == 0);
    assert(set.workers[0].result_offset == ALLOC_BASE + 0x100000 + 0x800 + 7 * 8);
    assert(set.workers[0].result_count == 8);

    /* Thread pointer and start gate are both proofs. */
    assert(kh_worker_set_start(&set, 0, 0, KH_FRAME_SENTINEL) == -1);
    assert(kh_worker_set_start(&set, 0, 9, KH_FRAME_SENTINEL) == -1);
    assert(kh_worker_set_start(&set, 0, 1ULL << 39, KH_FRAME_SENTINEL) == -1);
    assert(kh_worker_set_start(&set, 0, 8, KH_FRAME_SENTINEL - 1) == -1);
    assert(kh_worker_set_start(&set, 0, 8, KH_FRAME_SENTINEL) == 0);
    assert(set.started == 1);
    assert(kh_worker_set_start(&set, 0, 16, KH_FRAME_SENTINEL) == -1);
    assert(kh_worker_set_frame(&set, 0, 4) == -1);

    /* tryWait: only 0/1 are valid; timeout is bounded. */
    assert(kh_worker_set_poll(&set, 0, 2, 0) == KH_JOIN_INVALID);
    assert(kh_worker_set_poll(&set, 0, 0, 0) == KH_JOIN_POLL);
    assert(kh_worker_set_poll(&set, 0, 0, KH_WORKER_JOIN_TIMEOUT_MS) == KH_JOIN_TIMEOUT);
    assert(kh_worker_set_poll(&set, 0, 1, 50) == KH_JOIN_READY);
    assert(kh_worker_set_poll(&set, 1, 1, 0) == KH_JOIN_INVALID);
    assert(kh_worker_set_poll(&set, KH_WORKER_COUNT, 1, 0) == KH_JOIN_INVALID);

    /* Joining checks the stored values and the exit result. */
    uint64_t values[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    assert(kh_worker_set_join(&set, 0, values, 7, 8) == -1);
    values[2] = KH_FRAME_SENTINEL;
    assert(kh_worker_set_join(&set, 0, values, 8, 8) == -1);
    values[2] = 3;
    assert(kh_worker_set_join(&set, 0, values, 8, 7) == -1);
    assert(kh_worker_set_join(&set, 0, values, 8, 8) == 0);
    assert(set.workers[0].joined && set.joined == 1);
    assert(kh_worker_set_join(&set, 0, values, 8, 8) == -1);
    assert(kh_worker_set_poll(&set, 0, 1, 0) == KH_JOIN_INVALID);

    /* A joined worker can be relaunched from its snapshot; an active one cannot. */
    assert(kh_worker_set_restart(&set, 1) == -1); /* never started */
    assert(kh_worker_set_restart(&set, 0) == 0);
    assert(!set.workers[0].started && !set.workers[0].joined);
    assert(set.workers[0].thread == 0 && set.joined == 0);
    assert(kh_worker_set_start(&set, 0, 0x2000, KH_FRAME_SENTINEL) == 0);
    assert(kh_worker_set_restart(&set, 0) == -1); /* active again */

    /* All thirteen must start and join before the set is complete. */
    KhWorkerSet full = make_set();
    for (uint32_t i = 0; i < KH_WORKER_COUNT; i++) {
        prepare(&full, i, 4);
        assert(!kh_worker_set_complete(&full) || i == KH_WORKER_COUNT - 1);
        uint64_t result[4] = {0xa, 0xb, 0xc, 0xd};
        assert(kh_worker_set_join(&full, i, result, 4, 0xd) == 0);
    }
    assert(kh_worker_set_complete(&full));
    assert(full.started == KH_WORKER_COUNT && full.joined == KH_WORKER_COUNT);
}

static void test_affinity(void) {
    KhWorkerSet set = make_set();
    assert(kh_worker_set_pin(&set, 0, 1, 0xf) == -1);
    prepare(&set, 0, 4);
    assert(kh_worker_set_pin(&set, 0, 0, 0xf) == -1);
    assert(kh_worker_set_pin(&set, 0, 3, 0xf) == -1);
    assert(kh_worker_set_pin(&set, 0, 8, 0x7) == -1);
    assert(kh_worker_set_pin(&set, 0, 4, 0xf) == 0);
    assert(set.affinity[0] == 4);
    uint64_t values[4] = {1, 2, 3, 4};
    assert(kh_worker_set_join(&set, 0, values, 4, 4) == 0);
    assert(kh_worker_set_pin(&set, 0, 4, 0xf) == -1); /* joined worker */

    /* Pin all thirteen with one allowed core each. */
    KhWorkerSet full = make_set();
    uint64_t masks[KH_WORKER_COUNT];
    for (uint32_t i = 0; i < KH_WORKER_COUNT; i++) {
        prepare(&full, i, 4);
        masks[i] = 1ULL << (i % 4);
    }
    assert(kh_worker_set_pin_all(&full, masks, KH_WORKER_COUNT - 1, 0xf) == -1);
    assert(kh_worker_set_pin_all(&full, masks, KH_WORKER_COUNT, 0xf) == 0);
    for (uint32_t i = 0; i < KH_WORKER_COUNT; i++) assert(full.affinity[i] == masks[i]);
    masks[3] = 0x10;
    assert(kh_worker_set_pin_all(&full, masks, KH_WORKER_COUNT, 0xf) == -1);

    assert(kh_affinity_masks(0xf, 0x3) == 0);
    assert(kh_affinity_masks(0xf, 0x10) == -1);
    assert(kh_affinity_masks(0, 0x3) == -1);
    assert(kh_affinity_masks(0xf, 0) == -1);
    assert(kh_affinity_masks(1ULL << 32, 1) == -1);
    assert(kh_affinity_masks(0xf, 1ULL << 32) == -1);

    uint64_t cores[8];
    uint32_t count = 0;
    assert(kh_affinity_cores(0x5, cores, 8, &count) == 0);
    assert(count == 2 && cores[0] == 1 && cores[1] == 4);
    assert(kh_affinity_cores(0x5, cores, 1, &count) == -1);
    assert(kh_affinity_cores(0, cores, 8, &count) == -1);
    assert(kh_affinity_cores(1ULL << 32, cores, 8, &count) == -1);
    assert(kh_affinity_cores(0xf, cores, 8, &count) == 0 && count == 4);
    assert(kh_affinity_pick(cores, count, 0) == 1);
    assert(kh_affinity_pick(cores, count, 5) == 2); /* index % count */
    assert(kh_affinity_pick(cores, count, 7) == 8);
    assert(kh_affinity_pick(cores, 0, 0) == 0);
    assert(kh_affinity_pick(NULL, 4, 0) == 0);
}

int main(void) {
    test_layout();
    test_start_join();
    test_affinity();
    puts("test_worker_set: ok");
    return 0;
}
