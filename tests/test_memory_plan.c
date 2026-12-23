#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "memory_plan.h"

int main(void) {
    KhMemoryWindow w = {
        .entry_offset = (int64_t)-0x1000,
        .address_bias = 0x400000000ULL,
        .storage_size = 0x191906b0ULL,
        .cycle = 0x28000,
    };

    /* select(): only a bucket-zero offset inside the storage hits. */
    uint64_t offset = 0;
    assert(kh_memory_select_hits(&w, 0x400000000ULL, 8, &offset) == 0 && offset == 0);
    assert(kh_memory_select_hits(&w, 0x400100000ULL, 8, &offset) == -1);
    assert(kh_memory_select_hits(&w, 0x3fffffff8ULL, 8, &offset) == -1); /* below the bias */
    assert(kh_memory_select_hits(&w, 0x400000000ULL, w.storage_size + 1, &offset) == -1);

    /* known ranges merge and stay sorted. */
    KhKnownRanges known;
    kh_ranges_init(&known);
    assert(kh_ranges_add(&known, 0x2000, 0x1000) == 0);
    assert(kh_ranges_add(&known, 0x1000, 0x1000) == 0);
    assert(known.count == 1 && known.begin[0] == 0x1000 && known.end[0] == 0x3000);
    assert(kh_ranges_add(&known, 0x3000, 0x1000) == 0);
    assert(known.count == 1 && known.end[0] == 0x4000);
    assert(kh_ranges_contains(&known, 0x1800, 0x100) == 1);
    assert(kh_ranges_contains(&known, 0x3f00, 0x200) == 0);

    /* read planning: direct windows use the bucket step. */
    KhKnownRanges empty;
    kh_ranges_init(&empty);
    KhReadChunk chunks[8];
    uint32_t n = 0;
    assert(kh_memory_plan_read(&w, &empty, 0, 0x400000000ULL, 0x30000, chunks, 8, &n) == 0);
    assert(n == 2);
    assert(chunks[0].address == 0x400000000ULL && chunks[0].native_length == 0x28000 &&
           chunks[0].prefix == 0 && chunks[0].size == 0x28000);
    assert(chunks[1].address == 0x400028000ULL && chunks[1].size == 0x8000);

    /* A previously read prefix lets the next read start at its bucket start. */
    KhKnownRanges prefix_known;
    kh_ranges_init(&prefix_known);
    assert(kh_ranges_add(&prefix_known, 0x400000000ULL, 0x28000) == 0);
    assert(kh_memory_plan_read(&w, &prefix_known, 0, 0x400010000ULL, 0x1000,
                               chunks, 8, &n) == 0);
    assert(n == 1);
    assert(chunks[0].address == 0x400000000ULL);
    assert(chunks[0].prefix == 0x10000);
    assert(chunks[0].native_length == 0x10000 + 0x1000);
    assert(chunks[0].size == 0x1000);

    /* forceRetarget disables the overlap path. */
    assert(kh_memory_plan_read(&w, &prefix_known, 1, 0x400010000ULL, 0x1000,
                               chunks, 8, &n) == 0);
    assert(n == 1 && chunks[0].prefix == 0 && chunks[0].address == 0x400010000ULL);

    /* Too many chunks is refused, never truncated. */
    assert(kh_memory_plan_read(&w, &empty, 0, 0x400000000ULL, 0x30000, chunks, 1, &n) == -1);

    puts("test_memory_plan: ok");
    return 0;
}
